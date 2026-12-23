//! Hardware watchpoints (Windows only).
//!
//! The CPU has four debug registers that stop a thread right after it writes (or
//! reads) a chosen address. They are set per thread, so a maintenance thread sets them
//! on every game thread, and again on threads that start later or that had them cleared.
//! A vectored exception handler catches each stop, notes where it happened (the
//! instruction after the access and a few return addresses, as RVAs of the game module)
//! in a fixed table, and lets the thread go on. No code is patched, nothing is
//! allocated and no lock is taken in the handler. The handler and the arming code read the
//! watched value through the system, never directly: a direct read would stop at the very
//! watchpoint it reports, and the game may have freed the memory by then.
//!
//! Some CPUs (AMD Zen 5) also stop at an AVX-512 masked store that reaches over the
//! watched bytes but leaves them out. Windows' own memory copy ends with such a store, so
//! copying into the heap block next door would count as a write. The handler reads the
//! mask and lets those stops go uncounted.

#![allow(unsafe_code)] // Debug registers, thread contexts and the exception handler are FFI.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, EXCEPTION_SINGLE_STEP, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, GetThreadContext, GetXStateFeaturesMask, LocateXStateFeature,
    RtlLookupFunctionEntry, SetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64,
    EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThreadId, GetCurrentThreadStackLimits, OpenThread, ResumeThread,
    SuspendThread, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};

use iced_x86::{
    Decoder, DecoderOptions, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register,
};

use crate::live::guarded_read;
use crate::protocol::{
    access_form, dr7, mask_leaves_out, Access, AccessForm, Hit, WatchSpec, WatchState, HIT_FRAMES,
    WATCH_SLOTS,
};
use crate::sampler::{AlignedContext, Module};

/// Distinct places remembered.
const TABLE: usize = 1024;
/// How often threads are checked.
const REFRESH: Duration = Duration::from_millis(1000);
/// Hits per slot before it is disarmed: a value written every frame by many threads
/// would otherwise slow the game down.
const BUDGET: u64 = 200_000;

struct Entry {
    key: AtomicU64,
    count: AtomicU64,
    /// How many of the hits left another value than they found.
    changes: AtomicU64,
    /// When its first change came, counted by [`ORDER`]; 0 before that.
    order: AtomicU64,
    slot: AtomicU32,
    frames: [AtomicU32; HIT_FRAMES],
    nframes: AtomicU32,
    last: AtomicU64,
    old: AtomicU64,
    /// rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15 at the first hit.
    regs: [AtomicU64; 16],
    /// The watched address at the first hit.
    addr: AtomicU64,
}

impl Entry {
    const fn new() -> Self {
        Self {
            key: AtomicU64::new(0),
            count: AtomicU64::new(0),
            changes: AtomicU64::new(0),
            order: AtomicU64::new(0),
            slot: AtomicU32::new(0),
            frames: [const { AtomicU32::new(0) }; HIT_FRAMES],
            nframes: AtomicU32::new(0),
            last: AtomicU64::new(0),
            old: AtomicU64::new(0),
            regs: [const { AtomicU64::new(0) }; 16],
            addr: AtomicU64::new(0),
        }
    }

    /// Notes what a hit did to the value. One that left it as it was replaces no change.
    fn values(&self, old: u64, last: u64) {
        if old != last {
            if self.changes.fetch_add(1, Ordering::Relaxed) == 0 {
                let order = ORDER.fetch_add(1, Ordering::Relaxed) + 1;
                self.order.store(order, Ordering::Relaxed);
            }
        } else if self.changes.load(Ordering::Relaxed) != 0 {
            return;
        }
        self.old.store(old, Ordering::Relaxed);
        self.last.store(last, Ordering::Relaxed);
    }
}

static HITS: [Entry; TABLE] = [const { Entry::new() }; TABLE];
static ADDR: [AtomicU64; WATCH_SLOTS] = [const { AtomicU64::new(0) }; WATCH_SLOTS];
static LEN: [AtomicU32; WATCH_SLOTS] = [const { AtomicU32::new(0) }; WATCH_SLOTS];
static TOTALS: [AtomicU64; WATCH_SLOTS] = [const { AtomicU64::new(0) }; WATCH_SLOTS];
static DROPPED: AtomicU64 = AtomicU64::new(0);
/// Entries that changed something so far, to tell which was first.
static ORDER: AtomicU64 = AtomicU64::new(0);
/// Value at the previous hit (or when armed), per slot, to report old and new values.
static PREV: [AtomicU64; WATCH_SLOTS] = [const { AtomicU64::new(0) }; WATCH_SLOTS];
/// Slots this process ever armed. A stop from such a slot is always claimed, even right
/// after disarming (a thread can stop before its registers are cleared), because passing
/// it on would crash the game.
static OWNED: AtomicU32 = AtomicU32::new(0);
/// Slots that went over [`BUDGET`]; the maintenance thread disarms them.
static OVER: AtomicU32 = AtomicU32::new(0);
static BASE: AtomicU64 = AtomicU64::new(0);
static SIZE: AtomicU64 = AtomicU64::new(0);
static HANDLER: AtomicUsize = AtomicUsize::new(0);

/// The vectored exception handler: claims single-step exceptions raised by an armed
/// debug register, records them and continues; passes everything else on.
unsafe extern "system" fn on_exception(info: *mut EXCEPTION_POINTERS) -> i32 {
    if info.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: The system passes valid exception and context records for this thread.
    let (rec, ctx) = unsafe { ((*info).ExceptionRecord, (*info).ContextRecord) };
    // SAFETY: As above; checked for null first.
    if rec.is_null() || ctx.is_null() || unsafe { (*rec).ExceptionCode } != EXCEPTION_SINGLE_STEP {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: As above.
    let dr6 = unsafe { (*ctx).Dr6 };
    // SAFETY: As above.
    let armed_at = unsafe { [(*ctx).Dr0, (*ctx).Dr1, (*ctx).Dr2, (*ctx).Dr3] };
    let owned = OWNED.load(Ordering::Relaxed);
    let mut ours = false;
    for (slot, addr) in ADDR.iter().enumerate() {
        if dr6 & (1 << slot) != 0 && owned & (1 << slot) != 0 {
            ours = true;
            let watched = addr.load(Ordering::Relaxed);
            let len = u64::from(LEN[slot].load(Ordering::Relaxed));
            // Another address in the register: a late stop of the watch before this one.
            let late = armed_at[slot] != 0 && armed_at[slot] != watched;
            // SAFETY: As above; this thread just ran the instruction before its `Rip`.
            if watched != 0 && !late && !unsafe { masked_out(&*ctx, watched, len) } {
                // SAFETY: As above.
                record(slot, watched, len as usize, unsafe { &*ctx });
            }
        }
    }
    if !ours {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    // SAFETY: As above; the status bits must be cleared by whoever handles the stop.
    unsafe { (*ctx).Dr6 = 0 };
    EXCEPTION_CONTINUE_EXECUTION
}

/// The general registers in [`reg_index`]'s order.
fn general_registers(ctx: &CONTEXT) -> [u64; 16] {
    [
        ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi, ctx.R8, ctx.R9,
        ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15,
    ]
}

/// The state component that holds the AVX-512 mask registers (`XSTATE_AVX512_KMASK`).
const XSTATE_KMASK: u32 = 5;

/// The mask registers k0 to k7 at the stop; `None` when the context does not carry them.
fn mask_registers(ctx: &CONTEXT) -> Option<[u64; 8]> {
    let (mut present, mut len) = (0u64, 0u32);
    // SAFETY: `ctx` is the context the system passed to the exception handler, followed
    // by its extended state when its flags say so; both calls check those flags.
    let at = unsafe {
        if GetXStateFeaturesMask(ctx, &raw mut present) == 0 {
            return None;
        }
        LocateXStateFeature(ctx, XSTATE_KMASK, &raw mut len)
    };
    if at.is_null() || (len as usize) < std::mem::size_of::<[u64; 8]>() {
        return None;
    }
    if present & (1 << XSTATE_KMASK) == 0 {
        // In its initial state: all zero, and the area holds stale bytes.
        return Some([0; 8]);
    }
    // SAFETY: The feature's area is `len` bytes, checked above.
    Some(unsafe { at.cast::<[u64; 8]>().read_unaligned() })
}

/// `true` when the instruction that just ran is an AVX-512 masked access whose mask leaves
/// out all `len` watched bytes at `watched`: the CPU stopped, but nothing touched them.
/// Anything not understood is a real hit.
///
/// # Safety
///
/// `ctx` must be this thread's context at a data breakpoint, so that the code before its
/// `Rip` has just run.
unsafe fn masked_out(ctx: &CONTEXT, watched: u64, len: u64) -> bool {
    /// The first byte of every AVX-512 (EVEX) instruction, and the shortest one with a
    /// memory operand and the longest.
    const EVEX: u8 = 0x62;
    const LENGTHS: std::ops::RangeInclusive<usize> = 6..=15;

    let mut code = [0u8; 15];
    for back in 1..=*LENGTHS.end() {
        let Some(at) = ctx.Rip.checked_sub(back as u64) else {
            return false;
        };
        // Only the page of the instruction's last byte is known to be readable.
        if at >> 12 != (ctx.Rip - 1) >> 12 {
            return false;
        }
        // SAFETY: In the page of code this thread just ran, checked above.
        code[15 - back] = unsafe { (at as *const u8).read() };
        if code[15 - back] != EVEX || !LENGTHS.contains(&back) {
            continue;
        }
        let insn = Decoder::with_ip(64, &code[15 - back..], at, DecoderOptions::NONE).decode();
        if insn.is_invalid() || insn.len() != back || insn.op_mask() == Register::None {
            continue;
        }
        if !(0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory) {
            continue;
        }
        // These do not pair mask bits with memory elements one to one.
        let compressed = matches!(
            insn.mnemonic(),
            Mnemonic::Vcompressps
                | Mnemonic::Vcompresspd
                | Mnemonic::Vpcompressb
                | Mnemonic::Vpcompressw
                | Mnemonic::Vpcompressd
                | Mnemonic::Vpcompressq
                | Mnemonic::Vexpandps
                | Mnemonic::Vexpandpd
                | Mnemonic::Vpexpandb
                | Mnemonic::Vpexpandw
                | Mnemonic::Vpexpandd
                | Mnemonic::Vpexpandq
        );
        if compressed || insn.is_vsib() || insn.is_broadcast() {
            return false;
        }
        let (Some(start), Some(masks)) = (
            effective_address(&insn, &general_registers(ctx)),
            mask_registers(ctx),
        ) else {
            return false;
        };
        let size = insn.memory_size();
        return mask_leaves_out(
            start,
            size.size() as u64,
            size.element_size() as u64,
            masks[insn.op_mask() as usize - Register::K0 as usize],
            watched,
            len,
        );
    }
    false
}

/// Notes a stop of `slot` at the `len` watched bytes at `watched`. Both come from the
/// caller: the watch may be taken off, and its address cleared, while this runs.
fn record(slot: usize, watched: u64, len: usize, ctx: &CONTEXT) {
    if TOTALS[slot].fetch_add(1, Ordering::Relaxed) + 1 >= BUDGET {
        OVER.fetch_or(1 << slot, Ordering::Relaxed);
    }
    let (base, size) = (BASE.load(Ordering::Relaxed), SIZE.load(Ordering::Relaxed));
    let (mut stack_lo, mut stack_hi) = (0usize, 0usize);
    // SAFETY: Reads the current thread's stack bounds from its TEB without locking or allocating.
    unsafe { GetCurrentThreadStackLimits(&raw mut stack_lo, &raw mut stack_hi) };
    let (stack_lo, stack_hi) = (stack_lo as u64, stack_hi as u64);
    let mut frames = [0u32; HIT_FRAMES];
    let mut n = 0usize;
    let mut c = AlignedContext(*ctx);
    for depth in 0..32 {
        let pc = c.0.Rip;
        if pc == 0 {
            break;
        }
        // A return address points after the call; look up the call itself.
        let at = if depth == 0 { pc } else { pc - 1 };
        if at >= base && at - base < size {
            frames[n] = u32::try_from(pc - base).unwrap_or(0);
            n += 1;
            if n == HIT_FRAMES {
                break;
            }
        }
        if stack_hi > stack_lo && (c.0.Rsp < stack_lo || c.0.Rsp.saturating_add(8) > stack_hi) {
            break;
        }
        let mut image_base = 0u64;
        // SAFETY: A lookup in the loaded modules' exception tables.
        let entry =
            unsafe { RtlLookupFunctionEntry(at, &raw mut image_base, std::ptr::null_mut()) };
        if entry.is_null() {
            // Leaf function: the return address is on top of this thread's own stack.
            if c.0.Rsp == 0 || !c.0.Rsp.is_multiple_of(8) {
                break;
            }
            // SAFETY: The live, aligned stack pointer of the stopped thread (this one),
            // verified above to lie within `[stack_lo, stack_hi)`.
            c.0.Rip = unsafe { (c.0.Rsp as *const u64).read() };
            c.0.Rsp += 8;
        } else {
            // SAFETY: `entry` belongs to `image_base`; `c` is a copy of this thread's
            // context at the stop, so the walk reads this thread's own live stack. A read
            // through a register that is no address ends the walk.
            let stepped = unsafe {
                sledgehammer_seh::try_virtual_unwind(
                    image_base,
                    pc,
                    entry.cast(),
                    (&raw mut c.0).cast(),
                )
            };
            if !stepped {
                break;
            }
        }
        if c.0.Rsp == 0 || (stack_hi > stack_lo && (c.0.Rsp < stack_lo || c.0.Rsp > stack_hi)) {
            break;
        }
    }
    let last = read_value(watched, len).unwrap_or_else(|| PREV[slot].load(Ordering::Relaxed));
    let old = PREV[slot].swap(last, Ordering::Relaxed);
    // Only now: a change from outside the game module is not the next writer's doing.
    if n == 0 {
        return;
    }
    let mut key = 0xcbf2_9ce4_8422_2325u64 ^ slot as u64;
    for f in &frames[..n] {
        key = (key ^ u64::from(*f)).wrapping_mul(0x0100_0000_01b3);
    }
    key |= 1;
    #[allow(clippy::cast_possible_truncation)]
    let mut i = (key as usize) % TABLE;
    for _ in 0..64 {
        let e = &HITS[i];
        let k = e.key.load(Ordering::Acquire);
        if k == key {
            e.count.fetch_add(1, Ordering::Relaxed);
            e.values(old, last);
            return;
        }
        if k == 0
            && e.key
                .compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            e.slot.store(slot as u32, Ordering::Relaxed);
            e.addr.store(watched, Ordering::Relaxed);
            for (dst, src) in e.regs.iter().zip(general_registers(ctx)) {
                dst.store(src, Ordering::Relaxed);
            }
            for (dst, src) in e.frames.iter().zip(&frames[..n]) {
                dst.store(*src, Ordering::Relaxed);
            }
            e.values(old, last);
            e.count.fetch_add(1, Ordering::Relaxed);
            e.nframes.store(n as u32, Ordering::Release);
            return;
        }
        if e.key.load(Ordering::Acquire) == key {
            e.count.fetch_add(1, Ordering::Relaxed);
            e.values(old, last);
            return;
        }
        i = (i + 1) % TABLE;
    }
    DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// The `len` bytes at `addr` as a number, or `None` when they are not readable. The
/// system does the reading, so it neither faults nor sets off a watch on reads.
fn read_value(addr: u64, len: usize) -> Option<u64> {
    let mut bytes = [0u8; 8];
    guarded_read(addr, bytes.get_mut(..len)?).then(|| u64::from_le_bytes(bytes))
}

#[derive(Default)]
struct Shared {
    specs: [Option<WatchSpec>; WATCH_SLOTS],
    threads: u64,
    rearmed: u64,
    over_budget: u32,
}

/// The watchpoints of this process. One at a time.
pub(crate) struct Watcher {
    module: Module,
    shared: Arc<Mutex<Shared>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Watcher {
    /// Installs the exception handler (once per process).
    pub(crate) fn new() -> std::io::Result<Self> {
        let module = Module::current()?;
        BASE.store(module.base, Ordering::Relaxed);
        SIZE.store(module.size, Ordering::Relaxed);
        if HANDLER.load(Ordering::Acquire) == 0 {
            // The decoder allocates its tables on first use, which must not be in the handler.
            let _ = Decoder::with_ip(64, &[0x90], 0, DecoderOptions::NONE).decode();
            // SAFETY: Registers a handler that stays valid for the life of the process
            // (a plain function); first in line so it sees its own stops first.
            let h = unsafe { AddVectoredExceptionHandler(1, Some(on_exception)) };
            if h.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            HANDLER.store(h as usize, Ordering::Release);
        }
        Ok(Self {
            module,
            shared: Arc::default(),
            stop: Arc::new(AtomicBool::new(true)),
            thread: None,
        })
    }

    /// Arms `specs` (at most four) on every thread, replacing what was armed, and clears
    /// the hits. An address that is not readable, such as one the game has freed since it
    /// was found, is refused, and what was armed stays.
    pub(crate) fn arm(&mut self, specs: &[WatchSpec]) -> Result<(), String> {
        if specs.is_empty() || specs.len() > WATCH_SLOTS {
            return Err(format!("give 1 to {WATCH_SLOTS} addresses"));
        }
        if let Some(p) = specs.iter().find_map(WatchSpec::problem) {
            return Err(p);
        }
        let mut values = [0u64; WATCH_SLOTS];
        for (value, s) in values.iter_mut().zip(specs) {
            *value = read_value(s.addr, usize::from(s.len))
                .ok_or_else(|| format!("address {:#x} is not readable", s.addr))?;
        }
        self.disarm();
        for e in &HITS {
            e.nframes.store(0, Ordering::Relaxed);
            e.count.store(0, Ordering::Relaxed);
            e.changes.store(0, Ordering::Relaxed);
            e.order.store(0, Ordering::Relaxed);
            e.key.store(0, Ordering::Release);
        }
        DROPPED.store(0, Ordering::Relaxed);
        ORDER.store(0, Ordering::Relaxed);
        let mut slots = [None; WATCH_SLOTS];
        for (i, s) in specs.iter().enumerate() {
            slots[i] = Some(*s);
            TOTALS[i].store(0, Ordering::Relaxed);
            LEN[i].store(u32::from(s.len), Ordering::Relaxed);
            PREV[i].store(values[i], Ordering::Relaxed);
            ADDR[i].store(s.addr, Ordering::Release);
            OWNED.fetch_or(1 << i, Ordering::Relaxed);
        }
        OVER.store(0, Ordering::Relaxed);
        if let Ok(mut sh) = self.shared.lock() {
            *sh = Shared {
                specs: slots,
                ..Shared::default()
            };
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (flag, shared) = (Arc::clone(&stop), Arc::clone(&self.shared));
        let thread = std::thread::Builder::new()
            .name("sledgehammer-watch".into())
            .spawn(move || {
                let mut armed: HashSet<u32> = HashSet::new();
                let mut slots = slots;
                let mut first = true;
                while !flag.load(Ordering::Acquire) {
                    let over = OVER.load(Ordering::Relaxed);
                    for (i, s) in slots.iter_mut().enumerate() {
                        if over & (1 << i) != 0 && s.is_some() {
                            *s = None;
                            ADDR[i].store(0, Ordering::Release);
                        }
                    }
                    let (threads, rearmed) = apply(Registers::of(&slots), &mut armed);
                    if std::mem::take(&mut first) {
                        // A change while the registers were being set is nobody's hit.
                        for (i, s) in slots.iter().enumerate() {
                            let now = s.and_then(|s| read_value(s.addr, usize::from(s.len)));
                            if let Some(now) =
                                now.filter(|_| TOTALS[i].load(Ordering::Relaxed) == 0)
                            {
                                let _ = PREV[i].compare_exchange(
                                    values[i],
                                    now,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                );
                            }
                        }
                    }
                    if let Ok(mut sh) = shared.lock() {
                        sh.threads = threads;
                        sh.rearmed += rearmed;
                        sh.over_budget = over;
                    }
                    let mut slept = Duration::ZERO;
                    while slept < REFRESH && !flag.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(50));
                        slept += Duration::from_millis(50);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        self.stop = stop;
        self.thread = Some(thread);
        Ok(())
    }

    /// Clears the debug registers on every thread. Hits stay readable.
    pub(crate) fn disarm(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let was_armed = ADDR.iter().any(|a| a.load(Ordering::Relaxed) != 0);
        for a in &ADDR {
            a.store(0, Ordering::Release);
        }
        if was_armed {
            apply(Registers::default(), &mut HashSet::new());
        }
        if let Ok(mut sh) = self.shared.lock() {
            sh.specs = [None; WATCH_SLOTS];
        }
    }

    /// The hits so far, most frequent first, and the counters.
    pub(crate) fn hits(&self) -> (Vec<Hit>, WatchState) {
        let mut out = Vec::new();
        for e in &HITS {
            let n = e.nframes.load(Ordering::Acquire) as usize;
            if n == 0 {
                continue;
            }
            let frames: Vec<u32> = e.frames[..n.min(HIT_FRAMES)]
                .iter()
                .map(|f| f.load(Ordering::Relaxed))
                .collect();
            let functions: Vec<Option<u32>> = frames
                .iter()
                .enumerate()
                .map(|(i, &rva)| {
                    let pc = self.module.base + u64::from(rva);
                    self.module.function_of(if i == 0 { pc } else { pc - 1 })
                })
                .collect();
            let regs: [u64; 16] = std::array::from_fn(|i| e.regs[i].load(Ordering::Relaxed));
            let watched = e.addr.load(Ordering::Relaxed);
            let access = frames.first().and_then(|&after| {
                let insn = match functions.first().copied().flatten() {
                    Some(f) => insn_ending_at(&self.module, f, after),
                    // A leaf function without unwind data: find the instruction from
                    // its end, checked against the address it touched.
                    None => insn_before(&self.module, after, &regs, watched),
                }?;
                describe_access(&self.module, &insn, &regs)
            });
            out.push(Hit {
                access,
                slot: e.slot.load(Ordering::Relaxed) as usize,
                count: e.count.load(Ordering::Relaxed),
                changes: e.changes.load(Ordering::Relaxed),
                order: e.order.load(Ordering::Relaxed),
                frames,
                functions,
                last_bits: e.last.load(Ordering::Relaxed),
                old_bits: e.old.load(Ordering::Relaxed),
            });
        }
        out.sort_by_key(|h| std::cmp::Reverse(h.count));
        let state = self
            .shared
            .lock()
            .map(|sh| WatchState {
                specs: sh.specs.to_vec(),
                totals: TOTALS.iter().map(|t| t.load(Ordering::Relaxed)).collect(),
                dropped: DROPPED.load(Ordering::Relaxed),
                threads: sh.threads,
                rearmed: sh.rearmed,
                over_budget: (0..WATCH_SLOTS)
                    .filter(|i| sh.over_budget & (1 << i) != 0)
                    .collect(),
            })
            .unwrap_or_default();
        (out, state)
    }

    /// `true` while watchpoints are armed.
    pub(crate) fn armed(&self) -> bool {
        self.thread.is_some()
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.disarm();
    }
}

/// The debug-register values to set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Registers {
    addr: [u64; WATCH_SLOTS],
    dr7: u64,
}

impl Registers {
    fn of(slots: &[Option<WatchSpec>; WATCH_SLOTS]) -> Self {
        let mut addr = [0u64; WATCH_SLOTS];
        for (a, s) in addr.iter_mut().zip(slots) {
            *a = s.map_or(0, |s| s.addr);
        }
        Self {
            addr,
            dr7: dr7(slots),
        }
    }
}

/// Sets `want` on every thread of the process but this one. Returns the threads seen and
/// how many already-armed threads had lost their registers.
fn apply(want: Registers, armed: &mut HashSet<u32>) -> (u64, u64) {
    // SAFETY: No preconditions.
    let (pid, me) = unsafe { (GetCurrentProcessId(), GetCurrentThreadId()) };
    // SAFETY: A snapshot of the system's threads; closed below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return (0, 0);
    }
    let mut tids = Vec::new();
    // SAFETY: A plain C struct; all zeros is a valid value.
    let mut te: THREADENTRY32 = unsafe { std::mem::zeroed() };
    te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
    // SAFETY: `te` has its size set; the snapshot handle is valid.
    let mut more = unsafe { Thread32First(snap, &raw mut te) } != 0;
    while more {
        if te.th32OwnerProcessID == pid && te.th32ThreadID != me {
            tids.push(te.th32ThreadID);
        }
        // SAFETY: As above.
        more = unsafe { Thread32Next(snap, &raw mut te) } != 0;
    }
    // SAFETY: Our own snapshot handle.
    unsafe { CloseHandle(snap) };

    // Room for every thread up front: a stopped thread may hold the heap's lock, and
    // growing the set would then wait for it forever.
    armed.reserve(tids.len());
    let (mut seen, mut rearmed) = (0u64, 0u64);
    for &tid in &tids {
        // SAFETY: Opens a thread of this process with the rights needed below.
        let h = unsafe {
            OpenThread(
                THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                0,
                tid,
            )
        };
        if h.is_null() {
            continue;
        }
        // SAFETY: A thread of this process that is not this one; resumed below. Nothing
        // here waits on a lock the stopped thread could hold or allocates.
        if unsafe { SuspendThread(h) } != u32::MAX {
            // SAFETY: A plain C struct; all zeros is a valid value.
            let mut ctx: AlignedContext = unsafe { std::mem::zeroed() };
            ctx.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
            // SAFETY: A suspended thread and an aligned context with its flags set.
            if unsafe { GetThreadContext(h, &raw mut ctx.0) } != 0 {
                seen += 1;
                let c = &mut ctx.0;
                let have = Registers {
                    addr: [c.Dr0, c.Dr1, c.Dr2, c.Dr3],
                    dr7: c.Dr7 & 0xFFFF_00FF,
                };
                if have != want {
                    if armed.contains(&tid) && want.dr7 != 0 {
                        rearmed += 1;
                    }
                    c.Dr0 = want.addr[0];
                    c.Dr1 = want.addr[1];
                    c.Dr2 = want.addr[2];
                    c.Dr3 = want.addr[3];
                    c.Dr7 = want.dr7;
                    c.Dr6 = 0;
                    // SAFETY: As above; only the debug registers are written.
                    if unsafe { SetThreadContext(h, &raw const ctx.0) } != 0 {
                        armed.insert(tid);
                    }
                } else {
                    armed.insert(tid);
                }
            }
            // SAFETY: Balances the SuspendThread above.
            unsafe { ResumeThread(h) };
        }
        // SAFETY: Our own handle.
        unsafe { CloseHandle(h) };
    }
    armed.retain(|t| tids.contains(t));
    (seen, rearmed)
}

/// Longest function prefix decoded to find the accessing instruction.
const MAX_DECODE: u32 = 64 * 1024;

/// Finds the instruction that ends at `after` (the CPU reports a data watchpoint once
/// the instruction has run, so the address is the next one) by decoding forward from
/// the function start (decoding backward is ambiguous on x86), and reads its memory
/// operand: field, array element or global, with the object's class when its first
/// pointer is one of the module's vtables.
/// The instruction of `function` that ends at `after`, decoding forward from its start.
fn insn_ending_at(module: &Module, function: u32, after: u32) -> Option<Instruction> {
    if after <= function || after - function > MAX_DECODE {
        return None;
    }
    let bytes = module.bytes(function, (after - function) as usize)?;
    let mut d = Decoder::with_ip(64, bytes, u64::from(function), DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut found = None;
    while d.can_decode() {
        d.decode_out(&mut insn);
        if insn.next_ip() == u64::from(after) {
            found = Some(insn);
        }
    }
    found
}

/// The register's value in `regs` (rax, rcx, .. r15 order), by its full register.
fn reg_index(r: Register) -> Option<usize> {
    Some(match r.full_register() {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => return None,
    })
}

/// Where the instruction's memory operand points, with the registers after it ran
/// (a write rarely changes its own address registers).
fn effective_address(insn: &Instruction, regs: &[u64; 16]) -> Option<u64> {
    if insn.is_ip_rel_memory_operand() {
        return Some(insn.ip_rel_memory_address());
    }
    let value = |r: Register| -> Option<u64> {
        if r == Register::None {
            Some(0)
        } else {
            reg_index(r).map(|i| regs[i])
        }
    };
    let base = value(insn.memory_base())?;
    let index = value(insn.memory_index())?;
    Some(
        base.wrapping_add(index.wrapping_mul(u64::from(insn.memory_index_scale())))
            .wrapping_add(insn.memory_displacement64()),
    )
}

/// The instruction that ends at `after` without knowing where its function starts:
/// every start up to 15 bytes back is tried, and only a decoding whose memory operand
/// points at `watched` (within 8 bytes) is accepted; the longest such wins.
fn insn_before(module: &Module, after: u32, regs: &[u64; 16], watched: u64) -> Option<Instruction> {
    if watched == 0 {
        return None;
    }
    let mut best: Option<Instruction> = None;
    for back in 1..=15u32 {
        let Some(start) = after.checked_sub(back) else {
            break;
        };
        let Some(bytes) = module.bytes(start, back as usize) else {
            continue;
        };
        let mut d = Decoder::with_ip(64, bytes, u64::from(start), DecoderOptions::NONE);
        let insn = d.decode();
        if insn.is_invalid() || insn.len() != back as usize {
            continue;
        }
        if !(0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory) {
            continue;
        }
        if effective_address(&insn, regs).is_some_and(|a| a.abs_diff(watched) < 8) {
            best = Some(insn);
        }
    }
    best
}

/// Describes the access `insn` made, with the registers at the first hit.
fn describe_access(module: &Module, insn: &Instruction, regs: &[u64; 16]) -> Option<Access> {
    let insn = *insn;
    if !(0..insn.op_count()).any(|i| insn.op_kind(i) == OpKind::Memory) {
        return None;
    }
    let mut text = String::new();
    IntelFormatter::new().format(&insn, &mut text);
    let reg = |r: Register| -> Option<(String, u64)> {
        let i = reg_index(r)?;
        Some((
            format!("{:?}", r.full_register()).to_ascii_lowercase(),
            regs[i],
        ))
    };
    let rip_rel = insn.is_ip_rel_memory_operand();
    let base = (!rip_rel && insn.memory_base() != Register::None)
        .then(|| reg(insn.memory_base()))
        .flatten();
    let index = (insn.memory_index() != Register::None)
        .then(|| reg(insn.memory_index()))
        .flatten();
    let form = access_form(rip_rel, base.is_some(), index.is_some());
    #[allow(clippy::cast_possible_wrap)]
    let offset = if rip_rel {
        0
    } else {
        insn.memory_displacement64() as i64
    };
    let global_rva = rip_rel
        .then(|| u32::try_from(insn.ip_rel_memory_address()).ok())
        .flatten();
    let (class, vtable_rva) = match (&form, &base) {
        (AccessForm::Field, Some((_, obj))) => class_of(module, *obj),
        _ => (None, None),
    };
    Some(Access {
        insn_rva: insn.ip() as u32,
        text,
        form,
        base,
        index,
        scale: insn.memory_index_scale(),
        offset,
        global_rva,
        class,
        vtable_rva,
    })
}

/// The decorated RTTI name of the object at `obj`, when its first pointer is a vtable of
/// the game module.
fn class_of(module: &Module, obj: u64) -> (Option<String>, Option<u32>) {
    let mut q = [0u8; 8];
    if !guarded_read(obj, &mut q) {
        return (None, None);
    }
    let vptr = u64::from_le_bytes(q);
    let inside = vptr >= module.base && vptr - module.base < module.size;
    if !inside || !guarded_read(vptr - 8, &mut q) {
        return (None, None);
    }
    let vtable_rva = u32::try_from(vptr - module.base).ok();
    (class_of_table((module.base, module.size), vptr), vtable_rva)
}

/// The decorated RTTI name of the class with the vtable at `vptr`: vtable[-1] points at the
/// complete object locator, whose type descriptor holds the name 16 bytes in.
pub(crate) fn class_of_table((base, size): (u64, u64), vptr: u64) -> Option<String> {
    let inside = |a: u64| a >= base && a - base < size;
    let mut q = [0u8; 8];
    if !inside(vptr) || !guarded_read(vptr - 8, &mut q) {
        return None;
    }
    let col = u64::from_le_bytes(q);
    let mut td = [0u8; 4];
    if !inside(col) || !guarded_read(col + 12, &mut td) {
        return None;
    }
    let td = base + u64::from(u32::from_le_bytes(td));
    let mut name = [0u8; 128];
    if !inside(td) || !guarded_read(td + 16, &mut name) {
        return None;
    }
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    std::str::from_utf8(&name[..end])
        .ok()
        .filter(|t| t.starts_with(".?A"))
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    use windows_sys::Win32::System::Diagnostics::Debug::{RtlCaptureContext, EXCEPTION_RECORD};
    use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapLock, HeapUnlock};

    /// The handler's tables belong to the process, so the tests take turns.
    fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
        static TURN: Mutex<()> = Mutex::new(());
        TURN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ends the process without unwinding when a test is stuck: a frozen thread may hold
    /// the heap, so nothing here may allocate once the time is up.
    fn abort_after(limit: Duration) -> Arc<AtomicBool> {
        let done = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&done);
        std::thread::spawn(move || {
            let mut left = limit.as_millis() / 100;
            while left > 0 && !seen.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(100));
                left -= 1;
            }
            if !seen.load(Ordering::Acquire) {
                std::process::abort();
            }
        });
        done
    }

    /// A stop at a data breakpoint of `slot` on `addr`, as the system reports it.
    fn stop_at(slot: usize, addr: u64) -> i32 {
        // SAFETY: Plain C structs; all zeros is a valid value. `RtlCaptureContext` fills in
        // this thread's own registers.
        let (mut rec, mut ctx) = unsafe {
            let rec: EXCEPTION_RECORD = std::mem::zeroed();
            let mut ctx: AlignedContext = std::mem::zeroed();
            RtlCaptureContext(&raw mut ctx.0);
            (rec, ctx)
        };
        rec.ExceptionCode = EXCEPTION_SINGLE_STEP;
        ctx.0.Dr6 = 1 << slot;
        *[
            &mut ctx.0.Dr0,
            &mut ctx.0.Dr1,
            &mut ctx.0.Dr2,
            &mut ctx.0.Dr3,
        ][slot] = addr;
        let mut info = EXCEPTION_POINTERS {
            ExceptionRecord: &raw mut rec,
            ContextRecord: &raw mut ctx.0,
        };
        // SAFETY: Valid records, as the system passes them.
        unsafe { on_exception(&raw mut info) }
    }

    #[test]
    fn watching_freed_memory_is_refused_and_not_read() {
        let _turn = one_at_a_time();
        // Windows never maps the first 64 KiB: a stand-in for memory the game has freed.
        let gone = 0x1000;
        let alive = Box::new(7u32);
        let spec = |addr: u64| WatchSpec {
            addr,
            len: 4,
            kind: crate::protocol::WatchKind::Write,
        };
        let mut w = Watcher::new().unwrap();
        let refused = w
            .arm(&[spec(std::ptr::from_ref(&*alive) as u64), spec(gone)])
            .unwrap_err();
        assert!(refused.contains("not readable"), "{refused}");
        assert!(!w.armed(), "nothing is watched when one address is bad");
        assert!(ADDR.iter().all(|a| a.load(Ordering::Relaxed) == 0));
    }

    /// A stop may be handled on one thread while another takes the watch off.
    #[test]
    fn a_stop_that_meets_the_watch_being_taken_off_is_harmless() {
        let _turn = one_at_a_time();
        let _watcher = Watcher::new().unwrap();
        let value = Box::new(7u32);
        let addr = std::ptr::from_ref(&*value) as u64;
        LEN[0].store(4, Ordering::Relaxed);
        OWNED.fetch_or(1, Ordering::Relaxed);
        let done = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&done);
        let toggler = std::thread::spawn(move || {
            while !seen.load(Ordering::Acquire) {
                ADDR[0].store(addr, Ordering::Release);
                for _ in 0..200 {
                    std::hint::spin_loop();
                }
                ADDR[0].store(0, Ordering::Release);
            }
        });
        for _ in 0..20_000 {
            assert_eq!(stop_at(0, addr), EXCEPTION_CONTINUE_EXECUTION);
        }
        done.store(true, Ordering::Release);
        toggler.join().unwrap();
        ADDR[0].store(0, Ordering::Release);
    }

    #[test]
    fn a_late_stop_of_the_watch_before_is_not_counted() {
        let _turn = one_at_a_time();
        let _watcher = Watcher::new().unwrap();
        let (before, now) = (Box::new(7u32), Box::new(8u32));
        let now_at = std::ptr::from_ref(&*now) as u64;
        TOTALS[1].store(0, Ordering::Relaxed);
        LEN[1].store(4, Ordering::Relaxed);
        OWNED.fetch_or(2, Ordering::Relaxed);
        ADDR[1].store(now_at, Ordering::Release);
        // Both are this module's stops, or the process would end on them.
        for addr in [std::ptr::from_ref(&*before) as u64, now_at] {
            assert_eq!(stop_at(1, addr), EXCEPTION_CONTINUE_EXECUTION);
        }
        ADDR[1].store(0, Ordering::Release);
        assert_eq!(TOTALS[1].load(Ordering::Relaxed), 1);
    }

    /// A stopped thread may hold the heap's lock, so nothing may allocate until it runs on.
    #[test]
    fn arming_does_not_wait_for_a_heap_that_a_stopped_thread_holds() {
        let _turn = one_at_a_time();
        let finished = abort_after(Duration::from_secs(60));
        let done = Arc::new(AtomicBool::new(false));
        let holders: Vec<_> = (0..8)
            .map(|_| {
                let done = Arc::clone(&done);
                std::thread::spawn(move || {
                    while !done.load(Ordering::Acquire) {
                        // SAFETY: Locks and unlocks the process heap in pairs, as every
                        // allocation does for a moment.
                        unsafe {
                            HeapLock(GetProcessHeap());
                            for _ in 0..2_000 {
                                std::hint::spin_loop();
                            }
                            HeapUnlock(GetProcessHeap());
                        }
                        std::thread::yield_now();
                    }
                })
            })
            .collect();
        for _ in 0..40 {
            let (seen, _) = apply(Registers::default(), &mut HashSet::new());
            assert!(seen >= 8, "{seen} threads");
        }
        done.store(true, Ordering::Release);
        for h in holders {
            h.join().unwrap();
        }
        finished.store(true, Ordering::Release);
    }
}
