//! Hardware watchpoints (Windows only).
//!
//! The CPU has four debug registers that stop a thread right after it writes (or
//! reads) a chosen address. They are set per thread, so a maintenance thread sets them
//! on every game thread, and again on threads that start later or that had them cleared.
//! A vectored exception handler catches each stop, notes where it happened (the
//! instruction after the access and a few return addresses, as RVAs of the game module)
//! in a fixed table, and lets the thread go on. No code is patched, nothing is
//! allocated and no lock is taken in the handler.

#![allow(unsafe_code)] // Debug registers, thread contexts and the exception handler are FFI.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, EXCEPTION_SINGLE_STEP, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, GetThreadContext, RtlLookupFunctionEntry, RtlVirtualUnwind,
    SetThreadContext, CONTEXT_DEBUG_REGISTERS_AMD64, EXCEPTION_CONTINUE_EXECUTION,
    EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcessId, GetCurrentThreadId, OpenThread, ResumeThread, SuspendThread,
    THREAD_GET_CONTEXT, THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME,
};

use crate::protocol::{dr7, Hit, WatchSpec, WatchState, HIT_FRAMES, WATCH_SLOTS};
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
    slot: AtomicU32,
    frames: [AtomicU32; HIT_FRAMES],
    nframes: AtomicU32,
    last: AtomicU64,
    old: AtomicU64,
}

impl Entry {
    const fn new() -> Self {
        Self {
            key: AtomicU64::new(0),
            count: AtomicU64::new(0),
            slot: AtomicU32::new(0),
            frames: [const { AtomicU32::new(0) }; HIT_FRAMES],
            nframes: AtomicU32::new(0),
            last: AtomicU64::new(0),
            old: AtomicU64::new(0),
        }
    }
}

static HITS: [Entry; TABLE] = [const { Entry::new() }; TABLE];
static ADDR: [AtomicU64; WATCH_SLOTS] = [const { AtomicU64::new(0) }; WATCH_SLOTS];
static LEN: [AtomicU32; WATCH_SLOTS] = [const { AtomicU32::new(0) }; WATCH_SLOTS];
static TOTALS: [AtomicU64; WATCH_SLOTS] = [const { AtomicU64::new(0) }; WATCH_SLOTS];
static DROPPED: AtomicU64 = AtomicU64::new(0);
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
    let owned = OWNED.load(Ordering::Relaxed);
    let mut ours = false;
    for (slot, addr) in ADDR.iter().enumerate() {
        if dr6 & (1 << slot) != 0 && owned & (1 << slot) != 0 {
            ours = true;
            if addr.load(Ordering::Relaxed) != 0 {
                // SAFETY: As above.
                record(slot, unsafe { &*ctx });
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

fn record(slot: usize, ctx: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT) {
    if TOTALS[slot].fetch_add(1, Ordering::Relaxed) + 1 >= BUDGET {
        OVER.fetch_or(1 << slot, Ordering::Relaxed);
    }
    let (base, size) = (BASE.load(Ordering::Relaxed), SIZE.load(Ordering::Relaxed));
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
        let mut image_base = 0u64;
        // SAFETY: A lookup in the loaded modules' exception tables.
        let entry =
            unsafe { RtlLookupFunctionEntry(at, &raw mut image_base, std::ptr::null_mut()) };
        if entry.is_null() {
            // Leaf function: the return address is on top of this thread's own stack.
            if c.0.Rsp == 0 || c.0.Rsp % 8 != 0 {
                break;
            }
            // SAFETY: The live, aligned stack pointer of the stopped thread (this one).
            c.0.Rip = unsafe { (c.0.Rsp as *const u64).read() };
            c.0.Rsp += 8;
        } else {
            let mut handler_data = std::ptr::null_mut();
            let mut establisher = 0u64;
            // SAFETY: `entry` belongs to `image_base`; `c` is a copy of this thread's
            // context at the stop, so the walk reads this thread's own live stack.
            unsafe {
                RtlVirtualUnwind(
                    0,
                    image_base,
                    pc,
                    entry,
                    &raw mut c.0,
                    &raw mut handler_data,
                    &raw mut establisher,
                    std::ptr::null_mut(),
                );
            }
        }
        if c.0.Rsp == 0 {
            break;
        }
    }
    if n == 0 {
        return;
    }
    let last = read_watched(slot);
    let old = PREV[slot].swap(last, Ordering::Relaxed);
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
            e.old.store(old, Ordering::Relaxed);
            e.last.store(last, Ordering::Relaxed);
            return;
        }
        if k == 0
            && e.key
                .compare_exchange(0, key, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            e.slot.store(slot as u32, Ordering::Relaxed);
            for (dst, src) in e.frames.iter().zip(&frames[..n]) {
                dst.store(*src, Ordering::Relaxed);
            }
            e.old.store(old, Ordering::Relaxed);
            e.last.store(last, Ordering::Relaxed);
            e.count.fetch_add(1, Ordering::Relaxed);
            e.nframes.store(n as u32, Ordering::Release);
            return;
        }
        if e.key.load(Ordering::Acquire) == key {
            e.count.fetch_add(1, Ordering::Relaxed);
            return;
        }
        i = (i + 1) % TABLE;
    }
    DROPPED.fetch_add(1, Ordering::Relaxed);
}

fn read_watched(slot: usize) -> u64 {
    let addr = ADDR[slot].load(Ordering::Relaxed);
    // SAFETY: The address was just accessed by this thread (that is why it stopped), and
    // the read is no wider than the watched length.
    unsafe {
        match LEN[slot].load(Ordering::Relaxed) {
            1 => u64::from((addr as *const u8).read_volatile()),
            2 => u64::from((addr as *const u16).read_volatile()),
            4 => u64::from((addr as *const u32).read_volatile()),
            8 => (addr as *const u64).read_volatile(),
            _ => 0,
        }
    }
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
    /// the hits.
    pub(crate) fn arm(&mut self, specs: &[WatchSpec]) -> Result<(), String> {
        if specs.is_empty() || specs.len() > WATCH_SLOTS {
            return Err(format!("give 1 to {WATCH_SLOTS} addresses"));
        }
        if let Some(p) = specs.iter().find_map(WatchSpec::problem) {
            return Err(p);
        }
        self.disarm();
        for e in &HITS {
            e.nframes.store(0, Ordering::Relaxed);
            e.count.store(0, Ordering::Relaxed);
            e.key.store(0, Ordering::Release);
        }
        DROPPED.store(0, Ordering::Relaxed);
        let mut slots = [None; WATCH_SLOTS];
        for (i, s) in specs.iter().enumerate() {
            slots[i] = Some(*s);
            TOTALS[i].store(0, Ordering::Relaxed);
            LEN[i].store(u32::from(s.len), Ordering::Relaxed);
            ADDR[i].store(s.addr, Ordering::Release);
            PREV[i].store(read_watched(i), Ordering::Relaxed);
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
                while !flag.load(Ordering::Acquire) {
                    let over = OVER.load(Ordering::Relaxed);
                    for (i, s) in slots.iter_mut().enumerate() {
                        if over & (1 << i) != 0 && s.is_some() {
                            *s = None;
                            ADDR[i].store(0, Ordering::Release);
                        }
                    }
                    let (threads, rearmed) = apply(Registers::of(&slots), &mut armed);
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
            let functions = frames
                .iter()
                .enumerate()
                .map(|(i, &rva)| {
                    let pc = self.module.base + u64::from(rva);
                    self.module.function_of(if i == 0 { pc } else { pc - 1 })
                })
                .collect();
            out.push(Hit {
                slot: e.slot.load(Ordering::Relaxed) as usize,
                count: e.count.load(Ordering::Relaxed),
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
        // here waits on a lock the stopped thread could hold.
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
