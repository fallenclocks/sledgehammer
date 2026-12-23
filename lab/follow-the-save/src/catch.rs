//! Waits, as a debugger, until a running game does something, and keeps that moment.
//!
//! The four debug registers of the processor are all that is set: no code of the game is
//! changed and nothing is put into it. They stop the game when it opens a file or makes a
//! folder, when it reads or writes one of a few cells, or when it enters one function.
//! Every stop is written down with its stack. At a chosen one the memory is copied with
//! every thread's registers, and the game plays on. The safety gate decides first.
#![allow(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Threading::*;

use crate::moment::{Moment, Thread};
use crate::process::{self, Owned, Refusal, Shared};
use crate::unwind::{self, Frame, Module};

#[link(name = "ntdll")]
extern "system" { fn NtQueryInformationThread(thread: HANDLE, class: i32, into: *mut std::ffi::c_void, len: u32, written: *mut u32) -> i32; }

/// What one of the four debug registers stops on.
#[derive(Clone, Debug, PartialEq)]
pub enum Stop { Folder, File, Cell { at: u64, size: u64, writes_only: bool }, Entry { at: u64 } }

/// When to copy: at the `nth` stop of this debug register whose stack goes through `through`.
#[derive(Clone, Debug)]
pub struct Take { pub register: usize, pub nth: u32, pub through: Option<u64> }

pub struct Plan {
    pub pid: u32,
    pub out: PathBuf,
    pub stops: Vec<Stop>,
    /// Part of the path that the opened files must have.
    pub folder: String,
    pub take: Vec<Take>,
    pub seconds: u64,
    /// Keep the game stopped instead of copying (only for tests with free games under Wine).
    pub hold: bool,
    /// After the first copy, stop watching.
    pub once: bool,
}

struct Known { handle: HANDLE, teb: u64 }
#[repr(align(16))]
struct Context(CONTEXT);

static ENOUGH: AtomicBool = AtomicBool::new(false);
unsafe extern "system" fn on_break(_: u32) -> i32 { ENOUGH.store(true, Ordering::SeqCst); 1 }

fn context(thread: HANDLE, what: u32) -> Option<Context> {
    // SAFETY: a zeroed CONTEXT is valid, aligned to 16, and the handle belongs to the debuggee.
    unsafe { let mut c = Context(zeroed()); c.0.ContextFlags = what; (GetThreadContext(thread, &mut c.0) != 0).then_some(c) }
}
fn registers(c: &CONTEXT) -> [u64; 16] { [c.Rax, c.Rcx, c.Rdx, c.Rbx, c.Rsp, c.Rbp, c.Rsi, c.Rdi, c.R8, c.R9, c.R10, c.R11, c.R12, c.R13, c.R14, c.R15] }

fn arm(thread: HANDLE, slots: &[(u64, u64)]) -> bool {
    let Some(mut c) = context(thread, CONTEXT_DEBUG_REGISTERS_AMD64) else { return false };
    let at = |i: usize| slots.get(i).map_or(0, |s| s.0);
    (c.0.Dr0, c.0.Dr1, c.0.Dr2, c.0.Dr3) = (at(0), at(1), at(2), at(3));
    c.0.Dr6 = 0;
    c.0.Dr7 = slots.iter().enumerate().filter(|(_, s)| s.0 != 0).fold(0, |d, (i, s)| d | 1 << (i * 2) | s.1 << (16 + i * 4));
    // SAFETY: the context was filled by GetThreadContext for the same thread.
    unsafe { SetThreadContext(thread, &c.0) != 0 }
}

/// Address of a Windows function in the game: the same offset in the same library as here.
fn windows_function(modules: &[Module], name: &str) -> Option<u64> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: both names end with zero.
    let (here, at) = unsafe { let m = GetModuleHandleA(c"kernelbase.dll".as_ptr().cast()); (m as u64, GetProcAddress(m, c.as_ptr().cast())? as usize as u64) };
    modules.iter().find(|m| m.name == "kernelbase.dll").map(|m| m.base + at - here)
}

pub struct Held { shared: Option<Shared> }
impl Held { pub fn is_copy(&self) -> bool { self.shared.is_some() } }

struct Watch<'a> {
    plan: &'a Plan, game: Owned, modules: Vec<Module>, slots: Vec<(u64, u64)>, threads: HashMap<u32, Known>,
    since: Instant, log: std::io::BufWriter<std::fs::File>, seen: BTreeMap<(usize, Vec<u64>), (u32, u64, u64)>, counts: [u32; 4], taken: usize, done: Vec<bool>, held: Vec<Held>, quiet: [u32; 4],
}

impl Watch<'_> {
    fn read(&self) -> impl Fn(u64, &mut [u8]) -> bool + '_ { |a, b| process::read(&self.game, a, b) }
    fn wide(&self, at: u64) -> String {
        let mut v = vec![0u16; 0]; let mut b = [0; 2];
        while v.len() < 600 && process::read(&self.game, at + v.len() as u64 * 2, &mut b) && b != [0; 2] { v.push(u16::from_le_bytes(b)) }
        String::from_utf16_lossy(&v)
    }
    fn stack(&self, c: &CONTEXT, max: usize) -> Vec<Frame> { unwind::walk(&self.modules, &self.read(), registers(c), c.Rip, max) }
    fn shown(&self, f: &Frame) -> String { format!("{}({})", unwind::place(&self.modules, f.function), unwind::place(&self.modules, f.at)) }

    /// The stop of one debug register. Returns whether this moment is to be copied.
    fn stopped(&mut self, slot: usize, thread: u32, c: &CONTEXT) -> Option<String> {
        let ms = self.since.elapsed().as_millis() as u64; let stop = self.plan.stops[slot].clone();
        let what = match &stop {
            Stop::Folder | Stop::File => {
                let path = self.wide(c.Rcx); let writes = stop == Stop::Folder || c.Rdx & 0x4000_0000 != 0 || c.Rdx & 0x1000_0006 != 0;
                let part = path.to_lowercase().find(&self.plan.folder)?; if !writes { return None }
                format!("{} {}", if stop == Stop::Folder { "folder" } else { "file" }, &path[part..])
            }
            Stop::Cell { at, size, .. } => { let mut b = [0; 8]; process::read(&self.game, *at, &mut b[..*size as usize]); format!("cell {slot} now {}", u64::from_le_bytes(b)) }
            Stop::Entry { at } => format!("entry {}", unwind::place(&self.modules, *at)),
        };
        self.counts[slot] += 1; let nth = self.counts[slot];
        let frames = self.stack(c, 64);
        let key = (slot, frames.iter().map(|f| f.at).collect::<Vec<_>>());
        let e = self.seen.entry(key).or_insert((0, ms, ms)); e.0 += 1; e.2 = ms; let again = e.0 > 1 && matches!(stop, Stop::Cell { .. });
        if !again {
            // the first arguments, with the class table of an object where one is pointed at
            let table = |v: u64| process::read_u64(&self.game, v).filter(|t| unwind::module_of(&self.modules, *t) == 0).map_or(String::new(), |t| format!("[{}]", unwind::place(&self.modules, t)));
            let args = if matches!(stop, Stop::Entry { .. }) { format!(" args {:x}{} {:x}{} {:x} {:x}", c.Rcx, table(c.Rcx), c.Rdx, table(c.Rdx), c.R8, c.R9) } else { String::new() };
            let line = format!("{ms} ms thread {thread} #{nth} {what}{args} | {}", frames.iter().map(|f| self.shown(f)).collect::<Vec<_>>().join(" < "));
            let _ = writeln!(self.log, "{line}"); let _ = self.log.flush();
            if self.quiet[slot] < 40 { self.quiet[slot] += 1; println!("{}", line.chars().take(400).collect::<String>()) }
        }
        let base = self.modules[0].base;
        let due = self.plan.take.iter().enumerate().position(|(i, t)| !self.done[i] && t.register == slot && nth >= t.nth && t.through.is_none_or(|f| frames.iter().any(|x| x.function == base + f)))?;
        self.done[due] = true; Some(what)
    }

    /// Copies the memory and every thread's registers. The game stands still in the meantime.
    fn take(&mut self, why: &str, hit: u32) -> Result<(), String> {
        let t0 = Instant::now();
        let mut threads = vec![];
        for (id, k) in &self.threads {
            // the hit thread first, then the rest in the order Windows gave
            let Some(c) = context(k.handle, CONTEXT_ALL_AMD64) else { continue };
            let mut start = 0u64;
            // SAFETY: class 9 writes one address.
            unsafe { NtQueryInformationThread(k.handle, 9, (&raw mut start).cast(), 8, null_mut()) };
            let mut t = Thread { id: *id, teb: k.teb, start: unwind::place(&self.modules, start), gpr: registers(&c.0), rip: c.0.Rip, flags: u64::from(c.0.EFlags), stack: self.stack(&c.0, 96).iter().map(|f| (self.shown(f), f.function, f.rsp)).collect(), ..Thread::default() };
            // SAFETY: the union holds the FXSAVE area, whose XMM registers are 16 aligned bytes each.
            unsafe { for i in 0..16 { let x = c.0.Anonymous.FltSave.XmmRegisters[i]; t.xmm[i] = u128::from(x.Low) | u128::from(x.High as u64) << 64 } }
            threads.push(t);
        }
        threads.sort_by_key(|t| (t.id != hit, t.id));
        let (copy, shared) = if self.plan.hold { (format!("pid:{}", self.plan.pid), None) } else {
            let s = process::share(self.plan.pid)?;
            // SAFETY: the handle is open and may be asked for its process.
            (format!("pid:{}", unsafe { GetProcessId(s.memory.0) }), Some(s))
        };
        let m = Moment { copy, why: why.into(), hit, base: self.modules[0].base, modules: self.modules.iter().map(|m| (m.base, m.name.clone())).collect(), threads };
        self.taken += 1;
        let path = self.plan.out.join(format!("moment-{}.json", self.taken));
        m.save(&path).map_err(|e| e.to_string())?;
        println!("took {} ({}, {} threads) in {:?}: {why}", path.display(), m.copy, m.threads.len(), t0.elapsed());
        #[cfg(feature = "free-games")]
        if let Some(base) = std::env::var_os("COPY_TO_FILE") { crate::catch::to_file(self, &m, &format!("{}-{}", Path::new(&base).display(), self.taken)) }
        self.held.push(Held { shared });
        if self.plan.hold { println!("the game stands still until {} exists", self.plan.out.join("release").display()); wait_for(&self.plan.out.join("release")) }
        Ok(())
    }
    fn disarm(&mut self) { self.slots.clear(); for k in self.threads.values() { arm(k.handle, &[]); } }
}

pub fn wait_for(file: &Path) { while !file.exists() && !ENOUGH.load(Ordering::SeqCst) { std::thread::sleep(Duration::from_millis(200)) } }

/// Watches as planned. What was copied stays until the result is dropped.
pub fn watch(plan: &Plan) -> Result<Vec<Held>, Refusal> {
    // SAFETY: no pointers; checked by `owned`.
    let game = process::owned(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, plan.pid) }, "opening the game")?;
    let list = process::modules(plan.pid)?;
    let verdict = process::gate(&game, &list)?;
    if !verdict.is_armed() { return Err(Refusal::Gate(Box::new(verdict))) }
    process::refuse_protected(&list[0].path)?;
    let modules: Vec<Module> = list.iter().filter_map(|m| Module::load(m.base, &m.name, &|a, b| process::read(&game, a, b))).collect();
    let mut slots = vec![];
    for s in &plan.stops {
        slots.push(match s {
            Stop::Folder => (windows_function(&modules, "CreateDirectoryW").ok_or("CreateDirectoryW was not found".to_string())?, 0),
            Stop::File => (windows_function(&modules, "CreateFileW").ok_or("CreateFileW was not found".to_string())?, 0),
            Stop::Cell { at, size, writes_only } => (*at, u64::from(if *writes_only { 1u8 } else { 3 }) | match size { 1 => 0, 2 => 1 << 2, 4 => 3 << 2, _ => 2 << 2 }),
            Stop::Entry { at } => (*at, 0),
        });
    }
    std::fs::create_dir_all(&plan.out).map_err(|e| e.to_string())?;
    let log = std::io::BufWriter::new(std::fs::File::create(plan.out.join("stops.txt")).map_err(|e| e.to_string())?);
    // SAFETY: a plain function; the debugger's own process only.
    unsafe { SetConsoleCtrlHandler(Some(on_break), 1) };
    // SAFETY: only a number is handed over.
    if unsafe { DebugActiveProcess(plan.pid) } == 0 { return Err(process::last_error("attaching to the game").into()) }
    // SAFETY: as above. The game lives on when this tool ends.
    unsafe { DebugSetProcessKillOnExit(0) };
    let mut w = Watch { plan, game, modules, slots, threads: HashMap::new(), since: Instant::now(), log, seen: BTreeMap::new(), counts: [0; 4], taken: 0, done: vec![false; plan.take.len()], held: vec![], quiet: [0; 4] };
    let (mut end, mut failed, mut gone, mut ready) = (None::<Instant>, None, false, false);
    loop {
        // once enough is seen: take the stops out, let the last ones that were on their way arrive, and leave
        if end.is_none() && (ENOUGH.load(Ordering::SeqCst) || w.since.elapsed().as_secs() >= plan.seconds || plan.out.join("stop").exists() || failed.is_some() || plan.once && w.taken >= plan.take.len().max(1)) {
            for k in w.threads.values() { unsafe { SuspendThread(k.handle) }; }
            w.disarm();
            for k in w.threads.values() { unsafe { ResumeThread(k.handle) }; }
            end = Some(Instant::now());
        }
        if end.is_some_and(|e| e.elapsed().as_millis() > 400) { break }
        // SAFETY: a zeroed event is valid and is filled by the call.
        let mut e: DEBUG_EVENT = unsafe { zeroed() };
        if unsafe { WaitForDebugEvent(&mut e, 50) } == 0 { continue }
        let mut answer = DBG_CONTINUE;
        // SAFETY: the event code says which part of the union is filled.
        unsafe {
            match e.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => { let i = e.u.CreateProcessInfo; if !i.hFile.is_null() { CloseHandle(i.hFile); } if e.dwProcessId == plan.pid { arm(i.hThread, &w.slots); w.threads.insert(e.dwThreadId, Known { handle: i.hThread, teb: i.lpThreadLocalBase as u64 }); } }
                CREATE_THREAD_DEBUG_EVENT => { let i = e.u.CreateThread; if !arm(i.hThread, &w.slots) { println!("thread {} could not be watched", e.dwThreadId) } w.threads.insert(e.dwThreadId, Known { handle: i.hThread, teb: i.lpThreadLocalBase as u64 }); }
                EXIT_THREAD_DEBUG_EVENT => { w.threads.remove(&e.dwThreadId); }
                EXIT_PROCESS_DEBUG_EVENT => { if e.dwProcessId == plan.pid { gone = true } }
                LOAD_DLL_DEBUG_EVENT => { let i = e.u.LoadDll; if !i.hFile.is_null() { CloseHandle(i.hFile); } if ready { if let Ok(l) = process::modules(plan.pid) { for m in l { if !w.modules.iter().any(|x| x.base == m.base) { if let Some(m) = Module::load(m.base, &m.name, &|a, b| process::read(&w.game, a, b)) { w.modules.push(m) } } } } } }
                EXCEPTION_DEBUG_EVENT => {
                    let code = e.u.Exception.ExceptionRecord.ExceptionCode as u32;
                    let handle = w.threads.get(&e.dwThreadId).map(|k| k.handle);
                    if code == 0x8000_0003 && !ready { ready = true; println!("watching {} threads", w.threads.len()); }
                    else if let (0x8000_0004, Some(handle)) = (code, handle) {
                        let c = context(handle, CONTEXT_ALL_AMD64);
                        match c { Some(mut c) if c.0.Dr6 & 15 != 0 => {
                            let which = c.0.Dr6 & 15; let mut why = None;
                            for i in 0..w.slots.len() { if which >> i & 1 != 0 { why = why.or(w.stopped(i, e.dwThreadId, &c.0)) } }
                            // go on past an execution stop
                            c.0.Dr6 = 0; c.0.EFlags |= 0x10000; c.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64 | 0x10_0001; SetThreadContext(handle, &c.0);
                            if let (Some(why), None) = (why, &end) { { if let Err(e) = w.take(&why, e.dwThreadId) { println!("no copy: {e}"); failed = Some(e) } } }
                            // a cell that is used all the time slows the game down
                            for i in 0..w.slots.len() { if w.counts[i] > 60_000 && w.slots[i].0 != 0 { println!("stop {i} came 60,000 times and is taken out"); w.slots[i].0 = 0; for k in w.threads.values() { arm(k.handle, &w.slots); } } }
                        } _ => if end.is_none() { answer = DBG_EXCEPTION_NOT_HANDLED } }
                    } else if code != 0x4001_0006 && code != 0x4001_000A { answer = DBG_EXCEPTION_NOT_HANDLED }
                }
                _ => {}
            }
            ContinueDebugEvent(e.dwProcessId, e.dwThreadId, answer);
        }
        if gone { break }
    }
    // SAFETY: only a number.
    if !gone { unsafe { DebugActiveProcessStop(plan.pid) }; }
    let mut all: Vec<_> = w.seen.iter().collect(); all.sort_by_key(|x| x.1 .1);
    for ((slot, stack), (n, first, last)) in all { let _ = writeln!(w.log, "SUM stop {slot} x{n} from {first} to {last} ms | {}", stack.iter().map(|a| unwind::place(&w.modules, *a)).collect::<Vec<_>>().join(" < ")); }
    let _ = w.log.flush();
    println!("stops per register {:?}, moments {}{}", w.counts, w.taken, if gone { ", the game ended" } else { "" });
    let held = std::mem::take(&mut w.held);
    match failed { Some(f) if held.is_empty() => Err(f.into()), _ => Ok(held) }
}

/// Cells of the game's own memory that hold `value`, and, when asked, stand `offset` bytes into an object with this class table.
pub fn find(pid: u32, value: u64, size: usize, class: Option<(u64, u64)>) -> Result<Vec<u64>, String> {
    // SAFETY: no pointers; checked by `owned`.
    let game = process::owned(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) }, "opening the game")?;
    let base = process::modules(pid)?[0].base; let want = &value.to_le_bytes()[..size]; let mut out = vec![];
    for r in process::regions(&game).iter().filter(|r| r.writable && r.private) {
        let mut at = r.start; let end = r.start + r.len; let mut block = vec![0; 1 << 22];
        while at < end {
            let n = (end - at).min(1 << 22) as usize;
            if process::read(&game, at, &mut block[..n]) { for i in (0..n + 1 - size).step_by(size) { if &block[i..i + size] == want { let a = at + i as u64; if class.is_none_or(|(table, offset)| process::read_u64(&game, a - offset) == Some(base + table)) { out.push(a) } } } }
            at += n as u64;
        }
    }
    Ok(out)
}

/// Every object with this class table, and the 4-byte number `offset` bytes into it; the largest number first.
pub fn objects(pid: u32, table: u64, offset: u64) -> Result<Vec<(u64, u32)>, String> {
    // SAFETY: no pointers; checked by `owned`.
    let game = process::owned(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) }, "opening the game")?;
    let want = (process::modules(pid)?[0].base + table).to_le_bytes(); let mut out = vec![]; let mut block = vec![0; 1 << 22];
    for r in process::regions(&game).iter().filter(|r| r.writable && r.private) {
        let mut at = r.start; let end = r.start + r.len;
        while at < end {
            let n = (end - at).min(1 << 22) as usize;
            if process::read(&game, at, &mut block[..n]) { for (i, w) in block[..n].chunks_exact(8).enumerate() { if w == want { let a = at + i as u64 * 8 + offset; let mut b = [0; 4]; if process::read(&game, a, &mut b) { out.push((a, u32::from_le_bytes(b))) } } } }
            at += n as u64;
        }
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.1)); Ok(out)
}

/// The base of the program, for addresses given as offsets.
pub fn base(pid: u32) -> Result<u64, String> { Ok(process::modules(pid)?[0].base) }

#[cfg(feature = "free-games")]
fn to_file(w: &Watch<'_>, m: &Moment, path: &str) {
    let mut f = std::io::BufWriter::new(std::fs::File::create(path).unwrap()); let mut t = String::new(); let mut off = 0u64;
    for r in process::regions(&w.game) {
        let mut b = vec![0; r.len as usize];
        if !process::read(&w.game, r.start, &mut b) { for (i, p) in b.chunks_mut(4096).enumerate() { process::read(&w.game, r.start + i as u64 * 4096, p); } }
        let i = unwind::module_of(&w.modules, r.start); let name = if i == unwind::NO_MODULE { if r.private { "" } else { "mapped" } } else { &w.modules[i].name };
        t.push_str(&format!("R {:x} {:x} {off:x} {} {name}\n", r.start, r.len, u8::from(r.writable) | u8::from(r.executable) << 1));
        f.write_all(&b).unwrap(); off += r.len;
    }
    let _ = m; std::fs::write(format!("{path}.txt"), t).unwrap();
}
