//! The sampling thread (Windows only).

#![allow(unsafe_code)] // Thread suspension, context capture and stack unwinding are FFI.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use sledgehammer_scan::PeImage;
use sledgehammer_trace::TraceWriter;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetThreadContext, RtlLookupFunctionEntry, CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_INTEGER_AMD64,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};
use windows_sys::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetCurrentThreadId, GetThreadId, GetThreadPriority,
    ResumeThread, SetThreadPriority, SuspendThread, THREAD_GET_CONTEXT, THREAD_PRIORITY_HIGHEST,
    THREAD_QUERY_INFORMATION, THREAD_SET_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;

use crate::unwind_bounds::step;
use crate::{rebase, Aggregator, KeyTracker};

/// Extra zeroed bytes after the stack copy, so an unwind step that reads a little past
/// the copied part reads zeros, not someone else's memory.
const SLACK: usize = 4096;
/// How often the thread list is refreshed.
const THREAD_REFRESH: Duration = Duration::from_secs(2);
/// How often keys are polled.
const KEY_POLL: Duration = Duration::from_millis(10);

/// What to record and where.
#[derive(Debug, Clone)]
pub struct RecorderConfig {
    /// The trace file to write.
    pub out: PathBuf,
    /// The game EXE on disk, hashed into the trace header so traces match their build.
    pub exe: PathBuf,
    /// Window length in milliseconds.
    pub window_ms: u32,
    /// Pause between sampling passes over all threads. Windows sleeps at least one
    /// timer tick (often 15.6 ms) unless the game raised the timer resolution.
    pub interval: Duration,
    /// Bytes of each stack copied per sample.
    pub stack_copy: usize,
    /// Most frames walked per sample.
    pub max_depth: usize,
    /// Stop after this long; `None` records until [`Recorder::stop`] or process exit.
    pub duration: Option<Duration>,
    /// A key that writes a `marker` event when pressed (default Pause, `0x13`).
    pub marker_key: Option<u32>,
    /// Optional precomputed lowercase 64-hex-digit EXE SHA-256; skips re-hashing
    /// the EXE on thread startup when valid.
    pub exe_sha256: Option<String>,
}

impl RecorderConfig {
    /// Defaults: 100 ms windows, a pass every 5 ms, 32 KiB of stack, 64 frames, Pause
    /// as the marker key, no time limit.
    #[must_use]
    pub fn new(out: PathBuf, exe: PathBuf) -> Self {
        Self {
            out,
            exe,
            window_ms: 100,
            interval: Duration::from_millis(5),
            stack_copy: 32 * 1024,
            max_depth: 64,
            duration: None,
            marker_key: Some(0x13),
            exe_sha256: None,
        }
    }
}

/// Counters, readable while recording.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecorderStats {
    /// Thread samples taken.
    pub samples: u64,
    /// Samples with at least one game function on the stack.
    pub game_samples: u64,
    /// Windows written.
    pub windows: u64,
    /// Threads sampled in the last pass.
    pub threads: u64,
    /// Input changes written.
    pub inputs: u64,
}

#[derive(Default)]
struct Counters {
    samples: AtomicU64,
    game_samples: AtomicU64,
    windows: AtomicU64,
    threads: AtomicU64,
    inputs: AtomicU64,
}

impl Counters {
    fn snapshot(&self) -> RecorderStats {
        RecorderStats {
            samples: self.samples.load(Ordering::Relaxed),
            game_samples: self.game_samples.load(Ordering::Relaxed),
            windows: self.windows.load(Ordering::Relaxed),
            threads: self.threads.load(Ordering::Relaxed),
            inputs: self.inputs.load(Ordering::Relaxed),
        }
    }
}

/// Events other threads (the play-script player, the framework) want in the trace.
/// Written with the time they reach the recorder thread (within one pass).
#[derive(Debug, Clone, Default)]
pub struct EventSink(Arc<Mutex<Vec<(String, String)>>>);

impl EventSink {
    /// Queues an event.
    pub fn push(&self, kind: &str, detail: &str) {
        if let Ok(mut q) = self.0.lock() {
            if q.len() < 10_000 {
                q.push((kind.to_owned(), detail.to_owned()));
            }
        }
    }

    pub(crate) fn drain(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .map(|mut q| std::mem::take(&mut *q))
            .unwrap_or_default()
    }
}

type StartedSignalState = Arc<(Mutex<Option<Option<Instant>>>, Condvar)>;

struct StartSignal(StartedSignalState);

impl StartSignal {
    fn set(&self, started: Instant) {
        if let Ok(mut state) = self.0 .0.lock() {
            *state = Some(Some(started));
            self.0 .1.notify_all();
        }
    }
}

impl Drop for StartSignal {
    fn drop(&mut self) {
        if let Ok(mut state) = self.0 .0.lock() {
            if state.is_none() {
                *state = Some(None);
                self.0 .1.notify_all();
            }
        }
    }
}

fn wait_on_started(started: &StartedSignalState, timeout: Duration) -> Option<Instant> {
    let (lock, cvar) = &**started;
    let Ok(mut state) = lock.lock() else {
        return None;
    };
    let deadline = Instant::now() + timeout;
    while state.is_none() {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if remaining.is_zero() {
            break;
        }
        let Ok((next, wait)) = cvar.wait_timeout(state, remaining) else {
            return None;
        };
        state = next;
        if wait.timed_out() && state.is_none() {
            break;
        }
    }
    state.flatten()
}

/// A running recorder.
pub struct Recorder {
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    events: EventSink,
    started: StartedSignalState,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Recorder {
    /// Starts recording on a new thread.
    ///
    /// # Errors
    /// The thread could not be started. Errors after that (the file, the EXE) end the
    /// recording and are returned by [`Recorder::stop`].
    pub fn start(config: RecorderConfig) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::default());
        let events = EventSink::default();
        let started = Arc::new((Mutex::new(None), Condvar::new()));
        let (s, c, e, st) = (
            Arc::clone(&stop),
            Arc::clone(&counters),
            events.clone(),
            Arc::clone(&started),
        );
        let thread = std::thread::Builder::new()
            .name("sledgehammer-recorder".into())
            .spawn(move || {
                let signal = StartSignal(st);
                run(&config, &s, &c, &e, &signal)
            })?;
        Ok(Self {
            stop,
            counters,
            events,
            started,
            thread: Some(thread),
        })
    }

    /// Waits up to `timeout` for the trace clock origin (`t = 0`) to be established.
    ///
    /// Returns `Some(instant)` right when recording begins, or `None` if `timeout`
    /// elapses or recorder initialization fails before starting the trace.
    #[must_use]
    pub fn wait_started(&self, timeout: Duration) -> Option<Instant> {
        wait_on_started(&self.started, timeout)
    }

    /// Where other threads queue events for the trace.
    #[must_use]
    pub fn events(&self) -> EventSink {
        self.events.clone()
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> RecorderStats {
        self.counters.snapshot()
    }

    /// `true` until the time limit passed, [`Recorder::stop`] was called, or it failed.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }

    /// Requests the final window without waiting for the worker.
    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
    }

    /// Stops, writes the last window and closes the file.
    ///
    /// # Errors
    /// What ended the recording, if it failed.
    pub fn stop(mut self) -> io::Result<RecorderStats> {
        self.stop.store(true, Ordering::Release);
        let result = match self.thread.take().map(JoinHandle::join) {
            Some(Ok(r)) => r,
            Some(Err(_)) => Err(io::Error::other("the recorder thread panicked")),
            None => Ok(()),
        };
        result.map(|()| self.counters.snapshot())
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// The game module: where it is mapped and its exception directory.
pub(crate) struct Module {
    pub(crate) base: u64,
    pub(crate) size: u64,
    image: PeImage<'static>,
}

impl Module {
    pub(crate) fn current() -> io::Result<Self> {
        // SAFETY: A null name returns the EXE's own module handle, which stays mapped for
        // the life of the process.
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
        if base == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: The headers of a loaded module are mapped and readable: e_lfanew at
        // 0x3C, SizeOfImage at offset 0x50 of the NT headers (PE32+).
        let size = unsafe {
            let nt = base + u64::from((base as *const u8).add(0x3C).cast::<u32>().read_unaligned());
            u64::from((nt as *const u8).add(0x50).cast::<u32>().read_unaligned())
        };
        // SAFETY: The module is mapped for `size` bytes for the life of the process.
        // `PeImage` only reads the headers, the exception directory and unwind info.
        let bytes: &'static [u8] = unsafe {
            std::slice::from_raw_parts(base as *const u8, usize::try_from(size).unwrap_or(0))
        };
        let image =
            PeImage::from_mapped(bytes, base).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(Self { base, size, image })
    }

    /// `len` bytes of the mapped module at `rva`.
    pub(crate) fn bytes(&self, rva: u32, len: usize) -> Option<&[u8]> {
        self.image.read(sledgehammer_scan::Rva(rva), len)
    }

    pub(crate) fn function_of(&self, pc: u64) -> Option<u32> {
        if pc < self.base || pc - self.base >= self.size {
            return None;
        }
        let rva = u32::try_from(pc - self.base).ok()?;
        self.image.function_start(rva).map(|r| r.0)
    }
}

/// `CONTEXT` must be 16-byte aligned for `GetThreadContext`.
#[repr(C, align(16))]
pub(crate) struct AlignedContext(pub(crate) CONTEXT);

struct Sampler<'a> {
    module: &'a Module,
    max_depth: usize,
    /// u128 for 16-byte alignment; `stack_copy + SLACK` bytes.
    stack: Vec<u128>,
    stack_copy: usize,
    frames: Vec<u32>,
}

impl Sampler<'_> {
    /// Takes one sample of `thread`. Returns the game functions on its stack, innermost
    /// first (possibly none), or `None` if the thread could not be sampled.
    fn sample(&mut self, thread: HANDLE) -> Option<&[u32]> {
        let mut ctx = AlignedContext(CONTEXT::default());
        ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
        let copy = self.stack.as_mut_ptr().cast::<u8>();

        // While the thread is stopped: registers, one VirtualQuery, one copy into a
        // buffer allocated beforehand. Nothing here takes a user-mode lock or allocates.
        // A thread stops only once it gets a core, and GetThreadContext waits for that: on
        // a busy PC one pass over the threads took longer than a window. So it is first in
        // line until it has stopped. Best effort: without the access it waits its turn.
        // SAFETY: `thread` was opened with THREAD_QUERY_INFORMATION.
        let priority = unsafe { GetThreadPriority(thread) };
        // SAFETY: Only a priority changes; put back below, before the thread runs on.
        let raised = priority < THREAD_PRIORITY_HIGHEST
            && unsafe { SetThreadPriority(thread, THREAD_PRIORITY_HIGHEST) } != 0;
        let restore = || {
            if raised {
                // SAFETY: As above.
                unsafe { SetThreadPriority(thread, priority) };
            }
        };
        // SAFETY: `thread` was opened with THREAD_SUSPEND_RESUME.
        if unsafe { SuspendThread(thread) } == u32::MAX {
            restore();
            return None;
        }
        let mut len = 0u64;
        // SAFETY: `ctx` is aligned and its flags are set; `thread` has THREAD_GET_CONTEXT.
        let ok = unsafe { GetThreadContext(thread, &raw mut ctx.0) } != 0;
        restore();
        if ok {
            let rsp = ctx.0.Rsp;
            // SAFETY: A plain C struct; all zeros is a valid value.
            let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: VirtualQuery only reads the address space map.
            let got = unsafe {
                VirtualQuery(
                    rsp as *const _,
                    &raw mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got != 0 {
                let end = mbi.BaseAddress as u64 + mbi.RegionSize as u64;
                len = end.saturating_sub(rsp).min(self.stack_copy as u64);
                // SAFETY: the preallocated stack has room for stack_copy bytes.
                let buf = unsafe { std::slice::from_raw_parts_mut(copy, len as usize) };
                if !crate::live::guarded_read(rsp, buf) {
                    // Fall through to ResumeThread even on a partial read.
                    len = 0;
                }
            }
        }
        // SAFETY: Balances the SuspendThread above.
        unsafe { ResumeThread(thread) };
        if !ok || len < 8 {
            return None;
        }

        // The thread runs again; walk the copy.
        self.frames.clear();
        let orig = ctx.0.Rsp;
        let copy_lo = copy as u64;
        let module = self.module;
        let max_depth = self.max_depth;
        let frames = &mut self.frames;
        let walk = || {
            let c = &mut ctx.0;
            let relocate = |c: &mut CONTEXT| {
                for r in [
                    &mut c.Rsp, &mut c.Rbp, &mut c.Rbx, &mut c.Rsi, &mut c.Rdi, &mut c.R12,
                    &mut c.R13, &mut c.R14, &mut c.R15,
                ] {
                    *r = rebase(*r, orig, len, copy_lo);
                }
            };
            relocate(c);
            let in_copy = |sp: u64| sp >= copy_lo && sp + 8 <= copy_lo + len;
            for depth in 0..max_depth {
                let pc = c.Rip;
                // A return address points after the call; look up the call itself.
                let at = if depth == 0 { pc } else { pc.wrapping_sub(1) };
                if let Some(f) = module.function_of(at) {
                    frames.push(f);
                }
                let mut image_base = 0u64;
                // SAFETY: A lookup in the loaded modules' exception tables; no thread is
                // stopped now, so its locks cannot be held by a suspended thread.
                let entry = unsafe {
                    RtlLookupFunctionEntry(at, &raw mut image_base, std::ptr::null_mut())
                };
                if entry.is_null() {
                    // Leaf function: the return address is on top of the stack.
                    if !in_copy(c.Rsp) {
                        break;
                    }
                    // SAFETY: In the copied range, checked above.
                    c.Rip = unsafe { (c.Rsp as *const u64).read_unaligned() };
                    c.Rsp += 8;
                } else {
                    // SAFETY: `entry` is what the lookup returned for this frame, and the
                    // copy with its slack is ours.
                    let stepped = unsafe {
                        step(image_base, entry, c, copy_lo, copy_lo + len + SLACK as u64)
                    };
                    if !stepped {
                        break;
                    }
                    relocate(c);
                }
                if c.Rip == 0 || !in_copy(c.Rsp) {
                    break;
                }
            }
            0
        };
        let status = sledgehammer_seh::guarded(c"sledgehammer_recorder", c"unwind", -1, walk);
        if status != 0 && self.frames.is_empty() {
            return None;
        }
        Some(&self.frames)
    }
}

#[link(name = "ntdll")]
extern "system" {
    /// The thread of `process` after `thread` (null for the first), as a new handle.
    fn NtGetNextThread(
        process: HANDLE,
        thread: HANDLE,
        access: u32,
        attributes: u32,
        flags: u32,
        next: *mut HANDLE,
    ) -> i32;
}

/// `NtGetNextThread` found no further thread.
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;

/// Thread handles of the process, refreshed now and then.
struct Threads {
    open: Vec<HANDLE>,
    me: u32,
}

impl Threads {
    /// Lists this process's threads again. A listing that fails part way keeps the old one.
    ///
    /// Not a Toolhelp snapshot: that lists every thread of the system, which took over
    /// 70 ms on a busy PC. Added to a pass it skipped a whole trace window every refresh.
    fn refresh(&mut self) {
        // SAFETY: A pseudo handle; no preconditions.
        let process = unsafe { GetCurrentProcess() };
        let mut found = Vec::with_capacity(self.open.len() + 8);
        let mut mine: HANDLE = std::ptr::null_mut();
        let mut at: HANDLE = std::ptr::null_mut();
        let status = loop {
            let mut next: HANDLE = std::ptr::null_mut();
            // SAFETY: `at` is null or a thread handle from this call that is still open;
            // `next` is writable.
            let status = unsafe {
                NtGetNextThread(
                    process,
                    at,
                    THREAD_SUSPEND_RESUME
                        | THREAD_GET_CONTEXT
                        | THREAD_QUERY_INFORMATION
                        | THREAD_SET_LIMITED_INFORMATION,
                    0,
                    0,
                    &raw mut next,
                )
            };
            if status < 0 || next.is_null() {
                break status;
            }
            at = next;
            // SAFETY: `next` was opened with THREAD_QUERY_INFORMATION.
            if unsafe { GetThreadId(next) } == self.me {
                mine = next;
            } else {
                found.push(next);
            }
        };
        if !mine.is_null() {
            // SAFETY: A handle opened above, no longer needed to continue the listing.
            unsafe { CloseHandle(mine) };
        }
        let drop_these = if status == STATUS_NO_MORE_ENTRIES {
            std::mem::replace(&mut self.open, found)
        } else {
            found
        };
        for h in drop_these {
            // SAFETY: Handles we opened.
            unsafe { CloseHandle(h) };
        }
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        for h in &self.open {
            // SAFETY: Handles we opened.
            unsafe { CloseHandle(*h) };
        }
    }
}

/// `true` when the window in front is the game's: one of this process's, and not its
/// console.
pub(crate) fn game_has_focus() -> bool {
    crate::capture::game_in_front()
}

/// `true` while `vk` is down.
pub(crate) fn key_down(vk: u32) -> bool {
    // SAFETY: No preconditions.
    (unsafe { GetAsyncKeyState(vk as i32) } as u16 & 0x8000) != 0
}

pub(crate) fn sha256_file(path: &std::path::Path) -> io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = std::io::Read::read(&mut f, &mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn run(
    cfg: &RecorderConfig,
    stop: &AtomicBool,
    counters: &Counters,
    events: &EventSink,
    start_signal: &StartSignal,
) -> io::Result<()> {
    let module = Module::current()?;
    // At normal priority a busy PC (a build next to the game) leaves this thread waiting
    // for whole windows, and one missing window voids the trial around it. It sleeps
    // between passes, so it cannot starve the game. Best effort: recording goes on without.
    // SAFETY: The pseudo handle of this thread; no preconditions.
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    }
    let sha = match cfg
        .exe_sha256
        .as_deref()
        .map(str::to_ascii_lowercase)
        .filter(|s| sledgehammer_scan::is_valid_sha256(s))
    {
        Some(s) => s,
        None => sha256_file(&cfg.exe)?,
    };
    if let Some(dir) = cfg.out.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut out = TraceWriter::new(BufWriter::new(File::create(&cfg.out)?), cfg.window_ms, &sha)?;
    let started = Instant::now();
    start_signal.set(started);
    let (mut qpc_now, mut qpc_freq) = (0i64, 0i64);
    // SAFETY: Stack-allocated i64 pointers are valid and non-null.
    let qpc_ok = unsafe {
        QueryPerformanceCounter(&mut qpc_now) != 0 && QueryPerformanceFrequency(&mut qpc_freq) != 0
    };
    out.event(
        0,
        "record",
        &format!(
            "window {} ms, pass every {} ms, {} KiB of stack, {} frames",
            cfg.window_ms,
            cfg.interval.as_millis(),
            cfg.stack_copy / 1024,
            cfg.max_depth
        ),
    )?;
    if qpc_ok && qpc_now > 0 && qpc_freq > 0 {
        out.qpc_anchor(0, qpc_now as u64, qpc_freq as u64)?;
    }

    let words = (cfg.stack_copy + SLACK).div_ceil(16);
    let mut sampler = Sampler {
        module: &module,
        max_depth: cfg.max_depth.max(1),
        stack: vec![0u128; words],
        stack_copy: cfg.stack_copy,
        frames: Vec::with_capacity(cfg.max_depth.max(1)),
    };
    let mut threads = Threads {
        open: Vec::new(),
        // SAFETY: No preconditions.
        me: unsafe { GetCurrentThreadId() },
    };
    let mut agg = Aggregator::new(cfg.window_ms);
    let mut keys = KeyTracker::default();
    let mut focused = false;
    let mut markers = 0u64;
    let mut last_refresh: Option<Instant> = None;
    let mut last_keys = Instant::now();
    let mut handles: Vec<HANDLE> = Vec::new();

    while !stop.load(Ordering::Acquire) && cfg.duration.is_none_or(|d| started.elapsed() < d) {
        if last_refresh.is_none_or(|t| t.elapsed() >= THREAD_REFRESH) {
            threads.refresh();
            handles.clear();
            handles.extend_from_slice(&threads.open);
            counters
                .threads
                .store(handles.len() as u64, Ordering::Relaxed);
            last_refresh = Some(Instant::now());
        }
        for &h in &handles {
            if stop.load(Ordering::Acquire) {
                break;
            }
            if let Some(frames) = sampler.sample(h) {
                counters.samples.fetch_add(1, Ordering::Relaxed);
                if !frames.is_empty() {
                    counters.game_samples.fetch_add(1, Ordering::Relaxed);
                    agg.add_stack(frames);
                }
            }
        }

        if last_keys.elapsed() >= KEY_POLL {
            last_keys = Instant::now();
            let now = ms(started);
            let has_focus = game_has_focus();
            if has_focus != focused {
                focused = has_focus;
                out.event(now, "focus", if focused { "gained" } else { "lost" })?;
                if !focused {
                    for (k, d) in keys.release_all() {
                        out.input(now, k, d)?;
                    }
                }
            }
            if focused {
                for (k, d) in keys.poll(key_down) {
                    out.input(now, k, d)?;
                    counters.inputs.fetch_add(1, Ordering::Relaxed);
                    if d && Some(k) == cfg.marker_key {
                        markers += 1;
                        out.event(now, "marker", &markers.to_string())?;
                    }
                }
            }
        }

        for (kind, detail) in events.drain() {
            out.event(ms(started), &kind, &detail)?;
        }

        let before = agg.windows_written();
        agg.roll(ms(started), &mut out)?;
        if agg.windows_written() != before {
            counters
                .windows
                .store(agg.windows_written(), Ordering::Relaxed);
            // Once a window: a crash loses at most the window in progress.
            out.flush()?;
        }
        std::thread::sleep(cfg.interval);
    }
    agg.flush(&mut out)?;
    for (kind, detail) in events.drain() {
        out.event(ms(started), &kind, &detail)?;
    }
    out.event(ms(started), "record_end", "")?;
    let mut w = out.finish()?;
    w.flush()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use windows_sys::Win32::System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, RemoveVectoredExceptionHandler, EXCEPTION_CONTINUE_SEARCH,
        EXCEPTION_POINTERS,
    };
    #[cfg(target_env = "msvc")]
    use windows_sys::Win32::System::Diagnostics::Debug::{
        RtlCaptureContext, RtlCaptureStackBackTrace,
    };
    #[cfg(target_env = "msvc")]
    use windows_sys::Win32::System::Threading::GetCurrentThreadStackLimits;

    use super::*;

    #[test]
    fn samples_a_live_thread() {
        use std::os::windows::io::AsRawHandle;
        let module = Module::current().unwrap();
        let stack_copy = 32 * 1024;
        let mut sampler = Sampler {
            module: &module,
            max_depth: 16,
            stack: vec![0; (stack_copy + SLACK).div_ceil(16)],
            stack_copy,
            frames: Vec::with_capacity(16),
        };
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            tx.send(()).unwrap();
            std::thread::park();
        });
        rx.recv().unwrap();
        let sampled = sampler.sample(worker.as_raw_handle()).is_some();
        worker.thread().unpark();
        worker.join().unwrap();
        assert!(sampled);
    }

    /// The crash of 2026-12-21: a sampled context whose registers were not addresses.
    #[test]
    fn a_bad_stack_pointer_ends_the_unwind_instead_of_the_process() {
        let pc = samples_a_live_thread as fn() as usize as u64 + 1;
        let mut image_base = 0u64;
        // SAFETY: A lookup in the loaded modules' exception tables.
        let entry =
            unsafe { RtlLookupFunctionEntry(pc, &raw mut image_base, std::ptr::null_mut()) };
        assert!(!entry.is_null());
        let mut ctx = AlignedContext(CONTEXT::default());
        ctx.0.Rip = pc;
        ctx.0.Rsp = 0x50;
        // SAFETY: `entry` is for `pc` in `image_base`; the context is ours and aligned.
        let stepped = unsafe {
            sledgehammer_seh::try_virtual_unwind(
                image_base,
                pc,
                entry.cast(),
                (&raw mut ctx.0).cast(),
            )
        };
        assert!(!stepped);
    }

    /// The thread whose faults [`count_fault`] counts, and how many it saw.
    static FAULT_THREAD: AtomicU32 = AtomicU32::new(0);
    static FAULTS: AtomicU32 = AtomicU32::new(0);

    unsafe extern "system" fn count_fault(_: *mut EXCEPTION_POINTERS) -> i32 {
        // SAFETY: No preconditions.
        if unsafe { GetCurrentThreadId() } == FAULT_THREAD.load(Ordering::Acquire) {
            FAULTS.fetch_add(1, Ordering::AcqRel);
        }
        EXCEPTION_CONTINUE_SEARCH
    }

    /// The crash of 2026-12-25: a game's vectored handler sees a fault before the guard
    /// around the unwinder does, so there must be none.
    #[test]
    fn a_bad_frame_register_raises_nothing() {
        // A function entry and its unwind information: push rbp; sub rsp, 0x40;
        // lea rbp, [rsp+0x20].
        #[repr(C, align(16))]
        struct Image([u32; 3], [u8; 12]);
        let image = Image(
            [0, 0x100, 12],
            [1, 10, 3, 0x25, 10, 3, 5, 0x72, 1, 0x50, 0, 0],
        );
        let base = std::ptr::from_ref(&image) as u64;
        let stack = [0u64; 64];
        let lo = stack.as_ptr() as u64;
        let mut ctx = AlignedContext(CONTEXT::default());
        ctx.0.Rip = base + 50;
        ctx.0.Rsp = lo;
        ctx.0.Rbp = 0x50;
        // SAFETY: No preconditions.
        FAULT_THREAD.store(unsafe { GetCurrentThreadId() }, Ordering::Release);
        // SAFETY: The handler only counts; it is taken off below.
        let handler = unsafe { AddVectoredExceptionHandler(1, Some(count_fault)) };
        assert!(!handler.is_null());
        // SAFETY: `image` holds the entry at its start and its unwind information at 12.
        let stepped = unsafe {
            step(
                base,
                std::ptr::from_ref(&image).cast(),
                &mut ctx.0,
                lo,
                lo + 512,
            )
        };
        // SAFETY: The handle from above.
        unsafe { RemoveVectoredExceptionHandler(handler) };
        assert!(!stepped);
        assert_eq!(FAULTS.load(Ordering::Acquire), 0);
    }

    /// The bounds must not cut a sound walk short: it finds what Windows finds.
    #[test]
    #[cfg(target_env = "msvc")]
    #[inline(never)]
    fn a_walk_of_the_own_stack_is_as_long_as_the_systems() {
        let mut want = [std::ptr::null_mut(); 64];
        let mut ctx = AlignedContext(CONTEXT::default());
        // SAFETY: Both write to buffers of the size they are given.
        let n = unsafe {
            RtlCaptureContext(&raw mut ctx.0);
            RtlCaptureStackBackTrace(0, 64, want.as_mut_ptr(), std::ptr::null_mut())
        };
        let (mut lo, mut hi) = (0usize, 0usize);
        // SAFETY: Two writable places.
        unsafe { GetCurrentThreadStackLimits(&raw mut lo, &raw mut hi) };
        let mut got = Vec::new();
        while ctx.0.Rip != 0 && got.len() < 64 {
            got.push(ctx.0.Rip);
            let mut base = 0u64;
            // SAFETY: A lookup in the loaded modules' exception tables.
            let entry =
                unsafe { RtlLookupFunctionEntry(ctx.0.Rip, &raw mut base, std::ptr::null_mut()) };
            if entry.is_null() {
                break;
            }
            // SAFETY: The entry is for this frame, and the live stack is readable.
            if !unsafe { step(base, entry, &mut ctx.0, lo as u64, hi as u64) } {
                break;
            }
        }
        let want: Vec<u64> = want[..usize::from(n)].iter().map(|&p| p as u64).collect();
        assert!(want.len() > 5, "{want:x?}");
        // The first frame is this function, at two different places in it.
        assert_eq!(got[1..], want[1..]);
    }

    #[test]
    fn refresh_lists_this_process_and_not_the_caller() {
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            // SAFETY: No preconditions.
            tx.send(unsafe { GetCurrentThreadId() }).unwrap();
            std::thread::park();
        });
        let id = rx.recv().unwrap();
        // SAFETY: No preconditions.
        let me = unsafe { GetCurrentThreadId() };
        let mut threads = Threads {
            open: Vec::new(),
            me,
        };
        for _ in 0..2 {
            threads.refresh();
            // SAFETY: The handles are open until the next refresh.
            let ids: Vec<u32> = threads
                .open
                .iter()
                .map(|&h| unsafe { GetThreadId(h) })
                .collect();
            assert!(ids.contains(&id));
            assert!(!ids.contains(&me));
        }
        worker.thread().unpark();
        worker.join().unwrap();
    }

    #[test]
    fn start_signal_wakes_on_set_and_early_drop() {
        let state = Arc::new((Mutex::new(None), Condvar::new()));
        let signal = StartSignal(Arc::clone(&state));
        let now = Instant::now();
        signal.set(now);
        assert_eq!(wait_on_started(&state, Duration::from_secs(1)), Some(now));

        let err_state = Arc::new((Mutex::new(None), Condvar::new()));
        let err_signal = StartSignal(Arc::clone(&err_state));
        drop(err_signal);
        assert_eq!(wait_on_started(&err_state, Duration::from_secs(5)), None);
    }

    #[test]
    fn recorder_wait_started_honors_precomputed_exe_sha256() {
        let dir = std::env::temp_dir().join(format!("sh-sampler-wait-test-{}", std::process::id()));
        let out = dir.join("sync.shtrace");
        let missing_exe = dir.join("never-opened-on-disk.exe");
        let mut cfg = RecorderConfig::new(out.clone(), missing_exe);
        assert!(cfg.exe_sha256.is_none());
        let expected_sha = "ab".repeat(32);
        cfg.exe_sha256 = Some(expected_sha.to_uppercase());
        let rec = Recorder::start(cfg).unwrap();
        let started = rec.wait_started(Duration::from_secs(5));
        assert!(started.is_some());
        rec.stop().unwrap();
        let trace = sledgehammer_trace::Trace::read(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!(trace.exe_sha256, expected_sha);
        let _ = std::fs::remove_dir_all(dir);
    }
}
