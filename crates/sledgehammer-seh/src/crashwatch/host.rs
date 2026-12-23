// Ported from fable-ext: crates/fablex-stage/src/crash_protocol.rs @ fb986d3
// The `win_host` module: session, unhandled-exception filter and the filter-side wait.
// Changed from the source: guarded faults arrive through this crate's `FaultHooks`
// instead of fable-ext's own C callbacks, names and paths come from `Config`, FX codes
// became `CrashStatus` labels, and it is built on windows-sys.

//! The host side of crashwatch: the session a framework starts in its own process.

use std::cell::Cell;
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HMODULE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    SetUnhandledExceptionFilter, EXCEPTION_POINTERS, LPTOP_LEVEL_EXCEPTION_FILTER,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
    MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcessId, GetCurrentThreadId, ResetEvent, SetEvent,
    WaitForSingleObject,
};

use super::{
    attribute, Attributor, Config, CrashSharedMemory, CrashStatus, FaultContext, SnapshotError,
    StatusLabel, WATCHER_STATE_DEAD, WATCHER_STATE_PENDING, WATCHER_STATE_READY,
};
use crate::{FaultHooks, FaultRecord};

/// `EXCEPTION_CONTINUE_SEARCH`: let the next filter, or WER, handle the crash.
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
/// How long the filter waits for a watcher that has not finished its handshake (covers
/// a cold start where antivirus scans the freshly spawned watcher).
const HANDSHAKE_GRACE_MS: u32 = 10_000;
/// Poll interval while waiting on the watcher.
const POLL_MS: u32 = 50;
/// How long the filter waits for the watcher to write the dump and report.
const DUMP_WAIT_MS: u32 = 20_000;
/// How many different guarded faults get a dump. A dump holds the game up for as long as
/// it takes to write, and a game may survive the same mod fault on every frame.
const MAX_GUARD_DUMPS: usize = 4;
/// How many crashes that reached the unhandled-exception filter get a dump, for a game
/// that hands the filter its exceptions and lives on.
const MAX_FILTER_DUMPS: u32 = 8;
/// How many crash handlers installed over ours are kept to chain to.
const MAX_CHAINED_FILTERS: usize = 8;
/// `CREATE_NO_WINDOW`: the watcher is a console program; no window over the game.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static ACTIVE_SHM_PTR: AtomicUsize = AtomicUsize::new(0);
static TRIGGER_EVENT_HANDLE: AtomicUsize = AtomicUsize::new(0);
static DONE_EVENT_HANDLE: AtomicUsize = AtomicUsize::new(0);
/// Raw process handle of the spawned watcher (owned by the session's `Child`).
static WATCHER_PROCESS_HANDLE: AtomicUsize = AtomicUsize::new(0);
/// The filters we chain to instead of ending the process: the one installed before ours,
/// then each one that was installed over ours, oldest first, `0` after the last. A filter
/// is in here once.
static CHAINED_FILTERS: [AtomicUsize; MAX_CHAINED_FILTERS] =
    [const { AtomicUsize::new(0) }; MAX_CHAINED_FILTERS];
/// Set by the first thread that enters the filter; later crashing threads only chain.
static FILTER_ENTERED: AtomicU32 = AtomicU32::new(0);
/// The thread whose current crash has its dump (from a guard or the filter), or `0`.
static DUMP_TAKEN: AtomicU32 = AtomicU32::new(0);
/// The guarded faults that have a dump, by [`fault_key`]; `0` marks a free place. Only
/// the thread in `DUMP_TAKEN` touches it.
static GUARD_DUMPS: [AtomicU64; MAX_GUARD_DUMPS] = [const { AtomicU64::new(0) }; MAX_GUARD_DUMPS];
/// How many dumps the filter has taken.
static FILTER_DUMPS: AtomicU32 = AtomicU32::new(0);

thread_local! {
    /// How often this thread is inside our filter right now. A handler that was installed
    /// over ours may call ours in turn. Const-initialised with no destructor, so access
    /// never allocates.
    static FILTER_DEPTH: Cell<usize> = const { Cell::new(0) };
}
/// The framework's `StatusLabel` and `Attributor`, as raw function addresses.
static STATUS_LABEL: AtomicUsize = AtomicUsize::new(0);
static ATTRIBUTOR: AtomicUsize = AtomicUsize::new(0);
/// `1` while a session exists; there is at most one per process.
static SESSION_ACTIVE: AtomicU32 = AtomicU32::new(0);

fn active_shm() -> Option<&'static CrashSharedMemory> {
    let ptr = ACTIVE_SHM_PTR.load(Ordering::Acquire) as *const CrashSharedMemory;
    // SAFETY: Non-null only while the session's view is mapped (`Drop` clears it before
    // unmapping); all fields are atomics, so a shared reference is sound across threads.
    unsafe { ptr.as_ref() }
}

fn label(status: CrashStatus) -> &'static str {
    let raw = STATUS_LABEL.load(Ordering::Acquire);
    if raw == 0 {
        return status.as_str();
    }
    // SAFETY: Non-zero values are only stored by `Session::start` from a `StatusLabel`.
    let f = unsafe { std::mem::transmute::<usize, StatusLabel>(raw) };
    f(status)
}

fn attributor() -> Option<Attributor> {
    let raw = ATTRIBUTOR.load(Ordering::Acquire);
    // SAFETY: Non-zero values are only stored by `Session::start` from an `Attributor`.
    (raw != 0).then(|| unsafe { std::mem::transmute::<usize, Attributor>(raw) })
}

/// The `on_fault` hook: records the guarded fault and, if it is fatal, takes the dump
/// now, from inside the guard's filter, while the faulting context is intact. Games with
/// their own `__try` around the render loop never let the fault reach our top-level
/// filter. Allocation-free and lock-free.
fn on_guarded_fault(rec: &FaultRecord<'_>) {
    let Some(shm) = active_shm() else {
        return;
    };
    let addr = rec.exception_address as u64;
    if shm.attribution_matches(rec.thread_id, rec.exception_code, addr) {
        // An inner guard on this thread already claimed it; keep the most specific owner.
        return;
    }
    let ctx = FaultContext {
        guarded: Some((rec.owner, rec.site)),
        exception_code: rec.exception_code,
        exception_address: rec.exception_address,
        thread_id: rec.thread_id,
    };
    let a = attribute(&ctx, attributor());
    shm.record_attribution(
        a.owner(),
        a.site(),
        CrashStatus::GuardedFault,
        label(CrashStatus::GuardedFault),
        rec.exception_code,
        addr,
        rec.thread_id,
        rec.exception_pointers as u64,
    );
    // The guard never recovers, so the fault is about to reach the game's handlers.
    if rec.is_fatal() {
        capture_dump(shm, rec.thread_id, || new_guard_dump(fault_key(rec)));
    }
}

/// The `on_guard_exit` hook: the guarded call returned or was unwound, so the game
/// survived the fault. Drop the attribution so it is never blamed for a later crash.
fn on_guard_exit(thread_id: u32) {
    if let Some(shm) = active_shm() {
        shm.clear_attribution_for_thread(thread_id, label(CrashStatus::AttributionCleared));
    }
    // A dump taken for a fault the game then recovered from must not stop the next one.
    end_of_crash(thread_id);
}

/// Makes room for the next crash's dump, unless another thread has the current one.
fn end_of_crash(thread_id: u32) {
    let _ = DUMP_TAKEN.compare_exchange(thread_id, 0, Ordering::AcqRel, Ordering::Acquire);
}

/// Tells guarded faults apart: the same owner, call and instruction give the same key
/// (FNV-1a), never `0`. The instruction alone is not enough, because every C++ exception
/// is raised at the same address.
fn fault_key(rec: &FaultRecord<'_>) -> u64 {
    let address = (rec.exception_address as u64).to_le_bytes();
    let names = rec
        .owner
        .to_bytes_with_nul()
        .iter()
        .chain(rec.site.to_bytes());
    address
        .iter()
        .chain(names)
        .fold(0xCBF2_9CE4_8422_2325_u64, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01B3)
        })
        .max(1)
}

/// `true` when the guarded fault `key` should get a dump: it has none yet, and there is
/// a place left. If the fault ends the process after all, the filter still takes its own
/// dump of it.
fn new_guard_dump(key: u64) -> bool {
    for place in &GUARD_DUMPS {
        match place.load(Ordering::Acquire) {
            0 => {
                place.store(key, Ordering::Release);
                return true;
            }
            taken if taken == key => return false,
            _ => {}
        }
    }
    false
}

/// `true` when a crash that reached the filter should get a dump.
fn new_filter_dump() -> bool {
    FILTER_DUMPS.fetch_add(1, Ordering::AcqRel) < MAX_FILTER_DUMPS
}

/// Signals the watcher and waits for the dump, at most once per crash and only if
/// `wanted` says so. Allocation-free.
fn capture_dump(shm: &CrashSharedMemory, thread_id: u32, wanted: impl FnOnce() -> bool) {
    if DUMP_TAKEN
        .compare_exchange(0, thread_id, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    if !wanted() {
        end_of_crash(thread_id);
        return;
    }
    // Signal even while the watcher is PENDING: the trigger is manual-reset, so a
    // slow-starting watcher still sees it once its handshake completes.
    let trig_raw = TRIGGER_EVENT_HANDLE.load(Ordering::Acquire);
    let done_raw = DONE_EVENT_HANDLE.load(Ordering::Acquire);
    let watcher_alive = shm.watcher_state.load(Ordering::Acquire) != WATCHER_STATE_DEAD
        && WATCHER_PROCESS_HANDLE.load(Ordering::Acquire) != 0;
    if watcher_alive && trig_raw != 0 && done_raw != 0 {
        // SAFETY: Our own events, open while the session lives. "Done" still stands from
        // the last dump, if there was one.
        unsafe {
            ResetEvent(done_raw as HANDLE);
            SetEvent(trig_raw as HANDLE);
        }
        wait_for_dump(shm, done_raw);
    }
}

/// Why [`Session::start`] failed.
#[derive(Debug)]
pub enum StartError {
    /// A session already exists in this process.
    AlreadyActive,
    /// The shared-memory section could not be created or mapped.
    SharedMemory(std::io::Error),
    /// A named event could not be created.
    Event(std::io::Error),
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyActive => f.write_str("a crashwatch session is already running"),
            Self::SharedMemory(e) => write!(f, "cannot create crashwatch shared memory: {e}"),
            Self::Event(e) => write!(f, "cannot create crashwatch event: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

/// A running crashwatch session. Dropping it removes the filter and the fault hooks and
/// lets the watcher exit.
#[derive(Debug)]
pub struct Session {
    shm_handle: HANDLE,
    shm_view: *mut CrashSharedMemory,
    trigger_event: HANDLE,
    done_event: HANDLE,
    child: Option<Child>,
}

// SAFETY: The handles and the mapped view are owned by this session alone; the view is
// only used through `&CrashSharedMemory`, whose fields are all atomics.
unsafe impl Send for Session {}
// SAFETY: As above; there is no non-atomic interior state.
unsafe impl Sync for Session {}

impl Session {
    /// Starts crashwatch: maps the shared block, spawns the watcher, installs this
    /// crate's fault hooks (replacing any others) and the unhandled-exception filter.
    ///
    /// A missing or failing watcher is not an error: the session still records
    /// attribution and logs, and logs [`CrashStatus::WatcherUnavailable`]. Check
    /// [`Self::watcher_alive`] to tell.
    ///
    /// # Errors
    ///
    /// [`StartError`] if a session exists already or the kernel objects cannot be made.
    pub fn start(config: &Config) -> Result<Self, StartError> {
        if SESSION_ACTIVE.swap(1, Ordering::AcqRel) != 0 {
            return Err(StartError::AlreadyActive);
        }
        Self::start_inner(config).inspect_err(|_| SESSION_ACTIVE.store(0, Ordering::Release))
    }

    fn start_inner(config: &Config) -> Result<Self, StartError> {
        // SAFETY: No preconditions.
        let pid = unsafe { GetCurrentProcessId() };
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let prefix: String = config
            .name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let shm_name = format!("Local\\{prefix}CrashShm_{pid}_{nonce}");
        let trig_name = format!("Local\\{prefix}CrashTrig_{pid}_{nonce}");
        let done_name = format!("Local\\{prefix}CrashDone_{pid}_{nonce}");

        let size = core::mem::size_of::<CrashSharedMemory>();
        let shm_wide = to_wide_null(&shm_name);
        // SAFETY: A pagefile-backed named section; the name is NUL-terminated.
        let shm_handle = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                core::ptr::null(),
                PAGE_READWRITE,
                0,
                size as u32,
                shm_wide.as_ptr(),
            )
        };
        if shm_handle.is_null() {
            return Err(StartError::SharedMemory(std::io::Error::last_os_error()));
        }
        // SAFETY: Mapping the whole section created above.
        let view = unsafe { MapViewOfFile(shm_handle, FILE_MAP_ALL_ACCESS, 0, 0, size) };
        if view.Value.is_null() {
            let err = std::io::Error::last_os_error();
            // SAFETY: Closing the section created above.
            unsafe { CloseHandle(shm_handle) };
            return Err(StartError::SharedMemory(err));
        }
        let shm_view = view.Value.cast::<CrashSharedMemory>();
        // SAFETY: A fresh, zeroed mapping sized for `CrashSharedMemory`; all-zero is a
        // valid value and nothing else has the section open yet.
        let shm = unsafe { &*shm_view };
        shm.init_in_place();

        let mut events = [core::ptr::null_mut(); 2];
        for (i, name) in [&trig_name, &done_name].into_iter().enumerate() {
            let wide = to_wide_null(name);
            // SAFETY: A named manual-reset event; the name is NUL-terminated.
            let ev = unsafe { CreateEventW(core::ptr::null(), 1, 0, wide.as_ptr()) };
            if ev.is_null() {
                let err = std::io::Error::last_os_error();
                // SAFETY: Closing what was created above, once each.
                unsafe {
                    for h in &events[..i] {
                        CloseHandle(*h);
                    }
                    UnmapViewOfFile(view);
                    CloseHandle(shm_handle);
                }
                return Err(StartError::Event(err));
            }
            events[i] = ev;
        }
        let [trigger_event, done_event] = events;

        let child = locate_watcher(config).and_then(|exe| {
            let _ = std::fs::create_dir_all(&config.crash_dir);
            let mut cmd = Command::new(exe);
            std::os::windows::process::CommandExt::creation_flags(&mut cmd, CREATE_NO_WINDOW);
            cmd.arg("--pid")
                .arg(pid.to_string())
                .arg("--shm")
                .arg(&shm_name)
                .arg("--trigger-event")
                .arg(&trig_name)
                .arg("--done-event")
                .arg(&done_name)
                .arg("--crash-dir")
                .arg(&config.crash_dir)
                .spawn()
                .ok()
        });

        STATUS_LABEL.store(config.status_label as usize, Ordering::Release);
        ATTRIBUTOR.store(
            config.attributor.map_or(0, |f| f as usize),
            Ordering::Release,
        );

        match &child {
            Some(c) => WATCHER_PROCESS_HANDLE.store(c.as_raw_handle() as usize, Ordering::Release),
            None => {
                shm.watcher_state
                    .store(WATCHER_STATE_DEAD, Ordering::Release);
                let line = serde_json::json!({
                    "status": CrashStatus::WatcherUnavailable.as_str(),
                    "code": label(CrashStatus::WatcherUnavailable),
                    "msg": format!("{} not found or failed to start; crash dumps disabled", config.watcher_exe),
                });
                shm.push_log_line(&line.to_string());
            }
        }

        ACTIVE_SHM_PTR.store(shm_view as usize, Ordering::Release);
        TRIGGER_EVENT_HANDLE.store(trigger_event as usize, Ordering::Release);
        DONE_EVENT_HANDLE.store(done_event as usize, Ordering::Release);
        FILTER_ENTERED.store(0, Ordering::Release);
        DUMP_TAKEN.store(0, Ordering::Release);
        FILTER_DUMPS.store(0, Ordering::Release);
        for place in &GUARD_DUMPS {
            place.store(0, Ordering::Release);
        }

        crate::install_hooks(FaultHooks {
            on_fault: on_guarded_fault,
            on_guard_exit,
        });
        // SAFETY: Installing our top-level filter; remember the previous one to chain to.
        let previous = unsafe { SetUnhandledExceptionFilter(Some(unhandled_exception_filter)) };
        chain_filter(filter_addr(previous));

        Ok(Self {
            shm_handle,
            shm_view,
            trigger_event,
            done_event,
            child,
        })
    }

    fn shm(&self) -> &CrashSharedMemory {
        // SAFETY: The view is mapped for the lifetime of `self`; fields are atomics.
        unsafe { &*self.shm_view }
    }

    /// Stores a named snapshot that goes into every crash report as a file, such as
    /// `load_order.json`. Call it whenever the data changes; not from crash paths.
    ///
    /// # Errors
    ///
    /// [`SnapshotError`] when the slot, name or size is out of bounds.
    pub fn set_snapshot(
        &self,
        slot: usize,
        name: &str,
        contents: &str,
    ) -> Result<(), SnapshotError> {
        self.shm().set_snapshot(slot, name, contents)
    }

    /// Adds a line to the report's `recent_logs.jsonl`. Allocation-free and lock-free.
    pub fn push_log(&self, line: &str) {
        self.shm().push_log_line(line);
    }

    /// Puts our unhandled-exception filter back on top if the game replaced it, and
    /// chains to the game's filter from then on. Games install their own crash handler
    /// after bootstrap, so call this from the frame tick. Returns `true` when it took
    /// the slot back.
    ///
    /// A game's filter that chains in turn calls ours, the one it found. Ours then goes on
    /// to the filter before the game's, so each handler sees a crash once.
    pub fn reassert_filter(&self) -> bool {
        let ours = unhandled_exception_filter as *const () as usize;
        // SAFETY: Installing our own filter; the OS returns the current one.
        let current =
            filter_addr(unsafe { SetUnhandledExceptionFilter(Some(unhandled_exception_filter)) });
        if current == ours {
            return false;
        }
        chain_filter(current);
        true
    }

    /// `true` once the watcher has finished its handshake and is still running. Marks
    /// the watcher dead if it has exited.
    #[must_use]
    pub fn watcher_alive(&self) -> bool {
        watcher_ready_now(self.shm())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        crate::clear_hooks();
        // Restore the previous filter, unless someone replaced ours after we installed it.
        let previous = chained_filter(0);
        // SAFETY: Re-installing a filter pointer the OS returned earlier (or none).
        let current = unsafe { SetUnhandledExceptionFilter(filter_from_addr(previous)) };
        let ours = unhandled_exception_filter as *const () as usize;
        if filter_addr(current) == ours {
            // The newest one is on top again. It may still chain to our (now inert)
            // filter, which goes on to the one before it.
            unchain_filter(previous);
        } else {
            // Someone installed over us and may still chain to our filter: put theirs
            // back and keep the chain, so our (now inert) filter still chains on.
            // SAFETY: Re-installing the filter the OS just returned.
            unsafe { SetUnhandledExceptionFilter(current) };
        }

        ACTIVE_SHM_PTR.store(0, Ordering::Release);
        TRIGGER_EVENT_HANDLE.store(0, Ordering::Release);
        DONE_EVENT_HANDLE.store(0, Ordering::Release);
        WATCHER_PROCESS_HANDLE.store(0, Ordering::Release);
        STATUS_LABEL.store(0, Ordering::Release);
        ATTRIBUTOR.store(0, Ordering::Release);
        // SAFETY: Unmapping and closing what `start` created, once each.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.shm_view.cast(),
            });
            CloseHandle(self.done_event);
            CloseHandle(self.trigger_event);
            CloseHandle(self.shm_handle);
        }
        // The watcher sees our process handle signal and exits on its own. If we are
        // not exiting, it waits on a trigger that is now closed; kill it instead.
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        SESSION_ACTIVE.store(0, Ordering::Release);
    }
}

fn filter_addr(f: LPTOP_LEVEL_EXCEPTION_FILTER) -> usize {
    f.map_or(0, |f| f as usize)
}

fn filter_from_addr(addr: usize) -> LPTOP_LEVEL_EXCEPTION_FILTER {
    if addr == 0 {
        return None;
    }
    // SAFETY: `addr` came from `filter_addr` on a value the OS returned, so it is a valid
    // top-level filter function pointer.
    Some(unsafe {
        std::mem::transmute::<usize, unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32>(
            addr,
        )
    })
}

/// Non-blocking watcher liveness check. Marks the watcher dead if its process exited.
fn watcher_ready_now(shm: &CrashSharedMemory) -> bool {
    let raw = WATCHER_PROCESS_HANDLE.load(Ordering::Acquire);
    if raw == 0 {
        shm.watcher_state
            .store(WATCHER_STATE_DEAD, Ordering::Release);
        return false;
    }
    // SAFETY: Zero-timeout wait on the watcher's process handle, owned by the session.
    if unsafe { WaitForSingleObject(raw as HANDLE, 0) } == WAIT_OBJECT_0 {
        shm.watcher_state
            .store(WATCHER_STATE_DEAD, Ordering::Release);
        return false;
    }
    shm.watcher_state.load(Ordering::Acquire) == WATCHER_STATE_READY
}

/// Filter-side wait for the dump. The trigger is already set, so a watcher that is still
/// starting finds it as soon as its handshake completes. Waits until the dump is done,
/// the watcher exits, the handshake grace runs out while PENDING, or the dump timeout
/// passes once READY.
fn wait_for_dump(shm: &CrashSharedMemory, done_raw: usize) {
    let done = done_raw as HANDLE;
    let mut pending_waited = 0u32;
    let mut ready_waited = 0u32;
    loop {
        // SAFETY: Short bounded wait on our own manual-reset event.
        if unsafe { WaitForSingleObject(done, POLL_MS) } == WAIT_OBJECT_0 {
            return;
        }
        if watcher_ready_now(shm) {
            ready_waited += POLL_MS;
            if ready_waited >= DUMP_WAIT_MS {
                return;
            }
            continue;
        }
        match shm.watcher_state.load(Ordering::Acquire) {
            WATCHER_STATE_PENDING if pending_waited < HANDSHAKE_GRACE_MS => {
                pending_waited += POLL_MS;
            }
            _ => {
                shm.watcher_state
                    .store(WATCHER_STATE_DEAD, Ordering::Release);
                return;
            }
        }
    }
}

/// Wait used by a second crashing thread while the first is still in the filter: waits
/// while the watcher is PENDING or READY, bounded by the grace plus the dump time.
fn wait_for_other_thread_dump(done_raw: usize) {
    let done = done_raw as HANDLE;
    let mut waited = 0u32;
    while waited < HANDSHAKE_GRACE_MS + DUMP_WAIT_MS {
        let state = active_shm().map_or(WATCHER_STATE_DEAD, |shm| {
            shm.watcher_state.load(Ordering::Acquire)
        });
        if state != WATCHER_STATE_PENDING && state != WATCHER_STATE_READY {
            return;
        }
        // SAFETY: Short bounded wait on our own manual-reset event.
        if unsafe { WaitForSingleObject(done, POLL_MS) } == WAIT_OBJECT_0 {
            return;
        }
        waited += POLL_MS;
    }
}

/// The filters in the chain, oldest first.
fn chained_filters() -> impl DoubleEndedIterator<Item = usize> {
    let all = CHAINED_FILTERS
        .each_ref()
        .map(|f| f.load(Ordering::Acquire));
    let used = all.iter().position(|&f| f == 0).unwrap_or(all.len());
    all.into_iter().take(used)
}

/// The filter that is `depth` places below the newest one, or `0`.
fn chained_filter(depth: usize) -> usize {
    chained_filters().rev().nth(depth).unwrap_or(0)
}

/// Makes `filter` the newest one in the chain, wherever it was before. With no place
/// left, the second oldest goes: the oldest one is the one that ends the process.
fn chain_filter(filter: usize) {
    if filter == 0 || filter == unhandled_exception_filter as *const () as usize {
        return;
    }
    let mut chain: Vec<usize> = chained_filters().filter(|&f| f != filter).collect();
    if chain.len() == MAX_CHAINED_FILTERS {
        chain.remove(1);
    }
    chain.push(filter);
    set_chain(&chain);
}

fn unchain_filter(filter: usize) {
    let chain: Vec<usize> = chained_filters().filter(|&f| f != filter).collect();
    set_chain(&chain);
}

fn set_chain(chain: &[usize]) {
    for (i, place) in CHAINED_FILTERS.iter().enumerate() {
        place.store(chain.get(i).copied().unwrap_or(0), Ordering::Release);
    }
}

/// Calls the filter `depth` places below the newest one in the chain, if there is one.
fn chain_previous(ep: *const EXCEPTION_POINTERS, depth: usize) -> i32 {
    match filter_from_addr(chained_filter(depth)) {
        // SAFETY: Calling a filter the OS returned, with the same pointers.
        Some(f) => unsafe { f(ep) },
        None => EXCEPTION_CONTINUE_SEARCH,
    }
}

/// The top-level unhandled-exception filter.
///
/// Allocation-free and lock-free: records (or confirms) attribution, signals the watcher,
/// waits for the dump, then chains to the previous filter. It never ends the process
/// itself, so the game's own crash reporter and WER still run.
///
/// A handler that was installed over ours may call ours in turn, on the same thread. That
/// call only goes on to the next older handler; starting over would never end.
unsafe extern "system" fn unhandled_exception_filter(ep: *const EXCEPTION_POINTERS) -> i32 {
    let depth = FILTER_DEPTH
        .try_with(|d| d.replace(d.get() + 1))
        .unwrap_or(0);
    let result = if depth == 0 {
        // SAFETY: `ep` is what the OS passed us.
        unsafe { first_call_of_filter(ep) }
    } else {
        chain_previous(ep, depth)
    };
    let _ = FILTER_DEPTH.try_with(|d| d.set(depth));
    result
}

/// What our filter does when the OS calls it for a crash.
///
/// # Safety
///
/// `ep` is null or what the OS passed a top-level filter.
unsafe fn first_call_of_filter(ep: *const EXCEPTION_POINTERS) -> i32 {
    // SAFETY: No preconditions.
    let tid = unsafe { GetCurrentThreadId() };
    if FILTER_ENTERED.swap(1, Ordering::AcqRel) != 0 {
        // A second thread crashed while the first is dumping: let that dump finish first.
        let done_raw = DONE_EVENT_HANDLE.load(Ordering::Acquire);
        if done_raw != 0 {
            wait_for_other_thread_dump(done_raw);
        }
        return chain_previous(ep, 0);
    }

    if let Some(shm) = active_shm() {
        // SAFETY: `ep` comes from the OS and is valid for the duration of the filter.
        let rec = unsafe { ep.as_ref() }.and_then(|p| unsafe { p.ExceptionRecord.as_ref() });
        if let Some(exc) = rec {
            let code = exc.ExceptionCode as u32;
            let addr = exc.ExceptionAddress as usize;
            if shm.attribution_matches(tid, code, addr as u64) {
                shm.exception_pointers_addr
                    .store(ep as u64, Ordering::Release);
            } else {
                let ctx = FaultContext {
                    guarded: None,
                    exception_code: code,
                    exception_address: addr,
                    thread_id: tid,
                };
                let a = attribute(&ctx, attributor());
                shm.record_attribution(
                    a.owner(),
                    a.site(),
                    CrashStatus::UnhandledFault,
                    label(CrashStatus::UnhandledFault),
                    code,
                    addr as u64,
                    tid,
                    ep as u64,
                );
                // Not a guarded call: nothing for a guard exit to clear.
                shm.fault_recorded.store(0, Ordering::Release);
            }
        }
        capture_dump(shm, tid, new_filter_dump);
    }

    let result = chain_previous(ep, 0);
    // If the process survives (a chained filter returned CONTINUE_EXECUTION, or the game
    // called UnhandledExceptionFilter from its own handler), re-arm for the next crash.
    FILTER_ENTERED.store(0, Ordering::Release);
    end_of_crash(tid);
    result
}

/// Finds the watcher: next to the module that links this crate, then in the configured
/// folders, then next to the game EXE.
fn locate_watcher(config: &Config) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(dir) = own_module_dir() {
        dirs.push(dir);
    }
    dirs.extend(config.search_dirs.iter().cloned());
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        dirs.push(dir);
    }
    dirs.into_iter()
        .map(|d| d.join(config.watcher_exe))
        .find(|p| p.is_file())
}

fn own_module_dir() -> Option<PathBuf> {
    let mut hmod: HMODULE = core::ptr::null_mut();
    // SAFETY: Looks up our own module by an address inside it, without a reference.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            own_module_dir as *const () as *const u16,
            &mut hmod,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` is writable for its full length.
    let n = unsafe { GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    PathBuf::from(OsString::from_wide(&buf[..n]))
        .parent()
        .map(Path::to_path_buf)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(Some(0))
        .collect()
}
