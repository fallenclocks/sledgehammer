//! The live link (Windows only): a named pipe inside the game that `sledgehammer-mcp`
//! talks to while someone plays, for value scans and hardware watchpoints. See
//! [`crate::protocol`] for the messages and [`crate::memscan`] for the scanner.
//!
//! The pipe accepts local clients only, one request per connection, one client at a
//! time. A spare instance listens while a request is answered, so a client that asks
//! again right away finds the pipe and waits its turn.
//!
//! An AI-run session adds three things, and only once the developer's harness has
//! attached a [`SessionLink`]: `play` (a short play script replayed into the game),
//! `screenshot` (a picture of the game window, saved next to the trace) and `end`.
//! The developer keeps the last word: input goes to the game only while its window is
//! in front, a click only while the pointer is over it, and the Pause key holds every
//! input until it is pressed again.

#![allow(unsafe_code)] // Pipes, page queries and guarded memory access are FFI.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_NOCACHE, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadStackLimits,
};

use sledgehammer_discover::live_registry::{
    read_registries, LiveRegistriesReport, ModuleMap, RegistryOptions, LIVE_REGISTRIES_SCHEMA,
};
use sledgehammer_discover::reflection_live::{GuardedMemory, MemoryReadError};
use sledgehammer_hook::{CanaryBank, ProbeBank, ProbeKind};

use crate::feed::{evaluate_triggers, FeedRingBuffer, ReactBaseline};
use crate::guard_hook::GuardHook;
use crate::input_guard::InputGuard;
use crate::marked_save::{self, GameModule, MarkedSearch};
use crate::memscan::{Memory, Scanner, ValueType};
use crate::player::{PlayOptions, PlayOutcome, Player};
use crate::pointer_path::find_pointer_paths;
use crate::protocol::{
    diff_object_bytes, CanaryCount, ReactAction, ReactTrigger, Request, ScanBatchItem,
    DEFAULT_DIFF_CHILDREN, DEFAULT_NEAR_RADIUS, DEFAULT_POINTER_DEPTH, DEFAULT_POINTER_MAX_OFFSET,
    DEFAULT_POINTER_RESULTS, MAX_BATCH_SCANS, MAX_CANARIES, MAX_DIFF_CHILDREN, MAX_DIFF_SNAPSHOTS,
    MAX_LIVE_PLAY_MS, MAX_NEAR_RADIUS, MAX_PROBE_DEREFS, MAX_PROBE_ENTRIES, MAX_PROBE_VALUES,
    MAX_REACT_ACTIONS, MAX_REACT_TIMEOUT_MS, MAX_REACT_TRIGGERS, MAX_SCAN_SLOTS, MIN_NEAR_RADIUS,
};
use crate::sampler::{game_has_focus, key_down, EventSink};
use crate::shots::{Shooter, DEFAULT_MAX_SIDE, DEFAULT_QUALITY};
use crate::watch::{class_of_table, Watcher};

/// Longest request line accepted.
const MAX_REQUEST: u64 = 64 * 1024;
/// Most candidates listed per request.
const MAX_LIST: usize = 200;
/// Pause: the developer's key. In an AI-run session each press holds or releases
/// every input the session sends.
const HOLD_KEY: u32 = 0x13;
/// How long the exit of the game waits for a play to let go of its keys.
const RELEASE_WAIT: Duration = Duration::from_millis(250);
/// What a request for an AI session gets in a recording that is not one.
const NOT_A_SESSION: &str =
    "this recording is not an AI session: the developer starts one with Record-<game>.cmd -AiSession";

/// What an AI-run session adds to the live link. The developer's harness attaches it
/// ([`LiveServer::attach_session`]); nothing a client sends can.
pub struct SessionLink {
    /// Where events for the trace go (the recorder's sink).
    pub events: EventSink,
    /// The trace file the recorder is writing.
    pub trace: PathBuf,
    /// Takes and stores the pictures.
    pub shooter: Arc<Shooter>,
    /// Whether `play` may send input. Without it the session can only look.
    pub input: bool,
}

/// A play started over the link.
struct LivePlay {
    player: Option<Player>,
    name: String,
    actions: usize,
    duration_ms: u64,
    started_ms: u64,
    outcome: Option<PlayOutcome>,
}

impl LivePlay {
    /// Collects the outcome once the replay has ended. `true` while it is running.
    fn running(&mut self) -> bool {
        if self.player.as_ref().is_some_and(|p| !p.is_finished()) {
            return true;
        }
        if let Some(p) = self.player.take() {
            self.outcome = Some(p.stop());
        }
        false
    }

    fn stop(&mut self) {
        if let Some(p) = self.player.take() {
            self.outcome = Some(p.stop());
        }
    }

    fn status(&mut self) -> Value {
        let running = self.running();
        let (sent, waiting) = self.player.as_ref().map_or(
            (self.outcome.map_or(0, |o| o.actions), None),
            Player::progress,
        );
        let mut v = json!({
            "name": self.name,
            "playing": running,
            "started_ms": self.started_ms,
            "duration_ms": self.duration_ms,
            "actions": self.actions,
            "sent": sent,
            "waiting_for": waiting,
        });
        if let Some(o) = self.outcome {
            v["completed"] = json!(o.completed);
            v["paused_ms"] = json!(o.paused_ms);
            v["refused_clicks"] = json!(o.refused_clicks);
            v["screenshots"] = json!(o.screenshots);
        }
        v
    }
}

/// Session state shared by the pipe thread, the hold-key thread and the owner.
#[derive(Default)]
struct Shared {
    link: Mutex<Option<(String, SessionLink)>>,
    play: Mutex<Option<LivePlay>>,
    /// The developer is holding input.
    held: Arc<AtomicBool>,
    /// The user-input guard: its own latch, apart from `held`.
    guard: Arc<InputGuard>,
    /// The guard's hooks, while it is on.
    guard_hook: Mutex<Option<GuardHook>>,
    /// `end` arrived.
    ended: AtomicBool,
    plays: AtomicU64,
    /// Boot-phase canary hit counts captured between Stage 0 and Stage 1 (first Present).
    boot_canary_counts: Mutex<Vec<CanaryCount>>,
}

impl Shared {
    fn with_link<T>(&self, f: impl FnOnce(&SessionLink) -> T) -> Result<T, String> {
        let link = self.link.lock().map_err(|_| "session state is poisoned")?;
        link.as_ref()
            .map(|(_, session)| f(session))
            .ok_or_else(|| NOT_A_SESSION.to_owned())
    }

    fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    fn play(&self, script: &sledgehammer_trace::script::Script) -> Result<Value, String> {
        let (events, shooter, input) =
            self.with_link(|l| (l.events.clone(), Arc::clone(&l.shooter), l.input))?;
        if !input {
            return Err(
                "this session may look but not play: the developer did not allow input".into(),
            );
        }
        if self.has_ended() {
            return Err("the session has ended".into());
        }
        if self.guard.latched() {
            return Err(
                "foreign input: the owner touched the controls, so this session sends no more input"
                    .into(),
            );
        }
        if self.held.load(Ordering::Acquire) {
            return Err(
                "the developer is holding input (Pause): wait until they press Pause again".into(),
            );
        }
        let mut slot = self.play.lock().map_err(|_| "session state is poisoned")?;
        if slot.as_mut().is_some_and(LivePlay::running) {
            return Err("a play is still running: ask play_status, or send play_stop".into());
        }
        sledgehammer_trace::script::check_ai_input(&script.steps)?;
        let timeline = sledgehammer_trace::script::expand(script)?;
        if timeline.duration_ms > MAX_LIVE_PLAY_MS {
            return Err(format!(
                "the script runs {} s: one play is at most {} s",
                timeline.duration_ms / 1000,
                MAX_LIVE_PLAY_MS / 1000
            ));
        }
        let started_ms = shooter.now_ms();
        let play = LivePlay {
            name: timeline.name.clone(),
            actions: timeline.actions.len(),
            duration_ms: timeline.duration_ms,
            started_ms,
            outcome: None,
            player: Some(
                Player::start_with(
                    timeline,
                    events,
                    PlayOptions {
                        start_key: None,
                        shooter: Some(shooter),
                        hold: Some(Arc::clone(&self.held)),
                        guard: Some(Arc::clone(&self.guard)),
                        quiet: true,
                    },
                )
                .map_err(|e| format!("the play could not start: {e}"))?,
            ),
        };
        let reply = json!({
            "started": true,
            "t_ms": started_ms,
            "duration_ms": play.duration_ms,
            "actions": play.actions,
        });
        *slot = Some(play);
        self.plays.fetch_add(1, Ordering::AcqRel);
        Ok(reply)
    }

    fn play_status(&self, stop: bool) -> Result<Value, String> {
        self.with_link(|_| ())?;
        let mut slot = self.play.lock().map_err(|_| "session state is poisoned")?;
        Ok(match slot.as_mut() {
            Some(play) => {
                if stop {
                    play.stop();
                }
                play.status()
            }
            None => json!({ "playing": false }),
        })
    }

    /// Turns the user-input guard on or off and answers with its state.
    fn input_guard(&self, on: bool) -> Result<Value, String> {
        let mut hook = self
            .guard_hook
            .lock()
            .map_err(|_| "session state is poisoned")?;
        if on {
            if hook.is_none() {
                *hook = Some(GuardHook::install(Arc::clone(&self.guard))?);
            }
            self.guard.set_on(true);
        } else {
            self.guard.set_on(false);
            *hook = None;
        }
        Ok(json!({ "input_guard": self.guard.state().to_json() }))
    }

    /// Stops the play in progress and gives it a moment to release every key, without
    /// joining its thread.
    fn release_input(&self) {
        if let Ok(slot) = self.play.lock() {
            if let Some(p) = slot.as_ref().and_then(|p| p.player.as_ref()) {
                let _ = p.stop_within(RELEASE_WAIT);
            }
        }
    }

    fn status(&self) -> Value {
        let playing = self
            .play
            .lock()
            .ok()
            .and_then(|mut p| p.as_mut().map(LivePlay::running))
            .unwrap_or(false);
        let Ok(slot) = self.link.lock() else {
            return Value::Null;
        };
        slot.as_ref()
            .map(|(id, l)| {
                let watch_only = l.trace.as_os_str().is_empty();
                let trace = if watch_only {
                    Value::Null
                } else {
                    json!(l.trace.display().to_string())
                };
                json!({
                    "attachment_id": id,
                    "input": l.input,
                    "held": self.held.load(Ordering::Acquire),
                    "input_guard": self.guard.state().to_json(),
                    "trace": trace,
                    "watch_only": watch_only,
                    "t_ms": l.shooter.now_ms(),
                    "plays": self.plays.load(Ordering::Acquire),
                    "screenshots": l.shooter.count(),
                    "playing": playing,
                    "ended": self.has_ended(),
                })
            })
            .unwrap_or(Value::Null)
    }
}

/// The writable data of this process: private memory, and the game module's own
/// writable sections (its globals). Other modules' sections are left out.
struct ProcessMemory {
    module: (u64, u64),
}

const WRITABLE: u32 =
    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

fn query(addr: u64) -> Option<MEMORY_BASIC_INFORMATION> {
    // SAFETY: MEMORY_BASIC_INFORMATION is plain data; all zeros is a valid value.
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: Queries the region holding `addr`; nothing is dereferenced.
    let got = unsafe {
        VirtualQuery(
            addr as *const std::ffi::c_void,
            &raw mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    (got != 0).then_some(mbi)
}

impl ProcessMemory {
    fn writable(&self, mbi: &MEMORY_BASIC_INFORMATION) -> bool {
        // Skip guard, no-access, uncached, and write-combined pages (such as DX12 GPU
        // upload buffers): CPU reads from PAGE_WRITECOMBINE bypass caches and stall at
        // ~10 MB/s, and gameplay structs never reside in GPU upload memory.
        mbi.State == MEM_COMMIT
            && mbi.Protect & WRITABLE != 0
            && mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS | PAGE_NOCACHE | PAGE_WRITECOMBINE) == 0
            && (mbi.Type == MEM_PRIVATE
                || (mbi.Type == MEM_IMAGE && mbi.AllocationBase as u64 == self.module.0))
    }

    /// Enumerates only committed writable static sections (`.data`/`.bss`) inside the
    /// main game module, used as static roots by `Request::PointerPath`.
    fn module_writable_regions(&self) -> Vec<(u64, usize)> {
        let (mod_base, mod_size) = self.module;
        if mod_base == 0 || mod_size == 0 {
            return Vec::new();
        }
        let mod_end = mod_base.saturating_add(mod_size);
        let mut out = Vec::new();
        let mut addr = mod_base;
        while addr < mod_end {
            let Some(mbi) = query(addr) else { break };
            let base = mbi.BaseAddress as u64;
            let next = base.saturating_add(mbi.RegionSize as u64);
            if mbi.State == MEM_COMMIT
                && mbi.Type == MEM_IMAGE
                && mbi.AllocationBase as u64 == mod_base
                && (mbi.Protect & WRITABLE) != 0
                && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS | PAGE_NOCACHE | PAGE_WRITECOMBINE))
                    == 0
            {
                let clamped_end = next.min(mod_end);
                if clamped_end > base {
                    out.push((base, (clamped_end - base) as usize));
                }
            }
            if next <= addr {
                break;
            }
            addr = next;
        }
        out
    }
}

impl Memory for ProcessMemory {
    fn regions(&self) -> Vec<(u64, usize)> {
        let mut out = Vec::new();
        let mut addr = 0x1_0000u64;
        while addr < 0x7FFF_FFFF_0000 {
            let Some(mbi) = query(addr) else { break };
            let base = mbi.BaseAddress as u64;
            let next = base + mbi.RegionSize as u64;
            if self.writable(&mbi) {
                out.push((base, mbi.RegionSize));
            }
            if next <= addr {
                break;
            }
            addr = next;
        }
        out
    }

    fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
        guarded_read(addr, buf)
    }

    fn exclude(&self) -> Vec<(u64, u64)> {
        let (mut lo, mut hi) = (0usize, 0usize);
        // SAFETY: Writes this thread's stack bounds into two locals.
        unsafe { GetCurrentThreadStackLimits(&raw mut lo, &raw mut hi) };
        vec![(lo as u64, hi as u64)]
    }
}

/// Copies `buf.len()` bytes from `addr` of this process; `false` if any of it cannot
/// be read.
///
/// Uses `ReadProcessMemory` on this process: the kernel fails the call on an unmapped,
/// guard or no-access page instead of faulting. A copy inside the SEH guard is not
/// enough, because the guard attributes a fault and lets it propagate: a region another
/// thread frees between listing and reading (the game's allocator does this all the
/// time) would end the process.
pub(crate) fn guarded_read(addr: u64, buf: &mut [u8]) -> bool {
    let mut read = 0usize;
    // SAFETY: `buf` is valid for `buf.len()` writable bytes; the kernel checks the source
    // range and fails the call rather than faulting.
    let ok = unsafe {
        ReadProcessMemory(
            GetCurrentProcess(),
            addr as *const std::ffi::c_void,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &raw mut read,
        )
    };
    ok != 0 && read == buf.len()
}

/// [`GuardedMemory`] over this process, for the registry reader.
struct GuardedProcess;

impl GuardedMemory for GuardedProcess {
    fn read(&self, va: usize, out: &mut [u8]) -> Result<(), MemoryReadError> {
        if guarded_read(va as u64, out) {
            Ok(())
        } else {
            Err(MemoryReadError::Unreadable { va, len: out.len() })
        }
    }
}

/// Scans live heap and module writable memory for runtime-populated descriptor
/// registries behind `map`'s vtables. Caller must drop any private copy of the main
/// module BEFORE calling this so the copy is never mistaken for heap objects.
pub(crate) fn scan_live_registries(
    map: &ModuleMap,
    exe_sha256: &str,
    min_objects: usize,
) -> LiveRegistriesReport {
    let mem = ProcessMemory {
        module: main_module(),
    };
    let exclude = mem.exclude();
    let regions: Vec<(u64, usize)> = mem
        .regions()
        .into_iter()
        .filter(|(base, len)| {
            let end = base + *len as u64;
            !exclude.iter().any(|(lo, hi)| *base < *hi && *lo < end)
        })
        .collect();
    let options = RegistryOptions {
        min_objects: min_objects.max(2),
        ..RegistryOptions::default()
    };
    let scan = read_registries(&GuardedProcess, &regions, map, &options);
    LiveRegistriesReport {
        schema: LIVE_REGISTRIES_SCHEMA.to_owned(),
        build: exe_sha256.to_ascii_lowercase(),
        scan,
    }
}

/// Reads the registries of the main module from its descriptor objects.
fn registries(_mem: &ProcessMemory, min_objects: usize, limit: usize) -> Result<Value, String> {
    let map = {
        let (base, copy, _) = crate::harvest::copy_main_module()?;
        let image = sledgehammer_scan::PeImage::from_mapped(&copy, base)
            .map_err(|e| format!("main module: {e}"))?;
        ModuleMap::from_image(base, &image, true)
        // The copy is dropped here, before the scan, so it is not read as heap.
    };
    let mut scan = scan_live_registries(&map, "", min_objects).scan;
    let mut totals = Vec::with_capacity(scan.groups.len());
    for group in &mut scan.groups {
        totals.push(group.entries.len());
        group.entries.truncate(limit);
    }
    let mut value = serde_json::to_value(&scan).map_err(|e| e.to_string())?;
    value["entries_per_group"] = json!(totals);
    Ok(value)
}

/// Runs one `loaded_image` walk recipe over a private copy of the main module.
fn walk(
    steps: Vec<sledgehammer_discover::engine_pack::recipe::Step>,
    invariants: Vec<sledgehammer_discover::engine_pack::recipe::Invariant>,
) -> Result<Value, String> {
    use sledgehammer_discover::engine_pack::apply::LoadedView;
    let (base, copy, holes) = crate::harvest::copy_main_module_with_holes()?;
    let image = sledgehammer_scan::PeImage::from_mapped(&copy, base)
        .map_err(|e| format!("main module: {e}"))?;
    let rows = sledgehammer_discover::engine_pack::recipe::run(
        &LoadedView::new(&image, &holes),
        &steps,
        &invariants,
    )?;
    let unreadable: u64 = holes.iter().map(|(lo, hi)| u64::from(hi - lo)).sum();
    Ok(json!({ "columns": rows.columns, "rows": rows.rows, "unreadable_bytes": unreadable }))
}

/// One value at `addr`, from the same data `write_value` may change.
fn read_value(addr: u64, ty: ValueType) -> Result<f64, String> {
    let mem = ProcessMemory {
        module: main_module(),
    };
    let Some(mbi) = query(addr) else {
        return Err(format!("{addr:#x} is not mapped"));
    };
    if !mem.writable(&mbi) {
        return Err(format!("{addr:#x} is not writable game data"));
    }
    let mut b = [0u8; 8];
    if !mem.read(addr, &mut b[..ty.size()]) {
        return Err(format!(
            "reading {addr:#x} failed (kernel rejected address)"
        ));
    }
    Ok(ty.decode(&b))
}

fn write_value(addr: u64, ty: ValueType, value: f64) -> Result<(), String> {
    let mem = ProcessMemory {
        module: main_module(),
    };
    let Some(mbi) = query(addr) else {
        return Err(format!("{addr:#x} is not mapped"));
    };
    if !mem.writable(&mbi) {
        return Err(format!("{addr:#x} is not writable game data"));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let bytes: Vec<u8> = match ty {
        ValueType::U8 => vec![value as u8],
        ValueType::I16 => (value as i16).to_le_bytes().to_vec(),
        ValueType::I32 => (value as i32).to_le_bytes().to_vec(),
        ValueType::I64 => (value as i64).to_le_bytes().to_vec(),
        ValueType::F32 => (value as f32).to_le_bytes().to_vec(),
        ValueType::F64 => value.to_le_bytes().to_vec(),
    };
    let mut written = 0usize;
    // SAFETY: `bytes` is valid for `bytes.len()` readable bytes; the kernel checks the
    // destination range and fails the call cleanly rather than faulting into an engine VEH.
    let ok = unsafe {
        WriteProcessMemory(
            GetCurrentProcess(),
            addr as *mut std::ffi::c_void,
            bytes.as_ptr().cast(),
            bytes.len(),
            &raw mut written,
        )
    };
    if ok != 0 && written == bytes.len() {
        Ok(())
    } else {
        Err(format!(
            "writing {addr:#x} failed (kernel rejected address)"
        ))
    }
}

fn main_module() -> (u64, u64) {
    // SAFETY: A null name returns the EXE's own module handle.
    let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
    if base == 0 {
        return (0, 0);
    }
    // SAFETY: The headers of a loaded module are mapped and readable.
    let size = unsafe {
        let nt = base + u64::from((base as *const u8).add(0x3C).cast::<u32>().read_unaligned());
        u64::from((nt as *const u8).add(0x50).cast::<u32>().read_unaligned())
    };
    (base, size)
}

/// The game module's code, as it is mapped now: a packed game has it elsewhere than its file
/// says.
fn game_module((base, size): (u64, u64)) -> GameModule {
    let mut code: Vec<(u64, u64)> = Vec::new();
    let end = base.saturating_add(size);
    let mut addr = base;
    while addr < end {
        let Some(mbi) = query(addr) else { break };
        let start = mbi.BaseAddress as u64;
        let next = start.saturating_add(mbi.RegionSize as u64);
        if next <= addr {
            break;
        }
        if is_executable_page(&mbi) {
            code.push((start, next.min(end)));
        }
        addr = next;
    }
    GameModule { base, size, code }
}

fn is_executable_page(mbi: &MEMORY_BASIC_INFORMATION) -> bool {
    if mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0 {
        return false;
    }
    let prot = mbi.Protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
    matches!(
        prot,
        PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
    )
}

/// Refuses a probe of the game's own code. Probes read data; on a protected build the
/// code in memory is the unprotected copy, and an address given here is not an RVA, so
/// the caller's own check for protected sections cannot see where it points.
fn refuse_game_code(what: &str, module: (u64, u64), addr: u64, len: u64) -> Result<(), String> {
    let (base, size) = module;
    let last = addr.saturating_add(len.saturating_sub(1));
    // A probe is far smaller than a page, so its two ends name every page it touches.
    let is_code = [addr, last].into_iter().any(|at| {
        at >= base && at - base < size && query(at).is_some_and(|mbi| is_executable_page(&mbi))
    });
    if is_code {
        return Err(format!(
            "{what} refused: the address is in the game's code; probes read data only"
        ));
    }
    Ok(())
}

fn read_u64_guarded(addr: u64) -> Option<u64> {
    if !(0x1_0000..0x7FFF_FFFF_0000).contains(&addr) {
        return None;
    }
    let mut buf = [0u8; 8];
    guarded_read(addr, &mut buf).then(|| u64::from_le_bytes(buf))
}

fn looks_like_ascii_name(buf: &[u8]) -> bool {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    len >= 2 && buf[..len].iter().all(|&b| (0x20..=0x7E).contains(&b))
}

fn probe_table(
    module: (u64, u64),
    rva: u32,
    stride: u32,
    max_entries: u32,
    ptr_offset: u32,
    name_offset: Option<u32>,
    deref_first: bool,
) -> Result<Value, String> {
    let (base, size) = module;
    if base == 0 || size == 0 {
        return Err("main game module is not mapped".into());
    }
    if u64::from(rva) >= size {
        return Err(format!(
            "probe_table RVA {rva:#x} is outside the main module (size {size:#x})"
        ));
    }
    if !(8..=4096).contains(&stride) {
        return Err(format!("probe_table stride {stride} must be 8..=4096"));
    }
    if ptr_offset.saturating_add(8) > stride {
        return Err(format!(
            "probe_table ptr_offset {ptr_offset} exceeds stride {stride}"
        ));
    }
    if let Some(off) = name_offset {
        if off.saturating_add(8) > stride {
            return Err(format!(
                "probe_table name_offset {off} exceeds stride {stride}"
            ));
        }
    }
    let limit = max_entries.clamp(1, MAX_PROBE_ENTRIES);
    let root = base + u64::from(rva);
    let table_base = if deref_first {
        let Some(ptr) = read_u64_guarded(root) else {
            return Ok(json!({
                "base_valid": false,
                "entries_scanned": 0,
                "non_null_ptrs": 0,
                "module_ptrs": 0,
                "named_entries": 0,
            }));
        };
        if !(0x1_0000..0x7FFF_FFFF_0000).contains(&ptr) {
            return Ok(json!({
                "base_valid": false,
                "entries_scanned": 0,
                "non_null_ptrs": 0,
                "module_ptrs": 0,
                "named_entries": 0,
            }));
        }
        ptr
    } else {
        root
    };

    let mut entries_scanned = 0u32;
    let mut non_null_ptrs = 0u32;
    let mut module_ptrs = 0u32;
    let mut named_entries = 0u32;
    let mod_end = base.saturating_add(size);

    for idx in 0..limit {
        let entry_addr = table_base.saturating_add(u64::from(idx) * u64::from(stride));
        let Some(ptr) = read_u64_guarded(entry_addr.saturating_add(u64::from(ptr_offset))) else {
            break;
        };
        entries_scanned += 1;
        if ptr == 0 {
            continue;
        }
        let ptr_readable = query(ptr).is_some_and(|mbi| {
            mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0
        });
        if ptr_readable {
            non_null_ptrs += 1;
            if ptr >= base && ptr < mod_end {
                module_ptrs += 1;
            }
        }
        if let Some(off) = name_offset {
            let name_slot = entry_addr.saturating_add(u64::from(off));
            let mut inline = [0u8; 32];
            let inline_ok = guarded_read(name_slot, &mut inline) && looks_like_ascii_name(&inline);
            let ptr_ok = if inline_ok {
                false
            } else if let Some(str_ptr) = read_u64_guarded(name_slot) {
                let mut target = [0u8; 32];
                guarded_read(str_ptr, &mut target) && looks_like_ascii_name(&target)
            } else {
                false
            };
            if inline_ok || ptr_ok {
                named_entries += 1;
            }
        }
    }

    Ok(json!({
        "base_valid": entries_scanned > 0,
        "entries_scanned": entries_scanned,
        "non_null_ptrs": non_null_ptrs,
        "module_ptrs": module_ptrs,
        "named_entries": named_entries,
    }))
}

fn probe_memory(
    module: (u64, u64),
    rva: u32,
    deref_offsets: &[u32],
    ty: ValueType,
    count: u32,
) -> Result<Value, String> {
    let (base, size) = module;
    if base == 0 || size == 0 {
        return Err("main game module is not mapped".into());
    }
    if u64::from(rva) >= size {
        return Err(format!(
            "probe_memory RVA {rva:#x} is outside the main module (size {size:#x})"
        ));
    }
    if deref_offsets.len() > MAX_PROBE_DEREFS {
        return Err(format!(
            "probe_memory supports at most {MAX_PROBE_DEREFS} dereference hops"
        ));
    }
    if count == 0 || count > MAX_PROBE_VALUES {
        return Err(format!(
            "probe_memory count must be 1..={MAX_PROBE_VALUES}, got {count}"
        ));
    }
    let mut addr = base + u64::from(rva);
    for (hop, &off) in deref_offsets.iter().enumerate() {
        let Some(next) = read_u64_guarded(addr) else {
            return Err(format!(
                "probe_memory deref hop {hop} failed: unreadable or null pointer"
            ));
        };
        if !(0x1_0000..0x7FFF_FFFF_0000).contains(&next) {
            return Err(format!(
                "probe_memory deref hop {hop} produced null/invalid pointer"
            ));
        }
        addr = next.saturating_add(u64::from(off));
    }
    let elem_size = ty.size();
    let whole = u64::from(count) * elem_size as u64;
    refuse_game_code("probe_memory", module, addr, whole)?;
    let mut values = Vec::with_capacity(count as usize);
    for i in 0..count {
        let mut buf = [0u8; 8];
        let elem_addr = addr.saturating_add(u64::from(i) * elem_size as u64);
        if !guarded_read(elem_addr, &mut buf[..elem_size]) {
            return Err(format!(
                "probe_memory failed reading element {i} at resolved target"
            ));
        }
        values.push(ty.decode(&buf));
    }
    Ok(json!({
        "resolved": true,
        "count": values.len(),
        "values": values,
    }))
}

/// Read-only live structural summary of an object at `base` (`64..=1024` bytes),
/// typically the `access.base` pointer from a `live_hits` watchpoint. Returns only
/// structural metadata (vtable RVA if in main module, pointer slots, and plausible
/// non-zero `i32`/`f32` scalar slots) — never raw memory dumps or strings.
fn probe_object(module: (u64, u64), base: u64, size: u32) -> Result<Value, String> {
    if !(0x1_0000..0x7FFF_FFFF_0000).contains(&base) {
        return Err("probe_object base address is null or outside user-mode range".into());
    }
    let span = (size.clamp(64, 1024) & !7) as usize;
    refuse_game_code("probe_object", module, base, span as u64)?;
    let mut buf = vec![0u8; span];
    if !guarded_read(base, &mut buf) {
        return Err("probe_object failed: base address is not readable".into());
    }
    let (mod_base, mod_size) = module;
    let mod_end = mod_base.saturating_add(mod_size);
    let mut vtable_rva: Option<String> = None;
    let first_qword = u64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8]));
    if first_qword >= mod_base && first_qword < mod_end {
        vtable_rva = Some(format!("{:#x}", first_qword - mod_base));
    }
    let mut pointers = Vec::new();
    let mut scalars = Vec::new();
    let start_off = if vtable_rva.is_some() { 8 } else { 0 };
    let mut off = start_off;
    while off + 4 <= span {
        if off % 8 == 0 && off + 8 <= span {
            let q = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap_or([0; 8]));
            if q >= mod_base && q < mod_end {
                if pointers.len() < 32 {
                    pointers.push(json!({
                        "offset": format!("{off:#x}"),
                        "kind": "module_ptr",
                        "rva": format!("{:#x}", q - mod_base),
                    }));
                }
                off += 8;
                continue;
            }
            if (0x1_0000..0x7FFF_FFFF_0000).contains(&q) && read_u64_guarded(q).is_some() {
                if pointers.len() < 32 {
                    pointers.push(json!({
                        "offset": format!("{off:#x}"),
                        "kind": "heap_ptr",
                    }));
                }
                off += 8;
                continue;
            }
        }
        let raw = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap_or([0; 4]));
        if raw != 0 && scalars.len() < 64 {
            let as_i32 = raw as i32;
            let as_f32 = f32::from_bits(raw);
            let plausible_int = (1..=10_000_000).contains(&as_i32);
            let plausible_float = as_f32.is_finite()
                && as_f32.abs() >= 1e-3
                && as_f32.abs() <= 1_000_000.0
                && !plausible_int;
            if plausible_int || plausible_float {
                let mut slot = json!({ "offset": format!("{off:#x}") });
                if plausible_int {
                    slot["i32"] = json!(as_i32);
                }
                if plausible_float {
                    slot["f32"] = json!((f64::from(as_f32) * 1000.0).round() / 1000.0);
                }
                scalars.push(slot);
            }
        }
        off += 4;
    }
    Ok(json!({
        "size": span,
        "vtable_rva": vtable_rva,
        "pointer_count": pointers.len(),
        "pointers": pointers,
        "scalar_count": scalars.len(),
        "scalars": scalars,
    }))
}

/// One captured 1-hop child component snapshot for [`Request::ProbeDiff`].
struct ChildSnapshot {
    parent_offset: usize,
    addr: u64,
    vtable_rva: Option<String>,
    bytes: Vec<u8>,
}

/// Stored baseline for [`Request::ProbeDiff`], kept only in memory inside the live link.
struct ObjectSnapshot {
    base: u64,
    vtable_rva: Option<String>,
    bytes: Vec<u8>,
    children: Vec<ChildSnapshot>,
}

fn validate_slot_name(raw: Option<String>) -> Result<String, String> {
    let name = raw
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_owned());
    if name.len() > 48
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(
            "slot/label must be 1..=48 ASCII letters, digits, '.', '_' or '-' characters".into(),
        );
    }
    Ok(name)
}

fn resolve_near_range(
    near: Option<u64>,
    near_radius: Option<u64>,
) -> Result<Option<(u64, u64)>, String> {
    let Some(center) = near else {
        return Ok(None);
    };
    if !(0x1_0000..0x7FFF_FFFF_0000).contains(&center) {
        return Err("near address is null or outside user-mode range".into());
    }
    let radius = near_radius
        .unwrap_or(DEFAULT_NEAR_RADIUS)
        .clamp(MIN_NEAR_RADIUS, MAX_NEAR_RADIUS);
    Ok(Some((
        center.saturating_sub(radius),
        center.saturating_add(radius),
    )))
}

fn capture_object_snapshot(
    module: (u64, u64),
    base: u64,
    size: u32,
    follow_pointers: bool,
    max_children: usize,
) -> Result<ObjectSnapshot, String> {
    if !(0x1_0000..0x7FFF_FFFF_0000).contains(&base) {
        return Err("probe_diff base address is null or outside user-mode range".into());
    }
    let span = (size.clamp(64, 1024) & !7) as usize;
    refuse_game_code("probe_diff", module, base, span as u64)?;
    let mut bytes = vec![0u8; span];
    if !guarded_read(base, &mut bytes) {
        return Err("probe_diff failed: base address is not readable".into());
    }
    let (mod_base, mod_size) = module;
    let mod_end = mod_base.saturating_add(mod_size);
    let first_q = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
    let vtable_rva = (mod_size > 0 && first_q >= mod_base && first_q < mod_end)
        .then(|| format!("{:#x}", first_q - mod_base));

    let mut children = Vec::new();
    if follow_pointers && max_children > 0 {
        let start_off = if vtable_rva.is_some() { 8 } else { 0 };
        let mut seen_addrs = std::collections::BTreeSet::new();
        seen_addrs.insert(base);
        let mut off = start_off;
        while off + 8 <= span && children.len() < max_children {
            let q = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap_or([0; 8]));
            let in_module = mod_size > 0 && q >= mod_base && q < mod_end;
            if !in_module && (0x1_0000..0x7FFF_FFFF_0000).contains(&q) && seen_addrs.insert(q) {
                let mut child_buf = vec![0u8; 256];
                if guarded_read(q, &mut child_buf) {
                    let cq = u64::from_le_bytes(child_buf[0..8].try_into().unwrap_or([0; 8]));
                    let child_vt = (mod_size > 0 && cq >= mod_base && cq < mod_end)
                        .then(|| format!("{:#x}", cq - mod_base));
                    children.push(ChildSnapshot {
                        parent_offset: off,
                        addr: q,
                        vtable_rva: child_vt,
                        bytes: child_buf,
                    });
                }
            }
            off += 8;
        }
    }

    Ok(ObjectSnapshot {
        base,
        vtable_rva,
        bytes,
        children,
    })
}

/// Requests handled by the live link, kept between connections.
struct State {
    exe_sha256: String,
    launch_id: Option<String>,
    module: (u64, u64),
    scans: BTreeMap<String, Scanner>,
    marked: Option<MarkedSearch>,
    object_snapshots: BTreeMap<String, ObjectSnapshot>,
    watcher: Option<Watcher>,
    canary: Option<CanaryBank>,
    probe: Option<ProbeBank>,
    feed: FeedRingBuffer,
    shared: Arc<Shared>,
}

impl State {
    fn handle(&mut self, req: Request) -> Result<Value, String> {
        let mem = ProcessMemory {
            module: self.module,
        };
        let place = |addr: u64| -> String {
            let (b, s) = self.module;
            if addr >= b && addr - b < s {
                format!("exe+{:#x}", addr - b)
            } else {
                "heap".into()
            }
        };
        match req {
            Request::Status => {
                let default_scan = self
                    .scans
                    .get("default")
                    .or_else(|| self.scans.values().next())
                    .map(|s| json!({ "type": s.value_type(), "candidates": s.len() }));
                let scan_slots: BTreeMap<&str, Value> = self
                    .scans
                    .iter()
                    .map(|(k, s)| {
                        (
                            k.as_str(),
                            json!({ "type": s.value_type(), "candidates": s.len() }),
                        )
                    })
                    .collect();
                let diff_snapshots: Vec<&str> =
                    self.object_snapshots.keys().map(String::as_str).collect();
                Ok(json!({
                    // SAFETY: No preconditions.
                    "pid": unsafe { GetCurrentProcessId() },
                    "exe_sha256": self.exe_sha256,
                    "launch_id": self.launch_id,
                    "module_base": format!("{:#x}", self.module.0),
                    "module_size": self.module.1,
                    "scan": default_scan,
                    "scan_slots": scan_slots,
                    "diff_snapshots": diff_snapshots,
                    "watching": self.watcher.as_ref().is_some_and(Watcher::armed),
                    "canary_armed": self.canary.as_ref().map_or(0, CanaryBank::armed_count),
                    "probe_armed": self.probe.as_ref().is_some_and(ProbeBank::is_armed),
                    "boot_canary_counts": self
                        .shared
                        .boot_canary_counts
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default(),
                    "hud_rois": self.feed.rois().len(),
                    "learned_scenes": self.feed.scenes().len(),
                    "session": self.shared.status(),
                }))
            }
            Request::ScanFirst {
                ty,
                filter,
                tolerance,
                slot,
                near,
                near_radius,
            } => {
                let slot_key = validate_slot_name(slot)?;
                let range = resolve_near_range(near, near_radius)?;
                // Drop old candidates for this slot first so their memory is not scanned.
                self.scans.remove(&slot_key);
                if self.scans.len() >= MAX_SCAN_SLOTS {
                    return Err(format!(
                        "too many active scan slots (max {MAX_SCAN_SLOTS}); reuse an existing slot name"
                    ));
                }
                let mut s = Scanner::new(ty, tolerance.unwrap_or(0.01));
                let r = s
                    .first_in_range(&mem, filter, range)
                    .map_err(|e| e.to_string())?;
                self.scans.insert(slot_key.clone(), s);
                let mut val = serde_json::to_value(r).unwrap_or_default();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("slot".into(), json!(slot_key));
                    if let Some((lo, hi)) = range {
                        obj.insert("scoped".into(), json!(true));
                        obj.insert(
                            "range".into(),
                            json!([format!("{lo:#x}"), format!("{hi:#x}")]),
                        );
                    }
                }
                Ok(val)
            }
            Request::ScanBatch {
                queries,
                near,
                near_radius,
            } => {
                if queries.is_empty() || queries.len() > MAX_BATCH_SCANS {
                    return Err(format!(
                        "scan_batch requires 1..={MAX_BATCH_SCANS} queries (got {})",
                        queries.len()
                    ));
                }
                let range = resolve_near_range(near, near_radius)?;
                let mut slots = Vec::with_capacity(queries.len());
                let mut seen = std::collections::BTreeSet::new();
                let mut specs = Vec::with_capacity(queries.len());
                for ScanBatchItem {
                    slot,
                    ty,
                    filter,
                    tolerance,
                } in queries
                {
                    let key = validate_slot_name(Some(slot))?;
                    if !seen.insert(key.clone()) {
                        return Err(format!("duplicate slot '{key}' in scan_batch"));
                    }
                    self.scans.remove(&key);
                    slots.push(key);
                    specs.push((ty, filter, tolerance.unwrap_or(0.01)));
                }
                if self.scans.len() + slots.len() > MAX_SCAN_SLOTS {
                    return Err(format!(
                        "scan_batch would exceed max {MAX_SCAN_SLOTS} active scan slots"
                    ));
                }
                let batch_results =
                    Scanner::first_batch(&mem, &specs, range).map_err(|e| e.to_string())?;
                let mut out_slots = Vec::with_capacity(batch_results.len());
                for (slot_key, (scanner, report)) in slots.into_iter().zip(batch_results) {
                    let ty = scanner.value_type();
                    self.scans.insert(slot_key.clone(), scanner);
                    out_slots.push(json!({
                        "slot": slot_key,
                        "type": ty,
                        "candidates": report.candidates,
                        "bytes_read": report.bytes_read,
                        "capped": report.capped,
                    }));
                }
                Ok(json!({
                    "batch_count": out_slots.len(),
                    "scoped": range.is_some(),
                    "slots": out_slots,
                }))
            }
            Request::Marked { marks } => {
                // The last search is dropped first, so its memory is free again.
                self.marked = None;
                let game = game_module(self.module);
                let (mut report, search) = marked_save::find(&mem, &game, &marks)?;
                for group in &mut report.groups {
                    group.class = group.vtable_rva.and_then(|rva| {
                        class_of_table(self.module, self.module.0 + u64::from(rva))
                    });
                }
                self.marked = Some(search);
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            Request::MarkedMoved { mark } => {
                let search = self
                    .marked
                    .as_ref()
                    .ok_or("no search for marks yet: start with marked")?;
                Ok(json!({ "moved": marked_save::moved(&mem, search, &mark)? }))
            }
            Request::ScanNext { filter, slot } => {
                let slot_key = validate_slot_name(slot)?;
                let s = self.scans.get_mut(&slot_key).ok_or_else(|| {
                    format!("no scan yet in slot '{slot_key}': start with scan_first")
                })?;
                let r = s.next(&mem, filter).map_err(|e| e.to_string())?;
                let mut val = serde_json::to_value(r).unwrap_or_default();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("slot".into(), json!(slot_key));
                }
                Ok(val)
            }
            Request::Candidates {
                offset,
                limit,
                slot,
            } => {
                let slot_key = validate_slot_name(slot)?;
                let s = self.scans.get(&slot_key).ok_or_else(|| {
                    format!("no scan yet in slot '{slot_key}': start with scan_first")
                })?;
                let ty = s.value_type();
                let list: Vec<Value> = s
                    .candidates(offset, limit.unwrap_or(50).min(MAX_LIST))
                    .into_iter()
                    .map(|c| {
                        let mut b = [0u8; 8];
                        let now = mem
                            .read(c.addr, &mut b[..ty.size()])
                            .then(|| ty.decode(&b));
                        json!({ "addr": format!("{:#x}", c.addr), "at_last_scan": c.value, "now": now, "where": place(c.addr) })
                    })
                    .collect();
                Ok(json!({ "slot": slot_key, "type": ty, "total": s.len(), "items": list }))
            }
            Request::Read { addr, ty } => Ok(json!({ "value": read_value(addr, ty)? })),
            Request::Write { addr, ty, value } => {
                write_value(addr, ty, value)?;
                Ok(json!({ "written": value }))
            }
            Request::Watch { specs } => {
                if self.watcher.is_none() {
                    self.watcher = Some(Watcher::new().map_err(|e| e.to_string())?);
                }
                let w = self.watcher.as_mut().ok_or("no watcher")?;
                w.arm(&specs)?;
                Ok(json!({ "armed": specs.len() }))
            }
            Request::Hits => {
                let w = self.watcher.as_ref().ok_or("nothing watched yet")?;
                let (hits, state) = w.hits();
                Ok(
                    json!({ "state": state, "hits": hits.into_iter().take(MAX_LIST).collect::<Vec<_>>() }),
                )
            }
            Request::Registries { min_objects, limit } => registries(
                &mem,
                min_objects.unwrap_or(4),
                limit.unwrap_or(MAX_LIST).min(MAX_LIST),
            ),
            Request::Walk { steps, invariants } => walk(steps, invariants),
            Request::Unwatch => {
                if let Some(w) = self.watcher.as_mut() {
                    w.disarm();
                }
                Ok(json!({ "armed": 0 }))
            }
            Request::CanaryArm { rvas } => {
                if rvas.is_empty() || rvas.len() > MAX_CANARIES {
                    return Err(format!(
                        "canary_arm accepts 1..={MAX_CANARIES} RVAs, got {}",
                        rvas.len()
                    ));
                }
                let (base, size) = self.module;
                if base == 0 || size == 0 {
                    return Err("main game module is not mapped".into());
                }
                let mut seen = std::collections::BTreeSet::new();
                for &rva in &rvas {
                    if !seen.insert(rva) {
                        return Err(format!("duplicate canary RVA {rva:#x}"));
                    }
                    if u64::from(rva) >= size {
                        return Err(format!(
                            "canary RVA {rva:#x} is outside the main module (size {size:#x})"
                        ));
                    }
                    let addr = base + u64::from(rva);
                    let Some(mbi) = query(addr) else {
                        return Err(format!("canary RVA {rva:#x} ({addr:#x}) is not mapped"));
                    };
                    if !is_executable_page(&mbi) {
                        return Err(format!(
                            "canary RVA {rva:#x} ({addr:#x}) is not in an executable page"
                        ));
                    }
                }
                if self.canary.is_none() {
                    self.canary = Some(CanaryBank::new());
                }
                let bank = self.canary.as_mut().ok_or("no canary bank")?;
                #[allow(clippy::cast_possible_truncation)]
                let targets: Vec<usize> = rvas
                    .iter()
                    .map(|&rva| (base + u64::from(rva)) as usize)
                    .collect();
                bank.arm(&targets).map_err(|e| e.to_string())?;
                Ok(json!({ "armed": rvas.len(), "rvas": rvas }))
            }
            Request::CanaryRead { reset } => {
                let bank = self.canary.as_ref().ok_or("no canaries armed")?;
                if bank.armed_count() == 0 {
                    return Err("no canaries armed".into());
                }
                let base = self.module.0;
                let counts: Vec<CanaryCount> = bank
                    .read(reset)
                    .into_iter()
                    .map(|(va, hits)| CanaryCount {
                        rva: u32::try_from((va as u64).saturating_sub(base)).unwrap_or(0),
                        hits,
                    })
                    .collect();
                Ok(json!({ "counts": counts }))
            }
            Request::CanaryDisarm => {
                if let Some(bank) = self.canary.as_mut() {
                    bank.disarm_all().map_err(|e| e.to_string())?;
                }
                Ok(json!({ "armed": 0 }))
            }
            Request::ProbeArmCapture { rva } => {
                let va = self.validate_exec_rva(rva, "probe")?;
                if self.probe.is_none() {
                    self.probe = Some(ProbeBank::new());
                }
                let bank = self.probe.as_mut().ok_or("no probe bank")?;
                bank.arm_capture_rcx(va).map_err(|e| e.to_string())?;
                Ok(json!({ "armed": true, "mode": "capture_rcx", "rva": rva }))
            }
            Request::ProbeArmReturn { rva, value } => {
                let va = self.validate_exec_rva(rva, "probe")?;
                if self.probe.is_none() {
                    self.probe = Some(ProbeBank::new());
                }
                let bank = self.probe.as_mut().ok_or("no probe bank")?;
                bank.arm_return_u64(va, value).map_err(|e| e.to_string())?;
                Ok(json!({ "armed": true, "mode": "return_override", "rva": rva }))
            }
            Request::ProbeRead => {
                let bank = self.probe.as_ref().ok_or("no behavioral probe armed")?;
                let snap = bank.read().ok_or("no behavioral probe armed")?;
                let rva =
                    u32::try_from((snap.target as u64).saturating_sub(self.module.0)).unwrap_or(0);
                let mode = match snap.kind {
                    ProbeKind::CaptureRcx => "capture_rcx",
                    ProbeKind::ReturnU64(_) => "return_override",
                };
                Ok(json!({
                    "rva": rva,
                    "mode": mode,
                    "hits": snap.hits,
                    "value": snap.value,
                    "value_nonzero": snap.value != 0,
                }))
            }
            Request::ProbeDisarm => {
                if let Some(bank) = self.probe.as_mut() {
                    bank.disarm().map_err(|e| e.to_string())?;
                }
                Ok(json!({ "armed": false }))
            }
            Request::ProbeTable {
                rva,
                stride,
                max_entries,
                ptr_offset,
                name_offset,
                deref_first,
            } => probe_table(
                self.module,
                rva,
                stride,
                max_entries.unwrap_or(64),
                ptr_offset.unwrap_or(0),
                name_offset,
                deref_first,
            ),
            Request::ProbeMemory {
                rva,
                deref_offsets,
                ty,
                count,
            } => probe_memory(self.module, rva, &deref_offsets, ty, count),
            Request::Play { script } => self.shared.play(&script),
            Request::PlayStatus => self.shared.play_status(false),
            Request::PlayStop => self.shared.play_status(true),
            Request::Screenshot {
                label,
                max_side,
                quality,
                inline,
                crop,
                thumb,
            } => {
                let shooter = self.shared.with_link(|l| Arc::clone(&l.shooter))?;
                if self.shared.has_ended() {
                    return Err("the session has ended".into());
                }
                let shot = shooter.shoot_cropped(
                    label.as_deref().unwrap_or("shot"),
                    max_side.unwrap_or(DEFAULT_MAX_SIDE),
                    quality.unwrap_or(DEFAULT_QUALITY).clamp(1, 100),
                    inline,
                    crop,
                    thumb,
                )?;
                serde_json::to_value(shot).map_err(|e| e.to_string())
            }
            Request::Thumbnail => {
                let shooter = self.shared.with_link(|l| Arc::clone(&l.shooter))?;
                if self.shared.has_ended() {
                    return Err("the session has ended".into());
                }
                let t_ms = shooter.now_ms();
                // Scaled as a picture is, so the two grids compare cell by cell.
                let (frame, _) = crate::capture::game_window_cropped(DEFAULT_MAX_SIDE, None)?;
                Ok(json!({ "t_ms": t_ms, "thumb": frame.thumbnail().to_hex() }))
            }
            Request::WaitSettled {
                timeout_ms,
                poll_ms,
                stable_ms,
                max_diff,
                max_dhash_bits,
                wait_for_change,
            } => {
                self.shared.with_link(|_| ())?;
                if self.shared.has_ended() {
                    return Err("the session has ended".into());
                }
                let timeout =
                    Duration::from_millis(timeout_ms.unwrap_or(10_000).clamp(200, 60_000));
                let poll = Duration::from_millis(poll_ms.unwrap_or(150).clamp(50, 1_000));
                let stable = Duration::from_millis(stable_ms.unwrap_or(450).clamp(100, 5_000));
                let threshold = max_diff
                    .filter(|v| v.is_finite())
                    .unwrap_or(2.5)
                    .clamp(0.1, 64.0);
                let max_bits = max_dhash_bits.unwrap_or(3).min(64);
                let started = Instant::now();
                let (mut prev, mut prev_hash) = crate::capture::game_window_thumbnail()?;
                let (baseline, baseline_hash) = (prev.clone(), prev_hash);
                let mut samples = 1u32;
                let mut saw_change = !wait_for_change;
                let mut stable_since: Option<Instant> =
                    if saw_change { Some(started) } else { None };
                let mut last_diff = 0.0f64;
                let mut peak_diff = 0.0f64;
                let mut last_bits = 0u32;
                let mut peak_bits = 0u32;
                let mut settled = false;
                while started.elapsed() < timeout {
                    if self.shared.has_ended() {
                        return Err(
                            "the session ended while waiting for the screen to settle".into()
                        );
                    }
                    std::thread::sleep(poll);
                    let Ok((curr, curr_hash)) = crate::capture::game_window_thumbnail() else {
                        stable_since = None;
                        continue;
                    };
                    samples = samples.saturating_add(1);
                    let step_diff = prev.diff_score(&curr);
                    let base_diff = baseline.diff_score(&curr);
                    let step_bits = crate::frame::distance(prev_hash, curr_hash);
                    let base_bits = crate::frame::distance(baseline_hash, curr_hash);
                    last_diff = step_diff;
                    peak_diff = peak_diff.max(step_diff).max(base_diff);
                    last_bits = step_bits;
                    peak_bits = peak_bits.max(step_bits).max(base_bits);
                    prev = curr;
                    prev_hash = curr_hash;
                    if !saw_change {
                        if base_diff >= threshold || base_bits > max_bits {
                            saw_change = true;
                            stable_since = Some(Instant::now());
                        }
                        continue;
                    }
                    // Settle when pixel diff OR layout dhash stays quiet, so animated shaders/rain
                    // with a static UI layout do not stall settle detection.
                    if step_diff <= threshold || step_bits <= max_bits {
                        let since = *stable_since.get_or_insert_with(Instant::now);
                        if since.elapsed() >= stable {
                            settled = true;
                            break;
                        }
                    } else {
                        stable_since = None;
                    }
                }
                Ok(json!({
                    "settled": settled,
                    "changed": saw_change,
                    "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "samples": samples,
                    "last_diff": (last_diff * 100.0).round() / 100.0,
                    "peak_diff": (peak_diff * 100.0).round() / 100.0,
                    "last_dhash_bits": last_bits,
                    "peak_dhash_bits": peak_bits,
                }))
            }
            Request::FocusGame => {
                self.shared.with_link(|_| ())?;
                if self.shared.has_ended() {
                    return Err("the session has ended".into());
                }
                let focused = crate::capture::focus_game_window()?;
                Ok(json!({ "focused": focused }))
            }
            Request::HudWatch {
                rois,
                learn_scene,
                clear,
            } => {
                let shooter = self.shared.with_link(|l| Arc::clone(&l.shooter))?;
                if self.shared.has_ended() {
                    return Err("the session has ended".into());
                }
                if clear {
                    self.feed.clear();
                }
                if let Some(new_rois) = rois {
                    self.feed.set_rois(new_rois)?;
                }
                let (frame, backend) = crate::capture::game_window_full()?;
                let mut telemetry = self.feed.push_frame(shooter.now_ms(), &frame, None);
                if let Some(scene_id) = learn_scene {
                    if let Some(h) = self.feed.latest_raw_dhash() {
                        self.feed.scenes_mut().learn(&scene_id, h)?;
                        telemetry.scene = Some(scene_id);
                        telemetry.scene_bits = Some(0);
                    }
                }
                Ok(json!({
                    "backend": backend,
                    "width": frame.width(),
                    "height": frame.height(),
                    "telemetry": telemetry,
                    "rois_count": self.feed.rois().len(),
                    "learned_scenes": self.feed.scenes().state_ids(),
                    "ring_samples": self.feed.sample_count(),
                }))
            }
            Request::FeedBurst {
                max_frames,
                max_side,
                inline,
            } => {
                let shooter = self.shared.with_link(|l| Arc::clone(&l.shooter))?;
                if self.shared.has_ended() {
                    return Err("the session has ended".into());
                }
                let (frame, backend) = crate::capture::game_window_full()?;
                let side = max_side.unwrap_or(640).clamp(240, 1280);
                let _ = self.feed.push_frame(shooter.now_ms(), &frame, Some(side));
                let frames = self.feed.recent_burst(max_frames.unwrap_or(4), inline);
                Ok(json!({
                    "backend": backend,
                    "count": frames.len(),
                    "frames": frames,
                }))
            }
            Request::React {
                timeout_ms,
                poll_ms,
                play_script,
                triggers,
                actions,
            } => self.handle_react(timeout_ms, poll_ms, play_script, triggers, actions, &mem),
            Request::Steer {
                move_key,
                timeout_ms,
                stuck_ms,
                turn_dx,
                triggers,
                actions,
            } => self.handle_steer(
                move_key, timeout_ms, stuck_ms, turn_dx, triggers, actions, &mem,
            ),
            Request::ProbeObject { base, size } => {
                probe_object(self.module, base, size.unwrap_or(512))
            }
            Request::ProbeDiff {
                base,
                size,
                label,
                follow_pointers,
                max_children,
                reset,
                update_baseline,
            } => self.run_probe_diff(
                base,
                size,
                label,
                follow_pointers,
                max_children,
                reset,
                update_baseline,
            ),
            Request::PointerPath {
                target,
                max_depth,
                max_offset,
                max_results,
            } => {
                if !(0x1_0000..0x7FFF_FFFF_0000).contains(&target) {
                    return Err(
                        "pointer_path target address is null or outside user-mode range".into(),
                    );
                }
                let static_regions = mem.module_writable_regions();
                let report = find_pointer_paths(
                    &mem,
                    self.module,
                    &static_regions,
                    target,
                    max_depth.unwrap_or(DEFAULT_POINTER_DEPTH),
                    max_offset.unwrap_or(DEFAULT_POINTER_MAX_OFFSET),
                    max_results.unwrap_or(DEFAULT_POINTER_RESULTS),
                    Duration::from_millis(4_500),
                );
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            Request::InputGuard { on } => {
                self.with_attachment(None, |_| self.shared.input_guard(on))
            }
            Request::GuardedInputGuard {
                pid,
                exe_sha256,
                attachment_id,
                launch_id,
            } => self.with_attachment(
                Some((pid, &exe_sha256, &attachment_id, launch_id.as_deref())),
                |_| self.shared.input_guard(true),
            ),
            Request::End => {
                let res = self.end(None);
                if res.is_ok() {
                    if let Some(bank) = self.canary.as_mut() {
                        let _ = bank.disarm_all();
                    }
                    if let Some(bank) = self.probe.as_mut() {
                        let _ = bank.disarm();
                    }
                }
                res
            }
            Request::GuardedEnd {
                pid,
                exe_sha256,
                attachment_id,
                launch_id,
            } => {
                let res = self.end(Some((
                    pid,
                    &exe_sha256,
                    &attachment_id,
                    launch_id.as_deref(),
                )));
                if res.is_ok() {
                    if let Some(bank) = self.canary.as_mut() {
                        let _ = bank.disarm_all();
                    }
                    if let Some(bank) = self.probe.as_mut() {
                        let _ = bank.disarm();
                    }
                }
                res
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_probe_diff(
        &mut self,
        base: u64,
        size: Option<u32>,
        label: Option<String>,
        follow_pointers: Option<bool>,
        max_children: Option<u32>,
        reset: bool,
        update_baseline: Option<bool>,
    ) -> Result<Value, String> {
        let key = validate_slot_name(label)?;
        let follow = follow_pointers.unwrap_or(true);
        let max_ch = max_children.map_or(DEFAULT_DIFF_CHILDREN, |n| {
            (n as usize).min(MAX_DIFF_CHILDREN)
        });
        let snap = capture_object_snapshot(self.module, base, size.unwrap_or(512), follow, max_ch)?;
        let prev = if reset {
            self.object_snapshots.remove(&key);
            None
        } else {
            self.object_snapshots.get(&key)
        };

        let Some(old) = prev.filter(|p| p.base == snap.base) else {
            if self.object_snapshots.len() >= MAX_DIFF_SNAPSHOTS
                && !self.object_snapshots.contains_key(&key)
            {
                if let Some(first_key) = self.object_snapshots.keys().next().cloned() {
                    self.object_snapshots.remove(&first_key);
                }
            }
            let reply = json!({
                "mode": "baseline",
                "label": key,
                "base": format!("{:#x}", snap.base),
                "size": snap.bytes.len(),
                "vtable_rva": snap.vtable_rva,
                "children_captured": snap.children.len(),
                "next": "perform one gameplay action (sprint, cast, spend, take damage), then call live_probe_diff again with the same base and label to see only the fields that changed",
            });
            self.object_snapshots.insert(key, snap);
            return Ok(reply);
        };

        let (mut field_changes, mut pointer_changes) = diff_object_bytes(
            snap.base,
            &old.bytes,
            &snap.bytes,
            self.module,
            None,
            None,
            64,
        );
        let mut children_diffed = 0usize;
        for old_ch in &old.children {
            if let Some(new_ch) = snap
                .children
                .iter()
                .find(|c| c.parent_offset == old_ch.parent_offset && c.addr == old_ch.addr)
            {
                children_diffed += 1;
                let budget = 128usize.saturating_sub(field_changes.len());
                if budget == 0 {
                    break;
                }
                let (cf, cp) = diff_object_bytes(
                    new_ch.addr,
                    &old_ch.bytes,
                    &new_ch.bytes,
                    self.module,
                    Some(new_ch.parent_offset),
                    new_ch.vtable_rva.as_deref(),
                    budget,
                );
                field_changes.extend(cf);
                pointer_changes.extend(cp);
            }
        }
        let reply = json!({
            "mode": "diff",
            "label": key,
            "base": format!("{:#x}", snap.base),
            "size": snap.bytes.len(),
            "vtable_rva": snap.vtable_rva,
            "children_diffed": children_diffed,
            "changed_fields_count": field_changes.len(),
            "changed_fields": field_changes,
            "pointer_changes_count": pointer_changes.len(),
            "pointer_changes": pointer_changes,
        });
        if update_baseline.unwrap_or(true) {
            self.object_snapshots.insert(key, snap);
        }
        Ok(reply)
    }

    fn current_watch_hits_total(&self) -> u64 {
        self.watcher.as_ref().map_or(0, |w| {
            let (_, st) = w.hits();
            st.totals.iter().copied().sum()
        })
    }

    fn poll_trigger_memory(&self, triggers: &[ReactTrigger]) -> BTreeMap<u64, f64> {
        let mut out = BTreeMap::new();
        for trig in triggers {
            if let ReactTrigger::MemoryDelta { addr, ty, .. } = trig {
                if let Ok(val) = read_value(*addr, *ty) {
                    out.insert(*addr, val);
                }
            }
        }
        out
    }

    fn validate_react_actions(
        &self,
        actions: &[ReactAction],
        allow_input: bool,
    ) -> Result<(), String> {
        use sledgehammer_trace::script::{check_ai_input, Step as PlayStep};
        if actions.len() > MAX_REACT_ACTIONS {
            return Err(format!(
                "at most {MAX_REACT_ACTIONS} reflex actions may be registered"
            ));
        }
        let needs_input = actions
            .iter()
            .any(|a| matches!(a, ReactAction::PauseGame | ReactAction::PressKey { .. }));
        if needs_input {
            if !allow_input {
                return Err(
                    "reflex action sends input, but this session does not allow input".into(),
                );
            }
            if self.shared.guard.latched() {
                return Err(
                    "foreign input: the owner touched the controls, so this session sends no more input"
                        .into(),
                );
            }
            if self.shared.held.load(Ordering::Acquire) {
                return Err(
                    "the developer is holding input (Pause): wait until they press Pause again"
                        .into(),
                );
            }
        }
        for action in actions {
            if let ReactAction::PressKey { key } = action {
                check_ai_input(&[PlayStep {
                    press: Some(key.clone()),
                    ms: Some(80),
                    ..PlayStep::default()
                }])?;
            }
        }
        Ok(())
    }

    fn execute_react_actions(
        &mut self,
        actions: &[ReactAction],
        mem: &ProcessMemory,
    ) -> Vec<Value> {
        use sledgehammer_trace::script::{Script, Step as PlayStep};
        let mut results = Vec::with_capacity(actions.len());
        for action in actions {
            match action {
                ReactAction::StopPlay => {
                    let out = self.shared.play_status(true);
                    results.push(json!({
                        "action": "stop_play",
                        "ok": out.is_ok(),
                        "result": out.unwrap_or_else(|e| json!({ "error": e })),
                    }));
                }
                ReactAction::ScanNext { slot, filter } => {
                    let res = validate_slot_name(slot.clone()).and_then(|key| {
                        let s = self.scans.get_mut(&key).ok_or_else(|| {
                            format!("no scan yet in slot '{key}': start with scan_first")
                        })?;
                        let report = s.next(mem, *filter).map_err(|e| e.to_string())?;
                        let mut v = serde_json::to_value(report).unwrap_or_default();
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("slot".into(), json!(key));
                        }
                        Ok(v)
                    });
                    results.push(match res {
                        Ok(v) => json!({ "action": "scan_next", "ok": true, "result": v }),
                        Err(e) => json!({ "action": "scan_next", "ok": false, "error": e }),
                    });
                }
                ReactAction::ProbeDiff {
                    base,
                    size,
                    label,
                    follow_pointers,
                    max_children,
                } => {
                    let res = self.run_probe_diff(
                        *base,
                        *size,
                        label.clone(),
                        *follow_pointers,
                        *max_children,
                        false,
                        Some(true),
                    );
                    results.push(match res {
                        Ok(v) => json!({ "action": "probe_diff", "ok": true, "result": v }),
                        Err(e) => json!({ "action": "probe_diff", "ok": false, "error": e }),
                    });
                }
                ReactAction::CanarySnapshot { reset } => {
                    let res = self
                        .canary
                        .as_ref()
                        .filter(|b| b.armed_count() > 0)
                        .ok_or_else(|| "no canaries armed".to_owned())
                        .map(|bank| {
                            let base = self.module.0;
                            let counts: Vec<CanaryCount> = bank
                                .read(*reset)
                                .into_iter()
                                .map(|(va, hits)| CanaryCount {
                                    rva: u32::try_from((va as u64).saturating_sub(base))
                                        .unwrap_or(0),
                                    hits,
                                })
                                .collect();
                            json!({ "counts": counts })
                        });
                    results.push(match res {
                        Ok(v) => json!({ "action": "canary_snapshot", "ok": true, "result": v }),
                        Err(e) => json!({ "action": "canary_snapshot", "ok": false, "error": e }),
                    });
                }
                ReactAction::PauseGame => {
                    let _ = self.shared.play_status(true);
                    let script = Script {
                        name: "react_pause".into(),
                        steps: vec![PlayStep {
                            press: Some("ESC".into()),
                            ms: Some(60),
                            ..PlayStep::default()
                        }],
                    };
                    let res = self.shared.play(&script);
                    results.push(match res {
                        Ok(v) => json!({ "action": "pause_game", "ok": true, "result": v }),
                        Err(e) => json!({ "action": "pause_game", "ok": false, "error": e }),
                    });
                }
                ReactAction::PressKey { key } => {
                    let _ = self.shared.play_status(true);
                    let script = Script {
                        name: format!("react_key_{key}"),
                        steps: vec![PlayStep {
                            press: Some(key.clone()),
                            ms: Some(80),
                            ..PlayStep::default()
                        }],
                    };
                    let res = self.shared.play(&script);
                    results.push(match res {
                        Ok(v) => {
                            json!({ "action": "press_key", "key": key, "ok": true, "result": v })
                        }
                        Err(e) => {
                            json!({ "action": "press_key", "key": key, "ok": false, "error": e })
                        }
                    });
                }
                ReactAction::CaptureBurst => {
                    let frames = self.feed.recent_burst(4, false);
                    results.push(json!({
                        "action": "capture_burst",
                        "ok": true,
                        "buffered_frames": frames.len(),
                    }));
                }
            }
        }
        results
    }

    fn handle_react(
        &mut self,
        timeout_ms: Option<u64>,
        poll_ms: Option<u64>,
        play_script: Option<sledgehammer_trace::script::Script>,
        triggers: Vec<ReactTrigger>,
        actions: Vec<ReactAction>,
        mem: &ProcessMemory,
    ) -> Result<Value, String> {
        let (shooter, allow_input) = self
            .shared
            .with_link(|l| (Arc::clone(&l.shooter), l.input))?;
        if self.shared.has_ended() {
            return Err("the session has ended".into());
        }
        if triggers.is_empty() || triggers.len() > MAX_REACT_TRIGGERS {
            return Err(format!(
                "live_react requires 1..={MAX_REACT_TRIGGERS} triggers (got {})",
                triggers.len()
            ));
        }
        self.validate_react_actions(&actions, allow_input)?;

        let (base_frame, backend) = crate::capture::game_window_full()?;
        let mut last_telemetry = self
            .feed
            .push_frame(shooter.now_ms(), &base_frame, Some(480));
        let base_dhash = self.feed.latest_raw_dhash().unwrap_or(0);
        let base_watch = self.current_watch_hits_total();
        let base_mem = self.poll_trigger_memory(&triggers);
        let baseline =
            ReactBaseline::from_telemetry(&last_telemetry, base_dhash, base_watch, base_mem);

        let started_play = if let Some(ref script) = play_script {
            self.shared.play(script)?;
            true
        } else {
            false
        };

        let timeout = Duration::from_millis(
            timeout_ms
                .unwrap_or(10_000)
                .clamp(200, MAX_REACT_TIMEOUT_MS),
        );
        let poll = Duration::from_millis(poll_ms.unwrap_or(33).clamp(20, 250));
        let started = Instant::now();
        let mut last_kf = started;
        let mut samples = 1u32;

        while started.elapsed() < timeout {
            if self.shared.has_ended() {
                if started_play {
                    let _ = self.shared.play_status(true);
                }
                return Err("the session ended during live_react".into());
            }
            if self.shared.guard.latched() {
                break;
            }
            let left = timeout.saturating_sub(started.elapsed());
            std::thread::sleep(poll.min(left));
            let Ok((frame, _)) = crate::capture::game_window_full() else {
                continue;
            };
            let kf_side = if last_kf.elapsed() >= Duration::from_millis(250) {
                last_kf = Instant::now();
                Some(480)
            } else {
                None
            };
            let telemetry = self.feed.push_frame(shooter.now_ms(), &frame, kf_side);
            let cur_dhash = self.feed.latest_raw_dhash().unwrap_or(0);
            let cur_watch = self.current_watch_hits_total();
            let cur_mem = self.poll_trigger_memory(&triggers);
            samples = samples.saturating_add(1);
            last_telemetry = telemetry.clone();

            if let Some(matched) = evaluate_triggers(
                &triggers, &baseline, &telemetry, cur_dhash, cur_watch, &cur_mem,
            ) {
                if kf_side.is_none() {
                    self.feed.push_keyframe(telemetry.clone(), &frame, 640);
                }
                let action_results = self.execute_react_actions(&actions, mem);
                return Ok(json!({
                    "triggered": true,
                    "backend": backend,
                    "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    "samples": samples,
                    "trigger": matched,
                    "telemetry": telemetry,
                    "action_results": action_results,
                }));
            }
        }

        if started_play {
            let _ = self.shared.play_status(true);
        }
        Ok(json!({
            "triggered": false,
            "backend": backend,
            "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "samples": samples,
            "trigger": Value::Null,
            "telemetry": last_telemetry,
            "action_results": [],
            "guard_latched": self.shared.guard.latched(),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_steer(
        &mut self,
        move_key: Option<String>,
        timeout_ms: Option<u64>,
        stuck_ms: Option<u64>,
        turn_dx: Option<i32>,
        triggers: Vec<ReactTrigger>,
        actions: Vec<ReactAction>,
        mem: &ProcessMemory,
    ) -> Result<Value, String> {
        use sledgehammer_trace::script::{check_ai_input, Script, Step as PlayStep};
        let (shooter, allow_input) = self
            .shared
            .with_link(|l| (Arc::clone(&l.shooter), l.input))?;
        if self.shared.has_ended() {
            return Err("the session has ended".into());
        }
        if !allow_input {
            return Err(
                "this session may look but not play: the developer did not allow input".into(),
            );
        }
        if triggers.len() > MAX_REACT_TRIGGERS {
            return Err(format!(
                "live_steer accepts at most {MAX_REACT_TRIGGERS} triggers (got {})",
                triggers.len()
            ));
        }
        let key = move_key
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "W".to_owned());
        check_ai_input(&[PlayStep {
            hold: Some(key.clone()),
            ms: Some(1_000),
            ..PlayStep::default()
        }])?;
        self.validate_react_actions(&actions, allow_input)?;

        let timeout = Duration::from_millis(timeout_ms.unwrap_or(6_000).clamp(500, 15_000));
        let stuck_dur = Duration::from_millis(stuck_ms.unwrap_or(700).clamp(250, 5_000));
        let raw_dx = turn_dx.unwrap_or(180).clamp(-900, 900);
        let base_turn = if raw_dx == 0 { 180 } else { raw_dx };

        let (base_frame, backend) = crate::capture::game_window_full()?;
        let mut last_telemetry = self
            .feed
            .push_frame(shooter.now_ms(), &base_frame, Some(480));
        let base_dhash = self.feed.latest_raw_dhash().unwrap_or(0);
        let base_watch = self.current_watch_hits_total();
        let base_mem = self.poll_trigger_memory(&triggers);
        let baseline =
            ReactBaseline::from_telemetry(&last_telemetry, base_dhash, base_watch, base_mem);

        let initial_script = Script {
            name: "live_steer_forward".into(),
            steps: vec![PlayStep {
                hold: Some(key.clone()),
                ms: Some(u64::try_from(timeout.as_millis()).unwrap_or(6_000) + 500),
                ..PlayStep::default()
            }],
        };
        self.shared.play(&initial_script)?;

        let poll = Duration::from_millis(33);
        let started = Instant::now();
        let mut last_kf = started;
        let mut stuck_since: Option<Instant> = None;
        let mut last_unstuck = Instant::now() - Duration::from_secs(5);
        let mut unstuck_count = 0u32;
        let mut samples = 1u32;

        while started.elapsed() < timeout {
            if self.shared.has_ended()
                || self.shared.guard.latched()
                || self.shared.held.load(Ordering::Acquire)
            {
                break;
            }
            let left = timeout.saturating_sub(started.elapsed());
            std::thread::sleep(poll.min(left));
            let Ok((frame, _)) = crate::capture::game_window_full() else {
                stuck_since = None;
                continue;
            };
            let kf_side = if last_kf.elapsed() >= Duration::from_millis(300) {
                last_kf = Instant::now();
                Some(480)
            } else {
                None
            };
            let telemetry = self.feed.push_frame(shooter.now_ms(), &frame, kf_side);
            let cur_dhash = self.feed.latest_raw_dhash().unwrap_or(0);
            let cur_watch = self.current_watch_hits_total();
            let cur_mem = self.poll_trigger_memory(&triggers);
            samples = samples.saturating_add(1);
            last_telemetry = telemetry.clone();

            if !triggers.is_empty() {
                if let Some(matched) = evaluate_triggers(
                    &triggers, &baseline, &telemetry, cur_dhash, cur_watch, &cur_mem,
                ) {
                    let _ = self.shared.play_status(true);
                    if kf_side.is_none() {
                        self.feed.push_keyframe(telemetry.clone(), &frame, 640);
                    }
                    let action_results = self.execute_react_actions(&actions, mem);
                    return Ok(json!({
                        "triggered": true,
                        "backend": backend,
                        "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        "samples": samples,
                        "unstuck_count": unstuck_count,
                        "trigger": matched,
                        "telemetry": telemetry,
                        "action_results": action_results,
                    }));
                }
            }

            if telemetry.step_diff < 1.5 && telemetry.step_dhash_bits <= 2 {
                let since = *stuck_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= stuck_dur
                    && last_unstuck.elapsed() >= Duration::from_millis(900)
                {
                    unstuck_count = unstuck_count.saturating_add(1);
                    stuck_since = None;
                    last_unstuck = Instant::now();
                    let _ = self.shared.play_status(true);
                    let remaining_ms =
                        u64::try_from(timeout.saturating_sub(started.elapsed()).as_millis())
                            .unwrap_or(500)
                            .max(250);
                    let strafe = if (unstuck_count & 1) == 1 { "D" } else { "A" };
                    let dx = if (unstuck_count & 1) == 1 {
                        base_turn
                    } else {
                        -base_turn
                    };
                    let recover = Script {
                        name: format!("live_steer_unstuck_{unstuck_count}"),
                        steps: vec![
                            PlayStep {
                                hold: Some(strafe.into()),
                                ms: Some(260),
                                ..PlayStep::default()
                            },
                            PlayStep {
                                mouse_move: Some([dx, 0]),
                                ..PlayStep::default()
                            },
                            PlayStep {
                                hold: Some(key.clone()),
                                ms: Some(remaining_ms + 400),
                                ..PlayStep::default()
                            },
                        ],
                    };
                    if self.shared.play(&recover).is_err() {
                        break;
                    }
                }
            } else {
                stuck_since = None;
            }
        }

        let _ = self.shared.play_status(true);
        Ok(json!({
            "triggered": false,
            "backend": backend,
            "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            "samples": samples,
            "unstuck_count": unstuck_count,
            "trigger": Value::Null,
            "telemetry": last_telemetry,
            "action_results": [],
            "guard_latched": self.shared.guard.latched(),
        }))
    }

    fn validate_exec_rva(&self, rva: u32, label: &str) -> Result<usize, String> {
        let (base, size) = self.module;
        if base == 0 || size == 0 {
            return Err("main game module is not mapped".into());
        }
        if rva == 0 || u64::from(rva) >= size {
            return Err(format!(
                "{label} RVA {rva:#x} is outside the main module (size {size:#x})"
            ));
        }
        let addr = base + u64::from(rva);
        let Some(mbi) = query(addr) else {
            return Err(format!("{label} RVA {rva:#x} ({addr:#x}) is not mapped"));
        };
        if !is_executable_page(&mbi) {
            return Err(format!(
                "{label} RVA {rva:#x} ({addr:#x}) is not in an executable page"
            ));
        }
        #[allow(clippy::cast_possible_truncation)]
        Ok(addr as usize)
    }

    fn end(&self, expected: Option<(u32, &str, &str, Option<&str>)>) -> Result<Value, String> {
        self.with_attachment(expected, |session| {
            let mut play = self
                .shared
                .play
                .lock()
                .map_err(|_| "session state is poisoned")?;
            if let Some(play) = play.as_mut() {
                play.stop();
            }
            if !self.shared.ended.swap(true, Ordering::AcqRel) {
                session.events.push("session", "ended by the AI");
            }
            Ok(json!({"ended": true}))
        })
    }

    fn with_attachment(
        &self,
        expected: Option<(u32, &str, &str, Option<&str>)>,
        apply: impl FnOnce(&SessionLink) -> Result<Value, String>,
    ) -> Result<Value, String> {
        // Serialize verification and application against attach_session. Do not
        // call play_status here because it would acquire link a second time.
        let slot = self
            .shared
            .link
            .lock()
            .map_err(|_| "session state is poisoned")?;
        let (id, session) = slot.as_ref().ok_or(NOT_A_SESSION)?;
        if expected.is_none() && self.launch_id.is_some() {
            return Err("an Autopilot launch requires a guarded command".into());
        }
        if let Some((pid, sha, generation, launch)) = expected {
            if pid != std::process::id()
                || self.exe_sha256.is_empty()
                || !sha.eq_ignore_ascii_case(&self.exe_sha256)
                || generation != id
                || launch != self.launch_id.as_deref()
                || self.shared.has_ended()
            {
                return Err("guarded command refused: the session changed".into());
            }
        }
        apply(session)
    }
}

/// The pipe server.
pub struct LiveServer {
    name: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    shared: Arc<Shared>,
    hold_thread: Option<JoinHandle<()>>,
}

/// Each press of the developer's key in the game holds or releases the session's
/// input, and says so in the trace.
fn watch_hold(shared: &Shared, stop: &AtomicBool, events: &EventSink) {
    let mut was_down = false;
    while !stop.load(Ordering::Acquire) {
        let down = game_has_focus() && key_down(HOLD_KEY);
        if down && !was_down {
            let held = !shared.held.load(Ordering::Acquire);
            shared.held.store(held, Ordering::Release);
            events.push(
                "session",
                if held {
                    "input held by the developer"
                } else {
                    "input released by the developer"
                },
            );
        }
        was_down = down;
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

impl LiveServer {
    /// Opens `\\.\pipe\<name>` on its own thread. `exe` (the game EXE on disk) is hashed
    /// and reported to clients so they can check they hold the matching build.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn start(name: &str, exe: std::path::PathBuf) -> std::io::Result<Self> {
        Self::start_with_launch_id(name, exe, None)
    }

    /// Opens `\\.\pipe\<name>` on its own thread with an optional explicit Autopilot
    /// launch marker (`launch_id`), falling back to `SLEDGEHAMMER_AUTOPILOT_LAUNCH` from
    /// the process environment when `launch_id` is `None`.
    ///
    /// Passing `launch_id` explicitly through the per-launch scratch `plan.json` allows
    /// Steam and other brokered game launchers (which do not inherit environment variables
    /// from the harness process) to complete Autopilot's launch-ownership handshake.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn start_with_launch_id(
        name: &str,
        exe: std::path::PathBuf,
        launch_id: Option<String>,
    ) -> std::io::Result<Self> {
        let resolved_launch_id = launch_id.filter(|s| !s.is_empty()).or_else(|| {
            std::env::var("SLEDGEHAMMER_AUTOPILOT_LAUNCH")
                .ok()
                .filter(|s| !s.is_empty())
        });
        let path = format!(r"\\.\pipe\{name}");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let shared = Arc::new(Shared::default());
        let for_thread = Arc::clone(&shared);
        let pipe = wide(&path);
        let thread = std::thread::Builder::new()
            .name("sledgehammer-live".into())
            .spawn(move || {
                let mut state = State {
                    exe_sha256: crate::sampler::sha256_file(&exe).unwrap_or_default(),
                    launch_id: resolved_launch_id,
                    module: main_module(),
                    scans: BTreeMap::new(),
                    marked: None,
                    object_snapshots: BTreeMap::new(),
                    watcher: None,
                    canary: None,
                    probe: None,
                    feed: FeedRingBuffer::default(),
                    shared: for_thread,
                };
                let listen = || {
                    // SAFETY: A new local, byte-mode pipe instance; owned by the loop below.
                    unsafe {
                        CreateNamedPipeW(
                            pipe.as_ptr(),
                            PIPE_ACCESS_DUPLEX,
                            PIPE_TYPE_BYTE
                                | PIPE_READMODE_BYTE
                                | PIPE_WAIT
                                | PIPE_REJECT_REMOTE_CLIENTS,
                            PIPE_UNLIMITED_INSTANCES,
                            1 << 20,
                            64 * 1024,
                            0,
                            std::ptr::null(),
                        )
                    }
                };
                let mut spare = listen();
                while !flag.load(Ordering::Acquire) {
                    let h = std::mem::replace(&mut spare, INVALID_HANDLE_VALUE);
                    if h == INVALID_HANDLE_VALUE {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        spare = listen();
                        continue;
                    }
                    // SAFETY: Waits for a client on our own pipe handle.
                    let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0
                        // SAFETY: No preconditions.
                        || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                    // The next instance listens before this one answers and closes, so the
                    // pipe's name is never gone between two clients: a request sent right
                    // after another connects at once and waits its turn here.
                    spare = listen();
                    // SAFETY: We own `h`; the file closes it.
                    let file = unsafe { File::from_raw_handle(h) };
                    if ok && !flag.load(Ordering::Acquire) {
                        serve(&file, &mut state);
                    }
                    let _ = file.sync_all();
                }
                if spare != INVALID_HANDLE_VALUE {
                    // SAFETY: Our own handle, given to nothing else.
                    unsafe { CloseHandle(spare) };
                }
                if let Some(mut w) = state.watcher.take() {
                    w.disarm();
                }
                if let Some(mut c) = state.canary.take() {
                    let _ = c.disarm_all();
                }
                // Nothing the session held down stays down.
                let _ = state.shared.play_status(true);
            })?;
        Ok(Self {
            name: path,
            stop,
            thread: Some(thread),
            shared,
            hold_thread: None,
        })
    }

    /// Records boot-phase passive canary counts captured between Stage 0 and Stage 1
    /// so `status` reports them over the live link.
    pub fn set_boot_canary_counts(&self, counts: Vec<CanaryCount>) {
        if let Ok(mut slot) = self.shared.boot_canary_counts.lock() {
            *slot = counts;
        }
    }

    /// Turns the recording into an AI-run session: from now on the link answers
    /// `play` (when `link.input` is set), `screenshot` and `end`. Called by the
    /// developer's harness; a second call replaces the link.
    ///
    /// # Errors
    /// The thread that watches the developer's hold key could not be started.
    pub fn attach_session(&mut self, link: SessionLink) -> std::io::Result<()> {
        if link.input && self.hold_thread.is_none() {
            let (shared, stop, events) = (
                Arc::clone(&self.shared),
                Arc::clone(&self.stop),
                link.events.clone(),
            );
            self.hold_thread = Some(
                std::thread::Builder::new()
                    .name("sledgehammer-hold".into())
                    .spawn(move || watch_hold(&shared, &stop, &events))?,
            );
        }
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let mut slot = self
            .shared
            .link
            .lock()
            .map_err(|_| std::io::Error::other("session state is poisoned"))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?
            .as_nanos();
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        *slot = Some((format!("{stamp:x}-{serial:x}"), link));
        Ok(())
    }

    /// `true` once a client has ended the session with `end`.
    #[must_use]
    pub fn session_ended(&self) -> bool {
        self.shared.has_ended()
    }

    /// Plays started and pictures taken in this session so far.
    #[must_use]
    pub fn session_counts(&self) -> (u64, u32) {
        (
            self.shared.plays.load(Ordering::Acquire),
            self.shared
                .with_link(|l| l.shooter.count())
                .unwrap_or_default(),
        )
    }

    /// Ends the session from the game's side (the recording's time limit, or the game
    /// exiting): later `play` and `screenshot` requests are refused, and the play in
    /// progress is stopped and given a moment (at most a quarter of a second) to
    /// release every key it holds. It does not join the play's thread, which could
    /// hang the exit of the game.
    pub fn end_session(&self) {
        self.shared.ended.store(true, Ordering::Release);
        self.shared.release_input();
    }

    /// Stops the server and disarms any watchpoints.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wake the waiting ConnectNamedPipe with a connection of our own.
        let path = wide(&self.name);
        // SAFETY: Opens our own pipe; closed right away.
        let h = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE {
            // SAFETY: Our own handle.
            unsafe { CloseHandle(h) };
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.hold_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve(file: &File, state: &mut State) {
    let mut line = String::new();
    if BufReader::new(file.take(MAX_REQUEST))
        .read_line(&mut line)
        .is_err()
    {
        return;
    }
    let reply = match serde_json::from_str::<Request>(line.trim()) {
        Ok(req) => match state.handle(req) {
            Ok(mut v) => {
                v["ok"] = json!(true);
                v
            }
            Err(e) => json!({ "ok": false, "error": e }),
        },
        Err(e) => json!({ "ok": false, "error": format!("bad request: {e}") }),
    };
    let mut out = serde_json::to_vec(&reply).unwrap_or_default();
    out.push(b'\n');
    let mut w = file;
    let _ = w.write_all(&out);
}

#[cfg(test)]
mod state_tests {
    use super::*;

    fn state() -> State {
        State {
            exe_sha256: "a".repeat(64),
            launch_id: Some("b".repeat(32)),
            module: (0, 0),
            scans: BTreeMap::new(),
            marked: None,
            object_snapshots: BTreeMap::new(),
            watcher: None,
            canary: None,
            probe: None,
            feed: FeedRingBuffer::default(),
            shared: Arc::new(Shared::default()),
        }
    }

    #[test]
    fn a_reconnected_end_cannot_touch_another_attachment() {
        let mut state = state();
        let events = EventSink::default();
        let link = SessionLink {
            events: events.clone(),
            trace: PathBuf::new(),
            shooter: Arc::new(Shooter::new(
                PathBuf::new(),
                "fake",
                std::time::Instant::now(),
            )),
            input: false,
        };
        *state.shared.link.lock().unwrap() = Some(("new".into(), link));
        assert!(state.end(None).is_err());
        let pid = std::process::id();
        assert!(state
            .handle(Request::GuardedInputGuard {
                pid,
                exe_sha256: state.exe_sha256.clone(),
                attachment_id: "old".into(),
                launch_id: state.launch_id.clone(),
            })
            .is_err());
        assert!(!state.shared.guard.state().on);
        assert!(state.shared.guard_hook.lock().unwrap().is_none());
        let hash = state.exe_sha256.as_str();
        let marker = state.launch_id.as_deref();
        for wrong in [
            (pid, hash, "old", marker),
            (0, hash, "new", marker),
            (pid, "wrong", "new", marker),
            (pid, hash, "new", None),
        ] {
            assert!(state.end(Some(wrong)).is_err());
            assert!(!state.shared.has_ended());
            assert!(events.drain().is_empty());
        }
        assert_eq!(
            state.end(Some((pid, hash, "new", marker))).unwrap()["ended"],
            true
        );
        assert!(state.shared.has_ended());
        assert_eq!(events.drain().len(), 1);
    }

    /// MinHook, except that taking a hook off fails while `stuck` is set.
    struct StuckDisable(Arc<AtomicBool>);

    impl sledgehammer_hook::HookBackend for StuckDisable {
        fn create(
            &self,
            target: usize,
            detour: usize,
        ) -> Result<usize, sledgehammer_hook::HookError> {
            sledgehammer_hook::MinHookBackend.create(target, detour)
        }
        fn enable(&self, target: usize) -> Result<(), sledgehammer_hook::HookError> {
            sledgehammer_hook::MinHookBackend.enable(target)
        }
        fn disable(&self, target: usize) -> Result<(), sledgehammer_hook::HookError> {
            if self.0.load(Ordering::Acquire) {
                return Err(sledgehammer_hook::HookError::new(
                    sledgehammer_hook::HookErrorKind::MemoryProtect,
                    "stuck",
                ));
            }
            sledgehammer_hook::MinHookBackend.disable(target)
        }
    }

    #[test]
    fn a_check_that_cannot_be_taken_off_is_never_reported_as_off() {
        #[inline(never)]
        extern "C" fn watched(x: u64) -> u64 {
            std::hint::black_box(std::hint::black_box(x).wrapping_mul(3).wrapping_add(21))
        }
        #[inline(never)]
        extern "C" fn probed(x: u64) -> u64 {
            std::hint::black_box(std::hint::black_box(x).wrapping_mul(5).wrapping_add(22))
        }
        let stuck = Arc::new(AtomicBool::new(true));
        let mut canary = CanaryBank::with_backend(Box::new(StuckDisable(Arc::clone(&stuck))));
        canary.arm(&[watched as *const () as usize]).unwrap();
        let mut probe = ProbeBank::with_backend(Box::new(StuckDisable(Arc::clone(&stuck))));
        probe
            .arm_return_u64(probed as *const () as usize, 1)
            .unwrap();
        let mut state = State {
            canary: Some(canary),
            probe: Some(probe),
            ..state()
        };

        // The host asks three times before it stops the run, so every answer must say it.
        for _ in 0..3 {
            assert!(state.handle(Request::CanaryDisarm).is_err());
            assert!(state.handle(Request::ProbeDisarm).is_err());
        }
        let status = state.handle(Request::Status).unwrap();
        assert_eq!(status["canary_armed"], 1);
        assert_eq!(status["probe_armed"], true);

        stuck.store(false, Ordering::Release);
        assert_eq!(state.handle(Request::CanaryDisarm).unwrap()["armed"], 0);
        assert_eq!(state.handle(Request::ProbeDisarm).unwrap()["armed"], false);
        let status = state.handle(Request::Status).unwrap();
        assert_eq!(status["canary_armed"], 0);
        assert_eq!(status["probe_armed"], false);
    }
}
