//! The live link (Windows only): a named pipe inside the game that `sledgehammer-mcp`
//! talks to while someone plays, for value scans and hardware watchpoints. See
//! [`crate::protocol`] for the messages and [`crate::memscan`] for the scanner.
//!
//! The pipe accepts local clients only, one request per connection.

#![allow(unsafe_code)] // Pipes, page queries and guarded memory access are FFI.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::FromRawHandle;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use serde_json::{json, Value};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING, PIPE_ACCESS_DUPLEX};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadStackLimits,
};

use sledgehammer_discover::live_registry::{read_registries, ModuleMap, RegistryOptions};
use sledgehammer_discover::reflection_live::{GuardedMemory, MemoryReadError};

use crate::memscan::{Memory, Scanner, ValueType};
use crate::protocol::Request;
use crate::watch::Watcher;

/// Longest request line accepted.
const MAX_REQUEST: u64 = 64 * 1024;
/// Most candidates listed per request.
const MAX_LIST: usize = 200;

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
        mbi.State == MEM_COMMIT
            && mbi.Protect & WRITABLE != 0
            && mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS) == 0
            && (mbi.Type == MEM_PRIVATE
                || (mbi.Type == MEM_IMAGE && mbi.AllocationBase as u64 == self.module.0))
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

/// Reads the registries of the main module from its descriptor objects.
fn registries(mem: &ProcessMemory, min_objects: usize, limit: usize) -> Result<Value, String> {
    let map = {
        let (base, copy, _) = crate::harvest::copy_main_module()?;
        let image = sledgehammer_scan::PeImage::from_mapped(&copy, base)
            .map_err(|e| format!("main module: {e}"))?;
        ModuleMap::from_image(base, &image, true)
        // The copy is dropped here, before the scan, so it is not read as heap.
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
    let mut scan = read_registries(&GuardedProcess, &regions, &map, &options);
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
    let (src, len) = (bytes.as_ptr(), bytes.len());
    let status = sledgehammer_seh::guarded(c"sledgehammer_recorder", c"live_write", -1, || {
        // SAFETY: A committed, writable page of game data per the query above; a race is
        // caught by the guard. `src` is our own buffer of `len` bytes.
        unsafe { std::ptr::copy_nonoverlapping(src, addr as *mut u8, len) };
        0
    });
    if status == 0 {
        Ok(())
    } else {
        Err(format!("writing {addr:#x} faulted"))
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

/// Requests handled by the live link, kept between connections.
struct State {
    exe_sha256: String,
    module: (u64, u64),
    scan: Option<Scanner>,
    watcher: Option<Watcher>,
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
            Request::Status => Ok(json!({
                // SAFETY: No preconditions.
                "pid": unsafe { GetCurrentProcessId() },
                "exe_sha256": self.exe_sha256,
                "module_base": format!("{:#x}", self.module.0),
                "module_size": self.module.1,
                "scan": self.scan.as_ref().map(|s| json!({ "type": s.value_type(), "candidates": s.len() })),
                "watching": self.watcher.as_ref().is_some_and(Watcher::armed),
            })),
            Request::ScanFirst {
                ty,
                filter,
                tolerance,
            } => {
                // Drop the old candidates first so their memory is not scanned.
                self.scan = None;
                let mut s = Scanner::new(ty, tolerance.unwrap_or(0.01));
                let r = s.first(&mem, filter).map_err(|e| e.to_string())?;
                self.scan = Some(s);
                Ok(serde_json::to_value(r).unwrap_or_default())
            }
            Request::ScanNext { filter } => {
                let s = self
                    .scan
                    .as_mut()
                    .ok_or("no scan yet: start with scan_first")?;
                let r = s.next(&mem, filter).map_err(|e| e.to_string())?;
                Ok(serde_json::to_value(r).unwrap_or_default())
            }
            Request::Candidates { offset, limit } => {
                let s = self
                    .scan
                    .as_ref()
                    .ok_or("no scan yet: start with scan_first")?;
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
                Ok(json!({ "total": s.len(), "items": list }))
            }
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
        }
    }
}

/// The pipe server.
pub struct LiveServer {
    name: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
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
        let path = format!(r"\\.\pipe\{name}");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let pipe = wide(&path);
        let thread = std::thread::Builder::new()
            .name("sledgehammer-live".into())
            .spawn(move || {
                let mut state = State {
                    exe_sha256: crate::sampler::sha256_file(&exe).unwrap_or_default(),
                    module: main_module(),
                    scan: None,
                    watcher: None,
                };
                while !flag.load(Ordering::Acquire) {
                    // SAFETY: A new local, byte-mode pipe instance; owned below.
                    let h = unsafe {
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
                    };
                    if h == INVALID_HANDLE_VALUE {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        continue;
                    }
                    // SAFETY: Waits for a client on our own pipe handle.
                    let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0
                        // SAFETY: No preconditions.
                        || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                    // SAFETY: We own `h`; the file closes it.
                    let file = unsafe { File::from_raw_handle(h) };
                    if ok && !flag.load(Ordering::Acquire) {
                        serve(&file, &mut state);
                    }
                    let _ = file.sync_all();
                }
                if let Some(mut w) = state.watcher.take() {
                    w.disarm();
                }
            })?;
        Ok(Self {
            name: path,
            stop,
            thread: Some(thread),
        })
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
