//! Takes the frozen copy from a running game (Windows).
//!
//! The game is only read. Windows can hand out a copy of a process's memory that shares
//! every page until one side writes to it (`PssCaptureSnapshot`), so the copy exists in an
//! instant whatever the game's size, and the game plays on. Where that does not work, the
//! game is suspended for as long as it takes to copy its writable memory.
//!
//! Nothing is written to disk, and the safety gate decides first, as it does for
//! everything else that touches a game.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use sledgehammer_gate::{evaluate, probe_folder, GateInputs, Verdict};
use sledgehammer_scan::pe::{CodeState, PeImage};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, APPMODEL_ERROR_NO_PACKAGE, ERROR_BAD_LENGTH, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::Packaging::Appx::GetPackageFullName;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ProcessSnapshotting::{
    PssCaptureSnapshot, PssFreeSnapshot, PssQuerySnapshot, HPSS, PSS_CAPTURE_VA_CLONE,
    PSS_QUERY_VA_CLONE_INFORMATION, PSS_VA_CLONE_INFORMATION,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    Thread32First, Thread32Next, MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_NOCACHE, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetExitCodeProcess, GetProcessTimes, GetThreadPriority,
    GetThreadTimes, OpenProcess, OpenThread, SetThreadPriority, PROCESS_CREATE_PROCESS,
    PROCESS_QUERY_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_VM_READ, THREAD_QUERY_INFORMATION,
};

use crate::frozen::{Region, Source};

/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
    fn NtQueryInformationThread(
        thread: HANDLE,
        class: i32,
        into: *mut c_void,
        len: u32,
        written: *mut u32,
    ) -> i32;
    fn NtQueryInformationProcess(
        process: HANDLE,
        class: i32,
        into: *mut c_void,
        len: u32,
        written: *mut u32,
    ) -> i32;
}

/// How the copy is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Copying {
    /// Windows shares the pages with the game until one side writes. The game plays on.
    Clone,
    /// The game stands still while its writable memory is copied.
    Pause,
    /// No copy: the game plays on and each read gets what is there at that time.
    Live,
}

impl Copying {
    /// What it is called on the command line and in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Clone => "clone",
            Self::Pause => "pause",
            Self::Live => "live",
        }
    }
}

/// Why no copy was taken.
#[derive(Debug)]
pub enum Refusal {
    /// The safety gate said no.
    Gate(Box<Verdict>),
    /// Something did not work.
    Failed(String),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gate(verdict) => write!(f, "the safety gate refused this game: {verdict}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

impl From<String> for Refusal {
    fn from(why: String) -> Self {
        Self::Failed(why)
    }
}

/// A handle that closes itself.
struct Owned(HANDLE);

// SAFETY: A kernel handle can be used from any thread.
unsafe impl Send for Owned {}
// SAFETY: As above; ReadProcessMemory on one handle is thread safe.
unsafe impl Sync for Owned {}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a valid handle that nothing else closes.
        unsafe { CloseHandle(self.0) };
    }
}

fn last_error(what: &str) -> String {
    // SAFETY: No arguments, no preconditions.
    format!("{what} failed (Windows error {})", unsafe {
        GetLastError()
    })
}

fn owned(handle: HANDLE, what: &str) -> Result<Owned, String> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        Err(last_error(what))
    } else {
        Ok(Owned(handle))
    }
}

/// The name in a fixed UTF-16 buffer.
fn text(buffer: &[u16]) -> String {
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

/// The processes whose program file is called `name`, in any case.
///
/// # Errors
/// When Windows does not list the processes.
pub fn find(name: &str) -> Result<Vec<u32>, String> {
    let all = processes()?.into_iter();
    let called = all.filter(|(_, of)| of.eq_ignore_ascii_case(name));
    Ok(called.map(|(pid, _)| pid).collect())
}

/// Every process with the name of its program file. None of them is opened for it.
fn processes() -> Result<Vec<(u32, String)>, String> {
    // SAFETY: No pointers; the result is checked and closed by `Owned`.
    let list = owned(
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) },
        "listing the processes",
    )?;
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = Vec::new();
    // SAFETY: `entry` is a writable entry whose size is set.
    let mut more = unsafe { Process32FirstW(list.0, &mut entry) };
    while more != 0 {
        found.push((entry.th32ProcessID, text(&entry.szExeFile)));
        // SAFETY: As above.
        more = unsafe { Process32NextW(list.0, &mut entry) };
    }
    Ok(found)
}

struct Module {
    base: u64,
    size: u64,
    name: String,
    path: PathBuf,
}

/// The program and its libraries, the program first.
fn modules(pid: u32) -> Result<Vec<Module>, String> {
    /// Listing fails while the game loads or unloads a library.
    const ATTEMPTS: usize = 16;
    let mut list = Err(String::new());
    for _ in 0..ATTEMPTS {
        // SAFETY: No pointers; the result is checked and closed by `Owned`.
        list = owned(
            unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid) },
            "listing the game's modules",
        );
        // SAFETY: No arguments, no preconditions.
        if list.is_ok() || unsafe { GetLastError() } != ERROR_BAD_LENGTH {
            break;
        }
    }
    let list = list?;
    let mut entry = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = Vec::new();
    // SAFETY: `entry` is a writable entry whose size is set.
    let mut more = unsafe { Module32FirstW(list.0, &mut entry) };
    while more != 0 {
        found.push(Module {
            base: entry.modBaseAddr as u64,
            size: u64::from(entry.modBaseSize),
            name: text(&entry.szModule),
            path: PathBuf::from(text(&entry.szExePath)),
        });
        // SAFETY: As above.
        more = unsafe { Module32NextW(list.0, &mut entry) };
    }
    if found.is_empty() {
        return Err("Windows lists no modules for the game".into());
    }
    Ok(found)
}

fn read(process: &Owned, address: u64, into: &mut [u8]) -> bool {
    let mut done = 0;
    // SAFETY: `into` is writable for its length; the address is only used in the other
    // process, where a bad one makes the call fail.
    let ok = unsafe {
        ReadProcessMemory(
            process.0,
            address as *const c_void,
            into.as_mut_ptr().cast(),
            into.len(),
            &mut done,
        )
    };
    ok != 0 && done == into.len()
}

fn read_u64(process: &Owned, address: u64) -> Option<u64> {
    let mut b = [0; 8];
    read(process, address, &mut b).then(|| u64::from_le_bytes(b))
}

/// The command line, from the process's parameter block.
fn command_line(process: &Owned) -> Option<String> {
    const PEB_PARAMETERS: u64 = 0x20;
    const PARAMETERS_COMMAND_LINE: u64 = 0x70;
    // PROCESS_BASIC_INFORMATION; the second word is the address of the PEB.
    let mut basic = [0u64; 6];
    // SAFETY: `basic` is writable for the length given; class 0 fills 48 bytes.
    let status = unsafe {
        NtQueryInformationProcess(process.0, 0, basic.as_mut_ptr().cast(), 48, null_mut())
    };
    if status < 0 {
        return None;
    }
    let line = read_u64(process, basic[1] + PEB_PARAMETERS)? + PARAMETERS_COMMAND_LINE;
    let len = read_u64(process, line)? as u16;
    let mut bytes = vec![0; usize::from(len)];
    if !read(process, read_u64(process, line + 8)?, &mut bytes) {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// The arguments of a command line, without the program and without their quotes.
fn arguments(line: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quoted = false;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => out.push(String::new()),
            c => out.last_mut().expect("never empty").push(c),
        }
    }
    out.into_iter().skip(1).filter(|a| !a.is_empty()).collect()
}

fn gate(process: &Owned, modules: &[Module]) -> Result<Verdict, String> {
    let line = command_line(process).ok_or("the game's launch options could not be read")?;
    let mut len = 0;
    // SAFETY: Asking for the length with a null buffer is documented usage.
    let package = unsafe { GetPackageFullName(process.0, &mut len, null_mut()) };
    Ok(evaluate(&GateInputs {
        is_packaged_process: package != APPMODEL_ERROR_NO_PACKAGE,
        loaded_modules: modules.iter().map(|m| m.name.clone()).collect(),
        launch_args: arguments(&line),
        ..probe_folder(&modules[0].path)
    }))
}

/// Readable memory of `process`.
fn regions(process: &Owned) -> Vec<Region> {
    let mut out = Vec::new();
    let mut at = 0u64;
    loop {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `info` is writable for the size given.
        let got = unsafe {
            VirtualQueryEx(
                process.0,
                at as *const c_void,
                &mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if got == 0 {
            return out;
        }
        let (start, len) = (info.BaseAddress as u64, info.RegionSize as u64);
        let protect = info.Protect & 0xFF;
        // Memory shared with the graphics card is slow to read and holds no objects.
        let unusable = PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE;
        if info.State == MEM_COMMIT
            && protect != 0
            && protect != PAGE_NOACCESS
            && info.Protect & unusable == 0
        {
            out.push(Region {
                start,
                len,
                writable: matches!(
                    protect,
                    PAGE_READWRITE
                        | PAGE_WRITECOPY
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY
                ),
                executable: matches!(
                    protect,
                    PAGE_EXECUTE
                        | PAGE_EXECUTE_READ
                        | PAGE_EXECUTE_READWRITE
                        | PAGE_EXECUTE_WRITECOPY
                ),
                private: info.Type == MEM_PRIVATE,
            });
        }
        match start.checked_add(len) {
            Some(next) if next > at => at = next,
            _ => return out,
        }
    }
}

/// The environment block of the game's oldest thread, which is its main one.
fn main_thread(pid: u32) -> Result<u64, String> {
    // SAFETY: No pointers; the result is checked and closed by `Owned`.
    let list = owned(
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) },
        "listing the game's threads",
    )?;
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut oldest: Option<(u64, u64)> = None;
    // SAFETY: `entry` is a writable entry whose size is set.
    let mut more = unsafe { Thread32First(list.0, &mut entry) };
    while more != 0 {
        if entry.th32OwnerProcessID == pid {
            if let Some(thread) = environment(entry.th32ThreadID) {
                oldest = Some(oldest.map_or(thread, |o| o.min(thread)));
            }
        }
        // SAFETY: As above.
        more = unsafe { Thread32Next(list.0, &mut entry) };
    }
    oldest
        .map(|t| t.1)
        .ok_or_else(|| "the game's main thread was not found".into())
}

/// When a thread started, and the address of its environment block.
fn environment(thread: u32) -> Option<(u64, u64)> {
    // SAFETY: No pointers; the result is checked and closed by `Owned`.
    let thread = owned(
        unsafe { OpenThread(THREAD_QUERY_INFORMATION, 0, thread) },
        "",
    )
    .ok()?;
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: Four writable times.
    if unsafe { GetThreadTimes(thread.0, created, exited, kernel, user) } == 0 {
        return None;
    }
    // THREAD_BASIC_INFORMATION; the second word is the address of the TEB.
    let mut basic = [0u64; 6];
    // SAFETY: `basic` is writable for the length given; class 0 fills 48 bytes.
    let status =
        unsafe { NtQueryInformationThread(thread.0, 0, basic.as_mut_ptr().cast(), 48, null_mut()) };
    let created = u64::from(times[0].dwHighDateTime) << 32 | u64::from(times[0].dwLowDateTime);
    (status >= 0 && basic[1] != 0).then_some((created, basic[1]))
}

/// The copy Windows makes: a second process without threads that shares the pages.
struct Shared {
    snapshot: HPSS,
    memory: Owned,
}

impl Drop for Shared {
    fn drop(&mut self) {
        // The snapshot closes the handle it gave out; `memory` is a duplicate of ours.
        // SAFETY: `snapshot` came from PssCaptureSnapshot in this process.
        unsafe { PssFreeSnapshot(GetCurrentProcess(), self.snapshot) };
    }
}

// SAFETY: The snapshot handle is only used again to free it.
unsafe impl Send for Shared {}
// SAFETY: As above.
unsafe impl Sync for Shared {}

fn share(pid: u32) -> Result<Shared, String> {
    let access = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_CREATE_PROCESS;
    // SAFETY: No pointers; the result is checked and closed by `Owned`.
    let process = owned(unsafe { OpenProcess(access, 0, pid) }, "opening the game")?;
    let mut snapshot: HPSS = null_mut();
    // SAFETY: `snapshot` is writable; a context of 0 is right when no threads are asked for.
    let code = unsafe { PssCaptureSnapshot(process.0, PSS_CAPTURE_VA_CLONE, 0, &mut snapshot) };
    if code != 0 {
        return Err(format!("Windows made no copy (error {code})"));
    }
    let mut clone = PSS_VA_CLONE_INFORMATION::default();
    // SAFETY: `clone` is writable for the size given and matches the class.
    let code = unsafe {
        PssQuerySnapshot(
            snapshot,
            PSS_QUERY_VA_CLONE_INFORMATION,
            (&raw mut clone).cast(),
            size_of::<PSS_VA_CLONE_INFORMATION>() as u32,
        )
    };
    let memory = if code == 0 {
        duplicate(clone.VaCloneHandle)
    } else {
        Err(format!("Windows gave no handle to the copy (error {code})"))
    };
    match memory {
        Ok(memory) => Ok(Shared { snapshot, memory }),
        Err(why) => {
            // SAFETY: `snapshot` came from PssCaptureSnapshot in this process.
            unsafe { PssFreeSnapshot(GetCurrentProcess(), snapshot) };
            Err(why)
        }
    }
}

fn duplicate(handle: HANDLE) -> Result<Owned, String> {
    use windows_sys::Win32::Foundation::{DuplicateHandle, DUPLICATE_SAME_ACCESS};
    let mut copy = null_mut();
    // SAFETY: Both processes are this one, `handle` is open and `copy` is writable.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return Err(last_error("keeping the copy"));
    }
    owned(copy, "keeping the copy")
}

/// The game stands still while this exists.
struct Suspended(Owned);

impl Suspended {
    fn new(pid: u32) -> Result<Self, String> {
        // SAFETY: No pointers; the result is checked and closed by `Owned`.
        let process = owned(
            unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) },
            "opening the game to pause it",
        )?;
        // SAFETY: `process` is open with the right this needs.
        let status = unsafe { NtSuspendProcess(process.0) };
        if status < 0 {
            return Err(format!("the game could not be paused ({status:#x})"));
        }
        Ok(Self(process))
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        // SAFETY: The process was suspended once by `new`.
        unsafe { NtResumeProcess(self.0 .0) };
    }
}

/// Writable memory copied while the game stood still, by address.
type Copied = Vec<(u64, Vec<u8>)>;

/// Free memory of the PC, when Windows tells it.
/// Bytes of memory that are free on this PC.
#[must_use]
pub fn free_memory() -> Option<u64> {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status` is writable and its length is set.
    let known = unsafe { GlobalMemoryStatusEx(&mut status) } != 0;
    // Windows can also run out of what it promises, before the memory itself is full.
    known.then_some(status.ullAvailPhys.min(status.ullAvailPageFile))
}

/// Refuses a copy that would take more than `most` allows of the `free` memory.
fn fits(bytes: u64, free: Option<u64>, most: fn(u64) -> u64) -> Result<(), String> {
    match free {
        Some(free) if bytes > most(free) => Err(format!(
            "copying the game takes {} MB and only {} MB are free",
            bytes >> 20,
            free >> 20
        )),
        _ => Ok(()),
    }
}

/// The bytes of one region, and how many of them could not be read and are zero.
fn copy(process: &Owned, region: &Region) -> (Vec<u8>, usize) {
    let mut bytes = vec![0; region.len as usize];
    let mut unread = 0;
    if !read(process, region.start, &mut bytes) {
        for (i, page) in bytes.chunks_mut(crate::frozen::PAGE).enumerate() {
            if !read(
                process,
                region.start + (i * crate::frozen::PAGE) as u64,
                page,
            ) {
                page.fill(0);
                unread += page.len();
            }
        }
    }
    (bytes, unread)
}

/// The copy, and the game itself for what does not change while it runs.
fn copy_writable(process: &Owned, pid: u32) -> Result<(Copied, Vec<Region>), String> {
    let free = free_memory();
    let paused = Suspended::new(pid)?;
    let regions = regions(process);
    let writable = regions.iter().filter(|r| r.writable);
    let most = |free| free / 4 * 3;
    fits(writable.clone().map(|r| r.len).sum(), free, most)?;
    let copied = writable.map(|r| (r.start, copy(process, r).0)).collect();
    drop(paused);
    Ok((copied, regions))
}

enum Memory {
    Shared(Shared),
    Copied { game: Owned, writable: Copied },
    Running(Owned),
}

/// A copy of a running game's memory at one moment, or with [`Copying::Live`] the game itself.
pub struct FrozenProcess {
    memory: Memory,
    regions: Vec<Region>,
    modules: Vec<u64>,
    thread: u64,
    exe: PathBuf,
    /// Why Windows made no copy of its own, when it was asked and did not.
    pub no_clone: Option<String>,
}

impl FrozenProcess {
    /// Checks the game with the safety gate and takes a copy. With `how` left open, the copy
    /// that lets the game play on is tried first, and then the one that pauses it.
    ///
    /// # Errors
    /// When the gate refuses, the program file is packed or encrypted, or Windows does not
    /// let the memory be read.
    pub fn take(pid: u32, how: Option<Copying>) -> Result<Self, Refusal> {
        // SAFETY: No pointers; the result is checked and closed by `Owned`.
        let game = owned(
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) },
            "opening the game",
        )?;
        let modules = modules(pid)?;
        let verdict = gate(&game, &modules)?;
        if !verdict.is_armed() {
            return Err(Refusal::Gate(Box::new(verdict)));
        }
        let exe = modules[0].path.clone();
        refuse_protected(&exe)?;

        let thread = main_thread(pid)?;
        let mut no_clone = None;
        let shared = if matches!(how, Some(Copying::Pause | Copying::Live)) {
            None
        } else {
            match share(pid) {
                Ok(shared) => Some(shared),
                Err(why) if how.is_some() => return Err(why.into()),
                Err(why) => {
                    no_clone = Some(why);
                    None
                }
            }
        };
        let (memory, regions) = match shared {
            Some(shared) => {
                let regions = regions(&shared.memory);
                (Memory::Shared(shared), regions)
            }
            None if how == Some(Copying::Live) => {
                let regions = regions(&game);
                (Memory::Running(game), regions)
            }
            None => {
                let (writable, regions) = copy_writable(&game, pid)?;
                (Memory::Copied { game, writable }, regions)
            }
        };
        Ok(Self {
            memory,
            regions,
            modules: modules.iter().map(|m| m.base).collect(),
            thread,
            exe,
            no_clone,
        })
    }

    /// The program file.
    #[must_use]
    pub fn exe(&self) -> &Path {
        &self.exe
    }

    /// How the copy was taken.
    #[must_use]
    pub fn copying(&self) -> Copying {
        match self.memory {
            Memory::Shared(_) => Copying::Clone,
            Memory::Copied { .. } => Copying::Pause,
            Memory::Running(_) => Copying::Live,
        }
    }
}

/// Program files, by how their names start, that nothing here reads while they run: games that
/// are played online, where a ban would be the price.
const NEVER_READ: [&str; 1] = ["forzahorizon"];

/// Refuses the games of [`NEVER_READ`].
fn refuse_online_game(exe: &Path) -> Result<(), String> {
    let name = exe.file_stem().unwrap_or_default().to_string_lossy();
    let name: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
    let name = name.to_ascii_lowercase();
    if NEVER_READ.iter().any(|n| name.starts_with(n)) {
        return Err("this game is played online; this tool never reads it while it runs".into());
    }
    Ok(())
}

/// One stretch of a game's data.
pub struct DataPart {
    /// Its address in the game.
    pub start: u64,
    /// What it held.
    pub bytes: Vec<u8>,
    /// It belongs to the program or one of its libraries.
    pub program: bool,
}

/// The data of a running game, copied once.
///
/// Memory that can be run is left out, so this also works for a game whose code is scrambled:
/// the code stays closed. The game is opened for reading only. It is neither paused nor changed,
/// and it is closed again before this returns.
pub struct GameData {
    /// The data, by address.
    pub parts: Vec<DataPart>,
    /// The program file.
    pub exe: PathBuf,
    /// Where it was loaded.
    pub base: u64,
    /// Bytes that Windows did not let be read. They are zeros in `parts`.
    pub unread: u64,
}

impl GameData {
    /// Checks the game with the safety gate and copies its data. A refusal is final: nothing is
    /// tried a second time or in another way.
    ///
    /// # Errors
    /// When the gate refuses, the game is one that is played online, Windows does not let the
    /// memory be read, or too little memory is free.
    pub fn take(pid: u32) -> Result<Self, Refusal> {
        Self::take_if(pid, |free| free / 4 * 3)
    }

    /// The same for the process that this runs in. It takes no more than a third of the free
    /// memory, because a game that gets none any more would crash.
    ///
    /// # Errors
    /// As [`GameData::take`].
    pub fn take_own() -> Result<Self, Refusal> {
        Self::take_if(std::process::id(), |free| free / 3)
    }

    fn take_if(pid: u32, most: fn(u64) -> u64) -> Result<Self, Refusal> {
        let (game, modules, regions) = open_for_data(pid)?;
        let in_program = |r: &Region| {
            let of = |m: &Module| (m.base..m.base + m.size).contains(&r.start);
            modules.iter().any(of)
        };
        let wanted: Vec<(Region, bool)> = regions
            .into_iter()
            .filter(|r| !r.executable)
            .map(|r| (r, in_program(&r)))
            .filter(|(r, program)| r.private || *program)
            .collect();
        let all: u64 = wanted.iter().map(|(r, _)| r.len).sum();
        fits(all, free_memory(), most)?;
        let mut unread = 0;
        let parts = wanted
            .iter()
            .map(|(r, program)| {
                let (bytes, missing) = copy(&game, r);
                unread += missing as u64;
                DataPart {
                    start: r.start,
                    bytes,
                    program: *program,
                }
            })
            .collect();
        if unread > all / 2 {
            return Err("Windows does not let the game's memory be read"
                .to_owned()
                .into());
        }
        Ok(Self {
            parts,
            exe: modules[0].path.clone(),
            base: modules[0].base,
            unread,
        })
    }
}

fn creation_time(game: &Owned) -> Result<u64, String> {
    let mut times = [FILETIME::default(); 4];
    let [made, ended, kernel, user] = &mut times;
    // SAFETY: `game` is open with the right to be asked, and the four places are writable.
    if unsafe { GetProcessTimes(game.0, made, ended, kernel, user) } == 0 {
        return Err(last_error("asking when the game was started"));
    }
    Ok(u64::from(made.dwHighDateTime) << 32 | u64::from(made.dwLowDateTime))
}

fn gated_process(pid: u32) -> Result<(Owned, Vec<Module>), Refusal> {
    // Before the game is opened at all.
    for (_, name) in processes()?.iter().filter(|p| p.0 == pid) {
        refuse_online_game(Path::new(name))?;
    }
    // SAFETY: No pointers; the result is checked and closed by `Owned`.
    let game = owned(
        unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) },
        "opening the game",
    )?;
    let modules = modules(pid)?;
    let verdict = gate(&game, &modules)?;
    if !verdict.is_armed() {
        return Err(Refusal::Gate(Box::new(verdict)));
    }
    refuse_online_game(&modules[0].path)?;
    Ok((game, modules))
}

/// Check the live gate without reading gameplay data. Return the launch identity.
///
/// # Errors
/// Refuses an ambiguous process, changed executable or failed gate.
pub fn screen_identity(name: &str) -> Result<(u32, u64), Refusal> {
    let ids = find(name)?;
    let [pid] = ids.as_slice() else {
        return Err(format!("expected exactly one running {name}").into());
    };
    let (game, modules) = gated_process(*pid)?;
    if !modules[0]
        .path
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(name))
    {
        return Err(String::from("game executable changed").into());
    }
    Ok((*pid, creation_time(&game)?))
}

/// Opens a game for reading its data, once the safety gate allows it. Also gives its program and
/// libraries, and its memory with [what is data](mark_data) told apart from code.
fn open_for_data(pid: u32) -> Result<(Owned, Vec<Module>, Vec<Region>), Refusal> {
    let (game, modules) = gated_process(pid)?;
    let exe = &modules[0].path;
    let file = std::fs::read(exe).map_err(|e| format!("reading the program file: {e}"))?;
    let image = PeImage::from_file_bytes(&file).map_err(|e| format!("the program file: {e}"))?;
    let sections: Vec<Section> = (image.sections().iter())
        .map(|s| Section {
            start: modules[0].base + u64::from(s.virtual_address),
            end: modules[0].base + u64::from(s.virtual_address) + u64::from(s.virtual_size),
            code: s.is_executable(),
            writable: s.characteristics & SCN_MEM_WRITE != 0,
        })
        .collect();
    let regions = mark_data(&regions(&game), &sections);
    Ok((game, modules, regions))
}

/// A section of the program, as its file describes it.
struct Section {
    start: u64,
    end: u64,
    code: bool,
    writable: bool,
}

/// Some protected games let everything in their program be run once it is loaded, their tables
/// and texts as well. What the program file calls data is data all the same, and what it calls
/// code stays closed. Memory outside the program keeps what Windows says about it.
fn mark_data(regions: &[Region], sections: &[Section]) -> Vec<Region> {
    const LAST: u64 = crate::frozen::PAGE as u64 - 1;
    let data: Vec<(u64, u64, bool)> = (sections.iter().filter(|s| !s.code))
        // Whole pages only, and none that a section with code reaches into.
        .map(|s| (s.start, (s.end + LAST) & !LAST, s.writable))
        .filter(|d| {
            let shares = |s: &Section| s.code && s.start < d.1 && d.0 < s.end;
            d.0 & LAST == 0 && !sections.iter().any(shares)
        })
        .collect();
    let mut out = Vec::new();
    for r in regions {
        let end = r.start + r.len;
        let mut at = r.start;
        if r.executable {
            let mut inside: Vec<_> = (data.iter())
                .map(|d| (d.0.max(r.start), d.1.min(end), d.2))
                .filter(|d| d.0 < d.1)
                .collect();
            inside.sort_unstable();
            for (from, to, writable) in inside {
                if from < at {
                    continue;
                }
                let before = Region {
                    start: at,
                    len: from - at,
                    ..*r
                };
                let found = Region {
                    start: from,
                    len: to - from,
                    writable,
                    executable: false,
                    private: false,
                };
                out.extend([before, found].into_iter().filter(|r| r.len > 0));
                at = to;
            }
        }
        if at < end {
            out.push(Region {
                start: at,
                len: end - at,
                ..*r
            });
        }
    }
    out
}

/// The data of a game while it runs, for one whose code is scrambled. Where code is, is known;
/// what it holds is never read. The game is neither paused nor changed.
pub struct RunningData {
    game: Owned,
    regions: Vec<Region>,
    modules: Vec<u64>,
    /// The program file.
    pub exe: PathBuf,
    /// Where the program and its libraries begin and end, the program first.
    pub images: Vec<(u64, u64)>,
}

impl RunningData {
    /// Checks the game with the safety gate and opens it for reading. A refusal is final.
    ///
    /// # Errors
    /// When the gate refuses, the game is one that is played online, or Windows does not let
    /// it be opened.
    pub fn open(pid: u32) -> Result<Self, Refusal> {
        let (game, modules, regions) = open_for_data(pid)?;
        Ok(Self {
            regions,
            game,
            modules: modules.iter().map(|m| m.base).collect(),
            exe: modules[0].path.clone(),
            images: modules.iter().map(|m| (m.base, m.base + m.size)).collect(),
        })
    }

    /// When the game was started, which tells two starts of it apart. A process ID can come
    /// again. The number counts from a day long ago and is only good to be compared.
    ///
    /// # Errors
    /// When Windows does not say.
    pub fn started(&self) -> Result<u64, String> {
        creation_time(&self.game)
    }

    /// Asks again what memory the game has. A game gets more while it runs, and gives some back.
    pub fn look_again(&mut self) {
        let program = self.images[0];
        let now = regions(&self.game);
        // The program itself stays where it is, and what is data in it is known.
        let inside = |r: &Region| r.start >= program.0 && r.start < program.1;
        let own = self.regions.iter().filter(|r| inside(r)).copied();
        let mut all: Vec<Region> = own.collect();
        all.extend(now.into_iter().filter(|r| !inside(r)));
        all.sort_unstable_by_key(|r| r.start);
        self.regions = all;
    }

    /// Whether the game still runs.
    #[must_use]
    pub fn is_running(&self) -> bool {
        const STILL_ACTIVE: u32 = 259;
        let mut code = 0;
        // SAFETY: `game` is open with the right to be asked, and `code` is writable.
        unsafe { GetExitCodeProcess(self.game.0, &mut code) != 0 && code == STILL_ACTIVE }
    }

    /// The program as it is in memory, with zeros where its code is. Its header comes from
    /// `file`, because a protected game can keep even that page where it can be run.
    #[must_use]
    pub fn image(&self, file: &[u8]) -> Vec<u8> {
        let (base, end) = self.images[0];
        let mut image = vec![0; (end - base) as usize];
        let header = file.len().min(crate::frozen::PAGE).min(image.len());
        image[..header].copy_from_slice(&file[..header]);
        let inside = |r: &&Region| r.start >= base && r.start + r.len <= end;
        for r in (self.regions.iter()).filter(|r| !r.executable && inside(r)) {
            let at = (r.start - base) as usize;
            image[at..at + r.len as usize].copy_from_slice(&copy(&self.game, r).0);
        }
        image
    }
}

impl Source for RunningData {
    fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let end = address.saturating_add(into.len() as u64);
        let from = self.regions.partition_point(|r| r.start + r.len <= address);
        let mut touched = self.regions[from..].iter().take_while(|r| r.start < end);
        !touched.any(|r| r.executable) && read(&self.game, address, into)
    }

    fn modules(&self) -> &[u64] {
        &self.modules
    }

    /// Nothing is run, so no thread is needed.
    fn thread(&self) -> u64 {
        0
    }
}

/// How urgent the work of this thread is to Windows.
#[must_use]
pub fn priority() -> i32 {
    // SAFETY: No pointers; the handle stands for this thread and needs no closing.
    unsafe { GetThreadPriority(GetCurrentThread()) }
}

/// Gives this thread the priority of another one, which its own threads do not inherit.
pub fn set_priority(priority: i32) {
    // SAFETY: As above. When it fails, the thread keeps the priority it has.
    unsafe {
        SetThreadPriority(GetCurrentThread(), priority);
    }
}

/// A program whose file is packed or encrypted is protected on purpose. Its code can be read
/// in memory once it runs, and this tool does not do that.
fn refuse_protected(exe: &Path) -> Result<(), String> {
    let bytes = std::fs::read(exe).map_err(|e| format!("reading the program file: {e}"))?;
    let image =
        PeImage::from_file_bytes(&bytes).map_err(|e| format!("reading the program file: {e}"))?;
    match image.code_state() {
        CodeState::Unreadable { .. } => Err(
            "the program file is packed or encrypted; this tool leaves it closed. `types \
                 --data-only` may still find the names of its data"
                .into(),
        ),
        _ => Ok(()),
    }
}

impl Source for FrozenProcess {
    fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        match &self.memory {
            Memory::Shared(shared) => read(&shared.memory, address, into),
            Memory::Running(game) => read(game, address, into),
            Memory::Copied { game, writable } => {
                let i = writable.partition_point(|w| w.0 <= address);
                if let Some((start, bytes)) = i.checked_sub(1).map(|i| &writable[i]) {
                    let at = (address - start) as usize;
                    if at < bytes.len() {
                        let from = bytes.get(at..at + into.len());
                        return from.map(|from| into.copy_from_slice(from)).is_some();
                    }
                }
                read(game, address, into)
            }
        }
    }

    fn modules(&self) -> &[u64] {
        &self.modules
    }

    fn thread(&self) -> u64 {
        self.thread
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{arguments, mark_data, refuse_online_game, GameData, RunningData, Section};
    use crate::frozen::{Region, Source as _};

    #[test]
    fn data_of_a_program_that_can_all_be_run_is_told_by_its_file() {
        let section = |start, end, code, writable| Section {
            start,
            end,
            code,
            writable,
        };
        let sections = [
            section(0x1000, 0x3800, true, false),
            section(0x4000, 0x5010, false, false),
            section(0x6000, 0x7000, false, true),
            // Shares its last page with code.
            section(0x7000, 0x8100, false, true),
            section(0x8200, 0x9000, true, false),
        ];
        let region = |start, end, writable, executable, private| Region {
            start,
            len: end - start,
            writable,
            executable,
            private,
        };
        let program = region(0, 0xA000, true, true, false);
        let heap = region(0x20_0000, 0x20_1000, true, false, true);
        let loose = region(0x30_0000, 0x30_1000, true, true, true);
        let seen = mark_data(&[program, heap, loose], &sections);
        let expected = [
            region(0, 0x4000, true, true, false),
            region(0x4000, 0x6000, false, false, false),
            region(0x6000, 0x7000, true, false, false),
            region(0x7000, 0xA000, true, true, false),
            heap,
            loose,
        ];
        let key = |r: &Region| (r.start, r.len, r.writable, r.executable, r.private);
        assert_eq!(
            seen.iter().map(key).collect::<Vec<_>>(),
            expected.iter().map(key).collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_data_of_a_running_game_is_read_and_its_code_is_not() {
        static WORD: u64 = 0x5EED_4567_0123_89AB;
        let data = RunningData::open(std::process::id()).unwrap_or_else(|e| panic!("{e}"));
        let mut into = [0; 8];
        let at = std::ptr::from_ref(&WORD) as u64;
        assert!(data.read(at, &mut into));
        assert_eq!(into, WORD.to_le_bytes());
        let code = RunningData::open as fn(u32) -> _ as usize as u64;
        let (base, end) = data.images[0];
        assert!((base..end).contains(&code));
        assert!(data
            .regions()
            .iter()
            .any(|r| r.executable && r.start <= code));
        assert!(!data.read(code, &mut into));
        let image = data.image(b"MZ");
        assert_eq!(image[..2], *b"MZ");
        let word = |at: u64| &image[(at - base) as usize..][..8];
        assert_eq!(word(at), WORD.to_le_bytes());
        assert_eq!(word(code), [0; 8]);
    }

    #[test]
    fn the_data_of_a_process_is_copied_without_its_code() {
        static WORDS: [u64; 2] = [0x5EED_0123_4567_89AB, 0x0FED_CBA9_8765_4321];
        let heap = vec![0x1357_9BDF_0246_8ACEu64; 4096];
        let data = GameData::take(std::process::id()).unwrap_or_else(|e| panic!("{e}"));
        let holds = |address: u64, program: bool, word: u64| {
            data.parts.iter().any(|p| {
                let at = address.checked_sub(p.start).map(|at| at as usize);
                let bytes = at.and_then(|at| p.bytes.get(at..at + 8));
                p.program == program && bytes == Some(&word.to_le_bytes()[..])
            })
        };
        assert!(holds(WORDS.as_ptr() as u64, true, WORDS[0]));
        assert!(holds(heap.as_ptr() as u64, false, heap[0]));
        let code = GameData::take as fn(u32) -> _ as usize as u64;
        let has_code =
            |p: &super::DataPart| (p.start..p.start + p.bytes.len() as u64).contains(&code);
        assert!(!data.parts.iter().any(has_code), "code was copied");
        assert!((data.base..code).contains(&(code - 1)));
    }

    #[test]
    fn games_that_are_played_online_are_never_read() {
        for exe in ["C:/Games/ForzaHorizon6.exe", "forza_horizon5.exe"] {
            assert!(refuse_online_game(Path::new(exe)).is_err(), "{exe}");
        }
        assert!(refuse_online_game(Path::new("C:/Games/Fable.exe")).is_ok());
    }

    #[test]
    fn launch_options_are_split_as_windows_does() {
        assert_eq!(
            arguments(r#""C:\Some Game\game.exe" -windowed "-save=my game"  --online"#),
            ["-windowed", "-save=my game", "--online"]
        );
        assert!(arguments("game.exe").is_empty());
    }
}
