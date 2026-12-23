// Ported from fable-ext: crates/fablex-stage/src/bin/crashwatch.rs @ fb986d3
// Changed from the source: a library function any framework's watcher binary calls,
// built on windows-sys, with argument parsing that is testable on every OS.

//! The watcher process: waits for the host to crash, writes the minidump and the report,
//! and waits again, because a game may survive a crash and end with a later one.
//!
//! A framework's watcher binary is three lines:
//!
//! ```ignore
//! fn main() {
//!     std::process::exit(sledgehammer_seh::crashwatch::watcher::run("fablex-crashwatch"));
//! }
//! ```
//!
//! The host passes `--pid`, `--shm`, `--trigger-event`, `--done-event` and `--crash-dir`.
//! The watcher opens all of them before it marks the handshake READY, then waits for the
//! trigger event or the host's exit. On a trigger it writes the dump (`ClientPointers =
//! TRUE`, so the host's `EXCEPTION_POINTERS` are read across the process boundary), packs
//! the report and signals the done event. The host clears that event before it asks for
//! the next report.

use std::path::{Path, PathBuf};

use super::CrashBundleData;

/// The watcher's command line, as the host passes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Args {
    /// The host process id.
    pub pid: u32,
    /// Name of the shared-memory mapping.
    pub shm_name: String,
    /// Name of the event the host sets on a crash.
    pub trigger_event: String,
    /// Name of the event the watcher sets when the report is written.
    pub done_event: String,
    /// Where reports go.
    pub crash_dir: PathBuf,
}

impl Args {
    /// Parses `--flag value` pairs (without the program name).
    ///
    /// # Errors
    ///
    /// A message naming the missing, unknown or malformed argument.
    pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut pid: Option<u32> = None;
        let mut shm_name: Option<String> = None;
        let mut trigger_event: Option<String> = None;
        let mut done_event: Option<String> = None;
        let mut crash_dir: Option<PathBuf> = None;

        let mut iter = args.into_iter();
        while let Some(flag) = iter.next() {
            let val = iter
                .next()
                .ok_or_else(|| format!("missing value for argument {flag}"))?;
            match flag.as_str() {
                "--pid" => {
                    pid = Some(
                        val.parse::<u32>()
                            .map_err(|e| format!("invalid --pid '{val}': {e}"))?,
                    );
                }
                "--shm" => shm_name = Some(val),
                "--trigger-event" => trigger_event = Some(val),
                "--done-event" => done_event = Some(val),
                "--crash-dir" => crash_dir = Some(PathBuf::from(val)),
                other => return Err(format!("unknown argument {other}")),
            }
        }

        Ok(Self {
            pid: pid.ok_or("missing --pid")?,
            shm_name: shm_name.ok_or("missing --shm")?,
            trigger_event: trigger_event.ok_or("missing --trigger-event")?,
            done_event: done_event.ok_or("missing --done-event")?,
            crash_dir: crash_dir.ok_or("missing --crash-dir")?,
        })
    }
}

/// Context passed to a pre-pack hook in [`run_with_hook`] after the minidump is captured
/// and before `crash_report_<ts>.zip` is packed (`S-12`).
///
/// The hook may write additional plain files (for example `causal.json`) into
/// [`Self::bundle_dir`]; every non-reserved file placed there is included in the zip archive.
#[derive(Debug)]
pub struct BundleContext<'a> {
    /// Parsed watcher CLI arguments.
    pub args: &'a Args,
    /// Open Windows process `HANDLE` of the faulting host (`PROCESS_QUERY_INFORMATION |
    /// PROCESS_VM_READ | PROCESS_SYNCHRONIZE`) as a raw pointer-sized integer (`0` off Windows).
    pub host_process: usize,
    /// Raw Windows SEH exception code.
    pub exception_code: u32,
    /// Raw faulting instruction address.
    pub exception_address: u64,
    /// Faulting OS thread ID.
    pub thread_id: u32,
    /// Extracted crash bundle data (`attribution`, `snapshots`, `recent_logs`).
    pub bundle: &'a mut CrashBundleData,
    /// Temporary staging folder whose extra plain files are packed into the zip archive.
    pub bundle_dir: &'a Path,
}

/// Runs the watcher with this process's arguments and returns its exit code: `0` after
/// the host exited, `1` when the host's objects could not be
/// opened, `2` for a bad command line. `prog` names the program in error messages.
#[must_use]
pub fn run(prog: &str) -> i32 {
    run_with_hook(prog, |_| {})
}

/// Same as [`run`], but invokes `before_pack` with a [`BundleContext`] after writing the
/// minidump and before packing the final `crash_report_<ts>.zip` (`S-12`). It is called
/// once per report.
#[must_use]
pub fn run_with_hook<F>(prog: &str, before_pack: F) -> i32
where
    F: FnMut(&mut BundleContext<'_>),
{
    let args = match Args::parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{prog}: {err}");
            return 2;
        }
    };
    #[cfg(windows)]
    {
        win::run(prog, &args, before_pack)
    }
    #[cfg(not(windows))]
    {
        let _ = (args, before_pack);
        eprintln!("{prog}: the crash watcher runs on Windows only");
        1
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::atomic::Ordering;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        MiniDumpNormal, MiniDumpWriteDump, EXCEPTION_POINTERS, MINIDUMP_EXCEPTION_INFORMATION,
    };
    use windows_sys::Win32::System::Memory::{
        MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_READ, FILE_MAP_WRITE,
        MEMORY_MAPPED_VIEW_ADDRESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenEventW, OpenProcess, ResetEvent, SetEvent, WaitForMultipleObjects, EVENT_ALL_ACCESS,
        INFINITE, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_VM_READ,
    };

    use super::{Args, BundleContext};
    use crate::crashwatch::{
        pack_crash_report_zip_with_dir, CrashSharedMemory, CRASH_SHM_MAGIC, WATCHER_STATE_READY,
    };

    /// Closes the handles and view it holds when dropped, in reverse order of opening.
    #[derive(Default)]
    struct Opened {
        handles: Vec<HANDLE>,
        view: Option<MEMORY_MAPPED_VIEW_ADDRESS>,
    }

    impl Drop for Opened {
        fn drop(&mut self) {
            // SAFETY: Every handle and the view were opened by `run` and are closed once.
            unsafe {
                if let Some(view) = self.view.take() {
                    UnmapViewOfFile(view);
                }
                for h in self.handles.drain(..).rev() {
                    CloseHandle(h);
                }
            }
        }
    }

    pub(super) fn run<F>(prog: &str, args: &Args, mut before_pack: F) -> i32
    where
        F: FnMut(&mut BundleContext<'_>),
    {
        let mut opened = Opened::default();

        // SAFETY: Plain Win32 call; a null result is handled below.
        let host = unsafe {
            OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_SYNCHRONIZE,
                0,
                args.pid,
            )
        };
        if host.is_null() {
            eprintln!("{prog}: cannot open host process {}", args.pid);
            return 1;
        }
        opened.handles.push(host);

        let shm_wide = to_wide_null(&args.shm_name);
        // SAFETY: The name is NUL-terminated and outlives the call.
        let map = unsafe { OpenFileMappingW(FILE_MAP_READ | FILE_MAP_WRITE, 0, shm_wide.as_ptr()) };
        if map.is_null() {
            eprintln!("{prog}: cannot open shared memory {}", args.shm_name);
            return 1;
        }
        opened.handles.push(map);

        // SAFETY: Mapping the host's section with the size the host created it with.
        let view = unsafe {
            MapViewOfFile(
                map,
                FILE_MAP_READ | FILE_MAP_WRITE,
                0,
                0,
                core::mem::size_of::<CrashSharedMemory>(),
            )
        };
        if view.Value.is_null() {
            eprintln!("{prog}: cannot map shared memory");
            return 1;
        }
        opened.view = Some(view);

        let mut events = [core::ptr::null_mut(); 2];
        for (slot, name) in events
            .iter_mut()
            .zip([&args.trigger_event, &args.done_event])
        {
            let wide = to_wide_null(name);
            // SAFETY: The name is NUL-terminated and outlives the call.
            let ev = unsafe { OpenEventW(EVENT_ALL_ACCESS, 0, wide.as_ptr()) };
            if ev.is_null() {
                eprintln!("{prog}: cannot open event {name}");
                return 1;
            }
            opened.handles.push(ev);
            *slot = ev;
        }
        let [trigger, done] = events;

        // SAFETY: The view is mapped until `opened` drops at the end of this function, and
        // every field of `CrashSharedMemory` is an atomic, so a shared reference is sound
        // while the host writes to it.
        let shm = unsafe { &*view.Value.cast::<CrashSharedMemory>() };
        if shm.magic.load(Ordering::Acquire) != CRASH_SHM_MAGIC {
            eprintln!("{prog}: shared memory version mismatch; host and watcher differ");
            return 1;
        }
        // Handshake: only now that the mapping, both events and the host handle are open
        // does the host's crash filter wait on us.
        shm.watcher_state
            .store(WATCHER_STATE_READY, Ordering::Release);

        // Wait for a crash or for the host to exit. A crash comes first when both are
        // there: the host may end right after it asked.
        let waits = [trigger, host];
        loop {
            // SAFETY: Both handles are open for the duration of the wait.
            let woke = unsafe { WaitForMultipleObjects(2, waits.as_ptr(), 0, INFINITE) };
            if woke != WAIT_OBJECT_0 {
                return 0;
            }
            // Taken back before the report, so a crash during it is not lost.
            // SAFETY: The host's event, open until `opened` drops.
            let armed_again = unsafe { ResetEvent(trigger) } != 0;
            if shm.magic.load(Ordering::Acquire) == CRASH_SHM_MAGIC {
                write_report(prog, args, host, shm, &mut before_pack);
            }
            // SAFETY: As above.
            unsafe { SetEvent(done) };
            if !armed_again {
                return 0;
            }
        }
    }

    /// Writes the dump and the report of the crash the host has in `shm`.
    fn write_report(
        prog: &str,
        args: &Args,
        host: HANDLE,
        shm: &CrashSharedMemory,
        before_pack: &mut impl FnMut(&mut BundleContext<'_>),
    ) {
        let tid = shm.faulting_thread_id.load(Ordering::Acquire);
        let exc_code = shm.exception_code.load(Ordering::Acquire);
        let exc_addr = shm.exception_address.load(Ordering::Acquire);
        let exc_ptrs = shm.exception_pointers_addr.load(Ordering::Acquire);
        let mut bundle = shm.to_bundle_data();

        let _ = std::fs::create_dir_all(&args.crash_dir);
        let tmp_dmp = args.crash_dir.join(format!(".tmp_crash_{}.dmp", args.pid));
        write_minidump(host, args.pid, tid, exc_ptrs, &tmp_dmp);
        let dmp_bytes = std::fs::read(&tmp_dmp).unwrap_or_default();
        let _ = std::fs::remove_file(&tmp_dmp);

        let stage_dir = args.crash_dir.join(format!(".tmp_bundle_{}", args.pid));
        let _ = std::fs::remove_dir_all(&stage_dir);
        let _ = std::fs::create_dir_all(&stage_dir);
        before_pack(&mut BundleContext {
            args,
            host_process: host as usize,
            exception_code: exc_code,
            exception_address: exc_addr,
            thread_id: tid,
            bundle: &mut bundle,
            bundle_dir: &stage_dir,
        });

        if let Err(e) =
            pack_crash_report_zip_with_dir(&args.crash_dir, &dmp_bytes, &bundle, Some(&stage_dir))
        {
            eprintln!("{prog}: cannot write crash report: {e}");
        }
        let _ = std::fs::remove_dir_all(&stage_dir);
    }

    fn write_minidump(host: HANDLE, pid: u32, thread_id: u32, exc_ptrs: u64, out: &Path) {
        let wide = to_wide_null(&out.to_string_lossy());
        // SAFETY: The path is NUL-terminated; a failed open returns INVALID_HANDLE_VALUE.
        let file = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE,
                0,
                core::ptr::null(),
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                core::ptr::null_mut(),
            )
        };
        if file == INVALID_HANDLE_VALUE {
            return;
        }

        let mei = MINIDUMP_EXCEPTION_INFORMATION {
            ThreadId: thread_id,
            ExceptionPointers: exc_ptrs as usize as *mut EXCEPTION_POINTERS,
            ClientPointers: 1,
        };
        let exc_param: *const MINIDUMP_EXCEPTION_INFORMATION = if exc_ptrs != 0 {
            &mei
        } else {
            core::ptr::null()
        };
        // SAFETY: `host` was opened with PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        // `file` is writable, and `mei` outlives the call. ClientPointers tells dbghelp
        // the exception pointers live in the host's address space.
        unsafe {
            MiniDumpWriteDump(
                host,
                pid,
                file,
                MiniDumpNormal,
                exc_param,
                core::ptr::null(),
                core::ptr::null(),
            );
            CloseHandle(file);
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_the_host_command_line() {
        let args = Args::parse(strings(&[
            "--pid",
            "42",
            "--shm",
            r"Local\XCrashShm_42_1",
            "--trigger-event",
            r"Local\XCrashTrig_42_1",
            "--done-event",
            r"Local\XCrashDone_42_1",
            "--crash-dir",
            "reports",
        ]))
        .unwrap();
        assert_eq!(args.pid, 42);
        assert_eq!(args.shm_name, r"Local\XCrashShm_42_1");
        assert_eq!(args.crash_dir, PathBuf::from("reports"));
    }

    #[test]
    fn rejects_missing_unknown_and_malformed_arguments() {
        assert_eq!(Args::parse(strings(&[])).unwrap_err(), "missing --pid");
        assert!(Args::parse(strings(&["--pid", "x"]))
            .unwrap_err()
            .starts_with("invalid --pid"));
        assert_eq!(
            Args::parse(strings(&["--bogus", "1"])).unwrap_err(),
            "unknown argument --bogus"
        );
        assert_eq!(
            Args::parse(strings(&["--pid"])).unwrap_err(),
            "missing value for argument --pid"
        );
    }
}
