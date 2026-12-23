//! End to end on Windows: a host process faults inside a guarded call, and the watcher
//! writes a crash report naming the guard's owner, also when the host survived other
//! faults before.
//!
//! Each test re-runs this test binary as the crashing host (`host_that_...`), so the
//! fault ends a child process, not the test runner. The host is our own synthetic
//! process; no game is involved, and the report is written to a temporary folder.
#![cfg(all(windows, target_env = "msvc"))]
#![allow(unsafe_code)]

use std::ffi::{c_char, c_void, CStr};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use sledgehammer_seh::crashwatch::{Config, CrashStatus, Session, DEFAULT_WATCHER_EXE};

const CHILD_ENV: &str = "SH_CRASHWATCH_E2E_DIR";

fn watcher_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_sledgehammer-crashwatch"))
        .parent()
        .unwrap()
        .to_path_buf()
}

// A stand-in for a game that wraps its loop in `__try` (`seh_test_support.c`).
extern "C-unwind" {
    fn sh_test_outer_catch(
        owner: *const c_char,
        site: *const c_char,
        f: Option<unsafe extern "C-unwind" fn(*mut c_void) -> i32>,
        ctx: *mut c_void,
        status_out: *mut i32,
    ) -> i32;
    fn sh_test_faulting_callback(ctx: *mut c_void) -> i32;
}

/// Starts crashwatch in a crashing host, once its watcher is ready.
fn start_session(dir: PathBuf) -> Session {
    // No Windows Error Reporting dialog: the process just ends after our filter.
    // SAFETY: Plain Win32 call.
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::SetErrorMode(
            windows_sys::Win32::System::Diagnostics::Debug::SEM_FAILCRITICALERRORS
                | windows_sys::Win32::System::Diagnostics::Debug::SEM_NOGPFAULTERRORBOX,
        );
    }

    fn labels(status: CrashStatus) -> &'static str {
        match status {
            CrashStatus::GuardedFault => "TEST-E1",
            _ => "TEST-OTHER",
        }
    }

    let mut config = Config::new(dir);
    config.name = "ShE2E";
    config.search_dirs.push(watcher_dir());
    config.status_label = labels;
    let session = Session::start(&config).expect("session starts");

    let deadline = Instant::now() + Duration::from_secs(30);
    while !session.watcher_alive() {
        assert!(
            Instant::now() < deadline,
            "watcher never finished its handshake"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    session
}

/// A fault in a guarded call that nothing catches: the host ends here.
fn crash_in_guard() -> ! {
    sledgehammer_seh::guarded(c"e2e_owner", c"on_tick", -1, || {
        let bad = std::hint::black_box(0x10usize) as *mut i32;
        // SAFETY: Deliberately not safe: an access violation inside the guard.
        unsafe { bad.write_volatile(1) };
        0
    });
    unreachable!("the guard never recovers from a fault");
}

/// The crashing host. Does nothing unless the parent test set `CHILD_ENV`.
#[test]
fn host_that_crashes() {
    let Some(dir) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let session = start_session(dir.into());
    session
        .set_snapshot(0, "load_order.json", r#"["e2e_owner"]"#)
        .unwrap();
    session.push_log(r#"{"msg":"about to fault"}"#);
    crash_in_guard();
}

/// A host that catches its mods' faults and goes on, until one it does not catch.
#[test]
fn host_that_survives_mod_faults_and_then_crashes() {
    let Some(dir) = std::env::var_os(CHILD_ENV) else {
        return;
    };
    let _session = start_session(dir.into());
    let tick_that_faults = |owner: &CStr| {
        let mut status = 0;
        // SAFETY: The strings and `status` outlive the call; the callback writes through
        // null on purpose, and the outer handler catches it.
        let caught = unsafe {
            sh_test_outer_catch(
                owner.as_ptr(),
                c"on_tick".as_ptr(),
                Some(sh_test_faulting_callback),
                std::ptr::null_mut(),
                &mut status,
            )
        };
        assert_eq!(caught, 1, "the host caught the fault");
    };
    // The same fault on every frame, and one from a second mod in between.
    for frame in 0..200 {
        tick_that_faults(c"mod_a");
        if frame == 100 {
            tick_that_faults(c"mod_b");
        }
    }
    crash_in_guard();
}

/// Runs the test `name` of this binary as the host until it crashes, and returns the
/// folder it wrote to and its reports, oldest first.
fn run_host(name: &str) -> (PathBuf, Vec<PathBuf>) {
    assert!(
        watcher_dir().join(DEFAULT_WATCHER_EXE).is_file(),
        "watcher binary missing"
    );
    let dir = std::env::temp_dir().join(format!("sh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, &dir)
        .status()
        .unwrap();
    assert!(!status.success(), "the host was meant to crash");
    assert_eq!(status.code().map(|c| c as u32), Some(0xC000_0005));

    let mut reports: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("crash_report_") && n.ends_with(".zip"))
        })
        .collect();
    reports.sort();
    (dir, reports)
}

fn read_entry(report: &Path, name: &str) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(report).unwrap()).unwrap();
    let mut v = Vec::new();
    archive
        .by_name(name)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .read_to_end(&mut v)
        .unwrap();
    v
}

fn attribution(report: &Path) -> serde_json::Value {
    assert!(
        read_entry(report, "crash.dmp").starts_with(b"MDMP"),
        "crash.dmp is not a minidump"
    );
    serde_json::from_slice(&read_entry(report, "attribution.json")).unwrap()
}

#[test]
fn guarded_fault_produces_an_attributed_report() {
    let (dir, reports) = run_host("host_that_crashes");
    assert_eq!(reports.len(), 1, "expected one report in {}", dir.display());

    let read = |name: &str| read_entry(&reports[0], name);
    let attr = attribution(&reports[0]);
    assert_eq!(attr["status"], "guarded_fault");
    assert_eq!(attr["code"], "TEST-E1");
    assert_eq!(attr["owner"], "e2e_owner");
    assert_eq!(attr["site"], "on_tick");
    assert_eq!(attr["exception_code"], "0xC0000005");

    assert_eq!(read("load_order.json"), br#"["e2e_owner"]"#);
    let logs = String::from_utf8(read("recent_logs.jsonl")).unwrap();
    assert!(logs.contains("about to fault"), "{logs}");
    assert!(logs.contains("\"owner\":\"e2e_owner\""), "{logs}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_crash_after_faults_the_game_survived_still_gets_its_report() {
    let (dir, reports) = run_host("host_that_survives_mod_faults_and_then_crashes");
    let owners: Vec<String> = reports
        .iter()
        .map(|r| attribution(r)["owner"].as_str().unwrap().to_owned())
        .collect();
    // One report for each fault, however often it came back, and one for the crash.
    assert_eq!(owners, ["mod_a", "mod_b", "e2e_owner"], "{}", dir.display());

    let _ = std::fs::remove_dir_all(&dir);
}
