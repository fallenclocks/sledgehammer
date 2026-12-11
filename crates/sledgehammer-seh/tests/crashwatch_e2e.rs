//! End to end on Windows: a host process faults inside a guarded call, and the watcher
//! writes a crash report naming the guard's owner.
//!
//! The test re-runs this test binary as the crashing host (`host_that_crashes`), so the
//! fault ends a child process, not the test runner. The host is our own synthetic
//! process; no game is involved, and the report is written to a temporary folder.
#![cfg(all(windows, target_env = "msvc"))]
#![allow(unsafe_code)]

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

/// The crashing host. Does nothing unless the parent test set `CHILD_ENV`.
#[test]
fn host_that_crashes() {
    let Some(dir) = std::env::var_os(CHILD_ENV) else {
        return;
    };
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

    let mut config = Config::new(PathBuf::from(dir));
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
        .set_snapshot(0, "load_order.json", r#"["e2e_owner"]"#)
        .unwrap();
    session.push_log(r#"{"msg":"about to fault"}"#);

    sledgehammer_seh::guarded(c"e2e_owner", c"on_tick", -1, || {
        let bad = std::hint::black_box(0x10usize) as *mut i32;
        // SAFETY: Deliberately not safe: an access violation inside the guard.
        unsafe { bad.write_volatile(1) };
        0
    });
    unreachable!("the guard never recovers from a fault");
}

#[test]
fn guarded_fault_produces_an_attributed_report() {
    assert!(
        watcher_dir().join(DEFAULT_WATCHER_EXE).is_file(),
        "watcher binary missing"
    );
    let dir = std::env::temp_dir().join(format!("sh-crashwatch-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "host_that_crashes",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, &dir)
        .status()
        .unwrap();
    assert!(!status.success(), "the host was meant to crash");
    assert_eq!(status.code().map(|c| c as u32), Some(0xC000_0005));

    let reports: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("crash_report_") && n.ends_with(".zip"))
        })
        .collect();
    assert_eq!(reports.len(), 1, "expected one report in {}", dir.display());

    let mut archive = zip::ZipArchive::new(std::fs::File::open(&reports[0]).unwrap()).unwrap();
    let mut read = |name: &str| {
        let mut v = Vec::new();
        archive
            .by_name(name)
            .unwrap_or_else(|e| panic!("{name}: {e}"))
            .read_to_end(&mut v)
            .unwrap();
        v
    };
    let dmp = read("crash.dmp");
    assert!(dmp.starts_with(b"MDMP"), "crash.dmp is not a minidump");

    let attr: serde_json::Value = serde_json::from_slice(&read("attribution.json")).unwrap();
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
