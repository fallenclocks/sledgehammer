//! Crashwatch beside a game that has its own crash handler, and after a crash the game
//! survived.
//!
//! Each test re-runs this test binary as the host. The host never faults for real: it
//! hands `UnhandledExceptionFilter` a made-up exception, which is what a game does from
//! its own handler, so it lives on and can report a second one.
#![cfg(windows)]
#![allow(unsafe_code)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sledgehammer_seh::crashwatch::{Config, Session};
use windows_sys::Win32::Foundation::EXCEPTION_ACCESS_VIOLATION;
use windows_sys::Win32::System::Diagnostics::Debug::{
    RtlCaptureContext, SetUnhandledExceptionFilter, UnhandledExceptionFilter, CONTEXT,
    EXCEPTION_POINTERS, EXCEPTION_RECORD, LPTOP_LEVEL_EXCEPTION_FILTER,
};

const DIR_ENV: &str = "SH_CRASHWATCH_FILTERS_DIR";
const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
/// A handler called this often for one crash is going round in circles.
const TOO_MANY: u32 = 50;
const EXIT_IN_CIRCLES: i32 = 77;

static FIRST_CALLS: AtomicU32 = AtomicU32::new(0);
static GAME_CALLS: AtomicU32 = AtomicU32::new(0);
static OTHER_CALLS: AtomicU32 = AtomicU32::new(0);
static BEHIND_GAME: AtomicUsize = AtomicUsize::new(0);
static BEHIND_OTHER: AtomicUsize = AtomicUsize::new(0);

fn count(calls: &AtomicU32) {
    if calls.fetch_add(1, Ordering::SeqCst) >= TOO_MANY {
        std::process::exit(EXIT_IN_CIRCLES);
    }
}

fn install(filter: LPTOP_LEVEL_EXCEPTION_FILTER) -> usize {
    // SAFETY: A plain Win32 call with a filter of this test.
    unsafe { SetUnhandledExceptionFilter(filter) }.map_or(0, |f| f as usize)
}

/// Calls the filter that was there before, as crash handlers like Breakpad's do.
fn chain(behind: &AtomicUsize, ep: *const EXCEPTION_POINTERS) -> i32 {
    let raw = behind.load(Ordering::SeqCst);
    assert_ne!(raw, 0, "no filter was installed before this one");
    // SAFETY: `raw` is a filter `SetUnhandledExceptionFilter` returned.
    let f = unsafe {
        std::mem::transmute::<usize, unsafe extern "system" fn(*const EXCEPTION_POINTERS) -> i32>(
            raw,
        )
    };
    // SAFETY: The same pointers this filter was given.
    unsafe { f(ep) }
}

/// The filter installed before crashwatch. It ends the chain, so no system dialog.
unsafe extern "system" fn first_filter(_ep: *const EXCEPTION_POINTERS) -> i32 {
    count(&FIRST_CALLS);
    EXCEPTION_EXECUTE_HANDLER
}

/// The game's crash handler, installed over crashwatch's.
unsafe extern "system" fn game_filter(ep: *const EXCEPTION_POINTERS) -> i32 {
    count(&GAME_CALLS);
    chain(&BEHIND_GAME, ep)
}

/// A crash handler a second library installs later still.
unsafe extern "system" fn other_filter(ep: *const EXCEPTION_POINTERS) -> i32 {
    count(&OTHER_CALLS);
    chain(&BEHIND_OTHER, ep)
}

#[repr(align(16))]
struct Aligned(CONTEXT);

/// Reports an access violation at `address` the way a game's own handler does.
fn report_crash_at(address: usize) -> i32 {
    // SAFETY: Both are plain data, for which all zeroes is a valid value.
    let (mut record, mut context): (EXCEPTION_RECORD, Aligned) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    record.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
    record.ExceptionAddress = address as *mut _;
    // SAFETY: `context` is writable and aligned as the call wants it.
    unsafe { RtlCaptureContext(&mut context.0) };
    let ep = EXCEPTION_POINTERS {
        ExceptionRecord: &mut record,
        ContextRecord: &mut context.0,
    };
    // SAFETY: `ep` and what it points to outlive the call.
    unsafe { UnhandledExceptionFilter(&ep) }
}

fn watcher_dir() -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_sledgehammer-crashwatch"))
        .parent()
        .unwrap()
        .to_path_buf()
}

fn start_session(dir: PathBuf) -> Session {
    let mut config = Config::new(dir);
    config.name = "ShFilters";
    config.search_dirs.push(watcher_dir());
    let session = Session::start(&config).expect("session starts");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !session.watcher_alive() {
        assert!(Instant::now() < deadline, "the watcher never got ready");
        std::thread::sleep(Duration::from_millis(50));
    }
    session
}

/// Runs the test `name` of this binary as the host and returns its exit code and the
/// fault address of every report it left, oldest first.
fn run_host(name: &str) -> (Option<i32>, Vec<String>) {
    let dir = std::env::temp_dir().join(format!("sh-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture", "--test-threads=1"])
        .env(DIR_ENV, &dir)
        .status()
        .unwrap();
    let mut reports: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "zip"))
        .collect();
    reports.sort();
    let addresses = reports
        .iter()
        .map(|p| {
            let mut zip = zip::ZipArchive::new(std::fs::File::open(p).unwrap()).unwrap();
            let mut json = String::new();
            zip.by_name("attribution.json")
                .unwrap()
                .read_to_string(&mut json)
                .unwrap();
            let v: serde_json::Value = serde_json::from_str(&json).unwrap();
            v["exception_address"].as_str().unwrap().to_owned()
        })
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    (status.code(), addresses)
}

#[test]
fn host_that_survives_a_crash() {
    let Some(dir) = std::env::var_os(DIR_ENV) else {
        return;
    };
    install(Some(first_filter));
    let session = start_session(dir.into());
    report_crash_at(0x1111);
    report_crash_at(0x2222);
    drop(session);
}

#[test]
fn a_crash_after_one_the_game_survived_gets_its_own_report() {
    let (code, reports) = run_host("host_that_survives_a_crash");
    assert_eq!(code, Some(0));
    assert_eq!(reports, ["0x0000000000001111", "0x0000000000002222"]);
}

#[test]
fn host_with_crash_handlers_of_its_own() {
    let Some(dir) = std::env::var_os(DIR_ENV) else {
        return;
    };
    install(Some(first_filter));
    let session = start_session(dir.into());
    // The game installs its handler over ours, twice, and we take the slot back each
    // time. Then another library does the same.
    for _ in 0..2 {
        BEHIND_GAME.store(install(Some(game_filter)), Ordering::SeqCst);
        assert!(session.reassert_filter());
        assert!(!session.reassert_filter());
    }
    BEHIND_OTHER.store(install(Some(other_filter)), Ordering::SeqCst);
    assert!(session.reassert_filter());

    let calls =
        || [&OTHER_CALLS, &GAME_CALLS, &FIRST_CALLS].map(|calls| calls.swap(0, Ordering::SeqCst));
    let on_another_thread = || {
        std::thread::spawn(|| report_crash_at(0x3333))
            .join()
            .unwrap()
    };
    assert_eq!(report_crash_at(0x3333), EXCEPTION_EXECUTE_HANDLER);
    assert_eq!(calls(), [1, 1, 1], "each handler runs once");
    assert_eq!(on_another_thread(), EXCEPTION_EXECUTE_HANDLER);
    assert_eq!(
        calls(),
        [1, 1, 1],
        "each handler runs once on another thread"
    );

    // With crashwatch gone the others still reach each other.
    drop(session);
    assert_eq!(report_crash_at(0x3333), EXCEPTION_EXECUTE_HANDLER);
    assert_eq!(
        calls(),
        [1, 1, 1],
        "each handler runs once without crashwatch"
    );
}

#[test]
fn a_game_with_its_own_crash_handlers_runs_each_of_them_once() {
    let (code, _) = run_host("host_with_crash_handlers_of_its_own");
    assert_ne!(
        code,
        Some(EXIT_IN_CIRCLES),
        "the handlers call each other in circles"
    );
    assert_eq!(code, Some(0));
}
