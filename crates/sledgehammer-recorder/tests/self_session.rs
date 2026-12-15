//! An AI session on the live link of this test process: what the link refuses in a
//! recording that is no session, and what a session can and cannot do while the game
//! is not in front. A test process has no window, so it is never in front: no picture
//! is taken and no key leaves this process, on any desktop.
#![cfg(windows)]

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_recorder::shots::Shooter;
use sledgehammer_recorder::{EventSink, LiveServer, SessionLink};

/// A pipe of its own: the other live-link tests run at the same time.
const PIPE: &str = "sledgehammer-live-session-selftest";

// The server reopens the pipe between requests, so each request waits for the next
// connection.
fn exchange(req: &Value) -> Value {
    let path = format!(r"\\.\pipe\{PIPE}");
    let started = Instant::now();
    let mut f = loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
        {
            Ok(f) => break f,
            Err(_) if started.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("{path}: {e}"),
        }
    };
    let mut line = serde_json::to_vec(req).unwrap();
    line.push(b'\n');
    f.write_all(&line).unwrap();
    let mut reply = String::new();
    BufReader::new(f).read_line(&mut reply).unwrap();
    serde_json::from_str(&reply).unwrap()
}

fn ask(req: &Value) -> Value {
    let v = exchange(req);
    assert_eq!(v["ok"], true, "{req} -> {v}");
    v
}

/// The error of a request that must be refused.
fn refused(req: &Value) -> String {
    let v = exchange(req);
    assert_eq!(v["ok"], false, "{req} should be refused -> {v}");
    v["error"].as_str().unwrap_or_default().to_owned()
}

fn play(steps: &Value) -> Value {
    json!({ "cmd": "play", "script": { "name": "selftest", "steps": steps } })
}

/// Asks `play_status` until `done` says so.
fn status_when(what: &str, done: impl Fn(&Value) -> bool) -> Value {
    let started = Instant::now();
    loop {
        let st = ask(&json!({ "cmd": "play_status" }));
        if done(&st) {
            return st;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{what}: {st}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Ends the test process when the test runs past `limit`: a pipe exchange that never
/// completes would otherwise hold the CI job until the runner's own timeout.
struct Watchdog(Arc<AtomicBool>);

impl Watchdog {
    fn arm(limit: Duration) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&done);
        std::thread::spawn(move || {
            let started = Instant::now();
            while started.elapsed() < limit {
                if seen.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            eprintln!("the session test is still running after {limit:?}; the live link is stuck");
            std::process::exit(101);
        });
        Self(done)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

#[test]
fn a_session_exists_only_once_attached_and_sends_no_input_without_the_game_in_front() {
    let _watchdog = Watchdog::arm(Duration::from_secs(120));
    let dir = std::env::temp_dir().join(format!("sh-session-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut server = LiveServer::start(PIPE, std::env::current_exe().unwrap()).unwrap();
    let markers =
        json!([{ "marker": "a" }, { "wait_ms": 200 }, { "marker": "b" }, { "wait_ms": 100 }]);

    // A recording that is no AI session: nothing a client sends makes it one.
    assert!(ask(&json!({ "cmd": "status" }))["session"].is_null());
    for req in [
        play(&markers),
        json!({ "cmd": "play_status" }),
        json!({ "cmd": "play_stop" }),
        json!({ "cmd": "screenshot" }),
        json!({ "cmd": "end" }),
    ] {
        let error = refused(&req);
        assert!(error.contains("not an AI session"), "{req} -> {error}");
    }
    assert!(!server.session_ended());
    assert!(ask(&json!({ "cmd": "status" }))["session"].is_null());

    // The developer's harness attaches the session.
    let shooter = Arc::new(Shooter::new(dir.clone(), "selftest", Instant::now()));
    server
        .attach_session(SessionLink {
            events: EventSink::default(),
            trace: dir.join("selftest.shtrace"),
            shooter,
            input: true,
        })
        .unwrap();
    let session = ask(&json!({ "cmd": "status" }))["session"].clone();
    assert_eq!(session["input"], true, "{session}");
    assert_eq!(session["held"], false, "{session}");
    assert_eq!(session["playing"], false, "{session}");
    assert_eq!(session["ended"], false, "{session}");
    assert_eq!(
        (session["plays"].as_u64(), session["screenshots"].as_u64()),
        (Some(0), Some(0))
    );
    assert!(
        session["trace"]
            .as_str()
            .unwrap()
            .ends_with("selftest.shtrace"),
        "{session}"
    );
    assert_eq!(ask(&json!({ "cmd": "play_status" }))["playing"], false);

    // No game window is in front, so there is no picture, and none is stored.
    let error = refused(&json!({ "cmd": "screenshot", "label": "look", "inline": true }));
    assert!(error.contains("the game window is not in front"), "{error}");
    assert!(
        !dir.join("frames").exists()
            || std::fs::read_dir(dir.join("frames"))
                .unwrap()
                .next()
                .is_none()
    );

    // Scripts the link refuses before anything runs.
    let error = refused(&play(&json!([{ "press": "ALT+F4" }])));
    assert!(error.contains("ALT+F4 is not allowed"), "{error}");
    let error = refused(&play(&json!([{ "press": "VK_0x5B" }])));
    assert!(error.contains("the Windows key"), "{error}");
    let error = refused(&play(&json!([{ "wait_ms": 601_000 }])));
    assert!(error.contains("one play is at most 600 s"), "{error}");
    assert_eq!(
        server.session_counts(),
        (0, 0),
        "a refused script is no play"
    );

    // Markers and waits need no focus: the play runs to its end, last wait included.
    let started = ask(&play(&markers));
    assert_eq!(started["started"], true, "{started}");
    assert_eq!(
        (started["actions"].as_u64(), started["duration_ms"].as_u64()),
        (Some(2), Some(300))
    );
    let began = Instant::now();
    let st = status_when("the markers play never ended", |st| st["playing"] == false);
    assert_eq!(st["completed"], true, "{st}");
    assert_eq!(
        (st["sent"].as_u64(), st["actions"].as_u64()),
        (Some(2), Some(2)),
        "{st}"
    );
    assert_eq!(
        (st["screenshots"].as_u64(), st["refused_clicks"].as_u64()),
        (Some(0), Some(0)),
        "{st}"
    );
    assert!(st["waiting_for"].is_null(), "{st}");
    // Asked for at once and answered when it ended: about the script's 300 ms.
    assert!(
        began.elapsed() >= Duration::from_millis(200),
        "ended after {:?}",
        began.elapsed()
    );

    // A key press waits for the game window. It never comes here, so the key is never
    // sent; meanwhile no second play starts, and the first can be stopped.
    ask(&play(
        &json!([{ "marker": "k" }, { "press": "SPACE" }, { "wait_ms": 100 }]),
    ));
    let st = status_when("the key press never waited for the window", |st| {
        st["waiting_for"] == "the game window is not in front"
    });
    assert_eq!(st["playing"], true, "{st}");
    assert_eq!(
        (st["sent"].as_u64(), st["actions"].as_u64()),
        (Some(1), Some(3)),
        "{st}"
    );
    assert_eq!(ask(&json!({ "cmd": "status" }))["session"]["playing"], true);
    let error = refused(&play(&markers));
    assert!(error.contains("a play is still running"), "{error}");
    let st = ask(&json!({ "cmd": "play_stop" }));
    assert_eq!(st["playing"], false, "{st}");
    assert_eq!(st["completed"], false, "{st}");
    assert_eq!(
        st["sent"].as_u64(),
        Some(1),
        "only the marker went out: {st}"
    );
    assert_eq!(server.session_counts(), (2, 0));

    // The end: no more plays or pictures, whoever asks; the status still answers.
    assert!(!server.session_ended());
    assert_eq!(ask(&json!({ "cmd": "end" }))["ended"], true);
    assert!(server.session_ended());
    for req in [play(&markers), json!({ "cmd": "screenshot" })] {
        let error = refused(&req);
        assert!(error.contains("the session has ended"), "{req} -> {error}");
    }
    assert_eq!(ask(&json!({ "cmd": "play_status" }))["completed"], false);
    let session = ask(&json!({ "cmd": "status" }))["session"].clone();
    assert_eq!(session["ended"], true, "{session}");
    assert_eq!(
        (session["plays"].as_u64(), session["screenshots"].as_u64()),
        (Some(2), Some(0))
    );
    // Ending twice, from the game's side too, changes nothing.
    assert_eq!(ask(&json!({ "cmd": "end" }))["ended"], true);
    server.end_session();
    assert_eq!(server.session_counts(), (2, 0));

    server.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
