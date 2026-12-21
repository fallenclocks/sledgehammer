//! The tools of an AI-run session against a fake game: the model looks, plays, reads
//! the growing trace and ends the session, and only what the developer allowed
//! reaches the game.

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_mcp::{Session, LIVE_TRACE};
use sledgehammer_scan::testing::{call_graph_game, CallGraphGame};
use sledgehammer_trace::TraceWriter;

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn call(s: &mut Session, name: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }))
        .unwrap();
    r["result"].clone()
}

fn ok(s: &mut Session, name: &str, args: Value) -> Value {
    let r = call(s, name, args);
    assert!(r["isError"].is_null(), "{r}");
    r["structuredContent"].clone()
}

fn refused(s: &mut Session, name: &str, args: Value) -> String {
    let r = call(s, name, args);
    assert_eq!(r["isError"], true, "{r}");
    r["content"][0]["text"].as_str().unwrap().to_owned()
}

fn tool_names(s: &mut Session) -> Vec<String> {
    let list = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

/// A trace of `seconds` s: F0 runs throughout; F8 runs for 300 ms after each `jump`
/// marker, written every 4 s from the fourth second on.
fn write_trace(path: &Path, sha: &str, fx: &CallGraphGame, seconds: u64) {
    let mut w = TraceWriter::new(Vec::new(), 100, sha).unwrap();
    for i in 0..seconds * 10 {
        let t = i * 100;
        let marker = t >= 4_000 && t % 4_000 == 0;
        if marker {
            w.event(t, "script", "jump").unwrap();
        }
        let mut hits = vec![(fx.f[0], 5)];
        if t >= 4_000 && t % 4_000 < 300 {
            hits.push((fx.f[8], 2));
        }
        w.window(t, 10, &mut hits).unwrap();
    }
    std::fs::write(path, w.finish().unwrap()).unwrap();
}

/// What the fake game was asked, and how it answers.
#[derive(Clone)]
struct Game {
    sent: Arc<Mutex<Vec<Value>>>,
    /// Answers of `play_status`, first to last; the last one repeats.
    statuses: Arc<Mutex<Vec<Value>>>,
}

impl Game {
    fn asked(&self, cmd: &str) -> Vec<Value> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r["cmd"] == cmd)
            .cloned()
            .collect()
    }
}

/// A game in an AI session (`session` is what `status` says of it; `Value::Null` for a
/// recording that is not one).
fn fake_game(s: &mut Session, exe_sha: &str, session: Value) -> Game {
    let game = Game {
        sent: Arc::default(),
        statuses: Arc::new(Mutex::new(vec![json!({
            "ok": true, "playing": false, "name": "t", "actions": 4, "sent": 4,
            "completed": true, "paused_ms": 0, "refused_clicks": 0, "screenshots": 1
        })])),
    };
    let (g, exe_sha) = (game.clone(), exe_sha.to_owned());
    s.set_live_link(Box::new(move |req: &Value| {
        g.sent.lock().unwrap().push(req.clone());
        let in_session = !session.is_null();
        let not_a_session = json!({ "ok": false, "error": "this recording is not an AI session: the developer starts one with Record-<game>.cmd -AiSession" });
        Ok(match req["cmd"].as_str().unwrap() {
            "status" => json!({ "ok": true, "pid": 7, "module_base": "0x140000000", "exe_sha256": exe_sha, "session": session }),
            _ if !in_session => not_a_session,
            "screenshot" => json!({
                "ok": true, "file": "frames/abc-000001-map.jpg", "path": "C:\\run\\frames\\abc-000001-map.jpg",
                "t_ms": 5120, "width": 1280, "height": 720, "bytes": 4, "blank": req["label"] == "dark",
                "fingerprint": "00ff00ff00ff00ff", "changed_bits": 31, "jpeg_base64": "/9j/2Q=="
            }),
            "play" => json!({ "ok": true, "started": true, "t_ms": 6000, "duration_ms": 1580, "actions": 4 }),
            "play_status" | "play_stop" => {
                let mut list = g.statuses.lock().unwrap();
                if list.len() > 1 { list.remove(0) } else { list[0].clone() }
            }
            "hud_watch" => json!({
                "ok": true,
                "backend": "wgc",
                "width": 1280,
                "height": 720,
                "rois_count": 1,
                "learned_scenes": ["world_hud"],
                "ring_samples": 1,
                "telemetry": {
                    "t_ms": 1200,
                    "dhash": "0011223344556677",
                    "step_dhash_bits": 0,
                    "step_diff": 0.0,
                    "mean_luma": 82.0,
                    "damage_flash": 0.01,
                    "damage_flash_delta": 0.0,
                    "motion_state": "world_still",
                    "scene": "world_hud",
                    "scene_bits": 0,
                    "rois": [{
                        "name": "hp",
                        "crop": [40, 30, 180, 22],
                        "fill_ratio": 0.95,
                        "fill_delta": 0.0,
                        "dhash": "ff00ff00ff00ff00",
                        "changed_bits": 0,
                        "mean_luma": 110.0,
                        "luma_delta": 0.0
                    }]
                }
            }),
            "feed_burst" => json!({
                "ok": true,
                "backend": "wgc",
                "count": 2,
                "frames": [
                    {
                        "width": 640,
                        "height": 360,
                        "bytes": 4,
                        "jpeg_base64": "/9j/2Q==",
                        "telemetry": {
                            "t_ms": 1100, "dhash": "0011223344556677", "step_dhash_bits": 0,
                            "step_diff": 0.0, "mean_luma": 82.0, "damage_flash": 0.01,
                            "damage_flash_delta": 0.0, "motion_state": "world_still", "rois": []
                        }
                    },
                    {
                        "width": 640,
                        "height": 360,
                        "bytes": 4,
                        "jpeg_base64": "/9j/3Q==",
                        "telemetry": {
                            "t_ms": 1133, "dhash": "0011223344556677", "step_dhash_bits": 2,
                            "step_diff": 4.2, "mean_luma": 80.0, "damage_flash": 0.25,
                            "damage_flash_delta": 0.24, "motion_state": "world_moving", "rois": []
                        }
                    }
                ]
            }),
            "react" => json!({
                "ok": true,
                "triggered": true,
                "backend": "wgc",
                "elapsed_ms": 133,
                "samples": 5,
                "trigger": { "index": 0, "kind": "damage_flash", "detail": "border damage_flash jumped 0.010 -> 0.250" },
                "action_results": [{ "action": "scan_next", "ok": true, "result": { "candidates": 3 } }]
            }),
            "steer" => json!({
                "ok": true,
                "triggered": true,
                "backend": "wgc",
                "elapsed_ms": 1450,
                "samples": 44,
                "unstuck_count": 1,
                "trigger": { "index": 0, "kind": "watch_hit", "detail": "hardware watchpoint recorded 1 new hit(s)" },
                "action_results": [{ "action": "capture_burst", "ok": true, "buffered_frames": 4 }]
            }),
            "pointer_path" => json!({
                "ok": true,
                "target": "0x200001044",
                "chains": [{
                    "root_rva": "0x100020",
                    "root_rva_u32": 1_048_608,
                    "offsets": [68],
                    "offsets_hex": ["0x44"],
                    "depth": 1,
                    "chain_text": "[exe+0x100020] + 0x44"
                }],
                "nodes_visited": 12,
                "bytes_read": 4096,
                "truncated": false,
                "elapsed_ms": 4
            }),
            "end" => json!({ "ok": true, "ended": true }),
            _ => json!({ "ok": false, "error": "no" }),
        })
    }));
    game
}

fn session_status(trace: &Path) -> Value {
    json!({ "input": true, "held": false, "trace": trace.display().to_string(), "t_ms": 9000, "plays": 0, "screenshots": 0, "playing": false, "ended": false })
}

#[test]
fn a_picture_comes_back_as_an_image_and_its_facts_as_json() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = fake_game(
        &mut s,
        &sha(&fx.file),
        session_status(Path::new("x.shtrace")),
    );

    let r = call(
        &mut s,
        "live_screenshot",
        json!({ "label": "map", "max_side": 960 }),
    );
    assert!(r["isError"].is_null(), "{r}");
    let content = r["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "{r}");
    assert_eq!(
        content[1],
        json!({ "type": "image", "data": "/9j/2Q==", "mimeType": "image/jpeg" })
    );
    // The picture is not repeated as text.
    assert!(
        !content[0]["text"].as_str().unwrap().contains("/9j/"),
        "{r}"
    );
    let facts = &r["structuredContent"];
    assert!(facts.get("jpeg_base64").is_none(), "{facts}");
    assert_eq!(facts["file"], "frames/abc-000001-map.jpg");
    assert_eq!(
        (facts["t_ms"].as_u64(), facts["changed_bits"].as_u64()),
        (Some(5120), Some(31))
    );
    assert!(facts.get("note").is_none(), "{facts}");
    assert_eq!(
        game.asked("screenshot"),
        [json!({ "cmd": "screenshot", "inline": true, "label": "map", "max_side": 960 })]
    );

    // A flat picture says what that can mean.
    let dark = ok(&mut s, "live_screenshot", json!({ "label": "dark" }));
    assert!(
        dark["note"]
            .as_str()
            .unwrap()
            .contains("exclusive full screen"),
        "{dark}"
    );

    // Valid crop is forwarded cleanly to the live link.
    let cropped = ok(
        &mut s,
        "live_screenshot",
        json!({ "label": "ammo", "crop": [750, 750, 250, 250] }),
    );
    assert_eq!(cropped["file"], "frames/abc-000001-map.jpg");
    assert_eq!(
        game.asked("screenshot").last().unwrap(),
        &json!({ "cmd": "screenshot", "inline": true, "label": "ammo", "crop": [750, 750, 250, 250] })
    );

    // Arguments are checked before anything reaches the game.
    let before = game.asked("screenshot").len();
    for bad in [
        json!({ "label": "../up" }),
        json!({ "label": 7 }),
        json!({ "max_side": 100 }),
        json!({ "quality": 0 }),
        json!({ "crop": [750, 750, 0, 250] }),
        json!({ "crop": [800, 750, 250, 250] }),
        json!({ "crop": [0, 0, 100] }),
    ] {
        refused(&mut s, "live_screenshot", bad);
    }
    assert_eq!(game.asked("screenshot").len(), before);

    // live_wait_settled validates bounds before hitting the live link.
    for bad in [
        json!({ "timeout_ms": 50 }),
        json!({ "poll_ms": 10 }),
        json!({ "stable_ms": 99_999 }),
        json!({ "max_diff": 0.0 }),
        json!({ "wait_for_change": "yes" }),
    ] {
        refused(&mut s, "live_wait_settled", bad);
    }
    assert!(game.asked("wait_settled").is_empty());
}

#[test]
fn the_model_sends_no_input_unless_the_developer_allows_free_play() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = fake_game(
        &mut s,
        &sha(&fx.file),
        session_status(Path::new("x.shtrace")),
    );
    let script = json!({ "name": "map", "steps": [{ "marker": "map_open" }, { "press": "M" }, { "wait_ms": 1500 }, { "screenshot": "map" }] });

    let names = tool_names(&mut s);
    for listed in ["live_screenshot", "live_trace", "live_end"] {
        assert!(names.iter().any(|n| n == listed), "{listed}: {names:?}");
    }
    for hidden in ["live_play", "live_play_status", "trace_around"] {
        assert!(!names.iter().any(|n| n == hidden), "{hidden}: {names:?}");
    }
    let why = refused(&mut s, "live_play", json!({ "script": script }));
    assert!(why.contains("--free-play"), "{why}");
    assert!(game.asked("play").is_empty());

    s.allow_free_play();
    let names = tool_names(&mut s);
    for listed in [
        "live_play",
        "live_play_status",
        "trace_around",
        "trace_leads",
    ] {
        assert!(names.iter().any(|n| n == listed), "{listed}: {names:?}");
    }
    let r = ok(&mut s, "live_play", json!({ "script": script }));
    assert_eq!(r["completed"], true, "{r}");
    assert_eq!(r["screenshots"], 1, "{r}");
    assert!(r["next"].as_str().unwrap().contains("trace_around"), "{r}");
    let played = game.asked("play");
    assert_eq!(played.len(), 1);
    assert_eq!(played[0]["script"]["steps"][1]["press"], "M");
    // The script as text is read too.
    ok(&mut s, "live_play", json!({ "script": script.to_string() }));
    assert_eq!(game.asked("play").len(), 2);

    // Refused here, before the game sees them: keys that leave the game, a script
    // over the limit, a script that is not one, a wait that is too long.
    for (bad, why) in [
        (
            json!({ "script": { "steps": [{ "press": "ALT+TAB" }] } }),
            "ALT+TAB is not allowed",
        ),
        (
            json!({ "script": { "steps": [{ "press": "91" }] } }),
            "is not allowed",
        ),
        (
            json!({ "script": { "steps": [{ "wait_ms": 601_000 }] } }),
            "at most 600 s",
        ),
        (
            json!({ "script": { "steps": [{ "press": "M", "typo": 1 }] } }),
            "not a play script",
        ),
        (
            json!({ "script": { "steps": [{ "press": "NOPE" }] } }),
            "unknown key",
        ),
        (json!({}), "script is required"),
        (
            json!({ "script": script, "wait_s": 500 }),
            "wait_s must be 0 to 50",
        ),
    ] {
        let said = refused(&mut s, "live_play", bad.clone());
        assert!(said.contains(why), "{bad}: {said}");
    }
    assert_eq!(game.asked("play").len(), 2);
}

#[test]
fn a_play_that_is_still_running_or_waiting_says_what_to_do() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = fake_game(
        &mut s,
        &sha(&fx.file),
        session_status(Path::new("x.shtrace")),
    );
    s.allow_free_play();
    *game.statuses.lock().unwrap() = vec![
        json!({ "ok": true, "playing": true, "sent": 1, "actions": 4, "waiting_for": null }),
        json!({ "ok": true, "playing": true, "sent": 1, "actions": 4, "waiting_for": "the developer is holding input" }),
        json!({ "ok": true, "playing": true, "sent": 2, "actions": 4, "waiting_for": null }),
        json!({ "ok": true, "playing": false, "sent": 2, "actions": 4, "completed": false }),
    ];
    let script = json!({ "steps": [{ "hold": "W", "ms": 5000 }] });
    // No waiting: the first status is the answer.
    let r = ok(
        &mut s,
        "live_play",
        json!({ "script": script, "wait_s": 0 }),
    );
    assert_eq!(r["playing"], true, "{r}");
    assert!(
        r["next"].as_str().unwrap().starts_with("still playing"),
        "{r}"
    );
    let r = ok(&mut s, "live_play_status", json!({}));
    assert!(
        r["next"]
            .as_str()
            .unwrap()
            .contains("the developer is holding input"),
        "{r}"
    );
    // Waiting goes on asking until the play has ended.
    let r = ok(&mut s, "live_play_status", json!({ "wait_s": 5 }));
    assert_eq!(r["playing"], false, "{r}");
    assert!(
        r["next"]
            .as_str()
            .unwrap()
            .contains("stopped before its end"),
        "{r}"
    );
    assert_eq!(game.asked("play_status").len(), 4);
    // Stopping is one request.
    ok(&mut s, "live_play_status", json!({ "stop": true }));
    assert_eq!(game.asked("play_stop").len(), 1);
}

#[test]
fn the_growing_trace_is_loaded_and_loaded_again_in_place() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let trace = dir.path().join("abc.shtrace");
    let build = sha(&fx.file);
    write_trace(&trace, &build, &fx, 10);
    let mut s = Session::open(&fx.file, None).unwrap();
    let _game = fake_game(&mut s, &build, session_status(&trace));
    assert!(s.take_notifications().is_empty());

    let r = ok(&mut s, "live_trace", json!({}));
    assert_eq!(
        (r["trace"].as_u64(), r["label"].as_str()),
        (Some(0), Some(LIVE_TRACE))
    );
    assert_eq!(
        (r["end_ms"].as_u64(), r["windows"].as_u64()),
        (Some(10_000), Some(100))
    );
    assert_eq!(
        r["script_events"],
        json!([{ "detail": "jump", "count": 2, "last_ms": 8000 }])
    );
    // The trace tools appear with the first trace, and the client is told once.
    assert_eq!(
        s.take_notifications(),
        [json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" })]
    );
    assert!(tool_names(&mut s).iter().any(|n| n == "trace_around"));

    // More play: the same index, the longer trace, no second notice.
    write_trace(&trace, &build, &fx, 30);
    let r = ok(&mut s, "live_trace", json!({}));
    assert_eq!(
        (r["trace"].as_u64(), r["end_ms"].as_u64()),
        (Some(0), Some(30_000))
    );
    assert_eq!(r["script_events"][0]["count"], 7);
    assert!(s.take_notifications().is_empty());
    let around = ok(
        &mut s,
        "trace_around",
        json!({ "event": "script", "detail": "jump" }),
    );
    assert_eq!(around["occurrences"], 7, "{around}");
    assert_eq!(
        around["functions"][0]["rva"],
        format!("{:#x}", fx.f[8]).as_str(),
        "{around}"
    );

    // A trace cut off inside a record (the recorder is mid-write) still loads.
    let mut bytes = std::fs::read(&trace).unwrap();
    bytes.truncate(bytes.len() - 3);
    std::fs::write(&trace, bytes).unwrap();
    let r = ok(&mut s, "live_trace", json!({}));
    assert!(r["windows"].as_u64().unwrap() >= 298, "{r}");
}

#[test]
fn a_trace_of_another_build_or_file_kind_is_not_loaded() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let build = sha(&fx.file);

    let other = dir.path().join("other.shtrace");
    write_trace(&other, "00ff", &fx, 5);
    let mut s = Session::open(&fx.file, None).unwrap();
    let _game = fake_game(&mut s, &build, session_status(&other));
    assert!(refused(&mut s, "live_trace", json!({})).contains("recorded on EXE 00ff"));

    // Only a trace file is read, whatever the other end of the pipe names.
    let secret = dir.path().join("notes.txt");
    std::fs::write(&secret, "private").unwrap();
    let mut s = Session::open(&fx.file, None).unwrap();
    let _game = fake_game(&mut s, &build, session_status(&secret));
    let why = refused(&mut s, "live_trace", json!({}));
    assert!(
        why.contains("did not name its trace file") && !why.contains("private"),
        "{why}"
    );
}

#[test]
fn ending_the_session_loads_the_last_of_the_trace() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let trace = dir.path().join("abc.shtrace");
    let build = sha(&fx.file);
    write_trace(&trace, &build, &fx, 12);
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = fake_game(&mut s, &build, session_status(&trace));

    let r = ok(&mut s, "live_end", json!({}));
    assert_eq!(r["ended"], true, "{r}");
    assert_eq!(r["trace"]["end_ms"], 12_000, "{r}");
    assert_eq!(game.asked("end"), [json!({ "cmd": "end" })]);
    // What was loaded stays readable after the game is gone.
    std::fs::remove_file(&trace).unwrap();
    let around = ok(
        &mut s,
        "trace_around",
        json!({ "event": "script", "detail": "jump" }),
    );
    assert_eq!(around["occurrences"], 2, "{around}");
}

#[test]
fn a_recording_that_is_not_an_ai_session_refuses_all_of_it() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = fake_game(&mut s, &sha(&fx.file), Value::Null);
    s.allow_free_play();
    for (tool, args) in [
        ("live_screenshot", json!({})),
        (
            "live_play",
            json!({ "script": { "steps": [{ "press": "M" }] } }),
        ),
        ("live_play_status", json!({})),
        ("live_trace", json!({})),
        ("live_end", json!({})),
    ] {
        let why = refused(&mut s, tool, args);
        assert!(why.contains("not an AI session"), "{tool}: {why}");
    }
    // Ending needs a session to end: no `end` reached the game.
    assert!(game.asked("end").is_empty());
}

#[test]
fn the_server_says_its_tool_list_can_change() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let init = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }))
        .unwrap();
    assert_eq!(
        init["result"]["capabilities"]["tools"]["listChanged"], true,
        "{init}"
    );
}

#[test]
fn watch_only_ai_session_ends_cleanly_without_a_trace_and_explains_live_trace() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let watch_only_status = json!({
        "input": true,
        "held": false,
        "trace": Value::Null,
        "watch_only": true,
        "t_ms": 1200,
        "plays": 0,
        "screenshots": 0,
        "playing": false,
        "ended": false,
    });
    let game = fake_game(&mut s, &sha(&fx.file), watch_only_status);
    s.allow_free_play();

    // No 1 kHz trace is recorded in watch-only mode: live_trace explains why cleanly.
    let why = refused(&mut s, "live_trace", json!({}));
    assert!(why.contains("watch-only"), "{why}");

    // live_play and live_end both work cleanly without a .shtrace file.
    let played = ok(
        &mut s,
        "live_play",
        json!({ "script": { "steps": [{ "press": "SPACE" }, { "wait_ms": 100 }] } }),
    );
    assert_eq!(played["completed"], true, "{played}");

    let ended = ok(&mut s, "live_end", json!({}));
    assert_eq!(ended["ended"], true, "{ended}");
    assert_eq!(ended["watch_only"], true, "{ended}");
    assert!(ended["trace"].is_null(), "{ended}");
    assert_eq!(game.asked("end"), [json!({ "cmd": "end" })]);
}

#[test]
fn live_feed_and_reflex_tools_validate_gate_and_strip_burst_images() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = fake_game(
        &mut s,
        &sha(&fx.file),
        session_status(Path::new("x.shtrace")),
    );

    // All four new tools stay gated behind --free-play.
    for (tool, args) in [
        ("live_hud_watch", json!({})),
        ("live_feed_burst", json!({})),
        (
            "live_react",
            json!({ "triggers": [{ "kind": "damage_flash" }] }),
        ),
        ("live_steer", json!({})),
    ] {
        let why = refused(&mut s, tool, args);
        assert!(why.contains("--free-play"), "{tool}: {why}");
    }
    assert!(game.asked("hud_watch").is_empty());

    s.allow_free_play();

    // 1. live_hud_watch forwards valid ROIs and rejects invalid ones before touching the link.
    let watched = ok(
        &mut s,
        "live_hud_watch",
        json!({
            "rois": [{ "name": "hp", "crop": [40, 30, 180, 22] }],
            "learn_scene": "world_hud"
        }),
    );
    assert_eq!(watched["telemetry"]["scene"], "world_hud");
    assert_eq!(game.asked("hud_watch").len(), 1);
    refused(
        &mut s,
        "live_hud_watch",
        json!({ "rois": [{ "name": "bad/name", "crop": [0, 0, 100, 100] }] }),
    );
    refused(
        &mut s,
        "live_hud_watch",
        json!({ "rois": [{ "name": "hp", "crop": [900, 0, 200, 100] }] }),
    );
    assert_eq!(game.asked("hud_watch").len(), 1);

    // 2. live_feed_burst strips inline jpeg_base64 from JSON and returns multiple MCP image blocks.
    let burst_raw = call(&mut s, "live_feed_burst", json!({ "max_frames": 2 }));
    assert!(burst_raw["isError"].is_null(), "{burst_raw}");
    let content = burst_raw["content"].as_array().unwrap();
    assert_eq!(content.len(), 3, "{burst_raw}");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["data"], "/9j/2Q==");
    assert_eq!(content[2]["type"], "image");
    assert_eq!(content[2]["data"], "/9j/3Q==");
    assert!(!content[0]["text"].as_str().unwrap().contains("/9j/"));
    assert!(burst_raw["structuredContent"]["frames"][0]
        .get("jpeg_base64")
        .is_none());

    // 3. live_react rejects empty triggers and forbidden press_key combos before touching the link.
    refused(&mut s, "live_react", json!({ "triggers": [] }));
    refused(
        &mut s,
        "live_react",
        json!({
            "triggers": [{ "kind": "damage_flash" }],
            "actions": [{ "action": "press_key", "key": "ALT+F4" }]
        }),
    );
    assert!(game.asked("react").is_empty());
    let reacted = ok(
        &mut s,
        "live_react",
        json!({
            "timeout_ms": 5000,
            "poll_ms": 33,
            "triggers": [{ "kind": "damage_flash", "min_score": 0.15 }],
            "actions": [{ "action": "scan_next", "slot": "hp", "filter": { "op": "decreased" } }]
        }),
    );
    assert_eq!(reacted["triggered"], true);
    assert_eq!(game.asked("react").len(), 1);

    // 4. live_steer rejects forbidden move_key and forwards valid bounded steering.
    refused(&mut s, "live_steer", json!({ "move_key": "ALT+TAB" }));
    refused(&mut s, "live_steer", json!({ "timeout_ms": 99_999 }));
    assert!(game.asked("steer").is_empty());
    let steered = ok(
        &mut s,
        "live_steer",
        json!({
            "move_key": "W",
            "timeout_ms": 4000,
            "stuck_ms": 600,
            "turn_dx": 180,
            "triggers": [{ "kind": "watch_hit", "min_new_hits": 1 }],
            "actions": [{ "action": "capture_burst" }]
        }),
    );
    assert_eq!(steered["triggered"], true);
    assert_eq!(steered["unstuck_count"], 1);
    assert_eq!(game.asked("steer").len(), 1);

    // 5. live_pointer_path validates bounds and forwards hex/integer target cleanly.
    refused(
        &mut s,
        "live_pointer_path",
        json!({ "target": "0x200001044", "max_depth": 9 }),
    );
    refused(
        &mut s,
        "live_pointer_path",
        json!({ "target": "0x200001044", "max_offset": 16 }),
    );
    assert!(game.asked("pointer_path").is_empty());
    let paths = ok(
        &mut s,
        "live_pointer_path",
        json!({ "target": "0x200001044", "max_depth": 2, "max_offset": 4096, "max_results": 8 }),
    );
    assert_eq!(paths["chains"][0]["root_rva"], "0x100020");
    assert_eq!(game.asked("pointer_path").len(), 1);
}
