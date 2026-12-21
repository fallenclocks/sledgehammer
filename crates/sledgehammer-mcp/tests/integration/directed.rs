//! A directed session against a fake game: the model plays by run directions, and the
//! tools keep it to them. The fake game is a small state machine (a title menu, the
//! world, a map and an inventory); the "model" here reads the true screen from it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_mcp::{Journal, Session, Verdict, JOURNAL_SCHEMA, LEAD_MS, MAX_MISSES};
use sledgehammer_scan::testing::{call_graph_game, CallGraphGame};
use sledgehammer_trace::script::{expand, Script};
use sledgehammer_trace::TraceWriter;

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn directions(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut v = json!({
        "schema": "sledgehammer.run-directions/1",
        "id": "mini",
        "version": 1,
        "maintained_in": "fallenclocks/sledgehammer",
        "game": { "title": "mini-rpg", "exe": "mini.exe" },
        "mode": "Single player.",
        "never": ["Never open the options menu."],
        "states": [
            { "id": "title", "looks_like": "The title menu." },
            { "id": "world", "looks_like": "The game world with the health bar." },
            { "id": "map", "looks_like": "The full-screen map." },
            { "id": "bag", "looks_like": "The inventory grid." }
        ],
        "start": "world",
        "boot": "title",
        "actions": [
            { "id": "continue", "from": "title", "to": "world", "steps": [{ "press": "ENTER" }], "settle_ms": 5000 },
            { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 1000 },
            { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "ESC" }], "settle_ms": 1000 },
            { "id": "bag.open", "from": "world", "to": "bag", "steps": [{ "press": "I" }], "settle_ms": 1000 },
            { "id": "bag.close", "from": "bag", "to": "world", "steps": [{ "press": "ESC" }], "settle_ms": 1000 },
            { "id": "jump", "from": "world", "to": "world", "steps": [{ "press": "SPACE" }], "settle_ms": 1500 },
            { "id": "idle", "from": "world", "to": "world", "steps": [], "settle_ms": 1500 },
            { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 1000 }
        ],
        "wishes": [
            { "id": "ui.map.open", "action": "map.open", "repeats": 3, "negative": "idle", "competing": ["bag.open"], "domain": "cap.ui", "note": "Mods add map markers." },
            { "id": "player.jump", "action": "jump", "repeats": 2, "negative": "idle", "note": "Mods change the jump height." },
            { "id": "player.swim", "note": "Nobody has found water yet." }
        ]
    });
    edit(&mut v);
    v.to_string().into_bytes()
}

/// Where an action leads in the fake game, from the screen it is on.
fn effect(action: &str, screen: &str) -> Option<&'static str> {
    Some(match (action, screen) {
        ("continue", "title") | ("map.close", "map") | ("bag.close", "bag") => "world",
        ("map.open", "world") => "map",
        ("bag.open", "world") => "bag",
        ("jump" | "idle", "world") => "world",
        ("back", "title") => "title",
        ("back", _) => "world",
        _ => return None,
    })
}

struct World {
    clock: u64,
    screen: &'static str,
    in_front: bool,
    input: bool,
    ended: bool,
    is_session: bool,
    /// The game has closed: nothing answers on the live link.
    gone: bool,
    sent: Vec<Value>,
    /// The marker time, the action and whether it took effect, per play.
    plays: Vec<(u64, String, bool)>,
    last: Value,
    /// Actions whose next plays do nothing: the key press is lost.
    dud: BTreeMap<String, u32>,
    /// What the next play reports as paused.
    pause_next: u64,
    /// The next play waits for the window and does not end by itself.
    stuck_next: bool,
    shots: u64,
    trace: PathBuf,
    exe_sha: String,
}

#[derive(Clone)]
struct Mini(Arc<Mutex<World>>);

impl Mini {
    fn with<T>(&self, f: impl FnOnce(&mut World) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    fn screen(&self) -> &'static str {
        self.with(|w| w.screen)
    }

    fn asked(&self, cmd: &str) -> Vec<Value> {
        self.with(|w| w.sent.iter().filter(|r| r["cmd"] == cmd).cloned().collect())
    }

    fn played(&self) -> Vec<String> {
        self.with(|w| w.plays.iter().map(|p| p.1.clone()).collect())
    }

    /// Writes the trace of the session so far, the way the recorder would have: F0
    /// runs all the time; after an action that took effect, F8 runs for the map, F9
    /// for the inventory, F7 for either (shared menu code) and F10 for a jump.
    fn write_trace(&self, fx: &CallGraphGame) {
        self.with(|w| {
            let mut out = TraceWriter::new(Vec::new(), 100, &w.exe_sha).unwrap();
            let mut plays = w.plays.iter().peekable();
            let mut t = 0;
            while t < w.clock {
                while let Some((at, action, _)) = plays.peek().filter(|p| p.0 <= t) {
                    out.event(*at, "script", action).unwrap();
                    plays.next();
                }
                let mut hits = vec![(fx.f[0], 5)];
                for (at, action, took) in &w.plays {
                    if *took && t >= *at && t < at + 300 {
                        match action.as_str() {
                            "map.open" => hits.extend([(fx.f[8], 2), (fx.f[7], 1)]),
                            "bag.open" => hits.extend([(fx.f[9], 2), (fx.f[7], 1)]),
                            "jump" => hits.push((fx.f[10], 3)),
                            _ => {}
                        }
                    }
                }
                let mut leaf = hits.clone();
                out.window_with_leaf(t, 10, &mut hits, &mut leaf).unwrap();
                t += 100;
            }
            std::fs::write(&w.trace, out.finish().unwrap()).unwrap();
        });
    }
}

fn answer(w: &mut World, req: &Value) -> Value {
    w.sent.push(req.clone());
    let cmd = req["cmd"].as_str().unwrap();
    if cmd == "status" {
        let session = if w.is_session {
            json!({
                "input": w.input, "held": false, "trace": w.trace.display().to_string(),
                "t_ms": w.clock, "plays": w.plays.len(), "screenshots": w.shots,
                "playing": w.last["playing"] == true, "ended": w.ended,
            })
        } else {
            Value::Null
        };
        return json!({ "ok": true, "pid": 7, "module_base": "0x140000000", "exe_sha256": w.exe_sha, "session": session });
    }
    if !w.is_session {
        return json!({ "ok": false, "error": "this recording is not an AI session: the developer starts one with Record-<game>.cmd -AiSession" });
    }
    if w.ended && cmd != "play_status" {
        return json!({ "ok": false, "error": "the session has ended" });
    }
    match cmd {
        "play" => {
            if w.last["playing"] == true {
                return json!({ "ok": false, "error": "a play is still running: ask play_status, or send play_stop" });
            }
            let script: Script = serde_json::from_value(req["script"].clone()).unwrap();
            let timeline = expand(&script).unwrap();
            let action = script.steps[1]
                .marker
                .clone()
                .expect("the marker comes second");
            assert_eq!(script.steps[0].wait_ms, Some(LEAD_MS), "{script:?}");
            let started = w.clock;
            let mut status = json!({
                "ok": true, "name": timeline.name, "started_ms": started,
                "duration_ms": timeline.duration_ms, "actions": timeline.actions.len(),
            });
            if std::mem::take(&mut w.stuck_next) {
                // The marker was written; the key waits for the window.
                w.plays.push((started + LEAD_MS, action, false));
                status["playing"] = json!(true);
                status["sent"] = json!(1);
                status["waiting_for"] = json!("the game window is not in front");
                w.clock = started + LEAD_MS + 500;
            } else {
                let lost = w.dud.get_mut(&action).filter(|n| **n > 0).map(|n| *n -= 1);
                let to = effect(&action, w.screen).filter(|_| lost.is_none());
                if let Some(to) = to {
                    w.screen = to;
                }
                w.plays.push((started + LEAD_MS, action, to.is_some()));
                let paused = std::mem::take(&mut w.pause_next);
                status["playing"] = json!(false);
                status["sent"] = json!(timeline.actions.len());
                status["waiting_for"] = Value::Null;
                status["completed"] = json!(true);
                status["paused_ms"] = json!(paused);
                status["refused_clicks"] = json!(0);
                status["screenshots"] = json!(0);
                // The model takes two seconds to answer; plays start on a window.
                w.clock = (started + timeline.duration_ms + paused + 2000).div_ceil(100) * 100;
            }
            w.last = status;
            json!({ "ok": true, "started": true, "t_ms": started, "duration_ms": timeline.duration_ms, "actions": timeline.actions.len() })
        }
        "play_status" => w.last.clone(),
        "play_stop" => {
            if w.last["playing"] == true {
                w.last["playing"] = json!(false);
                w.last["waiting_for"] = Value::Null;
                w.last["completed"] = json!(false);
                w.last["paused_ms"] = json!(500);
                w.last["refused_clicks"] = json!(0);
                w.last["screenshots"] = json!(0);
                w.clock = (w.clock + 2000).div_ceil(100) * 100;
            }
            w.last.clone()
        }
        "screenshot" => {
            if !w.in_front {
                return json!({ "ok": false, "error": "the game window is not in front" });
            }
            w.shots += 1;
            let file = format!(
                "frames/s-{:06}-{}.jpg",
                w.shots,
                req["label"].as_str().unwrap_or("shot")
            );
            json!({
                "ok": true, "file": file, "path": format!("C:\\run\\{file}"), "t_ms": w.clock,
                "width": 1280, "height": 720, "bytes": 4, "blank": false,
                "fingerprint": "00ff00ff00ff00ff", "changed_bits": 30, "jpeg_base64": "/9j/2Q=="
            })
        }
        "end" => {
            w.ended = true;
            w.last["playing"] = json!(false);
            json!({ "ok": true, "ended": true })
        }
        _ => json!({ "ok": false, "error": "no" }),
    }
}

/// A session on the fixture EXE with the mini game behind its live link, in an AI
/// session that writes its trace to `<dir>/<tag>-<pid>.shtrace`.
fn start(fx: &CallGraphGame, dir: &Path, tag: &str) -> (Session, Mini) {
    let mut s = Session::open(&fx.file, None).unwrap();
    let game = Mini(Arc::new(Mutex::new(World {
        clock: 20_000,
        screen: "title",
        in_front: true,
        input: true,
        ended: false,
        is_session: true,
        gone: false,
        sent: Vec::new(),
        plays: Vec::new(),
        last: json!({ "ok": true, "playing": false }),
        dud: BTreeMap::new(),
        pause_next: 0,
        stuck_next: false,
        shots: 0,
        trace: dir.join(format!("{tag}-{}.shtrace", std::process::id())),
        exe_sha: sha(&fx.file),
    })));
    link(&mut s, &game);
    (s, game)
}

fn link(s: &mut Session, game: &Mini) {
    let g = game.clone();
    s.set_live_link(Box::new(move |req: &Value| {
        g.with(|w| {
            if w.gone {
                Err("no game with the live link".to_owned())
            } else {
                Ok(answer(w, req))
            }
        })
    }));
}

fn call(s: &mut Session, name: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }))
        .unwrap();
    r["result"].clone()
}

fn ok(s: &mut Session, name: &str, args: Value) -> Value {
    let r = call(s, name, args);
    assert!(r["isError"].is_null(), "{name}: {r}");
    r["structuredContent"].clone()
}

fn refused(s: &mut Session, name: &str, args: Value) -> String {
    let r = call(s, name, args);
    assert_eq!(r["isError"], true, "{name}: {r}");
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

/// The model's part: looks, says what the fake game really shows and takes the action
/// the tools name, until they name something else. Returns that step.
fn follow(s: &mut Session, game: &Mini) -> Value {
    let mut next = ok(s, "session_next", json!({}))["next"].clone();
    for _ in 0..200 {
        let answer = match next["do"].as_str().unwrap() {
            "session_look" => ok(s, "session_look", json!({})),
            "session_confirm" => ok(s, "session_confirm", json!({ "state": game.screen() })),
            "session_act" => ok(s, "session_act", json!({ "action": next["action"] })),
            _ => return next,
        };
        next = answer["next"].clone();
    }
    panic!("the session did not come to an end: {next}");
}

/// Looks and says what the game shows.
fn look_and_confirm(s: &mut Session, game: &Mini) -> Value {
    ok(s, "session_look", json!({}));
    ok(s, "session_confirm", json!({ "state": game.screen() }))
}

/// The journal the session writes, removed again when the test ends.
struct JournalFile(PathBuf);

impl JournalFile {
    fn of(s: &mut Session) -> Self {
        let standing = ok(s, "session_next", json!({}));
        Self(PathBuf::from(
            standing["session"]["journal"]
                .as_str()
                .expect("the session has a journal once it has reached the game"),
        ))
    }

    fn read(&self) -> Journal {
        serde_json::from_slice(&std::fs::read(&self.0).unwrap()).unwrap()
    }
}

impl Drop for JournalFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn the_session_tools_exist_only_with_run_directions() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "listed");
    assert!(!s.is_directed());
    let names = tool_names(&mut s);
    assert!(
        !names.iter().any(|n| n.starts_with("session_")),
        "{names:?}"
    );
    for tool in [
        "session_brief",
        "session_look",
        "session_act",
        "session_end",
    ] {
        let why = refused(&mut s, tool, json!({ "action": "map.open" }));
        assert!(why.contains("--directions"), "{tool}: {why}");
    }
    assert!(game.asked("play").is_empty() && game.asked("end").is_empty());

    assert_eq!(s.direct(&directions(|_| {}), "mini.exe", &[]), Ok(vec![]));
    assert!(s.is_directed());
    let names = tool_names(&mut s);
    for listed in [
        "session_brief",
        "session_look",
        "session_confirm",
        "session_next",
        "session_act",
        "session_score",
        "session_end",
        // The trace tools read what session_score loads.
        "trace_around",
        "live_screenshot",
    ] {
        assert!(names.iter().any(|n| n == listed), "{listed}: {names:?}");
    }
    // Directions give the model no input of its own.
    assert!(!names.iter().any(|n| n == "live_play"), "{names:?}");
    let init = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }))
        .unwrap();
    assert!(
        init["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("start with session_brief"),
        "{init}"
    );
}

#[test]
fn directions_bind_to_the_exe_and_to_their_engine_pack() {
    let fx = call_graph_game();
    let pack = |edit: &dyn Fn(&mut Value)| {
        let mut v: Value =
            serde_json::from_str(include_str!("../../../../packs/known-answer.json")).unwrap();
        edit(&mut v);
        Pack::parse(v.to_string().as_bytes()).unwrap()
    };
    let named = directions(|v| v["game"]["pack"] = json!("known-answer"));
    let mut s = Session::open(&fx.file, None).unwrap();

    let why = s.direct(&directions(|_| {}), "other.exe", &[]).unwrap_err();
    assert!(why.contains("the directions are for mini.exe"), "{why}");
    // The EXE's name matches whatever its case.
    s.direct(&directions(|_| {}), "MINI.EXE", &[]).unwrap();

    let mut s = Session::open(&fx.file, None).unwrap();
    let why = s.direct(&named, "mini.exe", &[]).unwrap_err();
    assert!(why.contains("pass --pack <known-answer.json>"), "{why}");
    let hazard = |effect: &str| {
        let effect = effect.to_owned();
        move |v: &mut Value| {
            v["hazards"] = json!([{ "id": "h", "titles": ["mini-rpg"], "effect": effect, "reason": "Because.", "origin": "own" }]);
        }
    };
    let why = s
        .direct(
            &named,
            "mini.exe",
            &[pack(&hazard("refuse_discovery_probes"))],
        )
        .unwrap_err();
    assert!(why.contains("forbids sessions in title mini-rpg"), "{why}");
    assert!(!s.is_directed());
    assert_eq!(
        s.direct(&named, "mini.exe", &[pack(&hazard("warn"))]),
        Ok(vec!["h: Because.".to_owned()])
    );
    let why = s.direct(b"{}", "mini.exe", &[]).unwrap_err();
    assert!(why.contains("directions:"), "{why}");

    // A pack that recognises the game and does not list it refuses probes: no
    // session, whichever comes first.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("engine.marker"), b"").unwrap();
    let marker = Pack::parse(
        br#"{"schema":"sledgehammer.engine-pack/1","id":"marker","version":1,
        "maintained_in":"x","recognise":[{"signal":"install_file","suffix":"engine.marker","weight":1}],
        "min_recognition":1,"sources":[],"hashes":[],"recipes":[],"hazards":[],
        "titles":[],"oracles":[]}"#,
    )
    .unwrap();
    let mut s = Session::open(&fx.file, None).unwrap();
    s.apply_pack_hazards(
        std::slice::from_ref(&marker),
        "mini.exe",
        None,
        Some(dir.path()),
    )
    .unwrap();
    let why = s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap_err();
    assert!(
        why.contains("forbids discovery probes") && why.contains("no session runs"),
        "{why}"
    );
    let (mut s, game) = start(&fx, dir.path(), "refused");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    s.apply_pack_hazards(&[marker], "mini.exe", None, Some(dir.path()))
        .unwrap();
    for tool in [
        "session_brief",
        "session_look",
        "session_act",
        "session_end",
    ] {
        let why = refused(&mut s, tool, json!({ "action": "back" }));
        assert!(why.contains("forbids discovery probes"), "{tool}: {why}");
    }
    assert!(game.with(|w| w.sent.is_empty()));
}

#[test]
fn a_whole_session_follows_the_plan_and_scores_the_wish() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "whole");
    // Directions of this test's own, so that the journals listed for them are its own.
    let mine = || directions(|v| v["maintained_in"] = json!("the whole-session test"));
    s.direct(&mine(), "mini.exe", &[]).unwrap();

    let brief = ok(&mut s, "session_brief", json!({}));
    assert!(
        brief["brief"]
            .as_str()
            .unwrap()
            .contains("- `map.open` (world -> map): press M; then wait 1000 ms"),
        "{brief}"
    );
    assert_eq!(brief["directions"]["id"], "mini");
    assert_eq!(
        brief["plan"]["wishes"],
        json!(["ui.map.open", "player.jump"])
    );
    assert_eq!(brief["plan"]["unscripted"], json!(["player.swim"]));
    // map.open, idle and bag.open three times, jump twice.
    assert_eq!(brief["plan"]["trials"], 11, "{brief}");
    assert_eq!(brief["next"]["do"], "session_look", "{brief}");
    assert_eq!(brief["session"]["state"], Value::Null);
    // Nothing has reached the game yet.
    assert!(game.with(|w| w.sent.is_empty()));

    let last = follow(&mut s, &game);
    assert_eq!(last["do"], "session_score", "{last}");
    let journal = JournalFile::of(&mut s);
    let played = game.played();
    // From the title menu the way leads into the world first, and back to the start
    // at the end.
    assert_eq!(played[0], "continue");
    assert_eq!(game.screen(), "world");
    let count = |a: &str| played.iter().filter(|p| *p == a).count();
    assert_eq!(
        (
            count("map.open"),
            count("idle"),
            count("bag.open"),
            count("jump")
        ),
        (3, 3, 3, 2),
        "{played:?}"
    );
    assert_eq!(
        (count("map.close"), count("bag.close")),
        (3, 3),
        "{played:?}"
    );
    assert_eq!(count("back"), 0);
    // Every play is one listed action: a lead, its marker, its input, its settle time.
    for play in game.asked("play") {
        let steps = play["script"]["steps"].as_array().unwrap();
        assert_eq!(steps[0], json!({ "wait_ms": LEAD_MS }), "{play}");
        assert!(steps[1]["marker"].is_string(), "{play}");
        assert!(steps.last().unwrap()["wait_ms"].is_u64(), "{play}");
        assert!(steps.len() <= 4, "{play}");
    }
    // One picture per action, and the first look.
    assert_eq!(game.asked("screenshot").len(), played.len() + 1);

    // The result: the map's own function, not the code every menu shares.
    game.write_trace(&fx);
    let scored = ok(&mut s, "session_score", json!({}));
    let map = &scored["wishes"][0];
    assert_eq!(
        (map["wish"].as_str(), map["action"].as_str()),
        (Some("ui.map.open"), Some("map.open"))
    );
    assert_eq!(map["status"], "scored", "{map}");
    assert_eq!(map["count"], "leaf", "{map}");
    assert_eq!(
        map["trials"],
        json!({ "positive/map.open": 3, "matched_negative/idle": 3, "confounder/bag.open": 3 }),
        "{map}"
    );
    assert_eq!(map["not_in_trace"], 0);
    let top = &map["functions"][0];
    assert_eq!(top["rva"], format!("{:#x}", fx.f[8]).as_str(), "{map}");
    assert_eq!(
        (top["score"].as_f64(), top["positive"].as_u64()),
        (Some(1.0), Some(3)),
        "{map}"
    );
    let shared = map["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rva"] == format!("{:#x}", fx.f[7]).as_str())
        .unwrap();
    assert_eq!(shared["score"].as_f64(), Some(0.0), "{shared}");
    assert_eq!(shared["name"], "NATIVE_7", "{shared}");
    let jump = &scored["wishes"][1];
    assert_eq!(
        jump["trials"],
        json!({ "positive/jump": 2, "matched_negative/idle": 3 }),
        "{jump}"
    );
    assert_eq!(
        jump["functions"][0]["rva"],
        format!("{:#x}", fx.f[10]).as_str(),
        "{jump}"
    );
    // One wish by name; one that is not a wish.
    let one = ok(&mut s, "session_score", json!({ "wish": "player.jump" }));
    assert_eq!(one["wishes"].as_array().unwrap().len(), 1);
    assert!(refused(&mut s, "session_score", json!({ "wish": "nope" })).contains("not a wish"));
    // The trace is loaded for the trace tools too.
    let around = ok(
        &mut s,
        "trace_around",
        json!({ "trace": scored["trace"], "event": "script", "detail": "jump" }),
    );
    assert_eq!(around["occurrences"], 2, "{around}");

    let end = ok(&mut s, "session_end", json!({}));
    assert_eq!(end["ended"], true, "{end}");
    assert_eq!(end["actions_sent"].as_u64(), Some(played.len() as u64));
    assert_eq!(end["progress"][0]["counted"], 3, "{end}");
    assert_eq!(game.asked("end").len(), 1);
    for (tool, args) in [
        ("session_act", json!({ "action": "idle" })),
        ("session_look", json!({})),
        ("session_confirm", json!({ "state": "world" })),
        ("session_end", json!({})),
    ] {
        assert_eq!(
            refused(&mut s, tool, args),
            "the session has ended",
            "{tool}"
        );
    }
    // The harness closes the game and moves the trace away. The result can still be
    // read from the trace loaded last.
    game.with(|w| w.gone = true);
    let trace_file = game.with(|w| w.trace.clone());
    let trace_bytes = std::fs::read(&trace_file).unwrap();
    std::fs::remove_file(&trace_file).unwrap();
    let after = ok(&mut s, "session_score", json!({ "wish": "ui.map.open" }));
    assert!(
        after["stale"].as_str().unwrap().contains("as loaded last"),
        "{after}"
    );
    assert_eq!(after["wishes"][0]["functions"][0]["rva"], top["rva"]);

    // The journal: every action with its time, its picture's name and its verdict.
    let j = journal.read();
    assert_eq!(j.schema, JOURNAL_SCHEMA);
    assert_eq!(
        (j.directions.as_str(), j.exe.as_str(), j.lead_ms),
        ("mini", "mini.exe", LEAD_MS)
    );
    assert_eq!(j.directions_sha256, sha(&mine()));
    assert_eq!(j.exe_sha256, sha(&fx.file));
    assert!(
        j.trace.ends_with(".shtrace") && !j.trace.contains(['/', '\\']),
        "{}",
        j.trace
    );
    assert!(j.ended);
    assert_eq!(j.trials.len(), played.len());
    for (i, t) in j.trials.iter().enumerate() {
        assert_eq!(t.n, i);
        assert_eq!(t.action, played[i]);
        assert_eq!(
            (t.verdict, t.counted, t.completed),
            (Some(Verdict::AsExpected), true, Some(true))
        );
        assert_eq!(t.saw.as_deref(), Some(t.expected.as_str()));
        let picture = t.picture.as_deref().unwrap();
        assert!(
            picture.starts_with("frames/") && picture.contains(&format!("t{i:04}-")),
            "{picture}"
        );
    }
    assert_eq!(j.trials[0].from.as_deref(), Some("title"));
    let name = journal.0.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("ai-session-mini-whole-") && name.ends_with(".json"),
        "{name}"
    );
    assert_eq!(
        journal.0.parent().unwrap(),
        Path::new(".sledgehammer-local")
    );
    let text = std::fs::read_to_string(&journal.0).unwrap();
    assert!(
        !text.contains("/9j/"),
        "the journal names pictures and holds none"
    );

    // Another day, no game: the journal and the trace from the run folder give the
    // same result.
    let mut later = Session::open(&fx.file, None).unwrap();
    later.direct(&mine(), "mini.exe", &[]).unwrap();
    let in_run_folder = format!("20261215-0100-mini/record/{}", j.trace);
    later
        .add_trace(
            "another.shtrace",
            sledgehammer_trace::Trace::read(&trace_bytes).unwrap(),
        )
        .unwrap();
    later
        .add_trace(
            &in_run_folder,
            sledgehammer_trace::Trace::read(&trace_bytes).unwrap(),
        )
        .unwrap();
    let brief = ok(&mut later, "session_brief", json!({}));
    assert!(
        brief["journals"].as_array().unwrap().contains(&json!(name)),
        "{brief}"
    );
    let again = ok(
        &mut later,
        "session_score",
        json!({ "journal": name, "wish": "ui.map.open" }),
    );
    // Found by the trace's file name, among the traces loaded.
    assert_eq!(again["trace"], 1, "{again}");
    assert_eq!(again["wishes"][0]["trials"], map["trials"], "{again}");
    let first = &again["wishes"][0]["functions"][0];
    assert_eq!(
        (&first["rva"], &first["score"], &first["controls"]),
        (&top["rva"], &top["score"], &top["controls"]),
        "{again}"
    );
    assert_eq!(first["examples"][0][0], in_run_folder.as_str(), "{again}");
    assert_eq!(
        (again["actions_sent"].as_u64(), again["counted"].as_u64()),
        (Some(played.len() as u64), Some(played.len() as u64))
    );
    assert!(again.get("progress").is_none() && again.get("stale").is_none());
    // Without a journal there is no session to score here.
    let why = refused(&mut later, "session_score", json!({}));
    assert!(why.contains("the session's trace cannot be read"), "{why}");
    // A journal is read only from the private folder, and only for these directions.
    for (bad, want) in [
        (
            json!("../ai-session.json"),
            "journal must stay strictly inside",
        ),
        (json!("C:\\x.json"), "journal must stay inside"),
        (json!(7), "journal must be the file name"),
        (json!("ai-session-none.json"), "ai-session-none.json"),
    ] {
        let why = refused(&mut later, "session_score", json!({ "journal": bad }));
        assert!(why.contains(want), "{bad}: {why}");
    }
    let mut other = Session::open(&fx.file, None).unwrap();
    other
        .direct(&directions(|v| v["version"] = json!(9)), "mini.exe", &[])
        .unwrap();
    let listed = ok(&mut other, "session_brief", json!({}))["journals"].clone();
    assert!(
        !listed.as_array().unwrap().contains(&json!(name)),
        "{listed}"
    );
    let why = refused(&mut other, "session_score", json!({ "journal": name }));
    assert!(
        why.contains("written under directions mini v1, not the file this server was started with"),
        "{why}"
    );
    // The session's trace has to be loaded.
    let mut bare = Session::open(&fx.file, None).unwrap();
    bare.direct(&mine(), "mini.exe", &[]).unwrap();
    let why = refused(&mut bare, "session_score", json!({ "journal": name }));
    assert!(
        why.contains("is not loaded: start the server with --recordings"),
        "{why}"
    );
}

#[test]
fn an_action_is_one_play_from_the_confirmed_state_and_waits_for_its_verdict() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "oneplay");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| w.screen = "world");

    // Before any look the state is not known: nothing that needs one is sent.
    let why = refused(&mut s, "session_act", json!({ "action": "map.open" }));
    assert!(why.contains("the state of the game is not known"), "{why}");
    assert!(
        refused(&mut s, "session_confirm", json!({ "state": "world" })).contains("no new picture")
    );
    let look = call(&mut s, "session_look", json!({}));
    assert!(look["isError"].is_null(), "{look}");
    // The picture comes as an image, with what each state looks like as text.
    assert_eq!(look["content"][1]["type"], "image", "{look}");
    assert!(!look["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("/9j/"));
    let facts = &look["structuredContent"];
    assert_eq!(
        facts["states"][1],
        json!({ "id": "world", "looks_like": "The game world with the health bar." })
    );
    assert_eq!(facts["next"]["do"], "session_confirm", "{facts}");
    let journal = JournalFile::of(&mut s);
    // A state that is none of the directions' states is not an answer.
    let why = refused(&mut s, "session_confirm", json!({ "state": "shop" }));
    assert!(why.contains("title, world, map, bag, or unknown"), "{why}");
    let said = ok(&mut s, "session_confirm", json!({ "state": "world" }));
    assert_eq!(
        (said["state"].as_str(), said["next"]["do"].as_str()),
        (Some("world"), Some("session_act"))
    );
    // One answer per picture.
    assert!(
        refused(&mut s, "session_confirm", json!({ "state": "map" })).contains("no new picture")
    );

    // Refused before the game hears of them: an unlisted action, an action that
    // starts elsewhere, a missing name.
    for (args, want) in [
        (
            json!({ "action": "fire" }),
            "is not an action of these directions",
        ),
        (
            json!({ "action": "map.close" }),
            "starts in state map, and the last picture you confirmed shows world",
        ),
        (json!({}), "action (string) is required"),
        (
            json!({ "action": "idle", "wait_s": 99 }),
            "wait_s must be 0 to 50",
        ),
    ] {
        let why = refused(&mut s, "session_act", args.clone());
        assert!(why.contains(want), "{args}: {why}");
    }
    assert!(game.asked("play").is_empty());

    let act = call(&mut s, "session_act", json!({ "action": "map.open" }));
    assert!(act["isError"].is_null(), "{act}");
    assert_eq!(act["content"][1]["type"], "image", "{act}");
    let facts = &act["structuredContent"];
    assert_eq!(
        (facts["trial"].as_u64(), facts["action"].as_str()),
        (Some(0), Some("map.open"))
    );
    assert_eq!(facts["input"], "press M");
    assert_eq!(
        facts["expected"],
        json!({ "state": "map", "looks_like": "The full-screen map." })
    );
    assert_eq!(
        facts["play"],
        json!({ "completed": true, "paused_ms": 0, "refused_clicks": 0 })
    );
    assert_eq!(facts["state_before"], "world");
    assert_eq!(facts["next"]["do"], "session_confirm", "{facts}");
    let plays = game.asked("play");
    assert_eq!(plays.len(), 1);
    assert_eq!(
        plays[0]["script"],
        json!({ "name": "mini trial 0: map.open", "steps": [{ "wait_ms": 1500 }, { "marker": "map.open" }, { "press": "M" }, { "wait_ms": 1000 }] })
    );
    assert_eq!(
        game.asked("screenshot").last().unwrap()["label"],
        "t0000-map.open"
    );
    // The journal has the action before its verdict.
    let j = journal.read();
    assert_eq!(
        (j.trials.len(), j.trials[0].verdict, j.trials[0].counted),
        (1, None, false)
    );

    // Nothing else is sent until the model has said what that picture shows.
    for action in ["map.close", "back", "idle"] {
        let why = refused(&mut s, "session_act", json!({ "action": action }));
        assert!(
            why.contains("trial 0 (map.open) has no verdict yet"),
            "{why}"
        );
    }
    assert_eq!(game.asked("play").len(), 1);
    let said = ok(
        &mut s,
        "session_confirm",
        json!({ "state": "map", "note": "the map\nwith a legend" }),
    );
    assert_eq!(
        (
            said["verdict"].as_str(),
            said["counted"].as_bool(),
            said["state"].as_str()
        ),
        (Some("as_expected"), Some(true), Some("map"))
    );
    let j = journal.read();
    assert_eq!(j.trials[0].note, "the mapwith a legend");
    assert_eq!(j.trials[0].t_ms, 20_000);
    // From the map, the map closes; the world's actions wait.
    assert!(refused(&mut s, "session_act", json!({ "action": "jump" }))
        .contains("From map: map.close, back"));
    ok(&mut s, "session_act", json!({ "action": "map.close" }));
    assert_eq!(game.screen(), "world");
}

#[test]
fn what_the_picture_shows_decides_and_a_lost_session_stops() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "lost");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| {
        w.screen = "world";
        // The key press is lost every time: the map never opens.
        w.dud.insert("map.open".into(), 99);
    });
    ok(
        &mut s,
        "session_brief",
        json!({ "wishes": ["ui.map.open"], "repeats": 1 }),
    );
    look_and_confirm(&mut s, &game);
    let _journal = JournalFile::of(&mut s);

    // The plan's trials of map.open are tried and given up; the others go on.
    let last = follow(&mut s, &game);
    assert_eq!(last["do"], "session_score", "{last}");
    let played = game.played();
    assert_eq!(
        played.iter().filter(|p| *p == "map.open").count(),
        3,
        "{played:?}"
    );
    let progress = ok(&mut s, "session_next", json!({}))["progress"].clone();
    assert_eq!(
        (
            progress[0]["counted"].as_u64(),
            progress[0]["wanted"].as_u64(),
            progress[0]["given_up"].as_u64()
        ),
        (Some(0), Some(1), Some(1)),
        "{progress}"
    );
    assert_eq!(progress[0]["controls"]["idle"]["counted"], 1, "{progress}");

    // A screen the directions do not describe: the recovery action is named, and
    // after five actions in a row that end somewhere else nothing more is sent.
    ok(&mut s, "session_look", json!({}));
    let said = ok(&mut s, "session_confirm", json!({ "state": "unknown" }));
    assert_eq!(said["state"], Value::Null);
    assert_eq!(
        (said["next"]["do"].as_str(), said["next"]["action"].as_str()),
        (Some("session_act"), Some("back"))
    );
    assert!(refused(&mut s, "session_act", json!({ "action": "idle" }))
        .contains("From an unknown screen: back"));
    let before = game.asked("play").len();
    for _ in 0..MAX_MISSES {
        ok(&mut s, "session_act", json!({ "action": "back" }));
        let said = ok(&mut s, "session_confirm", json!({ "state": "unknown" }));
        assert_eq!(
            (said["verdict"].as_str(), said["counted"].as_bool()),
            (Some("unknown"), Some(false))
        );
    }
    let next = ok(&mut s, "session_next", json!({}))["next"].clone();
    assert_eq!(next["do"], "stop", "{next}");
    let why = refused(&mut s, "session_act", json!({ "action": "back" }));
    assert!(why.contains("stop and tell the developer"), "{why}");
    assert_eq!(game.asked("play").len(), before + MAX_MISSES as usize);
    // The developer puts the game back: a look and a state the model knows.
    let said = look_and_confirm(&mut s, &game);
    assert_eq!(said["state"], "world");
    ok(&mut s, "session_act", json!({ "action": "idle" }));
}

#[test]
fn a_play_that_waits_or_was_held_is_no_trial() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "waits");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| w.screen = "world");
    look_and_confirm(&mut s, &game);
    let journal = JournalFile::of(&mut s);

    // The game is not in front: the key waits, and the model is told who can help.
    game.with(|w| w.stuck_next = true);
    let act = call(
        &mut s,
        "session_act",
        json!({ "action": "map.open", "wait_s": 0 }),
    );
    assert!(act["isError"].is_null(), "{act}");
    assert_eq!(
        act["content"].as_array().unwrap().len(),
        1,
        "no picture while it plays: {act}"
    );
    let facts = &act["structuredContent"];
    assert_eq!(
        (facts["playing"].as_bool(), facts["trial"].as_u64()),
        (Some(true), Some(0))
    );
    assert_eq!(facts["waiting_for"], "the game window is not in front");
    assert!(
        facts["next"]["why"]
            .as_str()
            .unwrap()
            .contains("Only the developer"),
        "{facts}"
    );
    assert!(
        refused(&mut s, "session_confirm", json!({ "state": "world" })).contains("has not ended")
    );
    assert!(
        refused(&mut s, "session_act", json!({ "action": "idle" })).contains("has no verdict yet")
    );
    let still = ok(&mut s, "session_look", json!({ "wait_s": 0 }));
    assert_eq!(still["playing"], true, "{still}");
    assert!(still.get("jpeg_base64").is_none());
    // Giving it up stops the play; what it left behind is looked at, and it is no trial.
    let look = ok(&mut s, "session_look", json!({ "stop": true }));
    assert_eq!(game.asked("play_stop").len(), 1);
    assert_eq!(look["play"]["completed"], false, "{look}");
    let said = ok(&mut s, "session_confirm", json!({ "state": "world" }));
    assert_eq!(
        (said["verdict"].as_str(), said["counted"].as_bool()),
        (Some("elsewhere"), Some(false))
    );

    // The developer held the input for a moment: the action happened and the picture
    // is right, but the marker is not the moment of the key.
    game.with(|w| w.pause_next = 900);
    ok(&mut s, "session_act", json!({ "action": "map.open" }));
    let said = ok(&mut s, "session_confirm", json!({ "state": "map" }));
    assert_eq!(
        (said["verdict"].as_str(), said["counted"].as_bool()),
        (Some("as_expected"), Some(false))
    );
    assert!(
        said["not_counted"]
            .as_str()
            .unwrap()
            .contains("waited 900 ms"),
        "{said}"
    );
    let j = journal.read();
    assert_eq!(
        (j.trials[0].completed, j.trials[1].paused_ms),
        (Some(false), 900)
    );
    assert!(j.trials.iter().all(|t| !t.counted));
}

#[test]
fn an_action_that_was_sent_never_answers_with_an_error() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "nopicture");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| w.screen = "world");
    look_and_confirm(&mut s, &game);
    let journal = JournalFile::of(&mut s);

    // The window goes behind another one: an idle trial needs no input and ends,
    // but no picture can be taken.
    game.with(|w| w.in_front = false);
    let act = ok(&mut s, "session_act", json!({ "action": "idle" }));
    assert_eq!(act["trial"], 0, "{act}");
    assert!(
        act["picture_error"]
            .as_str()
            .unwrap()
            .contains("the game window is not in front"),
        "{act}"
    );
    assert_eq!(act["next"]["do"], "session_look", "{act}");
    assert!(
        act["next"]["why"]
            .as_str()
            .unwrap()
            .contains("Do not send the action again"),
        "{act}"
    );
    assert_eq!(game.asked("play").len(), 1);
    // How the play went is in the journal even though its picture is missing.
    let j = journal.read();
    assert_eq!(
        (j.trials[0].completed, j.trials[0].picture.as_deref()),
        (Some(true), None)
    );
    // Looking is refused as long as the game is behind, and says so.
    let why = refused(&mut s, "session_look", json!({}));
    assert!(
        why.contains("not in front") && why.contains("nothing to judge yet"),
        "{why}"
    );
    assert!(
        refused(&mut s, "session_act", json!({ "action": "idle" })).contains("has no verdict yet")
    );
    game.with(|w| w.in_front = true);
    let look = ok(&mut s, "session_look", json!({}));
    assert_eq!(
        (look["trial"].as_u64(), look["expected"]["state"].as_str()),
        (Some(0), Some("world"))
    );
    let said = ok(&mut s, "session_confirm", json!({ "state": "world" }));
    assert_eq!(said["counted"], true, "{said}");
    assert_eq!(game.asked("play").len(), 1);
}

#[test]
fn the_game_decides_whether_there_is_a_session_and_the_directions_how_long() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();

    // A recording that is not an AI session.
    let (mut s, game) = start(&fx, dir.path(), "nosession");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| w.is_session = false);
    assert!(refused(&mut s, "session_look", json!({})).contains("not an AI session"));
    // No state is known yet, so even the recovery key is refused before the game is
    // asked (F7).
    assert!(refused(&mut s, "session_act", json!({ "action": "back" })).contains("recovery action"));
    assert!(refused(&mut s, "session_end", json!({})).contains("not an AI session"));
    // The brief and the plan need no game.
    assert_eq!(ok(&mut s, "session_brief", json!({}))["plan"]["trials"], 11);

    // A session that may look but not play.
    let (mut s, game) = start(&fx, dir.path(), "lookonly");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| {
        w.input = false;
        w.screen = "world";
    });
    look_and_confirm(&mut s, &game);
    let _journal = JournalFile::of(&mut s);
    assert!(refused(&mut s, "session_act", json!({ "action": "idle" }))
        .contains("may look but not play"));
    assert!(game.asked("play").is_empty());

    // The directions' limits: three actions, then one minute.
    let (mut s, game) = start(&fx, dir.path(), "limits");
    s.direct(
        &directions(|v| v["limits"] = json!({ "max_minutes": 1, "max_actions": 3 })),
        "mini.exe",
        &[],
    )
    .unwrap();
    game.with(|w| w.screen = "world");
    let brief = ok(&mut s, "session_brief", json!({}));
    // The whole plan does not fit; the brief says so and how to plan less.
    assert!(
        brief["plan"]["error"]
            .as_str()
            .unwrap()
            .contains("the directions allow 3"),
        "{brief}"
    );
    let brief = ok(
        &mut s,
        "session_brief",
        json!({ "wishes": ["player.jump"], "repeats": 1 }),
    );
    assert_eq!(
        (brief["plan"]["trials"].as_u64(), brief["plan"].get("error")),
        (Some(2), None),
        "{brief}"
    );
    look_and_confirm(&mut s, &game);
    let _journal = JournalFile::of(&mut s);
    for _ in 0..3 {
        ok(&mut s, "session_act", json!({ "action": "idle" }));
        ok(&mut s, "session_confirm", json!({ "state": "world" }));
    }
    let why = refused(&mut s, "session_act", json!({ "action": "idle" }));
    assert!(why.contains("allow 3 actions in one session"), "{why}");
    assert_eq!(game.asked("play").len(), 3);
    assert_eq!(
        ok(&mut s, "session_next", json!({}))["next"]["do"],
        "session_score"
    );

    let (mut s, game) = start(&fx, dir.path(), "minutes");
    s.direct(
        &directions(|v| v["limits"] = json!({ "max_minutes": 1, "max_actions": 50 })),
        "mini.exe",
        &[],
    )
    .unwrap();
    game.with(|w| w.screen = "world");
    look_and_confirm(&mut s, &game);
    let _journal = JournalFile::of(&mut s);
    ok(&mut s, "session_act", json!({ "action": "idle" }));
    ok(&mut s, "session_confirm", json!({ "state": "world" }));
    // A minute of the game's clock later.
    game.with(|w| w.clock += 60_000);
    let why = refused(&mut s, "session_act", json!({ "action": "idle" }));
    assert!(why.contains("allow 1 minutes in one session"), "{why}");
    assert_eq!(game.asked("play").len(), 1);
}

#[test]
fn a_journal_of_the_same_recording_is_picked_up_again() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "resume");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    game.with(|w| w.screen = "world");
    look_and_confirm(&mut s, &game);
    let journal = JournalFile::of(&mut s);
    ok(&mut s, "session_act", json!({ "action": "map.open" }));
    ok(&mut s, "session_confirm", json!({ "state": "map" }));
    // The server stops with an action sent and no verdict.
    ok(&mut s, "session_act", json!({ "action": "map.close" }));
    drop(s);

    // A new run of the server, the same recording: it goes on from the journal, and
    // looks before it believes anything.
    let mut s = Session::open(&fx.file, None).unwrap();
    link(&mut s, &game);
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    assert!(refused(&mut s, "session_act", json!({ "action": "idle" })).contains("not known"));
    look_and_confirm(&mut s, &game);
    let standing = ok(&mut s, "session_next", json!({}));
    assert_eq!(standing["session"]["actions_sent"], 2, "{standing}");
    assert_eq!(standing["session"]["counted"], 1, "{standing}");
    assert_eq!(standing["progress"][0]["counted"], 1, "{standing}");
    let act = ok(&mut s, "session_act", json!({ "action": "idle" }));
    assert_eq!(act["trial"], 2, "{act}");
    let j = journal.read();
    assert_eq!(j.trials.len(), 3);
    // The action the earlier run never judged stays without a verdict.
    assert_eq!((j.trials[1].verdict, j.trials[1].counted), (None, false));

    // Other directions for the same recording get a journal of their own.
    let mut s = Session::open(&fx.file, None).unwrap();
    link(&mut s, &game);
    s.direct(&directions(|v| v["version"] = json!(2)), "mini.exe", &[])
        .unwrap();
    ok(&mut s, "session_look", json!({}));
    let other = JournalFile::of(&mut s);
    assert_ne!(other.0, journal.0);

    // A file with the journal's name that is not this recording's journal is left
    // alone, and nothing is sent.
    std::fs::write(&journal.0, b"{}").unwrap();
    let mut s = Session::open(&fx.file, None).unwrap();
    link(&mut s, &game);
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    let plays = game.asked("play").len();
    let why = refused(&mut s, "session_look", json!({}));
    assert!(
        why.contains("is not the journal of this recording"),
        "{why}"
    );
    // This server has known no state, so the recovery key is refused before the journal
    // is even read (F7).
    assert!(refused(&mut s, "session_act", json!({ "action": "back" })).contains("recovery action"));
    assert_eq!(game.asked("play").len(), plays);
    assert_eq!(std::fs::read(&journal.0).unwrap(), b"{}");
}

#[test]
fn free_play_and_the_live_end_keep_the_session_honest() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let (mut s, game) = start(&fx, dir.path(), "free");
    s.direct(&directions(|_| {}), "mini.exe", &[]).unwrap();
    s.allow_free_play();
    game.with(|w| w.screen = "world");
    look_and_confirm(&mut s, &game);
    let journal = JournalFile::of(&mut s);
    let own = json!({ "script": { "steps": [{ "wait_ms": 1500 }, { "marker": "back" }, { "press": "ESC" }] } });

    // A script of the model's own waits for the verdict of the action before it.
    ok(&mut s, "session_act", json!({ "action": "map.open" }));
    let why = refused(&mut s, "live_play", own.clone());
    assert!(
        why.contains("trial 0 (map.open) of the directed session has no verdict yet"),
        "{why}"
    );
    ok(&mut s, "session_confirm", json!({ "state": "map" }));
    // After one, the state the model confirmed no longer holds.
    ok(&mut s, "live_play", own);
    let why = refused(&mut s, "session_act", json!({ "action": "idle" }));
    assert!(why.contains("the state of the game is not known"), "{why}");
    look_and_confirm(&mut s, &game);
    ok(&mut s, "session_act", json!({ "action": "idle" }));
    ok(&mut s, "session_confirm", json!({ "state": "world" }));

    // Ending through the live tool closes the journal too.
    game.write_trace(&fx);
    ok(&mut s, "live_end", json!({}));
    assert!(journal.read().ended);
    assert_eq!(
        refused(&mut s, "session_act", json!({ "action": "idle" })),
        "the session has ended"
    );
    assert_eq!(
        refused(&mut s, "session_end", json!({})),
        "the session has ended"
    );
}
