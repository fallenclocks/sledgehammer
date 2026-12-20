//! `read_screen` in an Autopilot run: the goals server reads a simulated game's screen
//! twice through the fake `claude` (the screens helper), journals the step and its
//! helper calls, keeps input back until a known screen, gates `session_confirm`, and
//! ends the live session on a hazard. The game is a small state machine behind the live
//! link whose pictures are generated JPEGs (one colour per screen); no model is called
//! and no game runs. Every test first starts a live session through the session driver
//! (`live_session_start`, the owner's yes, the fake launcher), as a run must.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_autopilot::consent::{self, Answer, Clock};
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::journal::{self, Status, Summary, HAZARD_STEP, TOOL_CALL_STEP};
use sledgehammer_autopilot::live_session::LiveWorld;
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::preflight::ProcessList;
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_autopilot::saves::KnownFolders;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{open_or_init_project, save_to_project, StarterPackId};
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_mcp::goals_server::{GoalsConfig, GoalsServer};
use sledgehammer_recorder::frame::{base64, Frame};
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_trace::script::{expand, Script};

const EXE: &str = "TestGame.exe";
const TITLE: [u8; 3] = [200, 30, 30];
const WORLD: [u8; 3] = [30, 180, 60];
const MAP: [u8; 3] = [40, 60, 200];
const ONLINE: [u8; 3] = [230, 200, 40];

// ---- the session driver's fakes: launcher, clock, process list ----

/// `sledgehammer-autopilot`'s fake launcher, built once. It starts no game; it exits
/// when the game's link writes `end` into its control folder.
fn fake_launcher() -> &'static Path {
    static BUILT: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    let (_, exe) = BUILT.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(if cfg!(windows) {
            "fake-launcher.exe"
        } else {
            "fake-launcher"
        });
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sledgehammer-autopilot/tests/fixtures/fake_launcher.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let out = std::process::Command::new(rustc)
            .args(["--edition", "2021", "-C", "opt-level=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .output()
            .expect("run rustc");
        assert!(
            out.status.success(),
            "building the fake launcher failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        (dir, exe)
    });
    exe
}

type Hook = Box<dyn FnMut(u64) + Send>;

/// The driver's clock: it moves when the driver sleeps; the hook plays the owner.
#[derive(Clone)]
struct FakeClock {
    now: Arc<AtomicU64>,
    hook: Arc<Mutex<Option<Hook>>>,
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn local_minutes(&self) -> Result<u32, String> {
        Ok(12 * 60)
    }

    fn sleep(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        let now = self.now.fetch_add(ms, Ordering::SeqCst) + ms;
        if let Some(hook) = self.hook.lock().unwrap().as_mut() {
            hook(now);
        }
        std::thread::sleep(d.min(Duration::from_millis(20)));
    }
}

/// No copy of the game runs when the session starts.
struct NoProcesses;

impl ProcessList for NoProcesses {
    fn find(&self, _exe_name: &str) -> Result<Vec<u32>, String> {
        Ok(Vec::new())
    }
}

// ---- the fake `claude` ----

/// Builds the autopilot crate's fake `claude` once per test process. It plays back
/// answers by the colour of the picture; it never talks to a model.
fn fake_claude() -> &'static Path {
    static BUILT: OnceLock<(tempfile::TempDir, PathBuf)> = OnceLock::new();
    let (_, exe) = BUILT.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) {
            "fake-claude.exe"
        } else {
            "fake-claude"
        };
        let exe = dir.path().join(name);
        let src = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../sledgehammer-autopilot/tests/fixtures/fake_claude.rs");
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let out = std::process::Command::new(rustc)
            .args(["--edition", "2021", "-C", "opt-level=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .output()
            .expect("run rustc");
        assert!(
            out.status.success(),
            "building the fake claude failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        (dir, exe)
    });
    exe
}

/// A `read_screen.v2` answer line of the fake's `screens` file.
fn line(rgb: [u8; 3], state: &str, values: &Value, hazards: &Value) -> String {
    format!(
        "{} {} {} {}\n",
        rgb[0],
        rgb[1],
        rgb[2],
        json!({ "state": state, "confidence": 0.93, "values": values, "hazards": hazards })
    )
}

/// How the fake screens helper reads each screen.
fn screens_file() -> String {
    let money = json!([{ "id": "player.money", "shown": "$120", "number": 120, "unit": "$" }]);
    [
        line(TITLE, "title", &json!([]), &json!([])),
        line(WORLD, "world", &money, &json!([])),
        line(MAP, "map", &json!([]), &json!([])),
        line(ONLINE, "unknown", &json!([]), &json!(["online_prompt"])),
    ]
    .concat()
}

// ---- the simulated game ----

/// Where an action leads, from the screen it is on.
fn effect(action: &str, screen: &str) -> Option<&'static str> {
    Some(match (action, screen) {
        ("continue", "title") | ("map.close", "map") => "world",
        ("map.open", "world") => "map",
        ("back", _) => "world",
        _ => return None,
    })
}

/// A picture of `screen`: its colour with a white corner (a HUD), or black while loading.
fn picture(screen: &str) -> (String, bool) {
    let (w, h) = (64u32, 48u32);
    let colour = match screen {
        "title" => TITLE,
        "world" => WORLD,
        "map" => MAP,
        "online" => ONLINE,
        _ => [0, 0, 0],
    };
    let mut rgb = Vec::with_capacity((w * h * 3) as usize);
    for y in 0..h {
        for x in 0..w {
            let hud = screen != "loading" && x < 8 && y < 8;
            rgb.extend_from_slice(&if hud { [255, 255, 255] } else { colour });
        }
    }
    let frame = Frame::new(w, h, rgb).unwrap();
    (base64(&frame.to_jpeg(85)), frame.is_blank())
}

struct State {
    pid: u64,
    screen: &'static str,
    /// Screens the next pictures show before `screen` (a game that is still booting).
    coming: VecDeque<&'static str>,
    sent: Vec<Value>,
    shots: u64,
    clock: u64,
    ended: bool,
    last_play: Value,
    exe_sha: String,
    trace: String,
    /// The game closes after this many pictures: nothing answers on the link.
    gone_after_shots: Option<u64>,
    /// The fake launcher's control folder: `end` there makes it exit.
    launcher: PathBuf,
    /// The user-input guard, once the driver turned it on (`input_pause`).
    guard: Option<Value>,
    /// A `live_play` script is running (what `status` says).
    playing: bool,
}

#[derive(Clone)]
struct Game(Arc<Mutex<State>>);

impl Game {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    /// The commands the game was sent, in order.
    fn cmds(&self) -> Vec<String> {
        self.with(|w| {
            w.sent
                .iter()
                .map(|r| r["cmd"].as_str().unwrap().to_owned())
                .collect()
        })
    }

    fn input_sent(&self) -> bool {
        self.cmds().iter().any(|c| c == "play")
    }

    fn answer(&self, req: &Value) -> Result<Value, String> {
        self.with(|w| {
            if w.gone_after_shots.is_some_and(|n| w.shots >= n) {
                return Err("no game with the live link".to_owned());
            }
            w.sent.push(req.clone());
            w.clock += 100;
            let cmd = req["cmd"].as_str().unwrap_or("");
            if cmd == "status" {
                return Ok(json!({
                    "launch_id": fs::read_to_string(w.launcher.join("launch-1.id")).map_err(|_| "launcher not ready")?,
                    "ok": true, "pid": w.pid, "module_base": "0x140000000", "exe_sha256": w.exe_sha,
                    "session": {
                        "attachment_id": "first", "input": true, "held": false, "trace": w.trace, "t_ms": w.clock,
                        "screenshots": w.shots, "playing": w.playing, "ended": w.ended,
                        "input_guard": w.guard,
                    },
                }));
            }
            if w.ended && cmd != "play_status" {
                return Ok(json!({ "ok": false, "error": "the session has ended" }));
            }
            if matches!(cmd, "guarded_input_guard" | "guarded_end")
                && (req["pid"] != w.pid
                    || req["exe_sha256"] != w.exe_sha
                    || req["attachment_id"] != "first"
                    || req["launch_id"] != fs::read_to_string(w.launcher.join("launch-1.id")).unwrap())
            {
                return Err("different simulated session".into());
            }
            Ok(match cmd {
                "screenshot" => {
                    let shown = w.coming.pop_front().unwrap_or(w.screen);
                    w.shots += 1;
                    let file = format!(
                        "frames/s-{:06}-{}.jpg",
                        w.shots,
                        req["label"].as_str().unwrap_or("shot")
                    );
                    let (jpeg, blank) = picture(shown);
                    json!({
                        "ok": true, "file": file, "path": format!("C:\\run\\{file}"),
                        "t_ms": w.clock, "width": 64, "height": 48, "blank": blank,
                        "jpeg_base64": jpeg,
                    })
                }
                "play" => {
                    let script: Script = serde_json::from_value(req["script"].clone()).unwrap();
                    let timeline = expand(&script).unwrap();
                    let marker = script
                        .steps
                        .iter()
                        .find_map(|s| s.marker.clone())
                        .unwrap_or_default();
                    if let Some(to) = effect(&marker, w.screen) {
                        w.screen = to;
                    }
                    w.last_play = json!({
                        "ok": true, "playing": false, "completed": true, "name": timeline.name,
                        "sent": timeline.actions.len(), "actions": timeline.actions.len(),
                        "paused_ms": 0, "refused_clicks": 0, "screenshots": 0, "waiting_for": null,
                    });
                    json!({
                        "ok": true, "started": true, "t_ms": w.clock,
                        "duration_ms": timeline.duration_ms, "actions": timeline.actions.len(),
                    })
                }
                "play_status" => w.last_play.clone(),
                "guarded_input_guard" => {
                    let g = json!({
                        "on": true, "latched": false, "foreign_events": 0,
                        "first_ms": null, "kind": null
                    });
                    w.guard = Some(g.clone());
                    json!({ "ok": true, "input_guard": g })
                }
                "guarded_end" => {
                    w.ended = true;
                    fs::create_dir_all(&w.launcher).unwrap();
                    fs::write(w.launcher.join("end"), b"").unwrap();
                    json!({ "ok": true, "ended": true })
                }
                _ => json!({ "ok": false, "error": "no" }),
            })
        })
    }
}

// ---- the run, the server and the game ----

fn directions_json() -> Value {
    json!({
        "schema": "sledgehammer.run-directions/1",
        "id": "rscreen",
        "version": 1,
        "maintained_in": "the read_screen tests",
        "game": { "title": "test-rpg", "exe": EXE },
        "mode": "Single player.",
        "states": [
            { "id": "title", "looks_like": "The title menu, red." },
            { "id": "world", "looks_like": "The game world, green." },
            { "id": "map", "looks_like": "The full-screen map, blue." }
        ],
        "start": "world",
        "boot": "title",
        "actions": [
            { "id": "continue", "from": "title", "to": "world", "steps": [{ "press": "ENTER" }], "settle_ms": 1000 },
            { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 500 },
            { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "M" }], "settle_ms": 500 },
            { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 500 }
        ],
        "wishes": [{ "id": "ui.map.open", "action": "map.open", "note": "Mods add map markers." }],
        "values": [
            { "id": "player.money", "shown": "Top right of the world screen.", "type": "i32" }
        ]
    })
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Removes the session journal a test's directed session wrote under
/// `.sledgehammer-local/` of the test's working folder.
struct LocalJournal(String);

impl Drop for LocalJournal {
    fn drop(&mut self) {
        if let Ok(list) = fs::read_dir(".sledgehammer-local") {
            for e in list.flatten() {
                if e.file_name().to_string_lossy().starts_with(&self.0) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
}

struct Fx {
    _tmp: tempfile::TempDir,
    run: Run,
    server: GoalsServer,
    game: Game,
    _journal: LocalJournal,
}

impl Drop for Fx {
    /// The server closing ends a session that is still up, so the fake launcher exits.
    fn drop(&mut self) {
        self.server.shutdown_live();
    }
}

impl Fx {
    fn call(&mut self, name: &str, args: &Value) -> Value {
        self.server
            .handle(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
            .unwrap()["result"]
            .clone()
    }

    fn ok(&mut self, name: &str, args: &Value) -> Value {
        let r = self.call(name, args);
        assert!(r["isError"].is_null(), "{name}: {r}");
        r["structuredContent"].clone()
    }

    fn refused(&mut self, name: &str, args: &Value) -> String {
        let r = self.call(name, args);
        assert_eq!(r["isError"], true, "{name}: {r}");
        r["content"][0]["text"].as_str().unwrap().to_owned()
    }

    fn tools(&mut self) -> Vec<Value> {
        self.server
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn run_dir(&self) -> &Path {
        self.run.dir().path()
    }

    fn journal(&self) -> Vec<journal::Entry> {
        journal::read(self.run.journal().path()).unwrap().entries
    }

    /// How many times the screens helper ran.
    fn helper_runs(&self) -> usize {
        fs::read_dir(self.run_dir().join("fake-claude"))
            .map(|l| {
                l.flatten()
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".args"))
                    .count()
            })
            .unwrap_or(0)
    }
}

/// A run with live consent `ask`, its server with run directions and the simulated game
/// on `screen`, and a live session the owner said yes to; `model` is the mission's
/// `[model]` section.
fn world_with(tag: &str, model: &str, directions: bool) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fx = call_graph_game();
    let game_dir = root.join("game");
    let project = root.join("project");
    fs::create_dir_all(&game_dir).unwrap();
    let exe = game_dir.join(EXE);
    fs::write(&exe, &fx.file).unwrap();
    let mut opts = OfflineOptions {
        root: game_dir.clone(),
        out: project.clone(),
        ..OfflineOptions::default()
    };
    opts.index.exe = Some(exe.clone());
    opts.index.exe_only = true;
    run_offline(&opts, || false, |_| {}).unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project, &catalog).unwrap();
    let saves = root.join("docs").join("Saves");
    fs::create_dir_all(&saves).unwrap();
    fs::write(saves.join("slot.sav"), b"slot").unwrap();
    fs::write(
        root.join("autopilot.toml"),
        format!(
            "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n\n[model]\n{model}\n\n[live]\nconsent = \"ask\"\nlauncher = {:?}\nsave_dirs = [\"{{Documents}}/Saves\"]\nask_wait_seconds = 5\n",
            exe.to_str().unwrap(),
            project.to_str().unwrap(),
            fake_launcher().to_str().unwrap(),
        ),
    )
    .unwrap();
    let mission = Mission::load(&root.join("autopilot.toml")).unwrap();
    let tools = Path::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut o = RunOptions::new(tools);
    o.min_free_bytes = 0;
    o.run_id = Some("r1".into());
    let run = Run::create(&mission, &o).unwrap();
    assert_eq!(run.stage_preflight().unwrap(), None);
    assert_eq!(run.stage_recon().unwrap(), None);
    let control = run.dir().path().join("fake-claude");
    fs::create_dir_all(&control).unwrap();
    fs::write(control.join("screens"), screens_file()).unwrap();

    let mut cfg = GoalsConfig::offline(project);
    cfg.autopilot = Some(run.dir().path().to_path_buf());
    cfg.live = true;
    cfg.free_play = true;
    if directions {
        let path = root.join("directions.json");
        fs::write(&path, directions_json().to_string()).unwrap();
        cfg.directions = Some(path);
    }
    let mut server = GoalsServer::open(cfg).unwrap();
    server.lock_autopilot_run().unwrap();
    let stem = format!("rscreen-{tag}-{}", std::process::id());
    let game = Game(Arc::new(Mutex::new(State {
        pid: 7,
        screen: "title",
        coming: VecDeque::new(),
        sent: Vec::new(),
        shots: 0,
        clock: 20_000,
        ended: false,
        last_play: json!({ "ok": true, "playing": false }),
        exe_sha: sha(&fx.file),
        trace: root.join(format!("{stem}.shtrace")).display().to_string(),
        gone_after_shots: None,
        launcher: game_dir.join("fake-launcher"),
        guard: None,
        playing: false,
    })));
    let g = game.clone();
    server.set_live_link(Box::new(move |req: &Value| g.answer(req)));

    // The session driver starts the game's session: the owner says yes, the fake
    // launcher runs, the link answers for this EXE.
    let clock = FakeClock {
        now: Arc::new(AtomicU64::new(1_800_000_000_000)),
        hook: Arc::default(),
    };
    let run_path = run.dir().path().to_path_buf();
    *clock.hook.lock().unwrap() = Some(Box::new(move |now| {
        let dir = RunDir::open(&run_path).unwrap();
        if let Ok(Some(req)) = consent::read_request(&dir) {
            let owner = Attestation::person("owner").unwrap();
            let _ = consent::answer_open_request(&dir, &req.id, Answer::Yes, &owner, || now);
        }
    }));
    server.set_live_world(LiveWorld {
        clock: Box::new(clock),
        processes: Box::new(NoProcesses),
        launcher: None,
        folders: KnownFolders {
            documents: Some(root.join("docs")),
            local_app_data: None,
            saved_games: None,
        },
        env: Box::new(|_| None),
        names: Vec::new(),
        end_grace: Duration::from_secs(30),
        link_poll: Duration::from_secs(1),
    });
    let mut fx = Fx {
        _tmp: tmp,
        run,
        server,
        game,
        _journal: LocalJournal(format!("ai-session-rscreen-{stem}-")),
    };
    let up = fx.ok(
        "live_session_start",
        &json!({ "kind": "trace", "reason": "read the game's screen" }),
    );
    assert_eq!(up["link_up"], true, "{up}");
    fx
}

fn world(tag: &str) -> Fx {
    world_with(
        tag,
        &format!(
            "backend = \"claude-code\"\nclaude = {:?}",
            fake_claude().to_str().unwrap()
        ),
        true,
    )
}

// ---- the tests ----

#[test]
fn read_screen_reads_twice_agrees_on_a_known_screen_and_journals_digests() {
    let mut fx = world("agree");
    let tools = fx.tools();
    let tool = tools
        .iter()
        .find(|t| t["name"] == "read_screen")
        .expect("read_screen is offered");
    assert_eq!(
        tool["inputSchema"]["properties"]["wait_for_known_s"]["maximum"],
        300
    );

    let r = fx.call("read_screen", &json!({}));
    assert!(r["isError"].is_null(), "{r}");
    let out = &r["structuredContent"];
    assert_eq!(out["state"], "title", "{out}");
    assert_eq!(out["agreed"], true, "{out}");
    assert_eq!(out["hazards"], json!([]));
    assert_eq!(out["rounds"], 1);
    assert_eq!(
        out["pictures"],
        json!([
            "frames/s-000001-read-screen.jpg",
            "frames/s-000002-read-screen.jpg"
        ])
    );
    assert_eq!(out["reads"].as_array().unwrap().len(), 2);
    assert!((out["cost_usd"].as_f64().unwrap() - 0.0008).abs() < 1e-9);
    // Pictures are sent only to the screens helper.
    assert_eq!(r["content"].as_array().unwrap().len(), 1);
    assert!(!r.to_string().contains("/9j/"));
    assert!(out.get("jpeg_base64").is_none());
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(
        !text.contains("C:\\") && !text.contains("\"path\""),
        "{text}"
    );
    // Two pictures and status questions went to the game, nothing else.
    assert!(fx
        .game
        .cmds()
        .iter()
        .all(|c| c == "status" || c == "screenshot"));
    assert_eq!(fx.helper_runs(), 2);

    // One live step read_screen and a helper_call line per read, each with its spend;
    // the step's own lines carry none, so the run's spend counts each read once.
    let lines = fx.journal();
    // (The session driver's own live lines, from consent to link_up, come first.)
    let live: Vec<(&str, Status, Option<f64>)> = lines
        .iter()
        .filter(|e| e.stage == "live" && matches!(e.step.as_str(), "read_screen" | "helper_call"))
        .map(|e| (e.step.as_str(), e.status, e.cost_usd))
        .collect();
    assert_eq!(
        live,
        [
            ("read_screen", Status::Started, None),
            ("helper_call", Status::Started, None),
            ("helper_call", Status::Done, Some(0.0004)),
            ("helper_call", Status::Started, None),
            ("helper_call", Status::Done, Some(0.0004)),
            ("read_screen", Status::Done, None),
        ]
    );
    assert!(lines
        .iter()
        .filter(|e| e.stage == "live" && matches!(e.step.as_str(), "read_screen" | "helper_call"))
        .all(|e| e.tool.as_deref() == Some("read_screen")));
    assert!(lines.iter().any(|e| e.step == TOOL_CALL_STEP
        && e.tool.as_deref() == Some("read_screen")
        && e.status == Status::Done));
    let summary = Summary::of(&journal::read(fx.run.journal().path()).unwrap());
    assert!((summary.cost_usd() - 0.0008).abs() < 1e-9);
    let raw = fs::read_to_string(fx.run.journal().path()).unwrap();
    assert!(
        !raw.contains("/9j/"),
        "the journal holds digests, never pictures"
    );
    assert!(!raw.contains("frames/"), "{raw}");
}

#[test]
fn stop_during_final_status_refuses_agreement_and_preserves_hazard_cleanup() {
    for hazard in [false, true] {
        let mut fx = world(if hazard {
            "stop-status-hazard"
        } else {
            "stop-status"
        });
        if hazard {
            fx.game.with(|w| w.screen = "online");
        }
        let shots = if hazard { 1 } else { 2 };
        let game = fx.game.clone();
        let stop = fx.run_dir().join("stop");
        let mut interrupted = false;
        fx.server.set_live_link(Box::new(move |req| {
            let reply = game.answer(req)?;
            if !interrupted && req["cmd"] == "status" && reply["session"]["screenshots"] == shots {
                fs::write(&stop, "synthetic stop during final status").unwrap();
                interrupted = true;
            }
            Ok(reply)
        }));
        let why = fx.refused("read_screen", &json!({}));
        assert!(why.contains("cancelled"), "{why}");
        assert!(fx.run_dir().join("stop").exists());
        assert_eq!(fx.helper_runs(), shots);
        assert!(!fx.game.input_sent());
        let entries = fx.journal();
        assert!(entries
            .iter()
            .any(|e| e.step == "read_screen" && e.status == Status::Refused));
        assert_eq!(entries.iter().any(|e| e.step == "hazard"), hazard);
        if hazard {
            assert!(fx.game.with(|w| w.ended));
        }
    }
}

#[test]
fn no_input_before_a_known_screen_and_a_new_process_is_unknown_again() {
    let mut fx = world("input");
    let peek = json!({ "script": { "name": "peek", "steps": [{ "marker": "peek" }, { "press": "M" }, { "wait_ms": 200 }] } });

    // Nothing is sent before read_screen has agreed on a known state.
    let why = fx.refused("session_act", &json!({ "action": "continue" }));
    assert!(why.contains("no input before a known screen"), "{why}");
    let why = fx.refused("live_play", &peek);
    assert!(why.contains("no input before a known screen"), "{why}");
    let why = fx.refused("session_confirm", &json!({ "state": "title" }));
    assert!(why.contains("read_screen agreed on"), "{why}");
    assert!(!fx.game.input_sent());

    // Known: the model confirms what read_screen agreed on, and only that.
    let out = fx.ok("read_screen", &json!({}));
    assert_eq!(out["agreed"], true, "{out}");
    let why = fx.refused("session_confirm", &json!({ "state": "world" }));
    assert!(why.contains("agreed on title"), "{why}");
    fx.ok("session_confirm", &json!({ "state": "title" }));
    let acted = fx.ok("session_act", &json!({ "action": "continue" }));
    assert_eq!(acted["action"], "continue", "{acted}");
    assert!(fx.game.input_sent());
    assert_eq!(fx.game.with(|w| w.screen), "world");

    // The action's picture is new: what read_screen agreed on before no longer holds.
    let why = fx.refused("session_confirm", &json!({ "state": "world" }));
    assert!(why.contains("session_confirm takes only"), "{why}");
    let out = fx.ok("read_screen", &json!({ "values": ["player.money"] }));
    assert_eq!(out["state"], "world", "{out}");
    assert_eq!(out["values"][0]["number"], 120.0, "{out}");
    let judged = fx.ok("session_confirm", &json!({ "state": "world" }));
    assert_eq!(judged["verdict"], "as_expected", "{judged}");
    // unknown is always an answer, and confirms nothing.
    fx.ok("read_screen", &json!({}));
    fx.ok("session_confirm", &json!({ "state": "unknown" }));

    // The game restarts: a new process, and the screen is unknown again.
    let plays = fx.game.cmds().iter().filter(|c| *c == "play").count();
    fx.game.with(|w| w.pid = 8);
    let why = fx.refused("session_act", &json!({ "action": "map.open" }));
    assert!(why.contains("pid 8"), "{why}");
    let why = fx.refused("live_play", &peek);
    assert!(why.contains("no input before a known screen"), "{why}");
    assert_eq!(
        fx.game.cmds().iter().filter(|c| *c == "play").count(),
        plays
    );
    fx.ok("read_screen", &json!({}));
    fx.ok("live_play", &peek);
    assert_eq!(
        fx.game.cmds().iter().filter(|c| *c == "play").count(),
        plays + 1
    );
}

#[test]
fn waiting_for_a_known_screen_sends_nothing_but_pictures() {
    let mut fx = world("wait");
    // The game is still loading: two black pictures, then the title menu.
    fx.game
        .with(|w| w.coming = VecDeque::from(["loading", "loading"]));
    let why = fx.refused("read_screen", &json!({ "wait_for_known_s": 301 }));
    assert!(why.contains("0 to 300"), "{why}");
    let out = fx.ok("read_screen", &json!({ "wait_for_known_s": 30 }));
    assert_eq!(out["state"], "title", "{out}");
    assert_eq!(out["agreed"], true, "{out}");
    assert_eq!(out["rounds"], 3, "{out}");
    // Black pictures never went to the model.
    assert_eq!(fx.helper_runs(), 2);
    assert!(fx
        .game
        .cmds()
        .iter()
        .all(|c| c == "status" || c == "screenshot"));

    // A screen that stays unknown: the wait ends, and nothing is confirmed.
    fx.game.with(|w| w.screen = "loading");
    let reply = fx.call("read_screen", &json!({ "wait_for_known_s": 3 }));
    assert!(!reply.to_string().contains("/9j/"));
    let out = &reply["structuredContent"];
    assert_eq!(out["agreed"], false, "{out}");
    assert_eq!(out["state"], "unknown", "{out}");
    let why = fx.refused("session_confirm", &json!({ "state": "title" }));
    assert!(why.contains("session_confirm takes only"), "{why}");
    assert!(!fx.game.input_sent());
}

#[test]
fn failed_helper_returns_neither_an_image_nor_failure_details() {
    let mut fx = world("invalid-read");
    fs::write(fx.run_dir().join("fake-claude").join("screens"),
        "200 30 30 {\"state\":\"private-state\",\"confidence\":\"invalid\",\"values\":[],\"hazards\":[]}\n").unwrap();
    let reply = fx.call("read_screen", &json!({}));
    assert_eq!(
        reply["structuredContent"]["reads"][0]["outcome"], "no_answer",
        "{reply}"
    );
    let log = fs::read_to_string(fx.run.journal().path()).unwrap();
    for private in ["private-state", "$.confidence", "/9j/", "jpeg_base64"] {
        assert!(!reply.to_string().contains(private) && !log.contains(private));
    }
}

#[test]
fn hazard_survives_a_failed_helper_journal_append() {
    let mut fx = world("hazard-journal");
    fx.game.with(|w| w.screen = "online");
    // The outer call, screen step and helper start are recorded. The helper end fails.
    let seq = fx.journal().last().unwrap().seq + 4;
    fx.server
        .set_autopilot_crash_at(Some(journal::CrashAt { seq, torn: false }));
    let result = fx.call("read_screen", &json!({}));
    assert_eq!(result["isError"], true);
    assert!(!result.to_string().contains("/9j/"));
    fx.server.set_autopilot_crash_at(None);
    assert_eq!(fx.helper_runs(), 1);
    for tool in [
        "live_session_start",
        "run_recipe",
        "harvest_registries",
        "session_act",
    ] {
        let why = fx.refused(tool, &json!({}));
        assert!(why.contains("online_prompt"), "{tool}: {why}");
    }
    assert!(!fx.game.input_sent());
}

#[test]
fn a_hazard_on_screen_ends_the_live_session_and_the_run() {
    let mut fx = world("hazard");
    fx.game.with(|w| w.screen = "online");
    let reply = fx.call("read_screen", &json!({}));
    assert!(!reply.to_string().contains("/9j/"));
    let out = &reply["structuredContent"];
    assert_eq!(out["hazards"], json!(["online_prompt"]), "{out}");
    assert_eq!(out["agreed"], false);
    assert_eq!(out["live_session"]["ended"], true, "{out}");
    // One read was enough: a hazard needs no second opinion.
    assert_eq!(fx.helper_runs(), 1);
    assert!(fx.game.cmds().contains(&"guarded_end".to_owned()));
    assert!(!fx.game.input_sent());

    let hazards: Vec<_> = fx
        .journal()
        .into_iter()
        .filter(|e| e.step == HAZARD_STEP)
        .collect();
    assert_eq!(hazards.len(), 1);
    assert_eq!(hazards[0].stage, "live");
    assert_eq!(
        hazards[0].note.as_deref(),
        Some("read_screen saw online_prompt on screen")
    );

    // Every later live tool is refused, and the run is stopped.
    for (tool, args) in [
        ("read_screen", json!({})),
        ("session_look", json!({})),
        ("session_act", json!({ "action": "back" })),
        ("live_screenshot", json!({})),
    ] {
        let why = fx.refused(tool, &args);
        assert!(why.contains("online_prompt"), "{tool}: {why}");
    }
    let status = fx.ok("autopilot_status", &json!({}));
    assert!(status.to_string().contains("online_prompt"), "{status}");
    assert_eq!(
        fx.game
            .cmds()
            .iter()
            .filter(|c| *c == "guarded_end")
            .count(),
        1
    );

    // A game that closes right after the picture that shows the hazard: the hazard
    // still stops the run, and nothing is confirmed.
    let mut fx = world("hazard-gone");
    fx.game.with(|w| {
        w.screen = "online";
        w.gone_after_shots = Some(1);
    });
    let reply = fx.call("read_screen", &json!({}));
    assert!(!reply.to_string().contains("/9j/"));
    let out = &reply["structuredContent"];
    assert_eq!(out["hazards"], json!(["online_prompt"]), "{out}");
    assert_eq!(out["agreed"], false);
    // The launcher is cleaned up, but no recorder confirmed the end.
    assert_eq!(out["live_session"]["ended"], false, "{out}");
    assert!(out["live_session"]["driver_error"].is_string());
    assert!(fx.journal().iter().any(|e| e.step == HAZARD_STEP));
    let why = fx.refused("session_look", &json!({}));
    assert!(why.contains("online_prompt"), "{why}");
}

#[test]
fn read_screen_needs_a_model_and_run_directions() {
    // The none backend runs no model: no picture is taken.
    let mut fx = world_with("none", "backend = \"none\"", true);
    let why = fx.refused("read_screen", &json!({}));
    assert!(why.contains("backend is none"), "{why}");
    assert!(!fx.game.cmds().contains(&"screenshot".to_owned()));
    // Its input gate still holds.
    let why = fx.refused("session_act", &json!({ "action": "continue" }));
    assert!(why.contains("no input before a known screen"), "{why}");

    // Without run directions there is no read_screen.
    let mut fx = world_with(
        "nodirections",
        &format!(
            "backend = \"claude-code\"\nclaude = {:?}",
            fake_claude().to_str().unwrap()
        ),
        false,
    );
    assert!(!fx.tools().iter().any(|t| t["name"] == "read_screen"));
    let why = fx.refused("read_screen", &json!({}));
    assert!(why.contains("unknown or disabled tool"), "{why}");

    // Arguments are checked before any picture.
    let mut fx = world("args");
    for (args, said) in [
        (json!({ "value": ["player.money"] }), "not value"),
        (json!({ "values": ["player.gold"] }), "player.gold"),
        (json!({ "values": "player.money" }), "list of value IDs"),
        (json!({ "wait_for_known_s": -1 }), "0 to 300"),
    ] {
        let why = fx.refused("read_screen", &args);
        assert!(why.contains(said), "{args}: {why}");
    }
    assert!(!fx.game.cmds().contains(&"screenshot".to_owned()));
}

// ---- the user-input guard (`[settings] input_pause`) ----

/// The model line of a mission whose owner asked for the user-input guard.
fn guarded_model() -> String {
    format!(
        "backend = \"claude-code\"\nclaude = {:?}\n\n[settings]\ninput_pause = true",
        fake_claude().to_str().unwrap()
    )
}

/// The session journal the directed session wrote for this test, as JSON.
fn session_journal(fx: &Fx) -> Value {
    let prefix = &fx._journal.0;
    let path = fs::read_dir(".sledgehammer-local")
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .expect("the session journal")
        .path();
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn foreign_input_voids_the_trial_ends_the_session_and_pauses_the_run() {
    let mut fx = world_with("guard", &guarded_model(), true);
    // The driver turned the guard on before any picture or input.
    let cmds = fx.game.cmds();
    assert_eq!(
        cmds.iter().filter(|c| *c == "guarded_input_guard").count(),
        1,
        "{cmds:?}"
    );
    assert!(!fx.game.input_sent());
    assert!(fx.game.with(|w| w.guard.clone()).unwrap()["on"] == json!(true));

    fx.ok("read_screen", &json!({}));
    fx.ok("session_confirm", &json!({ "state": "title" }));
    let acted = fx.ok("session_act", &json!({ "action": "continue" }));
    assert_eq!(acted["trial"], 0, "{acted}");
    // Nobody touched anything: the live tools keep working.
    fx.ok("live_status", &json!({}));
    assert!(!fx.run_dir().join("pause").exists());

    // A person touches the keyboard while the trial awaits its verdict.
    fx.game.with(|w| {
        w.guard = Some(json!({
            "on": true, "latched": true, "foreign_events": 2, "first_ms": 4200, "kind": "keyboard"
        }));
    });
    let plays = fx.game.cmds().iter().filter(|c| *c == "play").count();
    let why = fx.refused("session_look", &json!({}));
    assert!(
        why.contains("foreign input: the owner touched the controls"),
        "{why}"
    );
    assert!(
        why.contains("trial 0 (continue)") && why.contains("void"),
        "{why}"
    );
    assert!(why.contains("keyboard"), "{why}");
    // Nothing else was sent, the session is over, and no key or position is named.
    assert_eq!(
        fx.game.cmds().iter().filter(|c| *c == "play").count(),
        plays
    );
    assert!(fx.game.cmds().contains(&"guarded_end".to_owned()));
    assert!(fx.game.with(|w| w.ended));

    // The directed trial is void in its journal, and left out of the counted ones.
    let j = session_journal(&fx);
    assert_eq!(j["trials"][0]["voided"], true, "{j}");
    assert_eq!(j["trials"][0]["counted"], false, "{j}");

    // The run journal: a foreign_input line, the session end, no hazard.
    let lines = fx.journal();
    let foreign: Vec<_> = lines.iter().filter(|e| e.step == "foreign_input").collect();
    assert_eq!(foreign.len(), 1);
    assert_eq!(foreign[0].stage, "live");
    let note = foreign[0].note.as_deref().unwrap();
    assert!(
        note.contains("keyboard") && note.contains("4200 ms"),
        "{note}"
    );
    assert!(lines.iter().any(|e| e.step == "session_end"
        && e.note
            .as_deref()
            .is_some_and(|n| n.contains("foreign_input"))));
    assert!(!lines.iter().any(|e| e.step == HAZARD_STEP));

    // The run is paused with the owner-facing note, so the lead ends its session.
    let flag = fs::read_to_string(fx.run_dir().join("pause")).unwrap();
    assert!(
        flag.contains("foreign input: the owner touched the controls"),
        "{flag}"
    );
    let why = fx.refused("live_status", &json!({}));
    assert!(why.contains("paused"), "{why}");
    let records = sledgehammer_autopilot::live_session::read_records(fx.run.dir()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("foreign_input"));
}

#[test]
fn foreign_input_during_a_live_play_script_says_it_is_void() {
    let mut fx = world_with("guard-play", &guarded_model(), true);
    fx.ok("read_screen", &json!({}));
    let peek = json!({ "script": { "name": "peek", "steps": [{ "marker": "peek" }, { "press": "M" }, { "wait_ms": 200 }] } });
    fx.ok("live_play", &peek);
    fx.game.with(|w| {
        w.playing = true;
        w.guard = Some(json!({
            "on": true, "latched": true, "foreign_events": 1, "first_ms": 90, "kind": "mouse"
        }));
    });
    // live_session_status sees it too, and answers with the end.
    let st = fx.ok("live_session_status", &json!({}));
    assert_eq!(st["up"], false, "{st}");
    assert_eq!(st["end_reason"], "foreign_input", "{st}");
    assert_eq!(st["foreign_input"]["kind"], "mouse", "{st}");
    assert!(
        st["next"]
            .as_str()
            .unwrap()
            .contains("live_play script that was running is void"),
        "{st}"
    );
    assert!(fx.run_dir().join("pause").exists());
    assert_eq!(
        fx.game
            .cmds()
            .iter()
            .filter(|c| *c == "guarded_end")
            .count(),
        1
    );
}

#[test]
fn without_input_pause_a_latched_guard_is_not_looked_at() {
    let mut fx = world("no-guard");
    assert!(!fx.game.cmds().contains(&"guarded_input_guard".to_owned()));
    fx.game.with(|w| {
        w.guard = Some(json!({
            "on": true, "latched": true, "foreign_events": 9, "first_ms": 1, "kind": "mouse"
        }));
    });
    fx.ok("live_status", &json!({}));
    assert!(!fx.run_dir().join("pause").exists());
    assert!(!fx.journal().iter().any(|e| e.step == "foreign_input"));
}
