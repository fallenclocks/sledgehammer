//! The live session tools of autopilot mode (`live_session_start`, `live_session_status`,
//! `live_session_end`) through the goals server: a simulated live link, a fake launcher
//! program (`sledgehammer-autopilot`'s test fixture), a fake clock and a fake process
//! list. No game runs, and nothing here launches one.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_autopilot::consent::{self, Answer, Clock};
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::journal::{self, Status, TOOL_CALL_STEP};
use sledgehammer_autopilot::live_session::{self, LiveWorld, LIVE_STAGE};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::preflight::ProcessList;
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_autopilot::saves::KnownFolders;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{open_or_init_project, save_to_project, StarterPackId};
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_mcp::goals_server::{GoalsConfig, GoalsServer};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

const EXE: &str = "TestGame.exe";

// ---- fakes ----

type Hook = Box<dyn FnMut(u64) + Send>;

/// A clock the driver moves by sleeping; the hook plays the owner.
#[derive(Clone)]
struct FakeClock {
    now: Arc<AtomicU64>,
    hook: Arc<Mutex<Option<Hook>>>,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            now: Arc::new(AtomicU64::new(1_800_000_000_000)),
            hook: Arc::default(),
        }
    }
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

#[derive(Clone, Default)]
struct NoProcesses;

impl ProcessList for NoProcesses {
    fn find(&self, _exe_name: &str) -> Result<Vec<u32>, String> {
        Ok(Vec::new())
    }
}

/// `sledgehammer-autopilot`'s fake launcher, built once.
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

// ---- the fixture ----

fn game_bytes() -> Vec<u8> {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);
    let mut text = Blob::code(text_rva, 0x1000);
    let body = [
        0x48, 0x83, 0xEC, 0x28, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    text.put(0x100, &body);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    pdata.put_u32(0, text_rva + 0x100);
    pdata.put_u32(4, text_rva + 0x100 + body.len() as u32);
    pdata.put_u32(8, unwind);
    PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 12)
        .build_file()
}

/// `root/game/TestGame.exe`, its indexed project, a save folder and the mission with
/// `[live]` consent `consent`.
fn build_world(root: &Path, consent: &str) {
    let game = root.join("game");
    let project = root.join("project");
    fs::create_dir_all(&game).unwrap();
    let exe = game.join(EXE);
    fs::write(&exe, game_bytes()).unwrap();
    let mut opts = OfflineOptions {
        root: game.clone(),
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
            "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n\
             [model]\nbackend = \"claude-code\"\n\
             [live]\nconsent = \"{consent}\"\nlauncher = {:?}\nsave_dirs = [\"{{Documents}}/Saves\"]\n\
             ask_wait_seconds = 5\nboot_seconds = 10\n",
            exe.to_str().unwrap(),
            project.to_str().unwrap(),
            fake_launcher().to_str().unwrap(),
        ),
    )
    .unwrap();
}

/// A run through S0 and S1, ready for the model's session.
fn ready_run(root: &Path, id: &str) -> Run {
    let tools = Path::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut o = RunOptions::new(tools);
    o.min_free_bytes = 0;
    o.run_id = Some(id.to_owned());
    let mission = Mission::load(&root.join("autopilot.toml")).unwrap();
    let run = Run::create(&mission, &o).unwrap();
    assert_eq!(run.stage_preflight().unwrap(), None);
    assert_eq!(run.stage_recon().unwrap(), None);
    run
}

/// The run's MCP server with `--live`, as the harness starts it when live play is
/// allowed.
fn server(root: &Path, run: &Path) -> GoalsServer {
    let mut cfg = GoalsConfig::offline(root.join("project"));
    cfg.autopilot = Some(run.to_path_buf());
    cfg.live = true;
    cfg.free_play = true;
    let mut s = GoalsServer::open(cfg).unwrap();
    s.lock_autopilot_run().unwrap();
    s
}

/// The driver's world: the fake clock, no running game, the fake Documents.
fn world(root: &Path, clock: &FakeClock) -> LiveWorld {
    LiveWorld {
        clock: Box::new(clock.clone()),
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
    }
}

/// The game's live link: `status` answers with the EXE's hash (and, once `ai` is set, an
/// AI session in watch-only mode), `end` tells the fake launcher to exit. Returns the
/// commands it saw.
fn link(
    s: &mut GoalsServer,
    root: &Path,
    sha: &str,
    ai: &Arc<AtomicBool>,
) -> Arc<Mutex<Vec<String>>> {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&seen);
    let control = root.join("game").join("fake-launcher");
    let sha = sha.to_owned();
    let ai = Arc::clone(ai);
    let mut generation = 1;
    s.set_live_link(Box::new(move |req: &Value| {
        let cmd = req["cmd"].as_str().unwrap_or_default().to_owned();
        log.lock().unwrap().push(cmd.clone());
        let id = fs::read_to_string(control.join(format!("launch-{generation}.id"))).map_err(|_| "launcher not ready")?;
        Ok(match cmd.as_str() {
            "status" => json!({
                "ok": true, "exe_sha256": sha, "pid": 4242, "launch_id": id,
                "session": { "watch_only": true, "trace": null, "attachment_id":generation.to_string(), "ended":false, "input": ai.load(Ordering::SeqCst) }
            }),
            "guarded_end" => {
                if req["pid"] != 4242 || req["exe_sha256"] != sha || req["launch_id"] != id
                    || req["attachment_id"] != json!(generation.to_string()) {
                    return Err("wrong simulated attachment".into());
                }
                generation += 1;
                fs::write(control.join("end"), b"").unwrap();
                json!({ "ok": true, "ended": true })
            }
            _ => json!({ "ok": false, "error": "not in this fake" }),
        })
    }));
    seen
}

/// The owner says yes on the clock's next sleep, through the command line's path.
fn owner_says_yes(clock: &FakeClock, run: &Path) {
    let run = run.to_path_buf();
    *clock.hook.lock().unwrap() = Some(Box::new(move |now| {
        let dir = RunDir::open(&run).unwrap();
        if let Ok(Some(req)) = consent::read_request(&dir) {
            let owner = Attestation::person("owner").unwrap();
            let _ = consent::answer_open_request(&dir, &req.id, Answer::Yes, &owner, || now);
        }
    }));
}

fn call(server: &mut GoalsServer, name: &str, args: &Value) -> Value {
    server
        .handle(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .unwrap()["result"]
        .clone()
}

fn tool_names(server: &mut GoalsServer) -> Vec<String> {
    let r = server
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    r["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_owned))
        .collect()
}

fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn is_error(result: &Value) -> bool {
    result["isError"] == true
}

/// The ending status of each tool call line, by tool.
fn tool_endings(run: &Path) -> Vec<(String, Status)> {
    journal::read(&run.join("journal.jsonl"))
        .unwrap()
        .entries
        .into_iter()
        .filter(|e| e.step == TOOL_CALL_STEP && e.status != Status::Started)
        .map(|e| (e.tool.unwrap_or_default(), e.status))
        .collect()
}

fn wait_for(path: &Path) {
    let t0 = Instant::now();
    while !path.exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "{} never appeared",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

const SESSION_TOOLS: [&str; 3] = [
    "live_session_start",
    "live_session_status",
    "live_session_end",
];

#[test]
fn live_sessions_start_and_end_through_the_goals_server() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    build_world(&root, "ask");
    let run = ready_run(&root, "live-1");
    let run_dir = run.dir().path().to_path_buf();
    let recon = run.recon().unwrap();
    assert!(recon.live.allowed, "{:?}", recon.live);

    let mut s = server(&root, &run_dir);
    let names = tool_names(&mut s);
    for tool in SESSION_TOOLS {
        assert!(
            names.iter().any(|n| n == tool),
            "{tool} not offered: {names:?}"
        );
    }
    let clock = FakeClock::new();
    s.set_live_world(world(&root, &clock));
    let ai = Arc::new(AtomicBool::new(false));
    let seen = link(&mut s, &root, &recon.exe_sha256, &ai);

    // Every other live tool is refused until a session is up.
    let r = call(&mut s, "live_status", &json!({}));
    assert!(
        is_error(&r) && text(&r).contains("needs a live session"),
        "{r}"
    );
    assert!(
        seen.lock().unwrap().is_empty(),
        "the link was used: {seen:?}"
    );

    // Bad arguments launch nothing.
    for args in [
        json!({ "kind": "trace" }),
        json!({ "kind": "speedrun", "reason": "x" }),
        json!({ "kind": "trace", "reason": "x", "extra": 1 }),
        json!({ "kind": "trace", "reason": "   " }),
    ] {
        let r = call(&mut s, "live_session_start", &args);
        assert!(is_error(&r), "{args}: {r}");
    }

    // The owner says yes; the game comes up.
    owner_says_yes(&clock, &run_dir);
    let r = call(
        &mut s,
        "live_session_start",
        &json!({ "kind": "trace", "reason": "map the pause menu" }),
    );
    assert!(!is_error(&r), "{r}");
    let up = &r["structuredContent"];
    assert_eq!(up["session"], 1, "{up}");
    assert_eq!(up["link_up"], true);
    assert_eq!(up["consent"]["by"], "person:owner");
    let control = root.join("game").join("fake-launcher");
    wait_for(&control.join("launch-1.args"));

    // Now the live tools work.
    let r = call(&mut s, "live_status", &json!({}));
    assert!(!is_error(&r), "{r}");
    assert!(!r.to_string().contains("launch_id"));
    assert!(!r.to_string().contains("attachment_id"));
    let r = call(&mut s, "live_session_status", &json!({}));
    assert_eq!(r["structuredContent"]["up"], true, "{r}");
    let r = call(
        &mut s,
        "live_session_start",
        &json!({ "kind": "watch", "reason": "again" }),
    );
    assert!(is_error(&r) && text(&r).contains("up already"), "{r}");

    // Autopilot sends only a guarded end, including to a watch-only attachment.
    let r = call(
        &mut s,
        "live_session_end",
        &json!({ "reason": "menu mapped" }),
    );
    assert!(!is_error(&r), "{r}");
    assert_eq!(r["structuredContent"]["end_reason"], "ended", "{r}");
    assert!(seen.lock().unwrap().iter().any(|c| c == "guarded_end"));
    let r = call(&mut s, "live_status", &json!({}));
    assert!(
        is_error(&r) && text(&r).contains("needs a live session"),
        "{r}"
    );
    let r = call(&mut s, "live_session_end", &json!({ "reason": "again" }));
    assert!(is_error(&r), "{r}");

    // live_end ends an AI session too, and the driver records it.
    ai.store(true, Ordering::SeqCst);
    let r = call(
        &mut s,
        "live_session_start",
        &json!({ "kind": "trace", "reason": "second look" }),
    );
    assert!(!is_error(&r), "{r}");
    wait_for(&control.join("launch-2.args"));
    let r = call(&mut s, "live_end", &json!({}));
    assert!(!is_error(&r), "{r}");
    let dir = RunDir::open(&run_dir).unwrap();
    let records = live_session::read_records(&dir).unwrap();
    assert_eq!(records[1].end_reason.as_deref(), Some("ended"));
    assert_eq!(
        records[1].end_note.as_deref(),
        Some("ended through live_end")
    );

    // The server closing ends a session that is still up.
    let r = call(
        &mut s,
        "live_session_start",
        &json!({ "kind": "watch", "reason": "third look" }),
    );
    assert!(!is_error(&r), "{r}");
    wait_for(&control.join("launch-3.args"));
    s.shutdown_live();
    let records = live_session::read_records(&dir).unwrap();
    assert_eq!(records[2].end_reason.as_deref(), Some("server_closed"));

    // The journal: every session tool call ended, the early live call refused, the live
    // stage's own lines, and never the model's reasons.
    let endings = tool_endings(&run_dir);
    assert!(
        endings.contains(&("live_status".to_owned(), Status::Refused)),
        "{endings:?}"
    );
    assert!(endings.contains(&("live_session_start".to_owned(), Status::Done)));
    assert!(endings.contains(&("live_session_end".to_owned(), Status::Done)));
    assert!(endings.contains(&("live_session_start".to_owned(), Status::Refused)));
    let lines = journal::read(&run_dir.join("journal.jsonl"))
        .unwrap()
        .entries;
    let live_steps: Vec<&str> = lines
        .iter()
        .filter(|e| e.stage == LIVE_STAGE)
        .map(|e| e.step.as_str())
        .collect();
    for step in [
        "consent_requested",
        "consent_answered",
        "preflight",
        "save_backup",
        "launch",
        "link_up",
        "game_exit",
        "session_end",
    ] {
        assert!(live_steps.contains(&step), "{step} missing: {live_steps:?}");
    }
    let journal_text = fs::read_to_string(run_dir.join("journal.jsonl")).unwrap();
    for reason in [
        "map the pause menu",
        "menu mapped",
        "second look",
        "third look",
    ] {
        assert!(
            !journal_text.contains(reason),
            "the journal holds {reason:?}"
        );
    }
}

#[test]
fn without_live_play_the_session_tools_are_neither_offered_nor_run() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    build_world(&root, "never");
    let run = ready_run(&root, "never-1");
    let run_dir = run.dir().path().to_path_buf();
    assert!(!run.recon().unwrap().live.allowed);

    let mut s = server(&root, &run_dir);
    let names = tool_names(&mut s);
    for tool in SESSION_TOOLS {
        assert!(
            !names.iter().any(|n| n == tool),
            "{tool} offered: {names:?}"
        );
    }
    let clock = FakeClock::new();
    s.set_live_world(world(&root, &clock));
    let r = call(
        &mut s,
        "live_session_start",
        &json!({ "kind": "trace", "reason": "try anyway" }),
    );
    assert!(is_error(&r), "{r}");
    assert!(!root.join("game").join("fake-launcher").exists());
    assert!(!live_session::live_dir(&RunDir::open(&run_dir).unwrap())
        .join("session-1.json")
        .exists());
    let endings = tool_endings(&run_dir);
    assert_eq!(
        endings,
        vec![("live_session_start".to_owned(), Status::Refused)],
        "{endings:?}"
    );
}
