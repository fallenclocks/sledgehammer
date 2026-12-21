//! Autopilot mode of the goals server (`--goals-project <dir> --autopilot <run-dir>`):
//! every tool call is journaled, fenced and stoppable, a run cut after any journal
//! line (cleanly or mid-line) resumes to the same result, and `approve_goal` records the
//! model's approvals under the run's policy.
//!
//! The fixture project is generated: a tiny PE with readable functions and one
//! packed-looking code section, indexed by the offline pipeline.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::harness::{Run, RunEnd, RunOptions};
use sledgehammer_autopilot::journal::{
    self, hash_value, CrashAt, Outcome, Status, StepKey, Summary, CRASHED, RUN_STAGE,
    TOOL_CALL_STEP,
};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::policy::read_run_policy;
use sledgehammer_autopilot::rundir::{Flag, RunDir};
use sledgehammer_autopilot::stage_for_tool;
use sledgehammer_autopilot::trust;
use sledgehammer_discover::approvals::{
    batch_approve_clear, load_approval_queue, record_replication_attempt, NewReplicationAttempt,
    ReplicationOutcome, ReplicationStrategy, APPROVALS_DIR, DECISIONS_FILE, REPLICATIONS_FILE,
    REQUESTS_FILE,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{
    load_from_project, open_or_init_project, save_to_project, EvidenceItem, EvidenceKind,
    EvidenceStance, GoalCandidate, GoalStatus, StarterPackId,
};
use sledgehammer_discover::goals_ops::synthesize_candidate_signatures;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_mcp::goals_server::{GoalsConfig, GoalsServer, OFFLINE_TOOL_NAMES};
use sledgehammer_scan::sig::Signature;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::{PeImage, TargetKind};

const EXE: &str = "TestGame.exe";

struct Fixture {
    fn_map_open: u32,
    packed_rva: u32,
}

/// Bytes as random as compressed or encrypted code (xorshift64).
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.extend_from_slice(&seed.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The goals test game plus a packed-looking code section.
fn game_bytes() -> (Vec<u8>, Fixture) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);
    let packed_rva = section_rva(4);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let map_str_rva = rdata.put(0x200, b"OpenWorldMapDialog\0");
    let data = Blob::data(data_rva, 0x1000);
    let global_rva = data_rva + 0x40;
    let mut text = Blob::code(text_rva, 0x2000);

    let fn_helper = text_rva + 0x160;
    let body_helper = [
        0xB8, 0x78, 0x56, 0x34, 0x12, 0x35, 0x0F, 0x0F, 0x0F, 0x0F, 0xC3,
    ];
    text.put(0x160, &body_helper);

    let fn_map_open = text_rva + 0x100;
    let mut body_map = vec![0x48, 0x83, 0xEC, 0x28];
    let str_disp = (i64::from(map_str_rva) - i64::from(fn_map_open + 11)) as i32;
    body_map.extend_from_slice(&[0x48, 0x8D, 0x05]);
    body_map.extend_from_slice(&str_disp.to_le_bytes());
    let glob_disp = (i64::from(global_rva) - i64::from(fn_map_open + 17)) as i32;
    body_map.extend_from_slice(&[0x89, 0x05]);
    body_map.extend_from_slice(&glob_disp.to_le_bytes());
    let call_disp = (i64::from(fn_helper) - i64::from(fn_map_open + 22)) as i32;
    body_map.push(0xE8);
    body_map.extend_from_slice(&call_disp.to_le_bytes());
    body_map.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x100, &body_map);

    let fn_dup_1 = text_rva + 0x280;
    let fn_dup_2 = text_rva + 0x2C0;
    let body_dup = [
        0x48, 0x83, 0xEC, 0x38, 0xB8, 0x99, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x38, 0xC3,
    ];
    text.put(0x280, &body_dup);
    text.put(0x2C0, &body_dup);

    let entries = [
        (fn_map_open, fn_map_open + body_map.len() as u32),
        (fn_helper, fn_helper + body_helper.len() as u32),
        (fn_dup_1, fn_dup_1 + body_dup.len() as u32),
        (fn_dup_2, fn_dup_2 + body_dup.len() as u32),
    ];
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .section(".packed", SCN_CODE, noise(0x2000, 0x9E37_79B9_7F4A_7C15))
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    (
        bytes,
        Fixture {
            fn_map_open,
            packed_rva,
        },
    )
}

/// Builds `root/game/TestGame.exe`, the indexed project `root/project` with its goals,
/// and `root/autopilot.toml` (claude-code backend, `extra` appended).
fn build_world(root: &Path, extra: &str) -> Fixture {
    let (bytes, fx) = game_bytes();
    let game = root.join("game");
    let project = root.join("project");
    fs::create_dir_all(&game).unwrap();
    let exe = game.join(EXE);
    fs::write(&exe, &bytes).unwrap();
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
    catalog
        .add_custom_goal(
            Some("ui.map.open"),
            "Open World Map",
            "Opens the world map UI dialog",
            None,
            None,
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();
    write_mission(root, extra);
    fx
}

fn write_mission(root: &Path, extra: &str) {
    write_mission_with(root, "", extra);
}

/// Like [`write_mission`], with `game_extra` lines inside `[game]`.
fn write_mission_with(root: &Path, game_extra: &str, extra: &str) {
    fs::write(
        root.join("autopilot.toml"),
        format!(
            "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n{game_extra}\n\
             [model]\nbackend = \"claude-code\"\n{extra}\n",
            root.join("game").join(EXE).to_str().unwrap(),
            root.join("project").to_str().unwrap(),
        ),
    )
    .unwrap();
}

fn mission(root: &Path) -> Mission {
    Mission::load(&root.join("autopilot.toml")).unwrap()
}

/// The harness options: the real MCP server binary sits next to the "harness".
fn run_options() -> RunOptions {
    let tools = Path::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut o = RunOptions::new(tools);
    o.min_free_bytes = 0;
    o
}

/// A run through S0 and S1, ready for the model's session.
fn ready_run(root: &Path, id: &str) -> Run {
    let mut o = run_options();
    o.run_id = Some(id.to_owned());
    let run = Run::create(&mission(root), &o).unwrap();
    assert_eq!(run.stage_preflight().unwrap(), None);
    assert_eq!(run.stage_recon().unwrap(), None);
    run
}

/// The run's MCP server, holding the run's server lock as the server binary does.
fn server(root: &Path, run: &Path) -> GoalsServer {
    let mut cfg = GoalsConfig::offline(root.join("project"));
    cfg.autopilot = Some(run.to_path_buf());
    let mut s = GoalsServer::open(cfg).unwrap();
    s.lock_autopilot_run().unwrap();
    s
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

fn text(result: &Value) -> String {
    result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn is_error(result: &Value) -> bool {
    result["isError"] == true
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// The model's session, scripted: reads, a refused call, a failed call, edits,
/// a hold and reads again.
fn script(fx: &Fixture) -> Vec<(&'static str, Value)> {
    let map = format!("0x{:X}", fx.fn_map_open);
    let evidence = json!([{
        "id": "ev-map-string",
        "kind": "static_anchor",
        "summary": "Function references the unique OpenWorldMapDialog string and writes the map state global",
        "source_ref": format!("fn:0x{:08X}", fx.fn_map_open)
    }]);
    vec![
        ("autopilot_status", json!({})),
        ("goals_list", json!({})),
        ("goal_brief", json!({ "goal_id": "ui.map.open" })),
        ("anchor_search", json!({ "query": "OpenWorldMapDialog" })),
        ("function_inspect", json!({ "rva": map })),
        // Inside the packed section: the fence refuses it.
        (
            "function_inspect",
            json!({ "rva": format!("0x{:X}", fx.packed_rva + 0x40) }),
        ),
        // Trivial counterevidence: the tool fails it.
        (
            "propose_candidate",
            json!({
                "goal_id": "ui.map.open", "kind": "function", "rva": map,
                "counterevidence": "no rival candidate found", "evidence": evidence
            }),
        ),
        (
            "propose_candidate",
            json!({
                "goal_id": "ui.map.open", "kind": "function", "rva": map,
                "signatures": [Signature::StringRef { string: "OpenWorldMapDialog".into(), offset: -4, rip: None }],
                "counterevidence": "Checked the duplicate functions at 0x1280 and 0x12C0; neither references OpenWorldMapDialog nor writes the map state global.",
                "evidence": evidence
            }),
        ),
        ("verify_candidates", json!({ "goal_id": "ui.map.open" })),
        (
            "hold_goal",
            json!({ "goal_id": "core.frame_tick", "reason": "Two functions share the candidate body; no tool can tell them apart offline." }),
        ),
        ("judge_goal", json!({ "goal_id": "ui.map.open" })),
        ("export_preview", json!({})),
        ("goals_list", json!({})),
    ]
}

fn key_of(tool: &str, args: &Value) -> StepKey {
    StepKey {
        stage: stage_for_tool(tool).to_owned(),
        step: TOOL_CALL_STEP.to_owned(),
        tool: Some(tool.to_owned()),
        goal: args
            .get("goal_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        inputs: Some(hash_value(args)),
    }
}

struct Driven {
    goals: Vec<u8>,
    outcome: Outcome,
    lines: u64,
    summary: Summary,
}

/// One run of the script, cut at `cut` and resumed. `world` is rebuilt from
/// `pristine` first, so every run starts from the same files at the same paths.
fn drive(world: &Path, pristine: &Path, fx: &Fixture, cut: Option<CrashAt>) -> Driven {
    let project = world.join("project");
    if project.exists() {
        fs::remove_dir_all(&project).unwrap();
    }
    copy_dir(&pristine.join("project"), &project);
    let run_dir = project.join("autopilot/runs/r1");
    let steps = script(fx);
    let mut opts = run_options();
    opts.run_id = Some("r1".into());
    opts.crash_at = cut;

    // The first process: S0, S1, the session, the finish, until the cut.
    let finished = (|| {
        let run = match Run::create(&mission(world), &opts) {
            Ok(run) => run,
            Err(e) => {
                assert_eq!(e, CRASHED);
                return false;
            }
        };
        for stage in [Run::stage_preflight, Run::stage_recon] {
            match stage(&run) {
                Ok(None) => {}
                Ok(Some(end)) => panic!("a stage ended the run: {end:?}"),
                Err(e) => {
                    assert_eq!(e, CRASHED);
                    return false;
                }
            }
        }
        let mut s = server(world, &run_dir);
        s.set_autopilot_crash_at(cut);
        for (tool, args) in &steps {
            let r = call(&mut s, tool, args);
            if text(&r).contains(CRASHED) {
                return false;
            }
        }
        match run.finish() {
            Ok(end) => {
                assert_eq!(end, RunEnd::Finished);
                true
            }
            Err(e) => {
                assert_eq!(e, CRASHED);
                false
            }
        }
    })();
    assert_eq!(finished, cut.is_none(), "cut {cut:?}");

    if !finished {
        // The next process resumes from the journal: stages that ended are skipped,
        // the session skips the calls the journal shows ended, and runs again the
        // one that was cut.
        opts.crash_at = None;
        let run = Run::open(RunDir::open(&run_dir).unwrap(), &opts).unwrap();
        assert_eq!(run.stage_preflight().unwrap(), None);
        assert_eq!(run.stage_recon().unwrap(), None);
        let ended: Vec<StepKey> = run
            .summary()
            .unwrap()
            .work()
            .iter()
            .filter(|w| w.key.step == TOOL_CALL_STEP)
            .map(|w| w.key.clone())
            .collect();
        let mut s = server(world, &run_dir);
        let mut next = 0;
        for (tool, args) in &steps {
            let key = key_of(tool, args);
            if key.stage != RUN_STAGE && ended.get(next) == Some(&key) {
                next += 1;
                continue;
            }
            let r = call(&mut s, tool, args);
            assert!(!text(&r).contains(CRASHED));
        }
        assert_eq!(next, ended.len(), "every ended call matched the script");
        assert_eq!(run.finish().unwrap(), RunEnd::Finished);
    }

    let summary = Summary::of(&journal::read(&run_dir.join("journal.jsonl")).unwrap());
    Driven {
        goals: fs::read(project.join("goals.json")).unwrap(),
        outcome: summary.outcome(),
        lines: summary.last_seq,
        summary,
    }
}

#[test]
fn a_run_killed_at_any_step_resumes_to_the_same_result() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let world = base.join("world");
    let pristine = base.join("pristine");
    let fx = build_world(&world, "[settings]\nredact = false\n");
    copy_dir(&world.join("project"), &pristine.join("project"));

    let want = drive(&world, &pristine, &fx, None);
    // The uncut run did what the script says.
    let statuses: Vec<(String, Status)> = want
        .outcome
        .work
        .iter()
        .filter(|w| w.key.step == TOOL_CALL_STEP)
        .map(|w| (w.key.tool.clone().unwrap(), w.status))
        .collect();
    let expect = [
        ("goals_list", Status::Done),
        ("goal_brief", Status::Done),
        ("anchor_search", Status::Done),
        ("function_inspect", Status::Done),
        ("function_inspect", Status::Refused),
        ("propose_candidate", Status::Failed),
        ("propose_candidate", Status::Done),
        ("verify_candidates", Status::Done),
        ("hold_goal", Status::Done),
        ("judge_goal", Status::Done),
        ("export_preview", Status::Done),
        ("goals_list", Status::Done),
    ];
    let expect: Vec<(String, Status)> = expect.iter().map(|(t, s)| ((*t).to_owned(), *s)).collect();
    assert_eq!(statuses, expect);
    assert!(want.outcome.open.is_empty());
    let catalog = load_from_project(&world.join("project")).unwrap().unwrap();
    assert_eq!(catalog.get("ui.map.open").unwrap().status, GoalStatus::Lead);
    assert_eq!(
        catalog.get("core.frame_tick").unwrap().status,
        GoalStatus::Held
    );
    assert_eq!(want.summary.resumes, 0);

    // Cut after every line in turn, cleanly and mid-line, resume, compare.
    // Each worker gets its own world directory (reusing the same pristine project) so
    // runs execute in parallel while preserving exact per-path input hashes.
    let cases: Vec<CrashAt> = (1..=want.lines)
        .flat_map(|seq| {
            [false, true]
                .into_iter()
                .map(move |torn| CrashAt { seq, torn })
        })
        .collect();
    let cap = if std::env::var_os("NEXTEST").is_some() {
        2
    } else {
        8
    };
    let workers = std::thread::available_parallelism()
        .map_or(2, |n| n.get().min(cap))
        .min(cases.len().max(1));
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|worker_id| {
                let worker_world = base.join(format!("worker-{worker_id}"));
                let pristine = &pristine;
                let world = &world;
                let want = &want;
                let fx = &fx;
                let cases = &cases;
                let next = &next;
                scope.spawn(move || {
                    copy_dir(&world.join("game"), &worker_world.join("game"));
                    write_mission(&worker_world, "[settings]\nredact = false\n");
                    let worker_want = drive(&worker_world, pristine, fx, None);
                    assert_eq!(worker_want.goals, want.goals);
                    assert_eq!(worker_want.lines, want.lines);
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(&cut) = cases.get(i) else { break };
                        let got = drive(&worker_world, pristine, fx, Some(cut));
                        assert_eq!(
                            got.summary.resumes, 1,
                            "cut at line {} (torn {})",
                            cut.seq, cut.torn
                        );
                        assert_eq!(
                            got.summary.repairs,
                            u32::from(cut.torn),
                            "cut at line {}",
                            cut.seq
                        );
                        assert!(
                            got.goals == worker_want.goals,
                            "goals.json differs after a cut at line {} (torn {})",
                            cut.seq,
                            cut.torn
                        );
                        assert_eq!(
                            got.outcome, worker_want.outcome,
                            "journal outcome differs after a cut at line {} (torn {})",
                            cut.seq, cut.torn
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}

/// A world with a run through S0 and S1, and a server on it.
fn session(extra: &str) -> (tempfile::TempDir, PathBuf, Fixture, Run, GoalsServer) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fx = build_world(&root, extra);
    let run = ready_run(&root, "r1");
    let s = server(&root, run.dir().path());
    (tmp, root, fx, run, s)
}

fn journal_lines(run: &Run) -> Vec<journal::Entry> {
    journal::read(run.journal().path()).unwrap().entries
}

#[test]
fn autopilot_mode_needs_its_run_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    build_world(&root, "");
    let project = root.join("project");
    let open = |run: &Path| {
        let mut cfg = GoalsConfig::offline(project.clone());
        cfg.autopilot = Some(run.to_path_buf());
        GoalsServer::open(cfg).err().unwrap_or_default()
    };

    // Not a run folder at all.
    let bare = project.join("autopilot/runs/bare");
    fs::create_dir_all(&bare).unwrap();
    assert!(open(&bare).contains("mission.toml"), "{}", open(&bare));

    // A run that has not finished recon.
    let mut o = run_options();
    o.run_id = Some("early".into());
    let run = Run::create(&mission(&root), &o).unwrap();
    assert!(open(run.dir().path()).contains("recon.json"));
    run.stage_preflight().unwrap();
    run.stage_recon().unwrap();
    // Ready now.
    let mut cfg = GoalsConfig::offline(project.clone());
    cfg.autopilot = Some(run.dir().path().to_path_buf());
    GoalsServer::open(cfg).unwrap();

    // Another project's run.
    let other = root.join("other");
    copy_dir(&project, &other);
    let mut cfg = GoalsConfig::offline(other.clone());
    cfg.autopilot = Some(run.dir().path().to_path_buf());
    let err = GoalsServer::open(cfg).err().unwrap();
    assert!(err.contains("belongs to project"), "{err}");

    // A finished run.
    run.finish().unwrap();
    assert!(open(run.dir().path()).contains("finished"));
}

#[test]
fn autopilot_tools_exist_only_in_autopilot_mode() {
    let (_tmp, root, _fx, _run, mut s) = session("");
    let list = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    let mut want: Vec<String> = OFFLINE_TOOL_NAMES.iter().map(|n| (*n).to_owned()).collect();
    want.push("autopilot_status".into());
    want.push("hold_goal".into());
    want.push("approve_goal".into());
    assert_eq!(list, want);
    assert!(s.advertises("approve_goal"));
    let init = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .unwrap()["result"]
        .clone();
    assert_eq!(init["serverInfo"]["autopilot"]["run_id"], "r1");
    assert_eq!(init["serverInfo"]["autopilot"]["live_allowed"], false);
    // The mission's default redaction is forced on.
    assert_eq!(init["serverInfo"]["redacted"], true);
    let instructions = init["instructions"].as_str().unwrap();
    assert!(instructions.contains("Autopilot run"));
    assert!(instructions.contains("approve_goal"), "{instructions}");
    assert!(
        !instructions.contains("Agents cannot approve"),
        "{instructions}"
    );

    // Outside autopilot mode nothing changes: no model reaches approve_goal.
    let mut plain = GoalsServer::open(GoalsConfig::offline(root.join("project"))).unwrap();
    let r = call(
        &mut plain,
        "hold_goal",
        &json!({"goal_id": "core.frame_tick", "reason": "x"}),
    );
    assert!(is_error(&r));
    assert!(text(&r).contains("unknown or disabled tool"), "{r}");
    assert!(!plain.advertises("approve_goal"));
    let r = call(&mut plain, "approve_goal", &approve_args("core.frame_tick"));
    assert!(is_error(&r));
    assert!(text(&r).contains("unknown or disabled tool"), "{r}");
    let init = plain
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .unwrap()["result"]
        .clone();
    assert!(init["serverInfo"]["autopilot"].is_null());
    assert_eq!(init["serverInfo"]["redacted"], false);
    assert!(init["instructions"]
        .as_str()
        .unwrap()
        .contains("Agents cannot approve"));
    assert!(!root
        .join("project")
        .join(APPROVALS_DIR)
        .join(REQUESTS_FILE)
        .exists());
}

#[test]
fn the_fence_refuses_at_the_tool_layer_and_the_journal_says_so() {
    let (_tmp, root, fx, run, mut s) = session("[settings]\nredact = false\n");
    let before = journal_lines(&run).len();

    let r = call(
        &mut s,
        "decompile_target",
        &json!({ "rva": format!("0x{:X}", fx.packed_rva + 0x10), "goal_id": "ui.map.open" }),
    );
    assert!(is_error(&r));
    assert!(text(&r).contains("protected_code"), "{r}");
    let r = call(
        &mut s,
        "trace_readiness",
        &json!({ "recordings_dir": root.join("game").to_str().unwrap(), "goal_id": "ui.map.open" }),
    );
    assert!(text(&r).contains("install folder"), "{r}");
    let r = call(&mut s, "live_status", &json!({}));
    assert!(text(&r).contains("single_player"), "{r}");
    assert!(text(&r).contains("consent is never"), "{r}");

    let lines = journal_lines(&run);
    let new: Vec<(Option<String>, Status)> = lines[before..]
        .iter()
        .map(|e| (e.tool.clone(), e.status))
        .collect();
    assert_eq!(
        new,
        vec![
            (Some("decompile_target".into()), Status::Started),
            (Some("decompile_target".into()), Status::Refused),
            (Some("trace_readiness".into()), Status::Started),
            (Some("trace_readiness".into()), Status::Refused),
            (Some("live_status".into()), Status::Started),
            (Some("live_status".into()), Status::Refused),
        ]
    );
    let refused = &lines[before + 1];
    assert_eq!(refused.goal.as_deref(), Some("ui.map.open"));
    assert_eq!(refused.stage, "S4");
    assert!(refused.note.as_deref().unwrap().contains("fence refused"));
    assert_eq!(lines[before + 5].stage, "S6");
    // A refusal is not a miss.
    assert_eq!(run.summary().unwrap().consecutive_misses, 0);
}

#[test]
fn run_replication_is_journaled_and_fenced_by_the_goals_own_addresses() {
    let (_tmp, root, fx, run, mut s) = session("[settings]\nredact = false\n");
    let project = root.join("project");
    // A lead whose function lies in the packed section: the call names only the goal.
    let exe = fs::read(root.join("game").join(EXE)).unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    let rva = fx.packed_rva + 0x10;
    catalog
        .propose_lead(
            "ui.map.open",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(rva),
                fn_rva: None,
                signatures: Vec::new(),
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.".into(),
                ),
            },
            vec![EvidenceItem {
                id: "ev-seed".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "Seen where the goal says it is".into(),
                source_ref: format!("fn:0x{rva:08X}"),
                build: file_sha256(&exe),
                project_revision: None,
                target_value: Some(rva),
                stale: false,
                attested_by: Some(Attestation::agent("test-agent").unwrap()),
            }],
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();
    let before = journal_lines(&run).len();

    let r = call(
        &mut s,
        "run_replication",
        &json!({ "goal_id": "ui.map.open", "strategy": "rival_elimination" }),
    );
    assert!(is_error(&r));
    assert!(text(&r).contains("protected_code"), "{r}");
    let lines = journal_lines(&run);
    let new: Vec<(Option<String>, Status)> = lines[before..]
        .iter()
        .map(|e| (e.tool.clone(), e.status))
        .collect();
    assert_eq!(
        new,
        vec![
            (Some("run_replication".into()), Status::Started),
            (Some("run_replication".into()), Status::Refused),
        ]
    );
    assert_eq!(lines[before + 1].goal.as_deref(), Some("ui.map.open"));
    assert!(!project.join(APPROVALS_DIR).join(REPLICATIONS_FILE).exists());
}

/// Gives `goal` a lead at `rva` (and `fn_rva`), as an earlier session or the owner could
/// have left it in `goals.json`.
fn seed_candidate(root: &Path, goal: &str, kind: TargetKind, rva: u32, fn_rva: Option<u32>) {
    let project = root.join("project");
    let exe = fs::read(root.join("game").join(EXE)).unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog
        .propose_lead(
            goal,
            GoalCandidate {
                kind,
                rva: Some(rva),
                fn_rva,
                signatures: Vec::new(),
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.".into(),
                ),
            },
            vec![EvidenceItem {
                id: "ev-seed".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "Seen where the goal says it is".into(),
                source_ref: format!("fn:0x{:08X}", fn_rva.unwrap_or(rva)),
                build: file_sha256(&exe),
                project_revision: None,
                target_value: Some(rva),
                stale: false,
                attested_by: Some(Attestation::agent("test-agent").unwrap()),
            }],
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();
}

/// Adds the field goal `player.money`, as the RPG starter pack has.
fn add_field_goal(root: &Path) {
    let project = root.join("project");
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog
        .add_custom_goal(
            Some("player.money"),
            "Money",
            "The player's money field",
            None,
            Some(TargetKind::FieldOffset),
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();
}

fn refused_by_fence(r: &Value) -> bool {
    is_error(r) && text(r).contains("fence refused") && text(r).contains("protected_code")
}

#[test]
fn the_model_cannot_turn_an_rva_into_a_field_offset() {
    let (_tmp, root, fx, run, mut s) = session("[settings]\nredact = false\n");
    add_field_goal(&root);
    let packed = format!("0x{:X}", fx.packed_rva + 0x40);
    let map = format!("0x{:X}", fx.fn_map_open);
    let calls = [
        (
            "function_inspect",
            json!({ "rva": packed, "kind": "field" }),
        ),
        (
            "function_inspect",
            json!({ "rva": packed, "kind": "field_offset" }),
        ),
        (
            "function_inspect",
            json!({ "rva": packed, "goal_id": "player.money" }),
        ),
        (
            "decompile_target",
            json!({ "rva": packed, "kind": "field" }),
        ),
        (
            "decompile_target",
            json!({ "rva": packed, "goal_id": "player.money" }),
        ),
        (
            "struct_slice",
            json!({ "function_rva": packed, "goal_id": "player.money", "kind": "field" }),
        ),
        (
            "request_approval",
            json!({
                "goal_id": "player.money", "summary": "The money field, ready for the owner.",
                "rival_options": [{ "rva": packed, "label": "rival", "summary": "a rival" }]
            }),
        ),
        // Only the goal's stored kind makes `rva` an offset: this goal is a function.
        (
            "propose_candidate",
            json!({
                "goal_id": "ui.map.open", "kind": "field_offset", "rva": packed,
                "counterevidence": "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.",
                "evidence": [{ "kind": "static_anchor", "summary": "here", "source_ref": format!("fn:{packed}") }]
            }),
        ),
    ];
    for (tool, args) in &calls {
        let r = call(&mut s, tool, args);
        assert!(refused_by_fence(&r), "{tool} {args}: {r}");
    }

    // A field goal's own offset is not an RVA when the model proposes it, but its writer
    // function is.
    let offset = json!({
        "goal_id": "player.money", "rva": packed, "fn_rva": map,
        "counterevidence": "Checked the duplicate functions at 0x1280 and 0x12C0; neither writes the field.",
        "evidence": [{ "kind": "static_anchor", "summary": "here", "source_ref": format!("fn:{map}") }]
    });
    let r = call(&mut s, "propose_candidate", &offset);
    assert!(!is_error(&r), "{r}");
    let mut writer_packed = offset.clone();
    writer_packed["fn_rva"] = json!(packed);
    writer_packed["rva"] = json!("0x40");
    assert!(refused_by_fence(&call(
        &mut s,
        "propose_candidate",
        &writer_packed
    )));
    // Tools that name the field goal are fenced by its writer function, not by its offset.
    let r = call(
        &mut s,
        "function_inspect",
        &json!({ "rva": map, "goal_id": "player.money" }),
    );
    assert!(!is_error(&r), "{r}");

    let refused = journal_lines(&run)
        .iter()
        .filter(|e| e.status == Status::Refused)
        .count();
    assert_eq!(refused, calls.len() + 1);
    assert!(!root
        .join("project")
        .join(APPROVALS_DIR)
        .join(REQUESTS_FILE)
        .exists());
}

#[test]
fn rivals_are_fenced_wherever_the_tool_reads_them() {
    let (_tmp, root, fx, _run, mut s) = session("[settings]\nredact = false\n");
    seed_leads(&root, &fx, &["ui.map.open"], false);
    let project = root.join("project");
    let replications = || {
        fs::read_to_string(project.join(APPROVALS_DIR).join(REPLICATIONS_FILE))
            .unwrap_or_default()
            .lines()
            .count()
    };
    let before = replications();
    let packed = fx.packed_rva + 0x40;
    for rivals in [
        json!([format!("0x{packed:X}")]),
        json!([packed]),
        json!([{ "rva": format!("0x{packed:X}") }]),
    ] {
        let args =
            json!({ "goal_id": "ui.map.open", "strategy": "rival_elimination", "rivals": rivals });
        let r = call(&mut s, "run_replication", &args);
        assert!(refused_by_fence(&r), "{args}: {r}");
    }
    assert_eq!(replications(), before);

    // The tool itself takes rivals only as objects, outside a run too.
    let mut plain = GoalsServer::open({
        let mut cfg = GoalsConfig::offline(project.clone());
        cfg.exe_path = Some(root.join("game").join(EXE));
        cfg
    })
    .unwrap();
    let helper = format!("0x{:X}", fx.fn_map_open + 0x60);
    let r = call(
        &mut plain,
        "run_replication",
        &json!({ "goal_id": "ui.map.open", "strategy": "rival_elimination", "rivals": [helper] }),
    );
    assert!(is_error(&r), "{r}");
    assert!(text(&r).contains("objects"), "{r}");
    assert_eq!(replications(), before);
}

#[test]
fn tools_that_read_code_at_a_goal_are_fenced_by_its_stored_addresses() {
    let (_tmp, root, fx, _run, mut s) = session("[settings]\nredact = false\n");
    add_field_goal(&root);
    let packed = fx.packed_rva + 0x40;
    let map = format!("0x{:X}", fx.fn_map_open);
    // A function lead inside the packed section, and a field whose writer lies there.
    seed_candidate(&root, "ui.map.open", TargetKind::Function, packed, None);
    seed_candidate(
        &root,
        "player.money",
        TargetKind::FieldOffset,
        0x40,
        Some(packed),
    );
    let evidence =
        json!([{ "kind": "static_anchor", "summary": "here", "source_ref": format!("fn:{map}") }]);
    for goal in ["ui.map.open", "player.money"] {
        for (tool, args) in [
            ("decompile_target", json!({ "rva": map, "goal_id": goal })),
            ("function_inspect", json!({ "rva": map, "goal_id": goal })),
            (
                "struct_slice",
                json!({ "function_rva": map, "goal_id": goal }),
            ),
            ("verify_candidates", json!({ "goal_id": goal })),
            (
                "run_replication",
                json!({ "goal_id": goal, "strategy": "orthogonal_signature" }),
            ),
            (
                "propose_candidate",
                json!({
                    "goal_id": goal, "rva": map,
                    "counterevidence": "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.",
                    "evidence": evidence
                }),
            ),
            ("approve_goal", approve_args(goal)),
        ] {
            let r = call(&mut s, tool, &args);
            assert!(refused_by_fence(&r), "{tool} {goal}: {r}");
        }
        // Reading a goal's status stays allowed.
        for (tool, args) in [
            ("goals_list", json!({})),
            ("goal_brief", json!({ "goal_id": goal })),
            ("judge_goal", json!({ "goal_id": goal })),
            ("autopilot_status", json!({})),
        ] {
            let r = call(&mut s, tool, &args);
            assert!(!is_error(&r), "{tool} {goal}: {r}");
        }
    }
    // Verifying every goal at once touches the packed lead too.
    assert!(refused_by_fence(&call(
        &mut s,
        "verify_candidates",
        &json!({})
    )));

    // The addresses come from goals.json as it is now, not as the server opened it.
    seed_candidate(
        &root,
        "core.frame_tick",
        TargetKind::Function,
        fx.fn_map_open,
        None,
    );
    let r = call(
        &mut s,
        "function_inspect",
        &json!({ "rva": map, "goal_id": "core.frame_tick" }),
    );
    assert!(!is_error(&r), "{r}");
    let (mut catalog, _) = open_or_init_project(&root.join("project")).unwrap();
    catalog
        .get_mut("core.frame_tick")
        .unwrap()
        .candidate
        .as_mut()
        .unwrap()
        .rva = Some(packed);
    save_to_project(&root.join("project"), &catalog).unwrap();
    assert!(refused_by_fence(&call(
        &mut s,
        "function_inspect",
        &json!({ "rva": map, "goal_id": "core.frame_tick" }),
    )));
}

#[test]
fn pause_and_stop_flags_end_the_session() {
    let (_tmp, _root, _fx, run, mut s) = session("");
    run.dir().set_flag(Flag::Pause, "test").unwrap();
    let r = call(&mut s, "goals_list", &json!({}));
    assert!(is_error(&r));
    assert!(text(&r).contains("the run is paused"), "{r}");
    assert!(text(&r).contains("End your session"), "{r}");
    // Status still answers, and says why.
    let st = call(&mut s, "autopilot_status", &json!({}));
    assert!(!is_error(&st), "{st}");
    assert_eq!(st["structuredContent"]["halt"]["rule"], "pause");
    assert_eq!(st["structuredContent"]["run_id"], "r1");
    assert_eq!(st["structuredContent"]["cap_usd"], 0.0);

    run.dir().clear_flag(Flag::Pause).unwrap();
    let r = call(&mut s, "goals_list", &json!({}));
    assert!(!is_error(&r), "{r}");

    run.dir().set_flag(Flag::Stop, "test").unwrap();
    let r = call(&mut s, "goal_brief", &json!({ "goal_id": "ui.map.open" }));
    assert!(text(&r).contains("the run is stopped"), "{r}");
    assert!(text(&r).contains("will not resume"), "{r}");

    let refused = journal_lines(&run)
        .iter()
        .filter(|e| e.status == Status::Refused)
        .count();
    assert_eq!(refused, 2);
}

#[test]
fn five_failed_calls_in_a_row_stop_the_session() {
    let (_tmp, _root, fx, _run, mut s) = session("");
    let bad = json!({
        "goal_id": "ui.map.open", "kind": "function", "rva": format!("0x{:X}", fx.fn_map_open),
        "counterevidence": "no rival candidate found",
        "evidence": [{ "kind": "static_anchor", "summary": "s", "source_ref": "fn:0" }]
    });
    for _ in 0..5 {
        let r = call(&mut s, "propose_candidate", &bad);
        assert!(is_error(&r));
        assert!(!text(&r).contains("the run is"), "{r}");
    }
    let r = call(&mut s, "goals_list", &json!({}));
    assert!(text(&r).contains("5 steps in a row failed"), "{r}");
}

#[test]
fn hold_goal_takes_the_cli_path_and_is_journaled() {
    let (_tmp, root, _fx, run, mut s) = session("");
    let r = call(
        &mut s,
        "hold_goal",
        &json!({ "goal_id": "core.frame_tick", "reason": "Ambiguous: two identical function bodies." }),
    );
    assert!(!is_error(&r), "{r}");
    assert_eq!(r["structuredContent"]["status"], "held");
    let catalog = load_from_project(&root.join("project")).unwrap().unwrap();
    let goal = catalog.get("core.frame_tick").unwrap();
    assert_eq!(goal.status, GoalStatus::Held);
    assert_eq!(
        goal.hold_reason.as_deref(),
        Some("Ambiguous: two identical function bodies.")
    );
    let last = journal_lines(&run).pop().unwrap();
    assert_eq!(last.tool.as_deref(), Some("hold_goal"));
    assert_eq!(last.goal.as_deref(), Some("core.frame_tick"));
    assert_eq!(last.stage, "S8");
    assert_eq!(last.status, Status::Done);

    for bad in [
        json!({ "goal_id": "core.frame_tick" }),
        json!({ "goal_id": "core.frame_tick", "reason": "   " }),
        json!({ "goal_id": "no.such.goal", "reason": "x" }),
    ] {
        let r = call(&mut s, "hold_goal", &bad);
        assert!(is_error(&r), "{bad}");
    }
}

#[test]
fn hold_goal_cannot_undo_the_owners_approval() {
    let (_tmp, root, fx, _run, mut s) = session("");
    seed_leads(&root, &fx, &["core.frame_tick"], true);
    let project = root.join("project");
    let exe = fs::read(root.join("game").join(EXE)).unwrap();
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog
        .approve_goal(
            "core.frame_tick",
            "Checked in game by the owner.",
            false,
            &img,
            &file_sha256(&exe),
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();

    let r = call(
        &mut s,
        "hold_goal",
        &json!({ "goal_id": "core.frame_tick", "reason": "I am not sure about this one." }),
    );
    assert!(is_error(&r), "{r}");
    assert!(
        text(&r).contains("not this run's own model approval"),
        "{}",
        text(&r)
    );
    let catalog = load_from_project(&project).unwrap().unwrap();
    let goal = catalog.get("core.frame_tick").unwrap();
    assert_eq!(goal.status, GoalStatus::Approved);
    assert!(goal.approval.is_some());
}

#[test]
fn the_command_line_carries_the_run_folder() {
    let (_tmp, root, _fx, run, _s) = session("");
    let bin = env!("CARGO_BIN_EXE_sledgehammer-mcp");
    let project = root.join("project");
    let out = Command::new(bin)
        .args(["--goals-project", project.to_str().unwrap()])
        .args(["--autopilot", run.dir().path().to_str().unwrap()])
        .args(["--client-config", "claude"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let config: Value = serde_json::from_slice(&out.stdout).unwrap();
    let args = config["mcpServers"]["sledgehammer_goals"]["args"]
        .as_array()
        .unwrap();
    let at = args.iter().position(|a| a == "--autopilot").unwrap();
    assert_eq!(args[at + 1], run.dir().path().to_str().unwrap());

    let out = Command::new(bin)
        .args(["--goals-project", project.to_str().unwrap()])
        .args(["--autopilot", root.join("nowhere").to_str().unwrap()])
        .arg("--describe")
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn one_server_serves_a_run_and_none_serves_a_run_that_is_over() {
    let (_tmp, root, _fx, run, s) = session("");
    let bin = env!("CARGO_BIN_EXE_sledgehammer-mcp");
    let project = root.join("project");
    // The server binary with no input: it serves nothing and ends, or refuses to start.
    let serve = || {
        Command::new(bin)
            .args(["--goals-project", project.to_str().unwrap()])
            .args(["--autopilot", run.dir().path().to_str().unwrap()])
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    const HELD: &str = "another sledgehammer-mcp server holds run";

    // While `s` serves the run, a second server refuses to start, in another process or
    // in this one.
    let second = serve();
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains(HELD), "{stderr}");
    let mut cfg = GoalsConfig::offline(project.clone());
    cfg.autopilot = Some(run.dir().path().to_path_buf());
    let mut other = GoalsServer::open(cfg).unwrap();
    assert!(other.lock_autopilot_run().unwrap_err().contains(HELD));
    drop(other);

    // The lock goes with the server that held it.
    drop(s);
    let third = serve();
    assert!(
        third.status.success(),
        "{}",
        String::from_utf8_lossy(&third.stderr)
    );

    // Once `state.json` says the run is over, a server still running refuses every call.
    let mut s = server(&root, run.dir().path());
    assert!(!is_error(&call(&mut s, "goals_list", &json!({}))));
    run.finish().unwrap();
    for (name, args) in [
        ("goals_list", json!({})),
        (
            "hold_goal",
            json!({ "goal_id": "ui.map.open", "reason": "late session" }),
        ),
    ] {
        let r = call(&mut s, name, &args);
        assert!(is_error(&r), "{name}: {r}");
        assert!(
            text(&r).contains("the run is over (finished)"),
            "{}",
            text(&r)
        );
    }
    let (catalog, _) = open_or_init_project(&project).unwrap();
    assert_ne!(catalog.get("ui.map.open").unwrap().status, GoalStatus::Held);
}

const MODEL_LABEL: &str = "model:claude-opus-5-5";

/// Verified leads on `goals` at the map function, as tool code would leave them: with a
/// held-out trace (a tool-checked semantic road) when `semantic`, else with a claimed
/// anchor and two tool-checked structural replications.
fn seed_leads(root: &Path, fx: &Fixture, goals: &[&str], semantic: bool) {
    let project = root.join("project");
    let exe = fs::read(root.join("game").join(EXE)).unwrap();
    let build = file_sha256(&exe);
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let rva = fx.fn_map_open;
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, rva, None, &[], &[])
            .unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    for id in goals {
        let (kind, by) = if semantic {
            (
                EvidenceKind::LiveDifferential,
                Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, "1.0.0").unwrap(),
            )
        } else {
            (
                EvidenceKind::StaticAnchor,
                Attestation::agent("test-agent").unwrap(),
            )
        };
        catalog
            .propose_lead(
                id,
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(rva),
                    fn_rva: None,
                    signatures: signatures.clone(),
                    contract: None,
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: None,
                    verification_errors: Vec::new(),
                    counterevidence: Some(
                        "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.".into(),
                    ),
                },
                vec![EvidenceItem {
                    id: if semantic { format!("trace-heldout:{id}:0x{rva:X}") } else { "ev-seed".into() },
                    kind,
                    stance: EvidenceStance::Supporting,
                    summary: "Seen where the goal says it is".into(),
                    source_ref: format!("fn:0x{rva:08X}"),
                    build: build.clone(),
                    project_revision: None,
                    target_value: Some(rva),
                    stale: false,
                    attested_by: Some(by),
                }],
            )
            .unwrap();
        assert!(catalog.verify_goal(id, &img, &build).unwrap().ok, "{id}");
    }
    save_to_project(&project, &catalog).unwrap();
    if semantic {
        return;
    }
    for id in goals {
        for (strategy, tool) in [
            (ReplicationStrategy::RivalElimination, "fixture-rival-check"),
            (ReplicationStrategy::StructSlice, "fixture-struct-slice"),
        ] {
            record_replication_attempt(
                &project,
                NewReplicationAttempt {
                    goal_id: (*id).to_owned(),
                    strategy,
                    hypothesis: "If this opens the map, the duplicates never touch its string."
                        .into(),
                    command: "goals inspect --rva 0x1100".into(),
                    outcome: ReplicationOutcome::Confirmed,
                    summary: "Confirmed the string reference and excluded both duplicates.".into(),
                    evidence_refs: vec![format!("fn:0x{rva:08X}")],
                    suggested_human_test: None,
                    attested_by: Attestation::tool(tool, "1.0.0").unwrap(),
                },
            )
            .unwrap();
        }
    }
}

fn approve_args(goal: &str) -> Value {
    json!({
        "goal_id": goal,
        "beliefs": ["It opens the world map dialog when the player asks for it."],
        "rivals_ruled_out": ["The two duplicate functions never reference the dialog string."],
        "reason": "The held-out trace, the string reference and the signatures agree on one function."
    })
}

fn approve(s: &mut GoalsServer, goal: &str) -> Value {
    call(s, "approve_goal", &approve_args(goal))
}

fn goal_status(root: &Path, goal: &str) -> GoalStatus {
    let catalog = load_from_project(&root.join("project")).unwrap().unwrap();
    catalog.get(goal).unwrap().status
}

fn file_lines(root: &Path, file: &str) -> Vec<Value> {
    fs::read_to_string(root.join("project").join(APPROVALS_DIR).join(file))
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The owner's batch: Desktop's Approve All Clear.
fn owner_batch(root: &Path) -> usize {
    let exe = fs::read(root.join("game").join(EXE)).unwrap();
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let (report, _) = batch_approve_clear(
        &root.join("project"),
        None,
        "Owner batch",
        &img,
        &file_sha256(&exe),
        "desktop",
    )
    .unwrap();
    report.approved.len()
}

#[test]
fn approve_goal_keeps_the_evidence_and_refuses_what_it_may_not_approve() {
    let (_tmp, root, fx, run, mut s) = session("");
    seed_leads(&root, &fx, &["core.frame_tick", "core.asset_loader"], true);
    seed_leads(&root, &fx, &["ui.map.open"], false);
    let project = root.join("project");

    // A clear goal. The game has no clean runs yet, so the contract-tier approval waits
    // for the owner's batch, with the tool-checked roads the server found.
    let r = approve(&mut s, "core.frame_tick");
    assert!(!is_error(&r), "{r}");
    let v = &r["structuredContent"];
    assert_eq!(v["status"], "waiting_for_owner");
    assert_eq!(v["decided_by"], MODEL_LABEL);
    assert_eq!(v["tier"], "contract");
    assert_eq!(v["judge_tier"], "high_confidence_ready");
    assert_eq!(v["semantic_road_checked"], true);
    assert_eq!(v["flags"], json!([]));
    assert_eq!(v["clean_runs"], 0);
    assert!(
        v["wait_reason"].as_str().unwrap().contains("it has 0"),
        "{v}"
    );
    let roads = v["roads"].as_array().unwrap();
    assert!(roads
        .iter()
        .any(|road| road["road"] == "evidence:live_differential"
            && road["class"] == "semantic_observed"
            && road["attested_by"] == "tool:goals-trace-confirm-reviewed@1.0.0"));
    assert!(roads
        .iter()
        .all(|road| road["attested_by"].as_str().unwrap().starts_with("tool:")));
    assert_eq!(goal_status(&root, "core.frame_tick"), GoalStatus::Lead);

    // The request waits in the owner's queue, marked as the model's, with the evidence.
    let queue = load_approval_queue(&project).unwrap();
    assert_eq!(queue.pending_clear.len(), 1);
    let request = &queue.pending_clear[0];
    assert_eq!(request.requested_by, MODEL_LABEL);
    let approval = request.model_approval.as_ref().unwrap();
    assert_eq!(approval.run_id, "r1");
    assert_eq!(approval.beliefs.len(), 1);
    assert_eq!(approval.rivals_ruled_out.len(), 1);
    assert!(approval.waits_for_owner);
    // The trust ledger has its line, and the journal the call.
    let ledger = trust::read(&trust::default_ledger(&project)).unwrap();
    assert_eq!(ledger.len(), 1);
    assert_eq!(ledger[0].by.to_string(), MODEL_LABEL);
    assert_eq!(ledger[0].run_id.as_deref(), Some("r1"));
    assert_eq!(ledger[0].game, read_run_policy(run.dir()).unwrap().game);
    let last = journal_lines(&run).pop().unwrap();
    assert_eq!(last.tool.as_deref(), Some("approve_goal"));
    assert_eq!(last.goal.as_deref(), Some("core.frame_tick"));
    assert_eq!(last.stage, "S8");
    assert_eq!(last.status, Status::Done);
    // The queue's other readers keep working.
    let r = call(&mut s, "check_approvals", &json!({}));
    assert!(!is_error(&r), "{r}");
    let st = call(&mut s, "autopilot_status", &json!({}));
    assert_eq!(st["structuredContent"]["approvals"]["clean_runs"], 0);
    assert_eq!(
        st["structuredContent"]["approvals"]["contract_waits_for_owner"],
        true
    );

    // Without a tool-checked semantic road the approval is flagged.
    let r = approve(&mut s, "ui.map.open");
    assert!(!is_error(&r), "{r}");
    assert_eq!(
        r["structuredContent"]["flags"],
        json!([
            "no_tool_checked_semantic_road",
            "judge_below_high_confidence_ready"
        ])
    );
    assert_eq!(r["structuredContent"]["semantic_road_checked"], false);

    // Refusals, each journaled as a failed call; nothing more is written.
    let requests = file_lines(&root, REQUESTS_FILE).len();
    let refusals = [
        (
            approve_args("core.frame_tick"),
            "already waits for the owner",
        ),
        (
            {
                let mut a = approve_args("core.asset_loader");
                a["tier"] = json!("breadth");
                a
            },
            "never as",
        ),
        (
            {
                let mut a = approve_args("core.asset_loader");
                a["attested_by"] = json!("tool:goals-verify@1.0.0");
                a
            },
            "unknown argument 'attested_by'",
        ),
        (
            {
                let mut a = approve_args("core.asset_loader");
                a["beliefs"] = json!([]);
                a
            },
            "beliefs needs 1 to 8 entries",
        ),
    ];
    for (args, want) in refusals {
        let r = call(&mut s, "approve_goal", &args);
        assert!(is_error(&r), "{args}");
        assert!(text(&r).contains(want), "{want}: {r}");
        assert_eq!(journal_lines(&run).pop().unwrap().status, Status::Failed);
    }
    // A held goal.
    let r = call(
        &mut s,
        "hold_goal",
        &json!({ "goal_id": "core.asset_loader", "reason": "The owner wants a live check first." }),
    );
    assert!(!is_error(&r), "{r}");
    let r = approve(&mut s, "core.asset_loader");
    assert!(text(&r).contains("Held"), "{r}");
    assert_eq!(file_lines(&root, REQUESTS_FILE).len(), requests);
    assert_eq!(
        trust::read(&trust::default_ledger(&project)).unwrap().len(),
        2
    );
}

#[test]
fn a_proposal_cannot_erase_a_tool_checked_contradiction() {
    let (_tmp, root, fx, _run, mut s) = session("");
    seed_leads(&root, &fx, &["core.frame_tick"], true);
    let project = root.join("project");
    let exe = fs::read(root.join("game").join(EXE)).unwrap();
    let source_ref = format!("fn:0x{:08X}", fx.fn_map_open);
    // A held-out trace rejected the candidate: tool code wrote the contradiction.
    let rejected = format!("trace-rejected:core.frame_tick:0x{:X}", fx.fn_map_open);
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog
        .record_live_observation(
            "core.frame_tick",
            None,
            EvidenceItem {
                id: rejected.clone(),
                kind: EvidenceKind::LiveDifferential,
                stance: EvidenceStance::Contradictory,
                summary: "Held-out differential trace REJECTED the candidate against its rival."
                    .into(),
                source_ref: source_ref.clone(),
                build: file_sha256(&exe),
                project_revision: None,
                target_value: Some(fx.fn_map_open),
                stale: false,
                attested_by: Some(Attestation::tool(tool_names::TRACE_CONFIRM, "1.0.0").unwrap()),
            },
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();
    let r = approve(&mut s, "core.frame_tick");
    assert!(text(&r).contains("active contradictory evidence"), "{r}");

    // The model's own supporting item under the contradiction's ID is refused...
    let r = call(
        &mut s,
        "propose_candidate",
        &json!({
            "goal_id": "core.frame_tick", "kind": "function", "rva": format!("0x{:X}", fx.fn_map_open),
            "counterevidence": "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.",
            "evidence": [{
                "id": rejected, "kind": "static_anchor",
                "summary": "The held-out trace was noisy; the candidate is the right function.",
                "source_ref": source_ref,
            }]
        }),
    );
    assert!(is_error(&r), "{r}");
    assert!(text(&r).contains("already on goal"), "{r}");
    let catalog = load_from_project(&project).unwrap().unwrap();
    let goal = catalog.get("core.frame_tick").unwrap();
    let kept = goal.evidence.iter().find(|e| e.id == rejected).unwrap();
    assert_eq!(kept.stance, EvidenceStance::Contradictory);
    assert_eq!(
        kept.attested_by.as_ref().unwrap().name(),
        tool_names::TRACE_CONFIRM
    );
    // ...so the contradiction still stands and the approval stays refused.
    let r = approve(&mut s, "core.frame_tick");
    assert!(text(&r).contains("active contradictory evidence"), "{r}");
    assert!(file_lines(&root, REQUESTS_FILE).is_empty());

    // A new ID adds the model's claim beside the contradiction, which still blocks.
    let r = call(
        &mut s,
        "propose_candidate",
        &json!({
            "goal_id": "core.frame_tick", "kind": "function", "rva": format!("0x{:X}", fx.fn_map_open),
            "counterevidence": "Checked the duplicate functions at 0x1280 and 0x12C0; neither references the dialog string.",
            "evidence": [{
                "id": "ev-model-claim", "kind": "static_anchor",
                "summary": "The held-out trace was noisy; the candidate is the right function.",
                "source_ref": format!("fn:0x{:08X}", fx.fn_map_open),
            }]
        }),
    );
    assert!(!is_error(&r), "{r}");
    let r = approve(&mut s, "core.frame_tick");
    assert!(text(&r).contains("active contradictory evidence"), "{r}");
}

#[test]
fn approve_goal_follows_the_missions_stricter_policy() {
    let (_tmp, root, fx, run, mut s) = session("[policy]\nmodel_may_approve = [\"breadth\"]\n");
    seed_leads(&root, &fx, &["core.frame_tick"], true);
    let policy = read_run_policy(run.dir()).unwrap();
    assert_eq!(policy.stricter, vec!["model_may_approve".to_owned()]);
    let r = approve(&mut s, "core.frame_tick");
    assert!(is_error(&r));
    assert!(
        text(&r).contains("does not let the model approve contract"),
        "{r}"
    );
    let st = call(&mut s, "autopilot_status", &json!({}));
    assert_eq!(
        st["structuredContent"]["approvals"]["model_may_approve"],
        json!(["breadth"])
    );
    assert!(file_lines(&root, REQUESTS_FILE).is_empty());
    assert!(trust::read(&trust::default_ledger(&root.join("project")))
        .unwrap()
        .is_empty());
}

#[test]
fn contract_approvals_wait_for_three_clean_runs_then_ship_until_the_owner_reverts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fx = build_world(&root, "");
    let goals = [
        "core.frame_tick",
        "core.asset_loader",
        "core.save_load",
        "core.pause_menu",
        "ui.map.open",
    ];
    seed_leads(&root, &fx, &goals, true);
    let project = root.join("project");
    let ledger = trust::default_ledger(&project);
    let mut game = String::new();
    let count = |game: &str| trust::clean_runs(&ledger, game).unwrap().clean_runs;

    // Runs 1 to 3: the approval waits, and the owner's batch confirms it after the run.
    for (i, goal) in goals[..3].iter().enumerate() {
        let run = ready_run(&root, &format!("r{}", i + 1));
        game = read_run_policy(run.dir()).unwrap().game;
        let mut s = server(&root, run.dir().path());
        let r = approve(&mut s, goal);
        assert_eq!(r["structuredContent"]["status"], "waiting_for_owner", "{r}");
        assert_eq!(r["structuredContent"]["clean_runs"], i);
        drop(s);
        assert_eq!(run.finish().unwrap(), RunEnd::Finished);
        assert_eq!(
            count(&game),
            u32::try_from(i).unwrap(),
            "open until the batch"
        );
        assert_eq!(owner_batch(&root), 1);
        assert_eq!(count(&game), u32::try_from(i + 1).unwrap());
        assert_eq!(goal_status(&root, goal), GoalStatus::Approved);
    }

    // Run 4: the game has three clean runs, so the approval ships as the owner's would.
    let run = ready_run(&root, "r4");
    let mut s = server(&root, run.dir().path());
    let r = approve(&mut s, goals[3]);
    assert!(!is_error(&r), "{r}");
    assert_eq!(r["structuredContent"]["status"], "approved");
    assert_eq!(r["structuredContent"]["waits_for_owner"], false);
    assert_eq!(goal_status(&root, goals[3]), GoalStatus::Approved);
    let decision = file_lines(&root, DECISIONS_FILE).pop().unwrap();
    assert_eq!(decision["decided_by"], MODEL_LABEL);
    assert_eq!(decision["goal_id"], goals[3]);
    let catalog = load_from_project(&project).unwrap().unwrap();
    assert!(catalog
        .get(goals[3])
        .unwrap()
        .approval
        .as_ref()
        .unwrap()
        .reason
        .starts_with("Approved by model:claude-opus-5-5 (Autopilot run r4): "));
    drop(s);
    run.finish().unwrap();
    assert_eq!(count(&game), 4);

    // The owner reverts it: the goal is held and the count starts again from zero.
    let args: Vec<String> = [
        "revert",
        "--goal",
        goals[3],
        "--reason",
        "The owner's live check opened the wrong menu.",
        "--by",
        "owner",
        "--mission",
        root.join("autopilot.toml").to_str().unwrap(),
    ]
    .iter()
    .map(|a| (*a).to_owned())
    .collect();
    assert_eq!(sledgehammer_autopilot::cli::run(&args), Ok(0));
    assert_eq!(goal_status(&root, goals[3]), GoalStatus::Held);
    assert_eq!(count(&game), 0);

    // Run 5's approval waits for the owner again.
    std::thread::sleep(Duration::from_millis(5));
    let run = ready_run(&root, "r5");
    let mut s = server(&root, run.dir().path());
    let r = approve(&mut s, goals[4]);
    assert_eq!(r["structuredContent"]["status"], "waiting_for_owner", "{r}");
    assert_eq!(r["structuredContent"]["clean_runs"], 0);
}

/// A tool-checked signature replication on `goal`: the road kind `orthogonal_signature`,
/// which the road calibration measures.
fn add_signature_replication(root: &Path, goal: &str, rva: u32) {
    record_replication_attempt(
        &root.join("project"),
        NewReplicationAttempt {
            goal_id: goal.to_owned(),
            strategy: ReplicationStrategy::OrthogonalSignature,
            hypothesis: "If the address is right, two signature families find it alone.".into(),
            command: "goals auto-sig".into(),
            outcome: ReplicationOutcome::Confirmed,
            summary: "Two signature families resolved to the same function.".into(),
            evidence_refs: vec![format!("fn:0x{rva:08X}")],
            suggested_human_test: None,
            attested_by: Attestation::tool("fixture-signatures", "1.0.0").unwrap(),
        },
    )
    .unwrap();
}

#[test]
fn an_approval_shows_each_roads_rate_and_flags_a_kind_above_the_ceiling() {
    // Measured on the generated fixtures: orthogonal_signature is under the default
    // ceiling of 1,000 per million, so nothing is flagged for it.
    let (_tmp, root, fx, _run, mut s) = session("");
    seed_leads(&root, &fx, &["ui.map.open"], false);
    add_signature_replication(&root, "ui.map.open", fx.fn_map_open);
    let r = approve(&mut s, "ui.map.open");
    assert!(!is_error(&r), "{r}");
    let v = &r["structuredContent"];
    let rate = v["road_error_ppm"]["orthogonal_signature"]
        .as_u64()
        .unwrap();
    assert!((1..=1_000).contains(&rate), "{v}");
    let road = v["roads"]
        .as_array()
        .unwrap()
        .iter()
        .find(|road| road["road"] == "replication:orthogonal_signature")
        .unwrap();
    assert_eq!(road["error_ppm"].as_u64(), Some(rate));
    assert_eq!(
        v["flags"],
        json!([
            "no_tool_checked_semantic_road",
            "judge_below_high_confidence_ready"
        ])
    );
    // The record the owner reads keeps the same rate.
    let queue = load_approval_queue(&root.join("project")).unwrap();
    let approval = queue.pending_needs_decision[0]
        .model_approval
        .as_ref()
        .unwrap();
    assert_eq!(approval.road_error_ppm["orthogonal_signature"] as u64, rate);

    // A mission that makes the ceiling stricter than the measured bound flags the kind.
    let (_tmp, root, fx, _run, mut s) = session("[policy]\nmax_road_error_ppm = 100\n");
    seed_leads(&root, &fx, &["ui.map.open"], false);
    add_signature_replication(&root, "ui.map.open", fx.fn_map_open);
    let r = approve(&mut s, "ui.map.open");
    assert!(!is_error(&r), "{r}");
    let flags = r["structuredContent"]["flags"].as_array().unwrap().clone();
    assert!(
        flags.contains(&json!("road_error_above_ceiling:orthogonal_signature")),
        "{flags:?}"
    );
    assert!(flags.contains(&json!("no_tool_checked_semantic_road")));
    // Kinds without trials are never flagged: only the measured kinds can be.
    assert!(flags
        .iter()
        .filter_map(|f| f.as_str()?.strip_prefix("road_error_above_ceiling:"))
        .all(|kind| kind.starts_with("orthogonal_signature")));
}

#[test]
fn the_owners_local_table_replaces_the_committed_rate_of_its_kind() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let fx = build_world(&root, "");
    // Nine wrong answers in forty trials on the owner's PC: far above the ceiling.
    let local = serde_json::json!({
        "schema": "sledgehammer.road-calibration/1",
        "about": "my own results",
        "roads": [{
            "kind": "orthogonal_signature",
            "source": "local",
            "source_name": "my-pc-trial",
            "trials": 40,
            "wrong": 9,
            "error_ppm": sledgehammer_autopilot::roads::bound_ppm(9, 40)
        }]
    });
    fs::write(root.join("local-roads.json"), local.to_string()).unwrap();
    write_mission_with(&root, "road_calibration = \"local-roads.json\"", "");
    let run = ready_run(&root, "r1");
    let mut s = server(&root, run.dir().path());
    seed_leads(&root, &fx, &["ui.map.open"], false);
    add_signature_replication(&root, "ui.map.open", fx.fn_map_open);
    let r = approve(&mut s, "ui.map.open");
    assert!(!is_error(&r), "{r}");
    let v = &r["structuredContent"];
    assert_eq!(
        v["road_error_ppm"]["orthogonal_signature"].as_u64(),
        Some(u64::from(sledgehammer_autopilot::roads::bound_ppm(9, 40)))
    );
    assert!(v["flags"]
        .as_array()
        .unwrap()
        .contains(&json!("road_error_above_ceiling:orthogonal_signature")));

    // A local table that does not parse stops the approval: nothing is written.
    fs::write(root.join("local-roads.json"), "{ \"schema\": \"nope\" }").unwrap();
    let requests = file_lines(&root, REQUESTS_FILE).len();
    let run2 = ready_run(&root, "r2");
    let mut s2 = server(&root, run2.dir().path());
    seed_leads(&root, &fx, &["core.frame_tick"], true);
    let r = approve(&mut s2, "core.frame_tick");
    assert!(is_error(&r), "{r}");
    assert!(
        text(&r).contains("road calibration table cannot be read"),
        "{r}"
    );
    assert_eq!(file_lines(&root, REQUESTS_FILE).len(), requests);
}
