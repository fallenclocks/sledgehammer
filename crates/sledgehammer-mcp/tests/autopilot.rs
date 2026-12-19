//! Autopilot mode of the goals server (`--goals-project <dir> --autopilot <run-dir>`):
//! every tool call is journaled, fenced and stoppable, and a run cut after any journal
//! line (cleanly or mid-line) resumes to the same result.
//!
//! The fixture project is generated: a tiny PE with readable functions and one
//! packed-looking code section, indexed by the offline pipeline.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_autopilot::harness::{Run, RunEnd, RunOptions};
use sledgehammer_autopilot::journal::{
    self, hash_value, CrashAt, Outcome, Status, StepKey, Summary, CRASHED, RUN_STAGE,
    TOOL_CALL_STEP,
};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::rundir::{Flag, RunDir};
use sledgehammer_autopilot::stage_for_tool;
use sledgehammer_discover::goals::{
    load_from_project, open_or_init_project, save_to_project, GoalStatus, StarterPackId,
};
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_mcp::goals_server::{GoalsConfig, GoalsServer, OFFLINE_TOOL_NAMES};
use sledgehammer_scan::sig::Signature;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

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
    fs::write(
        root.join("autopilot.toml"),
        format!(
            "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n\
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

fn server(root: &Path, run: &Path) -> GoalsServer {
    let mut cfg = GoalsConfig::offline(root.join("project"));
    cfg.autopilot = Some(run.to_path_buf());
    GoalsServer::open(cfg).unwrap()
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
    for seq in 1..=want.lines {
        for torn in [false, true] {
            let got = drive(&world, &pristine, &fx, Some(CrashAt { seq, torn }));
            assert_eq!(got.summary.resumes, 1, "cut at line {seq} (torn {torn})");
            assert_eq!(got.summary.repairs, u32::from(torn), "cut at line {seq}");
            assert!(
                got.goals == want.goals,
                "goals.json differs after a cut at line {seq} (torn {torn})"
            );
            assert_eq!(
                got.outcome, want.outcome,
                "journal outcome differs after a cut at line {seq} (torn {torn})"
            );
        }
    }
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
    assert_eq!(list, want);
    let init = s
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .unwrap()["result"]
        .clone();
    assert_eq!(init["serverInfo"]["autopilot"]["run_id"], "r1");
    assert_eq!(init["serverInfo"]["autopilot"]["live_allowed"], false);
    // The mission's default redaction is forced on.
    assert_eq!(init["serverInfo"]["redacted"], true);
    assert!(init["instructions"]
        .as_str()
        .unwrap()
        .contains("Autopilot run"));

    // Outside autopilot mode nothing changes.
    let mut plain = GoalsServer::open(GoalsConfig::offline(root.join("project"))).unwrap();
    let r = call(
        &mut plain,
        "hold_goal",
        &json!({"goal_id": "core.frame_tick", "reason": "x"}),
    );
    assert!(is_error(&r));
    assert!(text(&r).contains("unknown or disabled tool"), "{r}");
    let init = plain
        .handle(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
        .unwrap()["result"]
        .clone();
    assert!(init["serverInfo"]["autopilot"].is_null());
    assert_eq!(init["serverInfo"]["redacted"], false);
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
