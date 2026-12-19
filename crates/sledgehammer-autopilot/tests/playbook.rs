//! The deterministic first pass of the `none` backend: it indexes, loads goals and runs
//! the offline tools, and reaches what the same tools reach by hand. Fixtures are
//! generated: an EXE whose answers are known, and a framework folder written here.

mod common;

use std::fs;
use std::path::Path;

use common::{rich_exe, RichExe, World, PACKED_RVA};
use serde_json::{json, Value};
use sledgehammer_autopilot::harness::{resumable_run, Run, RunEnd, RunOptions};
use sledgehammer_autopilot::journal::{self, CrashAt, Status, CRASHED};
use sledgehammer_autopilot::playbook::{
    self, FIRST_PASS_FILE, FIRST_PASS_SCHEMA, INDEX_STEP, LOAD_GOALS_STEP,
};
use sledgehammer_autopilot::recon;
use sledgehammer_autopilot::rundir::{Flag, RunDir};
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{load_from_project, GoalCatalog, GoalStatus};
use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};

fn opts(tools: &Path, id: &str) -> RunOptions {
    let mut o = RunOptions::new(tools.to_path_buf());
    o.min_free_bytes = 0;
    o.run_id = Some(id.to_owned());
    o
}

/// A world whose EXE is the generated one with known answers.
fn rich_world() -> (World, RichExe) {
    let w = World::new("Game.exe");
    let rich = rich_exe();
    fs::write(&w.exe, &rich.bytes).unwrap();
    (w, rich)
}

fn finish(w: &World, id: &str) -> Run {
    let run = Run::create(&w.mission(), &opts(&w.root, id)).unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    run
}

/// What a person or a model does between runs: attach a lead to a goal. The workspace
/// has no EXE, so the lead's signatures stay as given.
fn lead(w: &World, goal: &str, kind: &str, rva: u32, signatures: &Value) {
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(w.project.clone())).unwrap();
    ws.propose_candidate(
        &json!({
            "goal_id": goal,
            "kind": kind,
            "rva": format!("0x{rva:X}"),
            "signatures": signatures,
            "counterevidence": "Checked the neighbouring functions of the fixture; none shares this answer.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "fixture lead",
                "source_ref": format!("fn:0x{rva:08X}"),
            }],
        }),
        &Attestation::agent("test-agent").unwrap(),
    )
    .unwrap();
}

fn string_ref(s: &str) -> Value {
    json!([{ "kind": "string_ref", "string": s }])
}

/// The four leads of the generated EXE, with the answer each has.
fn add_leads(w: &World, rich: &RichExe) {
    lead(
        w,
        "jackpot.script_registry",
        "function",
        rich.fn_script,
        &string_ref("BindScriptFunc_Unique"),
    );
    lead(
        w,
        "jackpot.console_registrar",
        "function",
        rich.fn_console,
        &json!([]),
    );
    lead(
        w,
        "jackpot.reflection_table",
        "data",
        rich.global_rtti,
        &json!([]),
    );
    lead(
        w,
        "core.asset_loader",
        "function",
        rich.fn_asset,
        &string_ref("LoadGameArchive_Unique"),
    );
}

/// A world that has had its first run (index, goals, no leads) and then four leads.
fn world_with_leads() -> (World, RichExe) {
    let (w, rich) = rich_world();
    finish(&w, "r0");
    add_leads(&w, &rich);
    (w, rich)
}

/// `goals.json` with the project revision (which names the folder) replaced, so two
/// worlds in different folders compare.
fn goals_text(w: &World) -> String {
    let manifest: Value =
        serde_json::from_slice(&fs::read(w.project.join("project.json")).unwrap()).unwrap();
    let revision = manifest["revision"].as_str().unwrap();
    fs::read_to_string(w.project.join("goals.json"))
        .unwrap()
        .replace(revision, "REVISION")
}

fn catalog(w: &World) -> GoalCatalog {
    load_from_project(&w.project).unwrap().unwrap()
}

fn steps(run: &Run, step: &str) -> Vec<(Option<String>, Status)> {
    run.summary()
        .unwrap()
        .work()
        .iter()
        .filter(|w| w.key.step == step)
        .map(|w| (w.key.goal.clone(), w.status))
        .collect()
}

fn replications(w: &World) -> String {
    fs::read_to_string(w.project.join("approvals/replications.jsonl")).unwrap_or_default()
}

/// The answer key of the generated EXE, written by hand: goal, kind, RVA.
fn answers(rich: &RichExe) -> Vec<(&'static str, &'static str, u32)> {
    vec![
        ("jackpot.script_registry", "function", rich.fn_script),
        ("jackpot.console_registrar", "function", rich.fn_console),
        ("jackpot.reflection_table", "data", rich.global_rtti),
        ("core.asset_loader", "function", rich.fn_asset),
    ]
}

#[test]
fn a_none_run_indexes_loads_goals_and_leaves_them_pending() {
    let (w, _) = rich_world();
    let run = finish(&w, "r0");
    // Jackpot (3) and the core framework pack (6): the mission's default sources.
    let cat = catalog(&w);
    assert_eq!(cat.goals.len(), 9);
    assert!(cat.goals.iter().all(|g| g.status == GoalStatus::Pending));
    assert_eq!(steps(&run, INDEX_STEP), vec![(None, Status::Done)]);
    assert_eq!(steps(&run, LOAD_GOALS_STEP), vec![(None, Status::Done)]);
    // No candidates, so no tools: only suggestions, and none of them became a lead.
    assert_eq!(steps(&run, "anchors").len(), 9);
    for step in ["auto_sig", "verify", "decompile", "judge"] {
        assert!(steps(&run, step).is_empty(), "{step}");
    }
    let report: Value =
        serde_json::from_slice(&fs::read(run.dir().path().join(FIRST_PASS_FILE)).unwrap()).unwrap();
    assert_eq!(report["schema"], FIRST_PASS_SCHEMA);
    assert_eq!(report["goals"].as_array().unwrap().len(), 9);
    // The project holds an index and goals now, and the run folder sits inside it.
    assert!(w.project.join("project.json").is_file());
    assert!(w.project.join("goals.json").is_file());
}

#[test]
fn the_first_pass_reaches_what_the_tools_reach_by_hand() {
    let (w, rich) = world_with_leads();
    let run = finish(&w, "r1");
    let cat = catalog(&w);

    // The answer key: each lead resolves, on the build, to the address the fixture
    // was built around, by signatures the tools wrote.
    for (goal, kind, rva) in answers(&rich) {
        let g = cat.get(goal).unwrap();
        assert_eq!(g.status, GoalStatus::Lead, "{goal}");
        let cand = g.candidate.as_ref().unwrap();
        assert_eq!(cand.kind.as_str(), kind, "{goal}");
        assert_eq!(cand.rva, Some(rva), "{goal}");
        assert!(cand.verified_build.is_some(), "{goal} is not verified");
        assert!(cand.verification_errors.is_empty(), "{goal}");
        assert!(!cand.signatures.is_empty(), "{goal}");
    }
    // The two string leads started with one family and the pass added a second.
    let report: Value =
        serde_json::from_slice(&fs::read(run.dir().path().join(FIRST_PASS_FILE)).unwrap()).unwrap();
    let family = |goal: &str| -> u64 {
        report["goals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == goal)
            .unwrap()["signature_families"]
            .as_u64()
            .unwrap()
    };
    assert!(family("jackpot.script_registry") >= 2);
    assert!(family("core.asset_loader") >= 2);
    // Goals with no candidate stay pending, with anchors suggested at most.
    assert_eq!(
        cat.goals
            .iter()
            .filter(|g| g.status == GoalStatus::Pending)
            .count(),
        5
    );
    // Four goals went through auto-sig, verify and judge.
    for step in ["auto_sig", "verify", "judge"] {
        assert_eq!(steps(&run, step).len(), 4, "{step}");
        assert!(steps(&run, step).iter().all(|(_, s)| *s == Status::Done));
    }
    // The tool wrote the replication record, attested as a tool.
    let log = replications(&w);
    assert_eq!(log.lines().count(), 4);
    assert!(log.contains("tool:goals-auto-sig@"), "{log}");

    // The same chain by hand, as the CLI runs it: auto-sig --all-leads, verify, judge.
    let (by_hand, _) = world_with_leads();
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig {
        exe_path: Some(by_hand.exe.clone()),
        ..GoalWorkspaceConfig::offline(by_hand.project.clone())
    })
    .unwrap();
    let auto = ws.auto_sig_all_leads().unwrap();
    assert_eq!(auto["processed"], 4);
    ws.verify_candidates(&json!({})).unwrap();
    let judged = ws.judge_goals(&json!({})).unwrap();
    assert_eq!(goals_text(&w), goals_text(&by_hand));
    for (goal, _, _) in answers(&rich) {
        let want = judged["judgements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["goal_id"] == goal)
            .unwrap()["tier"]
            .clone();
        let got = report["goals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == goal)
            .unwrap()["tier"]
            .clone();
        assert_eq!(got, want, "{goal}");
    }
}

#[test]
fn a_second_run_on_an_unchanged_project_changes_nothing() {
    let (w, _) = world_with_leads();
    finish(&w, "r1");
    let goals = goals_text(&w);
    let replicated = replications(&w);
    let listing = |dir: &Path| -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.starts_with(dir.join("autopilot")) {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(format!(
                        "{} {}",
                        p.strip_prefix(dir).unwrap().display(),
                        fs::metadata(&p).unwrap().len()
                    ));
                }
            }
        }
        out.sort();
        out
    };
    let before = listing(&w.project);
    let bytes = fs::read(w.project.join("goals.json")).unwrap();

    let second = finish(&w, "r2");
    assert_eq!(goals_text(&w), goals);
    assert_eq!(replications(&w), replicated);
    assert_eq!(fs::read(w.project.join("goals.json")).unwrap(), bytes);
    assert_eq!(listing(&w.project), before);
    // The second run reused the index and found nothing left to sign.
    assert_eq!(steps(&second, "auto_sig").len(), 0);
    assert_eq!(steps(&second, "verify").len(), 4);
}

/// A run cut at `cut` and resumed, in a world with leads: its `goals.json` and the
/// number of replication records.
fn cut_and_resume(cut: Option<CrashAt>) -> (String, usize) {
    let (w, _) = world_with_leads();
    let mut o = opts(&w.root, "r1");
    o.crash_at = cut;
    match Run::create(&w.mission(), &o) {
        Ok(run) => match run.drive() {
            Ok(end) => assert!(cut.is_none(), "the cut at {cut:?} never fired: {end:?}"),
            Err(e) => assert_eq!(e, CRASHED),
        },
        Err(e) => assert_eq!(e, CRASHED),
    }
    if cut.is_some() {
        o.crash_at = None;
        let dir = resumable_run(&w.project).unwrap().expect("a resumable run");
        let run = Run::open(dir, &o).unwrap();
        assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    }
    let dir = RunDir::open_id(&w.project, "r1").unwrap();
    let s = journal::Summary::of(&journal::read(&dir.journal_path()).unwrap());
    assert!(s.open_steps().is_empty(), "{cut:?}: {:?}", s.open_steps());
    (goals_text(&w), replications(&w).lines().count())
}

#[test]
fn a_run_cut_after_any_journal_line_resumes_to_the_same_goals() {
    let (want, records) = cut_and_resume(None);
    assert_eq!(records, 4);
    let (w, _) = world_with_leads();
    let lines = {
        let run = Run::create(&w.mission(), &opts(&w.root, "r1")).unwrap();
        run.drive().unwrap();
        run.summary().unwrap().last_seq
    };
    assert!(lines > 30, "{lines}");
    for seq in 1..=lines {
        // A half-written line is the same cut seen from the file; every third line is
        // enough to cover it.
        for torn in [false, true] {
            if torn && seq % 3 != 0 {
                continue;
            }
            let (got, records) = cut_and_resume(Some(CrashAt { seq, torn }));
            assert_eq!(
                got, want,
                "goals.json after a cut at line {seq} (torn {torn})"
            );
            assert_eq!(records, 4, "replication records after a cut at {seq}");
        }
    }
}

#[test]
fn a_project_of_another_build_is_refused_and_its_goals_are_left_alone() {
    let (w, _) = rich_world();
    finish(&w, "r0");
    let goals = fs::read(w.project.join("goals.json")).unwrap();
    // The EXE is another build now (the game's patch), with the old project in place.
    fs::write(&w.exe, common::game_exe()).unwrap();
    let run = Run::create(&w.mission(), &opts(&w.root, "r1")).unwrap();
    match run.drive().unwrap() {
        RunEnd::Stopped { reason } => {
            assert!(reason.contains("another build"), "{reason}");
            assert!(reason.contains("index"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(steps(&run, INDEX_STEP), vec![(None, Status::Failed)]);
    assert_eq!(fs::read(w.project.join("goals.json")).unwrap(), goals);
}

#[test]
fn a_lead_inside_an_opaque_range_gets_no_tool() {
    // The common EXE has a packed section that recon marks opaque.
    let w = World::new("Game.exe");
    finish(&w, "r0");
    let rva = PACKED_RVA + 0x10;
    lead(&w, "jackpot.script_registry", "function", rva, &json!([]));
    let before = goals_text(&w);
    let run = finish(&w, "r1");
    assert_eq!(
        steps(&run, "fence"),
        vec![(Some("jackpot.script_registry".to_owned()), Status::Refused)]
    );
    for step in ["auto_sig", "verify", "decompile", "judge"] {
        assert!(steps(&run, step).is_empty(), "{step}");
    }
    assert_eq!(goals_text(&w), before);
    assert!(replications(&w).is_empty());
}

#[test]
fn a_pause_between_goals_pauses_and_the_resume_finishes_the_same_work() {
    let (w, _) = rich_world();
    // Many goals, so the pass is still going when the flag is set.
    finish(&w, "r0");
    {
        let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(w.project.clone())).unwrap();
        for i in 0..60 {
            ws.catalog_mut()
                .add_custom_goal(None, &format!("Extra goal number {i}"), "", None, None)
                .unwrap();
        }
        ws.save_goals().unwrap();
    }
    let want = {
        let (w2, _) = rich_world();
        finish(&w2, "r0");
        let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(w2.project.clone())).unwrap();
        for i in 0..60 {
            ws.catalog_mut()
                .add_custom_goal(None, &format!("Extra goal number {i}"), "", None, None)
                .unwrap();
        }
        ws.save_goals().unwrap();
        finish(&w2, "r1");
        goals_text(&w2)
    };

    let run = Run::create(&w.mission(), &opts(&w.root, "r1")).unwrap();
    let dir = run.dir().clone();
    let journal_path = run.journal().path().to_path_buf();
    let end = std::thread::scope(|s| {
        s.spawn(|| {
            // As soon as the pass is working on goals, the owner pauses it.
            for _ in 0..200_000 {
                let seen = journal::read(&journal_path)
                    .map(|r| r.entries.iter().any(|e| e.stage == "S4"))
                    .unwrap_or(false);
                if seen {
                    dir.set_flag(Flag::Pause, "test").unwrap();
                    return;
                }
                std::thread::sleep(std::time::Duration::from_micros(200));
            }
        });
        run.drive().unwrap()
    });
    assert!(matches!(end, RunEnd::Paused { .. }), "{end:?}");
    let done = steps(&run, "anchors").len();
    assert!(done > 0 && done < 69, "{done}");
    drop(run);

    let dir = resumable_run(&w.project).unwrap().unwrap();
    let run = Run::open(dir, &opts(&w.root, "r1")).unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    assert_eq!(steps(&run, "anchors").len(), 69);
    assert_eq!(goals_text(&w), want);
}

/// A framework folder with one profile: directions, and a requirements file.
fn framework(root: &Path) -> std::path::PathBuf {
    let fw = root.join("framework");
    fs::create_dir_all(fw.join("run-directions")).unwrap();
    fs::create_dir_all(fw.join("tables")).unwrap();
    fs::write(
        fw.join("sledgehammer.toml"),
        "schema = 1\nid = \"fixture-ext\"\nname = \"Fixture EXT\"\n\n\
         [[profiles]]\nid = \"fixture-game\"\ntitle = \"Fixture\"\nexe = \"Game.exe\"\n\
         directions = \"run-directions/fixture.json\"\n\n\
         [profiles.sync]\nprotocol = \"package-sync-v1\"\nlibrary = \"fixture.core\"\n\
         table_path = \"tables/ids.json\"\nrequirements = \"tables/requirements.json\"\n",
    )
    .unwrap();
    let repo =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../run-directions/cyberpunk2077.json");
    let mut directions: Value = serde_json::from_slice(&fs::read(repo).unwrap()).unwrap();
    directions["values"] = json!([{ "id": "player.ammo", "shown": "The ammo count at the bottom right.", "type": "i32" }]);
    fs::write(
        fw.join("run-directions/fixture.json"),
        serde_json::to_vec(&directions).unwrap(),
    )
    .unwrap();
    fs::write(
        fw.join("tables/requirements.json"),
        serde_json::to_vec(&json!({
            "library": "fixture.core",
            "features": [{ "name": "camera", "dependencies": [{
                "key": "fixture.camera.fov", "kind": "field_offset",
                "domain": "cap.camera", "contract_revision": 1 }] }]
        }))
        .unwrap(),
    )
    .unwrap();
    // The table is not read while requirements exist.
    fs::write(fw.join("tables/ids.json"), b"{ not json").unwrap();
    fw
}

#[test]
fn framework_wishes_table_keys_and_screen_values_load_once() {
    let (w, _) = rich_world();
    let fw = framework(&w.root);
    w.write_mission(&format!(
        "framework = {:?}\nprofile = \"fixture-game\"\n",
        fw.to_str().unwrap()
    ));
    let run = finish(&w, "r0");
    let cat = catalog(&w);
    let source = |id: &str| cat.get(id).map(|g| g.source.kind_name());
    // The four wishes of the repository's directions file, the screen value, the table
    // key, then jackpot (3) and the core pack (6).
    assert_eq!(source("ui.map.open"), Some("framework_wish"));
    assert_eq!(source("player.ammo"), Some("framework_screen_value"));
    assert_eq!(source("fixture.camera.fov"), Some("framework_table_key"));
    assert_eq!(cat.goals.len(), 4 + 1 + 1 + 3 + 6);
    assert_eq!(cat.framework_id.as_deref(), Some("fixture-ext"));
    assert_eq!(steps(&run, LOAD_GOALS_STEP).len(), 1);

    // Loading again adds nothing and writes nothing.
    let bytes = fs::read(w.project.join("goals.json")).unwrap();
    finish(&w, "r1");
    assert_eq!(fs::read(w.project.join("goals.json")).unwrap(), bytes);
}

#[test]
fn only_the_sources_the_mission_names_are_loaded() {
    let (w, _) = rich_world();
    let fw = framework(&w.root);
    w.write_mission(&format!(
        "framework = {:?}\nprofile = \"fixture-game\"\n[goals]\nsources = [\"framework_wish\"]\nstarter_packs = []\n",
        fw.to_str().unwrap()
    ));
    finish(&w, "r0");
    let cat = catalog(&w);
    assert!(cat.get("ui.map.open").is_some());
    assert!(cat.get("player.ammo").is_none());
    assert!(cat.get("fixture.camera.fov").is_none());
    // A fresh project still carries the default jackpot pack, as `goals init` does.
    assert_eq!(cat.goals.len(), 4 + 3);
}

#[test]
fn a_framework_file_that_cannot_be_read_stops_the_run_with_the_reason() {
    let (w, _) = rich_world();
    let fw = framework(&w.root);
    fs::write(fw.join("tables/requirements.json"), b"{ not json").unwrap();
    w.write_mission(&format!(
        "framework = {:?}\nprofile = \"fixture-game\"\n",
        fw.to_str().unwrap()
    ));
    let run = Run::create(&w.mission(), &opts(&w.root, "r0")).unwrap();
    match run.drive().unwrap() {
        RunEnd::Stopped { reason } => assert!(reason.contains("loading goals"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(steps(&run, LOAD_GOALS_STEP), vec![(None, Status::Failed)]);
    assert!(!w.project.join("goals.json").exists());
}

#[test]
fn a_framework_path_may_not_leave_the_framework() {
    let (w, _) = rich_world();
    let fw = framework(&w.root);
    let manifest = fs::read_to_string(fw.join("sledgehammer.toml"))
        .unwrap()
        .replace("tables/requirements.json", "../outside.json");
    fs::write(fw.join("sledgehammer.toml"), manifest).unwrap();
    w.write_mission(&format!(
        "framework = {:?}\nprofile = \"fixture-game\"\n",
        fw.to_str().unwrap()
    ));
    let err = playbook::framework_paths(&w.mission()).unwrap_err();
    assert!(err.contains("relative path inside the framework"), "{err}");
}

#[test]
fn plan_shows_the_steps_per_goal_and_changes_nothing() {
    let (w, rich) = rich_world();
    let mission = w.mission();
    let report = recon::recon(&mission, &recon::load_packs(&mission, &[]).unwrap()).unwrap();

    // No project yet: S2 would index, S3 would load nine goals, none has a candidate.
    let plan = playbook::plan(&mission, Some(&report));
    assert!(
        plan["index"].as_str().unwrap().contains("would index"),
        "{plan}"
    );
    assert_eq!(plan["goals"].as_array().unwrap().len(), 9);
    assert_eq!(plan["goals"][0]["steps"][0]["step"], "anchors");
    assert_eq!(plan["goals"][0]["steps"][0]["runs"], true);
    assert_eq!(plan["goals"][0]["steps"][1]["runs"], false);
    assert_eq!(
        fs::read_dir(&w.project).unwrap().count(),
        0,
        "plan wrote files"
    );

    // With leads: auto-sig is planned for the four, and the plan still writes nothing.
    finish(&w, "r0");
    add_leads(&w, &rich);
    let goals_before = fs::read(w.project.join("goals.json")).unwrap();
    let plan = playbook::plan(&mission, Some(&report));
    assert!(plan["index"].as_str().unwrap().contains("reuse"), "{plan}");
    let planned = |goal: &str, step: &str| -> bool {
        plan["goals"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["id"] == goal)
            .unwrap()["steps"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["step"] == step)
            .unwrap()["runs"]
            .as_bool()
            .unwrap()
    };
    assert!(planned("core.asset_loader", "auto_sig"));
    assert!(planned("core.asset_loader", "verify"));
    assert!(planned("core.asset_loader", "judge"));
    assert!(!planned("core.asset_loader", "anchors"));
    assert_eq!(
        fs::read(w.project.join("goals.json")).unwrap(),
        goals_before
    );

    // After the pass there is nothing left to sign.
    finish(&w, "r1");
    let plan = playbook::plan(&mission, Some(&report));
    assert!(!planned_in(&plan, "core.asset_loader", "auto_sig"));
}

fn planned_in(plan: &Value, goal: &str, step: &str) -> bool {
    plan["goals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == goal)
        .unwrap()["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step"] == step)
        .unwrap()["runs"]
        .as_bool()
        .unwrap()
}
