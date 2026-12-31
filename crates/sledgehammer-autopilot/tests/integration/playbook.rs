//! The deterministic first pass of the `none` backend: it indexes, loads goals and runs
//! the offline tools, and reaches what the same tools reach by hand. Fixtures are
//! generated: an EXE whose answers are known, and a framework folder written here.

use crate::common;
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
use sledgehammer_discover::approvals::ReplicationStrategy;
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
    let keystone: Value = serde_json::from_slice(
        &fs::read(
            run.dir()
                .path()
                .join(sledgehammer_autopilot::keystone::KEYSTONE_PLAN_FILE),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        keystone["schema"],
        sledgehammer_autopilot::keystone::KEYSTONE_PLAN_SCHEMA
    );
    assert_eq!(keystone["total_open"], 9);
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
    // Four auto-sig records, and one rival elimination for each of the three function
    // leads (the data lead's is "not available" and records nothing).
    assert_eq!(log.lines().count(), 7);
    assert!(log.contains("tool:goals-auto-sig@"), "{log}");
    assert!(log.contains("tool:goals-replicate-rivals@"), "{log}");
    assert!(!log.contains("agent:"), "{log}");
    assert_eq!(steps(&run, "replicate_rivals").len(), 4);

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
    for (goal, _, _) in answers(&rich) {
        ws.run_replication(goal, ReplicationStrategy::RivalElimination, &[])
            .unwrap();
    }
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

/// A run cut at `cut` and resumed, in a world with leads: its `goals.json`, the
/// number of replication records, and the journal's last sequence number.
fn cut_and_resume(cut: Option<CrashAt>) -> (String, usize, u64) {
    let (w, _) = world_with_leads();
    // Every journal cut must have the same steps on hosts with and without Ghidra.
    w.write_mission("[settings]\nskip_auto_decompile = true\n");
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
        assert!(run.mission().settings.skip_auto_decompile);
        assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    }
    let dir = RunDir::open_id(&w.project, "r1").unwrap();
    let s = journal::Summary::of(&journal::read(&dir.journal_path()).unwrap());
    assert!(s.open_steps().is_empty(), "{cut:?}: {:?}", s.open_steps());
    (goals_text(&w), replications(&w).lines().count(), s.last_seq)
}

#[test]
fn skipping_automatic_decompilation_keeps_verification_and_judging() {
    let (w, _) = world_with_leads();
    w.write_mission("[settings]\nskip_auto_decompile = true\n");
    let mission = w.mission();
    let recon = recon::recon(&mission, &recon::load_packs(&mission, &[]).unwrap()).unwrap();
    let plan = playbook::plan(&mission, Some(&recon));
    let goal = plan["goals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "core.asset_loader")
        .unwrap();
    let step = goal["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step"] == "decompile")
        .unwrap();
    assert_eq!(step["runs"], false);
    assert_eq!(step["why_not"], "the mission skips automatic decompilation");
    let run = finish(&w, "r1");
    assert!(run.mission().settings.skip_auto_decompile);
    assert!(steps(&run, "decompile").is_empty());
    assert_eq!(steps(&run, "verify").len(), 4);
    assert!(!steps(&run, "judge").is_empty());
}

#[test]
fn a_run_cut_after_any_journal_line_resumes_to_the_same_goals() {
    let (want, records, lines) = cut_and_resume(None);
    assert_eq!(records, 7);
    assert!(lines > 30, "{lines}");
    // A half-written line is the same cut seen from the file; every third line is
    // enough to cover it.
    let cases: Vec<CrashAt> = (1..=lines)
        .flat_map(|seq| {
            [false, true]
                .into_iter()
                .filter(move |&torn| !torn || seq % 3 == 0)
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
            .map(|_| {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&cut) = cases.get(i) else { break };
                    let (got, records, _) = cut_and_resume(Some(cut));
                    assert_eq!(
                        got, want,
                        "goals.json after a cut at line {} (torn {})",
                        cut.seq, cut.torn
                    );
                    assert_eq!(records, 7, "replication records after a cut at {}", cut.seq);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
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

/// An EXE with two string functions called by one caller (so each is the other's rival),
/// and a function that stores a dword at `[rcx + 0x48]`.
struct ReplicaExe {
    bytes: Vec<u8>,
    fn_x: u32,
    writer: u32,
}

fn replica_exe() -> ReplicaExe {
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let str_x = rdata.put(0x200, b"FnX_Unique_Name\0");
    let str_y = rdata.put(0x240, b"FnY_Unique_Name\0");
    let mut text = Blob::code(text_rva, 0x2000);
    let mut entries: Vec<(u32, u32)> = Vec::new();
    let mut string_fn = |text: &mut Blob, off: u32, string_rva: u32, marker: u32| -> u32 {
        let at = text_rva + off;
        let disp = (i64::from(string_rva) - i64::from(at + 11)) as i32;
        let mut b = vec![0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x0D];
        b.extend_from_slice(&disp.to_le_bytes());
        b.push(0xB8);
        b.extend_from_slice(&marker.to_le_bytes());
        b.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        text.put(off as usize, &b);
        entries.push((at, at + b.len() as u32));
        at
    };
    let fn_x = string_fn(&mut text, 0x100, str_x, 0x1111_1111);
    let fn_y = string_fn(&mut text, 0x180, str_y, 0x2222_2222);
    let caller = text_rva + 0x200;
    let mut body = vec![0x48, 0x83, 0xEC, 0x28];
    for (i, t) in [fn_x, fn_y].into_iter().enumerate() {
        let at = caller + 4 + 5 * i as u32;
        body.push(0xE8);
        body.extend_from_slice(&((i64::from(t) - i64::from(at + 5)) as i32).to_le_bytes());
    }
    body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x200, &body);
    entries.push((caller, caller + body.len() as u32));
    let writer = text_rva + 0x300;
    let body = [
        0x48, 0x83, 0xEC, 0x28, 0x89, 0x51, 0x48, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ];
    text.put(0x300, &body);
    entries.push((writer, writer + body.len() as u32));
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    entries.sort_unstable();
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind);
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, Blob::data(data_rva, 0x1000).bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    ReplicaExe {
        bytes,
        fn_x,
        writer,
    }
}

#[test]
fn the_first_pass_runs_the_replications_the_judge_suggests_and_the_judge_counts_them() {
    let w = World::new("Game.exe");
    let exe = replica_exe();
    fs::write(&w.exe, &exe.bytes).unwrap();
    finish(&w, "r0");
    // A field goal, then the two leads an agent would attach.
    {
        let (mut cat, _) = sledgehammer_discover::goals::open_or_init_project(&w.project).unwrap();
        cat.add_custom_goal(
            Some("test.field"),
            "Test field",
            "A dword field the fixture writes",
            Some("cap.test"),
            Some(sledgehammer_scan::TargetKind::FieldOffset),
        )
        .unwrap();
        sledgehammer_discover::goals::save_to_project(&w.project, &cat).unwrap();
    }
    lead(
        &w,
        "jackpot.script_registry",
        "function",
        exe.fn_x,
        &string_ref("FnX_Unique_Name"),
    );
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(w.project.clone())).unwrap();
    ws.propose_candidate(
        &json!({
            "goal_id": "test.field",
            "kind": "field_offset",
            "rva": "0x48",
            "fn_rva": format!("0x{:X}", exe.writer),
            "field_owner": "Player",
            "field_type": "u32",
            "signatures": [],
            "counterevidence": "Checked the neighbouring functions of the fixture; none shares this answer.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "fixture lead",
                "source_ref": format!("fn:0x{:08X}", exe.writer),
            }],
        }),
        &Attestation::agent("test-agent").unwrap(),
    )
    .unwrap();
    drop(ws);

    let run = finish(&w, "r1");
    // Each replication is a step of its own, for the goal it ran on.
    let mut rivals = steps(&run, "replicate_rivals");
    rivals.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        rivals,
        vec![
            (Some("jackpot.script_registry".to_owned()), Status::Done),
            (Some("test.field".to_owned()), Status::Done),
        ]
    );
    assert_eq!(
        steps(&run, "replicate_struct_slice"),
        vec![(Some("test.field".to_owned()), Status::Done)]
    );

    // What the tools recorded is attested as a tool, and right.
    let attempts = sledgehammer_discover::approvals::read_replications(&w.project).unwrap();
    let find = |goal: &str, strategy: ReplicationStrategy| {
        attempts
            .iter()
            .find(|a| a.goal_id == goal && a.strategy == strategy)
            .unwrap_or_else(|| panic!("no {strategy:?} attempt for {goal}"))
    };
    let rival = find(
        "jackpot.script_registry",
        ReplicationStrategy::RivalElimination,
    );
    assert_eq!(
        rival.outcome,
        sledgehammer_discover::approvals::ReplicationOutcome::Confirmed,
        "{}",
        rival.summary
    );
    assert!(rival
        .attested_by
        .as_ref()
        .is_some_and(|a| a.is_tool() && a.name() == "goals-replicate-rivals"));
    let slice = find("test.field", ReplicationStrategy::StructSlice);
    assert_eq!(
        slice.outcome,
        sledgehammer_discover::approvals::ReplicationOutcome::Confirmed,
        "{}",
        slice.summary
    );
    assert!(slice
        .attested_by
        .as_ref()
        .is_some_and(|a| a.is_tool() && a.name() == "goals-replicate-struct-slice"));

    // The judge counts both as roads, tool-checked and structural.
    let cat = catalog(&w);
    let judged = sledgehammer_discover::approvals::judge_catalog(&cat, &attempts, None).unwrap();
    for (goal, road) in [
        ("jackpot.script_registry", "replication:rival_elimination"),
        ("test.field", "replication:struct_slice"),
    ] {
        let j = judged.iter().find(|j| j.goal_id == goal).unwrap();
        assert!(
            j.corroboration_roads.iter().any(|r| r == road),
            "{goal}: {:?}",
            j.corroboration_roads
        );
        // None of them is semantic by itself.
        assert!(!j.semantic_road_checked, "{goal}");
    }

    // A second run finds them done: no new record, no new step.
    let before = replications(&w);
    let second = finish(&w, "r2");
    assert_eq!(replications(&w), before);
    assert!(steps(&second, "replicate_rivals").is_empty());
    assert!(steps(&second, "replicate_struct_slice").is_empty());
}
