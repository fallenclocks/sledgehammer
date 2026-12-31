//! Generated installations for the directory entry point.
use crate::common;
use sledgehammer_autopilot::{
    game::{prepare, refresh_summary},
    rundir::Flag,
};
use std::{fs, path::Path};

#[test]
fn offline_sources_are_bound_and_observers_cannot_start_another_worker() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Private Title");
    let base = tmp.path().join("workspace");
    fs::create_dir(&root).unwrap();
    // Only the generated test program contains these clues. An installation
    // may suggest a social system without proving any individual relationship.
    let mut bytes = common::rich_exe().bytes;
    let marker = b"LoadGameArchive_Unique";
    let at = bytes
        .windows(marker.len())
        .position(|w| w == marker)
        .unwrap()
        + 128;
    let names = b"RelationshipOne\0RelationshipTwo\0RelationshipThree\0RelationshipFour\0RelationshipFive\0RelationshipSix\0RelationshipSeven\0RelationshipEight\0";
    assert!(bytes[at..at + names.len()].iter().all(|&b| b == 0));
    bytes[at..at + names.len()].copy_from_slice(names);
    fs::write(root.join("Game.exe"), bytes).unwrap();
    let start = || prepare(&root, None, Some(&base)).unwrap();
    let first = start();
    assert_eq!(first.summary["files"]["cached"], 0);
    assert_eq!(first.summary["files"]["recording"], false);
    let discovery = first
        .ready
        .unwrap()
        .mission
        .game
        .project
        .join("autopilot/discovery");
    assert!(discovery.join("files.md").is_file());
    assert!(discovery.join("program.json").is_file());
    let systems = discovery.join("systems.json");
    let summary = discovery.join("systems.md");
    let found: serde_json::Value = serde_json::from_slice(&fs::read(&systems).unwrap()).unwrap();
    assert_eq!(found["build"], first.summary["build"]);
    assert_eq!(found["schema"], "sledgehammer.library-systems/1");
    assert!(found["systems"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["id"] == "relationships" && s["trust"] == "hint"));
    assert_eq!(first.summary["files"]["verified_roles"], 0);
    assert!(!first.summary.to_string().contains("RelationshipOne"));
    assert_eq!(
        first.summary["files"]["systems"]["program"]["cached"],
        false
    );
    assert_eq!(
        first.summary["progress"]["suggestions"],
        found["systems"].as_array().unwrap().len()
    );
    assert!(fs::read_to_string(&summary)
        .unwrap()
        .contains("keep this private"));
    let warm = start();
    assert_eq!(warm.summary["files"]["cached"], 2);
    assert_eq!(warm.summary["files"]["systems"]["program"]["cached"], true);
    let log = discovery.join("events.jsonl");
    let text = fs::read_to_string(&log).unwrap();
    assert!(
        !text.contains("Game.exe")
            && !text.contains("Private Title")
            && !text.contains("RelationshipOne")
    );
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(events.iter().filter(|s| s["finished"] == true).count(), 2);
    assert!(events
        .windows(2)
        .all(|p| p[0]["run"] != p[1]["run"] || p[0]["seq"].as_u64().unwrap() + 1 == p[1]["seq"]));
    let lock = sledgehammer_autopilot::rundir::try_lock_at(&discovery.join("owner.lock"))
        .unwrap()
        .unwrap();
    let other = start();
    assert!(other.ready.is_none());
    assert_eq!(other.summary["attached"], true);
    assert_eq!(fs::read_to_string(&log).unwrap(), text);
    drop(lock);
    for file in [&systems, &summary] {
        let before = fs::read(file).unwrap();
        fs::write(file, b"corrupt").unwrap();
        let rebuilt = start();
        assert_eq!(rebuilt.summary["files"]["cached"], 2);
        assert_eq!(
            rebuilt.summary["files"]["systems"]["program"]["cached"],
            false
        );
        assert_eq!(fs::read(file).unwrap(), before);
    }
    fs::write(discovery.join("data.json"), b"corrupt").unwrap();
    assert_eq!(start().summary["files"]["cached"], 1);
    fs::remove_file(discovery.join("program.receipt.json")).unwrap();
    assert_eq!(start().summary["files"]["cached"], 1);
    let path = discovery.join("data.receipt.json");
    let mut receipt: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    receipt["counts"]["fields"] = serde_json::json!(1_000_000);
    fs::write(&path, serde_json::to_vec(&receipt).unwrap()).unwrap();
    let repaired = start();
    assert_eq!(repaired.summary["files"]["cached"], 1);
    assert_eq!(
        repaired.summary["progress"]["fields"],
        warm.summary["progress"]["fields"]
    );
    let current: serde_json::Value =
        serde_json::from_slice(&fs::read(discovery.join("status.json")).unwrap()).unwrap();
    assert_eq!(current["phase"], "ready");
    assert_eq!(current["finished"], true);
}

#[test]
fn prepare_reuse_and_update() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("First Game Ω");
    let base = tmp.path().join("private projects");
    fs::create_dir_all(root.join("bin")).unwrap();
    let exe = root.join("bin/Game.exe");
    fs::write(&exe, common::rich_exe().bytes).unwrap();
    let start = || prepare(&root, None, Some(&base)).unwrap();
    let mut first = start();
    assert_eq!(first.summary["status"], "ready", "{}", first.summary);
    assert!(!first.summary.to_string().contains("First Game"));
    assert!(first.summary["next_goals"][0]["arguments"]["goal_id"].is_string());
    let ready = first.ready.unwrap();
    use sledgehammer_autopilot::mission::{Backend, Consent, GoalSource, Mission, SyncMode};
    let m = &ready.mission;
    assert_eq!(&Mission::load(&ready.run_dir.mission_path()).unwrap(), m);
    assert_eq!(m.model.backend, Backend::None);
    assert_eq!(m.model.lead, "caller");
    assert_eq!(m.model.screens, "offline");
    assert_eq!(m.model.breadth, "offline");
    assert!(m.model.claude.is_none());
    assert_eq!(m.live.consent, Consent::Never);
    assert_eq!(m.package.sync, SyncMode::Off);
    assert!(m.settings.redact && !m.package.push_branch);
    assert_eq!(
        m.goals.sources,
        [GoalSource::StarterPack, GoalSource::EnginePack]
    );
    assert_eq!(m.goals.starter_packs, ["jackpot", "core_framework"]);
    let policy = m.policy.as_ref().unwrap();
    assert_eq!(policy.model_may_approve.as_deref(), Some([].as_slice()));
    assert_eq!(
        serde_json::to_value(policy).unwrap()["consent_ceiling"],
        "never"
    );
    assert!(ready.run_dir.path().join("report.md").is_file());
    assert_eq!(ready.mission.install_root(), root.canonicalize().unwrap());
    let journal = fs::read(ready.run_dir.journal_path()).unwrap();
    assert_eq!(start().ready.unwrap().run_dir, ready.run_dir);
    assert_eq!(fs::read(ready.run_dir.journal_path()).unwrap(), journal);
    let control = |command: &str| {
        sledgehammer_autopilot::cli::run(&[
            command.into(),
            "--mission".into(),
            ready.run_dir.mission_path().display().to_string(),
        ])
    };
    assert!(control("resume").is_err());
    control("pause").unwrap();
    refresh_summary(&mut first.summary, &ready).unwrap();
    assert_eq!(first.summary["status"], "paused");
    for field in ["inventory", "companions", "unreal"] {
        assert!(first.summary.get(field).is_none());
    }
    assert!(ready.inventory().is_err());
    assert_eq!(first.summary["next_goals"], serde_json::json!([]));
    assert_eq!(start().summary["status"], "paused");
    control("resume").unwrap();
    assert_eq!(start().summary["status"], "ready");
    control("pause").unwrap();
    control("stop").unwrap();
    assert!(control("resume").is_err());
    assert!(ready.run_dir.flags().pause);
    assert_eq!(fs::read(ready.run_dir.journal_path()).unwrap(), journal);
    assert_eq!(start().summary["status"], "stopped");
    fs::write(exe, common::game_exe()).unwrap();
    assert_ne!(
        start().ready.unwrap().mission.game.project,
        ready.mission.game.project
    );
}

#[test]
fn ambiguity_and_unsafe_destinations_write_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let base = tmp.path().join("out");
    fs::create_dir(&root).unwrap();
    let start = || prepare(&root, None, Some(&base)).unwrap();
    assert_eq!(start().summary["status"], "no_exe");
    for file in ["A.exe", "B.exe"] {
        fs::write(root.join(file), common::game_exe()).unwrap();
    }
    assert_eq!(start().summary["status"], "needs_exe");
    assert!(!base.exists());
    let choose = |base: &Path| prepare(&root, Some(Path::new("A.exe")), Some(base));
    assert!(choose(&root.join("new/out")).is_err());
    assert!(!root.join("new").exists());
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&root, &base).unwrap();
        assert!(choose(&base.join("missing")).is_err());
        assert!(!root.join("missing").exists());
    }
    assert!(choose(&tmp.path().join("safe")).unwrap().ready.is_some());
}

#[test]
fn interrupted_run_restarts_without_replacing_its_journal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let base = tmp.path().join("work");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Game.exe"), common::game_exe()).unwrap();
    let start = || prepare(&root, None, Some(&base)).unwrap().ready.unwrap();
    let old = start().run_dir;
    let mut state = old.read_state().unwrap();
    state.status = sledgehammer_autopilot::rundir::RunStatus::Running;
    state.finished_ms = None;
    old.write_state(&state).unwrap();
    let journal = fs::read(old.journal_path()).unwrap();
    let lock = old.try_lock().unwrap().unwrap();
    assert!(prepare(&root, None, Some(&base)).is_err());
    drop(lock);
    let new = start().run_dir;
    assert_ne!(new, old);
    assert_eq!(new, start().run_dir);
    let stale = old.mission_path().display().to_string();
    for command in ["pause", "resume", "stop"] {
        assert!(sledgehammer_autopilot::cli::run(&[
            command.into(),
            "--mission".into(),
            stale.clone()
        ])
        .is_err());
    }
    assert!(!new.flags().pause && !new.flags().stop);
    assert_eq!(fs::read(old.journal_path()).unwrap(), journal);

    // A flag command already holding an old RunDir can finish its atomic
    // write after the driver has published and checked the successor.
    old.set_flag(Flag::Pause, "delayed owner pause").unwrap();
    assert!(new.flags().pause);
    assert_eq!(
        prepare(&root, None, Some(&base)).unwrap().summary["status"],
        "paused"
    );
    old.set_flag(Flag::Stop, "delayed owner stop").unwrap();
    assert!(new.flags().stop);
    assert_eq!(
        prepare(&root, None, Some(&base)).unwrap().summary["status"],
        "stopped"
    );
}

#[test]
fn strict_game_arguments() {
    use sledgehammer_autopilot::cli::run;
    assert_eq!(run(&["game".into(), "--help".into()]), Ok(0));
    for args in [
        "game . --json --json",
        "game . --workspace --exe",
        "game . --exe one --exe two",
        "game . --workspace one --workspace two",
        "game . --unknown flag",
    ] {
        assert!(run(&args
            .split_whitespace()
            .map(str::to_owned)
            .collect::<Vec<_>>())
        .is_err());
    }
}

fn run_output_retry_busy(cmd: &mut std::process::Command) -> std::process::Output {
    for attempt in 0..8 {
        match cmd.output() {
            Ok(out) => return out,
            Err(err) if err.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                std::thread::sleep(std::time::Duration::from_millis(25 * (attempt + 1)));
            }
            Err(err) => panic!("failed to spawn {:?}: {err}", cmd.get_program()),
        }
    }
    unreachable!()
}

#[test]
fn cli_handoff_uses_absolute_paths_and_redacted_goal_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("Private Game");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Game.exe"), common::game_exe()).unwrap();
    let tools = tmp.path().join("Private Tools");
    let decoys = tmp.path().join("Decoys");
    fs::create_dir(&tools).unwrap();
    fs::create_dir(&decoys).unwrap();
    let name = |tool: &str| format!("sledgehammer-{tool}{}", std::env::consts::EXE_SUFFIX);
    let binary = tools.join(name("autopilot"));
    fs::copy(env!("CARGO_BIN_EXE_sledgehammer-autopilot"), &binary).unwrap();
    for tool in ["discover", "mcp"] {
        fs::write(decoys.join(name(tool)), []).unwrap();
    }
    let invoke = |extra: &[&str]| {
        let mut cmd = std::process::Command::new(&binary);
        cmd.current_dir(tmp.path())
            .env("PATH", &decoys)
            .args(["game", "Private Game", "--json"])
            .args(extra);
        run_output_retry_busy(&mut cmd)
    };
    for args in [
        vec!["--question", "  "],
        vec!["--question", "save", "--question", "load"],
        vec!["--question", "save", "--candidate-offset", "0"],
    ] {
        assert!(!invoke(&args).status.success());
    }
    assert!(!tmp.path().join(".sledgehammer-local").exists());
    let conflict = invoke(&["--exe", "Game.exe", "--candidate-offset", "0"]);
    assert!(!conflict.status.success());
    assert!(String::from_utf8_lossy(&conflict.stderr).contains("--exe and --candidate-offset"));
    let run = || {
        let output = invoke(&[]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["status"], "ready");
        value
    };
    let alone = run();
    assert!(alone.get("mcp_argv").is_none() && alone.get("next_argv").is_none());
    let warnings = alone["local"]["handoff_diagnostics"].to_string();
    for tool in ["discover", "mcp"] {
        assert!(warnings.contains(&name(tool)));
    }
    let discover = tools.join(name("discover"));
    let server = tools.join(name("mcp"));
    fs::write(&discover, []).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(decoys.join(name("mcp")), &server).unwrap();
    #[cfg(windows)]
    fs::create_dir(&server).unwrap();
    let partial = run();
    assert!(partial.get("mcp_argv").is_none() && partial.get("next_argv").is_some());
    #[cfg(unix)]
    fs::remove_file(&server).unwrap();
    #[cfg(windows)]
    fs::remove_dir(&server).unwrap();
    fs::write(&server, []).unwrap();
    let value = run();
    assert!(value.get("focus").is_none());
    assert!(Path::new(value["local"]["inventory"].as_str().unwrap()).is_file());
    assert!(value["local"].get("handoff_diagnostics").is_none());
    for (key, expected) in [("mcp_argv", server), ("next_argv", discover)] {
        let path = Path::new(value[key][0].as_str().unwrap());
        assert!(path.is_absolute());
        assert_eq!(
            path.canonicalize().unwrap(),
            expected.canonicalize().unwrap()
        );
    }
    let mcp = value["mcp_argv"].as_array().unwrap();
    assert!(Path::new(mcp[2].as_str().unwrap()).is_absolute());
    assert!(Path::new(mcp.last().unwrap().as_str().unwrap()).is_absolute());
    let args: Vec<_> = value["next_argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(args.contains(&"--redact"));
    assert!(args.contains(&"--exe"));
    assert_eq!(args[1..3], ["goals", "brief"]);
}

#[test]
fn refreshed_advice_respects_owner_dependencies_and_protection() {
    use serde_json::json;
    use sledgehammer_autopilot::playbook::{FIRST_PASS_FILE, FIRST_PASS_SCHEMA};
    use sledgehammer_discover::{
        approvals::{APPROVALS_DIR, REQUESTS_FILE, REQUEST_SCHEMA},
        goals::{load_from_project, save_to_project},
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let base = tmp.path().join("work");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Game.exe"), common::game_exe()).unwrap();
    let mut prep = prepare(&root, None, Some(&base)).unwrap();
    let ready = prep.ready.unwrap();
    let project = &ready.mission.game.project;
    let mut cat = load_from_project(project).unwrap().unwrap();
    let ids: Vec<_> = cat.goals.iter().map(|g| g.id.clone()).collect();
    cat.hold_goal(&ids[0], "owner review").unwrap();
    cat.goals[1].depends_on = vec![ids[0].clone()];
    save_to_project(project, &cat).unwrap();
    let approvals = project.join(APPROVALS_DIR);
    fs::create_dir_all(&approvals).unwrap();
    let request = json!({
        "schema":REQUEST_SCHEMA,"id":"req-1-1","created_ms":1,"goal_id":ids[2],
        "goal_title":"private fixture note","goal_kind":cat.goals[2].kind,"build":cat.build,
        "kind":"approve_goal","tier":"needs_human_judgement","signatures_count":0,
        "verified_on_build":false,"summary":"private fixture note","counterevidence":"fixture",
        "requested_by":"cli"
    });
    fs::write(approvals.join(REQUESTS_FILE), format!("{request}\n")).unwrap();
    let report = ready.run_dir.path().join(FIRST_PASS_FILE);
    let mut hints = json!({
        "schema":FIRST_PASS_SCHEMA,"build":cat.build,"run_id":ready.run_dir.id(),
        "goals":[{"id":ids[4],"suggested_anchors":[
            {"rva":format!("0x{:X}",common::PACKED_RVA),"signals":["registrar"]},
            {"rva":"0x1100","signals":["private fixture note","api_boundary"],"label":"private fixture note"}
        ]}]
    });
    fs::write(&report, hints.to_string()).unwrap();
    refresh_summary(&mut prep.summary, &ready).unwrap();
    assert_eq!(prep.summary["pending_owner_requests"], 1);
    assert_eq!(prep.summary["actionable_count"], ids.len() - 3);
    let goals = prep.summary["next_goals"].as_array().unwrap();
    assert!(goals
        .iter()
        .all(|g| !ids[..3].iter().any(|id| g["id"] == *id)));
    assert_eq!(goals[0]["id"], ids[4]);
    assert_eq!(
        goals[0]["anchor_hint"],
        json!({"rva":"0x1100","signals":["api_boundary"]})
    );
    assert!(!prep.summary.to_string().contains("private fixture note"));
    hints["build"] = json!("stale");
    fs::write(report, hints.to_string()).unwrap();
    refresh_summary(&mut prep.summary, &ready).unwrap();
    assert!(prep.summary["next_goals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|g| g["anchor_hint"].is_null()));
    let mut changed = ready.mission;
    changed.model.backend = sledgehammer_autopilot::mission::Backend::ClaudeCode;
    fs::write(ready.run_dir.mission_path(), changed.to_toml().unwrap()).unwrap();
    assert!(prepare(&root, None, Some(&base)).is_err());
}

#[test]
fn ambiguous_candidates_are_pageable_without_side_effects() {
    use sledgehammer_autopilot::game::prepare_page;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let base = tmp.path().join("work");
    fs::create_dir(&root).unwrap();
    let bytes = common::game_exe();
    for n in 0..14 {
        fs::write(root.join(format!("Program{n:02}.exe")), &bytes).unwrap();
    }
    let page = |offset| prepare_page(&root, None, Some(&base), Some(offset));
    let first = page(0).unwrap().summary;
    assert_eq!(first["candidate_count"], 14);
    assert_eq!(first["candidates"].as_array().unwrap().len(), 12);
    assert_eq!(first["next_offset"], 12);
    let last = page(12).unwrap().summary;
    assert_eq!(last["candidate_offset"], 12);
    assert_eq!(last["candidates"].as_array().unwrap().len(), 2);
    assert_eq!(last["candidates"][1]["path"], "Program13.exe");
    assert!(last["next_offset"].is_null());
    assert!(page(14).is_err());
    assert!(page(usize::MAX).is_err());
    for offset in [0, 12] {
        assert!(prepare_page(
            &root,
            Some(Path::new("Program13.exe")),
            Some(&base),
            Some(offset)
        )
        .is_err());
    }
    assert!(!base.exists());
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .current_dir(tmp.path())
        .args(["game", "install", "--candidate-offset", "12"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let cli: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(cli["candidates"], last["candidates"]);

    // A request for the first page can race with an installation update.
    for n in 1..14 {
        fs::remove_file(root.join(format!("Program{n:02}.exe"))).unwrap();
    }
    assert!(page(0).is_err());
    fs::remove_file(root.join("Program00.exe")).unwrap();
    assert!(page(0).is_err());
    assert!(!base.exists());
}

#[test]
fn partial_index_resumes_only_after_writer_releases_checkpoint() {
    use sledgehammer_autopilot::{
        harness::{Run, RunOptions},
        rundir::RunDir,
    };
    use sledgehammer_discover::project::{run_until, IndexOptions, Writer};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Game.exe"), common::game_exe()).unwrap();
    let mut mission = prepare(&root, None, Some(&tmp.path().join("seed")))
        .unwrap()
        .ready
        .unwrap()
        .mission;
    let base = tmp.path().canonicalize().unwrap().join("interrupted");
    let project = base.join(mission.game.project.file_name().unwrap());
    mission.game.project = project.clone();
    let mut opts = RunOptions::new(tmp.path().to_owned());
    opts.run_id = Some("game-1".into());
    let run = Run::create(&mission, &opts).unwrap();
    assert!(run.stage_preflight().unwrap().is_none());
    assert!(run.stage_recon().unwrap().is_none());
    let dir = run.dir().clone();
    let mut state = dir.read_state().unwrap();
    state.stage = "S2".into();
    dir.write_state(&state).unwrap();
    fs::write(project.join(".sledgehammer-project"), b"1").unwrap();
    let index = IndexOptions {
        exe_only: true,
        exe: Some(mission.game.exe.clone()),
        ..IndexOptions::default()
    };
    let result = run_until(
        &mission.install_root(),
        &project,
        &index,
        false,
        false,
        false,
        || true,
    );
    assert_eq!(result.err().as_deref(), Some("index cancelled"));
    assert!(fs::read_dir(project.join("cache"))
        .unwrap()
        .next()
        .is_some());
    assert!(!project.join("project.json").exists());
    drop(run);
    let start = || prepare(&root, None, Some(&base));
    let writer = Writer::acquire(&project).unwrap();
    assert!(start().err().unwrap().contains(".writer.lock"));
    assert!(project.join(".writer.lock").exists());
    assert_eq!(RunDir::latest(&project).unwrap().unwrap(), dir);
    drop(writer);
    let ready = start().unwrap().ready.unwrap();
    assert_eq!(ready.run_dir.id(), "game-2");
    assert!(project.join("project.json").exists());
    assert!(dir.journal_path().exists());
    // Crash immediately after publication of latest, before any bootstrap files.
    let incomplete = RunDir::create(&project, Some("game-3")).unwrap();
    assert!(start().err().unwrap().contains("--workspace"));
    assert_eq!(RunDir::latest(&project).unwrap().unwrap(), incomplete);
    assert!(!incomplete.mission_path().exists());
}

#[test]
fn installation_pin_and_private_focus() {
    use sledgehammer_autopilot::game::{prepare_page_pinned, STALE_SESSION};
    use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let base = tmp.path().join("work");
    fs::create_dir(&root).unwrap();
    let exe = root.join("Game.exe");
    let dll = root.join("GameAssembly.dll");
    let mut bytes = common::rich_exe().bytes;
    fs::write(&exe, &bytes).unwrap();
    let start = || prepare(&root, None, Some(&base)).unwrap().ready.unwrap();
    let first = start();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .arg("game")
        .arg(&root)
        .arg("--workspace")
        .arg(&base)
        .args(["--question", "Private save investigation", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["focus"]["goal_id"], "core.save_load");
    assert!(!response.to_string().contains("Private save investigation"));
    assert_eq!(first.installation_digest(), first.recon.exe_sha256);
    let mut config = GoalWorkspaceConfig::offline(first.mission.game.project.clone());
    config.redact = true;
    config.exe_path = Some(first.mission.game.exe.clone());
    let mut workspace = GoalWorkspace::open(config).unwrap();
    let focus = first
        .focus(&mut workspace, "Private save investigation")
        .unwrap();
    assert_eq!(focus["goal_id"], "core.save_load");
    assert!(!focus.to_string().contains("Private"));
    assert!(first.focus(&mut workspace, "core.does_not_exist").is_err());
    assert_eq!(
        first.inventory().unwrap().summary()["package_preview"]["activated"],
        false
    );
    bytes[2] ^= 1;
    fs::write(&exe, &bytes).unwrap();
    assert!(first.check_current().is_err());
    assert!(first.focus(&mut workspace, "new private question").is_err());
    bytes[2] ^= 1;
    fs::write(&exe, &bytes).unwrap();
    fs::write(&dll, b"aaa").unwrap();
    assert!(first.check_current().is_err());
    assert_eq!(
        prepare_page_pinned(
            &root,
            None,
            Some(&base),
            None,
            Some(first.installation_digest())
        )
        .err()
        .unwrap(),
        STALE_SESSION
    );
    assert_eq!(fs::read_dir(&base).unwrap().count(), 1);
    let second = start();
    fs::write(&dll, b"bbb").unwrap();
    assert!(second.inventory().is_err());
    let third = start();
    assert_eq!(second.recon.exe_sha256, third.recon.exe_sha256);
    assert_ne!(second.installation_digest(), third.installation_digest());
    fs::remove_file(&dll).unwrap();
    assert!(third.check_current().is_err());
    assert_eq!(first.run_dir, start().run_dir);
}

#[test]
fn local_context_cli_handoff_and_live_eligibility() {
    use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("CleanGame");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Game.exe"), common::rich_exe().bytes).unwrap();
    let tools = tmp.path().join("Tools");
    fs::create_dir(&tools).unwrap();
    let name = |tool: &str| format!("sledgehammer-{tool}{}", std::env::consts::EXE_SUFFIX);
    let binary = tools.join(name("autopilot"));
    fs::copy(env!("CARGO_BIN_EXE_sledgehammer-autopilot"), &binary).unwrap();
    fs::write(tools.join(name("discover")), []).unwrap();
    fs::write(tools.join(name("mcp")), []).unwrap();

    // Duplicate --local-context is refused.
    let mut dup_cmd = std::process::Command::new(&binary);
    dup_cmd.current_dir(tmp.path()).args([
        "game",
        "CleanGame",
        "--local-context",
        "--local-context",
    ]);
    let dup = run_output_retry_busy(&mut dup_cmd);
    assert!(!dup.status.success());

    // Local-context handoff propagates --local-context, omits --redact, and adds goals/live handoff.
    let mut out_cmd = std::process::Command::new(&binary);
    out_cmd.current_dir(tmp.path()).args([
        "game",
        "CleanGame",
        "--local-context",
        "--question",
        "How does this game save progress?",
        "--json",
    ]);
    let out = run_output_retry_busy(&mut out_cmd);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["status"], "ready");
    assert_eq!(value["focus"]["goal_id"], "core.save_load");
    assert_eq!(value["local"]["local_context"], true);
    let mcp_args: Vec<_> = value["mcp_argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(mcp_args.contains(&"--local-context"), "{mcp_args:?}");
    let next_args: Vec<_> = value["next_argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!next_args.contains(&"--redact"), "{next_args:?}");
    let goals_args: Vec<_> = value["local"]["goals_mcp_argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(goals_args.contains(&"--goals-project"), "{goals_args:?}");
    assert!(!goals_args.contains(&"--redact"), "{goals_args:?}");
    let live = &value["local"]["live_handoff"];
    assert_eq!(live["eligible"], true, "{live}");
    assert!(live["live_mcp_argv"].is_array(), "{live}");
    assert!(live["autopilot_init_argv"].is_array(), "{live}");
    assert!(live["recorder_hint"].is_string(), "{live}");

    // Default ReadyGame::focus still refuses an unredacted workspace; focus_with_context allows it.
    let ws = tmp.path().join("ws-focus");
    let ready = prepare(&root, None, Some(&ws)).unwrap().ready.unwrap();
    let mut cfg = GoalWorkspaceConfig::offline(ready.mission.game.project.clone());
    cfg.redact = false;
    cfg.exe_path = Some(ready.mission.game.exe.clone());
    let mut workspace = GoalWorkspace::open(cfg).unwrap();
    assert!(ready.focus(&mut workspace, "core.save_load").is_err());
    let focused = ready
        .focus_with_context(&mut workspace, "core.save_load", true)
        .unwrap();
    assert_eq!(focused["goal_id"], "core.save_load");

    // Anti-cheat in the install folder keeps offline work available while refusing live handoff.
    let guarded = tmp.path().join("GuardedGame");
    fs::create_dir(&guarded).unwrap();
    fs::write(guarded.join("Game.exe"), common::game_exe()).unwrap();
    fs::write(guarded.join("EasyAntiCheat_x64.dll"), b"marker").unwrap();
    let mut guarded_cmd = std::process::Command::new(&binary);
    guarded_cmd
        .current_dir(tmp.path())
        .args(["game", "GuardedGame", "--local-context", "--json"]);
    let guarded_out = run_output_retry_busy(&mut guarded_cmd);
    assert!(
        guarded_out.status.success(),
        "{}",
        String::from_utf8_lossy(&guarded_out.stderr)
    );
    let guarded_val: serde_json::Value = serde_json::from_slice(&guarded_out.stdout).unwrap();
    assert_eq!(guarded_val["status"], "ready");
    let guarded_live = &guarded_val["local"]["live_handoff"];
    assert_eq!(guarded_live["eligible"], false, "{guarded_live}");
    assert!(guarded_live.get("live_mcp_argv").is_none());
    assert!(guarded_live.get("recorder_hint").is_none());
    assert!(guarded_live["refusals"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["rule"] == "anti_cheat"));
}
