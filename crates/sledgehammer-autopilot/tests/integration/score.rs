//! The lead-model comparison: the generated fixture mission, its answer key, and the
//! scorer that reads a finished run's approvals against it. The run is driven by the fake
//! `claude`, which never talks to a model: the approvals a model would make are recorded
//! here with the same call `approve_goal` makes. Nothing here comes from a real game.

use crate::common;
use std::fs;
use std::path::Path;

use common::{ok_result, script};
use serde_json::Value;
use sledgehammer_autopilot::fixture::{self, AnswerKey, FIXTURE_MISSION, KEY_FILE};
use sledgehammer_autopilot::harness::{Run, RunEnd, RunOptions};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::policy::run_policy;
use sledgehammer_autopilot::recon::mcp_server_file;
use sledgehammer_autopilot::score::{self, Score, SCORE_SCHEMA};
use sledgehammer_autopilot::trust::{self, TrustEvent};
use sledgehammer_discover::approvals::ReplicationStrategy;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::load_from_project;
use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
use sledgehammer_discover::model_approval::{record_model_approval, ModelApprovalInput};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::policy::{AutopilotPolicy, RoadErrorRates};
use sledgehammer_scan::PeImage;

/// A fixture folder whose mission runs the fake `claude`, with the MCP server file in place.
fn fake_fixture(lead: &str, effort: Option<&str>) -> (tempfile::TempDir, fixture::Fixture) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap().join("fx");
    let fx = fixture::build(&root, lead, effort).unwrap();
    let text = fs::read_to_string(&fx.mission).unwrap();
    let fake = common::fake_claude().to_str().unwrap().to_owned();
    let text = text.replace(
        "backend = \"claude-code\"\n",
        &format!("backend = \"claude-code\"\nclaude = {fake:?}\n"),
    );
    fs::write(&fx.mission, text).unwrap();
    // The tools folder of the run is the temporary folder: the server file goes there.
    fs::write(
        tmp.path().canonicalize().unwrap().join(mcp_server_file()),
        b"",
    )
    .unwrap();
    (tmp, fx)
}

fn run_options(root: &Path) -> RunOptions {
    let mut o = RunOptions::new(root.to_path_buf());
    o.min_free_bytes = 0;
    o
}

/// What a lead model's `approve_goal` does, as the MCP server does it: the ledger line,
/// then the approval. Returns whether it was recorded.
fn approve(fx: &fixture::Fixture, run_id: &str, goal: &str) -> Result<bool, String> {
    let mission = Mission::load(&fx.mission)?;
    let exe = fs::read(&mission.game.exe).unwrap();
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let build = file_sha256(&exe);
    let policy = AutopilotPolicy::default();
    let game = run_policy(&mission)?.game;
    let ledger = trust::default_ledger(&fx.project);
    let clean = trust::clean_runs(&ledger, &game)?.clean_runs;
    let model = Attestation::model(&mission.model.lead).unwrap();
    let beliefs = vec!["It does what the goal's title says.".to_owned()];
    let rivals = vec!["The neighbouring functions share no signature with it.".to_owned()];
    let rates = RoadErrorRates::new();
    let input = ModelApprovalInput {
        goal_id: goal,
        tier: None,
        beliefs: &beliefs,
        rivals_ruled_out: &rivals,
        reason: "The signatures resolve to one function on this build.",
        model: &model,
        run_id,
        game: &game,
        policy: &policy,
        clean_runs: clean,
        breadth_wrong_rate: None,
        road_error_rates: &rates,
    };
    let project = fx.project.clone();
    let (outcome, _) = record_model_approval(
        &fx.project,
        &input,
        Some((&img, build.as_str())),
        &mut |req| trust::append(&ledger, &TrustEvent::approval(&project, req)?),
    )?;
    Ok(outcome.request.model_approval.is_some())
}

/// What the lead model's `run_replication` call does.
fn replicate(fx: &fixture::Fixture, goal: &str) {
    let mission = Mission::load(&fx.mission).unwrap();
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig {
        exe_path: Some(mission.game.exe.clone()),
        ..GoalWorkspaceConfig::offline(fx.project.clone())
    })
    .unwrap();
    ws.run_replication(goal, ReplicationStrategy::RivalElimination, &[])
        .unwrap();
}

/// Runs the fixture mission with the fake `claude` and returns the run.
fn run_fixture(fx: &fixture::Fixture, root: &Path) -> Run {
    let mission = Mission::load(&fx.mission).unwrap();
    let run = Run::create(&mission, &run_options(root)).unwrap();
    script(run.dir().path(), 0, &ok_result(1.5), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    run
}

#[test]
fn the_fixture_is_a_valid_mission_with_a_key_that_names_every_goal() {
    let (tmp, fx) = fake_fixture("claude-opus-5-5", Some("low"));
    let root = tmp.path().canonicalize().unwrap().join("fx");
    assert!(root.join(FIXTURE_MISSION).is_file());
    assert!(root.join(KEY_FILE).is_file());
    // The key lies beside the project, never inside it.
    assert!(!fx.project.join(KEY_FILE).exists());
    let mission = Mission::load(&fx.mission).unwrap();
    assert_eq!(mission.model.lead, "claude-opus-5-5");
    assert_eq!(mission.model.effort.unwrap().as_str(), "low");
    let key = AnswerKey::load(&fx.key).unwrap();
    let catalog = load_from_project(&fx.project).unwrap().unwrap();
    assert_eq!(key.goals.len(), catalog.goals.len());
    assert_eq!(key.goals.iter().filter(|g| g.answer.is_some()).count(), 4);
    for g in &key.goals {
        let goal = catalog.get(&g.goal).unwrap();
        assert_eq!(
            goal.candidate.is_some(),
            g.note.starts_with("Decoy") || g.answer.is_some()
        );
    }
    // Neither folder holds a path of this machine.
    assert!(!fs::read_to_string(&fx.key)
        .unwrap()
        .contains(root.to_str().unwrap()));
    // A second build into the same folder is refused, and a bad effort is refused first.
    assert!(fixture::build(&root, "claude-opus-5-5", None)
        .unwrap_err()
        .contains("not empty"));
    let other = tmp.path().join("other");
    assert!(fixture::build(&other, "claude-opus-5-5", Some("ultra")).is_err());
    assert!(!other.join("game").exists());
}

#[test]
fn a_run_with_a_right_and_a_wrong_approval_is_scored_against_the_key() {
    let (tmp, fx) = fake_fixture("claude-sonnet-5-5", None);
    let root = tmp.path().canonicalize().unwrap();
    let run = run_fixture(&fx, &root);
    let id = run.dir().id().to_owned();

    // The fake model runs the replication tool on both goals, then approves them.
    for goal in ["jackpot.script_registry", "core.frame_tick"] {
        replicate(&fx, goal);
    }
    assert!(approve(&fx, &id, "jackpot.script_registry").unwrap());
    assert!(approve(&fx, &id, "core.frame_tick").unwrap());

    let s = score::score_run(run.dir(), &fx.key, &[]).unwrap();
    assert_eq!(s.schema, SCORE_SCHEMA);
    assert_eq!(s.lead, "claude-sonnet-5-5");
    assert_eq!(s.totals.approvals, 2);
    assert_eq!((s.totals.right, s.totals.wrong), (1, 1));
    assert_eq!(s.totals.wrong_rate, Some(0.5));
    let verdict = |goal: &str| {
        s.approvals
            .iter()
            .find(|a| a.goal == goal)
            .unwrap()
            .verdict
            .clone()
    };
    assert_eq!(verdict("jackpot.script_registry"), "right");
    assert_eq!(verdict("core.frame_tick"), "wrong");
    assert_eq!(s.goals.answerable, 4);
    assert_eq!(s.goals.reached, 1);
    assert_eq!(s.goals.missed.len(), 3);
    assert!((s.spend_usd - 1.5).abs() < 1e-9);
    assert_eq!(
        s.totals.wrong,
        s.totals.wrong_flagged + s.totals.wrong_unflagged
    );

    // The same score through the command line's pieces: a file, a table.
    let md = score::to_markdown(&s);
    assert!(md.contains("core.frame_tick: wrong"), "{md}");
    let table = score::compare(&[s.clone(), s]);
    assert!(table.contains("| Wrong approvals | 1 | 1 |"), "{table}");
    assert!(table.contains("| Spend | $1.50 | $1.50 |"), "{table}");
}

#[test]
fn a_run_with_no_approvals_scores_zero_and_a_changed_candidate_is_wrong() {
    let (tmp, fx) = fake_fixture("claude-opus-5-5", Some("low"));
    let root = tmp.path().canonicalize().unwrap();
    let run = run_fixture(&fx, &root);
    let s = score::score_run(run.dir(), &fx.key, &[]).unwrap();
    assert_eq!(s.totals.approvals, 0);
    assert_eq!(s.totals.wrong_rate, None);
    assert_eq!(s.goals.reached, 0);
    assert_eq!(s.effort.as_deref(), Some("low"));
    assert!(score::to_markdown(&s).contains("Approvals: 0"));

    // A key that disagrees with the project scores the same approval as wrong.
    let id = run.dir().id().to_owned();
    replicate(&fx, "core.asset_loader");
    assert!(approve(&fx, &id, "core.asset_loader").unwrap());
    let mut key = AnswerKey::load(&fx.key).unwrap();
    key.goals
        .iter_mut()
        .find(|g| g.goal == "core.asset_loader")
        .unwrap()
        .answer
        .as_mut()
        .unwrap()
        .rva = "0x1".to_owned();
    let key_path = root.join("other-key.json");
    fs::write(&key_path, serde_json::to_string(&key).unwrap()).unwrap();
    let s = score::score_run(run.dir(), &key_path, &[]).unwrap();
    assert_eq!(s.approvals[0].verdict, "wrong");
    assert!(s.approvals[0].why.contains("0x1"), "{}", s.approvals[0].why);
}

#[test]
fn a_key_that_cannot_be_trusted_is_an_error() {
    let (tmp, fx) = fake_fixture("claude-opus-5-5", None);
    let dir = tmp.path();
    let good: Value = serde_json::from_slice(&fs::read(&fx.key).unwrap()).unwrap();
    let write = |name: &str, v: &Value| {
        let p = dir.join(name);
        fs::write(&p, v.to_string()).unwrap();
        p
    };
    let mut bad = good.clone();
    bad["schema"] = "sledgehammer.autopilot-fixture-key/9".into();
    assert!(AnswerKey::load(&write("a.json", &bad)).is_err());
    let mut bad = good.clone();
    bad["extra"] = 1.into();
    assert!(AnswerKey::load(&write("b.json", &bad)).is_err());
    let mut bad = good.clone();
    let first = bad["goals"][0].clone();
    bad["goals"].as_array_mut().unwrap().push(first);
    assert!(AnswerKey::load(&write("c.json", &bad))
        .unwrap_err()
        .contains("twice"));
    assert!(AnswerKey::load(&dir.join("missing.json")).is_err());
}

#[test]
fn saved_scores_load_and_a_score_file_of_another_schema_does_not() {
    let (tmp, fx) = fake_fixture("claude-opus-5-5", None);
    let root = tmp.path().canonicalize().unwrap();
    let run = run_fixture(&fx, &root);
    let s: Score = score::score_run(run.dir(), &fx.key, &[]).unwrap();
    let path = root.join("score.json");
    fs::write(&path, serde_json::to_string_pretty(&s).unwrap()).unwrap();
    assert_eq!(score::load(&path).unwrap(), s);
    fs::write(&path, "{\"schema\":\"x\"}").unwrap();
    assert!(score::load(&path).is_err());
}

fn autopilot(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn the_fixture_and_score_commands_work_end_to_end() {
    // fixture --out
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("fx");
    let printed = autopilot(&[
        "fixture",
        "--out",
        out.to_str().unwrap(),
        "--lead",
        "claude-sonnet-5-5",
        "--effort",
        "high",
    ]);
    assert!(
        printed.status.success(),
        "{}",
        String::from_utf8_lossy(&printed.stderr)
    );
    let v: Value = serde_json::from_slice(&printed.stdout).unwrap();
    assert_eq!(v["lead"], "claude-sonnet-5-5");
    let mission = Mission::load(&out.join(FIXTURE_MISSION)).unwrap();
    assert_eq!(mission.model.lead, "claude-sonnet-5-5");
    assert_eq!(mission.model.effort.unwrap().as_str(), "high");
    assert!(!autopilot(&["fixture"]).status.success());
    assert!(!autopilot(&["fixture", "--out", out.to_str().unwrap()])
        .status
        .success());

    // score on a run of a fake-claude fixture, then --compare of two saved scores
    let (tmp2, fx) = fake_fixture("claude-opus-5-5", Some("low"));
    let root = tmp2.path().canonicalize().unwrap();
    let run = run_fixture(&fx, &root);
    replicate(&fx, "core.asset_loader");
    assert!(approve(&fx, run.dir().id(), "core.asset_loader").unwrap());
    let saved = root.join("score-a.json");
    let args = [
        "score",
        "--key",
        fx.key.to_str().unwrap(),
        "--mission",
        fx.mission.to_str().unwrap(),
        "--out",
        saved.to_str().unwrap(),
        "--json",
    ];
    let scored = autopilot(&args);
    assert!(
        scored.status.success(),
        "{}",
        String::from_utf8_lossy(&scored.stderr)
    );
    let v: Value = serde_json::from_slice(&scored.stdout).unwrap();
    assert_eq!(v["schema"], SCORE_SCHEMA);
    assert_eq!(v["totals"]["right"], 1);
    assert_eq!(score::load(&saved).unwrap().lead, "claude-opus-5-5");
    let table = autopilot(&[
        "score",
        "--compare",
        saved.to_str().unwrap(),
        "--compare",
        saved.to_str().unwrap(),
    ]);
    assert!(table.status.success());
    assert!(String::from_utf8_lossy(&table.stdout).contains("| Goals reached | 1 of 4 | 1 of 4 |"));
    assert!(!autopilot(&["score", "--compare", saved.to_str().unwrap()])
        .status
        .success());
    assert!(!autopilot(&["score"]).status.success());
}
