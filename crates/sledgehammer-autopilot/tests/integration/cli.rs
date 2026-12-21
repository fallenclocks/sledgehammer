//! The `sledgehammer-autopilot` command, end to end on a generated fixture.

use crate::common;
use std::path::Path;
use std::process::{Command, Output};

use common::World;
use serde_json::Value;
use sledgehammer_autopilot::cli::{PLAN_SCHEMA, REPORT_SCHEMA};
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::rundir::{runs_root, RunDir, RunStatus};

fn autopilot(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

fn json_of(out: &Output) -> Value {
    assert!(
        out.status.code().is_some(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn init_writes_a_template_and_keeps_an_existing_file() {
    let w = World::new("Game.exe");
    let path = w.root.join("new.toml");
    let p = path.to_str().unwrap();
    let exe = w.exe.to_str().unwrap();
    let project = w.project.to_str().unwrap();
    let out = autopilot(
        &w.root,
        &["init", "--mission", p, "--exe", exe, "--project", project],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("backend = \"claude-code\""));
    sledgehammer_autopilot::mission::Mission::load(&path).unwrap();

    let again = autopilot(&w.root, &["init", "--mission", p]);
    assert_eq!(again.status.code(), Some(1));
    assert!(stderr(&again).contains("--force"));
    let forced = autopilot(&w.root, &["init", "--mission", p, "--force"]);
    assert_eq!(forced.status.code(), Some(0));
    // Without --exe and --project the template keeps placeholders, which plan refuses.
    let plan = autopilot(&w.root, &["plan", "--mission", p]);
    assert_eq!(plan.status.code(), Some(1));
    assert!(stderr(&plan).contains("placeholder"), "{}", stderr(&plan));
}

#[test]
fn plan_reports_and_changes_nothing() {
    let w = World::new("Game.exe");
    let out = autopilot(&w.root, &["plan"]);
    let v = json_of(&out);
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["schema"], PLAN_SCHEMA);
    assert_eq!(v["preflight"]["ok"], true, "{v}");
    assert_eq!(v["live"]["allowed"], false);
    assert_eq!(v["live"]["refusals"][0]["rule"], "consent_never");
    assert_eq!(v["recon"]["opaque_ranges"][0]["section"], ".packed");
    // The first pass is planned goal by goal, and nothing is written for it.
    assert_eq!(v["first_pass"]["backend"], "none");
    assert!(v["first_pass"]["index"]
        .as_str()
        .unwrap()
        .contains("would index"));
    assert_eq!(v["first_pass"]["goals"].as_array().unwrap().len(), 9);
    assert!(!w.project.join("project.json").exists());
    assert!(!runs_root(&w.project).exists());
}

#[test]
fn a_claude_code_plan_shows_the_first_pass_before_the_lead() {
    let w = World::new("Game.exe");
    w.write_mission("[model]\nbackend = \"claude-code\"\n");
    let out = autopilot(&w.root, &["plan"]);
    let v = json_of(&out);
    assert_eq!(v["first_pass"]["backend"], "claude-code", "{v}");
    assert_eq!(v["first_pass"]["goals"].as_array().unwrap().len(), 9);
    let work = v["run_would"][3].as_str().unwrap();
    assert!(
        work.starts_with("S2-S4: the deterministic first pass") && work.contains("lead model"),
        "{work}"
    );
    assert!(!runs_root(&w.project).exists());
}

#[test]
fn run_status_report_and_a_second_run() {
    let w = World::new("Game.exe");
    let out = autopilot(&w.root, &["run"]);
    let v = json_of(&out);
    assert_eq!(out.status.code(), Some(0), "{v}\n{}", stderr(&out));
    assert_eq!(v["end"]["end"], "finished");
    assert_eq!(v["resumed"], false);
    let first = v["run_id"].as_str().unwrap().to_owned();
    let dir = RunDir::open_id(&w.project, &first).unwrap();
    for file in ["mission.toml", "recon.json", "state.json", "journal.jsonl"] {
        assert!(dir.path().join(file).is_file(), "{file}");
    }

    let status = json_of(&autopilot(&w.root, &["status"]));
    assert_eq!(status["status"], "finished");
    assert_eq!(status["driver_running"], false);
    let report = json_of(&autopilot(&w.root, &["report", "--run", &first, "--json"]));
    assert_eq!(report["schema"], REPORT_SCHEMA);
    assert_eq!(report["status"], "finished");
    assert!(report["stages"].as_array().unwrap().len() > 3, "{report}");
    assert!(dir.path().join("report.md").is_file());
    assert!(dir.path().join("report.json").is_file());
    let md = autopilot(&w.root, &["report", "--run", &first]);
    assert_eq!(md.status.code(), Some(0), "{}", stderr(&md));
    assert!(String::from_utf8_lossy(&md.stdout).starts_with("# Autopilot run "));

    // A finished run cannot be paused; the next run is a new one.
    let pause = autopilot(&w.root, &["pause"]);
    assert_eq!(pause.status.code(), Some(1));
    let again = json_of(&autopilot(&w.root, &["run"]));
    assert_ne!(again["run_id"], first);
}

#[test]
fn an_interrupted_run_is_paused_resumed_or_stopped() {
    let w = World::new("Game.exe");
    let mut opts = RunOptions::new(w.root.clone());
    opts.min_free_bytes = 0;
    // A run whose process died after it started.
    let run = Run::create(&w.mission(), &opts).unwrap();
    let id = run.dir().id().to_owned();
    drop(run);

    let status = json_of(&autopilot(&w.root, &["status"]));
    assert_eq!(status["status"], "running");
    assert_eq!(status["driver_running"], false);
    let paused = json_of(&autopilot(&w.root, &["pause"]));
    assert_eq!(paused["status"], "paused");
    let dir = RunDir::open_id(&w.project, &id).unwrap();
    assert_eq!(dir.read_state().unwrap().status, RunStatus::Paused);
    assert!(dir.flags().pause);

    assert_eq!(autopilot(&w.root, &["resume"]).status.code(), Some(1));
    assert!(dir.flags().pause);

    // `run` resumes the paused run, clears the flag and finishes it.
    let out = autopilot(&w.root, &["run"]);
    let v = json_of(&out);
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["run_id"], id.as_str());
    assert_eq!(v["resumed"], true);
    assert!(!dir.flags().pause);

    // A stopped run is not resumed.
    let run = Run::create(&w.mission(), &opts).unwrap();
    let id = run.dir().id().to_owned();
    drop(run);
    let stopped = json_of(&autopilot(&w.root, &["stop"]));
    assert_eq!(stopped["status"], "stopped");
    let next = json_of(&autopilot(&w.root, &["run"]));
    assert_ne!(next["run_id"], id.as_str());
    assert_eq!(next["resumed"], false);
    let resume_stopped = autopilot(&w.root, &["run", "--run", &id]);
    assert_eq!(resume_stopped.status.code(), Some(1));
    assert!(stderr(&resume_stopped).contains("stopped"));
}

#[test]
fn backends_that_are_not_built_and_bad_arguments() {
    let w = World::new("Game.exe");
    w.write_mission("[model]\nbackend = \"api\"\n");
    let out = autopilot(&w.root, &["run"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("not built yet"), "{}", stderr(&out));
    assert!(!runs_root(&w.project).exists());

    assert_eq!(autopilot(&w.root, &["fly"]).status.code(), Some(1));
    assert_eq!(
        autopilot(&w.root, &["run", "--bogus"]).status.code(),
        Some(1)
    );
    assert_eq!(
        autopilot(&w.root, &["run", "--new", "--run", "x"])
            .status
            .code(),
        Some(1)
    );
    assert_eq!(autopilot(&w.root, &["--help"]).status.code(), Some(0));
    assert_eq!(autopilot(&w.root, &[]).status.code(), Some(1));
}
