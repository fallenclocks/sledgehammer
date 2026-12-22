//! The run's Autopilot policy: the framework's `[profiles.autopilot]`, a mission `[policy]`
//! that may only make it stricter, the consent ceiling, and `policy.json` in the run folder.

use crate::common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use common::World;
use serde_json::Value;
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::policy::{
    read_run_policy, run_policy, PolicySource, RUN_POLICY_SCHEMA,
};
use sledgehammer_autopilot::rundir::runs_root;
use sledgehammer_autopilot::trust::default_ledger;
use sledgehammer_discover::policy::{ApprovalTier, AutopilotPolicy, CarryOnPatch, ConsentCeiling};

/// A framework whose policy is stricter than the defaults on every key.
const FRAMEWORK: &str = r#"schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "Game.exe"

[profiles.autopilot]
schema = "sledgehammer.autopilot-policy/1"
model_may_approve = ["breadth", "contract"]
contract_after_clean_runs = 4
carry_on_patch = "off"
flag_without_semantic_road = true
max_road_error_ppm = 500
breadth_wrong_rate_ceiling = 0.005
consent_ceiling = "ask"
"#;

fn autopilot(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A world with the framework above, and a mission naming it with `extra` appended.
fn world(manifest: &str, extra: &str) -> World {
    let w = World::new("Game.exe");
    let fw = w.root.join("fw");
    fs::create_dir_all(&fw).unwrap();
    fs::write(fw.join("sledgehammer.toml"), manifest).unwrap();
    write(&w, extra);
    w
}

fn write(w: &World, extra: &str) {
    w.write_mission(&format!(
        "framework = {:?}\nprofile = \"mini-rpg\"\n[goals]\nsources = [\"starter_pack\"]\n{extra}",
        w.root.join("fw").to_str().unwrap()
    ));
}

fn options(id: &str) -> RunOptions {
    let mut o = RunOptions::new(std::env::temp_dir());
    o.min_free_bytes = 0;
    o.run_id = Some(id.to_owned());
    o
}

#[test]
fn a_run_keeps_the_framework_policy_tightened_by_the_mission() {
    let w = world(
        FRAMEWORK,
        "[policy]\nmodel_may_approve = [\"breadth\"]\ncontract_after_clean_runs = 6\n",
    );
    let run = Run::create(&w.mission(), &options("run-1")).unwrap();
    let kept = read_run_policy(run.dir()).unwrap();
    assert_eq!(kept.schema, RUN_POLICY_SCHEMA);
    assert_eq!(kept.source, PolicySource::FrameworkSection);
    assert_eq!(kept.framework_id.as_deref(), Some("mini-ext"));
    assert_eq!(kept.profile_id.as_deref(), Some("mini-rpg"));
    assert_eq!(kept.game, "profile:mini-rpg");
    assert_eq!(kept.trust_ledger, default_ledger(&w.project));
    assert_eq!(
        kept.framework.model_may_approve,
        vec![ApprovalTier::Breadth, ApprovalTier::Contract]
    );
    assert_eq!(
        kept.effective.model_may_approve,
        vec![ApprovalTier::Breadth]
    );
    assert_eq!(kept.effective.contract_after_clean_runs, 6);
    // Keys the mission leaves out keep the framework's values.
    assert_eq!(kept.effective.carry_on_patch, CarryOnPatch::Off);
    assert_eq!(kept.effective.consent_ceiling, ConsentCeiling::Ask);
    assert_eq!(
        kept.stricter,
        vec!["model_may_approve", "contract_after_clean_runs"]
    );

    // `plan` shows the same policy and the game's clean runs.
    let out = autopilot(&w.root, &["plan"]);
    let plan: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        plan["policy"]["effective"]["contract_after_clean_runs"], 6,
        "{plan}"
    );
    assert_eq!(plan["policy"]["game"], "profile:mini-rpg");
    assert_eq!(plan["policy"]["clean_runs"], 0);
    assert_eq!(plan["policy"]["contract_waits_for_owner"], true);
    let out = autopilot(&w.root, &["trust"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let trust: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(trust["trust"]["clean_runs"], 0);
    assert_eq!(trust["trust"]["runs"], serde_json::json!([]));
}

#[test]
fn plan_and_run_refuse_a_mission_that_loosens_any_key() {
    for (table, key) in [
        (
            "model_may_approve = [\"breadth\", \"patch_carry\"]",
            "model_may_approve",
        ),
        ("contract_after_clean_runs = 3", "contract_after_clean_runs"),
        ("carry_on_patch = \"two_roads\"", "carry_on_patch"),
        (
            "flag_without_semantic_road = false",
            "flag_without_semantic_road",
        ),
        ("max_road_error_ppm = 501", "max_road_error_ppm"),
        (
            "breadth_wrong_rate_ceiling = 0.01",
            "breadth_wrong_rate_ceiling",
        ),
        ("consent_ceiling = \"standing\"", "consent_ceiling"),
        ("confirm_own_trials = true", "confirm_own_trials"),
    ] {
        let w = world(FRAMEWORK, &format!("[policy]\n{table}\n"));
        for command in ["plan", "run"] {
            let out = autopilot(&w.root, &[command]);
            assert_eq!(out.status.code(), Some(1), "{command} {key}");
            let err = stderr(&out);
            assert!(
                err.contains(&format!("[policy] {key} = ")) && err.contains("loosen"),
                "{command} {key}: {err}"
            );
        }
        assert!(!runs_root(&w.project).exists(), "{key}: no run folder");
        assert!(Run::create(&w.mission(), &options("run-1"))
            .unwrap_err()
            .contains(key));
    }
}

#[test]
fn live_consent_may_not_exceed_the_ceiling() {
    let live = "launcher = \"launch.exe\"\nsave_dirs = [\"{Documents}/Saves\"]\n";
    let standing = format!("[live]\nconsent = \"standing\"\nquiet_hours = \"01:00-07:00\"\n{live}");
    let w = world(FRAMEWORK, &standing);
    for command in ["plan", "run"] {
        let out = autopilot(&w.root, &[command]);
        assert_eq!(out.status.code(), Some(1), "{command}");
        let err = stderr(&out);
        assert!(
            err.contains("[live] consent = \"standing\"")
                && err.contains("consent_ceiling = \"ask\""),
            "{command}: {err}"
        );
    }
    // Consent at the ceiling is fine; a mission may lower the ceiling below its own consent
    // only by lowering the consent too.
    write(&w, &format!("[live]\nconsent = \"ask\"\n{live}"));
    run_policy(&w.mission()).unwrap();
    write(
        &w,
        &format!("[live]\nconsent = \"ask\"\n{live}[policy]\nconsent_ceiling = \"never\"\n"),
    );
    assert!(run_policy(&w.mission())
        .unwrap_err()
        .contains("consent_ceiling = \"never\""));
}

#[test]
fn without_a_section_or_a_framework_the_defaults_apply() {
    let manifest = FRAMEWORK
        .split_once("[profiles.autopilot]")
        .map(|(head, _)| head.to_owned())
        .unwrap();
    let w = world(&manifest, "");
    let policy = run_policy(&w.mission()).unwrap();
    assert_eq!(policy.source, PolicySource::FrameworkDefaults);
    assert_eq!(policy.effective, AutopilotPolicy::default());

    let plain = World::new("Game.exe");
    let run = Run::create(&plain.mission(), &options("run-1")).unwrap();
    let kept = read_run_policy(run.dir()).unwrap();
    assert_eq!(kept.source, PolicySource::NoFramework);
    assert_eq!(kept.effective, AutopilotPolicy::default());
    assert!(kept.game.starts_with("project:"), "{}", kept.game);
    assert_eq!(kept.game.len(), "project:".len() + 16);
    assert!(!kept.game.contains('/'));

    // A shared ledger named by the mission.
    plain.write_mission("trust_ledger = \"shared/trust.jsonl\"\n");
    let shared = run_policy(&plain.mission()).unwrap();
    assert_eq!(
        shared.trust_ledger,
        plain.root.join("shared").join("trust.jsonl")
    );
}

#[test]
fn an_invalid_framework_policy_stops_plan_and_run() {
    let bad = FRAMEWORK.replace("consent_ceiling = \"ask\"", "consent_ceiling = \"always\"");
    let w = world(&bad, "");
    for command in ["plan", "run"] {
        let out = autopilot(&w.root, &[command]);
        assert_eq!(out.status.code(), Some(1), "{command}");
        assert!(
            stderr(&out).contains("[profiles.autopilot]"),
            "{}",
            stderr(&out)
        );
    }
    let unknown = format!("{FRAMEWORK}approve_everything = true\n");
    let w = world(&unknown, "");
    let out = autopilot(&w.root, &["plan"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("approve_everything"),
        "{}",
        stderr(&out)
    );
}
