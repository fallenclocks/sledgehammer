//! Autonomous live behavioral / canary verification tests (AP-17).
//!
//! Exercises `Step::Canary` through `run_recipe` in an Autopilot run against `SimGame`:
//! * Differential canary pass promotes `Lead -> ObservedLive`, satisfies
//!   `semantic_road_checked`, and reaches `JudgementTier::HighConfidenceReady`.
//! * Background firing, competing-action firing, and rival ties fail/inconclusive cleanly,
//!   disarm every stub, and never attach `LiveCanary` evidence.
//! * Cadence canary verifies continuous functions (frame tick) against silent rivals.
//! * Mid-check hazards disarm before session teardown; disarm failures latch the stop flag.
//! * Opaque-section RVAs are refused by the fence before `canary_arm` is ever sent.

use crate::common;
use std::fs;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{Entry, Status, HAZARD_STEP};
use sledgehammer_autopilot::recipe::{CANARY_CHECK_LINE, CANARY_DISARM_FAILED_LINE};
use sledgehammer_discover::approvals::{
    judge_goal, read_replications, JudgementTier, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{
    load_from_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate,
    GoalStatus,
};
use sledgehammer_scan::{BytePattern, Signature, TargetKind};

use common::sim_game::{SimOptions, SimWorld, MAP_WISH};

fn run(w: &mut SimWorld, recipe: &Value) -> (bool, Value) {
    let r = w.call("run_recipe", &json!({ "recipe": recipe }));
    let error = r["isError"] == true;
    let out = if error {
        let text = r["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }))
    } else {
        r["structuredContent"].clone()
    };
    (error, out)
}

fn lines<'a>(journal: &'a [Entry], step: &str) -> Vec<&'a Entry> {
    journal.iter().filter(|e| e.step == step).collect()
}

/// Attaches a verified `Lead` Function candidate to `goal_id` with two orthogonal
/// structural signature families so that before live verification the goal sits cleanly
/// at `NeedsHumanJudgement` (structural roads only, `semantic_road_checked == false`).
fn attach_verified_function_lead(w: &mut SimWorld, goal_id: &str, rva: u32) {
    let mut catalog = load_from_project(&w.project()).unwrap().unwrap();
    let build = catalog.build.clone();
    let rev = catalog.project_revision.clone();
    let goal = catalog.get_mut(goal_id).expect("goal exists");
    goal.status = GoalStatus::Lead;
    goal.candidate = Some(GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(rva),
        fn_rva: None,
        field_spec: None,
        contract: None,
        hook_mechanism: None,
        icf_shared: false,
        signatures: vec![
            Signature::Pattern {
                pattern: BytePattern::parse("48 89 5C 24 08").unwrap(),
                offset: 0,
                rip: None,
            },
            Signature::StringRef {
                string: "sim_anchor".into(),
                offset: 0,
                rip: None,
            },
        ],
        verified_build: Some(build.clone()),
        verification_errors: Vec::new(),
        counterevidence: Some(
            "Checked rival dispatcher in the same subsystem; needs live behavioral confirmation to separate handler from callers.".into(),
        ),
    });
    goal.evidence.push(EvidenceItem {
        id: format!("static:{goal_id}:0x{rva:X}"),
        kind: EvidenceKind::StaticAnchor,
        stance: EvidenceStance::Supporting,
        summary: "Static call-graph anchor verified in offline index.".into(),
        source_ref: format!("fn:0x{rva:08X}"),
        build,
        project_revision: rev,
        target_value: Some(rva),
        stale: false,
        attested_by: Some(Attestation::tool(tool_names::PROPAGATE, "0.1.0").unwrap()),
    });
    save_to_project(&w.project(), &catalog).unwrap();
}

fn judge(w: &SimWorld, goal_id: &str) -> sledgehammer_discover::approvals::GoalJudgement {
    let catalog = load_from_project(&w.project()).unwrap().unwrap();
    let goal = catalog.get(goal_id).unwrap();
    let reps = read_replications(&w.project()).unwrap();
    judge_goal(&catalog, goal, &reps)
}

#[test]
fn differential_canary_pass_promotes_to_observed_live_and_high_confidence_ready() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-diff-pass", opts);
    let map_fn = w.exe.action_fn("map.open");
    let shop_fn = w.exe.action_fn("shop.open");
    attach_verified_function_lead(&mut w, MAP_WISH, map_fn);

    // Before the canary: structural roads exist, but no semantic road yet.
    let before = judge(&w, MAP_WISH);
    assert!(!before.semantic_road_checked, "{before:?}");
    assert_eq!(
        before.tier,
        JudgementTier::NeedsSelfReplication,
        "{before:?}"
    );

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "differential",
                "candidate_rva": format!("{map_fn:#x}"),
                "rivals": [format!("{shop_fn:#x}")],
                "action": "map.open",
                "after_action": "map.close",
                "competing": ["shop.open"],
                "expect_screen": "map",
                "repeats": 2,
                "window_ms": 100
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    // Canaries were disarmed cleanly.
    assert!(w.game.with(|g| g.canary_armed.is_empty()));
    assert!(w.game.cmds().iter().any(|c| c == "canary_disarm"));

    let step = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["do"] == "canary")
        .map(|s| s["found"].clone())
        .unwrap();
    assert_eq!(step["passed"], true, "{step}");
    assert_eq!(step["disarmed"], true, "{step}");
    assert_eq!(step["goal_status"], "observed_live", "{step}");
    assert!(step["attested_by"]
        .as_str()
        .unwrap()
        .starts_with("tool:mcp-live-canary@"));

    // Goal is ObservedLive with LiveCanary evidence, and judge now reaches HighConfidenceReady!
    let catalog = load_from_project(&w.project()).unwrap().unwrap();
    let goal = catalog.get(MAP_WISH).unwrap();
    assert_eq!(goal.status, GoalStatus::ObservedLive);
    let ev = goal
        .evidence
        .iter()
        .find(|e| e.kind == EvidenceKind::LiveCanary)
        .expect("LiveCanary evidence attached");
    assert_eq!(ev.id, format!("canary:{MAP_WISH}:0x{map_fn:X}"));
    assert_eq!(ev.source_ref, format!("canary:fn:0x{map_fn:08X}"));
    assert_eq!(ev.target_value, Some(map_fn));

    let reps = read_replications(&w.project()).unwrap();
    let rep = reps
        .iter()
        .find(|r| r.strategy == ReplicationStrategy::LiveCanary)
        .expect("LiveCanary replication recorded");
    assert_eq!(rep.outcome, ReplicationOutcome::Confirmed);
    assert_eq!(rep.checked_rva, Some(map_fn));

    let after = judge(&w, MAP_WISH);
    assert!(after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::HighConfidenceReady, "{after:?}");

    // Journal contains canary_check Started+Done and never leaks raw RVAs.
    let journal = w.journal();
    let check_lines = lines(&journal, CANARY_CHECK_LINE);
    assert_eq!(check_lines.len(), 2, "{check_lines:?}");
    assert_eq!(check_lines[0].status, Status::Started);
    assert_eq!(check_lines[1].status, Status::Done);
    let raw_journal = fs::read_to_string(w.run.journal().path()).unwrap();
    assert!(!raw_journal.contains(&format!("{map_fn:#x}")));
    assert!(!raw_journal.contains(&format!("{shop_fn:#x}")));
    for entry in &journal {
        for field in [entry.note.as_deref(), entry.goal.as_deref()]
            .into_iter()
            .flatten()
        {
            assert!(!field.contains(&format!("{map_fn:x}")), "{field}");
            assert!(!field.contains(&format!("{shop_fn:x}")), "{field}");
        }
    }
}

#[test]
fn differential_canary_fails_on_background_firing_and_disarms() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-bg-fail", opts);
    let bg_fn = w.exe.background[0];
    attach_verified_function_lead(&mut w, MAP_WISH, bg_fn);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "differential",
                "action": "map.open",
                "after_action": "map.close",
                "competing": ["shop.open"],
                "repeats": 1,
                "window_ms": 100
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(
        error,
        "background function must fail differential canary: {out}"
    );
    assert!(out.to_string().contains("idle negative baseline"), "{out}");
    assert!(w.game.with(|g| g.canary_armed.is_empty()));

    let after = judge(&w, MAP_WISH);
    assert!(!after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::NeedsHumanJudgement, "{after:?}");

    let reps = read_replications(&w.project()).unwrap();
    let rep = reps
        .iter()
        .find(|r| r.strategy == ReplicationStrategy::LiveCanary)
        .expect("failed replication recorded");
    assert_eq!(rep.outcome, ReplicationOutcome::Failed);
}

#[test]
fn differential_canary_fails_on_competing_firing_and_disarms() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-competing-fail", opts);
    let map_fn = w.exe.action_fn("map.open");
    attach_verified_function_lead(&mut w, MAP_WISH, map_fn);
    // Simulate shared dispatcher: shop.open also triggers map_fn.
    w.game
        .with(|g| g.canary_extra_runs.push(("shop.open".into(), map_fn)));

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "differential",
                "action": "map.open",
                "after_action": "map.close",
                "competing": ["shop.open"],
                "repeats": 1,
                "window_ms": 100
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "shared dispatcher must fail competing check: {out}");
    assert!(
        out.to_string().contains("competing control action"),
        "{out}"
    );
    assert!(w.game.with(|g| g.canary_armed.is_empty()));
    assert!(!judge(&w, MAP_WISH).semantic_road_checked);
}

#[test]
fn differential_canary_is_inconclusive_on_rival_tie_and_disarms() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-rival-tie", opts);
    let map_fn = w.exe.action_fn("map.open");
    let rival_fn = w.exe.action_fn("spend");
    attach_verified_function_lead(&mut w, MAP_WISH, map_fn);
    // Rival also fires identically on map.open.
    w.game
        .with(|g| g.canary_extra_runs.push(("map.open".into(), rival_fn)));

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "differential",
                "rivals": [format!("{rival_fn:#x}")],
                "action": "map.open",
                "after_action": "map.close",
                "competing": ["shop.open"],
                "repeats": 1,
                "window_ms": 100
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "rival tie must not pass: {out}");
    assert!(out.to_string().contains("matched identically"), "{out}");
    assert!(w.game.with(|g| g.canary_armed.is_empty()));
    assert!(!judge(&w, MAP_WISH).semantic_road_checked);

    let reps = read_replications(&w.project()).unwrap();
    let rep = reps
        .iter()
        .find(|r| r.strategy == ReplicationStrategy::LiveCanary)
        .expect("inconclusive replication recorded");
    assert_eq!(rep.outcome, ReplicationOutcome::Inconclusive);
}

#[test]
fn cadence_canary_verifies_continuous_frame_tick_and_reaches_high_confidence_ready() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-cadence-pass", opts);
    let tick_fn = w.exe.background[0];
    let silent_rival = w.exe.action_fn("map.open");
    attach_verified_function_lead(&mut w, MAP_WISH, tick_fn);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "cadence",
                "rivals": [format!("{silent_rival:#x}")],
                "window_ms": 100,
                "min_hits": 30,
                "max_hits": 120
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert!(w.game.with(|g| g.canary_armed.is_empty()));

    let after = judge(&w, MAP_WISH);
    assert!(after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::HighConfidenceReady, "{after:?}");
}

#[test]
fn canary_disarms_before_hazard_teardown() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-hazard", opts);
    let map_fn = w.exe.action_fn("map.open");
    attach_verified_function_lead(&mut w, MAP_WISH, map_fn);
    w.game.with(|g| g.canary_hazard_on_play = true);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "differential",
                "action": "map.open",
                "repeats": 1,
                "window_ms": 100
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(
        out.to_string().contains("all canaries were disarmed first"),
        "{out}"
    );

    // Disarm MUST happen before guarded_end!
    let cmds = w.game.cmds();
    let disarm_pos = cmds
        .iter()
        .rposition(|c| c == "canary_disarm")
        .expect("disarmed");
    let end_pos = cmds
        .iter()
        .rposition(|c| c == "guarded_end")
        .expect("ended");
    assert!(disarm_pos < end_pos, "cmds: {cmds:?}");
    assert!(w.game.with(|g| g.canary_armed.is_empty()));
}

#[test]
fn canary_disarm_failure_latches_stop_flag_and_journals_hazard() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-disarm-fail", opts);
    let tick_fn = w.exe.background[0];
    attach_verified_function_lead(&mut w, MAP_WISH, tick_fn);
    w.game.with(|g| g.canary_disarm_fails = true);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "cadence",
                "window_ms": 100,
                "min_hits": 1
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(out.to_string().contains("could not be disarmed"), "{out}");

    let journal = w.journal();
    assert!(
        !lines(&journal, CANARY_DISARM_FAILED_LINE).is_empty(),
        "{journal:?}"
    );
    assert!(!lines(&journal, HAZARD_STEP).is_empty(), "{journal:?}");
    assert!(
        w.run.dir().flags().stop,
        "stop flag must be latched on disarm failure"
    );
}

#[test]
fn canary_refuses_opaque_code_range_before_arming() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-opaque-refusal", opts);
    let opaque_rva = w.exe.packed_writer;
    attach_verified_function_lead(&mut w, MAP_WISH, opaque_rva);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "cadence",
                "window_ms": 100,
                "min_hits": 1
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(out.to_string().contains("opaque code range"), "{out}");
    // Never even sent canary_arm to the game!
    assert!(!w.game.cmds().iter().any(|c| c == "canary_arm"));
}

#[test]
fn boot_canary_verifies_startup_registrar_and_reaches_high_confidence_ready() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-boot-pass", opts);
    let init_fn = w.exe.action_fn("continue");
    let silent_rival = w.exe.action_fn("shop.open");
    attach_verified_function_lead(&mut w, MAP_WISH, init_fn);
    w.game
        .with(|g| g.boot_canary_counts = vec![(init_fn, 1), (silent_rival, 0)]);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "mode": "boot",
                "rivals": [format!("{silent_rival:#x}")],
                "min_hits": 1
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    // Boot mode is read-only from status and never calls canary_arm.
    assert!(!w.game.cmds().iter().any(|c| c == "canary_arm"));

    let after = judge(&w, MAP_WISH);
    assert!(after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::HighConfidenceReady, "{after:?}");
}

#[test]
fn batch_canary_verifies_multiple_goals_in_one_session() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-batch-pass", opts);
    let tick_fn = w.exe.background[0];
    let init_fn = w.exe.action_fn("continue");
    let second_goal = "ui.shop.open";

    attach_verified_function_lead(&mut w, MAP_WISH, tick_fn);
    attach_verified_function_lead(&mut w, second_goal, init_fn);
    w.game.with(|g| g.boot_canary_counts = vec![(init_fn, 1)]);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "canary",
                "goal_id": MAP_WISH,
                "mode": "cadence",
                "window_ms": 100,
                "min_hits": 10
            },
            {
                "do": "canary",
                "goal_id": second_goal,
                "mode": "boot",
                "min_hits": 1
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    let first = judge(&w, MAP_WISH);
    let second = judge(&w, second_goal);
    assert!(first.semantic_road_checked, "{first:?}");
    assert_eq!(first.tier, JudgementTier::HighConfidenceReady, "{first:?}");
    assert!(second.semantic_road_checked, "{second:?}");
    assert_eq!(
        second.tier,
        JudgementTier::HighConfidenceReady,
        "{second:?}"
    );
}

#[test]
fn a_control_the_game_ignored_never_vouches_for_the_candidate() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-deaf-control", opts);
    let map_fn = w.exe.action_fn("map.open");
    attach_verified_function_lead(&mut w, MAP_WISH, map_fn);
    w.game.with(|g| g.deaf_to = Some("shop.open"));
    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [{
            "do": "canary", "mode": "differential", "action": "map.open",
            "after_action": "map.close", "competing": ["shop.open"],
            "expect_screen": "map", "repeats": 2, "window_ms": 100
        }]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.contains("after shop.open showed screen 'hud'"), "{why}");
    assert!(w.game.with(|g| g.canary_armed.is_empty()));
    let catalog = load_from_project(&w.project()).unwrap().unwrap();
    assert_eq!(catalog.get(MAP_WISH).unwrap().status, GoalStatus::Lead);
}

#[test]
fn a_candidate_that_ran_for_an_ignored_control_still_counts_against_it() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("canary-deaf-ran", opts);
    let map_fn = w.exe.action_fn("map.open");
    attach_verified_function_lead(&mut w, MAP_WISH, map_fn);
    w.game.with(|g| {
        g.deaf_to = Some("shop.open");
        g.canary_extra_runs.push(("shop.open".into(), map_fn));
    });
    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [{
            "do": "canary", "mode": "differential", "action": "map.open",
            "after_action": "map.close", "competing": ["shop.open"],
            "expect_screen": "map", "repeats": 1, "window_ms": 100
        }]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let sent = w.game.played().iter().filter(|a| *a == "shop.open").count();
    assert_eq!(sent, 1, "the trial is not done again");
    let catalog = load_from_project(&w.project()).unwrap().unwrap();
    assert_eq!(catalog.get(MAP_WISH).unwrap().status, GoalStatus::Lead);
}
