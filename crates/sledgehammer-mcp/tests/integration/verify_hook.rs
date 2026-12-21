//! End-to-end tests for `Step::VerifyHook` ephemeral reversible behavioral hook probes.

use crate::common;
use std::fs;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{Entry, HAZARD_STEP};
use sledgehammer_autopilot::recipe::{PROBE_DISARM_FAILED_LINE, VERIFY_HOOK_LINE};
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

fn attach_function_goal(w: &mut SimWorld, goal_id: &str, rva: u32, status: GoalStatus) {
    let mut catalog = load_from_project(&w.project()).unwrap().unwrap();
    let build = catalog.build.clone();
    let rev = catalog.project_revision.clone();
    let goal = catalog.get_mut(goal_id).unwrap();
    goal.status = status;
    goal.candidate = Some(GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(rva),
        fn_rva: None,
        field_spec: None,
        contract: None,
        hook_mechanism: None,
        icf_shared: false,
        signatures: vec![Signature::Pattern {
            pattern: BytePattern::parse("48 89 5C 24 08").unwrap(),
            offset: 0,
            rip: None,
        }],
        verified_build: Some(build.clone()),
        verification_errors: Vec::new(),
        counterevidence: Some("Checked adjacent dispatcher in the same subsystem.".into()),
    });
    let ev_id = format!("static:{goal_id}:0x{rva:X}");
    if !goal.evidence.iter().any(|e| e.id == ev_id) {
        goal.evidence.push(EvidenceItem {
            id: ev_id,
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "Static anchor.".into(),
            source_ref: format!("fn:0x{rva:08X}"),
            build: build.clone(),
            project_revision: rev.clone(),
            target_value: Some(rva),
            stale: false,
            attested_by: Some(Attestation::tool(tool_names::PROPAGATE, "0.1.0").unwrap()),
        });
    }
    if status == GoalStatus::ObservedLive {
        let live_id = format!("canary:{goal_id}:0x{rva:X}");
        if !goal.evidence.iter().any(|e| e.id == live_id) {
            goal.evidence.push(EvidenceItem {
                id: live_id,
                kind: EvidenceKind::LiveCanary,
                stance: EvidenceStance::Supporting,
                summary: "Passive canary confirmed function executes.".into(),
                source_ref: format!("canary:fn:0x{rva:08X}"),
                build,
                project_revision: rev,
                target_value: Some(rva),
                stale: false,
                attested_by: Some(Attestation::tool(tool_names::MCP_LIVE_CANARY, "0.1.0").unwrap()),
            });
        }
    }
    save_to_project(&w.project(), &catalog).unwrap();
}

#[test]
fn verify_hook_capture_rcx_succeeds_disarms_and_redacts_journal() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("verify-hook-rcx", opts);
    let fn_rva = w.exe.background[0];
    attach_function_goal(&mut w, MAP_WISH, fn_rva, GoalStatus::Lead);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "verify_hook",
                "probe": { "kind": "capture_rcx", "window_ms": 100, "min_hits": 1 }
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");
    assert!(w.game.with(|g| g.probe_armed.is_none()));
    assert!(w.game.cmds().iter().any(|c| c == "probe_disarm"));

    let journal = w.journal();
    assert_eq!(lines(&journal, VERIFY_HOOK_LINE).len(), 2);
    let raw_journal = fs::read_to_string(w.run.journal().path()).unwrap();
    assert!(!raw_journal.contains(&format!("{fn_rva:#x}")));
    assert!(!raw_journal.contains("19a44001200"));
    for entry in &journal {
        for field in [entry.note.as_deref(), entry.goal.as_deref()]
            .into_iter()
            .flatten()
        {
            assert!(!field.contains(&format!("{fn_rva:x}")), "{field}");
        }
    }
}

#[test]
fn verify_hook_return_override_refuses_unverified_lead_and_allows_observed_live() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("verify-hook-ret", opts);
    let fn_rva = w.exe.background[0];
    attach_function_goal(&mut w, MAP_WISH, fn_rva, GoalStatus::Lead);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "verify_hook",
                "probe": { "kind": "return_override", "value": 1, "window_ms": 100 }
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "return_override must be refused on Lead: {out}");
    assert!(
        out.to_string().contains("observed_live or approved"),
        "{out}"
    );
    assert!(!w.game.cmds().iter().any(|c| c == "probe_arm_return"));

    // Promote to ObservedLive -> now return_override is permitted and disarms cleanly.
    attach_function_goal(&mut w, MAP_WISH, fn_rva, GoalStatus::ObservedLive);
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");
    assert!(w.game.with(|g| g.probe_armed.is_none()));
    assert!(w.game.cmds().iter().any(|c| c == "probe_disarm"));
}

#[test]
fn verify_hook_disarm_failure_latches_stop_flag_and_journals_hazard() {
    let opts = SimOptions {
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("verify-hook-disarm-fail", opts);
    let fn_rva = w.exe.background[0];
    attach_function_goal(&mut w, MAP_WISH, fn_rva, GoalStatus::Lead);
    w.game.with(|g| g.probe_disarm_fails = true);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "verify_hook",
                "probe": { "kind": "capture_rcx", "window_ms": 100 }
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(out.to_string().contains("could not be disarmed"), "{out}");

    let journal = w.journal();
    assert!(!lines(&journal, PROBE_DISARM_FAILED_LINE).is_empty());
    assert!(!lines(&journal, HAZARD_STEP).is_empty());
    assert!(w.run.dir().flags().stop);
}
