//! Read-only live semantic verification tests for `verify_table` (`RoadClass::SemanticSelfDescribing`)
//! and `probe_field` (`RoadClass::SemanticObserved`).

use crate::common;
use serde_json::{json, Value};
use sledgehammer_discover::approvals::{
    judge_goal, read_replications, JudgementTier, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation, RoadClass};
use sledgehammer_discover::goals::{
    load_from_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance, Goal,
    GoalCandidate, GoalSource, GoalStatus, Playbook,
};
use sledgehammer_scan::{BytePattern, Signature, TargetKind};

use common::sim_game::{SimOptions, SimWorld};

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

fn attach_verified_data_lead(w: &mut SimWorld, goal_id: &str, kind: TargetKind, rva: u32) {
    let mut catalog = load_from_project(&w.project()).unwrap().unwrap();
    let build = catalog.build.clone();
    let rev = catalog.project_revision.clone();
    if catalog.get(goal_id).is_none() {
        catalog.goals.push(Goal {
            id: goal_id.into(),
            title: goal_id.into(),
            description: "Simulated data/table goal".into(),
            kind,
            playbook: Playbook::RegistryMine,
            source: GoalSource::Custom,
            status: GoalStatus::Lead,
            depends_on: Vec::new(),
            domain: "core".into(),
            candidate: None,
            evidence: Vec::new(),
            hold_reason: None,
            held_from_build: None,
            held_approval: None,
            approval: None,
        });
    }
    let goal = catalog.get_mut(goal_id).unwrap();
    goal.kind = kind;
    goal.status = GoalStatus::Lead;
    goal.candidate = Some(GoalCandidate {
        kind,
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
                string: "sim_table_anchor".into(),
                offset: 0,
                rip: None,
            },
        ],
        verified_build: Some(build.clone()),
        verification_errors: Vec::new(),
        counterevidence: Some(
            "Checked adjacent .rdata globals; live table/field probe separates active runtime table from cold static descriptors.".into(),
        ),
    });
    goal.evidence.push(EvidenceItem {
        id: format!("static:{goal_id}:0x{rva:X}"),
        kind: EvidenceKind::StaticAnchor,
        stance: EvidenceStance::Supporting,
        summary: "Static data anchor verified in offline index.".into(),
        source_ref: format!("data:0x{rva:08X}"),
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
fn verify_table_promotes_data_goal_with_semantic_self_describing_road() {
    let mut w = SimWorld::start("verify-table-pass", SimOptions::default());
    let table_rva = 0x2080u32;
    let goal_id = "jackpot.reflection_table";
    attach_verified_data_lead(&mut w, goal_id, TargetKind::Data, table_rva);
    w.game
        .with(|g| g.sim_tables.insert(table_rva, (64, 48, 42, 40)));

    let before = judge(&w, goal_id);
    assert!(!before.semantic_road_checked, "{before:?}");

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": goal_id,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "verify_table",
                "stride": 32,
                "max_entries": 64,
                "ptr_offset": 0,
                "name_offset": 8,
                "deref_first": true,
                "min_valid_entries": 16,
                "min_module_ptrs": 10,
                "min_named_entries": 10
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    let after = judge(&w, goal_id);
    assert!(after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::HighConfidenceReady, "{after:?}");
    assert!(
        after
            .roads
            .iter()
            .any(|r| r.road == "evidence:live_registry"
                && r.class == RoadClass::SemanticSelfDescribing
                && r.tool_checked),
        "{after:?}"
    );
}

#[test]
fn verify_table_fails_when_entries_are_below_threshold() {
    let mut w = SimWorld::start("verify-table-fail", SimOptions::default());
    let table_rva = 0x2090u32;
    let goal_id = "jackpot.reflection_table";
    attach_verified_data_lead(&mut w, goal_id, TargetKind::Data, table_rva);
    w.game
        .with(|g| g.sim_tables.insert(table_rva, (64, 2, 1, 0)));

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": goal_id,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "verify_table",
                "stride": 16,
                "min_valid_entries": 10
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "sparse table must fail verify_table: {out}");

    let after = judge(&w, goal_id);
    assert!(!after.semantic_road_checked, "{after:?}");
    let reps = read_replications(&w.project()).unwrap();
    let rep = reps
        .iter()
        .find(|r| r.strategy == ReplicationStrategy::LiveTableVerify)
        .expect("failed replication recorded");
    assert_eq!(rep.outcome, ReplicationOutcome::Failed);
}

#[test]
fn probe_field_orthonormal_basis_verifies_camera_transform() {
    let mut w = SimWorld::start("probe-field-ortho", SimOptions::default());
    let cam_rva = 0x20A0u32;
    let goal_id = "core.camera_transform";
    attach_verified_data_lead(&mut w, goal_id, TargetKind::Data, cam_rva);
    // 90-degree Z-rotated orthonormal 3x4 camera matrix.
    w.game.with(|g| {
        g.sim_fields.insert(
            cam_rva,
            vec![
                0.0, 1.0, 0.0, 12.5, // right + tx
                -1.0, 0.0, 0.0, -3.2, // up + ty
                0.0, 0.0, 1.0, 1.75, // forward + tz
            ],
        )
    });

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": goal_id,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "probe_field",
                "deref_offsets": [16],
                "type": "f32",
                "count": 12,
                "check": { "kind": "orthonormal_basis" }
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    let after = judge(&w, goal_id);
    assert!(after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::HighConfidenceReady, "{after:?}");
    assert!(
        after.roads.iter().any(|r| {
            r.road == "evidence:live_field_probe"
                && r.class == RoadClass::SemanticObserved
                && r.tool_checked
        }),
        "{after:?}"
    );
}

#[test]
fn probe_field_changes_on_action_verifies_responsive_data_goal() {
    let mut w = SimWorld::start("probe-field-action", SimOptions::default());
    let pos_rva = 0x20B0u32;
    let goal_id = "core.local_player";
    attach_verified_data_lead(&mut w, goal_id, TargetKind::Data, pos_rva);
    w.game.with(|g| {
        g.sim_fields.insert(pos_rva, vec![100.0, 50.0, 10.0]);
        g.sim_field_action = Some(("shop.open".into(), pos_rva, 2.5));
    });

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": goal_id,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "probe_field",
                "deref_offsets": [0],
                "type": "f32",
                "count": 3,
                "action": "shop.open",
                "after_action": "shop.close",
                "window_ms": 100,
                "check": { "kind": "changes_on_action", "min_delta": 0.5 }
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    let after = judge(&w, goal_id);
    assert!(after.semantic_road_checked, "{after:?}");
    assert_eq!(after.tier, JudgementTier::HighConfidenceReady, "{after:?}");
}
