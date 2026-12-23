//! Model approvals (`sledgehammer.model-approval/1`): what the Autopilot's model may approve,
//! the evidence each approval keeps, the owner's batch for approvals that wait, the owner's
//! revert, and the old approvals files that must keep loading.
//!
//! The project is generated: the scan crate's sample game, indexed offline.

use std::fs;
use std::path::{Path, PathBuf};

use sledgehammer_goals::approvals::{
    batch_approve_clear, decide_approval_request, load_approval_queue, record_replication_attempt,
    submit_approval_request, ApprovalDecision, ApprovalRequestKind, JudgementTier,
    NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy, SubmitApprovalOutcome,
    SubmitApprovalRequest, APPROVALS_DIR, DECISIONS_FILE, REQUESTS_FILE,
};
use sledgehammer_goals::attest::{tool_names, Attestation, RoadClass};
use sledgehammer_goals::goals::{
    open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
    GoalCandidate, GoalStatus, StarterPackId,
};
use sledgehammer_goals::goals_ops::synthesize_candidate_signatures;
use sledgehammer_goals::model_approval::{
    check_run_may_hold, hold_goal_as_owner, model_approval_states, record_model_approval,
    revert_model_approval, ModelApprovalInput, ModelApprovalOutcome, ModelApprovalStanding,
    MODEL_APPROVAL_SCHEMA,
};
use sledgehammer_goals::policy::{ApprovalFlag, ApprovalTier, AutopilotPolicy, RoadErrorRates};
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::project::{self, IndexOptions};
use sledgehammer_scan::{PeImage, TargetKind};

const GOAL: &str = "core.frame_tick";
const MODEL: &str = "claude-opus-5-5";

struct World {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    exe: Vec<u8>,
    build: String,
    fn_rva: u32,
}

fn world() -> World {
    let tmp = tempfile::tempdir().unwrap();
    let game = sledgehammer_scan::testing::sample_game(0, false, false);
    let exe = game.builder.build_file();
    let game_root = tmp.path().join("game");
    fs::create_dir_all(&game_root).unwrap();
    let exe_path = game_root.join("sample.exe");
    fs::write(&exe_path, &exe).unwrap();
    let project_dir = tmp.path().join("project");
    project::index(
        &game_root,
        &project_dir,
        &IndexOptions {
            exe: Some(exe_path),
            exe_only: true,
            ..IndexOptions::default()
        },
    )
    .unwrap();
    let (mut catalog, _) = open_or_init_project(&project_dir).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project_dir, &catalog).unwrap();
    World {
        _tmp: tmp,
        project: project_dir,
        build: file_sha256(&exe),
        exe,
        fn_rva: game.expected[0].1,
    }
}

fn evidence(w: &World, id: &str, kind: EvidenceKind, by: Attestation) -> EvidenceItem {
    EvidenceItem {
        id: if kind == EvidenceKind::LiveDifferential {
            format!("trace-heldout:{GOAL}:0x{:X}", w.fn_rva)
        } else {
            id.into()
        },
        kind,
        stance: EvidenceStance::Supporting,
        summary: "Seen where the goal says it is".into(),
        source_ref: format!("fn:0x{:08X}", w.fn_rva),
        build: w.build.clone(),
        project_revision: None,
        target_value: Some(w.fn_rva),
        stale: false,
        attested_by: Some(by),
    }
}

/// A verified lead on [`GOAL`] with `items` as its evidence.
fn lead(w: &World, items: Vec<EvidenceItem>) {
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, w.fn_rva, None, &[], &[])
            .unwrap();
    catalog
        .propose_lead(
            GOAL,
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(w.fn_rva),
                fn_rva: None,
                signatures,
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked the neighbouring render helper, which only clears buffers.".into(),
                ),
            },
            items,
        )
        .unwrap();
    assert!(catalog.verify_goal(GOAL, &img, &w.build).unwrap().ok);
    save_to_project(&w.project, &catalog).unwrap();
}

/// A lead whose meaning tool code observed (a held-out trace): a semantic road.
fn semantic_lead(w: &World) {
    let confirmation = Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, "1.0.0").unwrap();
    lead(
        w,
        vec![evidence(
            w,
            "ev-trace",
            EvidenceKind::LiveDifferential,
            confirmation,
        )],
    );
}

/// A lead found by two tool-checked structural roads; its meaning is only claimed.
fn structural_lead(w: &World) {
    let agent = Attestation::agent("test-agent").unwrap();
    lead(
        w,
        vec![evidence(w, "ev-anchor", EvidenceKind::StaticAnchor, agent)],
    );
    for (strategy, tool) in [
        (ReplicationStrategy::RivalElimination, "fixture-rival-check"),
        (ReplicationStrategy::StructSlice, "fixture-struct-slice"),
    ] {
        record_replication_attempt(
            &w.project,
            NewReplicationAttempt {
                goal_id: GOAL.into(),
                strategy,
                hypothesis: "If this is the frame tick, the rival never calls present.".into(),
                command: "goals inspect --rva 0x1000".into(),
                outcome: ReplicationOutcome::Confirmed,
                summary: "Confirmed the call chain and excluded the rival.".into(),
                evidence_refs: vec![format!("fn:0x{:08X}", w.fn_rva)],
                suggested_human_test: None,
                attested_by: Attestation::tool(tool, "1.0.0").unwrap(),
            },
        )
        .unwrap();
    }
}

fn notes(text: &str) -> Vec<String> {
    vec![text.to_owned()]
}

struct Ask {
    policy: AutopilotPolicy,
    clean_runs: u32,
    tier: Option<ApprovalTier>,
    with_exe: bool,
}

impl Default for Ask {
    fn default() -> Self {
        Self {
            policy: AutopilotPolicy::default(),
            clean_runs: 3,
            tier: None,
            with_exe: true,
        }
    }
}

fn approve(w: &World, ask: &Ask) -> Result<ModelApprovalOutcome, String> {
    let model = Attestation::model(MODEL).unwrap();
    let beliefs = notes("It runs once per frame and calls the present boundary.");
    let rivals = notes("The render helper next to it only clears buffers.");
    let rates = RoadErrorRates::new();
    let input = ModelApprovalInput {
        goal_id: GOAL,
        tier: ask.tier,
        beliefs: &beliefs,
        rivals_ruled_out: &rivals,
        reason: "The held-out trace and the signatures agree on one function.",
        model: &model,
        run_id: "20261219T061530Z-01",
        game: "profile:mini-rpg",
        policy: &ask.policy,
        clean_runs: ask.clean_runs,
        breadth_wrong_rate: None,
        road_error_rates: &rates,
    };
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    let exe = ask.with_exe.then_some((&img, w.build.as_str()));
    record_model_approval(&w.project, &input, exe, &mut |_| Ok(())).map(|(outcome, _)| outcome)
}

fn status(w: &World) -> GoalStatus {
    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog.get(GOAL).unwrap().status
}

fn lines(w: &World, file: &str) -> usize {
    fs::read_to_string(w.project.join(APPROVALS_DIR).join(file))
        .map(|s| s.lines().count())
        .unwrap_or(0)
}

#[test]
fn a_clear_model_approval_ships_with_its_evidence_and_the_models_label() {
    let w = world();
    semantic_lead(&w);
    let outcome = approve(&w, &Ask::default()).unwrap();

    // The goal is approved as an owner's approval would be.
    assert_eq!(status(&w), GoalStatus::Approved);
    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    let record = catalog.get(GOAL).unwrap().approval.clone().unwrap();
    assert!(
        record
            .reason
            .starts_with("Approved by model:claude-opus-5-5 (Autopilot run 20261219T061530Z-01): "),
        "{}",
        record.reason
    );

    // The request carries the evidence, by who checked it.
    let request = &outcome.request;
    assert_eq!(request.requested_by, "model:claude-opus-5-5");
    let approval = request.model_approval.as_ref().unwrap();
    assert_eq!(approval.schema, MODEL_APPROVAL_SCHEMA);
    assert_eq!(approval.decided_by.to_string(), "model:claude-opus-5-5");
    assert_eq!(approval.tier, ApprovalTier::Contract);
    assert_eq!(approval.decision, ApprovalDecision::Approved);
    assert_eq!(approval.judge_tier, JudgementTier::HighConfidenceReady);
    assert!(approval.semantic_road_checked);
    assert!(approval.flags.is_empty(), "{:?}", approval.flags);
    assert!(!approval.waits_for_owner);
    assert_eq!(approval.clean_runs, 3);
    assert!(approval.road_error_ppm.is_empty());
    let trace = approval
        .roads
        .iter()
        .find(|r| r.road == "evidence:live_differential")
        .unwrap();
    assert_eq!(trace.class, RoadClass::SemanticObserved);
    assert_eq!(
        trace.attested_by.as_ref().unwrap().to_string(),
        "tool:goals-trace-confirm-reviewed@1.0.0"
    );
    assert!(approval
        .roads
        .iter()
        .all(|r| r.tool_checked && r.attested_by.as_ref().is_some_and(Attestation::is_tool)));
    assert_eq!(approval.beliefs.len(), 1);
    assert_eq!(approval.rivals_ruled_out.len(), 1);

    // An ordinary decision by the model, which every queue reader shows.
    let decision = outcome.decision.unwrap();
    assert_eq!(decision.decided_by, "model:claude-opus-5-5");
    assert_eq!(decision.decision, ApprovalDecision::Approved);
    let queue = load_approval_queue(&w.project).unwrap();
    assert_eq!(queue.counts.decided, 1);
    assert_eq!(queue.counts.pending_clear, 0);
    let states = model_approval_states(&w.project).unwrap();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].standing, ModelApprovalStanding::Stands);

    // The goal is approved now, so a second approval is refused.
    assert!(approve(&w, &Ask::default())
        .unwrap_err()
        .contains("already Approved"));
}

#[test]
fn structural_model_approval_requires_individual_review_even_after_clean_runs() {
    let w = world();
    structural_lead(&w);
    let outcome = approve(
        &w,
        &Ask {
            clean_runs: 12,
            ..Ask::default()
        },
    )
    .unwrap();
    let approval = outcome.request.model_approval.clone().unwrap();
    assert!(!approval.semantic_road_checked);
    assert_eq!(
        approval.flags,
        vec![
            ApprovalFlag::NoToolCheckedSemanticRoad,
            ApprovalFlag::JudgeBelowHighConfidenceReady
        ]
    );
    assert!(approval.waits_for_owner);
    assert!(approval
        .wait_reason
        .as_deref()
        .unwrap()
        .contains("Individual owner review"));
    assert!(outcome.decision.is_none());
    // Nothing is approved yet; the request is in the owner's queue, marked as the model's.
    assert_eq!(status(&w), GoalStatus::Lead);
    let queue = load_approval_queue(&w.project).unwrap();
    assert!(queue.pending_clear.is_empty());
    assert!(queue.pending_needs_decision[0].model_approval.is_some());
    assert_eq!(
        model_approval_states(&w.project).unwrap()[0].standing,
        ModelApprovalStanding::Waiting
    );
    // One open model approval per goal.
    assert!(approve(&w, &Ask::default())
        .unwrap_err()
        .contains("already waits for the owner"));

    // The batch must leave this for an individual decision.
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    let (report, _) = batch_approve_clear(
        &w.project,
        None,
        "Batch verified clear goals",
        &img,
        &w.build,
        "desktop",
    )
    .unwrap();
    assert!(report.approved.is_empty());
    decide_approval_request(
        &w.project,
        &outcome.request.id,
        ApprovalDecision::Approved,
        "Reviewed independently",
        false,
        Some((&img, &w.build)),
        "desktop",
    )
    .unwrap();
    assert_eq!(status(&w), GoalStatus::Approved);
    assert_eq!(
        model_approval_states(&w.project).unwrap()[0].standing,
        ModelApprovalStanding::Confirmed
    );
}

#[test]
fn the_policy_refuses_tiers_it_leaves_to_the_owner() {
    let w = world();
    semantic_lead(&w);
    let only_breadth = AutopilotPolicy {
        model_may_approve: vec![ApprovalTier::Breadth, ApprovalTier::PatchCarry],
        ..AutopilotPolicy::default()
    };
    let err = approve(
        &w,
        &Ask {
            policy: only_breadth,
            ..Ask::default()
        },
    )
    .unwrap_err();
    assert!(
        err.contains("does not let the model approve contract"),
        "{err}"
    );
    // Every goal is contract tier today; the model cannot name a looser tier.
    for tier in [ApprovalTier::Breadth, ApprovalTier::PatchCarry] {
        let err = approve(
            &w,
            &Ask {
                tier: Some(tier),
                ..Ask::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("never as"), "{err}");
    }
    assert_eq!(lines(&w, REQUESTS_FILE), 0);
    assert_eq!(status(&w), GoalStatus::Lead);

    // With no clean runs required, contract approvals do not wait.
    let trusting = AutopilotPolicy {
        contract_after_clean_runs: 0,
        ..AutopilotPolicy::default()
    };
    let outcome = approve(
        &w,
        &Ask {
            policy: trusting,
            clean_runs: 0,
            ..Ask::default()
        },
    )
    .unwrap();
    assert!(!outcome.request.model_approval.unwrap().waits_for_owner);
    assert_eq!(status(&w), GoalStatus::Approved);
}

#[test]
fn held_goals_contradictions_and_unready_goals_are_refused() {
    let w = world();
    // No lead yet: the judge bounces it.
    let err = approve(&w, &Ask::default()).unwrap_err();
    assert!(err.contains("needs more research"), "{err}");

    // A lead with one asserted road: the judge wants a self-replication first.
    let agent = Attestation::agent("test-agent").unwrap();
    lead(
        &w,
        vec![evidence(&w, "ev-anchor", EvidenceKind::StaticAnchor, agent)],
    );
    let err = approve(&w, &Ask::default()).unwrap_err();
    assert!(err.contains("self-replication"), "{err}");

    // Active contradictory evidence.
    semantic_lead(&w);
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    let mut contra = evidence(
        &w,
        "ev-contra",
        EvidenceKind::StaticAnchor,
        Attestation::person("owner").unwrap(),
    );
    contra.stance = EvidenceStance::Contradictory;
    catalog
        .goals
        .iter_mut()
        .find(|g| g.id == GOAL)
        .unwrap()
        .evidence
        .push(contra);
    save_to_project(&w.project, &catalog).unwrap();
    let err = approve(&w, &Ask::default()).unwrap_err();
    assert!(err.contains("contradictory"), "{err}");

    // A held goal.
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog
        .hold_goal(GOAL, "the owner wants a live check")
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    let err = approve(&w, &Ask::default()).unwrap_err();
    assert!(err.contains("Held"), "{err}");

    assert_eq!(lines(&w, REQUESTS_FILE), 0);
    assert_eq!(lines(&w, DECISIONS_FILE), 0);
}

#[test]
fn an_approval_that_ships_needs_the_exe_and_the_hook_runs_before_any_write() {
    let w = world();
    semantic_lead(&w);
    let err = approve(
        &w,
        &Ask {
            with_exe: false,
            ..Ask::default()
        },
    )
    .unwrap_err();
    assert!(err.contains("EXE"), "{err}");
    assert_eq!(lines(&w, REQUESTS_FILE), 0);

    // An approval that waits needs no EXE: nothing is approved yet.
    let waiting = approve(
        &w,
        &Ask {
            with_exe: false,
            clean_runs: 0,
            ..Ask::default()
        },
    )
    .unwrap();
    assert!(waiting.request.model_approval.unwrap().waits_for_owner);

    // The hook's error stops an approval before anything is written.
    let w = world();
    semantic_lead(&w);
    let model = Attestation::model(MODEL).unwrap();
    let rates = RoadErrorRates::new();
    let policy = AutopilotPolicy::default();
    let (beliefs, rivals) = (notes("one belief here"), notes("one rival ruled out"));
    let input = ModelApprovalInput {
        goal_id: GOAL,
        tier: None,
        beliefs: &beliefs,
        rivals_ruled_out: &rivals,
        reason: "The roads agree on one function.",
        model: &model,
        run_id: "run-1",
        game: "profile:mini-rpg",
        policy: &policy,
        clean_runs: 9,
        breadth_wrong_rate: None,
        road_error_rates: &rates,
    };
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    let mut seen = Vec::new();
    let err = record_model_approval(
        &w.project,
        &input,
        Some((&img, w.build.as_str())),
        &mut |req| {
            seen.push(req.id.clone());
            Err("the trust ledger cannot be written".into())
        },
    )
    .unwrap_err();
    assert!(err.contains("trust ledger"), "{err}");
    assert_eq!(seen.len(), 1);
    assert_eq!(lines(&w, REQUESTS_FILE), 0);
    assert_eq!(status(&w), GoalStatus::Lead);

    // Only a model: label records a model approval, and the model's words are bounded.
    let person = Attestation::person("owner").unwrap();
    let err = record_model_approval(
        &w.project,
        &ModelApprovalInput {
            model: &person,
            ..input
        },
        None,
        &mut |_| Ok(()),
    )
    .unwrap_err();
    assert!(err.contains("model:<id>"), "{err}");
    let empty: Vec<String> = Vec::new();
    let err = record_model_approval(
        &w.project,
        &ModelApprovalInput {
            rivals_ruled_out: &empty,
            ..input
        },
        None,
        &mut |_| Ok(()),
    )
    .unwrap_err();
    assert!(err.contains("rivals_ruled_out"), "{err}");
    let err = record_model_approval(
        &w.project,
        &ModelApprovalInput {
            reason: "ok\u{202e}",
            ..input
        },
        None,
        &mut |_| Ok(()),
    )
    .unwrap_err();
    assert!(err.contains("reason"), "{err}");
}

#[test]
fn no_caller_writes_a_model_label() {
    let w = world();
    structural_lead(&w);
    for label in ["model:claude-opus-5-5", "MODEL:x", " model : x"] {
        let err = submit_approval_request(
            &w.project,
            SubmitApprovalRequest {
                goal_id: GOAL.into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Two tool-checked roads agree.".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: vec!["Compare active ticks with paused frames.".into()],
                requested_by: label.into(),
            },
        )
        .unwrap_err();
        assert!(err.contains("model approval"), "{label}: {err}");
    }
    let queued = submit_approval_request(
        &w.project,
        SubmitApprovalRequest {
            goal_id: GOAL.into(),
            kind: ApprovalRequestKind::ApproveGoal,
            summary: "Two tool-checked roads agree.".into(),
            counterevidence: None,
            rival_options: Vec::new(),
            testing_suggestions: vec!["Compare active ticks with paused frames.".into()],
            requested_by: "cli".into(),
        },
    )
    .unwrap();
    let SubmitApprovalOutcome::Queued { request, .. } = queued else {
        panic!("expected a queued request");
    };
    assert!(request.model_approval.is_none());
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    let err = decide_approval_request(
        &w.project,
        &request.id,
        ApprovalDecision::Approved,
        "looks right",
        false,
        Some((&img, w.build.as_str())),
        "model:claude-opus-5-5",
    )
    .unwrap_err();
    assert!(err.contains("model approval"), "{err}");
    let err =
        batch_approve_clear(&w.project, None, "batch", &img, &w.build, "Model:x").unwrap_err();
    assert!(err.contains("model approval"), "{err}");
    assert_eq!(lines(&w, DECISIONS_FILE), 0);
    assert_eq!(status(&w), GoalStatus::Lead);
}

#[test]
fn the_owner_reverts_a_model_approval() {
    let w = world();
    semantic_lead(&w);
    let outcome = approve(&w, &Ask::default()).unwrap();
    assert_eq!(status(&w), GoalStatus::Approved);

    let agent = Attestation::agent("mcp").unwrap();
    let err = revert_model_approval(&w.project, GOAL, "wrong function", &agent).unwrap_err();
    assert!(err.contains("person:"), "{err}");

    let owner = Attestation::person("cli").unwrap();
    let (revert, _) = revert_model_approval(
        &w.project,
        GOAL,
        "It is the menu tick, not the frame tick.",
        &owner,
    )
    .unwrap();
    assert_eq!(revert.request_id, outcome.request.id);
    assert_eq!(revert.run_id, "20261219T061530Z-01");
    assert_eq!(revert.game, "profile:mini-rpg");
    assert_eq!(revert.decision.decision, ApprovalDecision::Held);
    assert_eq!(revert.decision.decided_by, "person:cli");

    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    let goal = catalog.get(GOAL).unwrap();
    assert_eq!(goal.status, GoalStatus::Held);
    assert_eq!(
        goal.hold_reason.as_deref(),
        Some("Reverted by the owner (person:cli): It is the menu tick, not the frame tick.")
    );
    assert!(goal.approval.is_none());
    let states = model_approval_states(&w.project).unwrap();
    assert_eq!(states[0].standing, ModelApprovalStanding::Overturned);
    assert_eq!(states[0].decisions.len(), 2);
    // Every queue reader shows the revert as the request's latest decision.
    let queue = load_approval_queue(&w.project).unwrap();
    assert_eq!(queue.decided[0].decision.decision, ApprovalDecision::Held);

    let err = revert_model_approval(&w.project, GOAL, "again", &owner).unwrap_err();
    assert!(err.contains("not Approved"), "{err}");
}

#[test]
fn a_revert_that_cannot_be_recorded_changes_nothing_and_can_be_tried_again() {
    let w = world();
    semantic_lead(&w);
    approve(&w, &Ask::default()).unwrap();

    // The decisions file is full: it still reads, but takes no further line.
    let path = w.project.join(APPROVALS_DIR).join(DECISIONS_FILE);
    let records = fs::read_to_string(&path).unwrap();
    let blank = "\n".repeat(16 * 1024 * 1024 - records.len());
    fs::write(&path, format!("{records}{blank}")).unwrap();

    let owner = Attestation::person("cli").unwrap();
    let revert = || revert_model_approval(&w.project, GOAL, "It is the menu tick.", &owner);
    let err = revert().unwrap_err();
    assert!(err.contains("safety limit"), "{err}");
    assert_eq!(status(&w), GoalStatus::Approved);

    fs::write(&path, records).unwrap();
    revert().unwrap();
    assert_eq!(status(&w), GoalStatus::Held);
    assert_eq!(lines(&w, DECISIONS_FILE), 2);
}

#[test]
fn a_run_may_hold_only_an_approval_of_its_own() {
    const RUN: &str = "20261219T061530Z-01";
    const OTHER_RUN: &str = "20261219T061530Z-02";
    let refused = |w: &World, run: &str| {
        let err = check_run_may_hold(&w.project, GOAL, run).unwrap_err();
        assert!(err.contains("not this run's own model approval"), "{err}");
    };

    // A goal that is not Approved may be held.
    let w = world();
    semantic_lead(&w);
    check_run_may_hold(&w.project, GOAL, RUN).unwrap();

    // The owner's own approval is the owner's to take back.
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog
        .approve_goal(GOAL, "Checked in game by the owner.", false, &img, &w.build)
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    refused(&w, RUN);

    // A model approval that shipped in this run may be taken back by this run only.
    let w = world();
    semantic_lead(&w);
    approve(&w, &Ask::default()).unwrap();
    assert_eq!(status(&w), GoalStatus::Approved);
    check_run_may_hold(&w.project, GOAL, RUN).unwrap();
    refused(&w, OTHER_RUN);

    // One that waited and that the owner confirmed in the batch is the owner's.
    let w = world();
    semantic_lead(&w);
    approve(
        &w,
        &Ask {
            clean_runs: 0,
            ..Ask::default()
        },
    )
    .unwrap();
    check_run_may_hold(&w.project, GOAL, RUN).unwrap();
    let img = PeImage::from_file_bytes(&w.exe).unwrap();
    batch_approve_clear(
        &w.project,
        None,
        "Batch verified",
        &img,
        &w.build,
        "desktop",
    )
    .unwrap();
    assert_eq!(status(&w), GoalStatus::Approved);
    assert_eq!(
        model_approval_states(&w.project).unwrap()[0].standing,
        ModelApprovalStanding::Confirmed
    );
    refused(&w, RUN);
}

#[test]
fn an_owner_hold_elsewhere_overturns_the_approval_on_its_build() {
    let w = world();
    semantic_lead(&w);
    approve(&w, &Ask::default()).unwrap();
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog.hold_goal(GOAL, "held from Desktop").unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    assert_eq!(
        model_approval_states(&w.project).unwrap()[0].standing,
        ModelApprovalStanding::Overturned
    );
}

#[test]
fn an_owners_hold_takes_back_a_model_approval_with_a_dated_decision() {
    let hold = |w: &World, by: &str| {
        let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
        hold_goal_as_owner(&w.project, &mut catalog, GOAL, "It is the menu tick.", by)
    };

    // A model approval that shipped: the hold is the owner's `held` decision on it.
    let w = world();
    semantic_lead(&w);
    let shipped = approve(&w, &Ask::default()).unwrap();
    let before = lines(&w, DECISIONS_FILE);
    let err = hold(&w, "Model:claude").unwrap_err();
    assert!(err.contains("model"), "{err}");
    assert_eq!(lines(&w, DECISIONS_FILE), before);
    assert_eq!(status(&w), GoalStatus::Approved);
    let decision = hold(&w, "desktop")
        .unwrap()
        .expect("the hold takes the approval back");
    assert_eq!(decision.request_id, shipped.request.id);
    assert_eq!(decision.decision, ApprovalDecision::Held);
    assert_eq!(decision.decided_by, "desktop");
    assert_eq!(decision.reason, "It is the menu tick.");
    assert_eq!(status(&w), GoalStatus::Held);
    let states = model_approval_states(&w.project).unwrap();
    assert_eq!(states[0].standing, ModelApprovalStanding::Overturned);
    assert_eq!(states[0].decisions.len(), 2);
    let queue = load_approval_queue(&w.project).unwrap();
    assert_eq!(queue.decided[0].decision, decision);
    // Holding it again takes nothing more back.
    assert_eq!(hold(&w, "desktop").unwrap(), None);
    assert_eq!(lines(&w, DECISIONS_FILE), before + 1);

    // One that waits for the owner's batch: the hold decides it, as the queue's Hold would.
    let w = world();
    semantic_lead(&w);
    let waiting = approve(
        &w,
        &Ask {
            clean_runs: 0,
            ..Ask::default()
        },
    )
    .unwrap();
    assert_eq!(status(&w), GoalStatus::Lead);
    let decision = hold(&w, "cli")
        .unwrap()
        .expect("the hold decides the waiting approval");
    assert_eq!(decision.request_id, waiting.request.id);
    assert_eq!(status(&w), GoalStatus::Held);
    assert_eq!(
        model_approval_states(&w.project).unwrap()[0].standing,
        ModelApprovalStanding::Overturned
    );
    let queue = load_approval_queue(&w.project).unwrap();
    assert_eq!(
        queue.pending_clear.len() + queue.pending_needs_decision.len(),
        0
    );

    // A goal without a model approval is only held.
    let w = world();
    semantic_lead(&w);
    assert_eq!(hold(&w, "desktop").unwrap(), None);
    assert_eq!(status(&w), GoalStatus::Held);
    assert_eq!(lines(&w, DECISIONS_FILE), 0);
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("pre-model-approval")
        .join(name)
}

#[test]
fn approvals_files_written_before_model_approvals_still_load() {
    let w = world();
    let dir = w.project.join(APPROVALS_DIR);
    fs::create_dir_all(&dir).unwrap();
    for file in [REQUESTS_FILE, DECISIONS_FILE] {
        fs::copy(fixture(file), dir.join(file)).unwrap();
    }
    let raw = fs::read_to_string(dir.join(REQUESTS_FILE)).unwrap();
    assert!(!raw.contains("model_approval"));

    let queue = load_approval_queue(&w.project).unwrap();
    assert_eq!(queue.counts.decided, 2);
    assert_eq!(queue.counts.stale, 1);
    for request in queue
        .stale_requests
        .iter()
        .chain(queue.decided.iter().map(|d| &d.request))
    {
        assert!(request.model_approval.is_none(), "{}", request.id);
    }
    // A label written as model: before model approvals existed is a plain label, never a
    // model approval.
    assert!(queue
        .decided
        .iter()
        .any(|d| d.request.requested_by == "model:legacy-label"));
    assert!(model_approval_states(&w.project).unwrap().is_empty());

    // Each line reads back to the same JSON: nothing added, nothing dropped.
    for (line, request) in raw.lines().zip(
        queue
            .decided
            .iter()
            .map(|d| &d.request)
            .chain(queue.stale_requests.iter()),
    ) {
        let before: serde_json::Value = serde_json::from_str(line).unwrap();
        let id = before["id"].as_str().unwrap();
        let after = queue
            .decided
            .iter()
            .map(|d| &d.request)
            .chain(queue.stale_requests.iter())
            .find(|r| r.id == id)
            .unwrap();
        assert_eq!(
            serde_json::to_value(after).unwrap(),
            before,
            "{}",
            request.id
        );
    }
}

#[test]
fn a_model_approval_that_does_not_hold_together_fails_closed() {
    let w = world();
    semantic_lead(&w);
    approve(&w, &Ask::default()).unwrap();
    let path = w.project.join(APPROVALS_DIR).join(REQUESTS_FILE);
    let raw = fs::read_to_string(&path).unwrap();
    for (from, to) in [
        // Someone else's label on the model's approval.
        (
            "\"requested_by\":\"model:claude-opus-5-5\"",
            "\"requested_by\":\"cli\"",
        ),
        // A claimed road among the tool-checked ones.
        ("\"tool_checked\":true", "\"tool_checked\":false"),
        // The semantic flag dropped.
        (
            "\"semantic_road_checked\":true,\"beliefs\"",
            "\"semantic_road_checked\":false,\"beliefs\"",
        ),
        // A model approval by a person.
        (
            "\"decided_by\":\"model:claude-opus-5-5\",\"judge_tier\"",
            "\"decided_by\":\"person:owner\",\"judge_tier\"",
        ),
    ] {
        assert!(raw.contains(from), "{from}");
        fs::write(&path, raw.replacen(from, to, 1)).unwrap();
        let err = load_approval_queue(&w.project).unwrap_err();
        assert!(err.contains("model approval"), "{from}: {err}");
    }
    fs::write(&path, &raw).unwrap();
    load_approval_queue(&w.project).unwrap();
}
