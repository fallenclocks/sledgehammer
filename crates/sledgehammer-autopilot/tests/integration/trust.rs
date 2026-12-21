//! Clean runs, derived from the trust ledger and the records it points at: contract-tier
//! approvals wait for the owner's batch until the game has three clean runs, the fourth
//! run's contract approval ships, and the owner's revert, hold or rejection of a model
//! approval resets the count.
//!
//! The project is generated: the scan crate's sample game, indexed offline, with leads that
//! tool code checked (a held-out trace) on several goals.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use sledgehammer_autopilot::rundir::{RunDir, RunState, RunStatus, STATE_SCHEMA};
use sledgehammer_autopilot::trust::{self, RunVerdict, TrustEvent};
use sledgehammer_discover::approvals::{
    batch_approve_clear, decide_approval_request, ApprovalDecision,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{
    open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
    GoalCandidate, GoalStatus, StarterPackId,
};
use sledgehammer_discover::goals_ops::synthesize_candidate_signatures;
use sledgehammer_discover::model_approval::{
    hold_goal_as_owner, model_approval_states, record_model_approval, ModelApprovalInput,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::policy::{AutopilotPolicy, RoadErrorRates};
use sledgehammer_discover::project::{self, IndexOptions};
use sledgehammer_scan::{PeImage, TargetKind};

const GAME: &str = "profile:mini-rpg";
const GOALS: [&str; 6] = [
    "core.frame_tick",
    "core.asset_loader",
    "core.save_load",
    "core.pause_menu",
    "custom.fifth",
    "custom.sixth",
];

struct Proj {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    project: PathBuf,
    exe: Vec<u8>,
    build: String,
    ledger: PathBuf,
}

fn proj() -> Proj {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let game = sledgehammer_scan::testing::sample_game(0, false, false);
    let exe = game.builder.build_file();
    let game_root = root.join("game");
    fs::create_dir_all(&game_root).unwrap();
    let exe_path = game_root.join("Game.exe");
    fs::write(&exe_path, &exe).unwrap();
    let project_dir = root.join("project");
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
    let build = file_sha256(&exe);
    let fn_rva = game.expected[0].1;
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let (mut catalog, _) = open_or_init_project(&project_dir).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    for id in &GOALS[4..] {
        catalog
            .add_custom_goal(
                Some(*id),
                "Fixture goal",
                "A goal for the trust tests",
                None,
                None,
            )
            .unwrap();
    }
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, fn_rva, None, &[], &[])
            .unwrap();
    for id in GOALS {
        catalog
            .propose_lead(
                id,
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(fn_rva),
                    fn_rva: None,
                    signatures: signatures.clone(),
                    contract: None,
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: None,
                    verification_errors: Vec::new(),
                    counterevidence: Some(
                        "Checked the neighbouring helper, which only clears buffers.".into(),
                    ),
                },
                vec![EvidenceItem {
                    id: format!("trace-heldout:{id}:0x{fn_rva:X}"),
                    kind: EvidenceKind::LiveDifferential,
                    stance: EvidenceStance::Supporting,
                    summary: "A held-out trace saw it".into(),
                    source_ref: format!("fn:0x{fn_rva:08X}"),
                    build: build.clone(),
                    project_revision: None,
                    target_value: Some(fn_rva),
                    stale: false,
                    attested_by: Some(
                        Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, "1.0.0").unwrap(),
                    ),
                }],
            )
            .unwrap();
        assert!(catalog.verify_goal(id, &img, &build).unwrap().ok, "{id}");
    }
    save_to_project(&project_dir, &catalog).unwrap();
    Proj {
        ledger: trust::default_ledger(&project_dir),
        _tmp: tmp,
        root,
        project: project_dir,
        exe,
        build,
    }
}

fn now() -> u64 {
    std::thread::sleep(Duration::from_millis(3));
    sledgehammer_autopilot::now_ms()
}

fn start(p: &Proj, id: &str) -> RunDir {
    let dir = RunDir::create(&p.project, Some(id)).unwrap();
    let at = now();
    dir.write_state(&RunState {
        schema: STATE_SCHEMA.to_owned(),
        run_id: id.to_owned(),
        status: RunStatus::Running,
        stage: "run".to_owned(),
        reason: None,
        created_ms: at,
        updated_ms: at,
        finished_ms: None,
    })
    .unwrap();
    dir
}

fn end(dir: &RunDir, status: RunStatus) {
    let mut state = dir.read_state().unwrap();
    let at = now();
    state.status = status;
    state.updated_ms = at;
    state.finished_ms = Some(at);
    dir.write_state(&state).unwrap();
}

fn count(p: &Proj) -> u32 {
    trust::clean_runs(&p.ledger, GAME).unwrap().clean_runs
}

/// The model approves `goal` in `run`, the way the MCP server's `approve_goal` does: the
/// clean runs come from the ledger, and the ledger line is written before the approval.
fn approve(p: &Proj, run: &str, goal: &str) -> bool {
    let model = Attestation::model("claude-opus-5-5").unwrap();
    let policy = AutopilotPolicy::default();
    let rates = RoadErrorRates::new();
    let beliefs = vec!["It runs once per frame near the present boundary.".to_owned()];
    let rivals = vec!["The helper next to it only clears buffers.".to_owned()];
    let input = ModelApprovalInput {
        goal_id: goal,
        tier: None,
        beliefs: &beliefs,
        rivals_ruled_out: &rivals,
        reason: "A held-out trace and the signatures agree.",
        model: &model,
        run_id: run,
        game: GAME,
        policy: &policy,
        clean_runs: count(p),
        breadth_wrong_rate: None,
        road_error_rates: &rates,
    };
    let img = PeImage::from_file_bytes(&p.exe).unwrap();
    let project = p.project.clone();
    let ledger = p.ledger.clone();
    let (outcome, _) = record_model_approval(
        &p.project,
        &input,
        Some((&img, p.build.as_str())),
        &mut |req| trust::append(&ledger, &TrustEvent::approval(&project, req)?),
    )
    .unwrap();
    outcome.request.model_approval.unwrap().waits_for_owner
}

/// The owner's batch: Desktop's Approve All Clear.
fn batch(p: &Proj) -> usize {
    let img = PeImage::from_file_bytes(&p.exe).unwrap();
    let (report, _) =
        batch_approve_clear(&p.project, None, "Owner batch", &img, &p.build, "desktop").unwrap();
    report.approved.len()
}

fn status(p: &Proj, goal: &str) -> GoalStatus {
    let (catalog, _) = open_or_init_project(&p.project).unwrap();
    catalog.get(goal).unwrap().status
}

fn mission(p: &Proj) -> PathBuf {
    let path = p.root.join("autopilot.toml");
    fs::write(
        &path,
        format!(
            "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n",
            p.root.join("game").join("Game.exe").to_str().unwrap(),
            p.project.to_str().unwrap()
        ),
    )
    .unwrap();
    path
}

fn cli(args: &[&str]) -> Result<i32, String> {
    let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    sledgehammer_autopilot::cli::run(&args)
}

#[test]
fn three_clean_runs_then_contract_ships_and_a_revert_resets_the_count() {
    let p = proj();
    // Runs 1 to 3: each contract approval waits; the owner's batch confirms it.
    for (i, goal) in GOALS[..3].iter().enumerate() {
        let run = format!("run-{}", i + 1);
        let dir = start(&p, &run);
        assert!(approve(&p, &run, goal), "run {run} waits");
        assert_eq!(status(&p, goal), GoalStatus::Lead);
        end(&dir, RunStatus::Finished);
        // Finished, but its approval still waits: not clean yet.
        assert_eq!(count(&p), u32::try_from(i).unwrap());
        assert_eq!(batch(&p), 1);
        assert_eq!(status(&p, goal), GoalStatus::Approved);
        assert_eq!(count(&p), u32::try_from(i + 1).unwrap());
    }

    // Run 4: three clean runs, so the contract approval ships on the model's word.
    let dir = start(&p, "run-4");
    assert!(!approve(&p, "run-4", GOALS[3]));
    assert_eq!(status(&p, GOALS[3]), GoalStatus::Approved);
    // The run in progress does not count yet.
    assert_eq!(count(&p), 3);
    end(&dir, RunStatus::Finished);
    assert_eq!(count(&p), 4);

    // The owner reverts run 4's approval: the goal is held and the count resets to zero.
    let m = mission(&p);
    let m = m.to_str().unwrap();
    let refused = cli(&[
        "revert",
        "--mission",
        m,
        "--goal",
        GOALS[3],
        "--reason",
        "wrong function",
        "--by",
        "model:claude-opus-5-5",
    ])
    .unwrap_err();
    assert!(refused.contains("--by refused"), "{refused}");
    let refused = cli(&[
        "revert",
        "--mission",
        m,
        "--goal",
        GOALS[3],
        "--reason",
        "wrong",
        "--by",
        "agent:mcp",
    ])
    .unwrap_err();
    assert!(refused.contains("person:"), "{refused}");
    assert_eq!(count(&p), 4);
    assert_eq!(
        cli(&[
            "revert",
            "--mission",
            m,
            "--goal",
            GOALS[3],
            "--reason",
            "It is the menu tick, not the frame tick.",
        ]),
        Ok(0)
    );
    assert_eq!(status(&p, GOALS[3]), GoalStatus::Held);
    assert_eq!(count(&p), 0);
    let trust = trust::clean_runs(&p.ledger, GAME).unwrap();
    assert!(trust.last_revert_ms.is_some());
    // A goal the model did not approve has nothing to revert.
    let err = cli(&[
        "revert",
        "--mission",
        m,
        "--goal",
        GOALS[4],
        "--reason",
        "nothing",
    ])
    .unwrap_err();
    assert!(err.contains("not Approved"), "{err}");

    // Run 5, after the revert: contract approvals wait again.
    let dir = start(&p, "run-5");
    assert!(approve(&p, "run-5", GOALS[4]));
    end(&dir, RunStatus::Finished);
    assert_eq!(batch(&p), 1);
    assert_eq!(count(&p), 1);
}

#[test]
fn open_and_broken_runs() {
    let p = proj();
    let img = PeImage::from_file_bytes(&p.exe).unwrap();

    // Run 1 finishes with its approval still waiting: open, not counted.
    let r1 = start(&p, "run-1");
    assert!(approve(&p, "run-1", GOALS[0]));
    end(&r1, RunStatus::Finished);
    // Run 2 finishes and the owner confirms just its approval: one clean run.
    let r2 = start(&p, "run-2");
    assert!(approve(&p, "run-2", GOALS[1]));
    end(&r2, RunStatus::Finished);
    let states = model_approval_states(&p.project).unwrap();
    let run2_request = states
        .iter()
        .find(|s| s.request.goal_id == GOALS[1])
        .unwrap()
        .request
        .id
        .clone();
    decide_approval_request(
        &p.project,
        &run2_request,
        ApprovalDecision::Approved,
        "looks right",
        false,
        Some((&img, p.build.as_str())),
        "cli",
    )
    .unwrap();
    assert_eq!(count(&p), 1);
    let trust = trust::clean_runs(&p.ledger, GAME).unwrap();
    let verdict = |id: &str| trust.runs.iter().find(|r| r.run_id == id).unwrap().verdict;
    assert_eq!(verdict("run-1"), RunVerdict::Open);
    assert_eq!(verdict("run-2"), RunVerdict::Clean);

    // The owner rejects run 1's approval: run 1 is broken, and the rejection resets the
    // count as a revert would. Run 2 ended after run 1, but it was created before the
    // rejection, so it no longer counts.
    let run1_request = states
        .iter()
        .find(|s| s.request.goal_id == GOALS[0])
        .unwrap()
        .request
        .id
        .clone();
    let (rejected, _) = decide_approval_request(
        &p.project,
        &run1_request,
        ApprovalDecision::Rejected,
        "the frame tick is elsewhere",
        false,
        None,
        "desktop",
    )
    .unwrap();
    let trust = trust::clean_runs(&p.ledger, GAME).unwrap();
    assert_eq!(trust.clean_runs, 0);
    assert_eq!(trust.reset_ms, Some(rejected.decided_ms));
    assert_eq!(trust.last_revert_ms, None);
    assert_eq!(
        trust
            .runs
            .iter()
            .find(|r| r.run_id == "run-1")
            .unwrap()
            .verdict,
        RunVerdict::Broken
    );

    // Run 3 stops before it finishes: open, so the count stays.
    let r3 = start(&p, "run-3");
    assert!(approve(&p, "run-3", GOALS[2]));
    end(&r3, RunStatus::Stopped);
    assert_eq!(batch(&p), 1);
    assert_eq!(count(&p), 0);

    // Run 4's approval is confirmed: run 4 started after the rejection, so it counts. Then
    // a hold that leaves no decision (the model's own hold, or an edit by hand) takes the
    // goal back: run 4 is broken, and it is the newest run, so the count drops to zero.
    let r4 = start(&p, "run-4");
    assert!(approve(&p, "run-4", GOALS[3]));
    end(&r4, RunStatus::Finished);
    assert_eq!(batch(&p), 1);
    assert_eq!(count(&p), 1);
    let (mut catalog, _) = open_or_init_project(&p.project).unwrap();
    catalog
        .hold_goal(GOALS[3], "held without a decision")
        .unwrap();
    save_to_project(&p.project, &catalog).unwrap();
    assert_eq!(count(&p), 0);
    assert_eq!(
        trust::clean_runs(&p.ledger, GAME).unwrap().reset_ms,
        Some(rejected.decided_ms)
    );

    // Another game's lines in a shared ledger do not count, and a torn last line is skipped
    // when read and dropped by the next append.
    let other = format!(
        "{}\n",
        serde_json::json!({
            "schema": trust::TRUST_SCHEMA, "event": "revert", "at_ms": now(), "game": "profile:other",
            "project": p.project, "goal_id": "x", "build": p.build, "request_id": "req-1",
            "by": "person:cli", "reason": "another game"
        })
    );
    let mut raw = fs::read(&p.ledger).unwrap();
    raw.extend_from_slice(other.as_bytes());
    raw.extend_from_slice(b"{\"schema\":\"sledgehammer.autopilot-tr");
    fs::write(&p.ledger, &raw).unwrap();
    assert_eq!(count(&p), 0);
    let before = trust::read(&p.ledger).unwrap().len();
    let r5 = start(&p, "run-5");
    assert!(approve(&p, "run-5", GOALS[4]));
    end(&r5, RunStatus::Finished);
    let after = trust::read(&p.ledger).unwrap();
    assert_eq!(after.len(), before + 1);
    assert!(fs::read(&p.ledger).unwrap().ends_with(b"\n"));

    // A ledger line whose request is missing from the project breaks its run.
    let mut ghost = after.last().unwrap().clone();
    ghost.request_id = "req-0-0".into();
    ghost.run_id = Some("run-6".into());
    let r6 = start(&p, "run-6");
    end(&r6, RunStatus::Finished);
    trust::append(&p.ledger, &ghost).unwrap();
    let trust = trust::clean_runs(&p.ledger, GAME).unwrap();
    let run6 = trust.runs.iter().find(|r| r.run_id == "run-6").unwrap();
    assert_eq!(run6.verdict, RunVerdict::Broken);
    assert!(run6.why.contains("missing"), "{}", run6.why);
    assert_eq!(trust.clean_runs, 0);

    // A line that is not valid fails closed.
    let mut bad = fs::read(&p.ledger).unwrap();
    bad.extend_from_slice(
        b"{\"schema\":\"sledgehammer.autopilot-trust/1\",\"event\":\"approval\"}\n",
    );
    fs::write(&p.ledger, bad).unwrap();
    assert!(trust::clean_runs(&p.ledger, GAME).is_err());
}

#[test]
fn the_owners_hold_or_rejection_resets_the_count_like_a_revert() {
    let p = proj();
    let img = PeImage::from_file_bytes(&p.exe).unwrap();
    let request_of = |goal: &str| {
        model_approval_states(&p.project)
            .unwrap()
            .into_iter()
            .rev()
            .find(|s| s.request.goal_id == goal)
            .unwrap()
            .request
            .id
    };
    let decide = |goal: &str, decision: ApprovalDecision| {
        let exe = (decision == ApprovalDecision::Approved).then_some((&img, p.build.as_str()));
        let (record, _) = decide_approval_request(
            &p.project,
            &request_of(goal),
            decision,
            "the owner's call",
            false,
            exe,
            "desktop",
        )
        .unwrap();
        record
    };
    let run = |id: &str, goal: &str| {
        let dir = start(&p, id);
        assert!(approve(&p, id, goal), "run {id} waits");
        end(&dir, RunStatus::Finished);
        decide(goal, ApprovalDecision::Approved);
    };

    // Run 1 finishes with its approval waiting. Run 2 finishes and the owner confirms its
    // approval: one clean run.
    let r1 = start(&p, "run-1");
    assert!(approve(&p, "run-1", GOALS[0]));
    end(&r1, RunStatus::Finished);
    run("run-2", GOALS[1]);
    assert_eq!(count(&p), 1);

    // The owner holds run 1's approval in the queue. Run 1 ended before run 2, yet the hold
    // resets the count as a revert would: run 2 was created before it and no longer counts.
    let held = decide(GOALS[0], ApprovalDecision::Held);
    let trust = trust::clean_runs(&p.ledger, GAME).unwrap();
    assert_eq!(trust.clean_runs, 0);
    assert_eq!(trust.reset_ms, Some(held.decided_ms));
    assert_eq!(trust.last_revert_ms, None);

    // Runs 3 to 5 start after the hold, so they count.
    for (i, goal) in GOALS[2..5].iter().enumerate() {
        run(&format!("run-{}", i + 3), goal);
    }
    assert_eq!(count(&p), 3);

    // The owner holds run 4's goal from Desktop's goal view (or `goals hold`): the hold
    // takes back the confirmed model approval with a dated decision, and the count resets
    // again, though run 5 ended after run 4.
    let (mut catalog, _) = open_or_init_project(&p.project).unwrap();
    let taken = hold_goal_as_owner(
        &p.project,
        &mut catalog,
        GOALS[3],
        "It is the menu tick.",
        "desktop",
    )
    .unwrap()
    .expect("the hold takes back the model's approval");
    assert_eq!(taken.request_id, request_of(GOALS[3]));
    assert_eq!(status(&p, GOALS[3]), GoalStatus::Held);
    let trust = trust::clean_runs(&p.ledger, GAME).unwrap();
    assert_eq!(trust.clean_runs, 0);
    assert_eq!(trust.reset_ms, Some(taken.decided_ms));
    let verdict = |id: &str| trust.runs.iter().find(|r| r.run_id == id).unwrap().verdict;
    assert_eq!(verdict("run-4"), RunVerdict::Broken);
    assert_eq!(verdict("run-5"), RunVerdict::Clean);

    // A run that starts after the hold counts.
    run("run-6", GOALS[5]);
    assert_eq!(count(&p), 1);
}

#[test]
fn ledger_lines_are_checked_before_they_are_written() {
    let p = proj();
    let dir = start(&p, "run-1");
    assert!(approve(&p, "run-1", GOALS[0]));
    end(&dir, RunStatus::Finished);
    let line = trust::read(&p.ledger).unwrap().remove(0);
    assert_eq!(line.by.to_string(), "model:claude-opus-5-5");
    assert_eq!(line.run_id.as_deref(), Some("run-1"));
    assert_eq!(line.waits_for_owner, Some(true));
    assert_eq!(line.project, p.project);
    // An approval line by a person, or a revert by a model, is refused.
    let mut forged = line.clone();
    forged.by = Attestation::person("cli").unwrap();
    assert!(trust::append(&p.ledger, &forged).is_err());
    let mut forged = line;
    forged.event = trust::TrustEventKind::Revert;
    forged.run_id = None;
    forged.tier = None;
    forged.waits_for_owner = None;
    forged.reason = Some("not the owner".into());
    assert!(trust::append(&p.ledger, &forged).is_err());
    assert_eq!(trust::read(&p.ledger).unwrap().len(), 1);
}
