//! The run report, on four generated runs: a finished `none` run, a finished run with
//! model approvals (one flagged, one waiting, one confirmed by the owner), a paused run
//! and a stopped run with a refusal and a held goal. Each run's `report.json` and
//! `report.md` equal the committed snapshots under `tests/fixtures/report` (the `*_ms`
//! values are zeroed). `AP_BLESS=1` rewrites the snapshots.
//!
//! Flagged approvals come first, no absolute path appears in either output, and user
//! names are masked. Fixtures are generated; nothing here comes from a real game.

use crate::common;
use std::fs;
use std::path::Path;

use common::{rich_exe, RichExe, World, FN_RVA};
use serde_json::{json, Value};
use sledgehammer_autopilot::harness::{Run, RunEnd, RunOptions};
use sledgehammer_autopilot::journal::{Journal, NewEntry, Status};
use sledgehammer_autopilot::lead::REFUSAL_HOLD_STEP;
use sledgehammer_autopilot::policy::{run_policy, write_run_policy};
use sledgehammer_autopilot::report::{self, REPORT_JSON, REPORT_MD, REPORT_SCHEMA};
use sledgehammer_autopilot::rundir::{RunDir, RunState, RunStatus, STATE_SCHEMA};
use sledgehammer_autopilot::trust::{self, TrustEvent};
use sledgehammer_discover::approvals::{decide_approval_request, ApprovalDecision};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{
    open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
    GoalCandidate, StarterPackId,
};
use sledgehammer_discover::goals_ops::synthesize_candidate_signatures;
use sledgehammer_discover::model_approval::{record_model_approval, ModelApprovalInput};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::policy::{AutopilotPolicy, RoadErrorRates};
use sledgehammer_discover::project::{self, IndexOptions};
use sledgehammer_scan::{PeImage, TargetKind};

/// Goals with a held-out trace as their evidence.
const SEMANTIC_A: &str = "core.frame_tick";
const SEMANTIC_B: &str = "core.save_load";
const SEMANTIC_C: &str = "core.pause_menu";
/// A goal the static-only fixture never approves: the judge asks for a self-replication
/// first, so it stays open.
const STATIC_ONLY: &str = "custom.fifth";
/// The measured error rate of a held-out trace on the flagged fixture: above the default
/// ceiling of 1000 parts per million, so the approval carries a flag.
const TRACE_PPM: u32 = 5_000;

/// A world with the generated EXE indexed and four goals with verified leads, and no
/// approvals yet.
fn leads_world() -> World {
    let w = World::new("Game.exe");
    let exe = fs::read(&w.exe).unwrap();
    project::index(
        &w.game,
        &w.project,
        &IndexOptions {
            exe: Some(w.exe.clone()),
            exe_only: true,
            ..IndexOptions::default()
        },
    )
    .unwrap();
    let build = file_sha256(&exe);
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog
        .add_custom_goal(
            Some(STATIC_ONLY),
            "Fixture goal",
            "A goal whose only evidence is a static anchor",
            None,
            None,
        )
        .unwrap();
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, FN_RVA, None, &[], &[])
            .unwrap();
    for id in [SEMANTIC_A, SEMANTIC_B, SEMANTIC_C, STATIC_ONLY] {
        let (kind, attested) = if id == STATIC_ONLY {
            (
                EvidenceKind::StaticAnchor,
                Attestation::tool(tool_names::VERIFY, "1.0.0").unwrap(),
            )
        } else {
            (
                EvidenceKind::LiveDifferential,
                Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, "1.0.0").unwrap(),
            )
        };
        catalog
            .propose_lead(
                id,
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(FN_RVA),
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
                    id: if id != STATIC_ONLY {
                        format!("trace-heldout:{id}:0x{FN_RVA:X}")
                    } else {
                        "ev-1".into()
                    },
                    kind,
                    stance: EvidenceStance::Supporting,
                    summary: "A fixture observation".into(),
                    source_ref: format!("fn:0x{FN_RVA:08X}"),
                    build: build.clone(),
                    project_revision: None,
                    target_value: Some(FN_RVA),
                    stale: false,
                    attested_by: Some(attested),
                }],
            )
            .unwrap();
        assert!(catalog.verify_goal(id, &img, &build).unwrap().ok, "{id}");
    }
    save_to_project(&w.project, &catalog).unwrap();
    w
}

/// The model approves `goal` in `run`, as the MCP server's `approve_goal` does: the
/// ledger line is written before the approval. Returns the request ID and whether it
/// waits for the owner.
fn approve(
    w: &World,
    run: &str,
    goal: &str,
    reason: &str,
    rates: &RoadErrorRates,
) -> (String, bool) {
    let exe = fs::read(&w.exe).unwrap();
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let build = file_sha256(&exe);
    let policy = AutopilotPolicy::default();
    let game = run_policy(&w.mission()).unwrap().game;
    let ledger = trust::default_ledger(&w.project);
    let clean = trust::clean_runs(&ledger, &game).unwrap().clean_runs;
    let model = Attestation::model("claude-opus-5-5").unwrap();
    let beliefs = vec!["It runs once per frame near the present boundary.".to_owned()];
    let rivals = vec!["The helper next to it only clears buffers.".to_owned()];
    let input = ModelApprovalInput {
        goal_id: goal,
        tier: None,
        beliefs: &beliefs,
        rivals_ruled_out: &rivals,
        reason,
        model: &model,
        run_id: run,
        game: &game,
        policy: &policy,
        clean_runs: clean,
        breadth_wrong_rate: None,
        road_error_rates: rates,
    };
    let project = w.project.clone();
    let (outcome, _) = record_model_approval(
        &w.project,
        &input,
        Some((&img, build.as_str())),
        &mut |req| trust::append(&ledger, &TrustEvent::approval(&project, req)?),
    )
    .unwrap();
    let waits = outcome
        .request
        .model_approval
        .as_ref()
        .unwrap()
        .waits_for_owner;
    (outcome.request.id, waits)
}

/// Creates run `id` in `w` with the goal states as they are now (as the harness records
/// them), a copy of the mission and its run policy, and the given state. Times are fixed,
/// so the state holds no clock.
fn new_run(
    w: &World,
    id: &str,
    status: RunStatus,
    created_ms: u64,
    reason: Option<&str>,
) -> RunDir {
    let dir = RunDir::create(&w.project, Some(id)).unwrap();
    let goals = report::goals_before_run(&w.project).unwrap();
    report::write_goals_at_start(&dir, goals.as_ref()).unwrap();
    fs::copy(&w.mission_path, dir.mission_path()).unwrap();
    write_run_policy(&dir, &run_policy(&w.mission()).unwrap()).unwrap();
    let finished = matches!(status, RunStatus::Finished | RunStatus::Stopped);
    dir.write_state(&RunState {
        schema: STATE_SCHEMA.to_owned(),
        run_id: id.to_owned(),
        status,
        stage: "S8".to_owned(),
        reason: reason.map(str::to_owned),
        created_ms,
        updated_ms: created_ms + 500,
        finished_ms: finished.then_some(created_ms + 4_000),
    })
    .unwrap();
    dir
}

/// One journal line.
#[allow(clippy::too_many_arguments)]
fn line(
    dir: &RunDir,
    stage: &str,
    step: &str,
    status: Status,
    goal: Option<&str>,
    tool: Option<&str>,
    cost: Option<f64>,
    note: Option<&str>,
) {
    let mut e = NewEntry::new(stage, step, status);
    e.goal = goal.map(str::to_owned);
    e.tool = tool.map(str::to_owned);
    e.cost_usd = cost;
    e.note = note.map(str::to_owned);
    Journal::new(dir.journal_path()).append(e).unwrap();
}

/// Writes the report and returns its JSON (zeroed `*_ms`) and Markdown, both stable.
fn written(dir: &RunDir, names: &[String]) -> (Value, String) {
    report::write(dir, names).unwrap();
    let json_text = stabilize(&fs::read_to_string(dir.path().join(REPORT_JSON)).unwrap());
    let mut value: Value = serde_json::from_str(&json_text).unwrap();
    zero_times(&mut value);
    let md = stabilize(&fs::read_to_string(dir.path().join(REPORT_MD)).unwrap());
    (value, md)
}

/// Replaces each `prefix` followed by a run of `keep` characters with `replacement`:
/// request IDs carry the clock, and the game key of a project without a profile hashes
/// the temporary folder's path.
fn replace_token(text: &str, prefix: &str, keep: fn(char) -> bool, replacement: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(prefix) {
        out.push_str(&rest[..i]);
        out.push_str(prefix);
        let after = &rest[i + prefix.len()..];
        let len = after.chars().take_while(|c| keep(*c)).count();
        out.push_str(replacement);
        rest = &after[len..];
    }
    out.push_str(rest);
    out
}

fn stabilize(text: &str) -> String {
    let text = replace_token(text, "req-", |c| c.is_ascii_digit() || c == '-', "N");
    replace_token(&text, "project:", |c| c.is_ascii_hexdigit(), "DIGEST")
}

fn zero_times(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for (k, x) in map.iter_mut() {
                if k.ends_with("_ms") && x.is_number() {
                    *x = json!(0);
                } else {
                    zero_times(x);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(zero_times),
        _ => {}
    }
}

/// Compares a report with the committed snapshot `name`, or writes it when `AP_BLESS`
/// is set.
fn snapshot(name: &str, json_value: &Value, md: &str) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/report");
    let json_text = format!("{}\n", serde_json::to_string_pretty(json_value).unwrap());
    let json_path = dir.join(format!("{name}.json"));
    let md_path = dir.join(format!("{name}.md"));
    if std::env::var_os("AP_BLESS").is_some() {
        fs::create_dir_all(&dir).unwrap();
        fs::write(&json_path, &json_text).unwrap();
        fs::write(&md_path, md).unwrap();
        return;
    }
    let want_json = fs::read_to_string(&json_path)
        .unwrap_or_else(|_| panic!("missing {}: run with AP_BLESS=1", json_path.display()));
    let want_md = fs::read_to_string(&md_path)
        .unwrap_or_else(|_| panic!("missing {}: run with AP_BLESS=1", md_path.display()));
    assert_eq!(
        want_json, json_text,
        "{name}.json differs; AP_BLESS=1 updates it"
    );
    assert_eq!(want_md, md, "{name}.md differs; AP_BLESS=1 updates it");
}

/// The approvals run: `run-b` finished with two model approvals, one confirmed by the
/// owner and one flagged (its held-out trace's measured error is above the ceiling) and
/// waiting; `run-d` is paused with one approval waiting.
fn approvals_world() -> (World, RunDir, RunDir) {
    let w = leads_world();
    let b = new_run(&w, "run-b", RunStatus::Finished, 1_000, None);
    line(
        &b,
        "S4",
        "lead_session",
        Status::Started,
        None,
        None,
        None,
        None,
    );
    let clean = RoadErrorRates::new();
    let noisy = RoadErrorRates::from([("live_differential".to_owned(), TRACE_PPM)]);
    for (goal, rates) in [(SEMANTIC_A, &clean), (SEMANTIC_B, &noisy)] {
        line(
            &b,
            "S8",
            "tool_call",
            Status::Started,
            Some(goal),
            Some("approve_goal"),
            None,
            None,
        );
        let (request, waits) = approve(
            &w,
            "run-b",
            goal,
            "The held-out trace and the signatures agree on this build.",
            rates,
        );
        assert!(waits, "{goal} waits: no clean runs yet");
        line(
            &b,
            "S8",
            "tool_call",
            Status::Done,
            Some(goal),
            Some("approve_goal"),
            None,
            None,
        );
        if goal == SEMANTIC_A {
            let image = fs::read(&w.exe).unwrap();
            let img = PeImage::from_file_bytes(&image).unwrap();
            decide_approval_request(
                &w.project,
                &request,
                ApprovalDecision::Approved,
                "Checked on the build.",
                false,
                Some((&img, file_sha256(&image).as_str())),
                "cli",
            )
            .unwrap();
        }
    }
    line(
        &b,
        "S4",
        "lead_session",
        Status::Done,
        None,
        None,
        Some(0.85),
        None,
    );

    let d = new_run(
        &w,
        "run-d",
        RunStatus::Paused,
        6_000,
        Some("usage limit: the lead session paused; run resumes with a new session"),
    );
    line(
        &d,
        "S4",
        "lead_session",
        Status::Started,
        None,
        None,
        None,
        None,
    );
    line(
        &d,
        "S4",
        "lead_session",
        Status::Refused,
        None,
        None,
        Some(0.2),
        Some("usage limit: the lead session paused"),
    );
    let (_, waits) = approve(
        &w,
        "run-d",
        SEMANTIC_C,
        "The pause menu flag is read on the screen.",
        &RoadErrorRates::new(),
    );
    assert!(waits);
    (w, b, d)
}

#[test]
fn finished_none_run_matches_its_snapshot() {
    let w = World::new("Game.exe");
    let rich: RichExe = rich_exe();
    fs::write(&w.exe, &rich.bytes).unwrap();
    let mut opts = RunOptions::new(w.root.clone());
    opts.min_free_bytes = 0;
    opts.run_id = Some("run-none".to_owned());
    let run = Run::create(&w.mission(), &opts).unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let dir = RunDir::open_id(&w.project, "run-none").unwrap();
    let (json_value, md) = written(&dir, &[]);
    assert_eq!(json_value["schema"], REPORT_SCHEMA);
    assert_eq!(json_value["status"], "finished");
    assert!(json_value["first_pass"].is_object(), "{json_value}");
    // The project had no goals.json when the run was created: the run added every goal.
    let goals = &json_value["goals"];
    assert_eq!(goals["start_recorded"], true);
    assert_eq!(goals["at_start"], json!({}));
    let changed = goals["changed"].as_array().unwrap();
    assert_eq!(changed.len(), goals["total"].as_u64().unwrap() as usize);
    assert!(changed
        .iter()
        .all(|c| c["at_start"] == "missing" && c["by"] == "added"));
    snapshot("finished_none", &json_value, &md);
}

#[test]
fn model_approvals_matches_its_snapshot_and_flagged_come_first() {
    let (_world, b, _) = approvals_world();
    let (json_value, md) = written(&b, &[]);
    let approvals = json_value["approvals"].as_array().unwrap();
    assert_eq!(approvals.len(), 2, "{json_value}");
    // The flagged approval sorts after the other by goal ID, but comes first.
    assert_eq!(approvals[0]["goal_id"], SEMANTIC_B);
    assert_eq!(approvals[0]["flagged"], true);
    assert_eq!(approvals[1]["goal_id"], SEMANTIC_A);
    assert_eq!(approvals[1]["flagged"], false);
    assert_eq!(
        json_value["owner"]["approvals_waiting"],
        json!([SEMANTIC_B])
    );
    snapshot("model_approvals", &json_value, &md);
}

#[test]
fn paused_run_matches_its_snapshot() {
    let (_world, _, d) = approvals_world();
    let (json_value, md) = written(&d, &[]);
    assert_eq!(json_value["status"], "paused");
    assert!(json_value["owner"]["run_end"]
        .as_str()
        .unwrap()
        .starts_with("paused: usage limit"));
    snapshot("paused", &json_value, &md);
}

#[test]
fn stopped_run_with_a_refusal_and_a_hold_matches_its_snapshot() {
    let w = leads_world();
    let c = new_run(
        &w,
        "run-c",
        RunStatus::Stopped,
        11_000,
        Some("the spending cap was reached"),
    );
    // The run held a goal in the catalogue, as hold_goal does.
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog
        .hold_goal(
            SEMANTIC_B,
            "The model refused; the request was not reworded or retried.",
        )
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    line(
        &c,
        "S4",
        "lead_session",
        Status::Started,
        None,
        None,
        None,
        None,
    );
    line(
        &c,
        "S4",
        "tool_call",
        Status::Started,
        Some(SEMANTIC_B),
        Some("approve_goal"),
        None,
        None,
    );
    line(
        &c,
        "S4",
        "tool_call",
        Status::Refused,
        Some(SEMANTIC_B),
        Some("approve_goal"),
        None,
        Some("the approval waits for the owner"),
    );
    line(
        &c,
        "S4",
        "tool_call",
        Status::Done,
        Some(SEMANTIC_B),
        Some("hold_goal"),
        None,
        None,
    );
    line(
        &c,
        "S4",
        REFUSAL_HOLD_STEP,
        Status::Refused,
        Some(SEMANTIC_B),
        None,
        None,
        Some("the model refused; the request was not reworded or retried"),
    );
    line(
        &c,
        "S4",
        "lead_session",
        Status::Refused,
        None,
        None,
        Some(0.31),
        Some("the model refused"),
    );
    let (json_value, md) = written(&c, &[]);
    assert_eq!(json_value["status"], "stopped");
    assert_eq!(json_value["owner"]["held_goals"][0]["goal"], SEMANTIC_B);
    assert_eq!(json_value["owner"]["refusals"].as_array().unwrap().len(), 3);
    assert_eq!(json_value["counts"]["refused_calls"], 1);
    // The catalogue holds the goal, and the run changed it.
    assert_eq!(json_value["goals"]["changed"][0]["now"], "held");
    snapshot("stopped_refusal_hold", &json_value, &md);
}

/// A run cut after a `hold_goal` call started and before it ended: the call may have run,
/// and the resumed session does not hold the goal again. The report counts the cut call
/// when its goal is held now, and only then.
#[test]
fn a_hold_cut_before_its_ending_counts_when_the_goal_is_held() {
    let w = leads_world();
    let reason = "Two functions share this body; no tool can tell them apart.";
    let d = new_run(&w, "run-d", RunStatus::Finished, 21_000, None);
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog.hold_goal(SEMANTIC_B, reason).unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    // Cut after the start: the goal is held, so the call ran.
    line(
        &d,
        "S4",
        "tool_call",
        Status::Started,
        Some(SEMANTIC_B),
        Some("hold_goal"),
        None,
        None,
    );
    // Cut after the start: the goal is not held, so the call never ran.
    line(
        &d,
        "S4",
        "tool_call",
        Status::Started,
        Some(SEMANTIC_C),
        Some("hold_goal"),
        None,
        None,
    );
    // Ended in failure: it held nothing.
    for status in [Status::Started, Status::Failed] {
        line(
            &d,
            "S4",
            "tool_call",
            status,
            Some(STATIC_ONLY),
            Some("hold_goal"),
            None,
            None,
        );
    }
    let (json_value, md) = written(&d, &[]);
    let held = json_value["owner"]["held_goals"].as_array().unwrap();
    assert_eq!(
        held,
        &vec![json!({ "goal": SEMANTIC_B, "reason": reason })],
        "{json_value:#}"
    );
    assert_eq!(
        json_value["goals"]["changed"],
        json!([{ "goal": SEMANTIC_B, "at_start": "lead", "now": "held", "by": "held" }])
    );
    assert!(md.contains(reason), "{md}");
}

/// The conflict check of `propose_candidate` holds a goal on its own: no `hold_goal` call
/// and no refusal hold is journaled. The report finds the hold by comparing the goals with
/// the run's record of its start, and lists the goal with the catalogue's reason.
#[test]
fn a_goal_the_conflict_check_held_is_among_the_held_goals_with_its_reason() {
    let w = leads_world();
    let exe = fs::read(&w.exe).unwrap();
    let build = file_sha256(&exe);
    let img = PeImage::from_file_bytes(&exe).unwrap();
    // A live session observed the goal before the run.
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog
        .record_live_observation(
            SEMANTIC_A,
            None,
            EvidenceItem {
                id: format!("trace-heldout:{SEMANTIC_A}:0x{FN_RVA:X}"),
                kind: EvidenceKind::LiveDifferential,
                stance: EvidenceStance::Supporting,
                summary: "The held-out trace identified the frame tick.".into(),
                source_ref: format!("fn:0x{FN_RVA:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(FN_RVA),
                stale: false,
                attested_by: Some(
                    Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, "1.0.0").unwrap(),
                ),
            },
        )
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    let r = new_run(&w, "run-x", RunStatus::Finished, 31_000, None);

    // In the run the model proposes a rival address; the conflict check holds the goal.
    line(
        &r,
        "S4",
        "tool_call",
        Status::Started,
        Some(SEMANTIC_A),
        Some("propose_candidate"),
        None,
        None,
    );
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    let rival = FN_RVA + 0x40;
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, FN_RVA, None, &[], &[])
            .unwrap();
    catalog
        .propose_lead(
            SEMANTIC_A,
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(rival),
                fn_rva: None,
                signatures,
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked the helper next to it, which only clears buffers.".into(),
                ),
            },
            vec![EvidenceItem {
                id: "ev-rival".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "Runs from the main loop.".into(),
                source_ref: format!("fn:0x{rival:08X}"),
                build,
                project_revision: None,
                target_value: Some(rival),
                stale: false,
                attested_by: Some(Attestation::tool(tool_names::VERIFY, "1.0.0").unwrap()),
            }],
        )
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    let reason = catalog
        .get(SEMANTIC_A)
        .unwrap()
        .hold_reason
        .clone()
        .unwrap();
    assert!(
        reason.starts_with("Conflicting candidate locations"),
        "{reason}"
    );
    line(
        &r,
        "S4",
        "tool_call",
        Status::Done,
        Some(SEMANTIC_A),
        Some("propose_candidate"),
        None,
        None,
    );

    let (json_value, md) = written(&r, &[]);
    assert_eq!(
        json_value["owner"]["held_goals"],
        json!([{ "goal": SEMANTIC_A, "reason": reason }]),
        "{json_value:#}"
    );
    assert_eq!(json_value["goals"]["start_recorded"], true);
    assert_eq!(
        json_value["goals"]["changed"],
        json!([{ "goal": SEMANTIC_A, "at_start": "observed_live", "now": "held", "by": "held" }])
    );
    assert_eq!(json_value["goals"]["at_start"]["observed_live"], 1);
    assert_eq!(json_value["goals"]["at_end"]["held"], 1);
    assert!(
        md.contains(&format!(
            "Decide on {SEMANTIC_A}: held. Reason: Conflicting"
        )),
        "{md}"
    );
}

/// A run created before the harness recorded its start: the report infers the start from
/// what the run approved or held, as it did before.
#[test]
fn a_run_without_its_start_record_infers_the_start() {
    let w = leads_world();
    let d = new_run(&w, "run-old", RunStatus::Finished, 41_000, None);
    fs::remove_file(d.path().join(report::GOALS_AT_START_FILE)).unwrap();
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog.hold_goal(SEMANTIC_B, "Held by the model.").unwrap();
    save_to_project(&w.project, &catalog).unwrap();
    for status in [Status::Started, Status::Done] {
        line(
            &d,
            "S4",
            "tool_call",
            status,
            Some(SEMANTIC_B),
            Some("hold_goal"),
            None,
            None,
        );
    }
    let (json_value, md) = written(&d, &[]);
    assert_eq!(json_value["goals"]["start_recorded"], false);
    assert_eq!(json_value["goals"]["at_start"][report::OPEN_AT_START], 1);
    assert_eq!(
        json_value["goals"]["changed"],
        json!([{ "goal": SEMANTIC_B, "now": "held", "by": "held" }])
    );
    assert!(
        md.contains("(inferred: the run has no record of its start)"),
        "{md}"
    );
}

/// The record of the start is written once, and a record that names another run is
/// refused rather than read as this run's start.
#[test]
fn the_start_record_is_written_once_and_belongs_to_its_run() {
    let w = leads_world();
    let a = new_run(&w, "run-a", RunStatus::Finished, 51_000, None);
    let err = report::write_goals_at_start(&a, None).unwrap_err();
    assert!(err.contains("written once"), "{err}");
    let b = new_run(&w, "run-b", RunStatus::Finished, 52_000, None);
    fs::copy(
        a.path().join(report::GOALS_AT_START_FILE),
        b.path().join(report::GOALS_AT_START_FILE),
    )
    .unwrap();
    let err = report::build(&b, &[]).unwrap_err();
    assert!(err.contains("written for run run-a"), "{err}");
}

#[test]
fn no_absolute_path_appears_in_either_output() {
    let (w, b, d) = approvals_world();
    for dir in [&b, &d] {
        let (_, md) = written(dir, &[]);
        let json_text = fs::read_to_string(dir.path().join(REPORT_JSON)).unwrap();
        let root = w.root.to_string_lossy().into_owned();
        for text in [&md, &json_text] {
            assert!(
                !text.contains(&root),
                "the temporary folder leaks into the report"
            );
            for marker in ["/home/", "/tmp/", "/Users/", "C:\\", "C:/"] {
                assert!(!text.contains(marker), "{marker} in the report");
            }
        }
    }
}

#[test]
fn user_names_are_masked_in_both_outputs() {
    let w = leads_world();
    let b = new_run(&w, "run-n", RunStatus::Finished, 1_000, None);
    let (request, _) = approve(
        &w,
        "run-n",
        SEMANTIC_B,
        "fixtureowner confirmed the value on the screen.",
        &RoadErrorRates::new(),
    );
    assert!(!request.is_empty());
    let names = vec!["fixtureowner".to_owned()];
    let (json_value, md) = written(&b, &names);
    assert!(!md.to_lowercase().contains("fixtureowner"), "{md}");
    assert!(md.contains("[user]"), "{md}");
    let json_text = json_value.to_string();
    assert!(
        !json_text.to_lowercase().contains("fixtureowner"),
        "{json_text}"
    );
}

#[test]
fn the_report_is_stable_when_built_again() {
    let (_world, b, _) = approvals_world();
    let (first, md_a) = written(&b, &[]);
    let (second, md_b) = written(&b, &[]);
    assert_eq!(first, second);
    assert_eq!(md_a, md_b);
}
