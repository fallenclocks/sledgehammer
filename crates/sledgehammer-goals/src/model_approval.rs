//! Model approvals (`sledgehammer.model-approval/1`): the Autopilot's lead model approving a
//! goal under the framework's policy ([`crate::policy`]), recorded with the evidence behind
//! it and who checked each part.
//!
//! A model approval is an ordinary approval request in `<project>/approvals/requests.jsonl`
//! that carries a [`ModelApproval`] in its `model_approval` field, so every reader of the
//! queue (Desktop's inbox, `goals approvals`, `check_approvals`) keeps working:
//!
//! * the roads are the judge's tool-checked roads, each with the tool that checked it,
//!   never the model's words; the model's words are its `beliefs`, `rivals_ruled_out` and
//!   `reason`, bounded and cleaned;
//! * `decided_by` is `model:<id>`, the run's lead model from the mission; the model never
//!   supplies it;
//! * `flags` list what the owner reads first ([`ApprovalFlag`]).
//!
//! When the approval does not wait for the owner, the goal is approved as an owner's
//! approval would be (every signature re-verified on the EXE) and `decisions.jsonl` gets an
//! ordinary decision with `decided_by = "model:<id>"`. When it waits, the request stays
//! open in the owner's queue, marked as the model's, and the owner's batch decides it.
//!
//! Only [`record_model_approval`] writes a `model:` label into the approvals files:
//! requests, decisions and batches refuse one from any caller. The owner undoes a model
//! approval with [`revert_model_approval`].

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use crate::approvals::{
    append_jsonl_record, check_plain_dir, clean_text, evidence_refs_of, judge_goal,
    next_request_id, now_ms, read_decisions, read_replications, read_requests, replications_for,
    request_is_for_candidate, ApprovalDecision, ApprovalDecisionRecord, ApprovalRequest,
    ApprovalRequestKind, GoalJudgement, JudgedRoad, JudgementTier, DECISIONS_FILE, DECISION_SCHEMA,
    MAX_TESTING_SUGGESTIONS, REQUESTS_FILE, REQUEST_SCHEMA,
};
use crate::attest::{Attestation, AttestationForm};
use crate::goals::{
    open_or_init_project, save_to_project, validate_counterevidence, EvidenceStance, Goal,
    GoalCandidate, GoalCatalog, GoalStatus,
};
use crate::policy::{
    check_model_approval, goal_tier, ApprovalFlag, ApprovalTier, AutopilotPolicy,
    ModelApprovalCheck, RoadErrorRates,
};

/// Schema identifier of a model approval (the `model_approval` field of an approval request).
pub const MODEL_APPROVAL_SCHEMA: &str = "sledgehammer.model-approval/1";

/// Most entries in `beliefs` and in `rivals_ruled_out`.
pub const MAX_MODEL_NOTES: usize = 8;
/// Shortest and longest belief or ruled-out rival, in characters.
pub const MODEL_NOTE_CHARS: (usize, usize) = (4, 300);
/// Shortest and longest reason, in characters.
pub const MODEL_REASON_CHARS: (usize, usize) = (8, 600);

/// The model's approval of a goal with the evidence behind it, as the approval request keeps
/// it. The request around it holds the goal, the build, the candidate, the asserted roads
/// (context only) and the counterevidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelApproval {
    /// Always [`MODEL_APPROVAL_SCHEMA`].
    pub schema: String,
    /// The Autopilot run that approved.
    pub run_id: String,
    /// The game whose clean runs count this approval (`profile:<id>` or `project:<digest>`).
    pub game: String,
    /// The tier the approval is recorded under.
    pub tier: ApprovalTier,
    /// What the model decided: always `approved`.
    pub decision: ApprovalDecision,
    /// `model:<id>`: the run's lead model, from the mission. The model never supplies it.
    pub decided_by: Attestation,
    /// The judge's tier when the model approved.
    pub judge_tier: JudgementTier,
    /// The judge's tool-checked roads, each with the tool that checked it.
    pub roads: Vec<JudgedRoad>,
    /// `true` when one of `roads` is semantic: tool code checked what the goal means.
    pub semantic_road_checked: bool,
    /// Measured error rate of each road kind the approval uses, in parts per million, where
    /// one is known. Empty until work order AP-10 measures road error rates.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub road_error_ppm: BTreeMap<String, u32>,
    /// What the model believes about the goal (its words).
    pub beliefs: Vec<String>,
    /// The rivals the model ruled out, and how (its words).
    pub rivals_ruled_out: Vec<String>,
    /// Why the model approves (its words).
    pub reason: String,
    /// What the owner reads first.
    pub flags: Vec<ApprovalFlag>,
    /// The game's consecutive clean runs when the model approved.
    pub clean_runs: u32,
    /// The policy's `contract_after_clean_runs` when the model approved.
    pub contract_after_clean_runs: u32,
    /// `true` when the approval waits for the owner's batch.
    pub waits_for_owner: bool,
    /// Why it waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_reason: Option<String>,
}

/// What the Autopilot harness passes to record one model approval.
#[derive(Debug, Clone, Copy)]
pub struct ModelApprovalInput<'a> {
    /// The goal to approve.
    pub goal_id: &'a str,
    /// The tier the model named, if any; the goal's own tier otherwise.
    pub tier: Option<ApprovalTier>,
    /// What the model believes about the goal: 1 to 8 entries of 4 to 300 characters.
    pub beliefs: &'a [String],
    /// The rivals it ruled out, and how: 1 to 8 entries of 4 to 300 characters.
    pub rivals_ruled_out: &'a [String],
    /// Why it approves: 8 to 600 characters.
    pub reason: &'a str,
    /// The run's lead model, `model:<id>` ([`Attestation::model`]), built by the harness
    /// from the mission.
    pub model: &'a Attestation,
    /// The Autopilot run.
    pub run_id: &'a str,
    /// The game whose clean runs count this approval.
    pub game: &'a str,
    /// The run's effective policy.
    pub policy: &'a AutopilotPolicy,
    /// The game's consecutive clean runs before this approval.
    pub clean_runs: u32,
    /// The breadth tier's wrong rate on the last scored run, once one exists.
    pub breadth_wrong_rate: Option<f64>,
    /// Measured error rates by road kind (empty until AP-10).
    pub road_error_rates: &'a RoadErrorRates,
}

/// What [`record_model_approval`] wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelApprovalOutcome {
    /// The request written to `requests.jsonl`, with its `model_approval`.
    pub request: ApprovalRequest,
    /// The model's decision written to `decisions.jsonl` when the approval did not wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ApprovalDecisionRecord>,
    /// The judge's fresh judgement of the goal.
    pub judgement: GoalJudgement,
}

/// Where a model approval stands now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelApprovalStanding {
    /// It waits for the owner's batch.
    Waiting,
    /// The owner approved it in their batch.
    Confirmed,
    /// It shipped on the model's approval and the owner let it stand.
    Stands,
    /// The owner held, rejected or reverted it, sent it back for a live check, or the goal
    /// no longer stands approved on the build the model approved.
    Overturned,
    /// Its records are incomplete (an approval that stopped between its writes).
    Incomplete,
}

impl ModelApprovalStanding {
    /// `true` for [`Self::Confirmed`] and [`Self::Stands`].
    #[must_use]
    pub const fn stands(self) -> bool {
        matches!(self, Self::Confirmed | Self::Stands)
    }

    /// The word used in reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Confirmed => "confirmed",
            Self::Stands => "stands",
            Self::Overturned => "overturned",
            Self::Incomplete => "incomplete",
        }
    }
}

/// One model approval with its decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelApprovalState {
    /// The request; its `model_approval` is set.
    pub request: ApprovalRequest,
    /// Every decision on the request, in the order written.
    pub decisions: Vec<ApprovalDecisionRecord>,
    /// Where it stands.
    pub standing: ModelApprovalStanding,
}

impl ModelApprovalState {
    /// The model approval.
    ///
    /// # Panics
    /// Never: [`model_approval_states`] lists only requests that carry one.
    #[must_use]
    pub fn approval(&self) -> &ModelApproval {
        self.request
            .model_approval
            .as_ref()
            .expect("model approval states carry their approval")
    }
}

/// What [`revert_model_approval`] did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelApprovalRevert {
    /// The reverted request.
    pub request_id: String,
    /// The goal, now Held.
    pub goal_id: String,
    /// The build the model approved.
    pub build: String,
    /// The run that approved.
    pub run_id: String,
    /// The game whose clean runs counted the approval.
    pub game: String,
    /// The `held` decision recorded for the request.
    pub decision: ApprovalDecisionRecord,
}

/// `true` when a caller-supplied label claims a model approval: `model:` in any letter case,
/// with any spacing, padding or invisible characters around the prefix.
#[must_use]
pub fn is_model_label(label: &str) -> bool {
    label.split_once(':').is_some_and(|(prefix, _)| {
        prefix
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .eq("model".chars())
    })
}

/// Records the model's approval of a goal.
///
/// Re-judges the goal and fills the roads and flags itself. Refuses an unknown, Approved or
/// Held goal, one with active contradictory evidence, one the judge still bounces (missing
/// research or no self-replication yet), a tier the policy does not let the model approve,
/// a goal that already waits for the owner on a model approval, and an approval that does
/// not wait without the game's EXE to re-verify every signature (fail closed).
///
/// `before_write` runs once every check has passed and before the first file is written,
/// with the request about to be written (the harness records the approval in its trust
/// ledger there). Its error stops the approval.
///
/// # Errors
/// Any refusal above, a text outside its bounds, a label that is not `model:`, or a file
/// that cannot be read or written.
pub fn record_model_approval(
    project_dir: &Path,
    input: &ModelApprovalInput<'_>,
    exe_image: Option<(&PeImage<'_>, &str)>,
    before_write: &mut dyn FnMut(&ApprovalRequest) -> Result<(), String>,
) -> Result<(ModelApprovalOutcome, GoalCatalog), String> {
    let project_canon = check_plain_dir(project_dir)?;
    if input.model.form() != AttestationForm::Model {
        return Err(format!(
            "a model approval is recorded as model:<id>, not '{}'",
            input.model
        ));
    }
    if !id_ok(input.run_id) {
        return Err(format!("invalid run id '{}'", input.run_id));
    }
    let game = clean_text(input.game, 1, 200, "game")?;
    let reason = clean_text(
        input.reason,
        MODEL_REASON_CHARS.0,
        MODEL_REASON_CHARS.1,
        "reason",
    )?;
    let beliefs = clean_notes(input.beliefs, "beliefs")?;
    let rivals_ruled_out = clean_notes(input.rivals_ruled_out, "rivals_ruled_out")?;
    input.policy.check()?;

    let (mut catalog, _) = open_or_init_project(&project_canon)?;
    let goal = catalog
        .get(input.goal_id)
        .ok_or_else(|| format!("unknown goal '{}'", input.goal_id))?
        .clone();
    match goal.status {
        GoalStatus::Approved => return Err(format!("goal '{}' is already Approved", goal.id)),
        GoalStatus::Held => {
            return Err(format!(
                "goal '{}' is Held ({}); only the owner reopens a held goal",
                goal.id,
                goal.hold_reason.as_deref().unwrap_or("no reason recorded")
            ))
        }
        _ => {}
    }
    let contradictions = active_contradictions(&goal, &catalog.build);
    if contradictions > 0 {
        return Err(format!(
            "goal '{}' has {contradictions} active contradictory evidence item(s); resolve them before approving",
            goal.id
        ));
    }

    let replications = read_replications(&project_canon)?;
    let judgement = judge_goal(&catalog, &goal, &replications);
    match judgement.tier {
        JudgementTier::NeedsMoreResearch => {
            return Err(format!(
                "the judge says goal '{}' needs more research: {}",
                goal.id,
                judgement.blockers.join(" ")
            ));
        }
        JudgementTier::NeedsSelfReplication => {
            return Err(format!(
                "the judge says goal '{}' needs a tool-checked self-replication first (see judge_goal's suggested_replications)",
                goal.id
            ));
        }
        JudgementTier::HighConfidenceReady | JudgementTier::NeedsHumanJudgement => {}
    }
    let verdict = check_model_approval(&ModelApprovalCheck {
        policy: input.policy,
        goal_tier: goal_tier(&goal),
        asked_tier: input.tier,
        judgement: &judgement,
        clean_runs: input.clean_runs,
        breadth_wrong_rate: input.breadth_wrong_rate,
        road_error_rates: input.road_error_rates,
    })?;

    if let Some(open) = states_in(&project_canon, &catalog)?.iter().find(|s| {
        s.request.goal_id == goal.id
            && s.request.build == catalog.build
            && s.standing == ModelApprovalStanding::Waiting
            && request_is_for_candidate(&goal, &s.request)
    }) {
        return Err(format!(
            "goal '{}' already waits for the owner on model approval '{}'",
            goal.id, open.request.id
        ));
    }

    let approval_reason = format!(
        "Approved by {} (Autopilot run {}): {reason}",
        input.model, input.run_id
    );
    let direct = if verdict.waits_for_owner {
        None
    } else {
        let (img, build) = exe_image.ok_or(
            "this approval does not wait for the owner, so every signature is re-verified on the game's EXE, and the EXE is not loaded; nothing was written",
        )?;
        // A dry run on a copy: nothing is written unless the approval itself would pass.
        catalog
            .clone()
            .approve_goal(&goal.id, &approval_reason, false, img, build)?;
        Some((img, build))
    };

    let counterevidence = validate_counterevidence(
        goal.candidate
            .as_ref()
            .and_then(|c| c.counterevidence.as_deref())
            .unwrap_or(""),
    )?;
    let mut testing_suggestions = judgement.recommended_testing_suggestions.clone();
    testing_suggestions.truncate(MAX_TESTING_SUGGESTIONS);
    let (id, now) = next_request_id();
    let request = ApprovalRequest {
        schema: REQUEST_SCHEMA.to_owned(),
        id,
        created_ms: now,
        goal_id: goal.id.clone(),
        goal_title: goal.title.clone(),
        goal_kind: goal.kind,
        build: catalog.build.clone(),
        project_revision: catalog.project_revision.clone(),
        kind: ApprovalRequestKind::ApproveGoal,
        tier: judgement.tier,
        candidate_rva: goal.candidate.as_ref().and_then(|c| c.rva),
        candidate_binding: goal.candidate.as_ref().map(GoalCandidate::binding_digest),
        signatures_count: goal.candidate.as_ref().map_or(0, |c| c.signatures.len()),
        verified_on_build: catalog.assess(&goal).locator_verified_on_build,
        summary: reason.clone(),
        counterevidence,
        corroboration_roads: judgement.corroboration_roads.clone(),
        asserted_roads: judgement.asserted_roads.clone(),
        semantic_road_checked: Some(judgement.semantic_road_checked),
        evidence_refs: evidence_refs_of(&goal, &catalog.build),
        rival_options: Vec::new(),
        replications_tried: replications_for(&goal, &catalog.build, replications),
        testing_suggestions,
        requested_by: input.model.to_string(),
        model_approval: Some(ModelApproval {
            schema: MODEL_APPROVAL_SCHEMA.to_owned(),
            run_id: input.run_id.to_owned(),
            game,
            tier: verdict.tier,
            decision: ApprovalDecision::Approved,
            decided_by: input.model.clone(),
            judge_tier: judgement.tier,
            roads: judgement
                .roads
                .iter()
                .filter(|r| r.tool_checked)
                .cloned()
                .collect(),
            semantic_road_checked: judgement.semantic_road_checked,
            road_error_ppm: verdict.road_error_ppm,
            beliefs,
            rivals_ruled_out,
            reason: reason.clone(),
            flags: verdict.flags,
            clean_runs: input.clean_runs,
            contract_after_clean_runs: input.policy.contract_after_clean_runs,
            waits_for_owner: verdict.waits_for_owner,
            wait_reason: verdict.wait_reason,
        }),
    };
    check_request(&request)?;

    before_write(&request)?;
    append_jsonl_record(&project_canon, REQUESTS_FILE, &request)?;
    let decision = match direct {
        None => None,
        Some((img, build)) => {
            catalog.approve_goal(&goal.id, &approval_reason, false, img, build)?;
            save_to_project(&project_canon, &catalog)?;
            let record = ApprovalDecisionRecord {
                schema: DECISION_SCHEMA.to_owned(),
                request_id: request.id.clone(),
                goal_id: goal.id.clone(),
                build: catalog.build.clone(),
                decided_ms: now_ms(),
                decision: ApprovalDecision::Approved,
                reason,
                acknowledge_hold: false,
                decided_by: input.model.to_string(),
            };
            append_jsonl_record(&project_canon, DECISIONS_FILE, &record)?;
            Some(record)
        }
    };
    Ok((
        ModelApprovalOutcome {
            request,
            decision,
            judgement,
        },
        catalog,
    ))
}

/// Every model approval in the project's approval queue, any build, oldest first, with its
/// decisions and where it stands.
///
/// # Errors
/// The project or its approvals files cannot be read, or a record is invalid.
pub fn model_approval_states(project_dir: &Path) -> Result<Vec<ModelApprovalState>, String> {
    let project_canon = check_plain_dir(project_dir)?;
    let (catalog, _) = open_or_init_project(&project_canon)?;
    states_in(&project_canon, &catalog)
}

fn states_in(
    project_canon: &Path,
    catalog: &GoalCatalog,
) -> Result<Vec<ModelApprovalState>, String> {
    let decisions = read_decisions(project_canon)?;
    let mut out = Vec::new();
    for request in read_requests(project_canon)? {
        let Some(approval) = &request.model_approval else {
            continue;
        };
        let decisions: Vec<ApprovalDecisionRecord> = decisions
            .iter()
            .filter(|d| d.request_id == request.id)
            .cloned()
            .collect();
        let standing = standing_of(&request, approval, &decisions, catalog);
        out.push(ModelApprovalState {
            request,
            decisions,
            standing,
        });
    }
    Ok(out)
}

fn standing_of(
    request: &ApprovalRequest,
    approval: &ModelApproval,
    decisions: &[ApprovalDecisionRecord],
    catalog: &GoalCatalog,
) -> ModelApprovalStanding {
    if decisions
        .iter()
        .any(|d| d.decision != ApprovalDecision::Approved || d.goal_id != request.goal_id)
    {
        return ModelApprovalStanding::Overturned;
    }
    let model = approval.decided_by.to_string();
    let took_effect = match decisions.first() {
        None if approval.waits_for_owner => return ModelApprovalStanding::Waiting,
        None => return ModelApprovalStanding::Incomplete,
        // The owner's batch decides a waiting approval; the model decides one that did not
        // wait. Anything else did not come from these code paths.
        Some(first) if approval.waits_for_owner && !is_model_label(&first.decided_by) => {
            ModelApprovalStanding::Confirmed
        }
        Some(first) if !approval.waits_for_owner && first.decided_by == model => {
            ModelApprovalStanding::Stands
        }
        Some(_) => return ModelApprovalStanding::Incomplete,
    };
    // On the build the model approved, the goal must still be Approved. A newer build holds
    // every approved goal on its own; that is not the owner's verdict.
    let still_approved = catalog
        .get(&request.goal_id)
        .is_some_and(|g| g.status == GoalStatus::Approved);
    if catalog.build == request.build && !still_approved {
        return ModelApprovalStanding::Overturned;
    }
    took_effect
}

/// The newest model approval of `goal_id` on the project's build that took effect (shipped
/// on the model's approval or confirmed by the owner) and still stands: the one
/// [`revert_model_approval`] reverts.
///
/// # Errors
/// The goal is unknown or not Approved, no model approval of it stands on this build, or the
/// project cannot be read.
pub fn revertable_model_approval(
    project_dir: &Path,
    goal_id: &str,
) -> Result<ModelApprovalState, String> {
    let project_canon = check_plain_dir(project_dir)?;
    let (catalog, _) = open_or_init_project(&project_canon)?;
    revertable_in(&project_canon, &catalog, goal_id)
}

fn revertable_in(
    project_canon: &Path,
    catalog: &GoalCatalog,
    goal_id: &str,
) -> Result<ModelApprovalState, String> {
    let goal = catalog
        .get(goal_id)
        .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
    if goal.status != GoalStatus::Approved {
        return Err(format!(
            "goal '{goal_id}' is {}, not Approved; there is no approval to revert",
            goal.status.as_str()
        ));
    }
    states_in(project_canon, catalog)?
        .into_iter()
        .rev()
        .find(|s| {
            s.request.goal_id == goal_id
                && s.request.build == catalog.build
                && s.standing.stands()
        })
        .ok_or_else(|| {
            format!(
                "goal '{goal_id}' was not approved by a model on this build; hold it with `goals hold` instead"
            )
        })
}

/// Refuses a hold that would undo an approval that run `run_id` does not own.
///
/// [`GoalCatalog::hold_goal`] clears a goal's approval, so the Autopilot holds an Approved
/// goal only when its approval is the model approval this run recorded on the project's
/// build and shipped on the model's word ([`ModelApprovalStanding::Stands`]). The owner's
/// own approval, one the owner confirmed in a batch and another run's approval stay: only
/// the owner takes those back. A goal that is not Approved passes, and so does an unknown
/// one (the hold itself reports it).
///
/// # Errors
/// The goal is Approved and its approval is not this run's own, or the project or its
/// approvals files cannot be read.
pub fn check_run_may_hold(project_dir: &Path, goal_id: &str, run_id: &str) -> Result<(), String> {
    let project_canon = check_plain_dir(project_dir)?;
    let (catalog, _) = open_or_init_project(&project_canon)?;
    if catalog
        .get(goal_id)
        .is_none_or(|g| g.status != GoalStatus::Approved)
    {
        return Ok(());
    }
    let own = states_in(&project_canon, &catalog)?
        .into_iter()
        .rev()
        .find(|s| {
            s.request.goal_id == goal_id && s.request.build == catalog.build && s.standing.stands()
        })
        .is_some_and(|s| {
            s.standing == ModelApprovalStanding::Stands && s.approval().run_id == run_id
        });
    if own {
        Ok(())
    } else {
        Err(format!(
            "goal '{goal_id}' is Approved and its approval is not this run's own model approval, so this run cannot hold it; only the owner takes back the owner's approvals and those of other runs"
        ))
    }
}

/// The owner holds `goal_id` from outside the approval queue (Desktop's goal view,
/// `goals hold`): the goal is Held with the owner's reason and `catalog` is saved to the
/// project.
///
/// When the goal carries a model approval on the project's build that waits for the owner
/// or stands, the hold takes it back, so the owner's `held` decision is appended for that
/// approval's request as well, as the queue's own Hold would: the hold is dated, the queue
/// shows it, the approval no longer stands on any build, and the Autopilot's clean runs
/// reset at its time, as they do for a revert. The decision is written first: if the hold
/// cannot be saved, the approval already reads as taken back. Returns that decision, if any.
///
/// # Errors
/// `decided_by` is empty, longer than 64 characters or a `model:` label, the reason is
/// empty, the goal is unknown, or a file cannot be read or written.
pub fn hold_goal_as_owner(
    project_dir: &Path,
    catalog: &mut GoalCatalog,
    goal_id: &str,
    reason: &str,
    decided_by: &str,
) -> Result<Option<ApprovalDecisionRecord>, String> {
    let project_canon = check_plain_dir(project_dir)?;
    let decided_by = clean_text(decided_by, 1, 64, "decided_by")?;
    if is_model_label(&decided_by) {
        return Err(format!(
            "decided_by '{decided_by}' claims a model's decision: the owner's hold is recorded under the owner's label"
        ));
    }
    let reason = reason.trim();
    if reason.is_empty() {
        return Err("hold requires a non-empty reason".into());
    }
    if catalog.get(goal_id).is_none() {
        return Err(format!("unknown goal '{goal_id}'"));
    }
    let taken_back = states_in(&project_canon, catalog)?
        .into_iter()
        .rev()
        .find(|s| {
            s.request.goal_id == goal_id
                && s.request.build == catalog.build
                && (s.standing.stands() || s.standing == ModelApprovalStanding::Waiting)
        });
    let decision = match taken_back {
        Some(state) => {
            let record = ApprovalDecisionRecord {
                schema: DECISION_SCHEMA.to_owned(),
                request_id: state.request.id.clone(),
                goal_id: goal_id.to_owned(),
                build: catalog.build.clone(),
                decided_ms: now_ms(),
                decision: ApprovalDecision::Held,
                reason: reason.to_owned(),
                acknowledge_hold: false,
                decided_by,
            };
            append_jsonl_record(&project_canon, DECISIONS_FILE, &record)?;
            Some(record)
        }
        None => None,
    };
    catalog.hold_goal(goal_id, reason)?;
    save_to_project(&project_canon, catalog)?;
    Ok(decision)
}

/// The owner reverts the model's approval of `goal_id`: the goal leaves Approved and is
/// Held with the owner's reason (`Reverted by the owner (person:<label>): <reason>`), and a
/// `held` decision by the owner is appended for the model's request, so every reader of the
/// queue shows the revert. The Autopilot records the revert in its trust ledger first, which
/// resets the game's clean runs to zero.
///
/// The decision is written before the goal. The other way round, a decision that could not
/// be written left a goal that is no longer Approved, so the revert could not be repeated,
/// and an approval that reads as standing again on the next build.
///
/// # Errors
/// `by` is not a `person:` label, the reason is outside 3 to 600 characters, no model
/// approval of the goal stands ([`revertable_model_approval`]), or a file cannot be read or
/// written.
pub fn revert_model_approval(
    project_dir: &Path,
    goal_id: &str,
    reason: &str,
    by: &Attestation,
) -> Result<(ModelApprovalRevert, GoalCatalog), String> {
    if by.form() != AttestationForm::Person {
        return Err(format!(
            "a revert is the owner's decision, recorded as person:<label>, not '{by}'"
        ));
    }
    let reason = clean_text(reason, 3, 600, "reason")?;
    let project_canon = check_plain_dir(project_dir)?;
    let (mut catalog, _) = open_or_init_project(&project_canon)?;
    let state = revertable_in(&project_canon, &catalog, goal_id)?;
    catalog.hold_goal(goal_id, &format!("Reverted by the owner ({by}): {reason}"))?;
    let decision = ApprovalDecisionRecord {
        schema: DECISION_SCHEMA.to_owned(),
        request_id: state.request.id.clone(),
        goal_id: goal_id.to_owned(),
        build: catalog.build.clone(),
        decided_ms: now_ms(),
        decision: ApprovalDecision::Held,
        reason: format!("Reverted: {reason}"),
        acknowledge_hold: false,
        decided_by: by.to_string(),
    };
    append_jsonl_record(&project_canon, DECISIONS_FILE, &decision)?;
    save_to_project(&project_canon, &catalog)?;
    let approval = state.approval();
    Ok((
        ModelApprovalRevert {
            request_id: state.request.id.clone(),
            goal_id: goal_id.to_owned(),
            build: state.request.build.clone(),
            run_id: approval.run_id.clone(),
            game: approval.game.clone(),
            decision,
        },
        catalog,
    ))
}

/// Checks a request's `model_approval` against itself and the request when the file is read:
/// a model approval names a `model:` label that is also the request's `requested_by`, decides
/// `approved` on an `approve_goal` request, lists only tool-checked roads, flags a missing
/// semantic road, and gives a reason exactly when it waits. Requests without one pass.
pub(crate) fn check_request(request: &ApprovalRequest) -> Result<(), String> {
    let Some(a) = &request.model_approval else {
        return Ok(());
    };
    let fail = |why: &str| Err(format!("invalid model approval: {why}"));
    if a.schema != MODEL_APPROVAL_SCHEMA {
        return fail("unknown schema");
    }
    if a.decided_by.form() != AttestationForm::Model {
        return fail("decided_by must be model:<id>");
    }
    if request.requested_by != a.decided_by.to_string() {
        return fail("requested_by must equal decided_by");
    }
    if a.decision != ApprovalDecision::Approved || request.kind != ApprovalRequestKind::ApproveGoal
    {
        return fail("a model approval approves a goal");
    }
    if !id_ok(&a.run_id) || a.game.trim().is_empty() {
        return fail("run_id and game are required");
    }
    if a.roads.iter().any(|r| !r.tool_checked) {
        return fail("roads lists only tool-checked roads");
    }
    let semantic = a.roads.iter().any(|r| r.class.is_semantic());
    if a.semantic_road_checked != semantic
        || a.flags.contains(&ApprovalFlag::NoToolCheckedSemanticRoad) == semantic
    {
        return fail("semantic_road_checked and its flag disagree with the roads");
    }
    if a.waits_for_owner != a.wait_reason.is_some() {
        return fail("wait_reason is given exactly when the approval waits");
    }
    let notes_ok = |notes: &[String]| (1..=MAX_MODEL_NOTES).contains(&notes.len());
    if !notes_ok(&a.beliefs) || !notes_ok(&a.rivals_ruled_out) || a.reason.trim().is_empty() {
        return fail("beliefs, rivals_ruled_out and reason are required");
    }
    Ok(())
}

fn clean_notes(notes: &[String], what: &str) -> Result<Vec<String>, String> {
    if notes.is_empty() || notes.len() > MAX_MODEL_NOTES {
        return Err(format!(
            "{what} needs 1 to {MAX_MODEL_NOTES} entries, found {}",
            notes.len()
        ));
    }
    let mut out = Vec::with_capacity(notes.len());
    for note in notes {
        let note = clean_text(note, MODEL_NOTE_CHARS.0, MODEL_NOTE_CHARS.1, what)?;
        if !out.contains(&note) {
            out.push(note);
        }
    }
    Ok(out)
}

/// Contradictory evidence that still counts against the goal's current candidate on `build`
/// (the judge counts the same).
fn active_contradictions(goal: &Goal, build: &str) -> usize {
    let cand_rva = goal.candidate.as_ref().and_then(|c| c.rva);
    goal.evidence
        .iter()
        .filter(|ev| {
            ev.stance == EvidenceStance::Contradictory
                && !ev.stale
                && ev.build == build
                && (ev.target_value.is_none() || cand_rva.is_none() || ev.target_value == cand_rva)
        })
        .count()
}

/// A run id: 1 to 64 characters of `[A-Za-z0-9._-]`, starting with a letter or digit.
fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_labels_are_recognized_however_they_are_written() {
        for label in [
            "model:claude",
            "MODEL:x",
            " model : x",
            "Model\u{200b}:x",
            "mo-del:x",
            "m o d e l:x",
        ] {
            assert!(is_model_label(label), "{label:?}");
        }
        for label in [
            "cli",
            "desktop",
            "person:model",
            "agent:model",
            "models:x",
            "mcp",
        ] {
            assert!(!is_model_label(label), "{label:?}");
        }
    }
}
