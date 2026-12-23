//! File-backed Human-in-the-Loop (HITL) approval queue and deterministic 4-stage
//! self-replication judgement engine (`<project>/approvals/`).
//!
//! Keeps human review fast and low-noise without weakening Sledgehammer's epistemic rules:
//!
//! 1. **Append-only UTF-8 (no BOM) JSONL files strictly inside `<project>/approvals/`:**
//!    * `replications.jsonl` — self-replication attempts executed by the agent (or recorded
//!      automatically by `goals decompile`, `goals auto-sig`, `goals watch`, `goals trace`).
//!    * `requests.jsonl` — bounded approval requests queued for the human maintainer.
//!    * `decisions.jsonl` — maintainer decisions written ONLY by Sledgehammer Desktop or
//!      explicit maintainer CLI commands (`goals approval-decide`).
//! 2. **Deterministic 4-stage judgement (computed in Rust from on-disk facts, never AI self-grades):**
//!    * [`JudgementTier::NeedsMoreResearch`] — basic homework incomplete (pending, blocked by
//!      `depends_on`, unverified locator, missing counterevidence). Refused on submission.
//!    * [`JudgementTier::NeedsSelfReplication`] — candidate is verified on disk, but lacks
//!      strong corroboration (or carries ambiguity/ICF/conflicts) and no self-replication check
//!      has been attempted yet on the current build. Refused on submission with runnable
//!      replication steps so the AI tries to prove or falsify the target itself first.
//!    * [`JudgementTier::HighConfidenceReady`] — verified on build, zero conflicts/staleness/ICF
//!      ambiguity, non-trivial counterevidence, and tool-checked semantic evidence for this
//!      goal and candidate. Queued quietly for 1-click batch approval in Desktop
//!      (`Approve All N Clear`).
//!    * [`JudgementTier::NeedsHumanJudgement`] — allowed only after self-replication failed, stayed
//!      inconclusive, hit an irreconcilable conflict/ICF/hold choice, or needs manual live play.
//!      Requires concrete `testing_suggestions` and snapshots `replications_tried`.
//!
//!    Only roads that tool code checked (`attested_by` `tool:`, see [`crate::attest`]) count.
//!    Roads that rest on an agent's or a person's claim are listed apart as asserted roads.
//! 3. **Hard trust boundary:** Approving any request (single or batch) ALWAYS re-verifies every
//!    signature against the exact `--exe` PE image via [`GoalCatalog::approve_goal`] before
//!    writing `goals.json` and appending to `decisions.jsonl`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sledgehammer_index::{
    inventory,
    project::{self, Project},
};
use sledgehammer_scan::{is_valid_sha256, sig::Signature, PeImage, TargetKind};

use crate::attest::{
    describe, evidence_attestation, evidence_road_class, replication_attestation,
    replication_road_class, tool_names, Attestation, AttestationForm, RoadClass,
};
use crate::goals::{
    open_or_init_project, save_to_project, validate_counterevidence, EvidenceItem, EvidenceKind,
    EvidenceStance, Goal, GoalCandidate, GoalCatalog, GoalStatus, Playbook,
};
use crate::model_approval::{self, ModelApproval};

/// Subdirectory inside a private Sledgehammer project holding the HITL JSONL files.
pub const APPROVALS_DIR: &str = "approvals";
/// Append-only JSONL file of self-replication attempts.
pub const REPLICATIONS_FILE: &str = "replications.jsonl";
/// Append-only JSONL file of queued approval requests.
pub const REQUESTS_FILE: &str = "requests.jsonl";
/// Append-only JSONL file of maintainer approval decisions.
pub const DECISIONS_FILE: &str = "decisions.jsonl";

/// Schema identifier for [`ReplicationAttempt`] lines in `replications.jsonl`.
pub const REPLICATION_SCHEMA: &str = "sledgehammer.replication-attempt/1";
/// Schema identifier for [`ApprovalRequest`] lines in `requests.jsonl`.
pub const REQUEST_SCHEMA: &str = "sledgehammer.approval-request/1";
/// Schema identifier for [`ApprovalDecisionRecord`] lines in `decisions.jsonl`.
pub const DECISION_SCHEMA: &str = "sledgehammer.approval-decision/1";

const MAX_JSONL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_JSONL_RECORDS: usize = 4_096;
const MAX_EVIDENCE_REFS: usize = 32;
const MAX_RIVAL_OPTIONS: usize = 8;
pub(crate) const MAX_TESTING_SUGGESTIONS: usize = 8;
const MAX_WAIT_SECS: u64 = 3_600;
const WAIT_POLL_MS: u64 = 150;

static RECORD_SEQ: AtomicU64 = AtomicU64::new(1);

/// Concrete strategy used for an autonomous self-replication or falsification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationStrategy {
    /// Targeted Ghidra SSA P-Code extraction (`goals decompile` / `structure/2`).
    GhidraPcode,
    /// Static struct-field slicing across an owner class or function receiver (`goals struct-slice`).
    StructSlice,
    /// Synthesizing or verifying a second independent signature family (`goals auto-sig` / `verify`).
    OrthogonalSignature,
    /// Cross-checking rival candidate callers, callees, globals, and strings (`goals inspect`).
    RivalElimination,
    /// Live memory scan + hardware watchpoint `FieldInsn` promotion (`goals watch`).
    LiveWatchpoint,
    /// Held-out differential action trace against negative and competing controls (`goals trace`).
    LiveActionTrace,
    /// Live heap descriptor registry scan or `loaded_image` engine-pack agreement check.
    LiveRegistryPack,
    /// A test value written to the live game, seen on screen, and restored
    /// (`run_recipe` `mutate`): the address holds what the screen shows.
    LiveMutation,
    /// Passive function-entry canary confirming differential or cadence firing
    /// against negative controls and rivals (`run_recipe` `canary`).
    LiveCanary,
    /// Read-only live structural verification of a registry table, vtable, or RTTI array
    /// (`run_recipe` `verify_table`).
    LiveTableVerify,
    /// Read-only live pointer-chain / field-value probe confirming runtime invariants
    /// (`run_recipe` `probe_field`).
    LiveFieldProbe,
    /// Other bounded falsification check documented with its command and cited evidence.
    CustomProbe,
}

impl ReplicationStrategy {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GhidraPcode => "ghidra_pcode",
            Self::StructSlice => "struct_slice",
            Self::OrthogonalSignature => "orthogonal_signature",
            Self::RivalElimination => "rival_elimination",
            Self::LiveWatchpoint => "live_watchpoint",
            Self::LiveActionTrace => "live_action_trace",
            Self::LiveRegistryPack => "live_registry_pack",
            Self::LiveMutation => "live_mutation",
            Self::LiveCanary => "live_canary",
            Self::LiveTableVerify => "live_table_verify",
            Self::LiveFieldProbe => "live_field_probe",
            Self::CustomProbe => "custom_probe",
        }
    }

    /// Parses a CLI/JSON strategy string.
    ///
    /// # Errors
    /// Returns a helpful error listing valid strategies when `raw` is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ghidra_pcode" | "decompile" => Ok(Self::GhidraPcode),
            "struct_slice" | "slice" => Ok(Self::StructSlice),
            "orthogonal_signature" | "auto_sig" | "signature" => Ok(Self::OrthogonalSignature),
            "rival_elimination" | "rival" | "inspect" => Ok(Self::RivalElimination),
            "live_watchpoint" | "watchpoint" | "watch" => Ok(Self::LiveWatchpoint),
            "live_action_trace" | "action_trace" | "trace" => Ok(Self::LiveActionTrace),
            "live_registry_pack" | "live_registry" | "live_pack" => Ok(Self::LiveRegistryPack),
            "live_mutation" | "mutation" => Ok(Self::LiveMutation),
            "live_canary" | "canary" => Ok(Self::LiveCanary),
            "live_table_verify" | "table_verify" | "verify_table" => Ok(Self::LiveTableVerify),
            "live_field_probe" | "field_probe" | "probe_field" => Ok(Self::LiveFieldProbe),
            "custom_probe" | "custom" => Ok(Self::CustomProbe),
            other => Err(format!(
                "unknown replication strategy '{other}' (expected ghidra_pcode, struct_slice, orthogonal_signature, rival_elimination, live_watchpoint, live_action_trace, live_registry_pack, live_mutation, live_canary, live_table_verify, live_field_probe, or custom_probe)"
            )),
        }
    }
}

/// Outcome of one self-replication or falsification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationOutcome {
    /// Attempt corroborated the active candidate.
    Confirmed,
    /// Attempt ran cleanly but remained ambiguous or tied across rivals.
    Inconclusive,
    /// Attempt failed to reproduce or contradicted the hypothesis.
    Failed,
    /// Live replication was refused by an active engine-pack hazard.
    BlockedByHazard,
    /// Offline avenues were exhausted and a live gameplay session is needed.
    NeedsLiveSession,
}

impl ReplicationOutcome {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Inconclusive => "inconclusive",
            Self::Failed => "failed",
            Self::BlockedByHazard => "blocked_by_hazard",
            Self::NeedsLiveSession => "needs_live_session",
        }
    }

    /// Parses a CLI/JSON outcome string.
    ///
    /// # Errors
    /// Returns an error listing valid outcomes when `raw` is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "confirmed" => Ok(Self::Confirmed),
            "inconclusive" => Ok(Self::Inconclusive),
            "failed" => Ok(Self::Failed),
            "blocked_by_hazard" | "hazard" => Ok(Self::BlockedByHazard),
            "needs_live_session" | "needs_live" => Ok(Self::NeedsLiveSession),
            other => Err(format!(
                "unknown replication outcome '{other}' (expected confirmed, inconclusive, failed, blocked_by_hazard, or needs_live_session)"
            )),
        }
    }
}

/// One logged self-replication attempt stored in `<project>/approvals/replications.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationAttempt {
    /// Always [`REPLICATION_SCHEMA`].
    pub schema: String,
    /// Unique attempt identifier (`rep-<ms>-<seq>`).
    pub id: String,
    /// UTC epoch milliseconds when recorded.
    pub created_ms: u64,
    /// Target goal ID.
    pub goal_id: String,
    /// Lowercase SHA-256 of the project build when run.
    pub build: String,
    /// Optional project snapshot revision digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_revision: Option<String>,
    /// Active candidate RVA or field offset when the attempt ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_rva: Option<u32>,
    /// The active candidate's containing function (`fn_rva`) when the attempt ran. With
    /// `candidate_rva` it names the pair (offset, function) a field goal's attempt checked.
    /// Absent when the candidate named no function, and on attempts written before this field
    /// existed (see [`judge_goal`] for how those count).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_fn_rva: Option<u32>,
    /// The function the tool examined, for a check of one function (a P-Code decompile).
    /// Written only when it is the candidate's RVA or `fn_rva`; absent on other strategies and
    /// on attempts written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_rva: Option<u32>,
    /// Strategy executed.
    pub strategy: ReplicationStrategy,
    /// Falsifiable prediction the agent tested.
    pub hypothesis: String,
    /// Concrete command or tool executed.
    pub command: String,
    /// Observed outcome.
    pub outcome: ReplicationOutcome,
    /// Plain-English summary of what the attempt observed.
    pub summary: String,
    /// Cited project evidence references (`fn:0x...`, `structure_v2:0x...`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    /// Optional plain-English test suggestion for the human if escalation becomes needed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_human_test: Option<String>,
    /// Who recorded the attempt. Attempts written since attestation repeat `attested_by` here;
    /// older ones hold a free-text recorder label (`cli`, `mcp`, `auto:decompile`, ...), which
    /// the judge reads only through the legacy mapping in [`crate::attest`].
    pub recorded_by: String,
    /// Who checked the attempt: `tool:<name>@<version>` when the code path that ran it logged
    /// it, `agent:<backend>` for a model's claim, `person:<label>` for a person's word. Absent
    /// only on attempts written before attestation (see
    /// [`crate::attest::replication_attestation`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_by: Option<Attestation>,
}

impl ReplicationAttempt {
    /// Who checked this attempt: `attested_by`, or the legacy mapping for an attempt written
    /// before attestation (`None`: unattested, so asserted).
    #[must_use]
    pub fn attestation(&self) -> Option<Attestation> {
        crate::attest::replication_attestation(self)
    }
}

/// Input parameters for logging a new [`ReplicationAttempt`].
#[derive(Debug, Clone)]
pub struct NewReplicationAttempt {
    /// Target goal ID.
    pub goal_id: String,
    /// Strategy executed.
    pub strategy: ReplicationStrategy,
    /// Falsifiable prediction tested.
    pub hypothesis: String,
    /// Command or tool executed.
    pub command: String,
    /// Observed outcome.
    pub outcome: ReplicationOutcome,
    /// Plain-English summary of observed facts.
    pub summary: String,
    /// Cited evidence references.
    pub evidence_refs: Vec<String>,
    /// Optional plain-English test suggestion for human escalation.
    pub suggested_human_test: Option<String>,
    /// Who checked the attempt. Tool code passes [`Attestation::tool`] with its own name;
    /// a CLI or MCP caller's label comes from [`crate::attest::parse_untrusted`] or the
    /// surface's own `person:` / `agent:` label, never `tool:`. `model:` is refused.
    pub attested_by: Attestation,
}

/// Deterministic 4-stage readiness tier computed from actual on-disk goal & replication facts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JudgementTier {
    /// Basic homework is incomplete (pending, blocked, unverified, weak counterevidence).
    /// Bounced back to the AI; never enters the human inbox.
    NeedsMoreResearch,
    /// Candidate is verified, but lacks strong corroboration or has unresolved ambiguity and
    /// no self-replication attempt has been tried on this build yet. Bounced back to the AI
    /// with concrete replication checks to run itself first.
    NeedsSelfReplication,
    /// Independently verified, conflict-free, and supported by tool-checked semantic evidence
    /// for this goal and candidate. Queued quietly for 1-click batch approval
    /// in Desktop (`Approve All N Clear`).
    HighConfidenceReady,
    /// Self-replication failed, stayed inconclusive, hit an irreconcilable conflict/ICF/hold
    /// decision, or requires live gameplay the AI cannot run unattended. Highlighted for individual
    /// human review with tried replications and concrete testing suggestions.
    NeedsHumanJudgement,
}

impl JudgementTier {
    /// Stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeedsMoreResearch => "needs_more_research",
            Self::NeedsSelfReplication => "needs_self_replication",
            Self::HighConfidenceReady => "high_confidence_ready",
            Self::NeedsHumanJudgement => "needs_human_judgement",
        }
    }
}

/// One concrete autonomous replication check recommended by the judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedReplication {
    /// Strategy to execute.
    pub strategy: ReplicationStrategy,
    /// Plain-English explanation of what this check will prove or falsify.
    pub why: String,
    /// Ready-to-run CLI command or MCP tool hint.
    pub command_hint: String,
}

/// One corroboration road the judge found, with its class and who checked it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgedRoad {
    /// Road key as listed in [`GoalJudgement::corroboration_roads`] or
    /// [`GoalJudgement::asserted_roads`] (`evidence:<kind>`,
    /// `orthogonal_signatures:<families>`, `replication:<strategy>`).
    pub road: String,
    /// Road class ([`RoadClass`]): semantic, structural, or asserted.
    pub class: RoadClass,
    /// Who checked the strongest record behind the road (`None`: a legacy record without
    /// attestation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_by: Option<Attestation>,
    /// `true` when tool code checked the road, so the judge counts it.
    pub tool_checked: bool,
}

/// Deterministic judgement report for one goal (read-only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalJudgement {
    /// Target goal ID.
    pub goal_id: String,
    /// Current lifecycle status.
    pub status: GoalStatus,
    /// Computed 4-stage readiness tier.
    pub tier: JudgementTier,
    /// Active candidate RVA or field offset, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_rva: Option<u32>,
    /// Attested roads: independent corroboration that tool code checked on this build. Only
    /// these count toward [`JudgementTier::HighConfidenceReady`] and the two-road rule.
    pub corroboration_roads: Vec<String>,
    /// Asserted roads: support that rests only on a claim (`agent:`, `person:`, or a record
    /// without attestation). Shown as context, never counted.
    #[serde(default)]
    pub asserted_roads: Vec<String>,
    /// Every road with its class and attestation.
    #[serde(default)]
    pub roads: Vec<JudgedRoad>,
    /// `true` when a tool-checked semantic road supports what the goal means. `false` means
    /// its meaning is only claimed: structural roads find the address, not what it means.
    #[serde(default)]
    pub semantic_road_checked: bool,
    /// Concrete gaps or ambiguity reasons preventing `HighConfidenceReady`.
    pub blockers: Vec<String>,
    /// Number of current-build replication attempts already logged for this goal/candidate.
    pub replications_logged: usize,
    /// Concrete autonomous checks the AI should run next before escalating.
    pub suggested_replications: Vec<SuggestedReplication>,
    /// Plain-English human test suggestions useful if self-replication fails or stays inconclusive.
    pub recommended_testing_suggestions: Vec<String>,
    /// `true` when `submit_approval_request` will accept a request right now.
    pub can_submit_request: bool,
}

/// Category of an approval request queued for the maintainer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRequestKind {
    /// Standard approval request (batch-ready clear or escalated judgement).
    ApproveGoal,
    /// Offline checks exhausted; asks maintainer to run or confirm a live in-game check.
    ConfirmLive,
    /// Asks maintainer to review and explicitly reopen a previously `Held` goal.
    ReopenHold,
}

impl ApprovalRequestKind {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApproveGoal => "approve_goal",
            Self::ConfirmLive => "confirm_live",
            Self::ReopenHold => "reopen_hold",
        }
    }

    /// Parses a CLI/JSON request kind string.
    ///
    /// # Errors
    /// Rejects unknown request kinds.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "approve_goal" | "approve" => Ok(Self::ApproveGoal),
            "confirm_live" | "live" => Ok(Self::ConfirmLive),
            "reopen_hold" | "reopen" => Ok(Self::ReopenHold),
            other => Err(format!(
                "unknown approval request kind '{other}' (expected approve_goal, confirm_live, or reopen_hold)"
            )),
        }
    }
}

/// One competing candidate option surfaced side-by-side on escalated judgement cards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RivalOption {
    /// Candidate RVA or field offset.
    pub rva: u32,
    /// Short human-readable label.
    pub label: String,
    /// Plain-English explanation of why this rival is plausible or disputed.
    pub summary: String,
}

/// One queued HITL approval request stored in `<project>/approvals/requests.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    /// Always [`REQUEST_SCHEMA`].
    pub schema: String,
    /// Unique request identifier (`req-<ms>-<seq>`).
    pub id: String,
    /// UTC epoch milliseconds when queued.
    pub created_ms: u64,
    /// Target goal ID.
    pub goal_id: String,
    /// Human-readable goal title snapshot.
    pub goal_title: String,
    /// Expected target kind (`function`, `data`, `vtable`, `field_offset`).
    pub goal_kind: TargetKind,
    /// Exact lowercase SHA-256 of the build this request applies to.
    pub build: String,
    /// Optional project snapshot revision digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_revision: Option<String>,
    /// Request category.
    pub kind: ApprovalRequestKind,
    /// Deterministically computed tier (`HighConfidenceReady` or `NeedsHumanJudgement`).
    pub tier: JudgementTier,
    /// Candidate RVA or field offset snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_rva: Option<u32>,
    /// What the request asks to approve, as [`GoalCandidate::binding_digest`]. A decision on
    /// the request counts only while the goal's candidate still has it. `None` for requests
    /// queued before it was recorded, which are held to `candidate_rva` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_binding: Option<String>,
    /// Number of fallback signatures attached to the candidate.
    pub signatures_count: usize,
    /// `true` if signatures resolved uniquely on `build` when queued.
    pub verified_on_build: bool,
    /// Plain-English rationale for the maintainer.
    pub summary: String,
    /// Non-trivial counterevidence / rival check recorded on the candidate.
    pub counterevidence: String,
    /// Attested roads (checked by tool code) the deterministic judge counted when queued.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub corroboration_roads: Vec<String>,
    /// Asserted roads (only claimed) the judge listed as context when queued.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asserted_roads: Vec<String>,
    /// `Some(true)` when a tool-checked semantic road supported the goal's meaning when
    /// queued, `Some(false)` when its meaning was only claimed, `None` for requests queued
    /// before attestation existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_road_checked: Option<bool>,
    /// Cited project source references (`fn:0x...`, `structure_v2:0x...`, etc.).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
    /// Optional competing candidate options for side-by-side comparison.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rival_options: Vec<RivalOption>,
    /// Snapshot of self-replication attempts tried on this build before queueing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replications_tried: Vec<ReplicationAttempt>,
    /// Concrete plain-English testing suggestions (required for `NeedsHumanJudgement`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub testing_suggestions: Vec<String>,
    /// Who submitted the request (`cli`, `mcp`, etc.). For a model approval it is the
    /// model's `model:<id>` label, the same as `model_approval.decided_by`.
    pub requested_by: String,
    /// Set when the Autopilot's model approved the goal: the model approval with its evidence
    /// ([`crate::model_approval`], `sledgehammer.model-approval/1`). Requests without it
    /// (every request written before it existed) are ordinary requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_approval: Option<ModelApproval>,
}

/// Input parameters for submitting a new approval request.
#[derive(Debug, Clone)]
pub struct SubmitApprovalRequest {
    /// Target goal ID.
    pub goal_id: String,
    /// Request category (defaults to [`ApprovalRequestKind::ApproveGoal`]).
    pub kind: ApprovalRequestKind,
    /// Plain-English summary for the maintainer.
    pub summary: String,
    /// Optional counterevidence override (falls back to the candidate's stored counterevidence).
    pub counterevidence: Option<String>,
    /// Optional competing candidate options to show side-by-side.
    pub rival_options: Vec<RivalOption>,
    /// Plain-English testing suggestions (required when escalated to `NeedsHumanJudgement`).
    pub testing_suggestions: Vec<String>,
    /// Requester label (`cli`, `mcp`, etc.).
    pub requested_by: String,
}

/// Result of attempting to submit an approval request through the deterministic judge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SubmitApprovalOutcome {
    /// Request passed the judge and was queued into `approvals/requests.jsonl` (or matched an
    /// identical open request).
    Queued {
        /// `true` if an equivalent pending request already existed and was reused.
        deduplicated: bool,
        /// The queued request.
        request: Box<ApprovalRequest>,
        /// Deterministic judgement details.
        judgement: GoalJudgement,
    },
    /// Judge bounced the request back to the AI (`NeedsMoreResearch` or `NeedsSelfReplication`).
    /// Nothing was added to the human inbox.
    Bounced {
        /// Plain-English explanation of why the human was not interrupted.
        reason: String,
        /// Deterministic judgement with concrete next research or self-replication steps.
        judgement: GoalJudgement,
    },
}

/// Maintainer decision written into `<project>/approvals/decisions.jsonl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    /// Approved after deterministic EXE signature re-verification (`goals.json` -> `Approved`).
    Approved,
    /// Placed on Hold (`goals.json` -> `Held`).
    Held,
    /// Rejected without approving or holding (agent may investigate alternatives).
    Rejected,
    /// Sent back for a live in-game check with maintainer guidance.
    NeedsLiveCheck,
}

impl ApprovalDecision {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approved => "approved",
            Self::Held => "held",
            Self::Rejected => "rejected",
            Self::NeedsLiveCheck => "needs_live_check",
        }
    }

    /// Parses a CLI/JSON decision word.
    ///
    /// # Errors
    /// Rejects unknown decisions.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "approve" | "approved" => Ok(Self::Approved),
            "hold" | "held" => Ok(Self::Held),
            "reject" | "rejected" => Ok(Self::Rejected),
            "needs_live_check" | "live_check" | "check_live" => Ok(Self::NeedsLiveCheck),
            other => Err(format!(
                "unknown approval decision '{other}' (expected approve, hold, reject, or needs_live_check)"
            )),
        }
    }
}

/// One append-only decision record in `<project>/approvals/decisions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalDecisionRecord {
    /// Always [`DECISION_SCHEMA`].
    pub schema: String,
    /// Request ID this decision resolves.
    pub request_id: String,
    /// Target goal ID.
    pub goal_id: String,
    /// Build digest the decision applies to.
    pub build: String,
    /// UTC epoch milliseconds when decided.
    pub decided_ms: u64,
    /// Maintainer's decision.
    pub decision: ApprovalDecision,
    /// Plain-English reason or guidance recorded by the maintainer.
    pub reason: String,
    /// `true` if a prior `Held` status was explicitly acknowledged.
    #[serde(default)]
    pub acknowledge_hold: bool,
    /// Who recorded the decision (`desktop` or `cli`).
    pub decided_by: String,
}

/// Pair of a request and the maintainer decision that resolved it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedApproval {
    /// Original request.
    pub request: ApprovalRequest,
    /// Maintainer decision.
    pub decision: ApprovalDecisionRecord,
}

/// Clean-room shareable counts for an approval queue snapshot (zero game strings or RVAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalQueueCounts {
    /// Open `HighConfidenceReady` requests ready for 1-click batch approval.
    pub pending_clear: usize,
    /// Open `NeedsHumanJudgement` requests requiring individual maintainer attention.
    pub pending_needs_decision: usize,
    /// Undecided requests belonging to an older build.
    pub stale: usize,
    /// Resolved requests with matching decisions.
    pub decided: usize,
    /// Self-replication attempts recorded on the current build.
    pub replications: usize,
}

/// Complete view of `<project>/approvals/` joined against the current project build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalQueueSnapshot {
    /// Active project build SHA-256.
    pub build: String,
    /// Shareable aggregate counts.
    pub counts: ApprovalQueueCounts,
    /// Open `HighConfidenceReady` requests for quiet 1-click batch approval.
    pub pending_clear: Vec<ApprovalRequest>,
    /// Open `NeedsHumanJudgement` requests requiring individual review.
    pub pending_needs_decision: Vec<ApprovalRequest>,
    /// Undecided requests from older builds (never approvable).
    pub stale_requests: Vec<ApprovalRequest>,
    /// Resolved requests and their decisions (newest first).
    pub decided: Vec<ResolvedApproval>,
    /// Logged self-replication attempts on the current build.
    pub replications: Vec<ReplicationAttempt>,
}

/// Result of batch-approving `HighConfidenceReady` requests (`Approve All N Clear`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchApproveClearReport {
    /// Approved request/goal pairs.
    pub approved: Vec<ApprovalDecisionRecord>,
    /// Requests skipped because they were no longer `HighConfidenceReady`, already decided,
    /// or failed EXE re-verification (`(request_id, reason)`).
    pub skipped: Vec<(String, String)>,
}

/// Fast metadata fingerprint for low-CPU live polling in Desktop.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueueFingerprint {
    /// `(exists, len, modified_nanos)` for `requests.jsonl`.
    pub requests: (bool, u64, u128),
    /// `(exists, len, modified_nanos)` for `decisions.jsonl`.
    pub decisions: (bool, u64, u128),
    /// `(exists, len, modified_nanos)` for `replications.jsonl`.
    pub replications: (bool, u64, u128),
}

/// Current UTC epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

/// Computes a lightweight metadata fingerprint of `<project>/approvals/` without parsing files.
///
/// Returns `Err` if `<project>` or `<project>/approvals` is a symlink/reparse point.
///
/// # Errors
/// Fails closed on symlinks/reparse points.
pub fn queue_fingerprint(project_dir: &Path) -> Result<QueueFingerprint, String> {
    let dir = project_dir.join(APPROVALS_DIR);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(QueueFingerprint::default());
        }
        Err(e) => return Err(format!("cannot inspect approvals directory: {e}")),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err("approvals directory must be a plain local directory".into());
            }
        }
    }
    let stat = |name: &str| -> Result<(bool, u64, u128), String> {
        let p = dir.join(name);
        match fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((false, 0, 0)),
            Err(e) => Err(format!("cannot inspect {name}: {e}")),
            Ok(m) => {
                if is_link_or_reparse(&m) || !m.is_file() {
                    return Err(format!("approvals/{name} must be a regular local file"));
                }
                let nanos = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                Ok((true, m.len(), nanos))
            }
        }
    };
    Ok(QueueFingerprint {
        requests: stat(REQUESTS_FILE)?,
        decisions: stat(DECISIONS_FILE)?,
        replications: stat(REPLICATIONS_FILE)?,
    })
}

/// Evaluates one goal with the deterministic 4-stage judgement engine (read-only).
///
/// Never trusts AI self-reported confidence: computes corroboration roads, blockers,
/// logged replications, and concrete next checks directly from `catalog` and `replications`.
/// Each road is classified by [`crate::attest`]: only tool-checked roads count toward
/// [`JudgementTier::HighConfidenceReady`] and the two-road rule; asserted roads (an agent's or
/// a person's claim, or an unattested legacy record) are listed apart as context.
#[must_use]
pub fn judge_goal(
    catalog: &GoalCatalog,
    goal: &Goal,
    replications: &[ReplicationAttempt],
) -> GoalJudgement {
    let assess = catalog.assess(goal);
    let cand_rva = goal.candidate.as_ref().and_then(|c| c.rva);

    // The replications made on this build for the goal's current candidate.
    let relevant_reps: Vec<&ReplicationAttempt> = replications
        .iter()
        .filter(|r| replication_is_for_candidate(goal, &catalog.build, r))
        .collect();

    let mut blockers = Vec::new();
    let mut suggested_replications = Vec::new();
    let mut testing_suggestions = Vec::new();

    // 1. Collect non-stale corroboration roads for the active candidate, each with who checked
    //    it. Only tool-checked roads count; asserted ones stay visible as context.
    //    Contradictions count whoever recorded them (fail closed).
    let mut roads = RoadList::default();
    let mut supporting_kinds: BTreeSet<EvidenceKind> = BTreeSet::new();
    let mut evidence_roads: BTreeMap<EvidenceKind, (RoadClass, Option<Attestation>)> =
        BTreeMap::new();
    let mut active_contradictions = 0usize;
    let mut has_live_supporting = false;

    for ev in &goal.evidence {
        if ev.stale || ev.build != catalog.build {
            continue;
        }
        if !evidence_is_for_candidate(goal, ev) {
            continue;
        }
        match ev.stance {
            EvidenceStance::Supporting => {
                supporting_kinds.insert(ev.kind);
                // An AI proposal is the hypothesis itself, never a road.
                if ev.kind == EvidenceKind::AiProposal {
                    continue;
                }
                let attested_by = evidence_attestation(ev);
                let class = evidence_road_class(ev.kind, attested_by.as_ref());
                let class = if ev.kind.is_live()
                    && class.is_tool_checked()
                    && (!observation_matches(goal, ev)
                        || ev.project_revision != catalog.project_revision
                        || (class.is_semantic()
                            && !catalog
                                .project_revision
                                .as_deref()
                                .is_some_and(is_valid_sha256)))
                {
                    RoadClass::Asserted
                } else {
                    class
                };
                if class.is_semantic() && ev.kind.is_live() {
                    has_live_supporting = true;
                }
                keep_stronger(evidence_roads.entry(ev.kind), class, attested_by);
            }
            EvidenceStance::Contradictory => {
                active_contradictions += 1;
            }
        }
    }
    for (kind, (class, attested_by)) in evidence_roads {
        roads.add(
            format!("evidence:{}", evidence_kind_word(kind)),
            class,
            attested_by,
        );
    }

    // Orthogonal signature families on the candidate, verified by `verify_goal` on this build.
    let mut sig_families: BTreeSet<&'static str> = BTreeSet::new();
    let mut signature_road = None;
    if assess.locator_verified_on_build {
        if let Some(cand) = &goal.candidate {
            for sig in &cand.signatures {
                sig_families.insert(signature_family(sig));
            }
        }
        if sig_families.len() >= 2 {
            let joined = sig_families.iter().copied().collect::<Vec<_>>().join("+");
            let key = format!("orthogonal_signatures:{joined}");
            let verifier = Attestation::tool(tool_names::VERIFY, env!("CARGO_PKG_VERSION")).ok();
            let class =
                replication_road_class(ReplicationStrategy::OrthogonalSignature, verifier.as_ref());
            roads.add(key.clone(), class, verifier);
            signature_road = Some(key);
        }
    }

    // Confirmed self-replication attempts add roads; the same check already counted as an
    // evidence or signature road counts once, as the stronger of the two.
    let mut confirmed_reps: BTreeMap<ReplicationStrategy, (RoadClass, Option<Attestation>)> =
        BTreeMap::new();
    let mut tool_tried: BTreeSet<ReplicationStrategy> = BTreeSet::new();
    let mut has_failed_or_inconclusive_rep = false;
    for rep in &relevant_reps {
        let attested_by = replication_attestation(rep);
        let class = replication_road_class(rep.strategy, attested_by.as_ref());
        if class.is_tool_checked() {
            tool_tried.insert(rep.strategy);
        }
        match rep.outcome {
            ReplicationOutcome::Confirmed => {
                keep_stronger(confirmed_reps.entry(rep.strategy), class, attested_by);
            }
            ReplicationOutcome::Inconclusive
            | ReplicationOutcome::Failed
            | ReplicationOutcome::BlockedByHazard
            | ReplicationOutcome::NeedsLiveSession => {
                has_failed_or_inconclusive_rep = true;
                if let Some(ref test_hint) = rep.suggested_human_test {
                    if !testing_suggestions.contains(test_hint) {
                        testing_suggestions.push(test_hint.clone());
                    }
                }
            }
        }
    }
    for (strat, (class, attested_by)) in confirmed_reps {
        let twin = match strat {
            ReplicationStrategy::GhidraPcode => Some(format!(
                "evidence:{}",
                evidence_kind_word(EvidenceKind::GhidraPcode)
            )),
            ReplicationStrategy::LiveWatchpoint => Some(format!(
                "evidence:{}",
                evidence_kind_word(EvidenceKind::LiveWatchpoint)
            )),
            ReplicationStrategy::LiveActionTrace => Some(format!(
                "evidence:{}",
                evidence_kind_word(EvidenceKind::LiveDifferential)
            )),
            ReplicationStrategy::LiveCanary => Some(format!(
                "evidence:{}",
                evidence_kind_word(EvidenceKind::LiveCanary)
            )),
            ReplicationStrategy::LiveTableVerify => Some(format!(
                "evidence:{}",
                evidence_kind_word(EvidenceKind::LiveRegistry)
            )),
            ReplicationStrategy::LiveFieldProbe => Some(format!(
                "evidence:{}",
                evidence_kind_word(EvidenceKind::LiveFieldProbe)
            )),
            ReplicationStrategy::OrthogonalSignature => signature_road.clone(),
            _ => None,
        };
        match twin.filter(|key| roads.contains(key)) {
            Some(key) => roads.merge(&key, class, attested_by),
            None => roads.add(
                format!("replication:{}", strat.as_str()),
                class,
                attested_by,
            ),
        }
    }

    let corroboration_roads = roads.keys(true);
    let asserted_roads = roads.keys(false);
    let semantic_road_checked = roads
        .entries
        .iter()
        .any(|r| r.tool_checked && r.class.is_semantic());

    // 2. Check Stage-1 basic homework requirements (`NeedsMoreResearch`).
    let mut basic_homework_missing = false;
    if !assess.blocked_by.is_empty() {
        basic_homework_missing = true;
        blockers.push(format!(
            "Blocked by unresolved prerequisite(s): {}.",
            assess.blocked_by.join(", ")
        ));
    }
    if goal.candidate.is_none() || cand_rva.is_none() {
        basic_homework_missing = true;
        blockers.push("No candidate RVA or field offset attached yet.".into());
    }
    if !assess.locator_verified_on_build {
        basic_homework_missing = true;
        blockers.push(
            "Candidate signatures have not been deterministically verified on the current build."
                .into(),
        );
    }
    let counterevidence_ok = goal
        .candidate
        .as_ref()
        .and_then(|c| c.counterevidence.as_deref())
        .is_some_and(|ce| validate_counterevidence(ce).is_ok());
    if !counterevidence_ok {
        basic_homework_missing = true;
        blockers.push(
            "Candidate is missing a non-trivial --counterevidence rival check or falsification note."
                .into(),
        );
    }
    let has_non_ai_evidence = supporting_kinds
        .iter()
        .any(|k| *k != EvidenceKind::AiProposal);
    if !has_non_ai_evidence {
        basic_homework_missing = true;
        blockers.push(
            "Only AI-proposed evidence is attached; cite a concrete static anchor, Ghidra P-Code receipt, pack walk, or live observation."
                .into(),
        );
    }
    if assess.has_stale_evidence {
        basic_homework_missing = true;
        blockers
            .push("Goal carries stale evidence from an older build or project revision.".into());
    }

    // 3. Check ambiguity / escalation conditions.
    let icf_shared = goal.candidate.as_ref().is_some_and(|c| c.icf_shared);
    let is_held = goal.status == GoalStatus::Held;
    if active_contradictions > 0 {
        blockers.push(format!(
            "{active_contradictions} active contradictory evidence item(s) remain unresolved."
        ));
    }
    if icf_shared {
        blockers.push(
            "Function is marked /OPT:ICF-shared; hook strategy needs careful review before approval."
                .into(),
        );
    }
    if is_held {
        blockers.push(format!(
            "Goal is currently Held ({}).",
            goal.hold_reason
                .as_deref()
                .unwrap_or("explicit hold recorded")
        ));
    }

    let strongly_corroborated = has_live_supporting || corroboration_roads.len() >= 2;
    if !strongly_corroborated && !basic_homework_missing {
        let mut blocker = format!(
            "Only {} attested corroboration road ({}) — run a tool-checked self-replication check before escalating.",
            corroboration_roads.len(),
            if corroboration_roads.is_empty() {
                "none".to_owned()
            } else {
                corroboration_roads.join(", ")
            }
        );
        let claimed: Vec<String> = roads
            .entries
            .iter()
            .filter(|r| !r.tool_checked)
            .map(|r| format!("{} is {}", r.road, describe(r.attested_by.as_ref())))
            .collect();
        if !claimed.is_empty() {
            blocker.push_str(&format!(
                " Asserted roads are context only and never count: {}.",
                claimed.join("; ")
            ));
        }
        blockers.push(blocker);
    }

    // 4. Populate concrete runnable self-replication suggestions & fallback human test ideas.
    let rva_hex = cand_rva
        .map(|r| format!("0x{r:X}"))
        .unwrap_or_else(|| "<0xRVA>".to_owned());
    // Strategies that tool code runs today (decompile, auto-sig, watch promote, trace confirm)
    // count as tried only when tool code logged them; an agent's claim keeps the tool
    // suggestion open. The others count as tried once anyone logged them.
    let mut tried_strategies: BTreeSet<ReplicationStrategy> = relevant_reps
        .iter()
        .map(|r| r.strategy)
        .filter(|s| {
            !matches!(
                s,
                ReplicationStrategy::GhidraPcode
                    | ReplicationStrategy::OrthogonalSignature
                    | ReplicationStrategy::LiveWatchpoint
                    | ReplicationStrategy::LiveActionTrace
                    | ReplicationStrategy::LiveMutation
                    | ReplicationStrategy::LiveCanary
                    | ReplicationStrategy::LiveTableVerify
                    | ReplicationStrategy::LiveFieldProbe
            )
        })
        .collect();
    tried_strategies.extend(tool_tried.iter().copied());
    let pcode_tool_checked = roads.entries.iter().any(|r| {
        r.tool_checked
            && (r.road == format!("evidence:{}", evidence_kind_word(EvidenceKind::GhidraPcode))
                || r.road == format!("replication:{}", ReplicationStrategy::GhidraPcode.as_str()))
    });

    if (!assess.locator_verified_on_build || sig_families.len() < 2)
        && !tried_strategies.contains(&ReplicationStrategy::OrthogonalSignature)
    {
        suggested_replications.push(SuggestedReplication {
            strategy: ReplicationStrategy::OrthogonalSignature,
            why: "Synthesize and verify an orthogonal second signature family (e.g. pattern + string_ref or vtable_slot) on the exact EXE.".into(),
            command_hint: format!(
                "sledgehammer-discover goals auto-sig --project <dir> --exe <game.exe> --goal {} --json",
                goal.id
            ),
        });
    }
    if goal.kind == TargetKind::Function
        && !pcode_tool_checked
        && !tried_strategies.contains(&ReplicationStrategy::GhidraPcode)
    {
        suggested_replications.push(SuggestedReplication {
            strategy: ReplicationStrategy::GhidraPcode,
            why: "Run cached targeted Ghidra SSA P-Code extraction (zero C output) to verify parameters, field offsets, and call targets.".into(),
            command_hint: format!(
                "sledgehammer-discover goals decompile --project <dir> --exe <game.exe> --rva {rva_hex} --goal {} --json",
                goal.id
            ),
        });
    }
    if !tried_strategies.contains(&ReplicationStrategy::RivalElimination) {
        suggested_replications.push(SuggestedReplication {
            strategy: ReplicationStrategy::RivalElimination,
            why: "Inspect callers, callees, and globals on the candidate and its top rival to eliminate competing hypotheses.".into(),
            command_hint: format!(
                "sledgehammer-discover goals inspect --project <dir> --rva {rva_hex} --exe <game.exe> --json"
            ),
        });
    }
    if (goal.kind == TargetKind::FieldOffset || goal.playbook == Playbook::ValueWatchpoint)
        && !tried_strategies.contains(&ReplicationStrategy::StructSlice)
    {
        suggested_replications.push(SuggestedReplication {
            strategy: ReplicationStrategy::StructSlice,
            why: "Slice sibling struct fields on the accessing function or RTTI class to confirm layout consistency.".into(),
            command_hint: format!(
                "sledgehammer-discover goals struct-slice --project <dir> --rva {rva_hex} --exe <game.exe> --json"
            ),
        });
    }
    match goal.playbook {
        Playbook::ValueWatchpoint => {
            if !tried_strategies.contains(&ReplicationStrategy::LiveWatchpoint) {
                suggested_replications.push(SuggestedReplication {
                    strategy: ReplicationStrategy::LiveWatchpoint,
                    why: "Narrow the changing value in a live session and promote the hardware watchpoint FieldInsn.".into(),
                    command_hint: format!(
                        "sledgehammer-discover goals watch promote --project <dir> --exe <game.exe> --goal {} --insn-rva <0xINSN> --json",
                        goal.id
                    ),
                });
            }
            if testing_suggestions.is_empty() {
                testing_suggestions.push(format!(
                    "Start a live session, change '{}' in-game, narrow via `goals watch scan`, arm a watchpoint, and confirm the writing instruction matches {rva_hex}.",
                    goal.title
                ));
            }
        }
        Playbook::ActionTrace => {
            if !tried_strategies.contains(&ReplicationStrategy::LiveActionTrace) {
                suggested_replications.push(SuggestedReplication {
                    strategy: ReplicationStrategy::LiveActionTrace,
                    why: "Confirm the candidate on held-out action trace trials against idle negative and competing actions.".into(),
                    command_hint: format!(
                        "sledgehammer-discover goals trace confirm --project <dir> --recordings <dir> --goal {} --plan <frozen.json> --json",
                        goal.id
                    ),
                });
            }
            if testing_suggestions.is_empty() {
                testing_suggestions.push(format!(
                    "Record 6+ repeats of '{}' interleaved with idle and a competing action, then run `goals trace confirm` to verify {rva_hex} on held-out trials.",
                    goal.title
                ));
            }
        }
        Playbook::RegistryMine | Playbook::StaticApi => {
            if testing_suggestions.is_empty() {
                testing_suggestions.push(format!(
                    "Inspect callers and field accesses around {rva_hex} in Advanced Inspector (or run a brief live check) to confirm '{}' matches runtime behavior.",
                    goal.title
                ));
            }
        }
    }

    if !semantic_road_checked {
        blockers.push("No tool-checked semantic evidence for this candidate on this build. Signatures and structural checks verify location only.".into());
        testing_suggestions.push(format!("Test '{}' at {rva_hex} against idle and a competing action on held-out trials. Rule it out if the rival triggers the same response.", goal.title));
    }

    // 5. Assign the deterministic 4-stage tier.
    let tier = if basic_homework_missing {
        JudgementTier::NeedsMoreResearch
    } else if semantic_road_checked
        && strongly_corroborated
        && active_contradictions == 0
        && !icf_shared
        && !is_held
        && !has_failed_or_inconclusive_rep
    {
        JudgementTier::HighConfidenceReady
    } else if relevant_reps.is_empty() && !is_held {
        // Never interrupt the human before the AI tries at least one self-replication check!
        JudgementTier::NeedsSelfReplication
    } else {
        JudgementTier::NeedsHumanJudgement
    };

    let can_submit_request = matches!(
        tier,
        JudgementTier::HighConfidenceReady | JudgementTier::NeedsHumanJudgement
    );

    GoalJudgement {
        goal_id: goal.id.clone(),
        status: goal.status,
        tier,
        candidate_rva: cand_rva,
        corroboration_roads,
        asserted_roads,
        roads: roads.entries,
        semantic_road_checked,
        blockers,
        replications_logged: relevant_reps.len(),
        suggested_replications,
        recommended_testing_suggestions: testing_suggestions,
        can_submit_request,
    }
}

/// Evaluates all open (non-`Approved`) goals in `catalog` (or one specific goal).
///
/// # Errors
/// Returns an error if `goal_id` is `Some` and does not exist in `catalog`.
pub fn judge_catalog(
    catalog: &GoalCatalog,
    replications: &[ReplicationAttempt],
    goal_id: Option<&str>,
) -> Result<Vec<GoalJudgement>, String> {
    if let Some(id) = goal_id {
        let goal = catalog
            .get(id)
            .ok_or_else(|| format!("unknown goal '{id}'"))?;
        return Ok(vec![judge_goal(catalog, goal, replications)]);
    }
    Ok(catalog
        .goals
        .iter()
        .filter(|g| g.status != GoalStatus::Approved)
        .map(|g| judge_goal(catalog, g, replications))
        .collect())
}

/// Appends one validated [`ReplicationAttempt`] to `<project>/approvals/replications.jsonl`.
///
/// # Errors
/// Fails closed if the goal is unknown, text fields are empty or contain control/bidi characters,
/// or `<project>/approvals/` cannot be written safely.
pub fn record_replication_attempt(
    project_dir: &Path,
    input: NewReplicationAttempt,
) -> Result<ReplicationAttempt, String> {
    record_attempt(project_dir, input, None)
}

/// Logs a tool-run attempt that examined one function (a P-Code decompile), like
/// [`record_replication_attempt`], and records that function as `checked_rva`.
///
/// # Errors
/// Same as [`record_replication_attempt`], and refuses when the goal has no candidate or
/// `checked_rva` is not a function a check of that candidate examines (see
/// [`is_candidate_function`]): a check of another function is no road for this candidate.
pub fn record_checked_replication_attempt(
    project_dir: &Path,
    input: NewReplicationAttempt,
    checked_rva: u32,
) -> Result<ReplicationAttempt, String> {
    record_attempt(project_dir, input, Some(checked_rva))
}

/// Whether a check of the function at `rva` checks `goal`'s current candidate: `rva` is the
/// candidate itself (a function, data or vtable candidate) or the function that holds a
/// field-offset candidate (`fn_rva`). A goal without a candidate has none to check.
#[must_use]
pub fn is_candidate_function(goal: &Goal, rva: u32) -> bool {
    goal.candidate.as_ref().is_some_and(|c| {
        (c.kind != TargetKind::FieldOffset && c.rva == Some(rva)) || c.fn_rva == Some(rva)
    })
}

/// Refuses to count a watched access of an object's field, made by the function at `fn_rva`,
/// for a goal that asks about something else. A field goal takes the field the hit found. A
/// function goal takes a hit in its own candidate only: a hit in another function says nothing
/// about it. No other kind of goal is about a field of an object.
///
/// # Errors
/// Says which function the goal names and which one was seen.
pub fn check_watched_function(goal: &Goal, fn_rva: u32) -> Result<(), String> {
    if goal.kind == TargetKind::FieldOffset {
        return Ok(());
    }
    let named = goal.candidate.as_ref().and_then(|c| c.rva);
    if goal.kind == TargetKind::Function && named == Some(fn_rva) {
        return Ok(());
    }
    Err(match (goal.kind, named) {
        (TargetKind::Function, Some(rva)) => format!(
            "the watched instruction is in another function (0x{fn_rva:X}) than the one goal '{}' names (0x{rva:X}), so the hit is no evidence for it; propose 0x{fn_rva:X} first if it is the better candidate",
            goal.id
        ),
        (TargetKind::Function, None) => format!(
            "goal '{}' has no candidate yet; propose the function that was seen (0x{fn_rva:X}) first",
            goal.id
        ),
        (kind, _) => format!(
            "a watched field of an object is no evidence for goal '{}' of kind '{}'",
            goal.id,
            kind.as_str()
        ),
    })
}

/// Whether `request` asks about `goal`'s current candidate: the same target and, when the
/// request recorded it, the same binding. The offset of a field found in another function, or
/// another contract, is a different question from the one a person answered.
pub(crate) fn request_is_for_candidate(goal: &Goal, request: &ApprovalRequest) -> bool {
    let candidate = goal.candidate.as_ref();
    candidate.and_then(|c| c.rva) == request.candidate_rva
        && request
            .candidate_binding
            .as_ref()
            .is_none_or(|binding| candidate.is_some_and(|c| c.binding_digest() == *binding))
}

fn record_attempt(
    project_dir: &Path,
    input: NewReplicationAttempt,
    checked_rva: Option<u32>,
) -> Result<ReplicationAttempt, String> {
    let project_canon = check_plain_dir(project_dir)?;
    let (catalog, _) = open_or_init_project(&project_canon)?;
    let goal = catalog
        .get(&input.goal_id)
        .ok_or_else(|| format!("unknown goal '{}'", input.goal_id))?;
    if let Some(rva) = checked_rva {
        if !is_candidate_function(goal, rva) {
            return Err(format!(
                "goal '{}': 0x{rva:X} is not its candidate or the candidate's function, so a check of it is not recorded for this goal",
                goal.id
            ));
        }
    }

    let hypothesis = clean_text(&input.hypothesis, 10, 400, "hypothesis")?;
    let command = clean_text(&input.command, 2, 300, "command")?;
    let summary = clean_text(&input.summary, 6, 600, "summary")?;
    check_replication_attestation(&input.attested_by)?;

    if input.evidence_refs.len() > MAX_EVIDENCE_REFS {
        return Err(format!(
            "evidence_refs exceeds maximum of {MAX_EVIDENCE_REFS} items"
        ));
    }
    let mut evidence_refs = Vec::with_capacity(input.evidence_refs.len());
    for r in &input.evidence_refs {
        evidence_refs.push(clean_text(r, 1, 160, "evidence_ref")?);
    }

    let suggested_human_test = input
        .suggested_human_test
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| clean_text(s, 10, 400, "suggested_human_test"))
        .transpose()?;

    let now = now_ms();
    let seq = RECORD_SEQ.fetch_add(1, Ordering::Relaxed);
    let attempt = ReplicationAttempt {
        schema: REPLICATION_SCHEMA.to_owned(),
        id: format!("rep-{now}-{seq}"),
        created_ms: now,
        goal_id: goal.id.clone(),
        build: catalog.build.clone(),
        project_revision: catalog.project_revision.clone(),
        candidate_rva: goal.candidate.as_ref().and_then(|c| c.rva),
        candidate_fn_rva: goal.candidate.as_ref().and_then(|c| c.fn_rva),
        checked_rva,
        strategy: input.strategy,
        hypothesis,
        command,
        outcome: input.outcome,
        summary,
        evidence_refs,
        suggested_human_test,
        recorded_by: input.attested_by.to_string(),
        attested_by: Some(input.attested_by),
    };

    append_jsonl_record(&project_canon, REPLICATIONS_FILE, &attempt)?;
    Ok(attempt)
}

/// Evaluates `input.goal_id` through the deterministic 4-stage judge and either:
/// * returns [`SubmitApprovalOutcome::Bounced`] (`NeedsMoreResearch` or `NeedsSelfReplication`)
///   without touching `requests.jsonl`, OR
/// * appends an [`ApprovalRequest`] (`HighConfidenceReady` or `NeedsHumanJudgement`) to
///   `<project>/approvals/requests.jsonl` (deduplicating identical open requests).
///
/// # Errors
/// Fails closed on unknown goals, already-`Approved` goals, invalid text/rivals, missing
/// `testing_suggestions` on escalated `NeedsHumanJudgement` requests, or symlink/IO failures.
pub fn submit_approval_request(
    project_dir: &Path,
    input: SubmitApprovalRequest,
) -> Result<SubmitApprovalOutcome, String> {
    let project_canon = check_plain_dir(project_dir)?;
    let (catalog, _) = open_or_init_project(&project_canon)?;
    let goal = catalog
        .get(&input.goal_id)
        .ok_or_else(|| format!("unknown goal '{}'", input.goal_id))?;

    if goal.status == GoalStatus::Approved {
        return Err(format!("goal '{}' is already Approved", goal.id));
    }

    let summary = clean_text(&input.summary, 8, 600, "summary")?;
    let requested_by = clean_text(&input.requested_by, 1, 64, "requested_by")?;
    refuse_model_label(&requested_by, "requested_by")?;

    let replications = read_replications(&project_canon)?;
    let mut judgement = judge_goal(&catalog, goal, &replications);

    // Explicit `ConfirmLive` or `ReopenHold` cannot enter the quiet `HighConfidenceReady` batch;
    // they require self-replication (for ConfirmLive) or explicit human judgement.
    if input.kind == ApprovalRequestKind::ReopenHold && goal.status != GoalStatus::Held {
        return Err(format!(
            "goal '{}' is not Held (status is '{}'); use kind 'approve_goal'",
            goal.id,
            goal.status.as_str()
        ));
    }
    if input.kind == ApprovalRequestKind::ConfirmLive
        && judgement.tier == JudgementTier::HighConfidenceReady
    {
        judgement.tier = if judgement.replications_logged == 0 {
            JudgementTier::NeedsSelfReplication
        } else {
            JudgementTier::NeedsHumanJudgement
        };
        judgement.can_submit_request = judgement.tier == JudgementTier::NeedsHumanJudgement;
    }

    match judgement.tier {
        JudgementTier::NeedsMoreResearch => {
            return Ok(SubmitApprovalOutcome::Bounced {
                reason: format!(
                    "Not ready for human review yet ({}): complete missing research and verification first.",
                    judgement.blockers.join(" ")
                ),
                judgement,
            });
        }
        JudgementTier::NeedsSelfReplication => {
            return Ok(SubmitApprovalOutcome::Bounced {
                reason: "Before escalating to 'Needs Your Decision', propose and run at least one autonomous self-replication check (see suggested_replications), log it with `goals replication-log`, and re-judge.".into(),
                judgement,
            });
        }
        JudgementTier::HighConfidenceReady | JudgementTier::NeedsHumanJudgement => {}
    }

    let raw_counterevidence = input
        .counterevidence
        .as_deref()
        .or_else(|| {
            goal.candidate
                .as_ref()
                .and_then(|c| c.counterevidence.as_deref())
        })
        .unwrap_or("");
    let counterevidence = validate_counterevidence(raw_counterevidence)?;

    if input.rival_options.len() > MAX_RIVAL_OPTIONS {
        return Err(format!(
            "rival_options exceeds maximum of {MAX_RIVAL_OPTIONS} entries"
        ));
    }
    let mut rival_options = Vec::with_capacity(input.rival_options.len());
    for rival in &input.rival_options {
        rival_options.push(RivalOption {
            rva: rival.rva,
            label: clean_text(&rival.label, 1, 120, "rival label")?,
            summary: clean_text(&rival.summary, 4, 300, "rival summary")?,
        });
    }

    let cand_rva = goal.candidate.as_ref().and_then(|c| c.rva);
    let replications_tried = replications_for(goal, &catalog.build, replications);

    // Collect testing suggestions from caller + logged replication attempts.
    let mut testing_suggestions = Vec::new();
    for s in &input.testing_suggestions {
        let cleaned = clean_text(s, 10, 400, "testing_suggestion")?;
        if !testing_suggestions.contains(&cleaned) {
            testing_suggestions.push(cleaned);
        }
    }
    for rep in &replications_tried {
        if let Some(ref hint) = rep.suggested_human_test {
            if !testing_suggestions.contains(hint)
                && testing_suggestions.len() < MAX_TESTING_SUGGESTIONS
            {
                testing_suggestions.push(hint.clone());
            }
        }
    }
    if testing_suggestions.len() > MAX_TESTING_SUGGESTIONS {
        return Err(format!(
            "testing_suggestions exceeds maximum of {MAX_TESTING_SUGGESTIONS} entries"
        ));
    }
    if judgement.tier == JudgementTier::NeedsHumanJudgement && testing_suggestions.is_empty() {
        return Err(
            "escalating to NeedsHumanJudgement requires at least one concrete --testing-suggestion explaining how the user can verify or test this target"
                .into(),
        );
    }

    // Check for an equivalent already-open pending request on this build.
    let existing = load_approval_queue(&project_canon)?;
    let dup = existing
        .pending_clear
        .iter()
        .chain(existing.pending_needs_decision.iter())
        .find(|req| {
            req.goal_id == goal.id
                && req.build == catalog.build
                && request_is_for_candidate(goal, req)
                && req.tier == judgement.tier
                && req.kind == input.kind
        });
    if let Some(open_req) = dup {
        return Ok(SubmitApprovalOutcome::Queued {
            deduplicated: true,
            request: Box::new(open_req.clone()),
            judgement,
        });
    }

    let evidence_refs = evidence_refs_of(goal, &catalog.build);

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
        kind: input.kind,
        tier: judgement.tier,
        candidate_rva: cand_rva,
        candidate_binding: goal.candidate.as_ref().map(GoalCandidate::binding_digest),
        signatures_count: goal.candidate.as_ref().map_or(0, |c| c.signatures.len()),
        verified_on_build: catalog.assess(goal).locator_verified_on_build,
        summary,
        counterevidence,
        corroboration_roads: judgement.corroboration_roads.clone(),
        asserted_roads: judgement.asserted_roads.clone(),
        semantic_road_checked: Some(judgement.semantic_road_checked),
        evidence_refs,
        rival_options,
        replications_tried,
        testing_suggestions,
        requested_by,
        model_approval: None,
    };

    append_jsonl_record(&project_canon, REQUESTS_FILE, &request)?;
    Ok(SubmitApprovalOutcome::Queued {
        deduplicated: false,
        request: Box::new(request),
        judgement,
    })
}

/// Loads the complete live view of `<project>/approvals/`, joined against the active project build.
///
/// # Errors
/// Fails closed if the project cannot be opened or any JSONL file is symlinked, BOM-prefixed,
/// oversized, or malformed.
pub fn load_approval_queue(project_dir: &Path) -> Result<ApprovalQueueSnapshot, String> {
    let project_canon = check_plain_dir(project_dir)?;
    let project = Project::open(&project_canon)?;
    let (catalog, _) = open_or_init_project(&project_canon)?;
    let requests = read_requests(&project_canon)?;
    let decisions = read_decisions(&project_canon)?;
    let all_replications = read_replications(&project_canon)?;

    let mut decision_by_req: BTreeMap<String, ApprovalDecisionRecord> = BTreeMap::new();
    for dec in decisions {
        decision_by_req.insert(dec.request_id.clone(), dec);
    }

    let mut pending_clear = Vec::new();
    let mut pending_needs_decision = Vec::new();
    let mut stale_requests = Vec::new();
    let mut decided = Vec::new();

    for mut req in requests {
        if let Some(dec) = decision_by_req.get(&req.id) {
            decided.push(ResolvedApproval {
                request: req,
                decision: dec.clone(),
            });
            continue;
        }
        if req.build != project.main_sha256 {
            stale_requests.push(req);
            continue;
        }
        // Re-check current catalog status so already-approved goals don't linger in pending inbox.
        if let Some(goal) = catalog.get(&req.goal_id) {
            if goal.status == GoalStatus::Approved {
                stale_requests.push(req);
                continue;
            }
        }
        // Refresh every inbox projection without rewriting the original audit
        // record or promoting an individual request into the quiet batch.
        let fresh = catalog
            .get(&req.goal_id)
            .filter(|goal| {
                goal.kind == req.goal_kind
                    && req.candidate_rva.is_some()
                    && request_is_for_candidate(goal, &req)
            })
            .map(|goal| judge_goal(&catalog, goal, &all_replications));
        let clear = req.tier == JudgementTier::HighConfidenceReady
            && req.kind == ApprovalRequestKind::ApproveGoal
            && req.semantic_road_checked == Some(true)
            && fresh
                .as_ref()
                .is_some_and(|j| j.tier == JudgementTier::HighConfidenceReady);
        req.semantic_road_checked = Some(fresh.as_ref().is_some_and(|j| j.semantic_road_checked));
        if let Some(j) = fresh {
            req.corroboration_roads = j.corroboration_roads;
            req.asserted_roads = j.asserted_roads;
            if !clear && req.testing_suggestions.is_empty() {
                req.testing_suggestions = j.recommended_testing_suggestions;
            }
        } else {
            req.corroboration_roads.clear();
            req.asserted_roads.clear();
        }
        if clear {
            pending_clear.push(req);
            continue;
        }
        if req.tier == JudgementTier::HighConfidenceReady {
            req.tier = JudgementTier::NeedsHumanJudgement;
        }
        pending_needs_decision.push(req);
    }

    decided.sort_by_key(|a| std::cmp::Reverse(a.decision.decided_ms));
    let replications: Vec<ReplicationAttempt> = all_replications
        .into_iter()
        .filter(|r| r.build == project.main_sha256)
        .collect();

    let counts = ApprovalQueueCounts {
        pending_clear: pending_clear.len(),
        pending_needs_decision: pending_needs_decision.len(),
        stale: stale_requests.len(),
        decided: decided.len(),
        replications: replications.len(),
    };

    Ok(ApprovalQueueSnapshot {
        build: project.main_sha256,
        counts,
        pending_clear,
        pending_needs_decision,
        stale_requests,
        decided,
        replications,
    })
}

/// Applies one maintainer decision to an open approval request and appends it to `decisions.jsonl`.
///
/// * [`ApprovalDecision::Approved`] requires `exe_image` + `exe_build`, re-verifies every
///   signature through [`GoalCatalog::approve_goal`], and persists `goals.json` atomically before
///   recording the decision.
/// * [`ApprovalDecision::Held`] updates `goals.json` via [`GoalCatalog::hold_goal`].
/// * [`ApprovalDecision::Rejected`] and [`ApprovalDecision::NeedsLiveCheck`] record the decision
///   without approving or holding the goal.
///
/// # Errors
/// Fails closed if `request_id` is unknown, already decided, stale for the active build, missing
/// `--exe` on approval, or fails signature/hold validation.
pub fn decide_approval_request(
    project_dir: &Path,
    request_id: &str,
    decision: ApprovalDecision,
    reason: &str,
    acknowledge_hold: bool,
    exe_image: Option<(&PeImage<'_>, &str)>,
    decided_by: &str,
) -> Result<(ApprovalDecisionRecord, GoalCatalog), String> {
    let project_canon = check_plain_dir(project_dir)?;
    let reason = clean_text(reason, 3, 600, "reason")?;
    let decided_by = clean_text(decided_by, 1, 64, "decided_by")?;
    refuse_model_label(&decided_by, "decided_by")?;

    let snapshot = load_approval_queue(&project_canon)?;
    if snapshot.decided.iter().any(|d| d.request.id == request_id) {
        return Err(format!(
            "approval request '{request_id}' is already decided"
        ));
    }
    if snapshot.stale_requests.iter().any(|r| r.id == request_id) {
        return Err(format!(
            "approval request '{request_id}' is stale (from an older build or already approved)"
        ));
    }
    let req = snapshot
        .pending_clear
        .iter()
        .chain(snapshot.pending_needs_decision.iter())
        .find(|r| r.id == request_id)
        .ok_or_else(|| format!("unknown or inactive approval request '{request_id}'"))?
        .clone();

    let (mut catalog, _) = open_or_init_project(&project_canon)?;
    if req.build != catalog.build {
        return Err(format!(
            "approval request '{request_id}' targets build {}, not current build {}",
            &req.build[..12.min(req.build.len())],
            &catalog.build[..12.min(catalog.build.len())]
        ));
    }

    match decision {
        ApprovalDecision::Approved => {
            let (img, build) = exe_image.ok_or(
                "approving a request requires --exe <game.exe> to re-verify every signature",
            )?;
            if !catalog
                .get(&req.goal_id)
                .is_some_and(|goal| request_is_for_candidate(goal, &req))
            {
                return Err(format!(
                    "goal '{}' candidate changed since request '{request_id}' was queued; re-submit approval request first",
                    req.goal_id
                ));
            }
            catalog.approve_goal(&req.goal_id, &reason, acknowledge_hold, img, build)?;
            save_to_project(&project_canon, &catalog)?;
        }
        ApprovalDecision::Held => {
            catalog.hold_goal(&req.goal_id, &reason)?;
            save_to_project(&project_canon, &catalog)?;
        }
        ApprovalDecision::Rejected | ApprovalDecision::NeedsLiveCheck => {}
    }

    let record = ApprovalDecisionRecord {
        schema: DECISION_SCHEMA.to_owned(),
        request_id: req.id,
        goal_id: req.goal_id,
        build: catalog.build.clone(),
        decided_ms: now_ms(),
        decision,
        reason,
        acknowledge_hold,
        decided_by,
    };
    append_jsonl_record(&project_canon, DECISIONS_FILE, &record)?;
    Ok((record, catalog))
}

/// Batch-approves all currently pending [`JudgementTier::HighConfidenceReady`] requests
/// (or a caller-selected subset), deterministically re-judging and re-verifying each against
/// `exe_image` before approving.
///
/// Any request whose goal drifted out of `HighConfidenceReady` or fails EXE verification is
/// skipped safely with its reason recorded in [`BatchApproveClearReport::skipped`].
///
/// # Errors
/// Fails closed on empty reason, build mismatch, or queue/catalog IO errors.
pub fn batch_approve_clear(
    project_dir: &Path,
    request_ids: Option<&[String]>,
    reason: &str,
    exe_image: &PeImage<'_>,
    exe_build: &str,
    decided_by: &str,
) -> Result<(BatchApproveClearReport, GoalCatalog), String> {
    let project_canon = check_plain_dir(project_dir)?;
    let reason = clean_text(reason, 3, 600, "reason")?;
    let decided_by = clean_text(decided_by, 1, 64, "decided_by")?;
    refuse_model_label(&decided_by, "decided_by")?;

    let snapshot = load_approval_queue(&project_canon)?;
    let (mut catalog, _) = open_or_init_project(&project_canon)?;
    let build_lower = exe_build.to_ascii_lowercase();
    if build_lower != catalog.build {
        return Err(format!(
            "batch approve build '{build_lower}' does not match project build '{}'",
            catalog.build
        ));
    }

    let targets: Vec<ApprovalRequest> = match request_ids {
        Some(wanted) => snapshot
            .pending_clear
            .iter()
            .filter(|r| wanted.iter().any(|w| w == &r.id))
            .cloned()
            .collect(),
        None => snapshot.pending_clear.clone(),
    };

    let mut approved = Vec::new();
    let mut skipped = Vec::new();

    for req in targets {
        let Some(goal) = catalog.get(&req.goal_id) else {
            skipped.push((req.id, format!("goal '{}' no longer exists", req.goal_id)));
            continue;
        };
        if !request_is_for_candidate(goal, &req) {
            skipped.push((
                req.id,
                format!("goal '{}' candidate changed after queueing", req.goal_id),
            ));
            continue;
        }
        let fresh = judge_goal(&catalog, goal, &snapshot.replications);
        if fresh.tier != JudgementTier::HighConfidenceReady {
            skipped.push((
                req.id,
                format!(
                    "goal '{}' is no longer HighConfidenceReady ({})",
                    req.goal_id,
                    fresh.tier.as_str()
                ),
            ));
            continue;
        }
        match catalog.approve_goal(&req.goal_id, &reason, false, exe_image, &build_lower) {
            Ok(_) => {
                approved.push(ApprovalDecisionRecord {
                    schema: DECISION_SCHEMA.to_owned(),
                    request_id: req.id,
                    goal_id: req.goal_id,
                    build: catalog.build.clone(),
                    decided_ms: now_ms(),
                    decision: ApprovalDecision::Approved,
                    reason: reason.clone(),
                    acknowledge_hold: false,
                    decided_by: decided_by.clone(),
                });
            }
            Err(err) => {
                skipped.push((req.id, err));
            }
        }
    }

    if !approved.is_empty() {
        save_to_project(&project_canon, &catalog)?;
        for rec in &approved {
            append_jsonl_record(&project_canon, DECISIONS_FILE, rec)?;
        }
    }

    Ok((BatchApproveClearReport { approved, skipped }, catalog))
}

/// Blocks until either `request_id` (if `Some`) or all currently pending requests have a
/// decision written to `decisions.jsonl`, or until `timeout_secs` expires.
///
/// Returns `(timed_out, latest_snapshot)`.
///
/// # Errors
/// Fails closed if `timeout_secs` is `0` or exceeds 3600s, or if the queue cannot be read.
pub fn wait_for_decisions(
    project_dir: &Path,
    request_id: Option<&str>,
    timeout_secs: u64,
) -> Result<(bool, ApprovalQueueSnapshot), String> {
    if timeout_secs == 0 || timeout_secs > MAX_WAIT_SECS {
        return Err(format!(
            "--timeout-secs must be between 1 and {MAX_WAIT_SECS}"
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let snap = load_approval_queue(project_dir)?;
        let done = match request_id {
            Some(id) => snap.decided.iter().any(|d| d.request.id == id),
            None => snap.pending_clear.is_empty() && snap.pending_needs_decision.is_empty(),
        };
        if done {
            return Ok((false, snap));
        }
        if Instant::now() >= deadline {
            return Ok((true, snap));
        }
        thread::sleep(Duration::from_millis(WAIT_POLL_MS));
    }
}

/// Reads all logged [`ReplicationAttempt`] rows from `<project>/approvals/replications.jsonl`.
///
/// # Errors
/// Fails closed on symlinks, UTF-8 BOM, oversized files, or malformed records.
pub fn read_replications(project_dir: &Path) -> Result<Vec<ReplicationAttempt>, String> {
    let rows: Vec<ReplicationAttempt> = read_jsonl_records(project_dir, REPLICATIONS_FILE)?;
    for row in &rows {
        if row.schema != REPLICATION_SCHEMA || !is_valid_sha256(&row.build) {
            return Err(format!(
                "invalid replication attempt '{}' schema or build digest",
                row.id
            ));
        }
        if let Some(attested) = &row.attested_by {
            check_replication_attestation(attested)
                .map_err(|e| format!("replication attempt '{}': {e}", row.id))?;
        }
    }
    Ok(rows)
}

/// A replication says who checked it; `model:` labels are reserved for approval decisions.
fn check_replication_attestation(attested: &Attestation) -> Result<(), String> {
    if attested.form() == AttestationForm::Model {
        return Err(format!(
            "attested_by '{attested}' is a model approval label; a replication is attested tool:, agent: or person:"
        ));
    }
    Ok(())
}

pub(crate) fn read_requests(project_dir: &Path) -> Result<Vec<ApprovalRequest>, String> {
    let rows: Vec<ApprovalRequest> = read_jsonl_records(project_dir, REQUESTS_FILE)?;
    for row in &rows {
        if row.schema != REQUEST_SCHEMA || !is_valid_sha256(&row.build) {
            return Err(format!(
                "invalid approval request '{}' schema or build digest",
                row.id
            ));
        }
        model_approval::check_request(row)
            .map_err(|e| format!("approval request '{}': {e}", row.id))?;
    }
    Ok(rows)
}

/// Refuses a caller-supplied `requested_by` or `decided_by` label that claims a model's
/// approval (`model:` in any letter case, spacing or padding): only
/// [`model_approval::record_model_approval`], which the Autopilot harness calls, writes one.
fn refuse_model_label(label: &str, what: &str) -> Result<(), String> {
    if model_approval::is_model_label(label) {
        return Err(format!(
            "{what} '{label}' claims a model approval: model: labels are written only by the Autopilot harness (approve_goal), never by a caller"
        ));
    }
    Ok(())
}

/// The next approval request ID (`req-<ms>-<seq>`) and its time.
pub(crate) fn next_request_id() -> (String, u64) {
    let now = now_ms();
    let seq = RECORD_SEQ.fetch_add(1, Ordering::Relaxed);
    (format!("req-{now}-{seq}"), now)
}

/// The current-build source references a request about `goal` cites.
pub(crate) fn evidence_refs_of(goal: &Goal, build: &str) -> Vec<String> {
    goal.evidence
        .iter()
        .filter(|ev| !ev.stale && ev.build == build)
        .map(|ev| ev.source_ref.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(MAX_EVIDENCE_REFS)
        .collect()
}

/// The replication attempts on `build` that belong to `goal` and its current candidate.
pub(crate) fn replications_for(
    goal: &Goal,
    build: &str,
    replications: Vec<ReplicationAttempt>,
) -> Vec<ReplicationAttempt> {
    replications
        .into_iter()
        .filter(|r| replication_is_for_candidate(goal, build, r))
        .collect()
}

/// Whether `rep` was made on `build` for `goal`'s current candidate: the attempts the judge
/// reads and an approval request lists.
///
/// While the goal has no candidate RVA, every attempt on its build is listed (none can make
/// it ready). Once it has one, an attempt counts only when it ran against that candidate:
/// * its `candidate_rva` is the candidate's, so an attempt logged before the goal had any
///   candidate counts for none;
/// * on a field goal its `candidate_fn_rva` is the candidate's `fn_rva`, because the attempt
///   checked the pair (offset, function). An attempt written before the pair was recorded
///   counts only while the candidate names no function;
/// * a function it checked (`checked_rva`) is the candidate or the candidate's function
///   ([`is_candidate_function`]). A tool-checked P-Code attempt that names no checked function
///   (every one written before `checked_rva` existed) does not count: it may have decompiled
///   any function. The P-Code evidence item that the same decompile attached still counts for
///   the function it names.
fn replication_is_for_candidate(goal: &Goal, build: &str, rep: &ReplicationAttempt) -> bool {
    if rep.goal_id != goal.id || rep.build != build {
        return false;
    }
    let Some(cand) = goal.candidate.as_ref() else {
        return true;
    };
    let Some(cand_rva) = cand.rva else {
        return true;
    };
    if rep.candidate_rva != Some(cand_rva) {
        return false;
    }
    if cand.kind == TargetKind::FieldOffset && rep.candidate_fn_rva != cand.fn_rva {
        return false;
    }
    match rep.checked_rva {
        Some(checked) => is_candidate_function(goal, checked),
        None => {
            rep.strategy != ReplicationStrategy::GhidraPcode
                || !replication_attestation(rep).is_some_and(|a| a.is_tool())
        }
    }
}

// Check the receipt shape written by trace confirm and watch promote, including
// the goal ID. Another goal at the same location may describe a different role.
fn observation_matches(goal: &Goal, ev: &EvidenceItem) -> bool {
    let Some(cand) = &goal.candidate else {
        return false;
    };
    let Some(target) = cand.rva else { return false };
    if ev.target_value != Some(target) || cand.kind != goal.kind {
        return false;
    }
    match ev.kind {
        EvidenceKind::LiveDifferential => {
            goal.kind == TargetKind::Function
                && ev.id == format!("trace-heldout:{}:0x{target:X}", goal.id)
                && ev.source_ref == format!("fn:0x{target:08X}")
        }
        EvidenceKind::LiveCanary => {
            goal.kind == TargetKind::Function
                && ev.id == format!("canary:{}:0x{target:X}", goal.id)
                && ev.source_ref == format!("canary:fn:0x{target:08X}")
        }
        EvidenceKind::LiveRegistry => {
            matches!(
                goal.kind,
                TargetKind::Data | TargetKind::Vtable | TargetKind::Function
            ) && ev.id == format!("live-table:{}:0x{target:X}", goal.id)
                && ev.source_ref == format!("live_table:0x{target:08X}")
        }
        EvidenceKind::LiveFieldProbe => {
            matches!(goal.kind, TargetKind::Data | TargetKind::FieldOffset)
                && ev.id == format!("field-probe:{}:0x{target:X}", goal.id)
                && ev.source_ref == format!("field_probe:0x{target:08X}")
        }
        EvidenceKind::LiveWatchpoint => {
            let writer = match goal.kind {
                TargetKind::FieldOffset => cand.fn_rva,
                TargetKind::Function => Some(target),
                _ => None,
            };
            let Some(writer) = writer else { return false };
            let Some(insn) = ev
                .source_ref
                .strip_prefix(&format!("watchpoint:fn:0x{writer:08X}@0x"))
                .and_then(|hex| u32::from_str_radix(hex, 16).ok())
            else {
                return false;
            };
            ev.id == format!("wp:{}:0x{insn:X}", goal.id)
                && ev.source_ref == format!("watchpoint:fn:0x{writer:08X}@0x{insn:X}")
        }
        _ => false,
    }
}

/// Whether evidence item `ev` is about `goal`'s current candidate. An item that names a target
/// value counts only for the candidate with that RVA or offset. On a field goal, a supporting
/// item that cites the function it was observed in (`fn:0x<rva>`, or a watchpoint's
/// `watchpoint:fn:0x<rva>@0x<insn>`) also needs that function to be the candidate's `fn_rva`:
/// the same offset in another function is another field. Contradictions match on the target
/// value alone, so they keep counting.
#[must_use]
pub fn evidence_is_for_candidate(goal: &Goal, ev: &EvidenceItem) -> bool {
    let Some(cand) = goal.candidate.as_ref() else {
        return true;
    };
    let Some(cand_rva) = cand.rva else {
        return true;
    };
    if ev.target_value.is_some_and(|v| v != cand_rva) {
        return false;
    }
    if ev.stance != EvidenceStance::Supporting {
        return true;
    }
    if cand.kind == TargetKind::FieldOffset {
        return cited_function(&ev.source_ref).is_none_or(|f| cand.fn_rva == Some(f));
    }
    if ev.kind == EvidenceKind::GhidraPcode && cand.kind != TargetKind::Function {
        return cited_function(&ev.source_ref).is_none_or(|f| cand.fn_rva == Some(f));
    }
    true
}

/// The function a source reference cites: `fn:0x<rva>`, `structure_v2:0x<rva>`,
/// `canary:fn:0x<rva>`, or `watchpoint:fn:0x<rva>@0x<insn>`.
fn cited_function(source_ref: &str) -> Option<u32> {
    let rest = source_ref
        .strip_prefix("watchpoint:")
        .or_else(|| source_ref.strip_prefix("canary:"))
        .unwrap_or(source_ref);
    let rest = rest
        .strip_prefix("fn:0x")
        .or_else(|| rest.strip_prefix("structure_v2:0x"))?;
    let hex = rest.split_once('@').map_or(rest, |(f, _)| f);
    u32::from_str_radix(hex, 16).ok()
}

pub(crate) fn read_decisions(project_dir: &Path) -> Result<Vec<ApprovalDecisionRecord>, String> {
    let rows: Vec<ApprovalDecisionRecord> = read_jsonl_records(project_dir, DECISIONS_FILE)?;
    for row in &rows {
        if row.schema != DECISION_SCHEMA || !is_valid_sha256(&row.build) {
            return Err(format!(
                "invalid approval decision for '{}' schema or build digest",
                row.request_id
            ));
        }
    }
    Ok(rows)
}

/// Ordered roads of one judgement, one entry per road key.
#[derive(Default)]
struct RoadList {
    entries: Vec<JudgedRoad>,
}

impl RoadList {
    fn contains(&self, key: &str) -> bool {
        self.entries.iter().any(|r| r.road == key)
    }

    fn add(&mut self, road: String, class: RoadClass, attested_by: Option<Attestation>) {
        if self.contains(&road) {
            self.merge(&road, class, attested_by);
            return;
        }
        self.entries.push(JudgedRoad {
            road,
            class,
            attested_by,
            tool_checked: class.is_tool_checked(),
        });
    }

    /// Folds another record of the same check into `key`, keeping the stronger one.
    fn merge(&mut self, key: &str, class: RoadClass, attested_by: Option<Attestation>) {
        if let Some(entry) = self.entries.iter_mut().find(|r| r.road == key) {
            if class.is_tool_checked() && !entry.tool_checked {
                entry.class = class;
                entry.attested_by = attested_by;
                entry.tool_checked = true;
            }
        }
    }

    fn keys(&self, tool_checked: bool) -> Vec<String> {
        self.entries
            .iter()
            .filter(|r| r.tool_checked == tool_checked)
            .map(|r| r.road.clone())
            .collect()
    }
}

/// Keeps the stronger of two records of the same road: a tool-checked one beats a claim.
fn keep_stronger<K: Ord>(
    slot: std::collections::btree_map::Entry<'_, K, (RoadClass, Option<Attestation>)>,
    class: RoadClass,
    attested_by: Option<Attestation>,
) {
    use std::collections::btree_map::Entry;
    match slot {
        Entry::Vacant(v) => {
            v.insert((class, attested_by));
        }
        Entry::Occupied(mut o) => {
            if class.is_tool_checked() && !o.get().0.is_tool_checked() {
                o.insert((class, attested_by));
            }
        }
    }
}

fn evidence_kind_word(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::StaticAnchor => "static_anchor",
        EvidenceKind::GhidraPcode => "ghidra_pcode",
        EvidenceKind::EnginePackDisk => "engine_pack_disk",
        EvidenceKind::AiProposal => "ai_proposal",
        EvidenceKind::LiveWatchpoint => "live_watchpoint",
        EvidenceKind::LivePackAgreement => "live_pack_agreement",
        EvidenceKind::LiveRegistry => "live_registry",
        EvidenceKind::LiveDifferential => "live_differential",
        EvidenceKind::LiveCanary => "live_canary",
        EvidenceKind::LiveFieldProbe => "live_field_probe",
    }
}

fn signature_family(sig: &Signature) -> &'static str {
    match sig {
        Signature::Pattern { .. } => "pattern",
        Signature::StringRef { .. } => "string_ref",
        Signature::VtableSlot { .. } => "vtable_slot",
        Signature::FieldDisp { .. } => "field_disp",
        Signature::FieldInsn { .. } => "field_insn",
        Signature::RegisteredName { .. } => "registered_name",
    }
}

pub(crate) fn clean_text(
    raw: &str,
    min_chars: usize,
    max_chars: usize,
    label: &str,
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} cannot be empty"));
    }
    if trimmed.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(format!(
            "{label} must not contain control or bidirectional override characters"
        ));
    }
    let normalized: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = normalized.chars().count();
    if count < min_chars {
        return Err(format!(
            "{label} is too short ({count} chars, minimum {min_chars})"
        ));
    }
    if count > max_chars {
        return Err(format!(
            "{label} is too long ({count} chars, maximum {max_chars})"
        ));
    }
    Ok(normalized)
}

fn is_link_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

pub(crate) fn check_plain_dir(path: &Path) -> Result<PathBuf, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot inspect directory {}: {e}", path.display()))?;
    if is_link_or_reparse(&meta) || !meta.is_dir() {
        return Err(format!(
            "expected a plain local directory without links: {}",
            path.display()
        ));
    }
    fs::canonicalize(path).map_err(|e| format!("cannot canonicalize {}: {e}", path.display()))
}

fn ensure_approvals_dir(project_canon: &Path) -> Result<PathBuf, String> {
    let dir = project_canon.join(APPROVALS_DIR);
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir(&dir)
                .map_err(|err| format!("cannot create {}: {err}", dir.display()))?;
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", dir.display())),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_dir() {
                return Err(format!("{} must be a plain local directory", dir.display()));
            }
        }
    }
    Ok(dir)
}

fn read_jsonl_records<T: for<'de> Deserialize<'de>>(
    project_canon: &Path,
    filename: &str,
) -> Result<Vec<T>, String> {
    let rel = Path::new(APPROVALS_DIR).join(filename);
    let abs = project_canon.join(&rel);
    match fs::symlink_metadata(&abs) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("cannot inspect {}: {e}", rel.display())),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_file() {
                return Err(format!("{} must be a plain local file", rel.display()));
            }
            if meta.len() > MAX_JSONL_BYTES {
                return Err(format!(
                    "{} exceeds {} MiB safety limit",
                    rel.display(),
                    MAX_JSONL_BYTES >> 20
                ));
            }
        }
    }

    let file = inventory::open_file(project_canon, &rel)
        .map_err(|e| format!("cannot open {}: {e}", rel.display()))?;
    let mut raw = Vec::new();
    file.take(MAX_JSONL_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read {}: {e}", rel.display()))?;
    if raw.len() as u64 > MAX_JSONL_BYTES {
        return Err(format!(
            "{} exceeds {} MiB safety limit",
            rel.display(),
            MAX_JSONL_BYTES >> 20
        ));
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(format!(
            "{} starts with a UTF-8 BOM (EF BB BF); save as UTF-8 without BOM",
            rel.display()
        ));
    }

    let mut out = Vec::new();
    for (idx, line) in BufReader::new(&raw[..]).lines().enumerate() {
        let line = line.map_err(|e| format!("{} line {}: {e}", rel.display(), idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if out.len() >= MAX_JSONL_RECORDS {
            return Err(format!(
                "{} exceeds maximum of {MAX_JSONL_RECORDS} records",
                rel.display()
            ));
        }
        let parsed: T = serde_json::from_str(trimmed)
            .map_err(|e| format!("{} line {}: {e}", rel.display(), idx + 1))?;
        out.push(parsed);
    }
    Ok(out)
}

pub(crate) fn append_jsonl_record<T: Serialize>(
    project_canon: &Path,
    filename: &str,
    record: &T,
) -> Result<(), String> {
    let dir = ensure_approvals_dir(project_canon)?;
    let path = dir.join(filename);
    let mut line = serde_json::to_vec(record)
        .map_err(|e| format!("failed serializing {filename} record: {e}"))?;
    line.push(b'\n');

    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Create atomically on first write so partial files never appear.
            project::atomic(&path, &line)?;
            return Ok(());
        }
        Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
        Ok(meta) => {
            if is_link_or_reparse(&meta) || !meta.is_file() {
                return Err(format!("{} must be a regular local file", path.display()));
            }
            if meta.len().saturating_add(line.len() as u64) > MAX_JSONL_BYTES {
                return Err(format!(
                    "approvals/{filename} would exceed {} MiB safety limit",
                    MAX_JSONL_BYTES >> 20
                ));
            }
        }
    }

    let mut file = OpenOptions::new()
        .append(true)
        .open(&path)
        .map_err(|e| format!("cannot append to {}: {e}", path.display()))?;
    file.write_all(&line)
        .map_err(|e| format!("failed writing to {}: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("failed flushing {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::goals::{EvidenceItem, StarterPackId};
    use crate::goals_ops::synthesize_candidate_signatures;
    use sledgehammer_index::{
        naming::file_sha256,
        project::{self, IndexOptions},
    };
    use sledgehammer_scan::{sig::Signature, BytePattern, Rva};
    use tempfile::tempdir;

    fn sample_project() -> (tempfile::TempDir, PathBuf, Vec<u8>, String, u32) {
        let dir = tempdir().unwrap();
        let game = sledgehammer_scan::testing::sample_game(0, false, false);
        let exe_bytes = game.builder.build_file();
        let game_root = dir.path().join("game");
        fs::create_dir_all(&game_root).unwrap();
        let exe_path = game_root.join("sample.exe");
        fs::write(&exe_path, &exe_bytes).unwrap();
        let build = file_sha256(&exe_bytes);

        let proj_dir = dir.path().join("project");
        project::index(
            &game_root,
            &proj_dir,
            &IndexOptions {
                exe: Some(exe_path),
                exe_only: true,
                ..IndexOptions::default()
            },
        )
        .unwrap();
        let (mut cat, _) = open_or_init_project(&proj_dir).unwrap();
        cat.add_starter_pack(StarterPackId::CoreFramework);
        save_to_project(&proj_dir, &cat).unwrap();
        let fn_rva = game.expected[0].1;
        (dir, proj_dir, exe_bytes, build, fn_rva)
    }

    fn single_pattern_sig(exe: &[u8], rva: u32) -> Signature {
        let img = PeImage::from_file_bytes(exe).unwrap();
        let bytes = img.read(Rva(rva), 16).unwrap();
        let pat_str = bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let sig = Signature::Pattern {
            pattern: BytePattern::parse(&pat_str).unwrap(),
            offset: 0,
            rip: None,
        };
        assert_eq!(sig.resolve(&img).unwrap(), Rva(rva));
        sig
    }

    #[test]
    fn four_stage_judge_bounces_homework_then_self_replication_then_graduates_to_clear() {
        let (_tmp, proj, exe, build, fn_rva) = sample_project();
        let img = PeImage::from_file_bytes(&exe).unwrap();
        let (mut cat, _) = open_or_init_project(&proj).unwrap();

        // Stage 1: Pending goal -> NeedsMoreResearch (bounced!).
        let bounced1 = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.frame_tick".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Trying to submit pending goal early".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: Vec::new(),
                requested_by: "cli".into(),
            },
        )
        .unwrap();
        match bounced1 {
            SubmitApprovalOutcome::Bounced { judgement, .. } => {
                assert_eq!(judgement.tier, JudgementTier::NeedsMoreResearch);
                assert!(!judgement.can_submit_request);
            }
            SubmitApprovalOutcome::Queued { .. } => panic!("pending goal must bounce"),
        }

        // Attach a verified 1-road static Lead (1 pattern signature, 1 StaticAnchor, valid counterevidence).
        let sig = single_pattern_sig(&exe, fn_rva);
        cat.propose_lead(
            "core.frame_tick",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: vec![sig],
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked neighboring render helper 0x1080 which only initializes buffers."
                        .into(),
                ),
            },
            vec![EvidenceItem {
                id: "ev-1".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "Calls present boundary directly".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
                attested_by: Some(Attestation::agent("test-agent").unwrap()),
            }],
        )
        .unwrap();
        assert!(cat.verify_goal("core.frame_tick", &img, &build).unwrap().ok);
        save_to_project(&proj, &cat).unwrap();

        // Stage 2: 1-road verified Lead with zero replications -> NeedsSelfReplication (bounced!).
        let bounced2 = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.frame_tick".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Single static lead ready for review".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: Vec::new(),
                requested_by: "cli".into(),
            },
        )
        .unwrap();
        match bounced2 {
            SubmitApprovalOutcome::Bounced { judgement, .. } => {
                assert_eq!(judgement.tier, JudgementTier::NeedsSelfReplication);
                assert!(!judgement.suggested_replications.is_empty());
            }
            SubmitApprovalOutcome::Queued { .. } => {
                panic!("1-road lead without replication must bounce")
            }
        }
        assert!(load_approval_queue(&proj).unwrap().pending_clear.is_empty());
        assert!(load_approval_queue(&proj)
            .unwrap()
            .pending_needs_decision
            .is_empty());

        // Stage 3: tool code runs two confirming self-replication checks -> graduates to
        // individual review (the agent's own anchor stays an asserted road).
        for (strategy, tool) in [
            (ReplicationStrategy::RivalElimination, "fixture-rival-check"),
            (ReplicationStrategy::StructSlice, "fixture-struct-slice"),
        ] {
            record_replication_attempt(
                &proj,
                NewReplicationAttempt {
                    goal_id: "core.frame_tick".into(),
                    strategy,
                    hypothesis:
                        "If 0x1000 is the frame tick, rival 0x1080 will not call swapchain present."
                            .into(),
                    command: format!("goals inspect --rva 0x{fn_rva:X}"),
                    outcome: ReplicationOutcome::Confirmed,
                    summary: "Confirmed direct call chain and excluded rival buffer init.".into(),
                    evidence_refs: vec![format!("fn:0x{fn_rva:08X}")],
                    suggested_human_test: None,
                    attested_by: Attestation::tool(tool, "1.0.0").unwrap(),
                },
            )
            .unwrap();
        }

        let queued = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.frame_tick".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Corroborated frame tick via static anchor and rival elimination".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: vec!["Compare active ticks with paused frames.".into()],
                requested_by: "cli".into(),
            },
        )
        .unwrap();
        let req_id = match queued {
            SubmitApprovalOutcome::Queued {
                deduplicated,
                request,
                judgement,
            } => {
                assert!(!deduplicated);
                assert_eq!(judgement.tier, JudgementTier::NeedsHumanJudgement);
                assert_eq!(request.tier, JudgementTier::NeedsHumanJudgement);
                assert_eq!(request.replications_tried.len(), 2);
                assert_eq!(
                    request.corroboration_roads,
                    vec!["replication:struct_slice", "replication:rival_elimination"]
                );
                assert_eq!(request.asserted_roads, vec!["evidence:static_anchor"]);
                assert_eq!(request.semantic_road_checked, Some(false));
                request.id
            }
            SubmitApprovalOutcome::Bounced { reason, .. } => {
                panic!("expected NeedsHumanJudgement, got bounce: {reason}")
            }
        };

        // Duplicate submission reuses existing open request instead of spamming.
        let dup = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.frame_tick".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Duplicate submit".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: vec!["Compare active ticks with paused frames.".into()],
                requested_by: "cli".into(),
            },
        )
        .unwrap();
        match dup {
            SubmitApprovalOutcome::Queued {
                deduplicated,
                request,
                ..
            } => {
                assert!(deduplicated);
                assert_eq!(request.id, req_id);
            }
            _ => panic!("expected dedup reuse"),
        }

        // A historical clear snapshot cannot authorize a structural-only result.
        let path = proj.join(APPROVALS_DIR).join(REQUESTS_FILE);
        let old = std::fs::read_to_string(&path)
            .unwrap()
            .replace("needs_human_judgement", "high_confidence_ready");
        for snapshot in [
            old.clone(),
            old.replace(
                r#""semantic_road_checked":false"#,
                r#""semantic_road_checked":true"#,
            ),
        ] {
            std::fs::write(&path, &snapshot).unwrap();
            let inbox = load_approval_queue(&proj).unwrap();
            assert!(inbox.pending_clear.is_empty());
            assert_eq!(inbox.pending_needs_decision.len(), 1);
            let current = &inbox.pending_needs_decision[0];
            assert_eq!(current.tier, JudgementTier::NeedsHumanJudgement);
            assert_eq!(current.semantic_road_checked, Some(false));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), snapshot);
        }
        let (batch, updated_cat) = batch_approve_clear(
            &proj,
            None,
            "Batch verified clear goals",
            &img,
            &build,
            "desktop",
        )
        .unwrap();
        assert!(batch.approved.is_empty());
        assert_eq!(
            updated_cat.get("core.frame_tick").unwrap().status,
            GoalStatus::Lead
        );
        let (_, updated_cat) = decide_approval_request(
            &proj,
            &req_id,
            ApprovalDecision::Approved,
            "Reviewed frame behavior individually",
            false,
            Some((&img, &build)),
            "desktop",
        )
        .unwrap();
        assert!(batch.skipped.is_empty());
        assert_eq!(
            updated_cat.get("core.frame_tick").unwrap().status,
            GoalStatus::Approved
        );

        let snap = load_approval_queue(&proj).unwrap();
        assert_eq!(snap.counts.pending_clear, 0);
        assert_eq!(snap.counts.decided, 1);
    }

    #[test]
    fn failed_replication_escalates_to_needs_human_judgement_with_testing_suggestions() {
        let (_tmp, proj, exe, build, fn_rva) = sample_project();
        let img = PeImage::from_file_bytes(&exe).unwrap();
        let (mut cat, _) = open_or_init_project(&proj).unwrap();

        let sigs = synthesize_candidate_signatures(
            &img,
            None,
            TargetKind::Function,
            fn_rva,
            None,
            &[],
            &[],
        )
        .unwrap();
        cat.propose_lead(
            "core.asset_loader",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: vec![sigs[0].clone()],
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Rival loader wrapper 0x1200 shares the same file-open helper call.".into(),
                ),
            },
            vec![EvidenceItem {
                id: "ev-a".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "References file open boundary".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
                attested_by: Some(Attestation::agent("mcp").unwrap()),
            }],
        )
        .unwrap();
        assert!(
            cat.verify_goal("core.asset_loader", &img, &build)
                .unwrap()
                .ok
        );
        save_to_project(&proj, &cat).unwrap();

        // Log an inconclusive self-replication without a suggested_human_test first.
        record_replication_attempt(
            &proj,
            NewReplicationAttempt {
                goal_id: "core.asset_loader".into(),
                strategy: ReplicationStrategy::RivalElimination,
                hypothesis: "Only the true asset loader should be called by streaming init.".into(),
                command: format!("goals inspect --rva 0x{fn_rva:X}"),
                outcome: ReplicationOutcome::Inconclusive,
                summary: "Both candidate and rival are called from indirect vtable dispatch."
                    .into(),
                evidence_refs: vec![format!("fn:0x{fn_rva:08X}")],
                suggested_human_test: None,
                attested_by: Attestation::agent("mcp").unwrap(),
            },
        )
        .unwrap();

        // Escalation without testing suggestions must fail closed.
        let err = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.asset_loader".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Need human decision between two indirect dispatch loaders".into(),
                counterevidence: None,
                rival_options: vec![RivalOption {
                    rva: fn_rva + 0x40,
                    label: "Rival loader".into(),
                    summary: "Called from same indirect table".into(),
                }],
                testing_suggestions: Vec::new(),
                requested_by: "mcp".into(),
            },
        )
        .unwrap_err();
        assert!(err.contains("--testing-suggestion"), "{err}");

        // With a concrete testing suggestion, it queues into pending_needs_decision!
        let queued = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.asset_loader".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Need human decision between two indirect dispatch loaders".into(),
                counterevidence: None,
                rival_options: vec![RivalOption {
                    rva: fn_rva + 0x40,
                    label: "Rival loader".into(),
                    summary: "Called from same indirect table".into(),
                }],
                testing_suggestions: vec![
                    "Load a save file in-game while recording a short trace and check which loader executes.".into(),
                ],
                requested_by: "mcp".into(),
            },
        )
        .unwrap();
        let req_id = match queued {
            SubmitApprovalOutcome::Queued {
                request, judgement, ..
            } => {
                assert_eq!(judgement.tier, JudgementTier::NeedsHumanJudgement);
                assert_eq!(request.tier, JudgementTier::NeedsHumanJudgement);
                assert_eq!(request.replications_tried.len(), 1);
                assert_eq!(request.testing_suggestions.len(), 1);
                request.id
            }
            _ => panic!("expected queued NeedsHumanJudgement"),
        };

        // Maintainer sends it back with NeedsLiveCheck (without approving or holding).
        let (dec, cat_after) = decide_approval_request(
            &proj,
            &req_id,
            ApprovalDecision::NeedsLiveCheck,
            "Please run a live load-save trace to separate the two candidates.",
            false,
            None,
            "desktop",
        )
        .unwrap();
        assert_eq!(dec.decision, ApprovalDecision::NeedsLiveCheck);
        assert_eq!(
            cat_after.get("core.asset_loader").unwrap().status,
            GoalStatus::Lead
        );
    }

    #[test]
    fn rejects_bom_in_requests_jsonl_and_approving_without_exe() {
        let (_tmp, proj, exe, build, fn_rva) = sample_project();
        let img = PeImage::from_file_bytes(&exe).unwrap();
        let (mut cat, _) = open_or_init_project(&proj).unwrap();

        let sig = single_pattern_sig(&exe, fn_rva);
        cat.propose_lead(
            "core.frame_tick",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: vec![sig],
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Ruled out secondary post-process pass 0x1100 via caller graph.".into(),
                ),
            },
            vec![EvidenceItem {
                id: format!("trace-heldout:core.frame_tick:0x{fn_rva:X}"),
                kind: EvidenceKind::LiveDifferential,
                stance: EvidenceStance::Supporting,
                summary: "Held-out live trace matched 10/10 frames".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
                attested_by: Some(
                    Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, env!("CARGO_PKG_VERSION"))
                        .unwrap(),
                ),
            }],
        )
        .unwrap();
        assert!(cat.verify_goal("core.frame_tick", &img, &build).unwrap().ok);
        save_to_project(&proj, &cat).unwrap();

        // Live-supported verified goal reaches HighConfidenceReady directly!
        let queued = submit_approval_request(
            &proj,
            SubmitApprovalRequest {
                goal_id: "core.frame_tick".into(),
                kind: ApprovalRequestKind::ApproveGoal,
                summary: "Live-verified frame tick".into(),
                counterevidence: None,
                rival_options: Vec::new(),
                testing_suggestions: Vec::new(),
                requested_by: "cli".into(),
            },
        )
        .unwrap();
        let req_id = match queued {
            SubmitApprovalOutcome::Queued { request, .. } => request.id,
            _ => panic!("live-supported verified goal should be HighConfidenceReady"),
        };

        let path = proj.join(APPROVALS_DIR).join(REQUESTS_FILE);
        let original = fs::read_to_string(&path).unwrap();
        let mut snapshot: ApprovalRequest = serde_json::from_str(&original).unwrap();
        snapshot.corroboration_roads = vec!["obsolete".into()];
        snapshot.asserted_roads = vec!["obsolete".into()];
        fs::write(&path, serde_json::to_string(&snapshot).unwrap() + "\n").unwrap();
        let queue = load_approval_queue(&proj).unwrap();
        assert_eq!(
            queue.pending_clear[0].corroboration_roads,
            ["evidence:live_differential"]
        );
        assert!(queue.pending_clear[0].asserted_roads.is_empty());
        snapshot.tier = JudgementTier::NeedsHumanJudgement;
        fs::write(&path, serde_json::to_string(&snapshot).unwrap() + "\n").unwrap();
        let queue = load_approval_queue(&proj).unwrap();
        assert!(queue.pending_clear.is_empty());
        assert_eq!(
            queue.pending_needs_decision[0].corroboration_roads,
            ["evidence:live_differential"]
        );
        snapshot.candidate_rva = None;
        let stale = serde_json::to_string(&snapshot).unwrap() + "\n";
        fs::write(&path, &stale).unwrap();
        let queue = load_approval_queue(&proj).unwrap();
        let individual = &queue.pending_needs_decision[0];
        assert_eq!(individual.semantic_road_checked, Some(false));
        assert!(individual.corroboration_roads.is_empty() && individual.asserted_roads.is_empty());
        assert_eq!(fs::read_to_string(&path).unwrap(), stale);
        fs::write(&path, original).unwrap();

        // Approving without --exe fails closed.
        let err = decide_approval_request(
            &proj,
            &req_id,
            ApprovalDecision::Approved,
            "Looks great",
            false,
            None,
            "cli",
        )
        .unwrap_err();
        assert!(err.contains("--exe"), "{err}");

        // Injecting UTF-8 BOM into requests.jsonl fails closed.
        let req_path = proj.join(APPROVALS_DIR).join(REQUESTS_FILE);
        let original = fs::read(&req_path).unwrap();
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(&original);
        fs::write(&req_path, with_bom).unwrap();
        assert!(load_approval_queue(&proj)
            .unwrap_err()
            .contains("UTF-8 BOM"));
    }

    fn fixture_evidence(
        id: &str,
        kind: EvidenceKind,
        source_ref: String,
        build: &str,
        rva: u32,
        attested_by: Attestation,
    ) -> EvidenceItem {
        EvidenceItem {
            id: id.into(),
            kind,
            stance: EvidenceStance::Supporting,
            summary: "Fixture evidence for the attestation judge tests".into(),
            source_ref,
            build: build.into(),
            project_revision: None,
            target_value: Some(rva),
            stale: false,
            attested_by: Some(attested_by),
        }
    }

    fn fixture_lead(cat: &mut GoalCatalog, exe: &[u8], fn_rva: u32, evidence: Vec<EvidenceItem>) {
        cat.propose_lead(
            "core.frame_tick",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: vec![single_pattern_sig(exe, fn_rva)],
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked neighboring render helper 0x1080 which only initializes buffers."
                        .into(),
                ),
            },
            evidence,
        )
        .unwrap();
    }

    fn rival_elimination(fn_rva: u32, attested_by: Attestation) -> NewReplicationAttempt {
        NewReplicationAttempt {
            goal_id: "core.frame_tick".into(),
            strategy: ReplicationStrategy::RivalElimination,
            hypothesis: "If this is the frame tick, rival 0x1080 will not call swapchain present."
                .into(),
            command: format!("goals inspect --rva 0x{fn_rva:X}"),
            outcome: ReplicationOutcome::Confirmed,
            summary: "Confirmed direct call chain and excluded rival buffer init.".into(),
            evidence_refs: vec![format!("fn:0x{fn_rva:08X}")],
            suggested_human_test: None,
            attested_by,
        }
    }

    fn judge_frame_tick(proj: &Path) -> GoalJudgement {
        let (cat, _) = open_or_init_project(proj).unwrap();
        let replications = read_replications(proj).unwrap();
        judge_goal(&cat, cat.get("core.frame_tick").unwrap(), &replications)
    }

    #[test]
    fn agent_logged_replication_no_longer_lifts_a_goal_but_the_same_tool_run_check_does() {
        let (_tmp, proj, exe, build, fn_rva) = sample_project();
        let img = PeImage::from_file_bytes(&exe).unwrap();
        let (mut cat, _) = open_or_init_project(&proj).unwrap();
        fixture_lead(
            &mut cat,
            &exe,
            fn_rva,
            vec![
                fixture_evidence(
                    "prop-1",
                    EvidenceKind::StaticAnchor,
                    format!("fn:0x{fn_rva:08X}"),
                    &build,
                    fn_rva,
                    Attestation::agent("mcp").unwrap(),
                ),
                fixture_evidence(
                    &format!("pcode:0x{fn_rva:08X}"),
                    EvidenceKind::GhidraPcode,
                    format!("structure_v2:0x{fn_rva:08X}"),
                    &build,
                    fn_rva,
                    Attestation::tool(tool_names::DECOMPILE, env!("CARGO_PKG_VERSION")).unwrap(),
                ),
            ],
        );
        assert!(cat.verify_goal("core.frame_tick", &img, &build).unwrap().ok);
        save_to_project(&proj, &cat).unwrap();

        let before = judge_frame_tick(&proj);
        assert_eq!(before.tier, JudgementTier::NeedsSelfReplication);
        assert_eq!(before.corroboration_roads, vec!["evidence:ghidra_pcode"]);
        assert_eq!(before.asserted_roads, vec!["evidence:static_anchor"]);

        // The check logged by an agent and by a person: listed as asserted, never counted.
        record_replication_attempt(
            &proj,
            rival_elimination(fn_rva, Attestation::agent("mcp").unwrap()),
        )
        .unwrap();
        record_replication_attempt(
            &proj,
            rival_elimination(fn_rva, Attestation::person("cli").unwrap()),
        )
        .unwrap();
        let claimed = judge_frame_tick(&proj);
        assert_eq!(claimed.tier, JudgementTier::NeedsHumanJudgement);
        assert_eq!(claimed.corroboration_roads, vec!["evidence:ghidra_pcode"]);
        assert_eq!(
            claimed.asserted_roads,
            vec!["evidence:static_anchor", "replication:rival_elimination"]
        );
        assert!(!claimed.semantic_road_checked);
        let road = claimed
            .roads
            .iter()
            .find(|r| r.road == "replication:rival_elimination")
            .unwrap();
        assert_eq!(road.class, RoadClass::Asserted);
        assert!(!road.tool_checked);
        assert_eq!(road.attested_by.as_ref().unwrap().to_string(), "agent:mcp");
        assert!(
            claimed
                .blockers
                .iter()
                .any(|b| b.contains("Only 1 attested")
                    && b.contains("replication:rival_elimination is an agent's claim (agent:mcp)")),
            "{:?}",
            claimed.blockers
        );

        // The same check run by tool code counts: two attested roads lift the goal.
        record_replication_attempt(
            &proj,
            rival_elimination(
                fn_rva,
                Attestation::tool("fixture-rival-check", "1.0.0").unwrap(),
            ),
        )
        .unwrap();
        let attested = judge_frame_tick(&proj);
        assert_eq!(attested.tier, JudgementTier::NeedsHumanJudgement);
        assert_eq!(
            attested.corroboration_roads,
            vec!["evidence:ghidra_pcode", "replication:rival_elimination"]
        );
        assert_eq!(attested.asserted_roads, vec!["evidence:static_anchor"]);
        let road = attested
            .roads
            .iter()
            .find(|r| r.road == "replication:rival_elimination")
            .unwrap();
        assert_eq!(road.class, RoadClass::Structural);
        assert!(road.tool_checked);
        assert_eq!(
            road.attested_by.as_ref().unwrap().to_string(),
            "tool:fixture-rival-check@1.0.0"
        );
        // Both roads are structural: the address is checked, its meaning is only claimed.
        assert!(!attested.semantic_road_checked);
        assert_eq!(attested.replications_logged, 3);
    }

    #[test]
    fn only_tool_checked_live_evidence_counts_as_live_and_as_a_semantic_road() {
        let (_tmp, proj, exe, build, fn_rva) = sample_project();
        let img = PeImage::from_file_bytes(&exe).unwrap();
        let (mut cat, _) = open_or_init_project(&proj).unwrap();
        let anchor = fixture_evidence(
            "prop-1",
            EvidenceKind::StaticAnchor,
            format!("fn:0x{fn_rva:08X}"),
            &build,
            fn_rva,
            Attestation::agent("codex").unwrap(),
        );
        fixture_lead(&mut cat, &exe, fn_rva, vec![anchor]);
        let claimed_live = fixture_evidence(
            "live-claim",
            EvidenceKind::LiveDifferential,
            format!("fn:0x{fn_rva:08X}"),
            &build,
            fn_rva,
            Attestation::agent("codex").unwrap(),
        );
        cat.record_live_observation("core.frame_tick", None, claimed_live)
            .unwrap();
        assert!(cat.verify_goal("core.frame_tick", &img, &build).unwrap().ok);
        save_to_project(&proj, &cat).unwrap();

        let claimed = judge_frame_tick(&proj);
        assert_eq!(claimed.tier, JudgementTier::NeedsSelfReplication);
        assert!(claimed.corroboration_roads.is_empty());
        assert_eq!(
            claimed.asserted_roads,
            vec!["evidence:static_anchor", "evidence:live_differential"]
        );
        assert!(!claimed.semantic_road_checked);

        let (mut cat, _) = open_or_init_project(&proj).unwrap();
        let observed = fixture_evidence(
            &format!("trace-heldout:core.frame_tick:0x{fn_rva:X}"),
            EvidenceKind::LiveDifferential,
            format!("fn:0x{fn_rva:08X}"),
            &build,
            fn_rva,
            Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, env!("CARGO_PKG_VERSION")).unwrap(),
        );
        cat.record_live_observation("core.frame_tick", None, observed)
            .unwrap();
        save_to_project(&proj, &cat).unwrap();
        let live = judge_frame_tick(&proj);
        assert_eq!(live.tier, JudgementTier::HighConfidenceReady);
        assert_eq!(live.corroboration_roads, vec!["evidence:live_differential"]);
        assert_eq!(live.asserted_roads, vec!["evidence:static_anchor"]);
        assert!(live.semantic_road_checked);
        // A caller can assign this hit to any function role after the fact.
        // Even a valid receipt proves only the location of the writer.
        let mut goal = cat.get("core.frame_tick").unwrap().clone();
        let hit = goal
            .evidence
            .iter_mut()
            .find(|ev| ev.id.starts_with("trace-heldout:"))
            .unwrap();
        hit.kind = EvidenceKind::LiveWatchpoint;
        hit.id = "wp:core.frame_tick:0xAB".into();
        hit.attested_by = Some(Attestation::tool(tool_names::WATCH_PROMOTE, "1.0.0").unwrap());
        for instruction in ["AB", "+ab", "ab", "00AB"] {
            goal.evidence
                .iter_mut()
                .find(|ev| ev.kind == EvidenceKind::LiveWatchpoint)
                .unwrap()
                .source_ref = format!("watchpoint:fn:0x{fn_rva:08X}@0x{instruction}");
            let judgement = judge_goal(&cat, &goal, &[]);
            assert_eq!(
                judgement
                    .corroboration_roads
                    .contains(&"evidence:live_watchpoint".into()),
                instruction == "AB"
            );
            assert!(!judgement.semantic_road_checked);
            assert_ne!(judgement.tier, JudgementTier::HighConfidenceReady);
        }
        let mut unversioned = cat.clone();
        unversioned.project_revision = None;
        let mut goal = cat.get("core.frame_tick").unwrap().clone();
        for ev in &mut goal.evidence {
            ev.project_revision = None;
        }
        let judgement = judge_goal(&unversioned, &goal, &[]);
        assert!(!judgement.semantic_road_checked);
        assert_ne!(judgement.tier, JudgementTier::HighConfidenceReady);

        // A copied receipt cannot attest another role at the very same address.
        for change in [
            "goal", "target", "producer", "unbound", "build", "stale", "source", "revision",
        ] {
            let mut goal = cat.get("core.frame_tick").unwrap().clone();
            let ev = goal
                .evidence
                .iter_mut()
                .find(|ev| ev.id.starts_with("trace-heldout:"))
                .unwrap();
            match change {
                "goal" => ev.id = format!("trace-heldout:core.save_game:0x{fn_rva:X}"),
                "target" => ev.target_value = None,
                "unbound" => {
                    ev.attested_by =
                        Some(Attestation::tool(tool_names::TRACE_CONFIRM, "1.0.0").unwrap())
                }
                "producer" => {
                    ev.attested_by = Some(Attestation::tool(tool_names::VERIFY, "1.0.0").unwrap())
                }
                "build" => ev.build = "0".repeat(64),
                "stale" => ev.stale = true,
                "revision" => ev.project_revision = Some("0".repeat(64)),
                _ => ev.source_ref = "fn:0x00000000".into(),
            }
            let rejected = judge_goal(&cat, &goal, &[]);
            assert!(!rejected.semantic_road_checked, "{change}");
            assert_ne!(
                rejected.tier,
                JudgementTier::HighConfidenceReady,
                "{change}"
            );
        }

        let road = &live.roads[1];
        assert_eq!(road.class, RoadClass::SemanticObserved);
        assert!(road.attested_by.as_ref().unwrap().is_tool());
    }

    #[test]
    fn replications_refuse_model_labels_and_unparseable_attestations() {
        let (_tmp, proj, _exe, _build, fn_rva) = sample_project();
        let err = record_replication_attempt(
            &proj,
            rival_elimination(fn_rva, Attestation::model("claude-opus-5-5").unwrap()),
        )
        .unwrap_err();
        assert!(err.contains("model approval label"), "{err}");
        assert!(read_replications(&proj).unwrap().is_empty());

        let written = record_replication_attempt(
            &proj,
            rival_elimination(fn_rva, Attestation::person("owner").unwrap()),
        )
        .unwrap();
        assert_eq!(written.recorded_by, "person:owner");
        assert_eq!(
            written.attested_by.as_ref().unwrap().to_string(),
            "person:owner"
        );

        let path = proj.join(APPROVALS_DIR).join(REPLICATIONS_FILE);
        let good = fs::read_to_string(&path).unwrap();
        for bad in [
            "model:claude-opus-5-5",
            "auto:decompile",
            " tool:goals-decompile@0.0.0",
            "TOOL:x@1",
            "robot:x",
        ] {
            let forged = good.replace(
                "\"attested_by\":\"person:owner\"",
                &format!("\"attested_by\":\"{bad}\""),
            );
            assert_ne!(forged, good);
            fs::write(&path, forged).unwrap();
            assert!(read_replications(&proj).is_err(), "{bad} must not load");
        }
        fs::write(&path, good).unwrap();
        assert_eq!(read_replications(&proj).unwrap().len(), 1);
    }

    const BUILD: &str = "abababababababababababababababababababababababababababababababab";

    fn bare_candidate(kind: TargetKind, rva: u32, fn_rva: Option<u32>) -> GoalCandidate {
        GoalCandidate {
            kind,
            rva: Some(rva),
            fn_rva,
            signatures: Vec::new(),
            contract: None,
            field_spec: None,
            icf_shared: false,
            hook_mechanism: None,
            verified_build: None,
            verification_errors: Vec::new(),
            counterevidence: None,
        }
    }

    fn agent_anchor(id: &str, target: u32) -> EvidenceItem {
        EvidenceItem {
            id: id.into(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "The proposer's own anchor".into(),
            source_ref: "string:fixture".into(),
            build: BUILD.into(),
            project_revision: None,
            target_value: Some(target),
            stale: false,
            attested_by: Some(Attestation::agent("test-agent").unwrap()),
        }
    }

    fn logged(
        goal_id: &str,
        strategy: ReplicationStrategy,
        candidate_rva: Option<u32>,
        attested_by: Option<Attestation>,
        recorded_by: &str,
    ) -> ReplicationAttempt {
        ReplicationAttempt {
            schema: REPLICATION_SCHEMA.into(),
            id: format!("rep-1-{}", strategy.as_str()),
            created_ms: 1,
            goal_id: goal_id.into(),
            build: BUILD.into(),
            project_revision: None,
            candidate_rva,
            candidate_fn_rva: None,
            checked_rva: None,
            strategy,
            hypothesis: "fixture hypothesis text".into(),
            command: "fixture command".into(),
            outcome: ReplicationOutcome::Confirmed,
            summary: "fixture summary".into(),
            evidence_refs: Vec::new(),
            suggested_human_test: None,
            recorded_by: recorded_by.into(),
            attested_by,
        }
    }

    fn tool_logged(
        goal_id: &str,
        strategy: ReplicationStrategy,
        candidate_rva: Option<u32>,
    ) -> ReplicationAttempt {
        let tool = Attestation::tool("fixture-check", "1.0.0").unwrap();
        logged(
            goal_id,
            strategy,
            candidate_rva,
            Some(tool.clone()),
            &tool.to_string(),
        )
    }

    #[test]
    fn only_attempts_that_checked_the_current_candidate_count() {
        let mut cat = GoalCatalog::new_empty(BUILD, None).unwrap();
        cat.add_custom_goal(
            Some("fx.tick"),
            "Tick",
            "The tick",
            None,
            Some(TargetKind::Function),
        )
        .unwrap();
        let goal_id = "fx.tick";
        let rows = vec![
            // Logged before the goal had any candidate.
            tool_logged(goal_id, ReplicationStrategy::StructSlice, None),
            // A decompile of another function, logged against the candidate.
            ReplicationAttempt {
                checked_rva: Some(0x2000),
                ..tool_logged(goal_id, ReplicationStrategy::GhidraPcode, Some(0x1000))
            },
            // A P-Code attempt written before attempts named the function they decompiled.
            logged(
                goal_id,
                ReplicationStrategy::GhidraPcode,
                Some(0x1000),
                None,
                "auto:decompile",
            ),
            // These two checked the candidate.
            tool_logged(goal_id, ReplicationStrategy::RivalElimination, Some(0x1000)),
            ReplicationAttempt {
                id: "rep-2-ghidra_pcode".into(),
                checked_rva: Some(0x1000),
                ..tool_logged(goal_id, ReplicationStrategy::GhidraPcode, Some(0x1000))
            },
        ];
        // Before the goal has a candidate every attempt is listed, and none makes it ready.
        let before = judge_goal(&cat, cat.get(goal_id).unwrap(), &rows);
        assert_eq!(before.tier, JudgementTier::NeedsMoreResearch);

        cat.propose_lead(
            goal_id,
            bare_candidate(TargetKind::Function, 0x1000, None),
            vec![agent_anchor("ev-anchor", 0x1000)],
        )
        .unwrap();
        let goal = cat.get(goal_id).unwrap();
        let judged = judge_goal(&cat, goal, &rows);
        assert_eq!(
            judged.corroboration_roads,
            vec!["replication:ghidra_pcode", "replication:rival_elimination"]
        );
        let listed: Vec<String> = replications_for(goal, BUILD, rows.clone())
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(
            listed,
            vec!["rep-1-rival_elimination", "rep-2-ghidra_pcode"]
        );

        // A decompile is recorded only for a function the candidate is about.
        assert!(is_candidate_function(goal, 0x1000));
        assert!(!is_candidate_function(goal, 0x2000));
    }

    #[test]
    fn a_field_goals_roads_belong_to_its_offset_and_function() {
        let mut cat = GoalCatalog::new_empty(BUILD, None).unwrap();
        cat.add_custom_goal(
            Some("fx.money"),
            "Money",
            "The money field",
            None,
            Some(TargetKind::FieldOffset),
        )
        .unwrap();
        let goal_id = "fx.money";
        let watch = EvidenceItem {
            id: "wp:fx.money:0x1010".into(),
            kind: EvidenceKind::LiveWatchpoint,
            stance: EvidenceStance::Supporting,
            summary: "Hardware watchpoint hit at 0x1010 (fn 0x1000, offset +0x28).".into(),
            source_ref: "watchpoint:fn:0x00001000@0x1010".into(),
            build: BUILD.into(),
            project_revision: None,
            target_value: Some(0x28),
            stale: false,
            attested_by: Some(Attestation::tool(tool_names::WATCH_PROMOTE, "1.0.0").unwrap()),
        };
        cat.record_live_observation(
            goal_id,
            Some(bare_candidate(TargetKind::FieldOffset, 0x28, Some(0x1000))),
            watch,
        )
        .unwrap();
        let rows = vec![
            ReplicationAttempt {
                candidate_fn_rva: Some(0x1000),
                ..tool_logged(goal_id, ReplicationStrategy::StructSlice, Some(0x28))
            },
            // Written before attempts named the candidate's function.
            tool_logged(goal_id, ReplicationStrategy::RivalElimination, Some(0x28)),
        ];
        let judged = judge_goal(&cat, cat.get(goal_id).unwrap(), &rows);
        assert_eq!(
            judged.corroboration_roads,
            vec!["evidence:live_watchpoint", "replication:struct_slice"]
        );

        // The same offset in another function is another field: the old roads stay on record
        // but no longer count.
        cat.propose_lead(
            goal_id,
            bare_candidate(TargetKind::FieldOffset, 0x28, Some(0x2000)),
            vec![agent_anchor("ev-other-writer", 0x28)],
        )
        .unwrap();
        let goal = cat.get(goal_id).unwrap();
        assert_eq!(goal.candidate.as_ref().unwrap().fn_rva, Some(0x2000));
        let judged = judge_goal(&cat, goal, &rows);
        assert!(
            judged.corroboration_roads.is_empty(),
            "{:?}",
            judged.corroboration_roads
        );
        assert!(replications_for(goal, BUILD, rows.clone()).is_empty());

        // A contradiction still counts whichever function it cites.
        let mut contradicted = cat.clone();
        contradicted
            .record_static_evidence(
                goal_id,
                EvidenceItem {
                    id: "conflict-x".into(),
                    kind: EvidenceKind::StaticAnchor,
                    stance: EvidenceStance::Contradictory,
                    summary: "Competing proposal disagrees with this location.".into(),
                    source_ref: "fn:0x00003000".into(),
                    build: BUILD.into(),
                    project_revision: None,
                    target_value: Some(0x28),
                    stale: false,
                    attested_by: Some(Attestation::tool("fixture-check", "1.0.0").unwrap()),
                },
            )
            .unwrap();
        let judged = judge_goal(&contradicted, contradicted.get(goal_id).unwrap(), &rows);
        assert!(judged
            .blockers
            .iter()
            .any(|b| b.contains("1 active contradictory evidence")));
    }
}
