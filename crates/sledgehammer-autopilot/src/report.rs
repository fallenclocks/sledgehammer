//! The run report: what one run did, for the owner to read once instead of the journal.
//!
//! [`build`] reads a run folder, its mission copy and its project, and returns a
//! [`Report`]. [`write`] stores it in the run folder as `report.json` and `report.md`.
//! Nothing here changes the run or the project, except [`write_goals_at_start`], which the
//! harness calls once when it creates a run: the goals section compares the goals now with
//! that record, so a goal a tool held on its own (`propose_candidate`'s conflict check)
//! counts as held in the run like one the model held.
//!
//! The report holds no path fields. Every string also passes through
//! [`crate::helper::redact_value`], which masks absolute paths and the names given, so a
//! path that reaches a free-text field (a model's reason, a warning) is masked too.
//! Approvals that rest on no tool-checked semantic road come first, because the owner
//! reads those first.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_discover::goals::{load_from_project, Goal, GoalCatalog, GoalStatus};
use sledgehammer_discover::model_approval::{model_approval_states, ModelApprovalState};

use crate::helper::redact_value;
use crate::journal::{self, Entry, Status, Summary, RUN_STAGE};
use crate::lead::REFUSAL_HOLD_STEP;
use crate::mission::Mission;
use crate::playbook::FIRST_PASS_FILE;
use crate::policy::read_run_policy;
use crate::recon::read_recon;
use crate::rundir::{read_limited, write_atomic, write_json_atomic, RunDir, RunStatus};
use crate::score::play::{self, PlayScore};
use crate::trust;

/// Schema identifier of `report.json`. Version 2 replaced the minimal summary of the
/// harness core.
pub const REPORT_SCHEMA: &str = "sledgehammer.autopilot-report/2";
/// The JSON report, in the run folder.
pub const REPORT_JSON: &str = "report.json";
/// The Markdown report, in the run folder.
pub const REPORT_MD: &str = "report.md";
/// The goal state a changed goal is counted under at the start of a run from before
/// [`GOALS_AT_START_FILE`]: the run only changes goals that were open (pending, lead or
/// observed live), and no record of such a run says which.
pub const OPEN_AT_START: &str = "open_at_start";
/// Schema identifier of [`GOALS_AT_START_FILE`].
pub const GOALS_AT_START_SCHEMA: &str = "sledgehammer.autopilot-goals-at-start/1";
/// The goal states when the run was created, in the run folder. The harness writes it once,
/// before the run's first step; a resumed run keeps it.
pub const GOALS_AT_START_FILE: &str = "goals-at-start.json";
/// The state word of a goal that is not in the catalogue (at the start or now).
pub const MISSING: &str = "missing";
/// Largest [`GOALS_AT_START_FILE`] accepted: it is smaller than the `goals.json` it was
/// taken from, which the goals crate caps at 16 MiB.
const MAX_GOALS_AT_START_BYTES: u64 = 16 * 1024 * 1024;

/// One goal's state when the run was created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalAtStart {
    /// The goal.
    pub id: String,
    /// Its state.
    pub status: GoalStatus,
    /// Why it was held, when it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
}

/// `goals-at-start.json` ([`GOALS_AT_START_SCHEMA`]): the project's goal states when the run
/// was created, so the report compares the start and the end exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalsAtStart {
    /// Always [`GOALS_AT_START_SCHEMA`].
    pub schema: String,
    /// The run (the folder name).
    pub run_id: String,
    /// The catalogue's build, when the project had a `goals.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    /// Every goal of the catalogue, in its order; none when the project had no `goals.json`.
    pub goals: Vec<GoalAtStart>,
}

/// The project's goal catalogue before a run: `None` when the project (or its
/// `goals.json`) does not exist yet. Nothing is written.
///
/// # Errors
/// `goals.json` exists and cannot be read or is invalid.
pub fn goals_before_run(project: &Path) -> Result<Option<GoalCatalog>, String> {
    if !project.is_dir() {
        return Ok(None);
    }
    load_from_project(project)
}

/// Writes run `dir`'s [`GOALS_AT_START_FILE`] from `catalog` (no goals for `None`). The
/// harness calls it once, when it creates the run.
///
/// # Errors
/// The file exists already (a run's start is written once), or it cannot be written.
pub fn write_goals_at_start(dir: &RunDir, catalog: Option<&GoalCatalog>) -> Result<(), String> {
    let path = dir.path().join(GOALS_AT_START_FILE);
    if path.symlink_metadata().is_ok() {
        return Err(format!(
            "run {}: {GOALS_AT_START_FILE} is written once, when the run is created",
            dir.id()
        ));
    }
    let snapshot = GoalsAtStart {
        schema: GOALS_AT_START_SCHEMA.to_owned(),
        run_id: dir.id().to_owned(),
        build: catalog.map(|c| c.build.clone()),
        goals: catalog.map_or_else(Vec::new, |c| {
            c.goals
                .iter()
                .map(|g| GoalAtStart {
                    id: g.id.clone(),
                    status: g.status,
                    hold_reason: g.hold_reason.clone(),
                })
                .collect()
        }),
    };
    write_json_atomic(&path, &snapshot)
}

/// Reads run `dir`'s [`GOALS_AT_START_FILE`]: `None` for a run created before the harness
/// wrote one.
///
/// # Errors
/// The file cannot be looked up or read (only a missing file means an older run), is not
/// [`GOALS_AT_START_SCHEMA`], or names another run.
pub fn read_goals_at_start(dir: &RunDir) -> Result<Option<GoalsAtStart>, String> {
    let path = dir.path().join(GOALS_AT_START_FILE);
    match path.symlink_metadata() {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{GOALS_AT_START_FILE}: {e}")),
    }
    let bytes = read_limited(&path, MAX_GOALS_AT_START_BYTES)?;
    let snapshot: GoalsAtStart =
        serde_json::from_slice(&bytes).map_err(|e| format!("{GOALS_AT_START_FILE}: {e}"))?;
    if snapshot.schema != GOALS_AT_START_SCHEMA {
        return Err(format!(
            "{GOALS_AT_START_FILE}: schema must be {GOALS_AT_START_SCHEMA:?}"
        ));
    }
    if snapshot.run_id != dir.id() {
        return Err(format!(
            "{GOALS_AT_START_FILE}: written for run {}, not {}",
            snapshot.run_id,
            dir.id()
        ));
    }
    Ok(Some(snapshot))
}

/// The mission the run was started with, in brief.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MissionBrief {
    /// The EXE's file name.
    pub exe_name: String,
    /// The backend.
    pub backend: String,
    /// The lead model.
    pub lead: String,
    /// Live consent.
    pub consent: String,
    /// The spending cap, when one is set.
    pub cap_usd: Option<f64>,
    /// Whether `redact` is on.
    pub redact: bool,
}

/// Times of the run, epoch milliseconds (`*_ms`) and how long its steps took.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Timings {
    /// When the run was created.
    pub created_ms: u64,
    /// When its state was last written.
    pub updated_ms: u64,
    /// When it stopped or finished, when it did.
    pub finished_ms: Option<u64>,
    /// From creation to the end, when it ended.
    pub duration_ms: Option<u64>,
    /// The journal's step durations added up (steps that report one).
    pub step_ms: u64,
}

/// One stage the run reached, with its steps by outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StageRow {
    /// The stage (`S0` to `S11`).
    pub stage: String,
    /// Steps started.
    pub started: u64,
    /// Steps that ended `done`.
    pub done: u64,
    /// Steps that ended `failed`.
    pub failed: u64,
    /// Steps that ended `refused`.
    pub refused: u64,
    /// The steps' durations, milliseconds.
    pub step_ms: u64,
}

/// Goal states at the start and end of the run, and what the run changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoalsSection {
    /// Goals in the catalogue.
    pub total: usize,
    /// Whether the start comes from the run's [`GOALS_AT_START_FILE`]. Without it (a run
    /// created before the harness wrote one) the start is inferred: see [`OPEN_AT_START`].
    #[serde(default)]
    pub start_recorded: bool,
    /// Goals by state when the run started.
    pub at_start: BTreeMap<String, usize>,
    /// Goals by state now.
    pub at_end: BTreeMap<String, usize>,
    /// Goals whose state differs from the start, and goals the run approved or held, with
    /// their state then and now.
    pub changed: Vec<GoalChange>,
    /// Goals still open (pending, lead or observed live).
    pub still_open: Vec<String>,
}

/// One goal this run changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GoalChange {
    /// The goal.
    pub goal: String,
    /// Its state when the run started ([`MISSING`] when it was not in the catalogue); absent
    /// when the start is inferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_start: Option<String>,
    /// Its state now ([`MISSING`] when it is not in the catalogue).
    pub now: String,
    /// What the run did: `model approval`, `carried approval`, `held` or both; or, for a change no approval or
    /// hold explains, `added`, `removed` or `state changed`.
    pub by: String,
}

/// One road of a model approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoadRow {
    /// The road's key.
    pub road: String,
    /// `semantic`, `structural` or `asserted`.
    pub class: String,
    /// Who checked the strongest record behind it, when attested.
    pub attested_by: Option<String>,
    /// Whether tool code checked it.
    pub tool_checked: bool,
}

/// One model approval made in the run, with its evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApprovalRow {
    /// The goal.
    pub goal_id: String,
    /// The approval request.
    pub request_id: String,
    /// The approval's tier.
    pub tier: String,
    /// The judge's tier when the model approved.
    pub judge_tier: String,
    /// The model's decision.
    pub decision: String,
    /// Where it stands now (`waiting`, `confirmed`, `stands`, `overturned`, `incomplete`).
    pub standing: String,
    /// Who decided (`model:<id>`).
    pub decided_by: String,
    /// Whether it waits for the owner's batch.
    pub waits_for_owner: bool,
    /// Why it waits, when it does.
    pub wait_reason: Option<String>,
    /// Whether a tool-checked semantic road supports it.
    pub semantic_road_checked: bool,
    /// Whether it is flagged: a flag is set, or no semantic road is tool-checked.
    pub flagged: bool,
    /// The flags, in words.
    pub flags: Vec<String>,
    /// The roads it used.
    pub roads: Vec<RoadRow>,
    /// Measured error rate per road kind, parts per million (empty until measured).
    pub road_error_ppm: BTreeMap<String, u32>,
    /// What the model believes.
    pub beliefs: Vec<String>,
    /// The rivals it ruled out.
    pub rivals_ruled_out: Vec<String>,
    /// Its reason.
    pub reason: String,
    /// The game's clean runs when it approved.
    pub clean_runs: u32,
}

/// A goal held in the run, with the reason it was held.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeldGoal {
    /// The goal.
    pub goal: String,
    /// The hold reason the catalogue keeps.
    pub reason: Option<String>,
}

/// A refused step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Refusal {
    /// The journal line.
    pub seq: u64,
    /// The stage.
    pub stage: String,
    /// The step.
    pub step: String,
    /// The tool, when a tool call was refused.
    pub tool: Option<String>,
    /// The goal, when the step had one.
    pub goal: Option<String>,
    /// The note the journal keeps.
    pub note: Option<String>,
}

/// What the owner is asked to decide or check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OwnerSection {
    /// How the run ended, or that it is still running.
    pub run_end: String,
    /// Approvals waiting for the owner's batch.
    pub approvals_waiting: Vec<String>,
    /// Approvals the owner overturned, or whose records are incomplete.
    pub approvals_overturned: Vec<String>,
    /// Goals held in the run.
    pub held_goals: Vec<HeldGoal>,
    /// Refused steps.
    pub refusals: Vec<Refusal>,
}

/// One costed journal line.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendLine {
    /// The journal line.
    pub seq: u64,
    /// The step (`lead_session`, `helper_call`, ...).
    pub step: String,
    /// The tool, when there is one.
    pub tool: Option<String>,
    /// The goal, when there is one.
    pub goal: Option<String>,
    /// How the step ended.
    pub status: String,
    /// Its cost, US dollars.
    pub cost_usd: f64,
}

/// Spend of the run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spend {
    /// Total spend, US dollars.
    pub total_usd: f64,
    /// The cap, when one is set.
    pub cap_usd: Option<f64>,
    /// Each costed line (a lead session or a helper call), in journal order.
    pub lines: Vec<SpendLine>,
}

/// Counts of what the run did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    /// Tool calls started.
    pub tool_calls: u64,
    /// Tool calls refused by the fence, a flag or a stop rule.
    pub refused_calls: u64,
    /// Steps that failed.
    pub misses: u64,
    /// Failed steps in a row at the end.
    pub consecutive_misses: u32,
    /// Game crashes.
    pub crashes: u32,
    /// Hazards recorded.
    pub hazards: Vec<String>,
    /// Resumes.
    pub resumes: u32,
    /// Torn journal lines dropped.
    pub repairs: u32,
}

/// One run of the game, as the clean-run count sees it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunRow {
    /// The run.
    pub run_id: String,
    /// `clean`, `open` or `broken`.
    pub verdict: String,
    /// Why, in plain words.
    pub why: String,
}

/// The game's clean runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanRuns {
    /// The game.
    pub game: String,
    /// Consecutive clean runs, newest first.
    pub clean_runs: u32,
    /// Every run of the game with a model approval, newest first.
    pub runs: Vec<RunRow>,
}

/// What recon found, from `recon.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReconBrief {
    /// The title the EXE reports, when known.
    pub title: Value,
    /// Engine packs that applied.
    pub packs_applied: Value,
    /// Warnings recon raised.
    pub warnings: Value,
    /// The live verdict.
    pub live: Value,
}

/// One live session of the run, from `live/session-<n>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSessionRow {
    /// The session's number.
    pub session: u32,
    /// `trace`, `watch`, `harvest` or `attach`.
    pub kind: String,
    /// The consent basis (`ask`, `standing`, ...).
    pub consent_basis: String,
    /// Who said yes, when someone was asked.
    pub answered_by: Option<String>,
    /// From the launch to the end, milliseconds, once it ended.
    pub duration_ms: Option<u64>,
    /// Why it ended; `None` while it runs.
    pub end_reason: Option<String>,
    /// The game exited before the session's end was sent.
    pub crashed: bool,
}

/// A consent request still in the run folder: open, or expired without an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequestRow {
    /// The request.
    pub id: String,
    /// The game.
    pub game: String,
    /// The session's kind.
    pub kind: String,
    /// Why it is asked.
    pub basis: String,
    /// It lapsed.
    pub expired: bool,
}

/// One live harvest the run asked for (`harvest_registries`): what came of it, in counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestRow {
    /// `done`, `failed` or `refused`.
    pub outcome: String,
    /// The journal's note: the counts before and after, or why it failed or was refused.
    pub note: String,
}

/// The harvests of the run, from the journal: the tool's own `harvest` lines and the calls
/// the fence refused before the tool ran.
fn harvest_rows(entries: &[Entry]) -> Vec<HarvestRow> {
    use crate::harvest::{HARVEST_LINE, HARVEST_TOOL};
    entries
        .iter()
        .filter(|e| e.status != Status::Started)
        .filter(|e| {
            (e.stage == "live" && e.step == HARVEST_LINE)
                || (e.step == journal::TOOL_CALL_STEP
                    && e.tool.as_deref() == Some(HARVEST_TOOL)
                    && e.status == Status::Refused)
        })
        .map(|e| HarvestRow {
            outcome: e.status.as_str().to_owned(),
            note: e.note.clone().unwrap_or_default(),
        })
        .collect()
}

/// The run's live play: its sessions and any consent request left open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSection {
    /// Every session, in order.
    pub sessions: Vec<LiveSessionRow>,
    /// Every live harvest the run asked for, in order: a line each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub harvests: Vec<HarvestRow>,
    /// The consent request in the run folder, if one is there.
    pub consent_request: Option<ConsentRequestRow>,
    /// Why the records could not be read, when they could not.
    pub error: Option<String>,
}

/// The live section, when the run has a session record or a consent request.
fn live_section(dir: &RunDir, now_ms: u64, entries: &[Entry]) -> Option<LiveSection> {
    let (sessions, records_error) = match crate::live_session::read_records(dir) {
        Ok(records) => (
            records
                .into_iter()
                .map(|r| LiveSessionRow {
                    session: r.n,
                    kind: r.kind.as_str().to_owned(),
                    consent_basis: r.consent.basis.as_str().to_owned(),
                    answered_by: r.consent.by.clone(),
                    duration_ms: r
                        .ended_ms
                        .zip(r.started_ms)
                        .map(|(e, s)| e.saturating_sub(s)),
                    end_reason: r.end_reason.clone(),
                    crashed: r.crashed,
                })
                .collect(),
            None,
        ),
        Err(e) => (Vec::new(), Some(e)),
    };
    let (consent_request, request_error) = match crate::consent::unanswered(dir) {
        Ok(r) => (
            r.map(|r| ConsentRequestRow {
                expired: now_ms >= r.expires_ms,
                id: r.id,
                game: r.game,
                kind: r.kind.as_str().to_owned(),
                basis: r.basis.as_str().to_owned(),
            }),
            None,
        ),
        Err(e) => (None, Some(e)),
    };
    let error = match (records_error, request_error) {
        (None, None) => None,
        (a, b) => Some(a.into_iter().chain(b).collect::<Vec<_>>().join("; ")),
    };
    let harvests = harvest_rows(entries);
    (!sessions.is_empty() || !harvests.is_empty() || consent_request.is_some() || error.is_some())
        .then_some(LiveSection {
            sessions,
            harvests,
            consent_request,
            error,
        })
}

/// The whole run report. `report.json` is this value; `report.md` renders it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Always [`REPORT_SCHEMA`].
    pub schema: String,
    /// The run.
    pub run_id: String,
    /// `running`, `paused`, `stopped` or `finished`.
    pub status: String,
    /// The stage the run reached.
    pub stage: String,
    /// Why it paused, stopped or finished.
    pub reason: Option<String>,
    /// What happened, in short sentences: the top of `report.md`.
    pub what_happened: Vec<String>,
    /// What needs the owner, in short sentences: the top of `report.md`.
    pub needs_owner: Vec<String>,
    /// The mission in brief.
    pub mission: Option<MissionBrief>,
    /// Times.
    pub timings: Timings,
    /// The stages reached, in order.
    pub stages: Vec<StageRow>,
    /// Goals before and after the run.
    pub goals: GoalsSection,
    /// The model's approvals in the run, flagged first.
    pub approvals: Vec<ApprovalRow>,
    /// What the owner decides or checks.
    pub owner: OwnerSection,
    /// Spend.
    pub spend: Spend,
    /// Counts.
    pub counts: Counts,
    /// The game's clean runs, when the policy can be read.
    pub clean_runs: Option<CleanRuns>,
    /// Why the clean runs could not be read.
    pub clean_runs_error: Option<String>,
    /// Recon, when `recon.json` can be read.
    pub recon: Option<ReconBrief>,
    /// The deterministic first pass's goal counts, when it ran.
    pub first_pass: Option<Value>,
    /// Live sessions and consent requests, when the run had any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live: Option<LiveSection>,
    /// How well the run played, when a live session reached the game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play: Option<PlayScore>,
    /// Why the play could not be scored, when it could not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub play_error: Option<String>,
}

/// The name of a value as its JSON string (for enums with a serde name).
fn word<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => "unknown".to_owned(),
    }
}

fn is_open(goal: &Goal) -> bool {
    matches!(
        goal.status,
        GoalStatus::Pending | GoalStatus::Lead | GoalStatus::ObservedLive
    )
}

/// Counts of goals by state.
fn count_by_status<'a>(goals: impl Iterator<Item = &'a Goal>) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for goal in goals {
        *out.entry(goal.status.as_str().to_owned()).or_insert(0) += 1;
    }
    out
}

/// The journal lines that hold a goal: the owner's or the model's `hold_goal` call, and
/// a hold the harness made after a refusal. `cut` is a `hold_goal` call that started and
/// never ended: the run was cut after it may have run, and a resumed session does not
/// hold the goal again. It counts when its goal is held now (`held_now`).
fn is_hold(e: &Entry, cut: &BTreeSet<u64>, held_now: impl Fn(&str) -> bool) -> bool {
    let hold_call = e.step == journal::TOOL_CALL_STEP && e.tool.as_deref() == Some("hold_goal");
    let by_tool = hold_call && e.status == Status::Done;
    let by_cut_tool = hold_call
        && e.status == Status::Started
        && cut.contains(&e.seq)
        && e.goal.as_deref().is_some_and(held_now);
    let by_refusal = e.step == REFUSAL_HOLD_STEP && e.status == Status::Refused;
    by_tool || by_cut_tool || by_refusal
}

/// Adds `held` to what the run did to `goal`.
fn mark_held(changed: &mut BTreeMap<String, String>, goal: &str) {
    let by = changed.entry(goal.to_owned()).or_default();
    if !by.contains("held") {
        *by = if by.is_empty() {
            "held".to_owned()
        } else {
            format!("{by} and held")
        };
    }
}

fn status_word(status: Option<GoalStatus>) -> String {
    status.map_or(MISSING, GoalStatus::as_str).to_owned()
}

fn still_open(catalog: Option<&GoalCatalog>) -> Vec<String> {
    catalog.map_or_else(Vec::new, |c| {
        c.goals
            .iter()
            .filter(|g| is_open(g))
            .map(|g| g.id.clone())
            .collect()
    })
}

/// The goals section from the run's record of the start: every goal whose state differs
/// from it, and every goal `acted` names (what the run did, by goal).
fn recorded_goals(
    start: &GoalsAtStart,
    catalog: Option<&GoalCatalog>,
    acted: &BTreeMap<String, String>,
) -> GoalsSection {
    let then: BTreeMap<&str, GoalStatus> = start
        .goals
        .iter()
        .map(|g| (g.id.as_str(), g.status))
        .collect();
    let now: BTreeMap<&str, GoalStatus> = catalog
        .map(|c| c.goals.iter().map(|g| (g.id.as_str(), g.status)).collect())
        .unwrap_or_default();
    let ids: BTreeSet<&str> = then
        .keys()
        .chain(now.keys())
        .copied()
        .chain(acted.keys().map(String::as_str))
        .collect();
    let mut changed = Vec::new();
    for id in ids {
        let (was, is) = (then.get(id).copied(), now.get(id).copied());
        let by = match acted.get(id) {
            Some(by) => by.clone(),
            None if was == is => continue,
            None => match (was, is) {
                (None, _) => "added",
                (_, None) => "removed",
                (_, Some(GoalStatus::Held)) => "held",
                _ => "state changed",
            }
            .to_owned(),
        };
        changed.push(GoalChange {
            goal: id.to_owned(),
            at_start: Some(status_word(was)),
            now: status_word(is),
            by,
        });
    }
    let mut at_start = BTreeMap::new();
    for g in &start.goals {
        *at_start.entry(g.status.as_str().to_owned()).or_insert(0) += 1;
    }
    GoalsSection {
        total: catalog.map_or(0, |c| c.goals.len()),
        start_recorded: true,
        at_start,
        at_end: catalog.map_or_else(BTreeMap::new, |c| count_by_status(c.goals.iter())),
        changed,
        still_open: still_open(catalog),
    }
}

/// The goals section of a run created before the harness recorded the start: the start is
/// the end with each goal the run approved or held counted under [`OPEN_AT_START`].
fn inferred_goals(catalog: &GoalCatalog, acted: &BTreeMap<String, String>) -> GoalsSection {
    let at_end = count_by_status(catalog.goals.iter());
    let mut at_start = at_end.clone();
    let mut changed = Vec::new();
    for (goal_id, by) in acted {
        let now = status_word(catalog.get(goal_id).map(|g| g.status));
        if let Some(n) = at_start.get_mut(&now) {
            *n = n.saturating_sub(1);
        }
        *at_start.entry(OPEN_AT_START.to_owned()).or_insert(0) += 1;
        changed.push(GoalChange {
            goal: goal_id.clone(),
            at_start: None,
            now,
            by: by.clone(),
        });
    }
    at_start.retain(|_, n| *n > 0);
    GoalsSection {
        total: catalog.goals.len(),
        start_recorded: false,
        at_start,
        at_end,
        changed,
        still_open: still_open(Some(catalog)),
    }
}

/// The stage rows and the journal's step time, in the order the stages were first reached.
fn stage_rows(entries: &[Entry]) -> Vec<StageRow> {
    let mut rows: Vec<StageRow> = Vec::new();
    for e in entries.iter().filter(|e| e.stage != RUN_STAGE) {
        let idx = match rows.iter().position(|r| r.stage == e.stage) {
            Some(i) => i,
            None => {
                rows.push(StageRow {
                    stage: e.stage.clone(),
                    started: 0,
                    done: 0,
                    failed: 0,
                    refused: 0,
                    step_ms: 0,
                });
                rows.len() - 1
            }
        };
        let row = &mut rows[idx];
        match e.status {
            Status::Started => row.started += 1,
            Status::Done => row.done += 1,
            Status::Failed => row.failed += 1,
            Status::Refused => row.refused += 1,
        }
        row.step_ms += e.ms.unwrap_or(0);
    }
    rows
}

fn approval_row(s: &ModelApprovalState) -> ApprovalRow {
    let ma = s.approval();
    let flags: Vec<String> = ma.flags.iter().map(ToString::to_string).collect();
    ApprovalRow {
        goal_id: s.request.goal_id.clone(),
        request_id: s.request.id.clone(),
        tier: word(&ma.tier),
        judge_tier: word(&ma.judge_tier),
        decision: word(&ma.decision),
        standing: s.standing.as_str().to_owned(),
        decided_by: ma.decided_by.to_string(),
        waits_for_owner: ma.waits_for_owner,
        wait_reason: ma.wait_reason.clone(),
        semantic_road_checked: ma.semantic_road_checked,
        flagged: !flags.is_empty() || !ma.semantic_road_checked,
        flags,
        roads: ma
            .roads
            .iter()
            .map(|r| RoadRow {
                road: r.road.clone(),
                class: word(&r.class),
                attested_by: r.attested_by.as_ref().map(ToString::to_string),
                tool_checked: r.tool_checked,
            })
            .collect(),
        road_error_ppm: ma.road_error_ppm.clone(),
        beliefs: ma.beliefs.clone(),
        rivals_ruled_out: ma.rivals_ruled_out.clone(),
        reason: ma.reason.clone(),
        clean_runs: ma.clean_runs,
    }
}

fn run_end(status: RunStatus, reason: Option<&str>) -> String {
    let why = reason.unwrap_or("no reason recorded");
    match status {
        RunStatus::Running => "still running".to_owned(),
        RunStatus::Finished => "finished".to_owned(),
        RunStatus::Paused => format!("paused: {why}"),
        RunStatus::Stopped => format!("stopped: {why}"),
    }
}

/// Builds the report of run `dir`. `names` are user names to mask (see
/// [`crate::helper::user_names`]); paths are always masked.
///
/// # Errors
/// The run's state, journal or mission copy cannot be read, or the project's goals or
/// approvals cannot be read.
pub fn build(dir: &RunDir, names: &[String]) -> Result<Report, String> {
    let state = dir.read_state()?;
    let read = journal::read(&dir.journal_path())?;
    let summary = Summary::of(&read);
    let entries = read.entries;
    let mission =
        Mission::load(&dir.mission_path()).map_err(|e| format!("the run's mission copy: {e}"))?;
    let project = mission.game.project.clone();
    let run_id = dir.id().to_owned();

    // Goals: now, and what this run changed.
    let catalog: Option<GoalCatalog> = load_from_project(&project)?;
    let states = model_approval_states(&project)?;
    let mut approvals: Vec<ApprovalRow> = states
        .iter()
        .filter(|s| s.approval().run_id == run_id)
        .map(approval_row)
        .collect();
    approvals.sort_by(|a, b| {
        (!a.flagged, &a.goal_id, &a.request_id).cmp(&(!b.flagged, &b.goal_id, &b.request_id))
    });
    let mut changed: BTreeMap<String, String> = BTreeMap::new();
    for s in states.iter().filter(|s| s.approval().run_id == run_id) {
        if s.standing.stands() {
            changed.insert(s.request.goal_id.clone(), "model approval".to_owned());
        }
    }
    let start = read_goals_at_start(dir)?;
    // Carried in this run: approved now by a carry, and not yet approved when it started.
    for goal in catalog.iter().flat_map(|c| &c.goals) {
        let was = start
            .iter()
            .flat_map(|s| &s.goals)
            .any(|g| g.id == goal.id && g.status == GoalStatus::Approved);
        if start.is_some() && !was && goal.approval.as_ref().is_some_and(|a| a.carried.is_some()) {
            changed.insert(goal.id.clone(), "carried approval".to_owned());
        }
    }
    let mut held: Vec<HeldGoal> = Vec::new();
    let cut: BTreeSet<u64> = summary.open_steps().iter().map(|e| e.seq).collect();
    let held_now = |goal: &str| {
        catalog
            .as_ref()
            .and_then(|c| c.get(goal))
            .is_some_and(|g| g.status == GoalStatus::Held)
    };
    let reason_now = |goal: &str| {
        catalog
            .as_ref()
            .and_then(|c| c.get(goal))
            .and_then(|g| g.hold_reason.clone())
    };
    for e in entries.iter().filter(|e| is_hold(e, &cut, held_now)) {
        if let Some(goal) = e.goal.clone() {
            mark_held(&mut changed, &goal);
            if !held.iter().any(|h| h.goal == goal) {
                let reason = reason_now(&goal);
                held.push(HeldGoal { goal, reason });
            }
        }
    }
    if let (Some(start), Some(c)) = (&start, &catalog) {
        // A goal held now that was not held at the start was held in the run, whatever
        // held it: a tool's own check holds a goal with no `hold_goal` call
        // (`propose_candidate`'s conflict check, contradicting live evidence).
        let held_at_start: BTreeSet<&str> = start
            .goals
            .iter()
            .filter(|s| s.status == GoalStatus::Held)
            .map(|s| s.id.as_str())
            .collect();
        for g in c.goals.iter().filter(|g| g.status == GoalStatus::Held) {
            if !held_at_start.contains(g.id.as_str()) {
                mark_held(&mut changed, &g.id);
                if !held.iter().any(|h| h.goal == g.id) {
                    held.push(HeldGoal {
                        goal: g.id.clone(),
                        reason: g.hold_reason.clone(),
                    });
                }
            }
        }
    }
    let goals = match (&start, &catalog) {
        (Some(start), _) => recorded_goals(start, catalog.as_ref(), &changed),
        (None, Some(c)) => inferred_goals(c, &changed),
        (None, None) => GoalsSection {
            total: 0,
            start_recorded: false,
            at_start: BTreeMap::new(),
            at_end: BTreeMap::new(),
            changed: Vec::new(),
            still_open: Vec::new(),
        },
    };

    // The owner's list.
    let approvals_waiting: Vec<String> = approvals
        .iter()
        .filter(|a| a.standing == "waiting")
        .map(|a| a.goal_id.clone())
        .collect();
    let approvals_overturned: Vec<String> = approvals
        .iter()
        .filter(|a| a.standing == "overturned" || a.standing == "incomplete")
        .map(|a| a.goal_id.clone())
        .collect();
    let refusals: Vec<Refusal> = entries
        .iter()
        .filter(|e| e.status == Status::Refused)
        .map(|e| Refusal {
            seq: e.seq,
            stage: e.stage.clone(),
            step: e.step.clone(),
            tool: e.tool.clone(),
            goal: e.goal.clone(),
            note: e.note.clone(),
        })
        .collect();
    let reason = state.reason.clone();
    let owner = OwnerSection {
        run_end: run_end(state.status, reason.as_deref()),
        approvals_waiting,
        approvals_overturned,
        held_goals: held.clone(),
        refusals: refusals.clone(),
    };

    // Spend and counts.
    let spend = Spend {
        total_usd: summary.cost_usd(),
        cap_usd: (mission.settings.model_usd > 0.0).then_some(mission.settings.model_usd),
        lines: entries
            .iter()
            .filter_map(|e| {
                e.cost_usd.map(|c| SpendLine {
                    seq: e.seq,
                    step: e.step.clone(),
                    tool: e.tool.clone(),
                    goal: e.goal.clone(),
                    status: e.status.as_str().to_owned(),
                    cost_usd: c,
                })
            })
            .collect(),
    };
    let tool_calls = entries
        .iter()
        .filter(|e| e.step == journal::TOOL_CALL_STEP && e.status == Status::Started)
        .count();
    let refused_calls = entries
        .iter()
        .filter(|e| e.step == journal::TOOL_CALL_STEP && e.status == Status::Refused)
        .count();
    let counts = Counts {
        tool_calls: tool_calls as u64,
        refused_calls: refused_calls as u64,
        misses: summary.failed,
        consecutive_misses: summary.consecutive_misses,
        crashes: summary.crashes,
        hazards: summary.hazards.clone(),
        resumes: summary.resumes,
        repairs: summary.repairs,
    };

    // Clean runs, recon and the first pass.
    let (clean_runs, clean_runs_error) = match read_run_policy(dir) {
        Ok(policy) => match trust::clean_runs(&policy.trust_ledger, &policy.game) {
            Ok(game) => (
                Some(CleanRuns {
                    game: game.game,
                    clean_runs: game.clean_runs,
                    runs: game
                        .runs
                        .iter()
                        .map(|r| RunRow {
                            run_id: r.run_id.clone(),
                            verdict: word(&r.verdict),
                            why: r.why.clone(),
                        })
                        .collect(),
                }),
                None,
            ),
            Err(e) => (None, Some(e)),
        },
        Err(e) => (None, Some(format!("the run policy: {e}"))),
    };
    let recon = read_recon(&dir.recon_path()).ok().map(|r| ReconBrief {
        title: json!(r.title),
        packs_applied: json!(r.hazards.packs_applied),
        warnings: json!(r.warnings),
        live: json!(r.live),
    });
    let first_pass = std::fs::read(dir.path().join(FIRST_PASS_FILE))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|v| v.get("counts").cloned());
    let live = live_section(dir, crate::now_ms(), &entries);
    let (play, play_error) = match play::score_run(dir) {
        Ok(play) => (play, None),
        Err(e) => (None, Some(e)),
    };

    // The top of the Markdown: what happened and what needs the owner.
    let mut what_happened = vec![format!(
        "Run {run_id} {}, at stage {}.",
        run_end(state.status, reason.as_deref()),
        state.stage
    )];
    if !approvals.is_empty() {
        let flagged = approvals.iter().filter(|a| a.flagged).count();
        what_happened.push(format!(
            "The model made {} approval(s): {} waiting for the owner, {} flagged.",
            approvals.len(),
            approvals_waiting_count(&approvals),
            flagged
        ));
    }
    what_happened.push(format!(
        "{} goal(s) changed in this run; {} still open.",
        goals.changed.len(),
        goals.still_open.len()
    ));
    what_happened.push(format!(
        "Spend ${:.2}{}.",
        spend.total_usd,
        spend
            .cap_usd
            .map_or_else(String::new, |c| format!(" of a ${c:.2} cap"))
    ));
    let mut needs_owner = Vec::new();
    if let Some(live) = &live {
        if !live.sessions.is_empty() {
            let crashed = live.sessions.iter().filter(|s| s.crashed).count();
            what_happened.push(format!(
                "{} live session(s) ran; {crashed} crashed.",
                live.sessions.len()
            ));
        }
        for h in &live.harvests {
            what_happened.push(format!("Live harvest {}: {}", h.outcome, h.note));
        }
        if let Some(r) = &live.consent_request {
            needs_owner.push(if r.expired {
                format!(
                    "Consent request {} to start {} expired unanswered.",
                    r.id, r.game
                )
            } else {
                format!(
                    "Consent request {0} waits for your answer: sledgehammer-autopilot consent --request {0} --yes or --no.",
                    r.id
                )
            });
        }
    }
    for a in approvals.iter().filter(|a| a.flagged) {
        needs_owner.push(format!(
            "Check {}: {} ({}).",
            a.goal_id,
            if a.flags.is_empty() {
                "no tool-checked semantic road".to_owned()
            } else {
                a.flags.join(", ")
            },
            a.standing
        ));
    }
    for goal in &owner.approvals_waiting {
        needs_owner.push(format!(
            "Confirm or reject the model's approval of {goal} in the owner's batch."
        ));
    }
    for goal in &owner.approvals_overturned {
        needs_owner.push(format!(
            "{goal}: the model's approval was overturned or is incomplete."
        ));
    }
    for h in &held {
        needs_owner.push(format!(
            "Decide on {}: held.{}",
            h.goal,
            h.reason.as_ref().map_or_else(String::new, |r| format!(
                " Reason: {}",
                r.trim_end_matches('.')
            ) + "."),
        ));
    }
    if state.status == RunStatus::Stopped {
        needs_owner.push("The run stopped: start a new run when the cause is fixed.".to_owned());
    }
    if state.status == RunStatus::Paused {
        needs_owner.push("The run is paused: resume it with run.".to_owned());
    }

    let timings = Timings {
        created_ms: state.created_ms,
        updated_ms: state.updated_ms,
        finished_ms: state.finished_ms,
        duration_ms: state
            .finished_ms
            .map(|f| f.saturating_sub(state.created_ms)),
        step_ms: entries.iter().filter_map(|e| e.ms).sum(),
    };
    let report = Report {
        schema: REPORT_SCHEMA.to_owned(),
        run_id,
        status: state.status.as_str().to_owned(),
        stage: state.stage.clone(),
        reason,
        what_happened,
        needs_owner,
        mission: Some(MissionBrief {
            exe_name: mission.exe_name(),
            backend: mission.model.backend.as_str().to_owned(),
            lead: mission.model.lead.clone(),
            consent: mission.live.consent.as_str().to_owned(),
            cap_usd: (mission.settings.model_usd > 0.0).then_some(mission.settings.model_usd),
            redact: mission.settings.redact,
        }),
        timings,
        stages: stage_rows(&entries),
        goals,
        approvals,
        owner,
        spend,
        counts,
        clean_runs,
        clean_runs_error,
        recon,
        first_pass,
        live,
        play,
        play_error,
    };
    mask(report, names)
}

fn approvals_waiting_count(approvals: &[ApprovalRow]) -> usize {
    approvals.iter().filter(|a| a.standing == "waiting").count()
}

/// Every string of `report` through the redaction: paths always, `names` too.
fn mask(report: Report, names: &[String]) -> Result<Report, String> {
    let value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
    serde_json::from_value(redact_value(&value, names)).map_err(|e| e.to_string())
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

fn table(out: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    out.push_str(&format!("| {} |\n", headers.join(" | ")));
    out.push_str(&format!(
        "| {} |\n",
        headers
            .iter()
            .map(|_| "---")
            .collect::<Vec<_>>()
            .join(" | ")
    ));
    for row in rows {
        let cells: Vec<String> = row.iter().map(|c| cell(c)).collect();
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
    }
    out.push('\n');
}

fn counts_text(map: &BTreeMap<String, usize>) -> String {
    if map.is_empty() {
        return "none".to_owned();
    }
    map.iter()
        .map(|(k, v)| format!("{k} {v}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Renders `report` as Markdown for a person.
#[must_use]
pub fn to_markdown(report: &Report) -> String {
    let mut out = format!("# Autopilot run {}\n\n", report.run_id);
    out.push_str(&format!(
        "**Status:** {} (stage {})\n\n",
        report.status, report.stage
    ));
    out.push_str("## What happened\n\n");
    for line in &report.what_happened {
        out.push_str(&format!("- {line}\n"));
    }
    out.push_str("\n## What needs the owner\n\n");
    if report.needs_owner.is_empty() {
        out.push_str("- Nothing.\n");
    }
    for line in &report.needs_owner {
        out.push_str(&format!("- {line}\n"));
    }
    out.push_str("\n## Spend\n\n");
    out.push_str(&format!("- Total: ${:.4}\n", report.spend.total_usd));
    out.push_str(&format!(
        "- Cap: {}\n\n",
        report
            .spend
            .cap_usd
            .map_or_else(|| "none set".to_owned(), |c| format!("${c:.2}"))
    ));
    if !report.spend.lines.is_empty() {
        let rows: Vec<Vec<String>> = report
            .spend
            .lines
            .iter()
            .map(|l| {
                vec![
                    l.seq.to_string(),
                    l.step.clone(),
                    l.tool.clone().unwrap_or_default(),
                    l.status.clone(),
                    format!("${:.4}", l.cost_usd),
                ]
            })
            .collect();
        table(&mut out, &["Line", "Step", "Tool", "Status", "Cost"], &rows);
    }

    out.push_str("## Goals\n\n");
    out.push_str(&format!(
        "- Catalogue: {} goals\n- At start: {}{}\n- At end: {}\n- Still open: {}\n\n",
        report.goals.total,
        counts_text(&report.goals.at_start),
        if report.goals.start_recorded {
            ""
        } else {
            " (inferred: the run has no record of its start)"
        },
        counts_text(&report.goals.at_end),
        if report.goals.still_open.is_empty() {
            "none".to_owned()
        } else {
            report.goals.still_open.join(", ")
        }
    ));
    if !report.goals.changed.is_empty() {
        let rows: Vec<Vec<String>> = report
            .goals
            .changed
            .iter()
            .map(|c| {
                vec![
                    c.goal.clone(),
                    c.at_start.clone().unwrap_or_else(|| "unknown".to_owned()),
                    c.by.clone(),
                    c.now.clone(),
                ]
            })
            .collect();
        table(
            &mut out,
            &["Goal", "State at start", "Done by the run", "State now"],
            &rows,
        );
    }

    out.push_str("## Model approvals\n\n");
    if report.approvals.is_empty() {
        out.push_str("The model approved nothing in this run.\n\n");
    } else {
        let rows: Vec<Vec<String>> = report
            .approvals
            .iter()
            .map(|a| {
                let roads = if a.roads.is_empty() {
                    "none".to_owned()
                } else {
                    a.roads
                        .iter()
                        .map(|r| {
                            format!(
                                "{} ({}, {})",
                                r.road,
                                r.class,
                                if r.tool_checked {
                                    "tool-checked"
                                } else {
                                    "asserted"
                                }
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                let flags = if a.flags.is_empty() {
                    if a.flagged {
                        "no tool-checked semantic road".to_owned()
                    } else {
                        "none".to_owned()
                    }
                } else {
                    a.flags.join(", ")
                };
                vec![
                    a.goal_id.clone(),
                    if a.flagged {
                        "FLAGGED".to_owned()
                    } else {
                        "ok".to_owned()
                    },
                    a.tier.clone(),
                    a.standing.clone(),
                    a.judge_tier.clone(),
                    roads,
                    flags,
                    a.reason.clone(),
                ]
            })
            .collect();
        table(
            &mut out,
            &[
                "Goal", "Flag", "Tier", "Standing", "Judge", "Roads", "Flags", "Reason",
            ],
            &rows,
        );
        for a in &report.approvals {
            out.push_str(&format!("### {}\n\n", a.goal_id));
            out.push_str(&format!("- Request: {}\n", a.request_id));
            out.push_str(&format!("- Decided by: {}\n", a.decided_by));
            out.push_str(&format!(
                "- Waits for the owner: {}{}\n",
                if a.waits_for_owner { "yes" } else { "no" },
                a.wait_reason
                    .as_ref()
                    .map_or_else(String::new, |w| format!(" ({w})"))
            ));
            out.push_str(&format!("- Clean runs when approved: {}\n", a.clean_runs));
            if !a.beliefs.is_empty() {
                out.push_str("- Believes:\n");
                for b in &a.beliefs {
                    out.push_str(&format!("  - {b}\n"));
                }
            }
            if !a.rivals_ruled_out.is_empty() {
                out.push_str("- Rivals ruled out:\n");
                for r in &a.rivals_ruled_out {
                    out.push_str(&format!("  - {r}\n"));
                }
            }
            if !a.roads.is_empty() {
                out.push_str("- Roads:\n");
                for r in &a.roads {
                    out.push_str(&format!(
                        "  - {} ({}, attested by {})\n",
                        r.road,
                        r.class,
                        r.attested_by.as_deref().unwrap_or("nobody recorded")
                    ));
                }
            }
            if !a.road_error_ppm.is_empty() {
                let rates: Vec<String> = a
                    .road_error_ppm
                    .iter()
                    .map(|(k, v)| format!("{k} {v} ppm"))
                    .collect();
                out.push_str(&format!("- Measured error: {}\n", rates.join(", ")));
            }
            out.push('\n');
        }
    }

    out.push_str("## Owner's list\n\n");
    out.push_str(&format!("- Run end: {}\n", report.owner.run_end));
    if !report.owner.approvals_waiting.is_empty() {
        out.push_str(&format!(
            "- Waiting for the owner's batch: {}\n",
            report.owner.approvals_waiting.join(", ")
        ));
    }
    if !report.owner.approvals_overturned.is_empty() {
        out.push_str(&format!(
            "- Overturned or incomplete: {}\n",
            report.owner.approvals_overturned.join(", ")
        ));
    }
    out.push('\n');
    if !report.owner.held_goals.is_empty() {
        let rows: Vec<Vec<String>> = report
            .owner
            .held_goals
            .iter()
            .map(|h| vec![h.goal.clone(), h.reason.clone().unwrap_or_default()])
            .collect();
        table(&mut out, &["Held goal", "Reason"], &rows);
    }
    if !report.owner.refusals.is_empty() {
        let rows: Vec<Vec<String>> = report
            .owner
            .refusals
            .iter()
            .map(|r| {
                vec![
                    r.seq.to_string(),
                    r.step.clone(),
                    r.tool.clone().unwrap_or_default(),
                    r.goal.clone().unwrap_or_default(),
                    r.note.clone().unwrap_or_default(),
                ]
            })
            .collect();
        table(&mut out, &["Line", "Step", "Tool", "Goal", "Note"], &rows);
    }

    out.push_str("## Counts\n\n");
    let c = &report.counts;
    out.push_str(&format!(
        "- Tool calls: {} ({} refused)\n- Failed steps: {} ({} in a row at the end)\n- Game crashes: {}\n- Resumes: {}\n",
        c.tool_calls, c.refused_calls, c.misses, c.consecutive_misses, c.crashes, c.resumes
    ));
    if !c.hazards.is_empty() {
        out.push_str(&format!("- Hazards: {}\n", c.hazards.join("; ")));
    }
    out.push('\n');

    out.push_str("## Clean runs\n\n");
    match (&report.clean_runs, &report.clean_runs_error) {
        (Some(game), _) => {
            out.push_str(&format!(
                "- {}: {} clean run(s) in a row\n\n",
                game.game, game.clean_runs
            ));
            if !game.runs.is_empty() {
                let rows: Vec<Vec<String>> = game
                    .runs
                    .iter()
                    .map(|r| vec![r.run_id.clone(), r.verdict.clone(), r.why.clone()])
                    .collect();
                table(&mut out, &["Run", "Verdict", "Why"], &rows);
            }
        }
        (None, Some(e)) => out.push_str(&format!("- Not readable: {e}\n\n")),
        (None, None) => out.push_str("- Not available.\n\n"),
    }

    if let Some(live) = &report.live {
        out.push_str("## Live sessions\n\n");
        if live.sessions.is_empty() {
            out.push_str("No live session started.\n\n");
        } else {
            let rows: Vec<Vec<String>> = live
                .sessions
                .iter()
                .map(|s| {
                    vec![
                        s.session.to_string(),
                        s.kind.clone(),
                        match &s.answered_by {
                            Some(by) => format!("{} (yes: {by})", s.consent_basis),
                            None => s.consent_basis.clone(),
                        },
                        s.duration_ms
                            .map_or_else(|| "-".to_owned(), |ms| format!("{} min", ms / 60_000)),
                        s.end_reason.clone().unwrap_or_else(|| "running".to_owned()),
                        if s.crashed { "yes" } else { "no" }.to_owned(),
                    ]
                })
                .collect();
            table(
                &mut out,
                &["Session", "Kind", "Consent", "Duration", "End", "Crash"],
                &rows,
            );
        }
        for h in &live.harvests {
            out.push_str(&format!("- Harvest {}: {}\n", h.outcome, h.note));
        }
        if !live.harvests.is_empty() {
            out.push('\n');
        }
        if let Some(r) = &live.consent_request {
            out.push_str(&format!(
                "- Consent request {} ({} {}, basis: {}): {}\n\n",
                r.id,
                r.kind,
                r.game,
                r.basis,
                if r.expired { "expired" } else { "open" }
            ));
        }
        if let Some(e) = &live.error {
            out.push_str(&format!("- The live records cannot be read: {e}\n\n"));
        }
    }
    if let Some(play) = &report.play {
        out.push_str("## Play score\n\n");
        out.push_str(&play::table(std::slice::from_ref(play)));
        out.push('\n');
    }
    if let Some(e) = &report.play_error {
        out.push_str(&format!(
            "## Play score\n\n- The play cannot be scored: {e}\n\n"
        ));
    }
    if let Some(recon) = &report.recon {
        out.push_str("## Recon\n\n");
        if let Some(title) = recon.title.as_str() {
            out.push_str(&format!("- Title: {title}\n"));
        }
        let allowed = recon.live.get("allowed").and_then(Value::as_bool);
        out.push_str(&format!(
            "- Live play allowed: {}\n",
            match allowed {
                Some(true) => "yes",
                Some(false) => "no",
                None => "unknown",
            }
        ));
        if let Some(refusals) = recon.live.get("refusals").and_then(Value::as_array) {
            for r in refusals {
                let reason = r
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("(no reason)");
                out.push_str(&format!("- Live refused: {reason}\n"));
            }
        }
        if let Some(warnings) = recon.warnings.as_array() {
            for w in warnings {
                out.push_str(&format!(
                    "- Warning: {}\n",
                    w.as_str().unwrap_or("(not text)")
                ));
            }
        }
        out.push('\n');
    }
    if let Some(counts) = &report.first_pass {
        out.push_str("## First pass\n\n");
        let by_status: BTreeMap<String, usize> = counts
            .get("by_status")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        out.push_str(&format!(
            "- Goals at its end: {}\n\n",
            counts_text(&by_status)
        ));
    }
    out.push_str("## Stages\n\n");
    let rows: Vec<Vec<String>> = report
        .stages
        .iter()
        .map(|s| {
            vec![
                s.stage.clone(),
                s.started.to_string(),
                s.done.to_string(),
                s.failed.to_string(),
                s.refused.to_string(),
            ]
        })
        .collect();
    table(
        &mut out,
        &["Stage", "Started", "Done", "Failed", "Refused"],
        &rows,
    );
    out.push_str("The timings and step durations are in report.json.\n");
    out
}

/// Builds the report of `dir` and writes `report.json` and `report.md` into the run
/// folder. Returns the report.
///
/// # Errors
/// [`build`] fails, or a file cannot be written.
pub fn write(dir: &RunDir, names: &[String]) -> Result<Report, String> {
    let report = build(dir, names)?;
    let mut json_text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    json_text.push('\n');
    write_atomic(&dir.path().join(REPORT_JSON), json_text.as_bytes())?;
    write_atomic(&dir.path().join(REPORT_MD), to_markdown(&report).as_bytes())?;
    Ok(report)
}
