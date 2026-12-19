//! The trust ledger (`sledgehammer.autopilot-trust/1`): the record from which a game's
//! consecutive clean runs are counted.
//!
//! Contract-tier approvals wait for the owner's batch until the game has the policy's
//! `contract_after_clean_runs` clean runs. The count is never a stored number that could
//! drift: it is derived each time from records.
//!
//! * The ledger, `<project>/autopilot/trust.jsonl` unless the mission's `[game]
//!   trust_ledger` names a shared file, gets one `approval` line for every model approval
//!   (written before the approval itself) and one `revert` line for every owner revert.
//! * Whether each approval stands comes from the project's approvals files
//!   ([`model_approval_states`]); whether its run finished comes from the run's
//!   `state.json`.
//!
//! A run is **clean** when it finished and every model approval in it was confirmed in the
//! owner's batch or shipped and stands. It is **broken** when the owner held, rejected or
//! reverted one of its approvals, sent one back for a live check, or its records are
//! incomplete or unreadable. It is **open** while it runs, when it stopped before finishing,
//! and while one of its approvals waits for the owner. Runs without a model approval leave
//! no line and do not count.
//!
//! The count walks the game's runs from the newest end backwards: open runs are skipped, a
//! broken run ends the count, and each clean run adds one. The owner's revert resets the
//! count to zero, and so does every other decision of the owner that takes back a model
//! approval of the game (a hold, a rejection or a live check, from the queue, Desktop's goal
//! view or `goals hold`), at the time of that decision: runs created at or before the
//! newest one no longer count. A hold that left no decision (the model's own, or one
//! written by hand) breaks its run where it stands.
//!
//! The game is the mission's framework profile (`profile:<id>`), else the project
//! (`project:<digest of its folder>`). A patch-day project of the same game names the same
//! profile and the same ledger file to share the count.
//!
//! The ledger also keeps the owner's **supervised runs** (`supervised` lines, written by
//! `sledgehammer-autopilot supervised --pass|--fail`): a run in which the owner watched at
//! least one live session they said yes to. Standing consent launches without asking only
//! once the game's newest supervised run passed ([`supervised_pass`]); a later failed one
//! takes that back. They are keyed by game like the rest, count no clean run, and the
//! owner's revert leaves them alone.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_discover::approvals::{ApprovalDecision, ApprovalRequest};
use sledgehammer_discover::attest::{Attestation, AttestationForm};
use sledgehammer_discover::model_approval::{
    model_approval_states, ModelApprovalStanding, ModelApprovalState,
};
use sledgehammer_discover::policy::ApprovalTier;

use crate::policy::path_digest;
use crate::rundir::{RunDir, RunStatus};

/// Schema identifier of a trust ledger line.
pub const TRUST_SCHEMA: &str = "sledgehammer.autopilot-trust/1";
/// File name of the default trust ledger, in `<project>/autopilot/`.
pub const TRUST_FILE: &str = "trust.jsonl";
/// Largest ledger read.
const MAX_LEDGER_BYTES: u64 = 16 * 1024 * 1024;
/// Longest ledger line.
const MAX_LINE_BYTES: usize = 16 * 1024;

/// The default trust ledger of a project.
#[must_use]
pub fn default_ledger(project: &Path) -> PathBuf {
    project.join("autopilot").join(TRUST_FILE)
}

/// The game whose clean runs a run counts toward: `profile:<id>` for a framework profile,
/// else `project:<16 hex digits>` naming the project folder (its path stays out of records).
#[must_use]
pub fn game_key(profile: Option<&str>, project: &Path) -> String {
    match profile {
        Some(id) => format!("profile:{id}"),
        None => format!("project:{}", path_digest(project)),
    }
}

/// What a ledger line records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustEventKind {
    /// The model approved a goal in a run.
    Approval,
    /// The owner reverted a model approval.
    Revert,
    /// The owner's verdict on a supervised run with live play.
    Supervised,
}

/// The owner's verdict on a supervised run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisedVerdict {
    /// The live play went as it should.
    Pass,
    /// It did not.
    Fail,
}

/// One line of the trust ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustEvent {
    /// Always [`TRUST_SCHEMA`].
    pub schema: String,
    /// What it records.
    pub event: TrustEventKind,
    /// When, in UTC epoch milliseconds.
    pub at_ms: u64,
    /// The game ([`game_key`]).
    pub game: String,
    /// The project whose approvals files hold the approval (the run's project, for a
    /// supervised line).
    pub project: PathBuf,
    /// The goal (empty on a supervised line).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub goal_id: String,
    /// The build the model approved (empty on a supervised line).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub build: String,
    /// The model approval's request in `<project>/approvals/requests.jsonl` (empty on a
    /// supervised line).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub request_id: String,
    /// The run that approved (approval lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// The approval's tier (approval lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<ApprovalTier>,
    /// Whether the approval waits for the owner (approval lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waits_for_owner: Option<bool>,
    /// `model:<id>` for an approval, `person:<label>` for a revert or a supervised run.
    pub by: Attestation,
    /// The owner's reason (revert lines), or note (supervised lines, optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The owner's verdict (supervised lines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<SupervisedVerdict>,
}

impl TrustEvent {
    /// The approval line for a model approval's request, about to be written to `project`.
    ///
    /// # Errors
    /// The request carries no model approval.
    pub fn approval(project: &Path, request: &ApprovalRequest) -> Result<Self, String> {
        let a = request
            .model_approval
            .as_ref()
            .ok_or_else(|| format!("request '{}' is not a model approval", request.id))?;
        Ok(Self {
            schema: TRUST_SCHEMA.to_owned(),
            event: TrustEventKind::Approval,
            at_ms: crate::now_ms(),
            game: a.game.clone(),
            project: project.to_path_buf(),
            goal_id: request.goal_id.clone(),
            build: request.build.clone(),
            request_id: request.id.clone(),
            run_id: Some(a.run_id.clone()),
            tier: Some(a.tier),
            waits_for_owner: Some(a.waits_for_owner),
            by: a.decided_by.clone(),
            reason: None,
            verdict: None,
        })
    }

    /// The revert line for the owner's revert of a model approval.
    #[must_use]
    pub fn revert(
        project: &Path,
        state: &ModelApprovalState,
        by: &Attestation,
        reason: &str,
    ) -> Self {
        Self {
            schema: TRUST_SCHEMA.to_owned(),
            event: TrustEventKind::Revert,
            at_ms: crate::now_ms(),
            game: state.approval().game.clone(),
            project: project.to_path_buf(),
            goal_id: state.request.goal_id.clone(),
            build: state.request.build.clone(),
            request_id: state.request.id.clone(),
            run_id: None,
            tier: None,
            waits_for_owner: None,
            by: by.clone(),
            reason: Some(reason.to_owned()),
            verdict: None,
        }
    }

    /// The owner's verdict on supervised run `run_id` of `game`.
    #[must_use]
    pub fn supervised(
        game: &str,
        project: &Path,
        run_id: &str,
        verdict: SupervisedVerdict,
        by: &Attestation,
        note: Option<&str>,
    ) -> Self {
        Self {
            schema: TRUST_SCHEMA.to_owned(),
            event: TrustEventKind::Supervised,
            at_ms: crate::now_ms(),
            game: game.to_owned(),
            project: project.to_path_buf(),
            goal_id: String::new(),
            build: String::new(),
            request_id: String::new(),
            run_id: Some(run_id.to_owned()),
            tier: None,
            waits_for_owner: None,
            by: by.clone(),
            reason: note.map(str::to_owned),
            verdict: Some(verdict),
        }
    }

    fn check(&self) -> Result<(), String> {
        if self.schema != TRUST_SCHEMA {
            return Err(format!("schema must be {TRUST_SCHEMA:?}"));
        }
        if self.event == TrustEventKind::Supervised {
            let ok = !self.game.trim().is_empty()
                && self.goal_id.is_empty()
                && self.build.is_empty()
                && self.request_id.is_empty()
                && self.run_id.as_deref().is_some_and(|r| !r.is_empty())
                && self.tier.is_none()
                && self.waits_for_owner.is_none()
                && self.verdict.is_some()
                && self.by.form() == AttestationForm::Person;
            return if ok {
                Ok(())
            } else {
                Err("a supervised line has a game, a run_id and a verdict, by person:<label>, and no goal".into())
            };
        }
        if self.verdict.is_some() {
            return Err("only a supervised line has a verdict".into());
        }
        if self.game.trim().is_empty() || self.goal_id.is_empty() || self.request_id.is_empty() {
            return Err("game, goal_id and request_id are required".into());
        }
        let approval_fields =
            self.run_id.is_some() && self.tier.is_some() && self.waits_for_owner.is_some();
        match self.event {
            TrustEventKind::Approval
                if approval_fields
                    && self.reason.is_none()
                    && self.by.form() == AttestationForm::Model => {}
            TrustEventKind::Revert
                if self.run_id.is_none()
                    && self.tier.is_none()
                    && self.waits_for_owner.is_none()
                    && self.reason.is_some()
                    && self.by.form() == AttestationForm::Person => {}
            TrustEventKind::Approval => {
                return Err(
                    "an approval line has run_id, tier and waits_for_owner, by model:<id>".into(),
                )
            }
            TrustEventKind::Revert => {
                return Err("a revert line has a reason, by person:<label>".into())
            }
            TrustEventKind::Supervised => {}
        }
        Ok(())
    }
}

/// Appends one line to the ledger under an exclusive lock (`<ledger>.lock`), creating the
/// file and its folder when needed, and syncs it. A torn last line (a process stopped while
/// writing it) is dropped first.
///
/// # Errors
/// An invalid event, a ledger that is not a plain file, or an I/O error.
pub fn append(ledger: &Path, event: &TrustEvent) -> Result<(), String> {
    event.check()?;
    let mut line = serde_json::to_vec(event).map_err(|e| e.to_string())?;
    if line.len() >= MAX_LINE_BYTES {
        return Err("trust ledger line is too long".into());
    }
    line.push(b'\n');
    let io = |e: std::io::Error| format!("{}: {e}", ledger.display());
    if let Some(dir) = ledger.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    if std::fs::symlink_metadata(ledger).is_ok_and(|m| !m.is_file()) {
        return Err(format!("{} is not a plain file", ledger.display()));
    }
    let lock_path = lock_path(ledger);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("{}: {e}", lock_path.display()))?;
    fs4::FileExt::lock(&lock).map_err(|e| format!("{}: {e}", lock_path.display()))?;
    let _unlock = Unlock(&lock);

    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(ledger)
        .map_err(io)?;
    let len = file.metadata().map_err(io)?.len();
    if len.saturating_add(line.len() as u64) > MAX_LEDGER_BYTES {
        return Err(format!(
            "{} would grow past {} MiB",
            ledger.display(),
            MAX_LEDGER_BYTES >> 20
        ));
    }
    let mut raw = Vec::new();
    file.read_to_end(&mut raw).map_err(io)?;
    let complete = raw.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
    if complete < raw.len() {
        file.set_len(complete as u64).map_err(io)?;
    }
    file.seek(SeekFrom::End(0)).map_err(io)?;
    file.write_all(&line).map_err(io)?;
    file.sync_data().map_err(io)?;
    Ok(())
}

struct Unlock<'a>(&'a File);

impl Drop for Unlock<'_> {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(self.0);
    }
}

fn lock_path(ledger: &Path) -> PathBuf {
    let mut name = ledger
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".lock");
    ledger.with_file_name(name)
}

/// Reads every complete line of the ledger; a missing ledger has none. A torn last line is
/// left out.
///
/// # Errors
/// The ledger is too large, not a plain file, or a complete line is invalid.
pub fn read(ledger: &Path) -> Result<Vec<TrustEvent>, String> {
    let meta = match std::fs::symlink_metadata(ledger) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", ledger.display())),
        Ok(m) => m,
    };
    if !meta.is_file() {
        return Err(format!("{} is not a plain file", ledger.display()));
    }
    if meta.len() > MAX_LEDGER_BYTES {
        return Err(format!(
            "{} is larger than {} MiB",
            ledger.display(),
            MAX_LEDGER_BYTES >> 20
        ));
    }
    let raw = std::fs::read(ledger).map_err(|e| format!("{}: {e}", ledger.display()))?;
    let complete = raw.iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
    let mut out = Vec::new();
    for (i, line) in raw[..complete].split(|&b| b == b'\n').enumerate() {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let bad = |e: String| format!("{} line {}: {e}", ledger.display(), i + 1);
        if line.len() >= MAX_LINE_BYTES {
            return Err(bad("too long".into()));
        }
        let event: TrustEvent = serde_json::from_slice(line).map_err(|e| bad(e.to_string()))?;
        event.check().map_err(bad)?;
        out.push(event);
    }
    Ok(out)
}

/// How a run counts toward its game's clean runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunVerdict {
    /// Finished, and every model approval in it stands.
    Clean,
    /// Still running, stopped before finishing, or waiting for the owner's batch.
    Open,
    /// An approval was overturned, or the run's records are incomplete or unreadable.
    Broken,
}

/// One run of the game, as the count sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunTrust {
    /// The run's project.
    pub project: PathBuf,
    /// The run.
    pub run_id: String,
    /// How it counts.
    pub verdict: RunVerdict,
    /// Why, in plain words.
    pub why: String,
    /// Model approvals in the run.
    pub approvals: usize,
    /// When it was created (its first approval, when its state cannot be read).
    pub created_ms: u64,
    /// When it ended or last changed (its last approval, when its state cannot be read).
    pub ended_ms: u64,
}

/// A game's clean runs, derived from the ledger and the records it points at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameTrust {
    /// The game.
    pub game: String,
    /// Consecutive clean runs, newest first.
    pub clean_runs: u32,
    /// When the owner last reverted a model approval of this game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_revert_ms: Option<u64>,
    /// When the count last reset: the newest of the owner's reverts and the owner's other
    /// decisions that took back a model approval of this game (a hold, a rejection or a
    /// live check). Runs created at or before it do not count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_ms: Option<u64>,
    /// Every run of the game with a model approval, newest end first.
    pub runs: Vec<RunTrust>,
}

/// Derives `game`'s consecutive clean runs from the ledger.
///
/// # Errors
/// The ledger cannot be read or holds an invalid line.
pub fn clean_runs(ledger: &Path, game: &str) -> Result<GameTrust, String> {
    let events = read(ledger)?;
    let mut last_revert_ms: Option<u64> = None;
    let mut by_run: BTreeMap<(PathBuf, String), Vec<&TrustEvent>> = BTreeMap::new();
    for event in events.iter().filter(|e| e.game == game) {
        match event.event {
            TrustEventKind::Revert => {
                last_revert_ms = Some(last_revert_ms.map_or(event.at_ms, |t| t.max(event.at_ms)));
            }
            TrustEventKind::Approval => by_run
                .entry((
                    event.project.clone(),
                    event.run_id.clone().unwrap_or_default(),
                ))
                .or_default()
                .push(event),
            // The owner's supervised runs count no clean run.
            TrustEventKind::Supervised => {}
        }
    }

    let mut projects: BTreeMap<PathBuf, Result<BTreeMap<String, ModelApprovalState>, String>> =
        BTreeMap::new();
    let mut reset_ms = last_revert_ms;
    let mut runs: Vec<RunTrust> = by_run
        .into_iter()
        .map(|((project, run_id), approvals)| {
            let states = projects.entry(project.clone()).or_insert_with(|| {
                model_approval_states(&project).map(|list| {
                    list.into_iter()
                        .map(|s| (s.request.id.clone(), s))
                        .collect()
                })
            });
            if let Ok(states) = states {
                let taken_back = approvals
                    .iter()
                    .filter_map(|e| states.get(&e.request_id))
                    .filter_map(owner_took_back_ms)
                    .max();
                reset_ms = reset_ms.max(taken_back);
            }
            judge_run(project, run_id, &approvals, states)
        })
        .collect();
    runs.sort_by(|a, b| {
        b.ended_ms
            .cmp(&a.ended_ms)
            .then_with(|| b.created_ms.cmp(&a.created_ms))
    });

    let mut count = 0u32;
    for run in &runs {
        if reset_ms.is_some_and(|t| run.created_ms <= t) {
            continue;
        }
        match run.verdict {
            RunVerdict::Broken => break,
            RunVerdict::Open => {}
            RunVerdict::Clean => count += 1,
        }
    }
    Ok(GameTrust {
        game: game.to_owned(),
        clean_runs: count,
        last_revert_ms,
        reset_ms,
        runs,
    })
}

/// When the owner took back a model approval: its newest decision that is not `approved`
/// (a hold, a rejection, a live check, or a revert's `held`). Only the owner writes one:
/// the approvals code refuses a `model:` decider for them.
fn owner_took_back_ms(state: &ModelApprovalState) -> Option<u64> {
    state
        .decisions
        .iter()
        .filter(|d| d.decision != ApprovalDecision::Approved)
        .map(|d| d.decided_ms)
        .max()
}

fn judge_run(
    project: PathBuf,
    run_id: String,
    approvals: &[&TrustEvent],
    states: &Result<BTreeMap<String, ModelApprovalState>, String>,
) -> RunTrust {
    let first = approvals.iter().map(|e| e.at_ms).min().unwrap_or(0);
    let last = approvals.iter().map(|e| e.at_ms).max().unwrap_or(0);
    let mut run = RunTrust {
        project,
        run_id,
        verdict: RunVerdict::Broken,
        why: String::new(),
        approvals: approvals.len(),
        created_ms: first,
        ended_ms: last,
    };
    let state = RunDir::open_id(&run.project, &run.run_id).and_then(|d| d.read_state());
    let state = match state {
        Ok(s) => s,
        Err(e) => {
            run.why = format!("the run's state cannot be read: {e}");
            return run;
        }
    };
    run.created_ms = state.created_ms;
    run.ended_ms = state.finished_ms.unwrap_or(state.updated_ms);
    let states = match states {
        Ok(s) => s,
        Err(e) => {
            run.why = format!("the project's approvals cannot be read: {e}");
            return run;
        }
    };
    let mut waiting = 0usize;
    for event in approvals {
        let Some(found) = states.get(&event.request_id) else {
            run.why = format!(
                "the approval of '{}' ({}) is missing from the project's queue",
                event.goal_id, event.request_id
            );
            return run;
        };
        if found.approval().run_id != run.run_id || found.request.goal_id != event.goal_id {
            run.why = format!(
                "request {} does not match the ledger's approval",
                event.request_id
            );
            return run;
        }
        match found.standing {
            ModelApprovalStanding::Overturned => {
                run.why = format!("the owner overturned the approval of '{}'", event.goal_id);
                return run;
            }
            ModelApprovalStanding::Incomplete => {
                run.why = format!("the approval of '{}' has incomplete records", event.goal_id);
                return run;
            }
            ModelApprovalStanding::Waiting => waiting += 1,
            ModelApprovalStanding::Confirmed | ModelApprovalStanding::Stands => {}
        }
    }
    let (verdict, why) = match state.status {
        RunStatus::Running | RunStatus::Paused => {
            (RunVerdict::Open, "the run has not finished".to_owned())
        }
        RunStatus::Stopped => (
            RunVerdict::Open,
            "the run stopped before it finished".to_owned(),
        ),
        RunStatus::Finished if waiting > 0 => (
            RunVerdict::Open,
            format!("{waiting} approval(s) wait for the owner's batch"),
        ),
        RunStatus::Finished => (
            RunVerdict::Clean,
            "finished, and every model approval stands".to_owned(),
        ),
    };
    run.verdict = verdict;
    run.why = why;
    run
}

/// The game's supervised-run lines, oldest first.
///
/// # Errors
/// The ledger cannot be read or holds an invalid line.
pub fn supervised_runs(ledger: &Path, game: &str) -> Result<Vec<TrustEvent>, String> {
    Ok(read(ledger)?
        .into_iter()
        .filter(|e| e.event == TrustEventKind::Supervised && e.game == game)
        .collect())
}

/// Whether standing consent may launch `game` unasked: the newest supervised run of the
/// game passed. A later failed run takes it back; none at all is no.
///
/// # Errors
/// The ledger cannot be read or holds an invalid line.
pub fn supervised_pass(ledger: &Path, game: &str) -> Result<bool, String> {
    Ok(supervised_runs(ledger, game)?
        .iter()
        .max_by_key(|e| e.at_ms)
        .and_then(|e| e.verdict)
        == Some(SupervisedVerdict::Pass))
}
