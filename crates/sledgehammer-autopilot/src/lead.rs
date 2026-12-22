//! The lead model's session, as the harness drives it (stage S4 and after, backend
//! `claude-code`), and helper calls with their journal lines.
//!
//! [`drive`] starts lead sessions one after another until one ends in success or the
//! run halts. Every session is journaled `started` before it runs and ends with one
//! line that carries its spend (`cost_usd`), so the cap in [`crate::stop`] sees it:
//!
//! | The session ... | The harness ... |
//! | --- | --- |
//! | succeeds | journals it `done`; the step is finished |
//! | ends on a usage or rate limit | journals it `refused` with the reason and pauses the run; `run` resumes it |
//! | hits `--max-budget-usd` | journals it `refused` and stops the run: the cap is reached |
//! | refuses (stop reason `refusal`) | journals it `refused`, holds the goal of its last journaled tool call with the reason and journals that as `refusal_hold`, then starts a new session with the same starting prompt. With no goal in progress the run stops. A run that died between the `refused` line and the hold redoes the hold when it resumes, before any new session |
//! | crashes (no result line, unreadable output, an error result) | journals it `failed` and a crash line; two crashes stop the run |
//! | runs past `[model] session_seconds` | kills it with every process it started, then the same as a crash |
//!
//! A refusal is never retried with new wording: the next session's prompt is
//! [`crate::prompt::STARTING_PROMPT`] again, plus an up-to-date summary that lists the
//! held goal. At most `[model] max_sessions` lead sessions start in one run, counted from
//! the journal, so a loop cannot run forever.

use std::time::{Duration, Instant};

use serde_json::json;
use sledgehammer_discover::goals::{open_or_init_project, save_to_project};
use sledgehammer_discover::model_approval::check_run_may_hold;

use crate::backend::{for_mission, HelperRequest, LeadRequest, ModelBackend};
use crate::harness::{Run, RunEnd, LEAD_SESSION_STEP, PACKS_DIR};
use crate::helper::{self, HelperAnswer, HelperCall, Outcome, HELPER_STEP};
use crate::journal::{self, hash_value, Entry, NewEntry, Status, CRASH_STEP, TOOL_CALL_STEP};
use crate::plan_follow;
use crate::prompt::{self, Standing, STARTING_PROMPT};
use crate::runner::{SessionOutcome, SessionReport};
use crate::stop::Halt;

/// The stage of the lead session's journal lines.
pub const LEAD_STAGE: &str = "S4";
/// The journal step of the hold that follows a refusal.
pub const REFUSAL_HOLD_STEP: &str = "refusal_hold";

/// The packs the run keeps in its folder, as files.
fn run_pack_files(run: &Run) -> Vec<std::path::PathBuf> {
    let dir = run.dir().path().join(PACKS_DIR);
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("json"))
        .collect();
    files.sort();
    files
}

/// The backend this run's mission names.
///
/// # Errors
/// See [`for_mission`].
pub fn backend_of(run: &Run) -> Result<Box<dyn ModelBackend>, String> {
    let packs = run_pack_files(run);
    // Live play only when the run's recon allows it and the mission's consent is not
    // never; without a readable recon there is none.
    let live = match run.recon() {
        Ok(recon) => crate::live_session::mcp_live(run.dir(), run.mission(), &recon, &packs)?,
        Err(_) => None,
    };
    for_mission(
        run.mission(),
        run.tools_dir(),
        run.dir().path(),
        packs,
        live,
    )
}

fn sessions_so_far(run: &Run) -> Result<u32, String> {
    let n = run
        .summary()?
        .work()
        .iter()
        .filter(|w| w.key.stage == LEAD_STAGE && w.key.step == LEAD_SESSION_STEP)
        .count();
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// The prompt for the next session: the starting prompt, then where things stand.
///
/// # Errors
/// The journal cannot be read.
pub fn prompt_for_next_session(run: &Run) -> Result<String, String> {
    let read = journal::read(run.journal().path())?;
    let summary = journal::Summary::of(&read);
    let sessions_before = sessions_so_far(run)?;
    let catalog = open_or_init_project(&run.mission().game.project).map(|(c, _)| c);
    let directions = crate::playbook::run_directions(run.mission());
    let plan = plan_follow::read_plan(run.dir().path()).ok().flatten();
    let plan = catalog
        .as_ref()
        .ok()
        .map(|c| plan_follow::stand(plan.as_ref(), c, directions.as_ref(), &read.entries));
    let standing = Standing {
        run_id: run.dir().id(),
        catalog: catalog.as_ref().map_err(String::as_str),
        summary: &summary,
        entries: &read.entries,
        cap_usd: run.mission().settings.model_usd,
        sessions_before,
        max_sessions: run.mission().model.max_sessions,
        plan: plan.as_ref(),
    };
    let mut state = prompt::where_things_stand(&standing);
    if run.mission().settings.redact {
        state = helper::redact_text(&state, &helper::user_names());
    }
    Ok(format!("{STARTING_PROMPT}\n{state}"))
}

/// Holds `goal` with `reason` through the path `hold_goal` uses: the catalogue's own
/// `hold_goal`, saved to the project. Like `hold_goal`, it refuses an Approved goal whose
/// approval is not this run's own model approval ([`check_run_may_hold`]).
fn hold(run: &Run, goal: &str, reason: &str) -> Result<(), String> {
    let project = &run.mission().game.project;
    check_run_may_hold(project, goal, run.dir().id())?;
    let (mut catalog, _) = open_or_init_project(project)?;
    catalog.hold_goal(goal, reason)?;
    save_to_project(project, &catalog)
}

/// The goal of the last tool call journaled between a session's `started` line
/// (`after_seq`) and the line that ended it (`before_seq`), if any.
fn goal_in_progress(entries: &[Entry], after_seq: u64, before_seq: u64) -> Option<String> {
    entries
        .iter()
        .rev()
        .filter(|e| e.seq < before_seq)
        .take_while(|e| e.seq > after_seq)
        .find(|e| e.step == TOOL_CALL_STEP && e.goal.is_some())
        .and_then(|e| e.goal.clone())
}

/// The note that starts a session's `refused` line when the model refused (a usage limit
/// or the budget also ends a session `refused`, with other notes).
const REFUSAL_NOTE: &str = "refusal: the model's stop reason was refusal";

/// A refusal whose hold the journal does not show: the last lead session ended `refused`
/// on a refusal and no `refusal_hold` line follows, because the run died in between.
/// Returns the `refused` line's seq and its session's `started` line's seq.
fn refusal_without_hold(entries: &[Entry]) -> Option<(u64, u64)> {
    let (i, refused) = entries.iter().enumerate().rev().find(|(_, e)| {
        e.stage == LEAD_STAGE && e.step == LEAD_SESSION_STEP && e.status != Status::Started
    })?;
    let refusal = refused.status == Status::Refused
        && refused
            .note
            .as_deref()
            .is_some_and(|n| n.starts_with(REFUSAL_NOTE));
    if !refusal || entries[i + 1..].iter().any(|e| e.step == REFUSAL_HOLD_STEP) {
        return None;
    }
    let started = entries[..i]
        .iter()
        .rev()
        .find(|e| e.status == Status::Started && e.key() == refused.key())
        .map_or(0, |e| e.seq);
    Some((refused.seq, started))
}

/// Holds the goal a refused session was working on and journals the hold, or stops the
/// run when there was none or it cannot be held. `refused_seq` is the session's `refused`
/// line and `started_seq` its `started` line; the goal comes from the journal between them.
/// Returns `Some(end)` when the run stopped.
fn hold_after_refusal(
    run: &Run,
    refused_seq: u64,
    started_seq: u64,
) -> Result<Option<Option<RunEnd>>, String> {
    let entries = journal::read(run.journal().path())?.entries;
    let Some(goal) = goal_in_progress(&entries, started_seq, refused_seq) else {
        let reason = "the lead model refused with no goal in progress".to_owned();
        return run.stop_with(reason).map(Some);
    };
    let reason = format!(
        "the model refused to continue work on this goal (stop reason refusal); held by the harness, and the request was not reworded or retried (journal line {refused_seq})"
    );
    if let Err(e) = hold(run, &goal, &reason) {
        return run
            .stop_with(format!("cannot hold {goal} after a refusal: {e}"))
            .map(Some);
    }
    run.journal().append(
        NewEntry::new("S8", REFUSAL_HOLD_STEP, Status::Refused)
            .goal(Some(&goal))
            .note(reason),
    )?;
    Ok(None)
}

fn elapsed_ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Runs the lead model's sessions for the `claude-code` backend.
///
/// Returns `None` when a session succeeded (or the journal shows one did), and the end
/// of the run when it halted, paused or stopped.
///
/// # Errors
/// The journal or a run file cannot be written, or the project's goals cannot be read
/// or saved.
pub fn drive(run: &Run) -> Result<Option<RunEnd>, String> {
    if run
        .summary()?
        .finished(LEAD_STAGE, LEAD_SESSION_STEP, Status::Done)
    {
        return Ok(None);
    }
    run.set_stage(LEAD_STAGE)?;
    let backend = match backend_of(run) {
        Ok(b) => b,
        Err(e) => return run.stop_with(format!("the lead session cannot start: {e}")),
    };
    // A run that died between a refused session and its hold redoes the hold first.
    let entries = journal::read(run.journal().path())?.entries;
    if let Some((refused_seq, started_seq)) = refusal_without_hold(&entries) {
        if let Some(end) = hold_after_refusal(run, refused_seq, started_seq)? {
            return Ok(end);
        }
    }
    let max = run.mission().model.max_sessions;
    let timeout = Duration::from_secs(run.mission().model.session_seconds);
    let cap = run.mission().settings.model_usd;
    loop {
        if let Some(halt) = run.halt_check()? {
            return run.halt(&halt).map(Some);
        }
        if sessions_so_far(run)? >= max {
            return run.stop_with(format!(
                "the run used its {max} lead sessions (max_sessions) without finishing"
            ));
        }
        let prompt = prompt_for_next_session(run)?;
        let model = run.mission().model.lead.clone();
        let spent = run.summary()?.cost_usd();
        let budget_usd = (cap > 0.0).then_some(cap - spent);
        let started = run.journal().append(
            NewEntry::new(LEAD_STAGE, LEAD_SESSION_STEP, Status::Started)
                .inputs(hash_value(&json!({ "model": model, "prompt": prompt }))),
        )?;
        let report = backend.lead_session(&LeadRequest {
            prompt,
            model,
            effort: run.mission().model.effort,
            budget_usd,
            timeout,
        });
        if let Some(end) = settle(run, &started, &report, cap)? {
            return Ok(end);
        }
    }
}

/// Journals the end of one session and decides what follows: `Some(Some(end))` ends the
/// stage with a run end, `Some(None)` finishes the stage, `None` starts another session.
fn settle(
    run: &Run,
    started: &Entry,
    report: &SessionReport,
    cap: f64,
) -> Result<Option<Option<RunEnd>>, String> {
    let detail = |what: &str| {
        let mut note = what.to_owned();
        if let Some(id) = &report.session_id {
            note.push_str(&format!("; claude session {id}"));
        }
        if let Some(t) = report.turns {
            note.push_str(&format!("; {t} turns"));
        }
        note
    };
    let end = |status: Status, note: String| {
        let mut e = NewEntry::ending(started, status).note(note).ms(report.ms);
        if let Some(c) = report.cost_usd {
            e = e.cost_usd(c);
        }
        e
    };
    match &report.outcome {
        SessionOutcome::Success => {
            run.journal()
                .append(end(Status::Done, detail("the lead session finished")))?;
            Ok(Some(None))
        }
        SessionOutcome::NoModel => {
            run.journal().append(end(
                Status::Done,
                "this backend runs no model; no session ran".to_owned(),
            ))?;
            Ok(Some(None))
        }
        SessionOutcome::UsageLimit(why) => {
            run.journal()
                .append(end(Status::Refused, detail(&format!("usage limit: {why}"))))?;
            let reason = format!(
                "the account's usage or rate limit ended the lead session ({}); run again to resume",
                if why.is_empty() { "no detail" } else { why }
            );
            run.journal().append(
                NewEntry::new(
                    crate::journal::RUN_STAGE,
                    crate::harness::HALT_STEP,
                    Status::Done,
                )
                .note(reason.clone()),
            )?;
            run.pause_with(reason).map(|e| Some(Some(e)))
        }
        SessionOutcome::OverBudget => {
            run.journal().append(end(
                Status::Refused,
                detail("over budget: --max-budget-usd was hit"),
            ))?;
            let spent = run.summary()?.cost_usd();
            let halt = Halt::CapReached {
                spent_usd: spent,
                cap_usd: cap,
            };
            run.halt(&halt).map(|e| Some(Some(e)))
        }
        SessionOutcome::Refusal => {
            let line = run
                .journal()
                .append(end(Status::Refused, detail(REFUSAL_NOTE)))?;
            hold_after_refusal(run, line.seq, started.seq)
        }
        SessionOutcome::Crash(why) => {
            run.journal()
                .append(end(Status::Failed, detail(&format!("crash: {why}"))))?;
            run.journal().append(
                NewEntry::new(LEAD_STAGE, CRASH_STEP, Status::Done)
                    .note(format!("lead session crashed: {why}")),
            )?;
            Ok(None)
        }
    }
}

/// Runs one helper call and journals it: `done` for an answer, `failed` for no answer,
/// `refused` for a refusal, each with the call's spend. When the mission asks for
/// redaction the input is redacted before it goes to the model. `timeout` is the
/// wall-clock limit ([`crate::backend::HELPER_TIMEOUT`] is the usual one).
///
/// # Errors
/// The call is malformed or the journal cannot be written.
pub fn call_helper(
    run: &Run,
    backend: &dyn ModelBackend,
    call: &HelperCall,
    timeout: Duration,
) -> Result<HelperAnswer, String> {
    call_helper_in(
        run.journal(),
        LEAD_STAGE,
        run.mission().settings.redact,
        backend,
        call,
        timeout,
    )
}

/// [`call_helper`] for a journal and stage of the caller's choosing: the MCP server's
/// `read_screen` journals its helper calls at the live stage. The input is redacted when
/// `redact` is set; pictures never are. The journal gets the digest of the input and of
/// each picture, never a picture.
///
/// # Errors
/// The call is malformed or the journal cannot be written.
pub fn call_helper_in(
    journal: &journal::Journal,
    stage: &str,
    redact: bool,
    backend: &dyn ModelBackend,
    call: &HelperCall,
    timeout: Duration,
) -> Result<HelperAnswer, String> {
    call_helper_observed(journal, stage, redact, backend, call, timeout, |_| {})
}

/// A helper call whose `started` line is in the journal. [`HelperJob::request`] may run on
/// another thread; [`HelperJob::finish`] journals its answer.
#[derive(Debug)]
pub struct HelperJob {
    started: Entry,
    call: HelperCall,
    request: HelperRequest,
}

impl HelperJob {
    /// Checks and redacts the call and journals that it started.
    ///
    /// # Errors
    /// The call is malformed or the journal cannot be written.
    pub fn start(
        journal: &journal::Journal,
        stage: &str,
        redact: bool,
        call: &HelperCall,
        timeout: Duration,
    ) -> Result<Self, String> {
        call.check()?;
        let input = if redact {
            helper::redact_value(&call.input, &helper::user_names())
        } else {
            call.input.clone()
        };
        // A call without pictures keeps the digest it always had.
        let digest = if call.images.is_empty() {
            hash_value(&json!({ "id": call.id, "model": call.model, "input": input }))
        } else {
            hash_value(&json!({
                "id": call.id, "model": call.model, "input": input, "images": call.image_digests(),
            }))
        };
        let started = journal.append(
            NewEntry::new(stage, HELPER_STEP, Status::Started)
                .tool(&call.helper)
                .inputs(digest),
        )?;
        Ok(Self {
            started,
            call: call.clone(),
            request: HelperRequest {
                call: call.clone(),
                input,
                timeout,
            },
        })
    }

    /// What the backend is asked.
    #[must_use]
    pub const fn request(&self) -> &HelperRequest {
        &self.request
    }

    /// Journals the answer, which took `ms`.
    ///
    /// # Errors
    /// The journal cannot be written.
    pub fn finish(
        self,
        journal: &journal::Journal,
        answer: &HelperAnswer,
        ms: u64,
    ) -> Result<(), String> {
        let call = &self.call;
        let (status, note) = match answer.outcome {
            Outcome::Answer => (Status::Done, format!("call {}: answer", call.id)),
            Outcome::NoAnswer if call.helper == helper::READ_SCREEN_HELPER => {
                (Status::Failed, format!("call {}: no_answer", call.id))
            }
            Outcome::NoAnswer => (
                Status::Failed,
                format!(
                    "call {}: no_answer: {}",
                    call.id,
                    answer.reason.as_deref().unwrap_or("")
                ),
            ),
            Outcome::Refused => (Status::Refused, format!("call {}: refused", call.id)),
        };
        let mut end = NewEntry::ending(&self.started, status).note(note).ms(ms);
        if let Some(c) = answer.cost_usd {
            end = end.cost_usd(c);
        }
        if let Some(a) = &answer.answer {
            end = end.outputs(hash_value(a));
        }
        journal.append(end)?;
        Ok(())
    }
}

/// Observe a helper result before recording it, so a failed journal append cannot
/// hide a screen hazard from the live session driver.
///
/// # Errors
/// See [`call_helper_in`]. A failed append still fails the call.
pub fn call_helper_observed(
    journal: &journal::Journal,
    stage: &str,
    redact: bool,
    backend: &dyn ModelBackend,
    call: &HelperCall,
    timeout: Duration,
    observe: impl FnOnce(&HelperAnswer),
) -> Result<HelperAnswer, String> {
    let job = HelperJob::start(journal, stage, redact, call, timeout)?;
    let t0 = Instant::now();
    let answer = backend.helper_call(job.request());
    observe(&answer);
    job.finish(journal, &answer, elapsed_ms(t0))?;
    Ok(answer)
}
