//! Scores how well a run played: functions proven per game minute, seconds per action and
//! wasted trials. It needs no answer key, so every real run gets one.
//!
//! [`score_run`] reads the run folder (session records, the journal, the directed
//! sessions' journals, recipe results and the recorder's traces) and the project's
//! replication log. It changes nothing. [`save`] writes the result into the run folder as
//! [`PLAY_SCORE_FILE`]; the `run` command does that whenever a run ends or pauses.
//!
//! * **Proven** counts goals, not claims: the last check of the goal that a live tool ran
//!   and recorded in this run confirmed it. A model's own word never counts. Held-out
//!   trials that wait for the owner's label review are listed apart and say no verdict.
//! * **Game minutes** run from the live link's first answer to the session's end. After a
//!   crash they end where the recording ends, because a crash can be noticed much later.
//! * **Seconds per action** is the time from the start of one action to the start of the
//!   next, on the game's clock.
//! * **Trials** are the actions a comparison uses. Actions that only move the game back to
//!   the start screen are counted as moves. A trial is wasted when nothing can be learned
//!   from it. That includes a trial the session counted although the recorder missed part
//!   of the time around it, so older runs are judged like newer ones.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_discover::approvals::{
    read_replications, ReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::AttestationForm;
use sledgehammer_discover::goals::{load_from_project, GoalStatus};
use sledgehammer_discover::inventory::linked;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_trace::occurrence::{trial_gap, Gap, Params};
use sledgehammer_trace::Trace;

use crate::journal::{self, Entry, Status, TOOL_CALL_STEP};
use crate::live_session::{self, SessionRecord};
use crate::mission::Mission;
use crate::recipe::{CANARY_CHECK_LINE, RECIPE_LINE, RECIPE_STEP_LINE, RESULTS_DIR};
use crate::rundir::{read_limited, write_json_atomic, RunDir};

/// Schema identifier of a play score.
pub const PLAY_SCORE_SCHEMA: &str = "sledgehammer.autopilot-play-score/1";
/// The play score, in the run folder.
pub const PLAY_SCORE_FILE: &str = "play-score.json";

/// Where the MCP server keeps the directed sessions' journals, in the run folder.
const LOCAL_DIR: &str = ".sledgehammer-local";
const SESSION_JOURNAL_SCHEMA: &str = "sledgehammer.ai-session/1";
const MAX_JSON_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TRACE_BYTES: u64 = 512 * 1024 * 1024;
/// How deep and how many files the search for a session's recordings looks.
const MAX_DEPTH: u32 = 5;
const MAX_FILES: usize = 100_000;
/// The span around a marker that the action hunt compares (its fixed criteria).
const BEFORE_MS: u64 = 1_000;
const AFTER_MS: u64 = 500;

/// Goals the run worked on in the game.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlayGoals {
    /// Goals a live recipe or live check worked on.
    pub tried: Vec<String>,
    /// Goals whose last live check in this run confirmed them.
    pub proven: Vec<String>,
    /// Recipes whose held-out trials wait for the owner's label review.
    pub waiting_for_review: usize,
    /// Approved goals in the project when the score was made.
    pub approved: usize,
    /// Goals in the project when the score was made.
    pub total: usize,
}

/// How fast the run played, in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pace {
    /// Actions sent.
    pub actions: usize,
    /// Median time from one action's start to the next.
    pub median_ms: Option<u64>,
    /// The mean of the same times.
    pub mean_ms: Option<u64>,
    /// Median time to send an action and let the screen settle.
    pub act_median_ms: Option<u64>,
    /// Median time to read the screen after it.
    pub read_median_ms: Option<u64>,
    /// Model calls that read the screen.
    pub screen_calls: usize,
}

/// What became of the trials.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trials {
    /// Actions a comparison uses.
    pub sent: usize,
    /// Actions that only moved the game back to a start screen.
    pub moves: usize,
    /// Trials nothing can be learned from.
    pub wasted: usize,
    /// The wasted ones by reason: `owner_input`, `wrong_screen`, `not_finished`,
    /// `recording_missed`, `interrupted`.
    pub wasted_by: BTreeMap<String, usize>,
    /// Trials that needed the recording, but it could not be read. Some may be wasted too.
    pub unchecked: usize,
}

/// One run's play score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlayScore {
    /// Always [`PLAY_SCORE_SCHEMA`].
    pub schema: String,
    /// The run.
    pub run_id: String,
    /// How the run stands (`finished`, `stopped`, ...).
    pub status: String,
    /// The game's EXE file name.
    pub exe_name: String,
    /// Live sessions that reached the game.
    pub sessions: usize,
    /// Of them ended by a crash.
    pub crashes: usize,
    /// Time in the game, milliseconds.
    pub game_ms: u64,
    /// Time live recipes ran, milliseconds. The rest is loading and waiting.
    pub recipe_ms: u64,
    /// Goals.
    pub goals: PlayGoals,
    /// `goals.proven` per game minute; absent when no time was spent in the game.
    pub proven_per_game_minute: Option<f64>,
    /// Pace.
    pub pace: Pace,
    /// Trials.
    pub trials: Trials,
    /// Model spend of the whole run, US dollars.
    pub spend_usd: f64,
    /// What could not be measured, in short sentences.
    pub notes: Vec<String>,
}

/// The parts of a directed session's journal the score reads. The MCP server owns the
/// format and adds to it, so unknown fields are left alone.
#[derive(Debug, Deserialize)]
struct SessionJournal {
    schema: String,
    #[serde(default)]
    directions_sha256: String,
    #[serde(default)]
    trace: String,
    #[serde(default)]
    lead_ms: u64,
    #[serde(default)]
    wishes: Vec<String>,
    trials: Vec<SentTrial>,
}

#[derive(Debug, Deserialize)]
struct SentTrial {
    action: String,
    t_ms: u64,
    #[serde(default)]
    completed: Option<bool>,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    counted: bool,
    #[serde(default)]
    voided: bool,
    #[serde(default)]
    lead_ms: Option<u64>,
    #[serde(default)]
    missed: Option<String>,
}

/// The parts of a recipe's result file the score reads.
#[derive(Debug, Deserialize)]
struct RecipeResult {
    goal: String,
    outcome: String,
    started_ms: u64,
    ended_ms: u64,
    recipe: Value,
    #[serde(default)]
    steps: Vec<Value>,
}

/// How one sent action is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Use {
    /// It is compared through the recording.
    recorded: bool,
    /// The recipe compares some actions and uses the others to move.
    hunt: bool,
}

/// Every regular file below `dir` that `want` accepts, links left out.
fn files_below(dir: &Path, want: &dyn Fn(&str) -> bool) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = 0;
    let mut open = vec![(dir.to_path_buf(), 0)];
    while let Some((dir, depth)) = open.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            seen += 1;
            if seen > MAX_FILES {
                return out;
            }
            let path = entry.path();
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if linked(&meta) {
                continue;
            }
            if meta.is_dir() && depth < MAX_DEPTH {
                open.push((path, depth + 1));
            } else if meta.is_file() && entry.file_name().to_str().is_some_and(want) {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

fn read_trace(path: &Path) -> Result<Trace, String> {
    Trace::read(&read_limited(path, MAX_TRACE_BYTES)?).map_err(|e| e.to_string())
}

/// The end of the last window the recorder wrote.
fn trace_end(trace: &Trace) -> Option<u64> {
    trace
        .windows
        .last()
        .map(|w| w.t + u64::from(trace.window_ms))
}

fn median(mut values: Vec<u64>) -> Option<u64> {
    values.sort_unstable();
    let mid = values.len() / 2;
    let upper = *values.get(mid)?;
    Some(if values.len().is_multiple_of(2) {
        u64::midpoint(values[mid - 1], upper)
    } else {
        upper
    })
}

fn mean(values: &[u64]) -> Option<u64> {
    let n = u64::try_from(values.len()).ok().filter(|n| *n > 0)?;
    Some(values.iter().sum::<u64>() / n)
}

/// Every string under a key named `key`, anywhere in `value`.
fn strings_of(value: &Value, key: &str, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                match v {
                    Value::String(s) if k == key => {
                        out.insert(s.clone());
                    }
                    _ => strings_of(v, key, out),
                }
            }
        }
        Value::Array(list) => list.iter().for_each(|v| strings_of(v, key, out)),
        _ => {}
    }
}

/// How each action the journal says was sent is used, in order. A recipe that plans
/// trials (`session_brief`) compares some of its actions; the ones after the plan and
/// before the ranking or a canary are compared through the recording. Other recipes judge
/// every action by the screen. An action the model sent itself is scored from the
/// recording.
fn uses_of(entries: &[Entry]) -> Vec<Use> {
    let mut out: Vec<Use> = Vec::new();
    let mut in_recipe = false;
    let mut planned = false;
    let mut hunt = false;
    let mut first = 0;
    for e in entries {
        let tool = e.tool.as_deref();
        match (e.step.as_str(), e.status) {
            (RECIPE_LINE, Status::Started) => {
                (in_recipe, planned, hunt, first) = (true, false, false, out.len());
            }
            (RECIPE_LINE, _) => in_recipe = false,
            (CANARY_CHECK_LINE, Status::Started) => planned = false,
            (RECIPE_STEP_LINE, Status::Started) if tool == Some("session_brief") => {
                planned = true;
                hunt = true;
                // The way to the start screen, before the plan.
                out[first..].iter_mut().for_each(|u| u.hunt = true);
            }
            (RECIPE_STEP_LINE, Status::Started) if tool == Some("trace_rank") => planned = false,
            (RECIPE_STEP_LINE, Status::Done) if tool == Some("session_act") => out.push(Use {
                recorded: planned,
                hunt,
            }),
            (TOOL_CALL_STEP, Status::Done) if tool == Some("session_act") && !in_recipe => {
                out.push(Use {
                    recorded: true,
                    hunt: false,
                });
            }
            _ => {}
        }
    }
    out
}

/// The actions the run's hunts compare: what the wishes name, from the directions the
/// session used when they are still there unchanged, and from the recipe results.
fn compared_actions(
    mission: &Mission,
    journals: &[SessionJournal],
    results: &[RecipeResult],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for step in results.iter().flat_map(|r| &r.steps) {
        if step["do"] != "trials" {
            continue;
        }
        let found = &step["found"];
        let one = [&found["action"], &found["negative"]];
        let more = found["competing"].as_array().into_iter().flatten();
        out.extend(
            one.into_iter()
                .chain(more)
                .filter_map(Value::as_str)
                .map(str::to_owned),
        );
    }
    let directions = mission
        .live
        .directions
        .as_ref()
        .and_then(|p| read_limited(p, MAX_JSON_BYTES).ok());
    let Some(bytes) = directions else {
        return out;
    };
    let sha = file_sha256(&bytes);
    if !journals.iter().any(|j| j.directions_sha256 == sha) {
        return out;
    }
    let mut wishes: BTreeSet<String> = journals.iter().flat_map(|j| j.wishes.clone()).collect();
    for r in results {
        strings_of(&r.recipe, "wish", &mut wishes);
    }
    if let Ok(d) = Directions::parse(&bytes) {
        for w in wishes.iter().filter_map(|id| d.wish(id)) {
            out.extend(
                w.action
                    .iter()
                    .chain(&w.negative)
                    .chain(&w.competing)
                    .cloned(),
            );
        }
    }
    out
}

/// Why nothing can be learned from trial `i` of `journal`, by the session's own record and
/// then, for a compared trial, by the recording.
fn waste(journal: &SessionJournal, i: usize, trace: Option<&Trace>) -> Option<&'static str> {
    let t = &journal.trials[i];
    if t.voided {
        return Some("owner_input");
    }
    if t.missed.is_some() {
        return Some("recording_missed");
    }
    if !t.counted {
        return Some(match t.verdict.as_deref() {
            Some("elsewhere" | "unknown") => "wrong_screen",
            _ if t.completed == Some(true) && t.verdict.is_some() => "interrupted",
            _ => "not_finished",
        });
    }
    let trace = trace?;
    let until = journal.trials.get(i + 1).map_or(u64::MAX, |n| n.t_ms);
    let marker = trace
        .events
        .iter()
        .find(|e| e.kind == "script" && e.detail == t.action && e.t >= t.t_ms && e.t < until);
    let at = marker.map_or(t.t_ms + t.lead_ms.unwrap_or(journal.lead_ms), |e| e.t);
    let params = Params {
        before_ms: BEFORE_MS,
        after_ms: AFTER_MS,
        ..Params::default()
    };
    match trial_gap(trace, at, &params) {
        Some(Gap::Interrupted) => Some("interrupted"),
        Some(Gap::Incomplete) => Some("recording_missed"),
        None => marker.is_none().then_some("recording_missed"),
    }
}

/// The goals the last live check of `[from, to]` confirmed, as tool code recorded it.
fn proven(attempts: &[ReplicationAttempt], from: u64, to: u64) -> Vec<String> {
    let live = |s: ReplicationStrategy| {
        matches!(
            s,
            ReplicationStrategy::LiveWatchpoint
                | ReplicationStrategy::LiveActionTrace
                | ReplicationStrategy::LiveRegistryPack
                | ReplicationStrategy::LiveMutation
                | ReplicationStrategy::LiveCanary
                | ReplicationStrategy::LiveTableVerify
                | ReplicationStrategy::LiveFieldProbe
        )
    };
    let mut last: BTreeMap<&str, bool> = BTreeMap::new();
    for a in attempts.iter().filter(|a| {
        (from..=to).contains(&a.created_ms)
            && live(a.strategy)
            && a.attestation()
                .is_some_and(|by| by.form() == AttestationForm::Tool)
    }) {
        last.insert(&a.goal_id, a.outcome == ReplicationOutcome::Confirmed);
    }
    last.into_iter()
        .filter(|(_, ok)| *ok)
        .map(|(goal, _)| goal.to_owned())
        .collect()
}

/// The recordings of the run, by file name, and which session wrote them.
fn recordings(dir: &RunDir, records: &[SessionRecord]) -> BTreeMap<String, (u32, PathBuf)> {
    let mut out = BTreeMap::new();
    for r in records {
        let Some(rel) = &r.selftest_out else { continue };
        // The kept training copies hold the start of the same recording.
        let own = |name: &str| name.ends_with(".shtrace") && !name.starts_with("action-hunt-");
        for path in files_below(&dir.path().join(rel), &own) {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                out.insert(name.to_owned(), (r.n, path.clone()));
            }
        }
    }
    out
}

fn read_json_files<T: serde::de::DeserializeOwned>(
    dir: &Path,
    prefix: &str,
    notes: &mut Vec<String>,
) -> Vec<T> {
    let mut out = Vec::new();
    let mut names: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with(prefix) && n.ends_with(".json"))
        })
        .map(|e| e.path())
        .collect();
    names.sort();
    for path in names {
        let read = read_limited(&path, MAX_JSON_BYTES)
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| e.to_string()));
        match read {
            Ok(v) => out.push(v),
            Err(_) => notes.push(format!(
                "{} could not be read and is left out.",
                path.file_name().unwrap_or_default().to_string_lossy()
            )),
        }
    }
    out
}

/// The play score of run `dir`, or `None` when no live session of it reached the game.
///
/// # Errors
/// The run's state, journal, mission copy or session records cannot be read, or the
/// project's goals or replication log.
pub fn score_run(dir: &RunDir) -> Result<Option<PlayScore>, String> {
    let records: Vec<SessionRecord> = live_session::read_records(dir)?
        .into_iter()
        .filter(|r| r.link_up_ms.is_some())
        .collect();
    if records.is_empty() {
        return Ok(None);
    }
    let state = dir.read_state()?;
    let mission = Mission::load(&dir.mission_path())?;
    let entries = journal::read(&dir.journal_path())?.entries;
    let now = crate::now_ms();
    let mut notes = Vec::new();

    let recordings = recordings(dir, &records);
    let mut journals: Vec<SessionJournal> =
        read_json_files(&dir.path().join(LOCAL_DIR), "ai-session-", &mut notes);
    journals.retain(|j| j.schema == SESSION_JOURNAL_SCHEMA);
    journals.sort_by_key(|j| recordings.get(&j.trace).map_or(u32::MAX, |(n, _)| *n));
    // Recipe result names start with the goal; the drafts next to them have other fields.
    let mut results: Vec<RecipeResult> = Vec::new();
    for v in read_json_files::<Value>(&dir.path().join(RESULTS_DIR), "", &mut notes) {
        if v["schema"] == crate::recipe::RECIPE_RESULT_SCHEMA {
            results.push(serde_json::from_value(v).map_err(|e| format!("a recipe result: {e}"))?);
        }
    }

    // Read only the recordings something needs: trials to check, or a crash to date.
    let mut traces: BTreeMap<&str, Trace> = BTreeMap::new();
    for (name, (n, path)) in &recordings {
        let crashed = records.iter().any(|r| r.n == *n && r.crashed);
        if crashed || journals.iter().any(|j| j.trace == *name) {
            match read_trace(path) {
                Ok(t) => {
                    traces.insert(name, t);
                }
                Err(_) => notes.push(format!("The recording of session {n} cannot be read.")),
            }
        }
    }

    let mut game_ms = 0;
    for r in &records {
        let up = r.link_up_ms.unwrap_or(now);
        let mut spent = r.ended_ms.unwrap_or(now).saturating_sub(up);
        if r.crashed {
            let end = traces
                .iter()
                .filter(|(name, _)| recordings[**name].0 == r.n)
                .filter_map(|(_, t)| trace_end(t))
                .max();
            match end {
                Some(end) => spent = spent.min(end),
                None => notes.push(format!(
                    "Session {} crashed and its recording says no time, so its game time may be too long.",
                    r.n
                )),
            }
        }
        game_ms += spent;
    }

    let mut uses = uses_of(&entries);
    let sent: usize = journals.iter().map(|j| j.trials.len()).sum();
    if uses.len() != sent {
        if sent > 0 {
            notes.push(format!(
                "The run journal shows {} actions and the session journals {sent}, so every action is judged by the recording.",
                uses.len()
            ));
        }
        uses = vec![
            Use {
                recorded: true,
                hunt: true
            };
            sent
        ];
    }
    let compared = compared_actions(&mission, &journals, &results);
    let mut trials = Trials::default();
    let mut gaps = Vec::new();
    let mut uses = uses.into_iter();
    for j in &journals {
        gaps.extend(
            j.trials
                .windows(2)
                .map(|w| w[1].t_ms.saturating_sub(w[0].t_ms)),
        );
        let trace = traces.get(j.trace.as_str());
        for (i, (t, u)) in j.trials.iter().zip(&mut uses).enumerate() {
            if u.hunt && !compared.is_empty() && !compared.contains(&t.action) {
                trials.moves += 1;
                continue;
            }
            trials.sent += 1;
            if let Some(why) = waste(j, i, trace.filter(|_| u.recorded)) {
                trials.wasted += 1;
                *trials.wasted_by.entry(why.to_owned()).or_insert(0) += 1;
            } else if u.recorded && trace.is_none() {
                trials.unchecked += 1;
            }
        }
    }
    if trials.unchecked > 0 {
        notes.push(format!(
            "{} trials have no recording to check, so more may be wasted.",
            trials.unchecked
        ));
    }

    let took = |tool: &str| {
        median(
            entries
                .iter()
                .filter(|e| {
                    e.step == RECIPE_STEP_LINE
                        && e.status == Status::Done
                        && e.tool.as_deref() == Some(tool)
                })
                .filter_map(|e| e.ms)
                .collect(),
        )
    };
    let pace = Pace {
        actions: sent,
        mean_ms: mean(&gaps),
        median_ms: median(gaps),
        act_median_ms: took("session_act").filter(|_| sent > 0),
        read_median_ms: took("read_screen").filter(|_| sent > 0),
        screen_calls: entries
            .iter()
            .filter(|e| {
                e.step == "helper_call"
                    && e.status == Status::Started
                    && e.tool.as_deref() == Some("read_screen")
            })
            .count(),
    };

    let mut tried: BTreeSet<String> = results.iter().map(|r| r.goal.clone()).collect();
    for r in &results {
        strings_of(&r.recipe, "goal_id", &mut tried);
    }
    tried.extend(
        entries
            .iter()
            .filter(|e| matches!(e.step.as_str(), RECIPE_LINE | CANARY_CHECK_LINE))
            .filter_map(|e| e.goal.clone()),
    );
    let project = &mission.game.project;
    let proven = proven(
        &read_replications(project)?,
        state.created_ms,
        state.finished_ms.unwrap_or(now),
    );
    tried.extend(proven.iter().cloned());
    let catalog = load_from_project(project)?;
    let goals = PlayGoals {
        tried: tried.into_iter().collect(),
        proven,
        waiting_for_review: results
            .iter()
            .filter(|r| r.outcome == "pending_owner_review")
            .count(),
        approved: catalog.as_ref().map_or(0, |c| {
            c.goals
                .iter()
                .filter(|g| g.status == GoalStatus::Approved)
                .count()
        }),
        total: catalog.as_ref().map_or(0, |c| c.goals.len()),
    };
    #[allow(clippy::cast_precision_loss)]
    let rate = (game_ms > 0).then(|| goals.proven.len() as f64 / (game_ms as f64 / 60_000.0));
    Ok(Some(PlayScore {
        schema: PLAY_SCORE_SCHEMA.to_owned(),
        run_id: dir.id().to_owned(),
        status: state.status.as_str().to_owned(),
        exe_name: mission.exe_name(),
        sessions: records.len(),
        crashes: records.iter().filter(|r| r.crashed).count(),
        game_ms,
        recipe_ms: results
            .iter()
            .map(|r| r.ended_ms.saturating_sub(r.started_ms))
            .sum(),
        goals,
        proven_per_game_minute: rate,
        pace,
        trials,
        spend_usd: entries
            .iter()
            .filter_map(|e| e.cost_usd)
            .fold(0.0, |a, b| a + b),
        notes,
    }))
}

/// Scores run `dir` and writes [`PLAY_SCORE_FILE`] into it; `None` (and no file) when no
/// live session reached the game.
///
/// # Errors
/// As [`score_run`], or the file cannot be written.
pub fn save(dir: &RunDir) -> Result<Option<PlayScore>, String> {
    let score = score_run(dir)?;
    if let Some(s) = &score {
        write_json_atomic(&dir.path().join(PLAY_SCORE_FILE), s)?;
    }
    Ok(score)
}

/// The play score at `path`: a saved file, or a run folder, which is scored now.
///
/// # Errors
/// The file is no play score, or the run cannot be scored or never reached the game.
pub fn load(path: &Path) -> Result<PlayScore, String> {
    if path.is_dir() {
        return score_run(&RunDir::open(path)?)?.ok_or_else(|| {
            format!(
                "{}: no live session of this run reached the game",
                path.display()
            )
        });
    }
    let bytes = read_limited(path, MAX_JSON_BYTES)?;
    let s: PlayScore =
        serde_json::from_slice(&bytes).map_err(|e| format!("score {}: {e}", path.display()))?;
    if s.schema != PLAY_SCORE_SCHEMA {
        return Err(format!(
            "score {}: not a {PLAY_SCORE_SCHEMA} file",
            path.display()
        ));
    }
    Ok(s)
}

/// Whether `path` is something [`load`] reads, and not a score against an answer key.
///
/// # Errors
/// There is no folder and no JSON file at `path`.
pub fn is_play(path: &Path) -> Result<bool, String> {
    if path.is_dir() {
        return Ok(true);
    }
    let bytes = read_limited(path, MAX_JSON_BYTES)?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("score {}: {e}", path.display()))?;
    Ok(v["schema"] == PLAY_SCORE_SCHEMA)
}

#[allow(clippy::cast_precision_loss)]
fn seconds(ms: Option<u64>) -> String {
    ms.map_or_else(
        || "n/a".to_owned(),
        |ms| format!("{:.1} s", ms as f64 / 1_000.0),
    )
}

#[allow(clippy::cast_precision_loss)]
fn minutes(ms: u64) -> String {
    format!("{:.1} min", ms as f64 / 60_000.0)
}

fn wasted(t: &Trials) -> String {
    if t.sent == 0 {
        return "n/a".to_owned();
    }
    format!(
        "{} of {} ({}%){}",
        t.wasted,
        t.sent,
        t.wasted * 100 / t.sent,
        if t.unchecked > 0 {
            format!(", {} unchecked", t.unchecked)
        } else {
            String::new()
        }
    )
}

fn reasons(t: &Trials) -> String {
    if t.wasted_by.is_empty() {
        return "none".to_owned();
    }
    t.wasted_by
        .iter()
        .map(|(why, n)| format!("{} {n}", why.replace('_', " ")))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A row of the table: its name and how to read it from a score.
type Row = (&'static str, fn(&PlayScore) -> String);

const ROWS: [Row; 15] = [
    ("Game", |s| s.exe_name.clone()),
    ("Proven", |s| {
        format!("{} of {} tried", s.goals.proven.len(), s.goals.tried.len())
    }),
    ("Proven per game minute", |s| {
        s.proven_per_game_minute
            .map_or_else(|| "n/a".to_owned(), |r| format!("{r:.3}"))
    }),
    ("Wasted trials", |s| wasted(&s.trials)),
    ("Why wasted", |s| reasons(&s.trials)),
    ("Time per action, median", |s| seconds(s.pace.median_ms)),
    ("Time per action, mean", |s| seconds(s.pace.mean_ms)),
    ("Sending and settling, median", |s| {
        seconds(s.pace.act_median_ms)
    }),
    ("Reading the screen, median", |s| {
        seconds(s.pace.read_median_ms)
    }),
    ("Actions", |s| {
        format!("{} ({} moves)", s.pace.actions, s.trials.moves)
    }),
    ("Screen model calls", |s| s.pace.screen_calls.to_string()),
    ("Game time", |s| {
        format!(
            "{}, {} in recipes",
            minutes(s.game_ms),
            minutes(s.recipe_ms)
        )
    }),
    ("Sessions", |s| {
        format!("{} ({} crashed)", s.sessions, s.crashes)
    }),
    ("Approved goals in the project", |s| {
        format!("{} of {}", s.goals.approved, s.goals.total)
    }),
    ("Spend", |s| format!("${:.2}", s.spend_usd)),
];

/// The scores' table, one column a run, in the order given.
pub(crate) fn table(scores: &[PlayScore]) -> String {
    let mut out = String::from("| |");
    for s in scores {
        let _ = write!(out, " {} |", s.run_id);
    }
    out.push_str("\n| --- |");
    out.push_str(&" --- |".repeat(scores.len()));
    out.push('\n');
    for (name, f) in &ROWS {
        let _ = write!(out, "| {name} |");
        for s in scores {
            let _ = write!(out, " {} |", f(s).replace('|', "\\|"));
        }
        out.push('\n');
    }
    for s in scores {
        for note in &s.notes {
            let _ = write!(out, "\n- {}: {note}", s.run_id);
        }
    }
    if scores.iter().any(|s| !s.notes.is_empty()) {
        out.push('\n');
    }
    out
}

/// One score as Markdown.
#[must_use]
pub fn to_markdown(s: &PlayScore) -> String {
    let list = |v: &[String]| {
        if v.is_empty() {
            "none".to_owned()
        } else {
            v.join(", ")
        }
    };
    let mut out = format!("# Play score of run {} ({})\n\n", s.run_id, s.status);
    out.push_str(&table(std::slice::from_ref(s)));
    let _ = write!(
        out,
        "\n- Tried: {}\n- Proven: {}\n",
        list(&s.goals.tried),
        list(&s.goals.proven)
    );
    if s.goals.waiting_for_review > 0 {
        let _ = writeln!(
            out,
            "- Recipes waiting for your label review: {}",
            s.goals.waiting_for_review
        );
    }
    out
}

/// Two or more runs side by side, oldest first when given in that order.
#[must_use]
pub fn compare(scores: &[PlayScore]) -> String {
    let mut out = format!("# Play score comparison\n\n{}", table(scores));
    let same = scores
        .windows(2)
        .all(|w| w[0].exe_name == w[1].exe_name && w[0].goals.tried == w[1].goals.tried);
    if !same {
        out.push_str(
            "\nThese runs did not try the same goals in the same game, so compare the pace and the wasted trials, not the proven rate.\n",
        );
    }
    out
}
