//! The action hunt's steps in the recipe runner (AP-14): `trials`, `rank`, `freeze`,
//! `held_out` and `confirm`. The format and the starter are
//! [`sledgehammer_autopilot::action_hunt`]; the trace experiment is the one that exists
//! (`trace_rank`, `trace_freeze`, `trace_confirm`), called through the runner's checked
//! path like every other call of a recipe.
//!
//! The recordings the trace tools read sit in the live session's output folder, the one
//! AP-11's session record names (`selftest_out`, relative to the run folder); the model
//! never passes a path. `rank` reads the session's trace as the recorder has written it
//! (the file `live_status` names, read as the AI session's `live_trace` reads it), waits
//! until it reaches past the last trial, keeps a copy in that folder as the training
//! recording, and labels the directed session's counted trials at their markers.
//! `held_out` ends the session and starts a fresh one (the owner's consent again where the
//! mission asks). Both sessions retain their own snapshots. Only the fresh held-out
//! snapshot is copied back to the directory pinned at freeze, for local owner review.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_autopilot::action_hunt::{
    criteria, live_check, prediction, role_of, FnRva, AFTER_MS, BEFORE_MS, DEFAULT_RANK_LIMIT,
    FILE_PREFIX, MIN_TRIALS,
};
use sledgehammer_autopilot::recipe::{CanaryMode, Recipe, Step, MAX_CANARIES};
use sledgehammer_autopilot::screen::UNKNOWN;
use sledgehammer_discover::goals::GoalStatus;
use sledgehammer_discover::goals_ops::parse_rva_value;
use sledgehammer_discover::inventory;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::run_directions::{Wish, UNKNOWN_STATE};
use sledgehammer_trace::occurrence::{trial_gap, Gap, Params};
use sledgehammer_trace::Trace;

use super::canary::{measured_against, CanaryParams};
use super::{Runner, Stop};
use crate::directed::{marker_times, TrialRecord};
use crate::LEAD_MS;

/// How many times `rank` and `held_out` read the trace for one that reaches past the last
/// trial, and the wait between two reads.
const TRACE_LOOKS: u32 = 20;
const TRACE_WAIT: Duration = Duration::from_millis(500);
/// Rival candidates `session_score` is asked for when the ranking holds one function.
const RIVAL_LIMIT: u32 = 20;

/// What the hunt keeps from one step to the next.
#[derive(Debug, Default)]
pub(super) struct Hunt {
    wish: Option<Wish>,
    train: Option<Recording>,
    plan: Option<Value>,
    candidate: Option<u32>,
    rival: Option<u32>,
    frozen: Option<Value>,
    test: Option<Recording>,
    /// Why the held-out trials cannot be confirmed without the owner, if they cannot.
    unseen: Option<String>,
    pub(super) pending_review: bool,
    /// The comparison was applied to the goal: its verdict.
    pub(super) applied: Option<String>,
    /// The goal the current trials hunt, when not the recipe's.
    goal: Option<String>,
    /// The functions ranked after the candidate, best first.
    others: Vec<u32>,
    /// Why the current trials gave `verify_now` nothing to test.
    no_candidate: Option<String>,
    /// In a one-session hunt: each goal tested, and why it was not proven, if it was not.
    tested: Vec<(String, Option<String>)>,
}

/// What `verify_now` found.
struct Tested {
    found: Value,
    unproven: Option<String>,
}

/// A recording the trace tools read: a copy of a session's trace in that session's output
/// folder, and the labels of its counted trials.
#[derive(Debug, Clone)]
struct Recording {
    /// The folder, and its name in the run folder.
    dir: PathBuf,
    rel: String,
    /// What this hunt's files in the folder are called: `action-hunt-<goal>-<n>`.
    stem: String,
    /// The copy's file name and SHA-256.
    file: String,
    sha256: String,
    labels: Vec<Value>,
}

impl Recording {
    fn snapshot(&self) -> Result<Vec<u8>, Stop> {
        let mut bytes = Vec::new();
        inventory::open_file(&self.dir, Path::new(&self.file))
            .and_then(|mut file| file.read_to_end(&mut bytes))
            .map_err(|e| Stop::failed(format!("cannot read action hunt recording: {e}")))?;
        if file_sha256(&bytes) != self.sha256 {
            return Err(Stop::failed("the recording changed before comparison"));
        }
        Ok(bytes)
    }

    fn found(&self) -> Value {
        json!({
            "folder": self.rel,
            "file": self.file,
            "trace_sha256": self.sha256,
            "labels": by_action(&self.labels),
        })
    }
}

/// A trace experiment as a file, its own schema first.
#[derive(Serialize)]
struct ExperimentFile<'a> {
    schema: &'a Value,
    commitment: &'a Value,
    frozen: &'a Value,
    test: &'a Value,
    labels: &'a Value,
}

impl<'a> ExperimentFile<'a> {
    fn of(v: &'a Value) -> Self {
        let get = |k: &str| v.get(k).unwrap_or(&Value::Null);
        Self {
            schema: get("schema"),
            commitment: get("commitment"),
            frozen: get("frozen"),
            test: get("test"),
            labels: get("labels"),
        }
    }
}

// A concurrent hunt or a stale name must never replace an earlier snapshot or plan.
fn save_new(path: &Path, bytes: &[u8]) -> Result<(), Stop> {
    publish_snapshot(path, |file| file.write_all(bytes))
}

fn publish_snapshot(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<(), Stop> {
    let absolute = std::path::absolute(path).map_err(|e| Stop::failed(e.to_string()))?;
    let dir = absolute
        .parent()
        .ok_or_else(|| Stop::failed("missing recording directory"))?;
    let check_directory = || -> std::io::Result<()> {
        for parent in dir.ancestors().collect::<Vec<_>>().into_iter().rev() {
            let meta = std::fs::symlink_metadata(parent)?;
            if !meta.is_dir() || inventory::linked(&meta) {
                return Err(std::io::Error::other(
                    "expected a private recording directory without links",
                ));
            }
        }
        Ok(())
    };
    let publish = || -> std::io::Result<()> {
        check_directory()?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        write(tmp.as_file_mut())?;
        tmp.as_file().sync_all()?;
        check_directory()?;
        tmp.persist_noclobber(&absolute).map_err(|e| e.error)?;
        Ok(())
    };
    publish().map_err(|e| Stop::failed(format!("cannot save private action hunt file: {e}")))
}

// Only forward fixed fields. Neither the verdict nor evaluation details belong in
// the recipe result or in a malformed-response error before the owner's review.
fn pending_comparison(r: &Value, goal: &str, plan: &str) -> Result<Value, Stop> {
    let invalid = || Stop::failed("expected a comparison awaiting local owner review");
    if r["goal_id"] != goal
        || r["comparison_only"] != true
        || r["owner_confirmed"] != false
        || r.get("replication_id") != Some(&Value::Null)
        || r.get("verified") != Some(&Value::Null)
        || !matches!(
            r["verdict"].as_str(),
            Some("supported" | "rejected" | "insufficient_evidence")
        )
    {
        return Err(invalid());
    }
    let status: GoalStatus = serde_json::from_value(r["status"].clone()).map_err(|_| invalid())?;
    Ok(json!({
        "comparison_only": true,
        "owner_confirmed": false,
        "replication_id": null,
        "goal_status": status.as_str(),
        "experiment_file": plan,
    }))
}

// A comparison applied from the run's own trials. The outcome is on the goal by now, so the
// verdict may be told.
fn applied_comparison(r: &Value, goal: &str, plan: &str) -> Result<(Value, String), Stop> {
    let invalid = || Stop::failed("expected a comparison applied from the run's own trials");
    let verdict = r["verdict"]
        .as_str()
        .filter(|v| matches!(*v, "supported" | "rejected" | "insufficient_evidence"))
        .ok_or_else(invalid)?;
    if r["goal_id"] != goal || r["comparison_only"] != false || !r["replication_id"].is_string() {
        return Err(invalid());
    }
    let status: GoalStatus = serde_json::from_value(r["status"].clone()).map_err(|_| invalid())?;
    let found = json!({
        "comparison_only": false,
        "owner_confirmed": r["owner_confirmed"] == true,
        "labels_from": "session_journal",
        "verdict": verdict,
        "replication_id": r["replication_id"],
        "goal_status": status.as_str(),
        "experiment_file": plan,
    });
    Ok((found, verdict.to_owned()))
}

fn save_plan(path: &Path, plan: &Value) -> Result<(), Stop> {
    let bytes = serde_json::to_vec_pretty(&ExperimentFile::of(plan))
        .map_err(|e| Stop::failed(e.to_string()))?;
    save_new(path, &bytes)
}

/// The end of the last window the recorder has written.
fn written_until(trace: &Trace) -> u64 {
    trace
        .windows
        .last()
        .map_or(0, |w| w.t + u64::from(trace.window_ms))
}

fn hex(rva: u32) -> String {
    format!("{rva:#x}")
}

/// Labels per action (the cohort).
fn by_action(labels: &[Value]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for l in labels {
        if let Some(a) = l.get("cohort").and_then(Value::as_str) {
            *out.entry(a.to_owned()).or_default() += 1;
        }
    }
    out
}

/// The wish's action and its controls, in that order.
fn hunted(w: &Wish) -> Vec<String> {
    w.action
        .iter()
        .chain(&w.negative)
        .chain(&w.competing)
        .cloned()
        .collect()
}

/// A path as a tool argument takes it.
fn arg_path(p: &Path) -> Result<String, Stop> {
    p.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Stop::failed(format!("{} is not a UTF-8 path", p.display())))
}

/// `action-hunt-<goal>-<n>` for the first `n` whose files are not in `dir` yet.
fn free_stem(dir: &Path, goal: &str) -> Result<String, Stop> {
    let goal: String = goal
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    for n in 1..10_000u32 {
        let stem = format!("{FILE_PREFIX}-{goal}-{n}");
        let taken = [
            "train.shtrace",
            "test.shtrace",
            "experiment.json",
            "confirm.json",
        ]
        .iter()
        .any(|end| std::fs::symlink_metadata(dir.join(format!("{stem}-{end}"))).is_ok());
        if !taken {
            return Ok(stem);
        }
    }
    Err(Stop::failed(format!(
        "{}: too many action hunts for {goal}",
        dir.display()
    )))
}

/// What the answer says next, for a recipe that hunts an action.
pub(super) fn next_words(
    recipe: &Recipe,
    word: &str,
    applied: Option<&str>,
) -> Option<&'static str> {
    if !recipe.hunts_action() {
        return None;
    }
    if recipe.verifies_now() {
        return match word {
            "done" => Some("every goal the recipe tested was seen running live in this session; judge_goal shows where each stands"),
            "failed" => Some("the verify_now steps say which goals were proven, and those keep their evidence; for the others change the recipe (more repeats, another wish) or use the held-out hunt"),
            _ => None,
        };
    }
    if word == "done" {
        match applied {
            Some("supported") => {
                return Some("the held-out trials support the candidate and the goal has the evidence; judge_goal shows where it stands")
            }
            Some("rejected") => {
                return Some("the held-out trials rejected the candidate and the goal keeps that as contradictory evidence: do not approve it; hunt again with another candidate_rva or wish")
            }
            Some(_) => {
                return Some("the held-out trials decide nothing: run the hunt again with more repeats")
            }
            None => {}
        }
    }
    match word {
        "pending_owner_review" => Some(
            "Leave the goal unchanged. Before seeing the outcome, the local owner must verify fresh recordings and every label, then run goals trace attest --confirm-fresh-labels and goals trace confirm with the same project, goal, training folder and completed plan. Never attest for the owner.",
        ),
        "done" => Some(
            "the hunt stopped where the recipe ends: freeze, held_out and confirm test the candidate on held-out trials",
        ),
        "failed" => Some(
            "change the recipe where it stopped (more repeats, another wish, candidate_rva or rival_rva) and run it again",
        ),
        _ => None,
    }
}

/// The first counted trial whose effect the screen did not show, in words. An input the game
/// ignored looks like a real action in the journal, so the run vouches only for actions that
/// visibly moved the game to the state the directions name. The idle negative has no effect
/// to show.
fn unseen_trial(w: &Wish, trials: &[TrialRecord]) -> Option<String> {
    trials
        .iter()
        .filter(|t| t.counted && !t.voided)
        .filter(|t| w.action.as_ref() == Some(&t.action) || w.competing.contains(&t.action))
        .find(|t| {
            t.expected == UNKNOWN_STATE
                || t.saw.as_ref() != Some(&t.expected)
                || t.from.as_ref().is_none_or(|from| *from == t.expected)
        })
        .map(|t| format!("the screen does not show that {} took effect", t.action))
}

impl Runner<'_> {
    /// One step of the action hunt; what it found goes to the step log.
    pub(super) fn hunt_step(&mut self, path: &str, s: &Step) -> Result<(), Stop> {
        let found = match s {
            Step::Trials {
                wish,
                repeats,
                goal_id,
            } => {
                self.hunt.goal.clone_from(goal_id);
                self.trials(wish, *repeats)?
            }
            Step::Rank { limit } => self.rank(limit.unwrap_or(DEFAULT_RANK_LIMIT))?,
            Step::Freeze {
                candidate_rva,
                rival_rva,
            } => self.freeze(candidate_rva.map(|r| r.0), rival_rva.map(|r| r.0))?,
            Step::HeldOut { repeats } => self.held_out(*repeats)?,
            Step::Confirm {} => self.confirm_hunt()?,
            Step::VerifyNow { repeats, window_ms } => {
                let t = self.verify_now(path, s, *repeats, *window_ms)?;
                self.hunt.tested.push((self.hunted_goal(), t.unproven));
                t.found
            }
            _ => return Err(Stop::failed("not a step of the action hunt")),
        };
        self.note(path, s, found);
        Ok(())
    }

    /// The goal the current step is about.
    pub(super) fn hunted_goal(&self) -> String {
        self.hunt
            .goal
            .clone()
            .unwrap_or_else(|| self.recipe.goal.clone())
    }

    /// A one-session hunt goes on to the next goal when one is not proven; this is where
    /// the recipe says so.
    pub(super) fn unproven(&self) -> Result<(), Stop> {
        let not: Vec<String> = self
            .hunt
            .tested
            .iter()
            .filter_map(|(goal, why)| why.as_ref().map(|why| format!("{goal}: {why}")))
            .collect();
        if not.is_empty() {
            return Ok(());
        }
        Err(Stop::failed(format!(
            "{} of {} goals were not proven ({})",
            not.len(),
            self.hunt.tested.len(),
            not.join("; ")
        )))
    }

    /// `verify_now`: the ranked function becomes the goal's candidate and is tested in this
    /// session by the `canary` step's own check, against the functions ranked next. Its
    /// trials are sent after the ranking, so what chose the candidate never vouches for it.
    /// A goal that already has another candidate keeps it.
    fn verify_now(
        &mut self,
        path: &str,
        s: &Step,
        repeats: Option<u32>,
        window_ms: Option<u64>,
    ) -> Result<Tested, Stop> {
        let unproven = |why: String| Tested {
            found: json!({ "proven": false, "why": why }),
            unproven: Some(why),
        };
        if let Some(why) = self.hunt.no_candidate.clone() {
            return Ok(unproven(why));
        }
        let (Some(w), Some(candidate)) = (self.hunt.wish.clone(), self.hunt.candidate) else {
            return Err(Stop::failed("nothing is ranked: rank comes first"));
        };
        let goal = self.hunted_goal();
        let check = live_check(&w.id, &self.d, &self.never).map_err(Stop::failed)?;
        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let has = self
            .server
            .workspace
            .catalog_mut()
            .get(&goal)
            .and_then(|g| g.candidate.as_ref())
            .and_then(|c| c.rva);
        match has {
            Some(rva) if rva == candidate => {}
            Some(rva) => {
                return Ok(unproven(format!(
                    "the goal's candidate is {}, and the live trials rank {} first: nothing was replaced or tested; propose_candidate decides which one to test",
                    hex(rva),
                    hex(candidate)
                )))
            }
            None => self.propose_ranked(&goal, &w, candidate)?,
        }
        let rivals: Vec<FnRva> = self
            .hunt
            .others
            .iter()
            .take(MAX_CANARIES - 1)
            .map(|&r| FnRva(r))
            .collect();
        let params = CanaryParams {
            goal_id: Some(&goal),
            candidate_rva: Some(FnRva(candidate)),
            rivals: &rivals,
            mode: CanaryMode::Differential,
            action: Some(&check.action),
            after_action: None,
            competing: &check.competing,
            expect_screen: Some(&check.shows),
            repeats,
            window_ms,
            min_hits: None,
            max_hits: None,
            home: Some(&check.home),
        };
        match self.canary(path, s, &params) {
            Ok(mut found) => {
                found["proven"] = json!(true);
                Ok(Tested {
                    found,
                    unproven: None,
                })
            }
            Err(stop) if !stop.refused && measured_against(self.canary_word) => {
                Ok(unproven(stop.why))
            }
            Err(stop) => Err(stop),
        }
    }

    /// Proposes the ranked function as the goal's candidate, as the model would with
    /// `propose_candidate`: a lead, with the ranking as its cited evidence.
    fn propose_ranked(&mut self, goal: &str, w: &Wish, candidate: u32) -> Result<(), Stop> {
        let action = w.action.as_deref().unwrap_or("the action");
        let rivals = self
            .hunt
            .others
            .iter()
            .take(MAX_CANARIES - 1)
            .map(|&r| hex(r))
            .collect::<Vec<_>>()
            .join(", ");
        self.call(
            "propose_candidate",
            &json!({
                "goal_id": goal,
                "kind": "function",
                "rva": hex(candidate),
                "counterevidence": format!(
                    "Live trials rank rival functions {rivals} below it; one that only {action} reaches as well would tie, so the execution canary tests them side by side next."
                ),
                "evidence": [{
                    "kind": "ai_proposal",
                    "summary": format!(
                        "Ranked first after {action} against {} in live trials; not tested yet.",
                        hunted(w)[1..].join(", ")
                    ),
                    "source_ref": format!("fn:0x{candidate:08X}"),
                }],
            }),
        )?;
        Ok(())
    }

    /// `trials`: the directed plan's trials for one wish.
    fn trials(&mut self, wish: &str, repeats: Option<u32>) -> Result<Value, Stop> {
        let w = self
            .d
            .wish(wish)
            .cloned()
            .ok_or_else(|| Stop::failed(format!("{wish} is not a wish of the directions")))?;
        let repeats = repeats.unwrap_or(w.repeats);
        let found = self.run_trials(&w, repeats)?;
        self.hunt.wish = Some(w);
        self.hunt.candidate = None;
        self.hunt.others.clear();
        self.hunt.no_candidate = None;
        Ok(found)
    }

    /// Plans the wish's trials in the directed session and runs them in plan order, as
    /// `session_next` gives them: each action through `session_act`, then an agreed read
    /// of the screen and `session_confirm` (the runner's `act`). Stops at the first screen
    /// that is not where the directions say, unless the game only ignored the key. Answers what the directed session counted.
    fn run_trials(&mut self, w: &Wish, repeats: u32) -> Result<Value, Stop> {
        let brief = self.call(
            "session_brief",
            &json!({ "wishes": [w.id], "repeats": repeats }),
        )?;
        if let Some(e) = brief.pointer("/plan/error").and_then(Value::as_str) {
            return Err(Stop::failed(format!(
                "the directed session cannot plan the trials: {e}"
            )));
        }
        let planned = brief
            .pointer("/plan/trials")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        // A planned trial may take a move there, one back and a few tries.
        let budget = planned.saturating_mul(6).saturating_add(10);
        let mut sent = 0u64;
        let mut repeated = 0usize;
        let progress = loop {
            repeated += self.check_recording(w, false)?;
            let n = self.call("session_next", &json!({}))?;
            let next = n.get("next").cloned().unwrap_or(Value::Null);
            let what = next
                .get("do")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            match what.as_str() {
                "session_act" => {
                    if sent >= budget {
                        return Err(Stop::failed(format!(
                            "the plan of {planned} trials took {sent} actions and is not done: nothing more is sent"
                        )));
                    }
                    let id = next
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let a = self.d.action(id).cloned().ok_or_else(|| {
                        Stop::failed(format!(
                            "the directed session asked for {id:?}, which is not an action of the directions"
                        ))
                    })?;
                    let read = self.act_at_pace(&a, true)?;
                    sent += 1;
                    if read.ignored {
                        // The trial does not count, and the directed session plans it again.
                        continue;
                    }
                    if a.to != UNKNOWN_STATE && read.state != a.to {
                        return Err(Stop::failed(format!(
                            "after {} the screen shows {}, and the directions say {}: nothing more is sent",
                            a.id, read.state, a.to
                        )));
                    }
                }
                "session_look" | "session_confirm" => {
                    if what == "session_look" {
                        // A play still running, or a picture missing: the look waits for
                        // the play and takes the picture.
                        self.call("session_look", &json!({ "wait_s": 10 }))?;
                    }
                    let read = self.read(0, &[])?;
                    if !read.agreed {
                        let _ = self.call("session_confirm", &json!({ "state": UNKNOWN }));
                        self.believed = None;
                        return Err(Stop::failed(format!(
                            "the screen reads did not agree ({}): nothing more is sent",
                            read.why
                        )));
                    }
                    self.call("session_confirm", &json!({ "state": read.state }))?;
                    self.believed = Some(read.state);
                }
                "session_score" | "session_end" | "nothing" => {
                    // The last trials: once the recorder has written them, one it missed
                    // is sent again too.
                    let again = self.check_recording(w, true)?;
                    repeated += again;
                    if again > 0 && what == "session_score" {
                        continue;
                    }
                    break n.get("progress").cloned().unwrap_or(Value::Null);
                }
                _ => {
                    let why = next
                        .get("why")
                        .and_then(Value::as_str)
                        .unwrap_or("no reason given");
                    return Err(Stop::failed(format!(
                        "the directed session says {what}: {why}"
                    )));
                }
            }
        };
        let p = progress
            .as_array()
            .into_iter()
            .flatten()
            .find(|p| p.get("wish").and_then(Value::as_str) == Some(w.id.as_str()))
            .cloned()
            .unwrap_or(Value::Null);
        let mut counted = BTreeMap::new();
        for (i, a) in hunted(w).into_iter().enumerate() {
            let n = if i == 0 {
                p.get("counted")
            } else {
                p.get("controls")
                    .and_then(|c| c.get(&a))
                    .and_then(|c| c.get("counted"))
            };
            counted.insert(a, n.and_then(Value::as_u64).unwrap_or(0));
        }
        let short: Vec<String> = counted
            .iter()
            .filter(|(_, n)| **n < u64::from(MIN_TRIALS))
            .map(|(a, n)| format!("{a}: {n}"))
            .collect();
        if !short.is_empty() {
            return Err(Stop::failed(format!(
                "the directed session counted too few trials ({}): the comparison needs at least {MIN_TRIALS} of each",
                short.join(", ")
            )));
        }
        Ok(json!({
            "wish": w.id,
            "action": w.action,
            "negative": w.negative,
            "competing": w.competing,
            "repeats": repeats,
            "counted": counted,
            "actions_sent": sent,
            "recording_missed": repeated,
        }))
    }

    /// Checks the recording at the wish's counted trials nobody has checked yet, as far as
    /// the recorder has written it (`wait`: until it has written them all). A trial that
    /// `trace_rank` would drop, because the recorder missed a window around it or the game
    /// was loading or not in front, stops counting, and the directed session plans it
    /// again at once. Only the windows' times are looked at, never which functions ran, so
    /// the choice cannot favour a candidate. Answers how many trials were given back.
    fn check_recording(&mut self, w: &Wish, wait: bool) -> Result<usize, Stop> {
        let params = Params {
            before_ms: BEFORE_MS,
            after_ms: AFTER_MS,
            ..Params::default()
        };
        let mut missed = 0;
        for look in 0..if wait { TRACE_LOOKS } else { 1 } {
            let unchecked: Vec<usize> = {
                let trials = self.directed_trials()?;
                self.session()?
                    .directed_unchecked()
                    .into_iter()
                    .filter(|&n| role_of(w, &trials[n].action).is_some())
                    .collect()
            };
            if unchecked.is_empty() {
                break;
            }
            if look > 0 {
                self.sleep(TRACE_WAIT);
            }
            let (_, trace) = self.read_trace()?;
            let end = written_until(&trace);
            let trials = self.directed_trials()?;
            let times = marker_times(&trace, &trials);
            for n in unchecked {
                let at = times[n].unwrap_or(trials[n].t_ms + LEAD_MS);
                if end < at + AFTER_MS {
                    continue;
                }
                let why = match times[n] {
                    None => Some("the recording does not hold its marker"),
                    Some(at) => trial_gap(&trace, at, &params).map(|gap| match gap {
                        Gap::Incomplete => "the recorder missed part of the time around it",
                        Gap::Interrupted => "the game was loading or not in front",
                    }),
                };
                self.session()?
                    .directed_checked(n, why)
                    .map_err(Stop::failed)?;
                missed += usize::from(why.is_some());
            }
        }
        Ok(missed)
    }

    fn session(&mut self) -> Result<&mut crate::Session, Stop> {
        self.server
            .live_session
            .as_mut()
            .ok_or_else(|| Stop::failed("the live session is not active"))
    }

    /// `rank`: the training recording, its labels and `trace_rank`. The top candidate and
    /// the strongest rival go into the variables `candidate` and `rival`: the second ranked
    /// function, or else the best other function `session_score` lists for the wish.
    fn rank(&mut self, limit: u32) -> Result<Value, Stop> {
        let w = self
            .hunt
            .wish
            .clone()
            .ok_or_else(|| Stop::failed("no trials ran: a trials step comes first"))?;
        let goal = self.hunted_goal();
        let train = self.record(&w, "train")?;
        let plan = json!({
            "schema": 1,
            "exe_sha256": self.server.workspace.build(),
            "criteria": criteria(),
            "train": [train.sha256],
            "labels": train.labels,
        });
        let r = self.call(
            "trace_rank",
            &json!({
                "goal_id": goal,
                "recordings_dir": arg_path(&train.dir)?,
                "plan": plan,
                "limit": limit,
            }),
        )?;
        let diff = r.get("differential").cloned().unwrap_or(Value::Null);
        let verdict = diff
            .get("verdict")
            .and_then(Value::as_str)
            .unwrap_or("no verdict")
            .to_owned();
        let rows = diff
            .get("candidates")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let rva_of = |row: &Value| {
            row.get("rva")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
        };
        let candidate = rows
            .first()
            .and_then(rva_of)
            .filter(|_| verdict == "ranked");
        let Some(candidate) = candidate else {
            let reasons: Vec<&str> = diff
                .get("reasons")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let why = format!(
                "trace_rank found {verdict}{} on the training trials: no function ran after {} that did not run after its controls as well",
                if reasons.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", reasons.join(", "))
                },
                w.action.as_deref().unwrap_or("the action")
            );
            if !self.recipe.verifies_now() {
                return Err(Stop::failed(why));
            }
            // The other goals of a one-session hunt still get their turn.
            let found = json!({ "recording": train.found(), "verdict": verdict, "why": why });
            self.hunt.no_candidate = Some(why);
            return Ok(found);
        };
        let mut others: Vec<u32> = rows
            .iter()
            .skip(1)
            .filter_map(rva_of)
            .filter(|&r| r != candidate)
            .collect();
        let (rival, from) = match others.first() {
            Some(&r) => (r, "ranking"),
            None => match self.strongest_other(&w, candidate) {
                Ok(r) => {
                    others.push(r);
                    (r, "session_score")
                }
                Err(stop) if self.recipe.verifies_now() && !stop.refused => {
                    self.hunt.no_candidate = Some(stop.why.clone());
                    return Ok(json!({ "recording": train.found(), "why": stop.why }));
                }
                Err(stop) => return Err(stop),
            },
        };
        self.vars.insert("candidate".into(), f64::from(candidate));
        self.vars.insert("rival".into(), f64::from(rival));
        let found = json!({
            "recording": train.found(),
            "verdict": verdict,
            "ranked": rows
                .iter()
                .take(5)
                .map(|row| json!({
                    "rva": rva_of(row).map(hex),
                    "score": row.get("score"),
                    "label": row.get("label"),
                }))
                .collect::<Vec<_>>(),
            "candidate_rva": hex(candidate),
            "rival_rva": hex(rival),
            "rival_from": from,
        });
        self.hunt.train = Some(train);
        self.hunt.plan = Some(plan);
        self.hunt.candidate = Some(candidate);
        self.hunt.rival = Some(rival);
        self.hunt.others = others;
        Ok(found)
    }

    /// The best function after the wish's action other than `candidate`, as the directed
    /// session scores the same trials (functions below the ranking's threshold included).
    fn strongest_other(&mut self, w: &Wish, candidate: u32) -> Result<u32, Stop> {
        let r = self.call(
            "session_score",
            &json!({ "wish": w.id, "before_ms": BEFORE_MS, "after_ms": AFTER_MS, "limit": RIVAL_LIMIT }),
        )?;
        r.get("wishes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|x| x.get("wish").and_then(Value::as_str) == Some(w.id.as_str()))
            .flat_map(|x| x.get("functions").and_then(Value::as_array).into_iter().flatten())
            .filter_map(|f| f.get("rva").and_then(parse_rva_value))
            .find(|&rva| rva != candidate && rva != 0)
            .ok_or_else(|| {
                Stop::failed(
                    "no other function ran after the action in the training trials, so there is no rival to test the candidate against: name one with freeze's rival_rva",
                )
            })
    }

    /// `freeze`: the candidate against the rival, committed over the training trials.
    fn freeze(&mut self, candidate: Option<u32>, rival: Option<u32>) -> Result<Value, Stop> {
        let w = self
            .hunt
            .wish
            .clone()
            .ok_or_else(|| Stop::failed("no trials ran: a trials step comes first"))?;
        let (Some(train), Some(plan)) = (self.hunt.train.clone(), self.hunt.plan.clone()) else {
            return Err(Stop::failed(
                "there is no training recording: rank comes first",
            ));
        };
        let candidate = candidate
            .or(self.hunt.candidate)
            .ok_or_else(|| Stop::failed("no candidate: rank found none"))?;
        let rival = rival
            .or(self.hunt.rival)
            .ok_or_else(|| Stop::failed("no rival: rank found none, and the step names none"))?;
        if candidate == rival {
            return Err(Stop::failed(
                "the candidate and the rival are the same function: name another one with candidate_rva or rival_rva",
            ));
        }
        let goal = self.recipe.goal.clone();
        let (hypothesis, alternative, falsifier) = prediction(&w, candidate, rival);
        let r = self.call(
            "trace_freeze",
            &json!({
                "goal_id": goal,
                "recordings_dir": arg_path(&train.dir)?,
                "proposal": {
                    "hypothesis": hypothesis,
                    "alternative": alternative,
                    "falsifier": falsifier,
                    "candidate_rva": candidate,
                    "rival_rva": rival,
                    "training": plan,
                },
            }),
        )?;
        let frozen = r
            .get("frozen")
            .filter(|f| f.get("commitment").is_some_and(Value::is_string))
            .cloned()
            .ok_or_else(|| Stop::failed("trace_freeze gave no frozen experiment"))?;
        let file = format!("{}-experiment.json", train.stem);
        save_plan(&train.dir.join(&file), &frozen)?;
        self.vars.insert("candidate".into(), f64::from(candidate));
        self.vars.insert("rival".into(), f64::from(rival));
        self.hunt.candidate = Some(candidate);
        self.hunt.rival = Some(rival);
        let known = frozen
            .pointer("/frozen/known_traces")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let found = json!({
            "commitment": frozen["commitment"],
            "candidate_rva": hex(candidate),
            "rival_rva": hex(rival),
            "training": train.found(),
            "known_traces": known,
            "experiment_file": format!("{}/{file}", train.rel),
        });
        self.hunt.frozen = Some(frozen);
        Ok(found)
    }

    /// `held_out`: a fresh live session, the wish's trials again, and their recording.
    fn held_out(&mut self, repeats: u32) -> Result<Value, Stop> {
        let w = self
            .hunt
            .wish
            .clone()
            .ok_or_else(|| Stop::failed("no trials ran: a trials step comes first"))?;
        let (Some(train), Some(frozen)) = (self.hunt.train.clone(), self.hunt.frozen.clone())
        else {
            return Err(Stop::failed("nothing is frozen: freeze comes first"));
        };
        let goal = self.recipe.goal.clone();
        let action = w.action.clone().unwrap_or_default();
        let status = self.call("live_session_status", &json!({}))?;
        if status.get("up").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed("no live session is up"));
        }
        let kind = status
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("trace")
            .to_owned();
        let old_pid = self.pid()?;
        self.call(
            "live_session_end",
            &json!({ "reason": format!("action hunt for {goal}: the held-out trials run in a fresh game process with a recording of their own") }),
        )?;
        let up = self.call(
            "live_session_start",
            &json!({
                "kind": kind,
                "reason": format!("action hunt for {goal}: held-out trials of {action} in a fresh game process, recorded apart from the training trials the prediction was frozen on"),
            }),
        )?;
        // A new game process: nothing the runner knew of the old one holds.
        self.believed = None;
        self.fresh = None;
        self.known = false;
        self.watch = None;
        self.seen.clear();
        self.at_scan.clear();
        self.hunted = None;
        let new_pid = self.pid()?;
        if new_pid == old_pid {
            return Err(Stop::failed(format!(
                "the new session reached the same game process (pid {new_pid}): held-out trials need a fresh one"
            )));
        }
        self.pass += 1;
        self.begin_pass()?;
        let trials = self.run_trials(&w, repeats)?;
        let test = self.record(&w, "test")?;
        if test.dir == train.dir {
            return Err(Stop::failed(
                "the fresh session writes to the training session's folder: the held-out recording needs a folder of its own",
            ));
        }
        let known = frozen
            .pointer("/frozen/known_traces")
            .and_then(Value::as_array)
            .is_some_and(|k| k.iter().any(|d| d.as_str() == Some(test.sha256.as_str())));
        if known || test.sha256 == train.sha256 {
            return Err(Stop::failed(
                "the held-out recording is one the prediction already knew",
            ));
        }
        // Preserve both snapshots and publish the held-out bytes in the pinned folder.
        train.snapshot()?;
        let bytes = test.snapshot()?;
        let copy = format!("{}-test.shtrace", train.stem);
        save_new(&train.dir.join(&copy), &bytes)?;
        let found = json!({
            "session": up.get("session"),
            "new_process": true,
            "trials": trials,
            "recording": test.found(),
            "held_out_copy": format!("{}/{copy}", train.rel),
        });
        self.hunt.unseen = unseen_trial(&w, &self.directed_trials()?);
        self.hunt.test = Some(test);
        Ok(found)
    }

    /// Applies the comparison when the game's policy lets the run confirm its own trials and
    /// the screen showed each one. Otherwise the owner reviews the labels, and stays blind to
    /// the comparison until then.
    fn confirm_hunt(&mut self) -> Result<Value, Stop> {
        let (Some(train), Some(mut experiment), Some(test)) =
            (&self.hunt.train, self.hunt.frozen.clone(), &self.hunt.test)
        else {
            return Err(Stop::failed(
                "there are no held-out trials: held_out comes first",
            ));
        };
        experiment["test"] = json!([test.sha256]);
        experiment["labels"] = json!(test.labels);
        let file = format!("{}-confirm.json", train.stem);
        save_plan(&train.dir.join(&file), &experiment)?;
        let plan = format!("{}/{file}", train.rel);
        let args = json!({
            "goal_id": self.recipe.goal,
            "recordings_dir": arg_path(&train.dir)?,
            "plan": experiment,
        });
        // An unreadable policy leaves the review to the owner.
        let own = self
            .server
            .autopilot
            .as_ref()
            .and_then(|mode| mode.policy().ok())
            .is_some_and(|p| p.effective.confirm_own_trials);
        if own && self.hunt.unseen.is_none() {
            self.server.own_trials = Some(args["plan"].clone());
            let r = self.call("trace_confirm", &args);
            self.server.own_trials = None;
            let (found, verdict) = applied_comparison(&r?, &self.recipe.goal, &plan)?;
            self.hunt.applied = Some(verdict);
            return Ok(found);
        }
        let r = self.call("trace_confirm", &args)?;
        let mut pending = pending_comparison(&r, &self.recipe.goal, &plan)?;
        if let Some(why) = self.hunt.unseen.as_ref().filter(|_| own) {
            pending["owner_needed"] = json!(why);
        }
        self.hunt.pending_review = true;
        Ok(pending)
    }

    /// The session's trace as a recording of this hunt in the session's output folder
    /// (`<stem>-<what>.shtrace`), labelled with the wish's counted trials.
    fn record(&mut self, w: &Wish, what: &str) -> Result<Recording, Stop> {
        let (dir, rel) = self.session_out()?;
        let (bytes, trace) = self.trace_now()?;
        let sha256 = file_sha256(&bytes);
        let labels = self.labels(w, &trace, &sha256)?;
        let stem = free_stem(&dir, &self.hunted_goal())?;
        let file = format!("{stem}-{what}.shtrace");
        save_new(&dir.join(&file), &bytes)?;
        Ok(Recording {
            dir,
            rel,
            stem,
            file,
            sha256,
            labels,
        })
    }

    /// The live session's output folder, as AP-11's session record names it
    /// (`selftest_out`, relative to the run folder), and that name.
    fn session_out(&mut self) -> Result<(PathBuf, String), Stop> {
        let st = self.call("live_session_status", &json!({}))?;
        if st.get("up").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed("no live session is up"));
        }
        let rel = st
            .get("selftest_out")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                Stop::failed(
                    "this live session has no output folder of its own (it was attached to a running game), and the action hunt keeps its recordings in the folder the session record names: start a session the self-test or the mission's launcher starts",
                )
            })?
            .to_owned();
        if rel.is_empty()
            || Path::new(&rel)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(Stop::failed(format!(
                "the session record names {rel:?} as its output folder, which is no folder inside the run folder"
            )));
        }
        let run = self
            .server
            .autopilot
            .as_ref()
            .map(|m| m.run_path().to_path_buf())
            .ok_or_else(|| Stop::failed("autopilot mode ended"))?;
        let dir = run.join(&rel);
        std::fs::create_dir_all(&dir).map_err(|e| Stop::failed(format!("{rel}: {e}")))?;
        Ok((dir, rel.replace('\\', "/")))
    }

    /// The session's trace as the recorder has written it, read once it reaches past the
    /// last counted trial's window: its bytes, and what they hold. The file is the one
    /// `live_status` names; each look asks the game again.
    fn trace_now(&mut self) -> Result<(Vec<u8>, Trace), Stop> {
        let need = self
            .directed_trials()?
            .iter()
            .filter(|t| t.counted && !t.voided)
            .map(|t| t.t_ms + LEAD_MS + AFTER_MS)
            .max()
            .unwrap_or(0);
        for look in 0..TRACE_LOOKS {
            if look > 0 {
                self.sleep(TRACE_WAIT);
            }
            let (bytes, trace) = self.read_trace()?;
            if written_until(&trace) >= need {
                return Ok((bytes, trace));
            }
        }
        Err(Stop::failed(
            "the recorder has not written past the last trial yet: the trace ends before its window closes",
        ))
    }

    /// The session's trace as the recorder has written it now. The recorder shares the
    /// file for reading; a record cut off at its end is left out until the next read.
    fn read_trace(&mut self) -> Result<(Vec<u8>, Trace), Stop> {
        let st = self.call("live_status", &json!({}))?;
        let path = st
            .pointer("/session/trace")
            .and_then(Value::as_str)
            .filter(|p| p.to_ascii_lowercase().ends_with(".shtrace"))
            .map(PathBuf::from)
            .ok_or_else(|| {
                Stop::failed(
                    "the game names no trace file: the action hunt needs a live session that records a trace (kind trace)",
                )
            })?;
        std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| Trace::read(&b).map(|t| (b, t)).map_err(|e| e.to_string()))
            .map_err(|e| Stop::failed(format!("the session's trace cannot be read: {e}")))
    }

    /// Every action the directed session sent so far.
    fn directed_trials(&self) -> Result<Vec<TrialRecord>, Stop> {
        self.server
            .live_session
            .as_ref()
            .and_then(|s| s.directed_trials())
            .map(<[_]>::to_vec)
            .ok_or_else(|| Stop::failed("the live session has no directed session"))
    }

    /// The labels of the wish's counted trials in `trace` (the recording `sha256`): each at
    /// its marker, its action as the cohort, its role by the wish. Every action of the
    /// wish needs at least [`MIN_TRIALS`] of them.
    fn labels(&self, w: &Wish, trace: &Trace, sha256: &str) -> Result<Vec<Value>, Stop> {
        let trials = self.directed_trials()?;
        let times = marker_times(trace, &trials);
        let mut labels = Vec::new();
        for (t, at) in trials.iter().zip(times) {
            if !t.counted || t.voided {
                continue;
            }
            let (Some(role), Some(t_ms)) = (role_of(w, &t.action), at) else {
                continue;
            };
            labels.push(json!({
                "trace": sha256,
                "t_ms": t_ms,
                "role": role,
                "cohort": t.action,
                "source": "independent_marker",
                "uncertainty_ms": 0,
            }));
        }
        let have = by_action(&labels);
        let short: Vec<String> = hunted(w)
            .into_iter()
            .filter_map(|a| {
                let n = have.get(&a).copied().unwrap_or(0);
                (u64::try_from(n).unwrap_or(u64::MAX) < u64::from(MIN_TRIALS))
                    .then(|| format!("{a}: {n}"))
            })
            .collect();
        if !short.is_empty() {
            return Err(Stop::failed(format!(
                "the trace holds the markers of too few counted trials ({}): the comparison needs at least {MIN_TRIALS} of each",
                short.join(", ")
            )));
        }
        Ok(labels)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_write_never_publishes_partial_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("test.shtrace");
        let result = publish_snapshot(&dest, |file| {
            file.write_all(b"prefix")?;
            assert!(!dest.exists());
            Err(std::io::Error::other("interrupted"))
        });
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
        save_new(&dest, b"complete").unwrap();
        assert_eq!(std::fs::read(dest).unwrap(), b"complete");
    }

    #[test]
    fn a_competing_plan_is_never_overwritten() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("plan.json");
        let result = publish_snapshot(&dest, |file| {
            file.write_all(b"second")?;
            std::fs::write(&dest, b"first")
        });
        assert!(result.is_err());
        assert!(save_new(&dest, b"third").is_err());
        assert_eq!(std::fs::read(dest).unwrap(), b"first");
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    fn comparison() -> Value {
        json!({
            "goal_id": "goal", "status": "pending", "comparison_only": true,
            "owner_confirmed": false, "replication_id": null, "verified": null,
            "verdict": "supported", "evaluation": {"private": "do not forward"}
        })
    }

    #[test]
    fn a_run_vouches_only_for_actions_the_screen_showed() {
        let w: Wish = serde_json::from_value(json!({
            "id": "ui.map.open", "action": "map.open", "negative": "idle",
            "competing": ["shop.open"], "note": "",
        }))
        .unwrap();
        let trial = |action: &str, from: Value, expected: &str, saw: Value| -> TrialRecord {
            serde_json::from_value(json!({
                "n": 0, "action": action, "from": from, "expected": expected, "t_ms": 0,
                "completed": true, "paused_ms": 0, "refused_clicks": 0, "picture": null,
                "saw": saw, "verdict": null, "counted": true,
            }))
            .unwrap()
        };
        let good = [
            trial("map.open", json!("hud"), "map", json!("map")),
            trial("shop.open", json!("hud"), "shop", json!("shop")),
            trial("idle", json!("hud"), "hud", json!("hud")),
        ];
        assert_eq!(unseen_trial(&w, &good), None);
        for bad in [
            trial("map.open", json!("hud"), UNKNOWN_STATE, json!("map")),
            trial("map.open", json!("hud"), "hud", json!("hud")),
            trial("map.open", Value::Null, "map", json!("map")),
            trial("shop.open", json!("hud"), "shop", Value::Null),
        ] {
            let action = bad.action.clone();
            let mut trials = good.to_vec();
            trials.push(bad);
            let why = unseen_trial(&w, &trials).unwrap();
            assert!(why.contains(&action), "{why}");
            // A trial that is no label is no reason either.
            trials.last_mut().unwrap().counted = false;
            assert_eq!(unseen_trial(&w, &trials), None);
        }
    }

    #[test]
    fn all_comparison_verdicts_give_the_same_pending_result() {
        for verdict in ["supported", "rejected", "insufficient_evidence"] {
            let mut reply = comparison();
            reply["verdict"] = json!(verdict);
            assert_eq!(
                pending_comparison(&reply, "goal", "plan.json").unwrap(),
                json!({
                    "comparison_only": true, "owner_confirmed": false, "replication_id": null,
                    "goal_status": "pending", "experiment_file": "plan.json",
                })
            );
        }
    }

    #[test]
    fn malformed_comparisons_fail_without_echoing_the_response() {
        for (key, value) in [
            ("verdict", json!("unknown")),
            ("verdict", json!("")),
            ("verdict", json!(false)),
            ("owner_confirmed", json!(true)),
            ("comparison_only", json!(false)),
            ("replication_id", json!("rep")),
            ("verified", json!(true)),
            ("status", json!("supported")),
            ("goal_id", json!("other")),
        ] {
            let mut reply = comparison();
            reply[key] = value;
            let error = pending_comparison(&reply, "goal", "plan.json").unwrap_err();
            assert_eq!(
                error.why,
                "expected a comparison awaiting local owner review"
            );
            reply.as_object_mut().unwrap().remove(key);
            assert!(pending_comparison(&reply, "goal", "plan.json").is_err());
        }
    }
}
