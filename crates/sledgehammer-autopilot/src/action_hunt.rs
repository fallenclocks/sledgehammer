//! The action hunt (AP-14): live recipe steps that find the function an action of the run
//! directions runs, with the trace experiment that already exists (`trace_rank`,
//! `trace_freeze`, `trace_confirm`) and the directed session's trials.
//!
//! * `trials {wish, repeats?}`: the directed session's plan for one wish (the action, its
//!   matched negative and its competing actions, interleaved in plan order), each trial
//!   sent with `session_act`, read with an agreed `read_screen` and confirmed with
//!   `session_confirm`. Only the trials the directed session counts are used;
//! * `rank {limit?}`: loads the session's trace (`live_trace`), keeps a copy of it as the
//!   training recording, labels the counted trials at their markers and ranks the leaf
//!   functions with `trace_rank`; the top candidate and the strongest rival go into the
//!   recipe variables `candidate` and `rival`;
//! * `freeze {candidate_rva?, rival_rva?}`: `trace_freeze` with the candidate against the
//!   rival (the ranked ones, or the RVAs the recipe names), committed over the training
//!   trials alone;
//! * `held_out {repeats}`: new trials after the freeze, in a fresh live session with a
//!   recording of its own (`trace_confirm` checks only digests, so a later copy of the
//!   training session's growing trace would pass it while it still holds the training
//!   trials; the comparison wants a fresh recording);
//! * `confirm {}`: `trace_confirm` on the held-out recording; the step passes only when the
//!   verdict is `supported`.
//!
//! Or, in one session: `trials`, `rank` and `verify_now {repeats?, window_ms?}`, once for
//! each goal. `verify_now` makes the ranked function the goal's candidate and tests it at
//! once with an execution canary, on trials sent after the ranking, against the functions
//! ranked next. [`starter_one_session`] builds it for the goals the wishes name.
//!
//! A recipe hunts a value (`memscan` to `confirm_in_fresh_session`) or an action, never
//! both; `goto`, `read_screen` and `action` may stand in either. [`starter_action`] builds
//! the hunt for a goal a wish of the directions names. Plain logic, like
//! [`crate::recipe`]: the runner is `sledgehammer-mcp`'s `recipe` module.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_discover::goals::{Goal, GoalStatus};
use sledgehammer_discover::goals_ops::parse_rva_value;
use sledgehammer_discover::run_directions::{Directions, Wish, ANY_STATE, UNKNOWN_STATE};
use sledgehammer_scan::TargetKind;

use crate::recipe::{
    never_actions, Problem, Recipe, SessionSpec, Step, MAX_CANARY_COMPETING, MAX_CANARY_REPEATS,
    MAX_CANARY_WINDOW_MS, MIN_CANARY_WINDOW_MS, RECIPE_SCHEMA,
};

/// Fewest trials of each role and each control, per split: the comparison's
/// `min_per_role` floor.
pub const MIN_TRIALS: u32 = 5;
/// Most repeats of a `trials` or `held_out` step.
pub const MAX_TRIALS: u32 = 30;
/// How many ranked functions `rank` asks `trace_rank` for by default.
pub const DEFAULT_RANK_LIMIT: u32 = 20;
/// Most ranked functions `rank` may ask for (`trace_rank`'s own limit).
pub const MAX_RANK_LIMIT: u32 = 100;
/// The window before a marker the scorer reads, in milliseconds.
pub const BEFORE_MS: u64 = 1000;
/// The window after a marker the scorer reads, in milliseconds.
pub const AFTER_MS: u64 = 500;
/// Trials each role needs in each split (`criteria.min_per_role`).
pub const MIN_PER_ROLE: u32 = 5;
/// The score the candidate needs (`criteria.min_score`).
pub const MIN_SCORE: f64 = 0.5;
/// How far above the rival the candidate must score (`criteria.min_margin`).
pub const MIN_MARGIN: f64 = 0.2;
/// Most goals one recipe hunts and tests in one session.
pub const MAX_LIVE_GOALS: usize = 8;
/// The start of every file name the hunt writes in a session's output folder.
pub const FILE_PREFIX: &str = "action-hunt";

/// The criteria of the hunt's training plan and comparison: docs/DIFFERENTIAL.md's.
#[must_use]
pub fn criteria() -> Value {
    json!({
        "before_ms": BEFORE_MS,
        "after_ms": AFTER_MS,
        "min_per_role": MIN_PER_ROLE,
        "min_score": MIN_SCORE,
        "min_margin": MIN_MARGIN,
    })
}

/// A function RVA a recipe names: hex like `0x1A2B30`, or a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FnRva(pub u32);

impl Serialize for FnRva {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        format!("{:#x}", self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for FnRva {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(d)?;
        parse_rva_value(&v).map(Self).ok_or_else(|| {
            serde::de::Error::custom(format!(
                "candidate_rva and rival_rva are RVAs like 0x1A2B30, not {v}"
            ))
        })
    }
}

/// The role a trial of `action` plays for `wish` in the comparison: `positive` for the
/// wish's action, `matched_negative` for its negative, `confounder` for a competing
/// action; `None` for any other action (a move on the way).
#[must_use]
pub fn role_of(wish: &Wish, action: &str) -> Option<&'static str> {
    if wish.action.as_deref() == Some(action) {
        Some("positive")
    } else if wish.negative.as_deref() == Some(action) {
        Some("matched_negative")
    } else if wish.competing.iter().any(|c| c == action) {
        Some("confounder")
    } else {
        None
    }
}

/// The three distinct sentences of a frozen prediction: the hypothesis, the alternative
/// and what would falsify it.
#[must_use]
pub fn prediction(wish: &Wish, candidate: u32, rival: u32) -> (String, String, String) {
    let action = wish.action.as_deref().unwrap_or("the action");
    let negative = wish.negative.as_deref().unwrap_or("the negative");
    let competing = wish.competing.join(", ");
    (
        format!(
            "Function {candidate:#x} runs after {action} (wish {}) and not after {negative} or {competing}.",
            wish.id
        ),
        format!(
            "Function {rival:#x}, or what {action} shares with {competing}, accounts for {action} as well as {candidate:#x} does."
        ),
        format!(
            "On fresh held-out trials {candidate:#x} scores below {MIN_SCORE} or less than {MIN_MARGIN} above {rival:#x}."
        ),
    )
}

/// The order checks of the hunt's steps, carried through a recipe's steps.
#[derive(Debug, Default)]
pub(crate) struct Flow {
    trials: bool,
    rank: bool,
    freeze: bool,
    held_out: bool,
    confirm: bool,
    /// Goals tested by a `verify_now` step so far.
    verified: usize,
}

fn repeats_ok(here: &str, repeats: u32) -> Result<(), String> {
    if (MIN_TRIALS..=MAX_TRIALS).contains(&repeats) {
        Ok(())
    } else {
        Err(format!(
            "{here}: repeats is {MIN_TRIALS} to {MAX_TRIALS}: the comparison needs at least {MIN_TRIALS} trials of each role in each split"
        ))
    }
}

/// Checks one step of the hunt (`here` names it): its fields and its place in the order
/// `trials`, `rank`, `freeze`, `held_out`, `confirm`, each at most once. Other steps
/// pass.
pub(crate) fn check_step(here: &str, s: &Step, flow: &mut Flow) -> Result<(), String> {
    let once = |done: bool| {
        if done {
            Err(format!("{here}: a recipe has one {} step", s.kind()))
        } else {
            Ok(())
        }
    };
    match s {
        Step::Trials {
            wish,
            repeats,
            goal_id,
        } => {
            once(flow.trials)?;
            if goal_id
                .as_ref()
                .is_some_and(|g| g.is_empty() || g.trim() != g || g.chars().any(char::is_control))
            {
                return Err(format!("{here}: goal_id is no goal ID"));
            }
            if wish.trim().is_empty() || wish.trim() != wish {
                return Err(format!("{here}: wish names no wish of the directions"));
            }
            if let Some(n) = repeats {
                repeats_ok(here, *n)?;
            }
            flow.trials = true;
        }
        Step::Rank { limit } => {
            once(flow.rank)?;
            if !flow.trials {
                return Err(format!(
                    "{here}: there is nothing to rank yet: a trials step comes first"
                ));
            }
            if limit.is_some_and(|n| n == 0 || n > MAX_RANK_LIMIT) {
                return Err(format!("{here}: limit is 1 to {MAX_RANK_LIMIT}"));
            }
            flow.rank = true;
        }
        Step::Freeze {
            candidate_rva,
            rival_rva,
        } => {
            once(flow.freeze)?;
            if !flow.rank {
                return Err(format!(
                    "{here}: rank comes first: it keeps the training recording the prediction is frozen on"
                ));
            }
            if candidate_rva.is_some_and(|r| r.0 == 0) || rival_rva.is_some_and(|r| r.0 == 0) {
                return Err(format!("{here}: an RVA of 0 is no function"));
            }
            if let (Some(c), Some(r)) = (candidate_rva, rival_rva) {
                if c == r {
                    return Err(format!(
                        "{here}: the candidate and the rival are two different functions"
                    ));
                }
            }
            flow.freeze = true;
        }
        Step::HeldOut { repeats } => {
            once(flow.held_out)?;
            if !flow.freeze {
                return Err(format!(
                    "{here}: freeze comes first: held-out trials are recorded only after the prediction is frozen, and never feed it"
                ));
            }
            repeats_ok(here, *repeats)?;
            flow.held_out = true;
        }
        Step::Confirm {} => {
            once(flow.confirm)?;
            if !flow.held_out {
                return Err(format!(
                    "{here}: there is nothing to confirm on: a held_out step comes first"
                ));
            }
            flow.confirm = true;
        }
        Step::VerifyNow { repeats, window_ms } => {
            if !flow.rank {
                return Err(format!(
                    "{here}: there is no ranked function to test yet: trials and rank come first"
                ));
            }
            if repeats.is_some_and(|n| n == 0 || n > MAX_CANARY_REPEATS) {
                return Err(format!("{here}: repeats is 1 to {MAX_CANARY_REPEATS}"));
            }
            if window_ms
                .is_some_and(|w| !(MIN_CANARY_WINDOW_MS..=MAX_CANARY_WINDOW_MS).contains(&w))
            {
                return Err(format!(
                    "{here}: window_ms is {MIN_CANARY_WINDOW_MS} to {MAX_CANARY_WINDOW_MS}"
                ));
            }
            let verified = flow.verified + 1;
            if verified > MAX_LIVE_GOALS {
                return Err(format!(
                    "{here}: one session tests at most {MAX_LIVE_GOALS} goals"
                ));
            }
            // The next goal starts over with its own trials.
            *flow = Flow {
                verified,
                ..Flow::default()
            };
        }
        _ => {}
    }
    Ok(())
}

/// Whether a step belongs to the action hunt.
#[must_use]
pub const fn is_hunt_step(s: &Step) -> bool {
    matches!(
        s,
        Step::Trials { .. }
            | Step::Rank { .. }
            | Step::Freeze { .. }
            | Step::HeldOut { .. }
            | Step::Confirm {}
            | Step::VerifyNow { .. }
    )
}

/// A recipe hunts a value or an action, not both.
pub(crate) fn check_kinds(steps: &[Step]) -> Result<(), String> {
    let value = steps.iter().any(|s| {
        matches!(
            s,
            Step::Memscan { .. }
                | Step::Narrow { .. }
                | Step::Watch { .. }
                | Step::Promote { .. }
                | Step::ConfirmInFreshSession {}
        )
    });
    if value && steps.iter().any(is_hunt_step) {
        return Err("a recipe hunts a value (memscan, narrow, watch, promote, confirm_in_fresh_session) or an action (trials, rank, freeze, held_out, confirm), not both".into());
    }
    let one_session = steps.iter().any(|s| matches!(s, Step::VerifyNow { .. }));
    if one_session
        && steps.iter().any(|s| {
            matches!(
                s,
                Step::Freeze { .. } | Step::HeldOut { .. } | Step::Confirm {}
            )
        })
    {
        return Err("a recipe tests its candidate in the same session (verify_now) or on held-out trials in a fresh one (freeze, held_out, confirm), not both".into());
    }
    if !one_session
        && steps.iter().any(|s| {
            matches!(
                s,
                Step::Trials {
                    goal_id: Some(_),
                    ..
                }
            )
        })
    {
        return Err("trials takes a goal_id only in a recipe with verify_now steps: a held-out hunt is for the recipe's own goal".into());
    }
    Ok(())
}

/// Checks a `trials` step against the directions: the wish is listed and has an action,
/// a matched negative and a competing action, all of them listed actions that no `never`
/// rule names, and its repeats (the step's, or else the wish's) are within bounds.
pub(crate) fn check_trials_with(
    here: &str,
    wish: &str,
    repeats: Option<u32>,
    d: &Directions,
    never: &BTreeSet<String>,
) -> Result<(), Problem> {
    let w = d.wish(wish).ok_or_else(|| {
        Problem::Invalid(format!(
            "{here}: {wish:?} is not a wish of the directions{}",
            if d.wishes.is_empty() {
                ": they list none".to_owned()
            } else {
                format!(
                    ": one of {}",
                    d.wishes
                        .iter()
                        .map(|w| w.id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        ))
    })?;
    usable(w, d, never).map_err(|e| match e {
        Problem::Invalid(t) => Problem::Invalid(format!("{here}: {t}")),
        Problem::Refused(t) => Problem::Refused(format!("{here}: {t}")),
    })?;
    if repeats.is_none() && !(MIN_TRIALS..=MAX_TRIALS).contains(&w.repeats) {
        return Err(Problem::Invalid(format!(
            "{here}: wish {} asks for {} repeats; give the step a repeats of {MIN_TRIALS} to {MAX_TRIALS}",
            w.id, w.repeats
        )));
    }
    Ok(())
}

/// Whether a wish can be hunted: an action, a negative, a competing action, all listed and
/// none named by a `never` rule.
fn usable(w: &Wish, d: &Directions, never: &BTreeSet<String>) -> Result<(), Problem> {
    let Some(action) = w.action.as_deref() else {
        return Err(Problem::Invalid(format!(
            "wish {} has no action yet: nobody has written down its input",
            w.id
        )));
    };
    let Some(negative) = w.negative.as_deref() else {
        return Err(Problem::Invalid(format!(
            "wish {} names no negative{}: the held-out comparison needs a matched negative (an idle trial from the same state) and a competing action, at least {MIN_TRIALS} trials of each",
            w.id,
            if w.competing.is_empty() {
                " and no competing action"
            } else {
                ""
            }
        )));
    };
    if w.competing.is_empty() {
        return Err(Problem::Invalid(format!(
            "wish {} names no competing action: the held-out comparison needs one (another action from the same state), at least {MIN_TRIALS} trials of it",
            w.id
        )));
    }
    for id in std::iter::once(action)
        .chain(std::iter::once(negative))
        .chain(w.competing.iter().map(String::as_str))
    {
        if d.action(id).is_none() {
            return Err(Problem::Invalid(format!(
                "wish {}: {id:?} is not an action of the directions",
                w.id
            )));
        }
        if never.contains(id) {
            return Err(Problem::Refused(format!(
                "wish {}: a never rule of the directions names {id}, so a recipe never sends it",
                w.id
            )));
        }
    }
    Ok(())
}

/// The canary a `verify_now` step runs for a wish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveCheck {
    /// The screen every trial starts on.
    pub home: String,
    /// The wish's action.
    pub action: String,
    /// The screen the action leads to.
    pub shows: String,
    /// The competing actions that start on `home` and visibly change the screen.
    pub competing: Vec<String>,
}

/// The same-session check of the wish `wish`. The screen must be able to show that each
/// input took effect, or an input the game ignored would pass for a clean control.
///
/// # Errors
/// The wish's action or all its competing actions start elsewhere or show no change.
pub fn live_check(
    wish: &str,
    d: &Directions,
    never: &BTreeSet<String>,
) -> Result<LiveCheck, String> {
    let w = d
        .wish(wish)
        .ok_or_else(|| format!("{wish:?} is not a wish of the directions"))?;
    usable(w, d, never).map_err(|p| p.text().to_owned())?;
    let id = w.action.as_deref().unwrap_or_default();
    let action = d
        .action(id)
        .ok_or_else(|| format!("{id:?} is not an action of the directions"))?;
    let home = if action.from == ANY_STATE {
        d.start.clone()
    } else {
        action.from.clone()
    };
    if action.to == UNKNOWN_STATE || action.to == home {
        return Err(format!(
            "wish {wish}: {id} leads to no other screen the directions name, so the screen cannot show that it took effect, and verify_now needs that: use the held-out hunt"
        ));
    }
    let competing: Vec<String> = w
        .competing
        .iter()
        .filter_map(|c| d.action(c))
        .filter(|c| c.id != id && (c.from == home || c.from == ANY_STATE))
        .filter(|c| c.to != UNKNOWN_STATE && c.to != home)
        .map(|c| c.id.clone())
        .take(MAX_CANARY_COMPETING)
        .collect();
    if competing.is_empty() {
        return Err(format!(
            "wish {wish}: no competing action starts on {home} and leads to another screen the directions name, and verify_now needs one: use the held-out hunt"
        ));
    }
    Ok(LiveCheck {
        home,
        action: id.to_owned(),
        shows: action.to.clone(),
        competing,
    })
}

/// How a goal found its wish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Matched {
    /// The wish has the goal's ID.
    WishId,
    /// The wish names the goal's capability domain, and no other wish with an action
    /// does.
    Domain,
}

/// The wish of the directions that names `goal`: the one with its ID, else the one wish
/// with an action whose domain is the goal's capability domain. `Ok(None)` when no wish
/// names it.
///
/// # Errors
/// More than one wish with an action names the goal's domain.
pub fn matching_wish<'a>(
    goal: &Goal,
    d: &'a Directions,
) -> Result<Option<(&'a Wish, Matched)>, String> {
    if let Some(w) = d.wish(&goal.id) {
        return Ok(Some((w, Matched::WishId)));
    }
    let same: Vec<&Wish> = d
        .wishes
        .iter()
        .filter(|w| {
            w.action.is_some()
                && !w.domain.is_empty()
                && w.domain.eq_ignore_ascii_case(&goal.domain)
        })
        .collect();
    match same.as_slice() {
        [] => Ok(None),
        [w] => Ok(Some((w, Matched::Domain))),
        many => Err(format!(
            "{} wishes of the directions name the domain {} of goal {} ({}): write the recipe for one of them, with its ID as the trials step's wish",
            many.len(),
            goal.domain,
            goal.id,
            many.iter().map(|w| w.id.as_str()).collect::<Vec<_>>().join(", ")
        )),
    }
}

/// The starter action hunt and what it was built from.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ActionStarter {
    /// The recipe.
    pub recipe: Recipe,
    /// How the goal found its wish.
    pub matched: Matched,
    /// The wish.
    pub wish: String,
    /// The wish's action.
    pub action: String,
    /// Its matched negative.
    pub negative: String,
    /// Its competing actions.
    pub competing: Vec<String>,
    /// Trials of each role, in training and held out.
    pub repeats: u32,
    /// Why the repeats differ from the wish's, when they do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The starter action hunt for `goal`, a function goal that a wish of the run directions
/// names (by its ID, else by the goal's capability domain): the wish's trials with its
/// negative and competing actions, rank, freeze, the same number of held-out trials in a
/// fresh session, and confirm. It works from the state the wish's action starts in.
///
/// # Errors
/// Why there is no starter: the goal is no function goal, no wish (or more than one by
/// domain) names it, or the wish has no action, negative or competing action, or one a
/// `never` rule names. The model then writes its own recipe.
pub fn starter_action(goal: &Goal, d: &Directions) -> Result<ActionStarter, String> {
    if goal.kind != TargetKind::Function {
        return Err(format!(
            "goal {} is a {} goal, and an action hunt finds a function",
            goal.id,
            goal.kind.as_str()
        ));
    }
    let (w, matched) = matching_wish(goal, d)?.ok_or_else(|| {
        format!(
            "no wish of the run directions names goal {} (by its ID, or by its domain {}), so there is no starter action hunt",
            goal.id, goal.domain
        )
    })?;
    usable(w, d, &never_actions(d)).map_err(|p| p.text().to_owned())?;
    let action = w.action.clone().unwrap_or_default();
    let negative = w.negative.clone().unwrap_or_default();
    let from = d
        .action(&action)
        .map(|a| a.from.clone())
        .filter(|f| f != ANY_STATE)
        .unwrap_or_else(|| d.start.clone());
    let repeats = w.repeats.clamp(MIN_TRIALS, MAX_TRIALS);
    let note = (repeats != w.repeats).then(|| {
        format!(
            "wish {} asks for {} repeats; the hunt takes {repeats}, as it needs {MIN_TRIALS} to {MAX_TRIALS}",
            w.id, w.repeats
        )
    });
    let recipe = Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal: goal.id.clone(),
        session: SessionSpec { screen: from },
        steps: vec![
            Step::Trials {
                wish: w.id.clone(),
                repeats: Some(repeats),
                goal_id: None,
            },
            Step::Rank { limit: None },
            Step::Freeze {
                candidate_rva: None,
                rival_rva: None,
            },
            Step::HeldOut { repeats },
            Step::Confirm {},
        ],
    };
    recipe.check()?;
    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
    Ok(ActionStarter {
        recipe,
        matched,
        wish: w.id.clone(),
        action,
        negative,
        competing: w.competing.clone(),
        repeats,
        note,
    })
}

/// The one-session hunt for `goals`: for each its trials, the ranking and `verify_now`, at
/// most [`MAX_LIVE_GOALS`] of them. Answers the recipe and why each goal left out was.
/// Goals that share actions share trials: the directed session counts those already sent.
///
/// # Errors
/// No goal can be hunted in one session.
pub fn starter_one_session(
    goals: &[&Goal],
    d: &Directions,
) -> Result<(Recipe, Vec<(String, String)>), String> {
    let never = never_actions(d);
    let mut left_out = Vec::new();
    let mut steps = Vec::new();
    let mut first: Option<(String, String)> = None;
    let mut taken = 0;
    for goal in goals {
        let hunt = || -> Result<(String, LiveCheck, u32), String> {
            if taken == MAX_LIVE_GOALS {
                return Err(format!(
                    "one session tests at most {MAX_LIVE_GOALS} goals: ask again after this one"
                ));
            }
            if goal.kind != TargetKind::Function {
                return Err(format!(
                    "a {} goal, and an action hunt finds a function",
                    goal.kind.as_str()
                ));
            }
            if !matches!(goal.status, GoalStatus::Pending | GoalStatus::Lead) {
                return Err(format!("already {}", goal.status.as_str()));
            }
            let (w, _) =
                matching_wish(goal, d)?.ok_or("no wish of the run directions names this goal")?;
            let check = live_check(&w.id, d, &never)?;
            Ok((w.id.clone(), check, w.repeats.clamp(MIN_TRIALS, MAX_TRIALS)))
        };
        match hunt() {
            Ok((wish, check, repeats)) => {
                taken += 1;
                first.get_or_insert_with(|| (goal.id.clone(), check.home));
                steps.extend([
                    Step::Trials {
                        wish,
                        repeats: Some(repeats),
                        goal_id: Some(goal.id.clone()),
                    },
                    Step::Rank { limit: None },
                    Step::VerifyNow {
                        repeats: None,
                        window_ms: None,
                    },
                ]);
            }
            Err(why) => left_out.push((goal.id.clone(), why)),
        }
    }
    let Some((goal, screen)) = first else {
        return Err(if left_out.is_empty() {
            "no goal to hunt".to_owned()
        } else {
            left_out
                .iter()
                .map(|(g, why)| format!("{g}: {why}"))
                .collect::<Vec<_>>()
                .join("; ")
        });
    };
    let recipe = Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal,
        session: SessionSpec { screen },
        steps,
    };
    recipe.check()?;
    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
    Ok((recipe, left_out))
}

impl Recipe {
    /// Whether the recipe tests what it ranks in the same session.
    #[must_use]
    pub fn verifies_now(&self) -> bool {
        self.steps
            .iter()
            .any(|s| matches!(s, Step::VerifyNow { .. }))
    }

    /// Whether the recipe hunts an action (it has a step of the action hunt).
    #[must_use]
    pub fn hunts_action(&self) -> bool {
        self.steps.iter().any(is_hunt_step)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sledgehammer_discover::goals::{GoalSource, GoalStatus, Playbook};

    use super::*;

    fn directions(wishes: &Value, never: &Value) -> Directions {
        Directions::parse(
            json!({
                "schema": "sledgehammer.run-directions/1",
                "id": "hunt-test",
                "version": 1,
                "maintained_in": "the action hunt tests",
                "game": { "title": "test-hunt", "exe": "Hunt.exe" },
                "mode": "Single player.",
                "never": never,
                "states": [
                    { "id": "title", "looks_like": "The title menu." },
                    { "id": "world", "looks_like": "The game world." },
                    { "id": "map", "looks_like": "The map." },
                    { "id": "bag", "looks_like": "The bag." }
                ],
                "start": "world",
                "boot": "title",
                "actions": [
                    { "id": "continue", "from": "title", "to": "world", "steps": [{ "press": "ENTER" }], "settle_ms": 500 },
                    { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 500 },
                    { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "M" }], "settle_ms": 500 },
                    { "id": "bag.open", "from": "world", "to": "bag", "steps": [{ "press": "I" }], "settle_ms": 500 },
                    { "id": "bag.close", "from": "bag", "to": "world", "steps": [{ "press": "I" }], "settle_ms": 500 },
                    { "id": "jump", "from": "world", "to": "world", "steps": [{ "press": "SPACE" }], "settle_ms": 500 },
                    { "id": "idle", "from": "world", "to": "world", "steps": [], "settle_ms": 500 }
                ],
                "wishes": wishes,
                "values": []
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap()
    }

    fn map_wish() -> Value {
        json!({ "id": "ui.map.open", "action": "map.open", "repeats": 6, "negative": "idle", "competing": ["bag.open"], "domain": "cap.ui", "note": "Mods add map markers." })
    }

    fn goal(id: &str, domain: &str, kind: TargetKind) -> Goal {
        Goal {
            id: id.into(),
            title: id.into(),
            description: String::new(),
            domain: domain.into(),
            kind,
            source: GoalSource::Custom,
            playbook: Playbook::ActionTrace,
            status: GoalStatus::Pending,
            depends_on: Vec::new(),
            candidate: None,
            evidence: Vec::new(),
            hold_reason: None,
            held_from_build: None,
            held_approval: None,
            approval: None,
        }
    }

    fn recipe(steps: &Value) -> Value {
        json!({
            "schema": RECIPE_SCHEMA,
            "goal": "ui.map.open",
            "session": { "screen": "world" },
            "steps": steps,
        })
    }

    fn hunt() -> Value {
        json!([
            { "do": "trials", "wish": "ui.map.open", "repeats": 6 },
            { "do": "rank" },
            { "do": "freeze" },
            { "do": "held_out", "repeats": 6 },
            { "do": "confirm" }
        ])
    }

    fn err(v: &Value) -> String {
        Recipe::from_value(v).unwrap_err()
    }

    #[test]
    fn the_starter_hunts_the_wish_with_its_negative_and_competing_actions() {
        let d = directions(&json!([map_wish()]), &json!([]));
        let s = starter_action(&goal("ui.map.open", "cap.ui", TargetKind::Function), &d).unwrap();
        assert_eq!(s.matched, Matched::WishId);
        assert_eq!(
            (s.wish.as_str(), s.action.as_str(), s.negative.as_str()),
            ("ui.map.open", "map.open", "idle")
        );
        assert_eq!(s.competing, ["bag.open"]);
        assert_eq!(s.repeats, 6);
        assert!(s.note.is_none());
        assert_eq!(json!(s.recipe), recipe(&hunt()));
        assert!(s.recipe.hunts_action());
        // trials 6, rank, freeze, held_out 6, confirm.
        assert_eq!(s.recipe.expanded_len(), 15);
        assert_eq!(json!(s)["matched"], "wish_id");
    }

    #[test]
    fn the_starter_matches_the_domain_when_no_wish_has_the_goal_id() {
        let d = directions(&json!([map_wish()]), &json!([]));
        let s = starter_action(&goal("ui.atlas", "cap.ui", TargetKind::Function), &d).unwrap();
        assert_eq!(s.matched, Matched::Domain);
        assert_eq!(s.wish, "ui.map.open");
        assert_eq!(s.recipe.goal, "ui.atlas");
        // Two wishes of the domain: the model names one.
        let mut bag = map_wish();
        bag["id"] = json!("ui.bag.open");
        bag["action"] = json!("bag.open");
        bag["competing"] = json!(["map.open"]);
        let d = directions(&json!([map_wish(), bag]), &json!([]));
        let why =
            starter_action(&goal("ui.atlas", "cap.ui", TargetKind::Function), &d).unwrap_err();
        assert!(why.contains("ui.map.open, ui.bag.open"), "{why}");
        // No wish of the domain, and no wish with the ID.
        let why = starter_action(&goal("player.jump", "cap.player", TargetKind::Function), &d)
            .unwrap_err();
        assert!(
            why.contains("no wish of the run directions names goal player.jump"),
            "{why}"
        );
        assert_eq!(
            matching_wish(&goal("player.jump", "cap.player", TargetKind::Function), &d),
            Ok(None)
        );
    }

    #[test]
    fn the_starter_says_why_there_is_none() {
        let f = |id| goal(id, "cap.ui", TargetKind::Function);
        // No controls.
        let d = directions(
            &json!([{ "id": "ui.map.open", "action": "map.open", "note": "Markers." }]),
            &json!([]),
        );
        let why = starter_action(&f("ui.map.open"), &d).unwrap_err();
        assert!(
            why.contains("names no negative and no competing action"),
            "{why}"
        );
        // A negative and no competing action.
        let d = directions(
            &json!([{ "id": "ui.map.open", "action": "map.open", "negative": "idle", "note": "Markers." }]),
            &json!([]),
        );
        let why = starter_action(&f("ui.map.open"), &d).unwrap_err();
        assert!(why.contains("names no competing action"), "{why}");
        // No action yet.
        let d = directions(
            &json!([{ "id": "ui.map.open", "note": "Markers." }]),
            &json!([]),
        );
        let why = starter_action(&f("ui.map.open"), &d).unwrap_err();
        assert!(why.contains("has no action yet"), "{why}");
        // A never rule names a control.
        let d = directions(
            &json!([map_wish()]),
            &json!(["Never use bag.open in a test."]),
        );
        let why = starter_action(&f("ui.map.open"), &d).unwrap_err();
        assert!(
            why.contains("a never rule of the directions names bag.open"),
            "{why}"
        );
        // A goal that is no function.
        let d = directions(&json!([map_wish()]), &json!([]));
        let why = starter_action(&goal("ui.map.open", "cap.ui", TargetKind::Data), &d).unwrap_err();
        assert!(why.contains("an action hunt finds a function"), "{why}");
    }

    #[test]
    fn the_starter_keeps_repeats_within_what_the_hunt_takes() {
        let mut w = map_wish();
        w["repeats"] = json!(2);
        let d = directions(&json!([w]), &json!([]));
        let s = starter_action(&goal("ui.map.open", "cap.ui", TargetKind::Function), &d).unwrap();
        assert_eq!(s.repeats, MIN_TRIALS);
        assert!(s.note.unwrap().contains("asks for 2 repeats"));
        let mut w = map_wish();
        w["repeats"] = json!(80);
        let d = directions(&json!([w]), &json!([]));
        let s = starter_action(&goal("ui.map.open", "cap.ui", TargetKind::Function), &d).unwrap();
        assert_eq!(s.repeats, MAX_TRIALS);
        // A trials step without repeats takes the wish's, which must be in bounds too.
        let mut steps = hunt();
        steps[0] = json!({ "do": "trials", "wish": "ui.map.open" });
        let r = Recipe::from_value(&recipe(&steps)).unwrap();
        let why = r.check_with(&d).unwrap_err();
        assert!(why.text().contains("asks for 80 repeats"), "{why}");
    }

    #[test]
    fn the_hunt_runs_in_order_each_step_once() {
        assert!(Recipe::from_value(&recipe(&hunt())).is_ok());
        // Rank, freeze, held-out trials and confirm need what comes before them.
        let cut = |drop: usize| {
            let mut steps = hunt().as_array().unwrap().clone();
            steps.remove(drop);
            recipe(&Value::Array(steps))
        };
        assert!(err(&cut(0)).contains("a trials step comes first"));
        assert!(err(&cut(1)).contains("rank comes first"));
        assert!(err(&cut(2)).contains("freeze comes first"));
        assert!(err(&cut(3)).contains("a held_out step comes first"));
        // Held-out trials before the freeze would feed the prediction: refused.
        let mut steps = hunt().as_array().unwrap().clone();
        steps.swap(2, 3);
        let why = err(&recipe(&Value::Array(steps)));
        assert!(
            why.contains("step 3 (held_out): freeze comes first"),
            "{why}"
        );
        assert!(why.contains("never feed it"), "{why}");
        // A second rank or freeze after the held-out trials: refused.
        for again in [json!({ "do": "rank" }), json!({ "do": "freeze" })] {
            let mut steps = hunt().as_array().unwrap().clone();
            steps.insert(4, again);
            let why = err(&recipe(&Value::Array(steps)));
            assert!(
                why.contains("step 5") && why.contains("a recipe has one"),
                "{why}"
            );
        }
        // A recipe may stop after the rank, or after the freeze.
        let steps = hunt().as_array().unwrap()[..2].to_vec();
        assert!(Recipe::from_value(&recipe(&Value::Array(steps))).is_ok());
    }

    #[test]
    fn the_hunt_fields_are_closed_and_bounded() {
        let with = |i: usize, step: Value| {
            let mut steps = hunt();
            steps[i] = step;
            recipe(&steps)
        };
        let why = err(&with(
            0,
            json!({ "do": "trials", "wish": "ui.map.open", "times": 3 }),
        ));
        assert!(why.contains("unknown field"), "{why}");
        let why = err(&with(
            0,
            json!({ "do": "trials", "wish": "ui.map.open", "repeats": 4 }),
        ));
        assert!(why.contains("repeats is 5 to 30"), "{why}");
        let why = err(&with(3, json!({ "do": "held_out", "repeats": 31 })));
        assert!(why.contains("repeats is 5 to 30"), "{why}");
        let why = err(&with(3, json!({ "do": "held_out" })));
        assert!(why.contains("missing field"), "{why}");
        let why = err(&with(0, json!({ "do": "trials", "wish": "" })));
        assert!(why.contains("wish names no wish"), "{why}");
        let why = err(&with(1, json!({ "do": "rank", "limit": 0 })));
        assert!(why.contains("limit is 1 to 100"), "{why}");
        let why = err(&with(
            2,
            json!({ "do": "freeze", "candidate_rva": "0x1600", "rival_rva": 5632 }),
        ));
        assert!(why.contains("two different functions"), "{why}");
        let why = err(&with(2, json!({ "do": "freeze", "candidate_rva": "here" })));
        assert!(why.contains("RVAs like 0x1A2B30"), "{why}");
        let why = err(&with(4, json!({ "do": "confirm", "verdict": "supported" })));
        assert!(why.contains("unknown field"), "{why}");
        let ok = Recipe::from_value(&with(
            2,
            json!({ "do": "freeze", "candidate_rva": "0x1600", "rival_rva": "0x1700" }),
        ))
        .unwrap();
        assert_eq!(
            json!(ok)["steps"][2],
            json!({ "do": "freeze", "candidate_rva": "0x1600", "rival_rva": "0x1700" })
        );
        // The hunt's steps stand at the top only.
        let v = json!({
            "schema": RECIPE_SCHEMA,
            "goal": "player.money",
            "session": { "screen": "world" },
            "steps": [
                { "do": "read_screen", "value": "player.money", "as": "v0" },
                { "do": "memscan", "filter": "exact", "value": "$v0", "type": "i32" },
                { "do": "narrow", "until_at_most": 1, "max_rounds": 2, "each_round": [
                    { "do": "trials", "wish": "ui.map.open" },
                    { "do": "memscan", "filter": "changed" }
                ]}
            ]
        });
        assert!(err(&v).contains("each_round holds only"));
        // Never a value hunt and an action hunt in one recipe.
        let mut steps = hunt().as_array().unwrap().clone();
        steps.insert(
            0,
            json!({ "do": "memscan", "filter": "any", "type": "i32" }),
        );
        let why = err(&recipe(&Value::Array(steps)));
        assert!(why.contains("not both"), "{why}");
        // goto, read_screen and action may stand in an action hunt.
        let mut steps = hunt().as_array().unwrap().clone();
        steps.insert(0, json!({ "do": "goto", "state": "world" }));
        steps.insert(2, json!({ "do": "action", "id": "jump" }));
        assert!(Recipe::from_value(&recipe(&Value::Array(steps))).is_ok());
    }

    #[test]
    fn the_directions_decide_the_wish() {
        let d = directions(&json!([map_wish()]), &json!([]));
        let ok = Recipe::from_value(&recipe(&hunt())).unwrap();
        assert!(ok.check_with(&d).is_ok());
        let mut steps = hunt();
        steps[0]["wish"] = json!("ui.bag.open");
        let r = Recipe::from_value(&recipe(&steps)).unwrap();
        let why = r.check_with(&d).unwrap_err();
        assert!(matches!(why, Problem::Invalid(_)));
        assert!(
            why.text()
                .contains("step 1 (trials): \"ui.bag.open\" is not a wish"),
            "{why}"
        );
        // A never rule that names a control refuses the step before any input.
        let d = directions(&json!([map_wish()]), &json!(["Never press idle for long."]));
        let why = ok.check_with(&d).unwrap_err();
        assert!(matches!(why, Problem::Refused(_)), "{why}");
        assert!(why.text().starts_with("step 1 (trials): "), "{why}");
    }

    #[test]
    fn roles_and_the_prediction_follow_the_wish() {
        let w: Wish = serde_json::from_value(map_wish()).unwrap();
        assert_eq!(role_of(&w, "map.open"), Some("positive"));
        assert_eq!(role_of(&w, "idle"), Some("matched_negative"));
        assert_eq!(role_of(&w, "bag.open"), Some("confounder"));
        assert_eq!(role_of(&w, "map.close"), None);
        let (h, a, f) = prediction(&w, 0x1600, 0x1700);
        let all: BTreeSet<String> = [&h, &a, &f].iter().map(|s| s.to_lowercase()).collect();
        assert_eq!(all.len(), 3);
        assert!([&h, &a, &f].iter().all(|s| !s.is_empty() && s.len() <= 512));
        assert!(h.contains("0x1600") && a.contains("0x1700") && f.contains("0x1700"));
        assert_eq!(criteria()["min_per_role"], 5);
    }
}
