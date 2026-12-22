//! Following the run's own plan.
//!
//! The first pass writes `keystone-plan.json` ([`crate::keystone`]): every open goal in one
//! of five phases, from offline work through menus and numbers to the game world.
//! [`stand`] reads it back against the goals and the journal as they are now, and says for
//! every goal whether it is finished, waiting for a decision, ready to be tested in the
//! game, tried often enough, or blocked, and on what. Numbers on screen are played before
//! menus, because they are the quickest exact evidence ([`PLAY_ORDER`]). The first phase in
//! that order with a ready goal is where the run is, and [`PlanStanding::next`] is the exact recipe to run there.
//!
//! Nothing is kept in memory or in a file of its own: a run that was paused or crashed
//! stands exactly where its goals and journal say. The MCP server's `plan_next` answers a
//! standing, and `follow_plan` runs one recipe after another from it.
//!
//! How a goal is tested, the cheapest first:
//!
//! | Road | For |
//! | --- | --- |
//! | `one_session` | function goals a wish names, found and tested in the session that is up, several at once |
//! | `canary` | a function goal that already has a candidate |
//! | `values_hunt` | several numbers on screen, hunted together in the session that is up |
//! | `value_hunt` | a number on screen that a listed action changes |
//! | `walking_value_hunt` | a number the game world changes ([`crate::roam`]) |
//! | `held_out_hunt` | a wish whose action the screen cannot confirm; it restarts the game |
//!
//! A goal gets [`MAX_TRIES`] recipes per run, so one that does not work cannot use up the
//! session.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::Path;

use serde::Serialize;
use sledgehammer_discover::goals::{Goal, GoalCatalog, GoalStatus};
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_scan::TargetKind;

use crate::action_hunt::{live_check, matching_wish, starter_action, starter_one_session};
use crate::action_hunt::{Matched, MAX_LIVE_GOALS};
use crate::journal::{Entry, Status};
use crate::keystone::{
    build_keystone_plan, phase_in_game, KeystonePlan, PlaybookPhase, KEYSTONE_PLAN_FILE,
    KEYSTONE_PLAN_SCHEMA,
};
use crate::recipe::{
    never_actions, starter, starter_canary, starter_values, CanaryMode, Recipe, Step, RECIPE_LINE,
    RECIPE_STEP_LINE,
};

/// Schema of a standing.
pub const PLAN_STANDING_SCHEMA: &str = "sledgehammer.plan-standing/1";
/// Recipes one goal gets in a run before the plan moves on without it.
pub const MAX_TRIES: u32 = 2;
/// The order the phases are played in.
pub const PLAY_ORDER: [u8; 5] = [0, 2, 1, 3, 4];
/// Largest plan file read.
const MAX_PLAN_BYTES: u64 = 16 * 1024 * 1024;
/// Goals [`PlanStanding::prompt_lines`] names per phase.
const NAMED: usize = 6;
/// Words of a goal's ID that say its function runs all the time, so that a plain count of
/// its calls says something about it.
const ALWAYS_RUNNING: [&str; 4] = ["tick", "update", "render", "frame"];

/// Where a goal stands in the plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalState {
    /// Approved.
    Done,
    /// Held.
    Held,
    /// The game has answered; the evidence waits for a judgement or the owner.
    Decide,
    /// A recipe can test it now.
    Ready,
    /// It had its recipes in this run, and none proved it.
    Tried,
    /// Nothing can test it yet; `why` says what is missing.
    Blocked,
}

/// How a ready goal is tested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Road {
    /// Found and tested in the session that is up.
    OneSession,
    /// Its candidate's calls are counted.
    Canary,
    /// Several numbers listed actions change, in one hunt.
    ValuesHunt,
    /// A number a listed action changes.
    ValueHunt,
    /// A number the game world changes while the player walks about.
    WalkingValueHunt,
    /// The held-out hunt, with a fresh game process.
    HeldOutHunt,
}

/// One goal of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoalStanding {
    /// The goal.
    pub id: String,
    /// Where it stands.
    pub state: GoalState,
    /// How it is tested, when it is ready.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub road: Option<Road>,
    /// Recipes it had in this run.
    pub tries: u32,
    /// Why it stands there.
    pub why: String,
}

/// One phase of the plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PhaseStanding {
    /// `0..=4`.
    pub phase_index: u8,
    /// The phase's ID.
    pub id: &'static str,
    /// Its title.
    pub title: &'static str,
    /// Its goals, in the plan's order.
    pub goals: Vec<GoalStanding>,
}

impl PhaseStanding {
    /// How many of its goals stand at `state`.
    #[must_use]
    pub fn count(&self, state: GoalState) -> usize {
        self.goals.iter().filter(|g| g.state == state).count()
    }
}

/// The recipe the plan runs next.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NextWork {
    /// The phase it belongs to.
    pub phase_index: u8,
    /// How it tests its goals.
    pub road: Road,
    /// The goals it tests.
    pub goals: Vec<String>,
    /// The recipe, ready for `run_recipe`.
    pub recipe: Recipe,
}

/// The plan against the goals and the journal as they are now.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlanStanding {
    /// Always [`PLAN_STANDING_SCHEMA`].
    pub schema: &'static str,
    /// The build the plan is for.
    pub build: String,
    /// Whether the first pass's plan was read; otherwise it was made again from the goals.
    pub plan_read: bool,
    /// The first phase, in [`PLAY_ORDER`], with a goal ready to be tested.
    pub current_phase: Option<u8>,
    /// The phases, in order.
    pub phases: Vec<PhaseStanding>,
    /// What to run next, when a goal is ready.
    pub next: Option<NextWork>,
}

impl PlanStanding {
    /// How many goals of the plan stand at `state`.
    #[must_use]
    pub fn count(&self, state: GoalState) -> usize {
        self.phases.iter().map(|p| p.count(state)).sum()
    }

    /// Where `goal` stands.
    #[must_use]
    pub fn goal(&self, goal: &str) -> Option<&GoalStanding> {
        self.phases
            .iter()
            .flat_map(|p| &p.goals)
            .find(|g| g.id == goal)
    }

    /// The plan for the lead model's prompt: one line per phase with open goals.
    #[must_use]
    pub fn prompt_lines(&self) -> String {
        let mut out = String::from("The run's plan, phase by phase:\n");
        for p in &self.phases {
            let mut parts = Vec::new();
            for (state, word) in [
                (GoalState::Ready, "ready to test"),
                (GoalState::Decide, "waiting for a judgement"),
                (GoalState::Tried, "tried without proof"),
                (GoalState::Blocked, "blocked"),
            ] {
                let ids: Vec<&str> = p
                    .goals
                    .iter()
                    .filter(|g| g.state == state)
                    .map(|g| g.id.as_str())
                    .collect();
                if ids.is_empty() {
                    continue;
                }
                let more = ids.len().saturating_sub(NAMED);
                let mut part = format!(
                    "{} {word} ({}",
                    ids.len(),
                    ids[..ids.len() - more].join(", ")
                );
                if more > 0 {
                    let _ = write!(part, " and {more} more");
                }
                part.push(')');
                parts.push(part);
            }
            if !parts.is_empty() {
                let here = if self.current_phase == Some(p.phase_index) {
                    " <- the run is here"
                } else {
                    ""
                };
                let _ = writeln!(out, "- {}: {}{here}", p.title, parts.join("; "));
            }
        }
        out
    }
}

/// What the journal says of the recipes a goal had in this run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Tries {
    count: u32,
    /// One got the held-out trials compared, which answers for good.
    compared: bool,
    /// A rule refused it, which is final.
    refused: bool,
    /// How the latest one ended, when it did not.
    last: Option<String>,
}

/// The recipes each goal had: a recipe counts for the goals its steps worked on, so a hunt
/// that stopped at its first goal leaves the later ones untried. A recipe the owner's pause
/// cut short counts for none, and a refusal by a rule counts against the goal it stopped at.
fn tries(entries: &[Entry]) -> BTreeMap<String, Tries> {
    struct Open {
        goals: BTreeSet<String>,
        /// The goal the latest step was about.
        latest: Option<String>,
        paused: bool,
        /// The live session was over, or the game on no known screen: neither says
        /// anything about the goal.
        elsewhere: bool,
        /// It compared held-out trials.
        compared: bool,
    }
    fn close(open: Option<Open>, end: Option<&Entry>, out: &mut BTreeMap<String, Tries>) {
        let Some(open) = open.filter(|o| !o.paused) else {
            return;
        };
        let refused = end.is_some_and(|e| e.status == Status::Refused) && !open.elsewhere;
        for goal in open.goals {
            let last = open.latest.as_ref() == Some(&goal);
            let t = out.entry(goal).or_default();
            t.refused |= refused && last;
            t.count += 1;
            t.compared |= open.compared && end.is_some_and(|e| e.status == Status::Done);
            t.last = Some(match end {
                Some(e) => e.note.clone().unwrap_or_else(|| e.status.as_str().into()),
                None => "cut short".to_owned(),
            });
        }
    }
    let mut out = BTreeMap::new();
    let mut open: Option<Open> = None;
    for e in entries {
        if e.step == RECIPE_LINE {
            if e.status == Status::Started {
                close(open.take(), None, &mut out);
                open = Some(Open {
                    goals: e.goal.iter().cloned().collect(),
                    latest: e.goal.clone(),
                    paused: false,
                    elsewhere: false,
                    compared: false,
                });
            } else {
                close(open.take(), Some(e), &mut out);
            }
        } else if e.step == RECIPE_STEP_LINE {
            if let Some(o) = &mut open {
                if let Some(g) = &e.goal {
                    o.goals.insert(g.clone());
                    o.latest = Some(g.clone());
                }
                let note = e.note.as_deref().unwrap_or_default();
                o.paused |= note == "refused by the halt";
                o.elsewhere |= matches!(
                    note,
                    "refused by the live gate" | "refused by the screen gate"
                );
                o.compared |= e.tool.as_deref() == Some("trace_confirm");
            }
        }
    }
    close(open, None, &mut out);
    out
}

/// How `goal` can be tested in the game now, or what is missing.
fn road(goal: &Goal, d: Option<&Directions>) -> Result<Road, String> {
    let Some(d) = d else {
        return Err(
            "the mission names no run directions, so nothing in the game can be tried".into(),
        );
    };
    if let Some(v) = d.values.iter().find(|v| v.id == goal.id) {
        return match starter(&goal.id, d) {
            Ok(_) => Ok(Road::ValueHunt),
            Err(_) if v.while_walking.is_some() => {
                crate::roam::starter(&goal.id, d).map(|_| Road::WalkingValueHunt)
            }
            Err(why) => Err(why),
        };
    }
    if goal.kind != TargetKind::Function {
        return Err(match goal.kind {
            TargetKind::FieldOffset => {
                "the run directions list no value with this ID: add one that says where the screen shows it and what changes it".into()
            }
            _ => "no starter recipe finds this kind of goal: it needs offline work, or a recipe of your own (verify_table, probe_field)".into(),
        });
    }
    let wish = matching_wish(goal, d)?;
    if goal.candidate.as_ref().is_some_and(|c| c.rva.is_some()) {
        let recipe = starter_canary(goal, d, &[])?;
        let mode = recipe.steps.iter().find_map(|s| match s {
            Step::Canary { mode, .. } => Some(*mode),
            _ => None,
        });
        let id = goal.id.to_ascii_lowercase();
        return match mode {
            Some(CanaryMode::Differential) => Ok(Road::Canary),
            // Many functions run all the time: only a goal that says so is tested by it.
            Some(CanaryMode::Cadence) if ALWAYS_RUNNING.iter().any(|w| id.contains(w)) => {
                Ok(Road::Canary)
            }
            Some(CanaryMode::Boot) => Err("its candidate runs only while the game starts: pass it to live_session_start as a boot canary".into()),
            _ => Err("it has a candidate, but no wish of the run directions says which action runs it".into()),
        };
    }
    match wish {
        None => Err("no wish of the run directions names it, and it has no candidate yet".into()),
        Some((w, matched)) => {
            // Several goals may share a domain; the plan tests only the goal a wish is for.
            if matched == Matched::Domain {
                return Err(format!(
                    "only wish {} of the same domain could fit: choose that yourself",
                    w.id
                ));
            }
            if live_check(&w.id, d, &never_actions(d)).is_ok() {
                Ok(Road::OneSession)
            } else {
                starter_action(goal, d).map(|_| Road::HeldOutHunt)
            }
        }
    }
}

fn state_of(goal: &Goal, tried: Option<&Tries>, d: Option<&Directions>) -> GoalStanding {
    let mut at = GoalStanding {
        id: goal.id.clone(),
        state: GoalState::Blocked,
        road: None,
        tries: tried.map_or(0, |t| t.count),
        why: String::new(),
    };
    (at.state, at.why) = match goal.status {
        GoalStatus::Approved => (GoalState::Done, "approved".into()),
        GoalStatus::Held => (
            GoalState::Held,
            goal.hold_reason.clone().unwrap_or_else(|| "held".into()),
        ),
        GoalStatus::ObservedLive => (
            GoalState::Decide,
            "seen live: verify and judge it, then approve it or ask the owner".into(),
        ),
        GoalStatus::Pending | GoalStatus::Lead => match tried {
            Some(t) if t.compared => (
                GoalState::Decide,
                "its held-out trials were compared: see what its recipe answered".into(),
            ),
            Some(t) if t.refused => (
                GoalState::Tried,
                "a rule refused its recipe, and a refusal is final".into(),
            ),
            Some(t) if t.count >= MAX_TRIES => (
                GoalState::Tried,
                format!(
                    "{} recipes in this run did not prove it; the last one: {}",
                    t.count,
                    t.last.as_deref().unwrap_or("no word")
                ),
            ),
            _ => match road(goal, d) {
                Ok(r) => {
                    at.road = Some(r);
                    let why = match tried.and_then(|t| t.last.as_deref()) {
                        Some(last) => format!("a recipe can test it again; the last one: {last}"),
                        None => "a recipe can test it now".into(),
                    };
                    (GoalState::Ready, why)
                }
                Err(why) => (GoalState::Blocked, why),
            },
        },
    };
    at
}

/// The phase a goal belongs to now: the plan's, until its offline work is over or it was
/// seen live.
fn phase_now(
    goal: &Goal,
    planned: Option<PlaybookPhase>,
    at: &GoalStanding,
    d: Option<&Directions>,
) -> PlaybookPhase {
    if goal.status == GoalStatus::ObservedLive {
        return PlaybookPhase::RootPointersPackaging;
    }
    match planned {
        Some(p) if p != PlaybookPhase::OfflineIntelligence => p,
        // What the first pass could do with the game closed is done: a goal a recipe can
        // test goes to the phase that plays what it needs.
        _ if at.road.is_some() || at.tries > 0 || planned.is_none() => {
            match (phase_in_game(goal, d).0, at.road) {
                (PlaybookPhase::OfflineIntelligence, Some(_)) => {
                    PlaybookPhase::SafeZoneBatchHarvest
                }
                (p, _) => p,
            }
        }
        _ => PlaybookPhase::OfflineIntelligence,
    }
}

/// The next recipe of a phase: its cheapest road first, and on it the goals tried least.
fn next_in(p: &PhaseStanding, catalog: &GoalCatalog, d: &Directions) -> Option<NextWork> {
    let mut ready: Vec<&GoalStanding> = p.goals.iter().filter(|g| g.road.is_some()).collect();
    ready.sort_by_key(|g| (g.tries, g.road));
    let first = ready.first()?;
    let road = first.road?;
    let goal = |id: &str| catalog.goals.iter().find(|g| g.id == id);
    let work = |goals: Vec<String>, recipe: Recipe| {
        Some(NextWork {
            phase_index: p.phase_index,
            road,
            goals,
            recipe,
        })
    };
    let one = |recipe: Result<Recipe, String>| work(vec![first.id.clone()], recipe.ok()?);
    match road {
        Road::OneSession => {
            let mut batch: Vec<&Goal> = ready
                .iter()
                .filter(|g| g.road == Some(road))
                .filter_map(|g| goal(&g.id))
                .take(MAX_LIVE_GOALS)
                .collect();
            // Many repeats can make a full batch longer than a recipe may be.
            while !batch.is_empty() {
                if let Ok((recipe, left_out)) = starter_one_session(&batch, d) {
                    let ids = batch
                        .iter()
                        .map(|g| g.id.clone())
                        .filter(|id| !left_out.iter().any(|(l, _)| l == id))
                        .collect();
                    return work(ids, recipe);
                }
                batch.pop();
            }
            None
        }
        Road::Canary => one(starter_canary(goal(&first.id)?, d, &[])),
        Road::ValueHunt => {
            // Untried numbers are hunted together; one that was not proven there gets a
            // hunt of its own, which also confirms it in a fresh game process.
            let untried: Vec<String> = ready
                .iter()
                .filter(|g| g.road == Some(road) && g.tries == 0)
                .map(|g| g.id.clone())
                .collect();
            if untried.len() > 1 {
                if let Ok((recipe, left_out)) = starter_values(&untried, d) {
                    let goals: Vec<String> = untried
                        .into_iter()
                        .filter(|id| !left_out.iter().any(|(l, _)| l == id))
                        .collect();
                    if goals.len() > 1 {
                        return Some(NextWork {
                            phase_index: p.phase_index,
                            road: Road::ValuesHunt,
                            goals,
                            recipe,
                        });
                    }
                }
            }
            one(starter(&first.id, d))
        }
        Road::ValuesHunt => None,
        Road::WalkingValueHunt => one(crate::roam::starter(&first.id, d)),
        Road::HeldOutHunt => one(starter_action(goal(&first.id)?, d).map(|s| s.recipe)),
    }
}

/// Where the run stands in its plan. `plan` is the first pass's ([`read_plan`]); without
/// one, or with one for another build, the plan is made again from the goals.
#[must_use]
pub fn stand(
    plan: Option<&KeystonePlan>,
    catalog: &GoalCatalog,
    d: Option<&Directions>,
    entries: &[Entry],
) -> PlanStanding {
    let made;
    let (plan, plan_read) = match plan.filter(|p| p.build == catalog.build) {
        Some(p) => (p, true),
        None => {
            made = build_keystone_plan(catalog, d, &[]);
            (&made, false)
        }
    };
    let tried = tries(entries);
    let mut planned: BTreeMap<&str, PlaybookPhase> = BTreeMap::new();
    let mut order: Vec<&Goal> = Vec::new();
    for g in plan.phases.iter().flat_map(|p| &p.goals) {
        // A goal the catalogue no longer has is out of the plan.
        if let Some(goal) = catalog.goals.iter().find(|c| c.id == g.id) {
            if planned.insert(&g.id, g.phase).is_none() {
                order.push(goal);
            }
        }
    }
    // Goals found after the plan was written come last in their phase.
    order.extend(
        catalog
            .goals
            .iter()
            .filter(|g| !planned.contains_key(g.id.as_str()))
            .filter(|g| !matches!(g.status, GoalStatus::Approved | GoalStatus::Held)),
    );
    let mut phases: Vec<PhaseStanding> = PlaybookPhase::ALL
        .iter()
        .map(|p| PhaseStanding {
            phase_index: p.index(),
            id: p.id(),
            title: p.title(),
            goals: Vec::new(),
        })
        .collect();
    for goal in order {
        let at = state_of(goal, tried.get(&goal.id), d);
        let phase = phase_now(goal, planned.get(goal.id.as_str()).copied(), &at, d);
        phases[usize::from(phase.index())].goals.push(at);
    }
    let next = d.and_then(|d| {
        PLAY_ORDER
            .iter()
            .find_map(|i| next_in(&phases[usize::from(*i)], catalog, d))
    });
    PlanStanding {
        schema: PLAN_STANDING_SCHEMA,
        build: catalog.build.clone(),
        plan_read,
        current_phase: next.as_ref().map(|n| n.phase_index),
        phases,
        next,
    }
}

/// The plan the first pass wrote into the run folder; `None` when it wrote none.
///
/// # Errors
/// The file cannot be read, is too large, or is no plan.
pub fn read_plan(run: &Path) -> Result<Option<KeystonePlan>, String> {
    let path = run.join(KEYSTONE_PLAN_FILE);
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{KEYSTONE_PLAN_FILE}: {e}")),
        Ok(m) if !m.is_file() || m.len() > MAX_PLAN_BYTES => {
            return Err(format!("{KEYSTONE_PLAN_FILE} is no plan file"))
        }
        Ok(_) => {}
    }
    let bytes = std::fs::read(&path).map_err(|e| format!("{KEYSTONE_PLAN_FILE}: {e}"))?;
    let plan: KeystonePlan =
        serde_json::from_slice(&bytes).map_err(|e| format!("{KEYSTONE_PLAN_FILE}: {e}"))?;
    if plan.schema != KEYSTONE_PLAN_SCHEMA {
        return Err(format!(
            "{KEYSTONE_PLAN_FILE} has schema {}, not {KEYSTONE_PLAN_SCHEMA}",
            plan.schema
        ));
    }
    Ok(Some(plan))
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use sledgehammer_discover::goals::{GoalSource, Playbook, GOALS_SCHEMA};

    fn directions() -> Directions {
        let act = |id: &str, from: &str, to: &str, key: &str| {
            let steps = if key.is_empty() {
                json!([])
            } else {
                json!([{ "press": key }])
            };
            json!({ "id": id, "from": from, "to": to, "steps": steps, "settle_ms": 500 })
        };
        Directions::parse(
            json!({
                "schema": "sledgehammer.run-directions/1",
                "id": "plan-test", "version": 1, "maintained_in": "tests",
                "game": { "title": "plan-test", "exe": "plan.exe" },
                "mode": "Single player.",
                "states": [
                    { "id": "world", "looks_like": "The world." },
                    { "id": "map", "looks_like": "The map." },
                    { "id": "bag", "looks_like": "The bag." }
                ],
                "start": "world",
                "actions": [
                    act("map.open", "world", "map", "M"), act("map.close", "map", "world", "M"),
                    act("bag.open", "world", "bag", "I"), act("bag.close", "bag", "world", "I"),
                    act("jump", "world", "world", "SPACE"), act("shoot", "world", "world", "F"),
                    act("idle", "world", "world", "")
                ],
                "wishes": [
                    { "id": "ui.map.open", "action": "map.open", "negative": "idle", "competing": ["bag.open"], "note": "n" },
                    { "id": "ui.bag.open", "action": "bag.open", "negative": "idle", "competing": ["map.open"], "note": "n" },
                    { "id": "player.jump", "action": "jump", "negative": "idle", "competing": ["map.open"], "note": "n" }
                ],
                "values": [
                    { "id": "player.ammo", "shown": "The number by the gun.", "type": "i32",
                      "changes": [{ "action": "shoot", "op": "decreased" }] },
                    { "id": "player.health", "shown": "The number by the bar.", "type": "i32",
                      "bar": [40, 30, 180, 22],
                      "while_walking": { "op": "decreased", "until": { "kind": "damage_flash" } } }
                ],
                "roam": { "state": "world", "note": "One wolf." }
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap()
    }

    fn goal(id: &str, kind: TargetKind) -> Goal {
        Goal {
            id: id.to_owned(),
            title: id.to_owned(),
            description: String::new(),
            domain: "cap.game".to_owned(),
            kind,
            source: GoalSource::Custom,
            playbook: Playbook::ValueWatchpoint,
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

    fn catalog() -> GoalCatalog {
        GoalCatalog {
            schema: GOALS_SCHEMA.to_owned(),
            build: "ab".repeat(32),
            project_revision: None,
            framework_id: None,
            enabled_packs: Vec::new(),
            goals: vec![
                goal("player.health", TargetKind::FieldOffset),
                goal("player.jump", TargetKind::Function),
                goal("player.ammo", TargetKind::FieldOffset),
                goal("npc.spawn", TargetKind::Function),
                goal("ui.bag.open", TargetKind::Function),
                goal("ui.map.open", TargetKind::Function),
            ],
        }
    }

    fn set(c: &mut GoalCatalog, id: &str, edit: impl FnOnce(&mut Goal)) {
        edit(c.goals.iter_mut().find(|g| g.id == id).unwrap());
    }

    /// A journal: `(step, goal, status, note)` lines.
    fn journal(lines: &[(&str, &str, Status, &str)]) -> Vec<Entry> {
        lines
            .iter()
            .enumerate()
            .map(|(i, (step, goal, status, note))| Entry {
                seq: i as u64 + 1,
                stage: "live".into(),
                step: (*step).into(),
                goal: Some((*goal).into()),
                tool: None,
                inputs: None,
                outputs: None,
                status: *status,
                cost_usd: None,
                note: (!note.is_empty()).then(|| (*note).to_owned()),
                ms: None,
            })
            .collect()
    }

    const FAILED: Status = Status::Failed;
    const START: Status = Status::Started;

    fn next(c: &GoalCatalog, entries: &[Entry]) -> Option<(u8, Road, Vec<String>)> {
        let d = directions();
        stand(None, c, Some(&d), entries)
            .next
            .map(|n| (n.phase_index, n.road, n.goals))
    }

    #[test]
    fn a_run_goes_from_numbers_to_menus_to_the_world() {
        let mut c = catalog();
        let d = directions();
        let plan = build_keystone_plan(&c, Some(&d), &[]);
        let s = stand(Some(&plan), &c, Some(&d), &[]);
        assert!(s.plan_read);
        assert_eq!(s.current_phase, Some(2));
        let mut walked = Vec::new();
        // Each recipe the plan names proves its goals; the plan moves on by itself.
        while let Some(n) = stand(Some(&plan), &c, Some(&d), &[]).next {
            n.recipe.check_with(&d).unwrap();
            for g in &n.goals {
                set(&mut c, g, |g| g.status = GoalStatus::ObservedLive);
            }
            walked.push((n.phase_index, n.road, n.goals));
        }
        let ids = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            walked,
            [
                (2, Road::ValueHunt, ids(&["player.ammo"])),
                (1, Road::OneSession, ids(&["ui.bag.open", "ui.map.open"])),
                (1, Road::HeldOutHunt, ids(&["player.jump"])),
                (3, Road::WalkingValueHunt, ids(&["player.health"])),
            ]
        );
        let s = stand(Some(&plan), &c, Some(&d), &[]);
        assert_eq!(s.count(GoalState::Decide), 5);
        let npc = s.goal("npc.spawn").unwrap();
        assert_eq!(npc.state, GoalState::Blocked);
        assert!(npc.why.contains("no wish"), "{npc:?}");
        assert!(s.prompt_lines().contains("1 blocked (npc.spawn)"));
        assert_eq!(serde_json::to_value(&s).unwrap()["next"], Value::Null);
    }

    #[test]
    fn a_goal_that_fails_twice_lets_the_plan_go_on() {
        let mut c = catalog();
        // Numbers would come first: this is about the menus.
        set(&mut c, "player.ammo", |g| {
            g.status = GoalStatus::ObservedLive
        });
        // The first hunt stops at its first goal: the second was never tried, so it leads.
        let once = [
            (RECIPE_LINE, "ui.bag.open", START, ""),
            (RECIPE_STEP_LINE, "ui.bag.open", FAILED, "failed"),
            (
                RECIPE_LINE,
                "ui.bag.open",
                FAILED,
                "failed at step 1 (trials)",
            ),
        ];
        let e = journal(&once);
        assert_eq!(
            next(&c, &e).unwrap().2,
            ["ui.map.open".to_owned(), "ui.bag.open".to_owned()]
        );
        let twice = [once, once].concat();
        let e = journal(&twice);
        assert_eq!(next(&c, &e).unwrap().2, ["ui.map.open".to_owned()]);
        let d = directions();
        let s = stand(None, &c, Some(&d), &e);
        let bag = s.goal("ui.bag.open").unwrap();
        assert_eq!((bag.state, bag.tries), (GoalState::Tried, 2));
        assert!(bag.why.contains("failed at step 1 (trials)"));
        // A process that died in a recipe used up that try.
        assert_eq!(tries(&journal(&twice[..4]))["ui.bag.open"].count, 2);
    }

    #[test]
    fn a_pause_uses_up_no_try_and_a_refusal_is_final() {
        let refused = Status::Refused;
        let run = |note: &str| {
            journal(&[
                (RECIPE_LINE, "ui.bag.open", START, ""),
                (RECIPE_STEP_LINE, "ui.map.open", refused, note),
                (
                    RECIPE_LINE,
                    "ui.bag.open",
                    refused,
                    "refused at step 4 (trials)",
                ),
            ])
        };
        assert!(tries(&run("refused by the halt")).is_empty());
        let gone = tries(&run("refused by the live gate"));
        assert!(
            gone.values().all(|t| t.count == 1 && !t.refused),
            "{gone:?}"
        );
        let fenced = tries(&run("refused by the fence"));
        assert!(fenced["ui.map.open"].refused && !fenced["ui.bag.open"].refused);
        let d = directions();
        let s = stand(None, &catalog(), Some(&d), &run("refused by the fence"));
        assert_eq!(s.goal("ui.map.open").unwrap().state, GoalState::Tried);
        assert_eq!(s.goal("ui.bag.open").unwrap().state, GoalState::Ready);
    }

    #[test]
    fn a_finished_hunt_waits_for_its_review_and_is_not_run_again() {
        let mut e = journal(&[
            (RECIPE_LINE, "player.jump", START, ""),
            (RECIPE_STEP_LINE, "player.jump", Status::Done, ""),
            (
                RECIPE_LINE,
                "player.jump",
                Status::Done,
                "pending_owner_review",
            ),
        ]);
        // A recipe that only looked around answers nothing: the hunt is still to come.
        assert!(!tries(&e)["player.jump"].compared);
        e[1].tool = Some("trace_confirm".into());
        let d = directions();
        let s = stand(None, &catalog(), Some(&d), &e);
        assert_eq!(s.goal("player.jump").unwrap().state, GoalState::Decide);
    }

    #[test]
    fn a_candidate_is_counted_only_where_that_says_something() {
        let mut c = catalog();
        c.goals
            .push(goal("engine.frame_tick", TargetKind::Function));
        for id in ["npc.spawn", "engine.frame_tick", "ui.map.open"] {
            set(&mut c, id, |g| {
                g.status = GoalStatus::Lead;
                g.candidate =
                    serde_json::from_value(json!({ "kind": "function", "rva": 0x1000 })).unwrap();
            });
        }
        let d = directions();
        let s = stand(None, &c, Some(&d), &[]);
        assert_eq!(
            s.goal("engine.frame_tick").unwrap().road,
            Some(Road::Canary)
        );
        assert_eq!(s.goal("ui.map.open").unwrap().road, Some(Road::Canary));
        // Plenty of functions run all the time: that would prove nothing about an NPC.
        assert_eq!(s.goal("npc.spawn").unwrap().state, GoalState::Blocked);
        // A lead whose offline work is over is played in the phase of its kind.
        assert!(s.phases[1].goals.iter().any(|g| g.id == "ui.map.open"));
    }

    #[test]
    fn the_plan_is_read_back_only_for_its_own_build_and_new_goals_join_it() {
        let mut c = catalog();
        let d = directions();
        let mut plan = build_keystone_plan(&c, Some(&d), &[]);
        c.goals.push(goal("ui.pause", TargetKind::Function));
        c.goals.retain(|g| g.id != "npc.spawn");
        let s = stand(Some(&plan), &c, Some(&d), &[]);
        assert_eq!(s.phases[1].goals.last().unwrap().id, "ui.pause");
        assert!(s.goal("npc.spawn").is_none());
        plan.build = "cd".repeat(32);
        assert!(!stand(Some(&plan), &c, Some(&d), &[]).plan_read);
        // Without run directions nothing can be tried, and every goal says so.
        let s = stand(None, &c, None, &[]);
        assert!(s.next.is_none());
        assert!(s
            .goal("ui.pause")
            .unwrap()
            .why
            .contains("no run directions"));

        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_plan(dir.path()), Ok(None));
        crate::rundir::write_json_atomic(&dir.path().join(KEYSTONE_PLAN_FILE), &plan).unwrap();
        assert_eq!(read_plan(dir.path()), Ok(Some(plan)));
        std::fs::write(dir.path().join(KEYSTONE_PLAN_FILE), "{").unwrap();
        assert!(read_plan(dir.path()).is_err());
    }
}
