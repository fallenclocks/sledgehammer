//! Following the run's plan: `plan_next` and `follow_plan`.
//!
//! [`sledgehammer_autopilot::plan_follow`] says where the run stands in the plan its first
//! pass wrote, and which recipe comes next. `plan_next` answers that and changes nothing.
//! `follow_plan` runs that recipe in the live session that is up, looks at the plan again,
//! and goes on: the numbers on screen first, then menus, then the game world.
//!
//! Every recipe runs as `run_recipe` would run it, with its own journal lines and result
//! file. `follow_plan` stops as soon as going on needs a decision: a rule refused a step,
//! the run is paused, the session ended, or the game is not where the recipe starts.

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{self, Status};
use sledgehammer_autopilot::plan_follow::{
    read_plan, stand, GoalState, PhaseStanding, PlanStanding, MAX_TRIES,
};

use super::only_key;
use crate::autopilot::{error_result, ok_result, Ran};
use crate::goals_server::GoalsServer;

/// Recipes one `follow_plan` call runs unless it says otherwise.
const DEFAULT_RECIPES: u64 = 4;
/// Most recipes one `follow_plan` call runs, so the model gets to judge what came in.
const MAX_RECIPES: u64 = 8;
/// Open goals listed per phase in an answer.
const MAX_LISTED: usize = 25;

/// The tool definitions.
pub(super) fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "plan_next",
            "description": format!("Where this run stands in its own plan, and the exact recipe that comes next. The first pass sorted every open goal into phases: offline work, menus and other safe actions, numbers on screen, the game world, then packaging. Numbers on screen are played before menus. For each goal: ready (a recipe can test it now, and road says which kind), decide (the game has answered; judge it), tried (its {MAX_TRIES} recipes in this run did not prove it, or a rule refused one), blocked (why says what is missing, for example a wish or a value in the run directions). next holds the recipe for the first phase with a ready goal, for run_recipe as it is or changed. Read-only, sends nothing to the game."),
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "follow_plan",
            "description": format!("Work through the run's plan in the live session that is up: run the recipe plan_next names, look at the plan again, and go on, phase by phase, for up to max_recipes recipes (default {DEFAULT_RECIPES}). Each recipe runs as run_recipe would run it, through the same fence, gates, limits and journal, and one that proves nothing does not stop the next; a goal gets {MAX_TRIES} recipes in a run. It stops when nothing is ready, a rule refuses a step, the run is paused or stopped, the session ends, or the game is not on the screen a recipe starts from. Some recipes start a fresh game process, with the owner's consent where the mission asks. Blocks until then; answers what each recipe came to, why it stopped, and where the plan stands now."),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "max_recipes": { "type": "integer", "minimum": 1, "maximum": MAX_RECIPES, "description": "Most recipes to run in this call" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }),
    ]
}

/// A phase in an answer: how many goals stand where, and the open ones by name.
fn phase_json(p: &PhaseStanding) -> Value {
    let mut open: Vec<_> = p
        .goals
        .iter()
        .filter(|g| !matches!(g.state, GoalState::Done | GoalState::Held))
        .collect();
    open.sort_by_key(|g| g.state != GoalState::Ready);
    let mut out = json!({
        "phase_index": p.phase_index,
        "id": p.id,
        "title": p.title,
        "counts": {
            "ready": p.count(GoalState::Ready),
            "decide": p.count(GoalState::Decide),
            "tried": p.count(GoalState::Tried),
            "blocked": p.count(GoalState::Blocked),
            "done": p.count(GoalState::Done),
            "held": p.count(GoalState::Held),
        },
        "goals": open.iter().take(MAX_LISTED).collect::<Vec<_>>(),
    });
    if open.len() > MAX_LISTED {
        out["more_goals"] = json!(open.len() - MAX_LISTED);
    }
    out
}

/// Why `follow_plan` ran no further recipe.
struct Ended {
    why: String,
    /// A rule refused a recipe's step.
    refused: bool,
}

impl GoalsServer {
    /// Where the run stands in its plan now, and a note when the plan file is no good.
    fn standing(&mut self) -> Result<(PlanStanding, Option<String>), String> {
        if !self.recipes_offered() {
            return Err(
                "the plan is followed only in an Autopilot run with live tools and run directions"
                    .into(),
            );
        }
        let d = self
            .live_session
            .as_ref()
            .and_then(|s| s.directions())
            .cloned();
        self.workspace.reload_goals()?;
        let mode = self.autopilot.as_ref().ok_or("no run")?;
        let (plan, note) = match read_plan(mode.run_path()) {
            Ok(p) => (p, None),
            Err(e) => (
                None,
                Some(format!("{e}; the plan was made again from the goals")),
            ),
        };
        let entries = journal::read(mode.journal().path())?.entries;
        let catalog = self.workspace.catalog_mut();
        Ok((stand(plan.as_ref(), catalog, d.as_ref(), &entries), note))
    }

    /// `plan_next`.
    pub(crate) fn tool_plan_next(&mut self, args: &Value) -> Result<Value, String> {
        if args.as_object().is_none_or(|m| !m.is_empty()) {
            return Err("plan_next takes no arguments".into());
        }
        let (s, note) = self.standing()?;
        let mut out = json!({
            "schema": s.schema,
            "plan_read": s.plan_read,
            "current_phase": s.current_phase,
            "phases": s.phases.iter().map(phase_json).collect::<Vec<_>>(),
            "next": s.next,
            "how": if s.next.is_some() {
                "follow_plan runs this recipe and the ones after it; run_recipe runs one you changed"
            } else {
                "no goal is ready to be tested in the game: judge the ones that wait for it, and see why the others are blocked"
            },
        });
        if let Some(note) = note {
            out["plan_note"] = json!(note);
        }
        Ok(out)
    }

    /// `follow_plan`.
    pub(crate) fn tool_follow_plan(&mut self, args: &Value) -> Ran {
        let limit = match only_key(args, "max_recipes", "follow_plan").and_then(|()| {
            match args.get("max_recipes") {
                None => Ok(DEFAULT_RECIPES),
                Some(n) => n
                    .as_u64()
                    .filter(|n| (1..=MAX_RECIPES).contains(n))
                    .ok_or_else(|| format!("max_recipes is 1 to {MAX_RECIPES}")),
            }
        }) {
            Ok(n) => n,
            Err(e) => return Err(e).into(),
        };
        let mut ran = Vec::new();
        let ended = match self.follow(limit, &mut ran) {
            Ok(e) => e,
            // Nothing ran: a plain error. Otherwise the recipes that ran are still told.
            Err(e) if ran.is_empty() => return Err(e).into(),
            Err(why) => Ended {
                why,
                refused: false,
            },
        };
        let moved = ran
            .iter()
            .filter_map(|r| r["moved"].as_array())
            .map(Vec::len)
            .sum::<usize>();
        let status = if moved > 0 || ran.is_empty() {
            Status::Done
        } else if ended.refused {
            Status::Refused
        } else {
            Status::Failed
        };
        let note = format!(
            "{} recipe(s), {moved} goal(s) moved; {}",
            ran.len(),
            ended.why
        );
        let mut answer = json!({
            "recipes_run": ran.len(),
            "goals_moved": moved,
            "ran": ran,
            "stopped": ended.why,
        });
        match self.standing() {
            Ok((s, _)) => {
                answer["current_phase"] = json!(s.current_phase);
                answer["phases"] = s.phases.iter().map(phase_json).collect();
                answer["next_goals"] = json!(s.next.map(|n| n.goals));
            }
            Err(e) => answer["plan_error"] = json!(e),
        }
        answer["next"] = json!(
            "judge the goals that moved (judge_goal), then approve or hold them; call follow_plan again while next_goals names some, and change a recipe yourself (plan_next, run_recipe) where one failed for a reason you can fix"
        );
        Ran {
            result: if status == Status::Done {
                ok_result(answer)
            } else {
                error_result(&answer.to_string())
            },
            status: Some(status),
            note: Some(note),
        }
    }

    /// Runs the plan's recipes, one after another, and says why it ended.
    fn follow(&mut self, limit: u64, ran: &mut Vec<Value>) -> Result<Ended, String> {
        let end = |why: String| {
            Ok(Ended {
                why,
                refused: false,
            })
        };
        let mut before = self.standing()?.0;
        for _ in 0..limit {
            let Some(work) = before.next.take() else {
                return end("no goal is ready to be tested in the game".into());
            };
            let mode = self.autopilot.as_mut().ok_or("no run")?;
            if let Some(halt) = mode.check_halt()? {
                return end(format!("the run may not go on: {}", halt.reason()));
            }
            if mode.live_parts().1.active_session().is_none() {
                return end(
                    "the live session has ended: start another one to go on with the plan".into(),
                );
            }
            let out = self.tool_run_recipe(&json!({ "recipe": work.recipe }));
            let text = || {
                out.result
                    .pointer("/content/0/text")
                    .and_then(Value::as_str)
                    .unwrap_or("no answer")
            };
            // A recipe that never started left no trace in the journal, so the plan would
            // name it again for ever.
            let Some(status) = out.status else {
                return Err(format!(
                    "the recipe for {} could not start: {}",
                    work.recipe.goal,
                    text()
                ));
            };
            let said: Value = serde_json::from_str(text()).unwrap_or_default();
            let after = self.standing()?.0;
            let moved: Vec<&String> = work
                .goals
                .iter()
                .filter(|id| after.goal(id).is_some_and(|g| g.state == GoalState::Decide))
                .collect();
            ran.push(json!({
                "phase_index": work.phase_index,
                "road": work.road,
                "goals": work.goals,
                "outcome": said["outcome"],
                "why": said["why"],
                "moved": moved,
                "result_file": said["result_file"],
            }));
            let why = said["why"].as_str().unwrap_or("no reason given");
            let refused = status == Status::Refused;
            if status != Status::Done && why.starts_with("the start (") {
                return Ok(Ended {
                    why: format!(
                        "the game is not where the recipe starts: {why}. Look with read_screen first"
                    ),
                    refused,
                });
            }
            if refused {
                return Ok(Ended {
                    why: format!("a rule refused a step: {why}"),
                    refused,
                });
            }
            before = after;
        }
        end(format!("{limit} recipe(s) ran, as many as this call may"))
    }
}
