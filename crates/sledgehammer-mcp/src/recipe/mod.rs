//! Live recipes in autopilot mode (AP-13): `recipe_starter` and `run_recipe`.
//!
//! A recipe is the format of [`sledgehammer_autopilot::recipe`]: a value hunt written as
//! steps (`goto`, `read_screen`, `memscan`, `action`, `narrow`, `watch`, `promote`,
//! `confirm_in_fresh_session`). `recipe_starter` gives the starter recipe for a value the
//! run directions list; the model may change it; `run_recipe` runs it in the live session
//! that is up.
//!
//! The runner ([`runner`]) makes every call through [`GoalsServer::checked_call`], the
//! path the model's own calls take: the halt and stop rules, the fence, the live gate, the
//! screen gate, the directed session's checks and limits. Each call is journaled as a
//! `recipe_step` line (stage `live`, digests only, a note that names only what refused or
//! failed it) and the whole run as a `recipe` line. What the steps found goes to the model
//! (never memory contents) and, with the addresses, to the run's private result file
//! `recipes/<goal>-<n>.json` (`sledgehammer.live-recipe-result/1`).
//!
//! Both tools are offered in an Autopilot run whose server has its live tools and run
//! directions; `recipe_starter` reads only the directions, `run_recipe` is a live tool and
//! needs a session started with `live_session_start`. [`follow`] adds `plan_next` and
//! `follow_plan`, which take the recipes from the run's own plan.

mod follow;
mod runner;

use serde_json::{json, Value};
use sledgehammer_autopilot::action_hunt::{
    matching_wish, starter_one_session, MAX_LIVE_GOALS, MAX_TRIALS, MIN_TRIALS,
};
use sledgehammer_autopilot::recipe::{
    harvest_starter, starter, starter_action, starter_canary, starter_values, ActionStarter,
    Problem, Recipe, Step, HARVEST_WHEN, MAX_CONFIRMS, MAX_ROUNDS, MAX_STEPS, MAX_WATCHED,
    MAX_WATCH_SECONDS,
};
use sledgehammer_discover::goals::{Goal, GoalStatus};
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_scan::TargetKind;

use crate::autopilot::Ran;
use crate::goals_server::GoalsServer;

/// The recipe tools of autopilot mode.
pub const RECIPE_TOOL_NAMES: &[&str] =
    &["recipe_starter", "run_recipe", "plan_next", "follow_plan"];

/// The tool definitions.
pub(crate) fn tools() -> Vec<Value> {
    let mut list = vec![
        json!({
            "name": "recipe_starter",
            "description": "The starter live recipe (sledgehammer.live-recipe/1). With kind harvest (and no goal): the one-step recipe of a live harvest, for a build whose names and registries are built when the game starts (recon's thin_catalog share is low); the answer says when to use it; never for a build with opaque code. Otherwise, for a goal. A value goal (the run directions' value with that ID): read the value on screen, scan for it, change it with the first listed action that changes it (from the state that action starts in), narrow by the change the directions give, watch the writes, promote the writing instruction, confirm it in a fresh game process. An action goal (a function goal that a wish of the directions names, by its ID or else by the goal's domain; matched says which): the action hunt, the wish's trials interleaved with its idle negative and competing actions, rank the functions, freeze the top candidate against the strongest rival, held-out trials in a fresh game process, confirm with trace_confirm. Read-only, sends nothing to the game. Change what the game needs (another action, more rounds or repeats, insn_rva when two writers qualify, candidate_rva or rival_rva), then run it with run_recipe. A goal with no starter gets the reason instead: write your own recipe.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal": { "type": "string", "description": "The goal ID: a directions value's ID (for example player.money), a goal a wish names (for example ui.map.open), or a Function Lead goal for a canary starter" },
                    "kind": { "type": "string", "enum": ["harvest", "canary", "one_session", "values"], "description": "values: hunt several numbers on screen at once in the live session that is up (one memory pass, every action narrows them all, then each one's writer is caught), with goal for one value, without it for every open value goal that changes from the same screen; one_session: find and test action goals in the one live session that is up, with goal for that goal, without it for every open goal a wish names; harvest: the starter of a live harvest (no goal); canary: a passive execution-canary starter for a Function Lead goal" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "run_recipe",
            "description": format!("Run a live recipe (sledgehammer.live-recipe/1) in the live session that is up, step by step through the same fence, gates, directed-session checks and journal as your own calls: goto (the fewest listed actions, never one a never rule names, the screen read after each move), read_screen (an agreed double read into a variable), memscan (with type: a new scan; without: narrow), action, narrow (until the scan holds at most until_at_most addresses), watch (at most {MAX_WATCHED} addresses, during runs while it is armed), promote (the instruction that wrote the value on screen in every round of the watch, or insn_rva), confirm_in_fresh_session (end the session, start a new one with the owner's consent where the mission asks, run the steps up to the watch again, check the same instruction writes the value), hunt_values (alone in its recipe: several values at once; one memory pass scans for all of them, every action narrows them all, then each is watched and its one writer promoted to its own goal; a value not proven does not stop the others), mutate (the mutation check: read the value at the one address the scan holds, or at addr, and on screen; write a test value; see the screen show it; always restore the original, whatever happens in between), walk (hold the forward key in the roam state of the directions, turning away from walls, until one of its events happens: a bar that drops or rises, a damage flash, a scene change; refused when the directions have no roam entry; then the screen is read, and anything but that state stops the recipe), react (send nothing, wait for one of its events, and answer it on that frame with then, one listed single-key action), canary (passive execution canary on a Function goal: arm temporary ABI-agnostic hit counters on candidate_rva and up to 3 rivals, run differential action trials vs idle/competing controls or a cadence window, always disarm on every exit path, and attach LiveCanary semantic evidence on pass). Values: a number, $v0, $v0-$v1 or $v0+$v1. Or an action hunt: trials (the directed plan for one wish: its action, idle negative and competing actions, each sent, read and confirmed; only counted trials are used), rank (the session's trace kept as the training recording, labelled at the markers, ranked with trace_rank; the top candidate and the strongest rival), freeze (trace_freeze, candidate_rva and rival_rva to name others), held_out (a fresh session with the owner's consent where the mission asks, the trials again, a recording of their own), verify_now (instead of freeze, held_out and confirm: the ranked function becomes the goal's candidate and is tested at once, in the same session, by a canary on fresh trials against the functions ranked next; trials with goal_id, rank, verify_now may repeat for more goals, up to {MAX_LIVE_GOALS}, and a goal not proven does not stop the others), confirm (trace_confirm; comparison only, pending_owner_review leaves the goal unchanged; when the game's policy sets confirm_own_trials and the screen showed every action take effect, the result is applied to the goal). Repeats {MIN_TRIALS} to {MAX_TRIALS}. Limits: {MAX_STEPS} steps once rounds, repeats and confirmations are counted out; {MAX_ROUNDS} rounds per narrow; {MAX_WATCH_SECONDS} seconds per watch; {MAX_CONFIRMS} confirmations. Blocks until the recipe ends, or a step fails or is refused; answers what each step found (never memory contents), the promoted instruction, the confirmations and the private result file's name."),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recipe": { "type": "object", "description": "The recipe. recipe_starter gives one for a value goal or an action goal" }
                },
                "required": ["recipe"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }),
    ];
    list.extend(follow::tools());
    list
}

fn only_key(args: &Value, key: &str, tool: &str) -> Result<(), String> {
    let map = args.as_object().ok_or("arguments must be an object")?;
    match map.keys().find(|k| k.as_str() != key) {
        Some(k) => Err(format!("{tool} takes {key}, not {k}")),
        None => Ok(()),
    }
}

impl GoalsServer {
    /// Whether this server offers the recipe tools: an Autopilot run with live tools and
    /// run directions.
    pub(crate) fn recipes_offered(&self) -> bool {
        self.read_screen_offered()
    }

    /// `recipe_starter`.
    pub(crate) fn tool_recipe_starter(&mut self, args: &Value) -> Result<Value, String> {
        if !self.recipes_offered() {
            return Err(
                "recipe_starter works only in an Autopilot run with live tools and run directions"
                    .into(),
            );
        }
        if args.get("kind").and_then(Value::as_str) == Some("harvest") {
            return self.harvest_starter(args);
        }
        if args.get("kind").and_then(Value::as_str) == Some("one_session") {
            return self.one_session_starter(args);
        }
        if args.get("kind").and_then(Value::as_str) == Some("values") {
            return self.values_starter(args);
        }
        let want_canary = args.get("kind").and_then(Value::as_str) == Some("canary");
        if let Some(k) = args.get("kind").and_then(Value::as_str) {
            if !matches!(k, "harvest" | "canary") {
                return Err("kind must be harvest, canary, one_session or values".into());
            }
        }
        if let Some(k) = args
            .as_object()
            .and_then(|m| m.keys().find(|k| !matches!(k.as_str(), "goal" | "kind")))
        {
            return Err(format!(
                "recipe_starter takes goal (and optional kind), not {k}"
            ));
        }
        let goal = args
            .get("goal")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .ok_or("goal (a goal ID) is required")?;
        let d = self
            .live_session
            .as_ref()
            .and_then(|s| s.directions())
            .ok_or("recipe_starter needs the run directions (--directions)")?;
        if want_canary {
            self.workspace.reload_goals()?;
            let found = self
                .workspace
                .catalog_mut()
                .get(goal)
                .cloned()
                .ok_or_else(|| format!("goal {goal} is not in goals.json"))?;
            let recipe = starter_canary(&found, d, &[])?;
            return Ok(json!({
                "goal": goal,
                "hunt": "canary",
                "recipe": recipe,
                "steps_counted_out": recipe.expanded_len(),
                "next": "add up to 3 rival RVAs if known (or pass boot_canaries to live_session_start for boot mode), then run_recipe in a live session",
            }));
        }
        if !d.values.iter().any(|v| v.id == goal) {
            // AP-14: a goal a wish names gets the action hunt; other Function Leads get a canary starter.
            self.workspace.reload_goals()?;
            let found = self.workspace.catalog_mut().get(goal).cloned();
            let value = starter(goal, d).err().unwrap_or_default();
            return match found.as_ref().and_then(|g| action_starter(g, d)) {
                Some(Ok(s)) => Ok(action_answer(goal, &s)),
                Some(Err(why)) => Err(format!("{why}. As a value: {value}")),
                None => match found.as_ref().map(|g| starter_canary(g, d, &[])) {
                    Some(Ok(recipe)) => Ok(json!({
                        "goal": goal,
                        "hunt": "canary",
                        "recipe": recipe,
                        "steps_counted_out": recipe.expanded_len(),
                        "next": "add up to 3 rival RVAs if known (or pass boot_canaries to live_session_start for boot mode), then run_recipe in a live session",
                    })),
                    _ => Err(value),
                },
            };
        }
        let recipe = starter(goal, d)?;
        Ok(json!({
            "goal": goal,
            "recipe": recipe,
            "steps_counted_out": recipe.expanded_len(),
            "next": "change the recipe where the game needs it, then run_recipe with it in a live session",
        }))
    }

    /// `recipe_starter` with `kind: "one_session"`: the hunt that finds and tests in the
    /// session that is up, for one goal or for every open goal a wish names by ID.
    fn one_session_starter(&mut self, args: &Value) -> Result<Value, String> {
        if let Some(k) = args
            .as_object()
            .and_then(|m| m.keys().find(|k| !matches!(k.as_str(), "goal" | "kind")))
        {
            return Err(format!(
                "recipe_starter takes goal (and optional kind), not {k}"
            ));
        }
        let d = self
            .live_session
            .as_ref()
            .and_then(|s| s.directions())
            .cloned()
            .ok_or("recipe_starter needs the run directions (--directions)")?;
        self.workspace.reload_goals()?;
        let ids: Vec<String> = match args.get("goal") {
            Some(g) => vec![g.as_str().ok_or("goal must be a goal ID")?.to_owned()],
            None => d.wishes.iter().map(|w| w.id.clone()).collect(),
        };
        let named = args.get("goal").is_some();
        let mut goals = Vec::new();
        for id in &ids {
            match self.workspace.catalog_mut().get(id) {
                Some(g) => goals.push(g.clone()),
                None if named => return Err(format!("goal {id} is not in goals.json")),
                None => {}
            }
        }
        let (recipe, left_out) = starter_one_session(&goals.iter().collect::<Vec<_>>(), &d)?;
        Ok(json!({
            "hunt": "one_session",
            "recipe": recipe,
            "left_out": left_out
                .iter()
                .map(|(goal, why)| json!({ "goal": goal, "why": why }))
                .collect::<Vec<_>>(),
            "steps_counted_out": recipe.expanded_len(),
            "next": "run_recipe with it in the live session: it needs no restart and no label review, and each proven goal keeps its evidence even when another is not",
        }))
    }

    /// `recipe_starter` with `kind: "values"`: the hunt for several numbers at once, for one
    /// goal or for every value of the directions that is an open goal.
    fn values_starter(&mut self, args: &Value) -> Result<Value, String> {
        if let Some(k) = args
            .as_object()
            .and_then(|m| m.keys().find(|k| !matches!(k.as_str(), "goal" | "kind")))
        {
            return Err(format!(
                "recipe_starter takes goal (and optional kind), not {k}"
            ));
        }
        let d = self
            .live_session
            .as_ref()
            .and_then(|s| s.directions())
            .cloned()
            .ok_or("recipe_starter needs the run directions (--directions)")?;
        self.workspace.reload_goals()?;
        let ids: Vec<String> = match args.get("goal") {
            Some(g) => vec![g.as_str().ok_or("goal must be a goal ID")?.to_owned()],
            None => {
                let catalog = self.workspace.catalog_mut();
                d.values
                    .iter()
                    .filter(|v| {
                        catalog.get(&v.id).is_some_and(|g| {
                            matches!(g.status, GoalStatus::Pending | GoalStatus::Lead)
                        })
                    })
                    .map(|v| v.id.clone())
                    .collect()
            }
        };
        let (recipe, left_out) = starter_values(&ids, &d)?;
        Ok(json!({
            "hunt": "values",
            "recipe": recipe,
            "left_out": left_out
                .iter()
                .map(|(goal, why)| json!({ "goal": goal, "why": why }))
                .collect::<Vec<_>>(),
            "steps_counted_out": recipe.expanded_len(),
            "next": "run_recipe with it in the live session: it needs no restart, and each proven value keeps its evidence even when another is not",
        }))
    }

    /// `recipe_starter` with `kind: "harvest"`: the one-step harvest recipe, and when to
    /// use it.
    fn harvest_starter(&self, args: &Value) -> Result<Value, String> {
        if let Some(k) = args
            .as_object()
            .and_then(|m| m.keys().find(|k| !matches!(k.as_str(), "kind")))
        {
            return Err(format!("recipe_starter with kind harvest takes no {k}"));
        }
        if args.get("kind").and_then(Value::as_str) != Some("harvest") {
            return Err("kind must be harvest (or leave it out and give a goal)".into());
        }
        let d = self
            .live_session
            .as_ref()
            .and_then(|s| s.directions())
            .ok_or("recipe_starter needs the run directions (--directions)")?;
        let recipe = harvest_starter(d);
        let recon = self.autopilot.as_ref().map(|m| m.thin_catalog_json());
        Ok(json!({
            "kind": "harvest",
            "recipe": recipe,
            "when": HARVEST_WHEN,
            "thin_catalog": recon,
            "next": "run_recipe with it needs no live session up: the harvest starts its own, with the owner's consent",
        }))
    }

    /// The starter recipe `plan_live_check` adds in an Autopilot run, for a goal a
    /// directions value matches (F2), or a goal a wish names (AP-14's action hunt): under
    /// `recipe`, in place of the prose steps. Other goals and other modes keep the prose.
    pub(crate) fn plan_with_recipe(&mut self, mut plan: Value) -> Value {
        if self.autopilot.is_none() || !self.recipes_offered() {
            return plan;
        }
        let Some(d) = self.live_session.as_ref().and_then(|s| s.directions()) else {
            return plan;
        };
        let Some(goal) = plan
            .get("goal_id")
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return plan;
        };
        if !d.values.iter().any(|v| v.id == goal) {
            let found = self.workspace.catalog_mut().get(&goal).cloned();
            match found.as_ref().and_then(|g| action_starter(g, d)) {
                Some(Ok(s)) => {
                    if let Some(p) = plan.get_mut("plan").and_then(Value::as_object_mut) {
                        p.remove("steps");
                    }
                    plan["recipe"] = json!(s.recipe);
                    plan["recipe_matched"] = json!(s.matched);
                    plan["next"] = json!(
                        "run_recipe runs this action hunt in a live session; change it first where the game needs it"
                    );
                }
                Some(Err(why)) => plan["recipe_note"] = json!(why),
                None => {
                    if let Some(Ok(recipe)) = found.as_ref().map(|g| starter_canary(g, d, &[])) {
                        if let Some(p) = plan.get_mut("plan").and_then(Value::as_object_mut) {
                            p.remove("steps");
                        }
                        plan["recipe"] = json!(recipe);
                        plan["next"] = json!(
                            "run_recipe runs this passive execution-canary check in a live session; add rivals or pass boot_canaries for startup registrars"
                        );
                    }
                }
            }
            return plan;
        }
        match starter(&goal, d) {
            Ok(recipe) => {
                if let Some(p) = plan.get_mut("plan").and_then(Value::as_object_mut) {
                    p.remove("steps");
                }
                plan["recipe"] = json!(recipe);
                plan["next"] = json!(
                    "run_recipe runs this recipe in a live session; change it first where the game needs it"
                );
            }
            Err(why) => plan["recipe_note"] = json!(why),
        }
        plan
    }

    /// `run_recipe`: a recipe that cannot start is an error; one that ran answers its
    /// step log, an error when it failed or was refused at a step.
    pub(crate) fn tool_run_recipe(&mut self, args: &Value) -> Ran {
        match self.recipe_to_run(args) {
            Ok((recipe, d, refused)) => runner::run(self, recipe, d, refused),
            Err(e) => Err(e).into(),
        }
    }

    /// The recipe of a `run_recipe` call, checked: its format, the goal in `goals.json`
    /// and the directions. An action a `never` rule names comes back as the refusal the
    /// run records.
    fn recipe_to_run(
        &mut self,
        args: &Value,
    ) -> Result<
        (
            Recipe,
            sledgehammer_discover::run_directions::Directions,
            Option<String>,
        ),
        String,
    > {
        if !self.recipes_offered() {
            return Err(
                "run_recipe works only in an Autopilot run with live tools and run directions"
                    .into(),
            );
        }
        only_key(args, "recipe", "run_recipe")?;
        let raw = args.get("recipe").ok_or("recipe is required")?;
        let recipe = Recipe::from_value(raw)?;
        self.workspace.reload_goals()?;
        // A recipe of harvest steps hunts no goal of the project.
        if !recipe.is_harvest() {
            let Some(goal) = self.workspace.catalog_mut().get(&recipe.goal) else {
                return Err(format!(
                    "goal {} is not in goals.json: a recipe hunts a goal of the project",
                    recipe.goal
                ));
            };
            if recipe.hunts_action() && goal.kind != TargetKind::Function {
                return Err(format!(
                    "goal {} is a {} goal, and an action hunt finds a function: hunt a function goal",
                    recipe.goal,
                    goal.kind.as_str()
                ));
            }
            // Validate per-step target goal IDs and kinds across batch verification steps.
            for (_, s) in recipe.all_steps() {
                match s {
                    Step::HuntValues { values, .. } => {
                        for id in values {
                            if self.workspace.catalog_mut().get(id).is_none() {
                                return Err(format!("hunt_values value {id} is not in goals.json"));
                            }
                        }
                    }
                    Step::Trials {
                        goal_id: Some(gid), ..
                    } => {
                        let Some(step_goal) = self.workspace.catalog_mut().get(gid) else {
                            return Err(format!("trials step goal_id {gid} is not in goals.json"));
                        };
                        if step_goal.kind != TargetKind::Function {
                            return Err(format!(
                                "goal {gid} is a {} goal, and an action hunt finds a function: hunt a function goal",
                                step_goal.kind.as_str()
                            ));
                        }
                    }
                    Step::Canary { goal_id, .. } => {
                        let gid = goal_id.as_deref().unwrap_or(&recipe.goal);
                        let Some(step_goal) = self.workspace.catalog_mut().get(gid) else {
                            return Err(format!("canary step goal_id {gid} is not in goals.json"));
                        };
                        if step_goal.kind != TargetKind::Function {
                            return Err(format!(
                                "goal {gid} is a {} goal, and canary verifies a function: use a function goal",
                                step_goal.kind.as_str()
                            ));
                        }
                    }
                    Step::VerifyTable { goal_id, .. } => {
                        let gid = goal_id.as_deref().unwrap_or(&recipe.goal);
                        let Some(step_goal) = self.workspace.catalog_mut().get(gid) else {
                            return Err(format!(
                                "verify_table step goal_id {gid} is not in goals.json"
                            ));
                        };
                        if !matches!(
                            step_goal.kind,
                            TargetKind::Data | TargetKind::Vtable | TargetKind::Function
                        ) {
                            return Err(format!(
                                "goal {gid} is a {} goal; verify_table supports data, vtable, or function goals",
                                step_goal.kind.as_str()
                            ));
                        }
                    }
                    Step::ProbeField { goal_id, .. } => {
                        let gid = goal_id.as_deref().unwrap_or(&recipe.goal);
                        let Some(step_goal) = self.workspace.catalog_mut().get(gid) else {
                            return Err(format!(
                                "probe_field step goal_id {gid} is not in goals.json"
                            ));
                        };
                        if !matches!(step_goal.kind, TargetKind::Data | TargetKind::FieldOffset) {
                            return Err(format!(
                                "goal {gid} is a {} goal; probe_field supports data or field_offset goals",
                                step_goal.kind.as_str()
                            ));
                        }
                    }
                    Step::VerifyHook { goal_id, .. } => {
                        let gid = goal_id.as_deref().unwrap_or(&recipe.goal);
                        let Some(step_goal) = self.workspace.catalog_mut().get(gid) else {
                            return Err(format!(
                                "verify_hook step goal_id {gid} is not in goals.json"
                            ));
                        };
                        if step_goal.kind != TargetKind::Function {
                            return Err(format!(
                                "goal {gid} is a {} goal; verify_hook supports function goals only",
                                step_goal.kind.as_str()
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
        let d = self
            .live_session
            .as_ref()
            .and_then(|s| s.directions())
            .cloned()
            .ok_or("run_recipe needs the run directions (--directions)")?;
        let refused = match recipe.check_with(&d) {
            Ok(()) => None,
            Err(Problem::Refused(why)) => Some(why),
            Err(Problem::Invalid(why)) => return Err(why),
        };
        Ok((recipe, d, refused))
    }
}

/// The starter action hunt for `goal`: `None` when no wish of the directions names it, the
/// reason when one does and there is no hunt for it.
fn action_starter(goal: &Goal, d: &Directions) -> Option<Result<ActionStarter, String>> {
    match matching_wish(goal, d) {
        Ok(None) => None,
        Ok(Some(_)) => Some(starter_action(goal, d)),
        Err(why) => Some(Err(why)),
    }
}

/// `recipe_starter`'s answer for an action goal.
fn action_answer(goal: &str, s: &ActionStarter) -> Value {
    let mut out = json!({
        "goal": goal,
        "hunt": "action",
        "matched": s.matched,
        "wish": s.wish,
        "action": s.action,
        "negative": s.negative,
        "competing": s.competing,
        "repeats": s.repeats,
        "recipe": s.recipe,
        "steps_counted_out": s.recipe.expanded_len(),
        "next": "change the recipe where the game needs it, then run_recipe with it in a live session: the held-out trials start a fresh session, so the owner may be asked twice",
    });
    if let Some(note) = &s.note {
        out["note"] = json!(note);
    }
    out
}
