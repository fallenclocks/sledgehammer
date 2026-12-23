//! The recipe runner: one recipe, step by step, each call through the server's own
//! checked path ([`GoalsServer::checked_call`]).
//!
//! Each pass (the first, and one per `confirm_in_fresh_session`) starts with a read of the
//! screen (waiting for a known screen while the game boots) and a `goto` to the recipe's
//! `session.screen`. After every input the runner reads the screen and confirms the state
//! the reads agreed on, as the directed session wants before its next action. That read
//! also asks for the values the recipe has already read on the state the action leads to,
//! so a `read_screen` step right after an input takes its number from it; a screen that
//! does not show a value is read without values, since a value asked for and not shown
//! keeps two reads from agreeing.
//!
//! The action hunt's steps (`trials`, `rank`, `freeze`, `held_out`, `confirm`) are in
//! `action.rs` beside this file, and the hunt for several values at once (`hunt_values`)
//! in `runner/values.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{hash_value, Entry, NewEntry, Status};
use sledgehammer_autopilot::live_session::end_reason;
use sledgehammer_autopilot::recipe::{
    default_hunt_rounds, never_actions, route, Expr, Filter, Recipe, ScanType, Step, WatchKind,
    MAX_WATCHED, RECIPE_LINE, RECIPE_RESULT_SCHEMA, RECIPE_STEP_LINE, RESULTS_DIR,
};
use sledgehammer_autopilot::rundir::write_json_atomic;
use sledgehammer_autopilot::screen::{boot_seconds, LIVE_STAGE, UNKNOWN};
use sledgehammer_discover::approvals::{
    record_replication_attempt, NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::run_directions::{Action, Directions, UNKNOWN_STATE};

use crate::autopilot::{error_result, is_error, ok_result, Line, Ran};
use crate::goals_server::GoalsServer;

// The action hunt's steps (AP-14), in a file of their own beside this one.
#[path = "action.rs"]
mod action;
mod canary;
mod explore;
mod harvest;
mod mutate;
mod roam;
mod stored;
mod values;
mod verify_data;
mod verify_hook;

use stored::Stored;

/// Why a recipe stopped before its end.
#[derive(Debug)]
struct Stop {
    refused: bool,
    at: Option<String>,
    why: String,
}

impl Stop {
    fn failed(why: impl Into<String>) -> Self {
        Self {
            refused: false,
            at: None,
            why: why.into(),
        }
    }

    fn refused(why: impl Into<String>) -> Self {
        Self {
            refused: true,
            at: None,
            why: why.into(),
        }
    }

    /// Names the step it stopped at, unless a step inside it was named already.
    fn at(mut self, path: &str, s: &Step, round: Option<u32>) -> Self {
        if self.at.is_none() {
            self.at = Some(format!(
                "step {path} ({}){}",
                s.kind(),
                round.map(|r| format!(", round {r}")).unwrap_or_default()
            ));
        }
        self
    }

    fn text(&self) -> String {
        match &self.at {
            Some(at) => format!("{at}: {}", self.why),
            None => self.why.clone(),
        }
    }
}

/// One read of the screen, as the runner keeps it.
#[derive(Debug, Clone)]
struct ScreenRead {
    state: String,
    agreed: bool,
    values: BTreeMap<String, f64>,
    why: String,
    /// The game seems to have ignored the key: the screen is still the one the action was
    /// sent from. The caller may send it again; past [`MAX_IGNORED`] ignored keys
    /// this stays false, and the read is a miss like any other.
    ignored: bool,
}

/// An instruction that wrote a watched address.
#[derive(Debug, Clone)]
struct Writer {
    /// Rounds of the watch it wrote in.
    wrote: usize,
    /// Rounds in which what it wrote equalled the value on screen.
    matched: usize,
    /// Hits, all slots.
    count: u64,
    form: String,
    offset: Option<i64>,
    base: Option<String>,
    text: String,
}

/// One armed watch and what it caught.
#[derive(Debug, Clone)]
struct Watch {
    addrs: Vec<String>,
    kind: WatchKind,
    ty: ScanType,
    /// What a write must be in to match the number on screen, when that is not the number
    /// itself: the way a hunt found it stored, and the highest number shown.
    stored: Option<(Stored, f64)>,
    rounds: usize,
    writers: BTreeMap<u32, Writer>,
    counts: BTreeMap<(u64, u32), u64>,
    hits_seen: bool,
}

/// Keys of one action the game may ignore, with no first try that works in between,
/// before a miss counts as one.
const MAX_IGNORED: u32 = 2;
/// How much longer the runner looks at a screen that did not change before it takes the key
/// for ignored. A key sent again while a slow screen is still opening could close it.
const IGNORED_WAIT: Duration = Duration::from_secs(10);

fn parse_hex_u64(v: &Value) -> Option<u64> {
    let s = v.as_str()?.trim();
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    u64::from_str_radix(h, 16).ok()
}

impl Watch {
    /// Takes in a `live_hits` answer. With `read` (a round: the screen was just read),
    /// counts which instructions wrote since the last answer and whether what they wrote
    /// equals the number on screen.
    fn observe(&mut self, hits: &Value, read: Option<f64>) {
        let tol = self.ty.screen_tolerance();
        let mut wrote = BTreeSet::new();
        let mut matched = BTreeSet::new();
        for h in hits
            .get("hits")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            self.hits_seen = true;
            let access = h.get("access").cloned().unwrap_or(Value::Null);
            let Some(insn) = access
                .get("insn_rva")
                .and_then(parse_hex_u64)
                .and_then(|r| u32::try_from(r).ok())
            else {
                continue;
            };
            let slot = h.get("watch").and_then(Value::as_u64).unwrap_or(0);
            let count = h.get("count").and_then(Value::as_u64).unwrap_or(0);
            let before = self.counts.insert((slot, insn), count).unwrap_or(0);
            let delta = count.saturating_sub(before);
            #[allow(clippy::cast_possible_wrap)]
            let offset = access
                .get("offset")
                .and_then(parse_hex_u64)
                .map(|o| o as i64);
            let w = self.writers.entry(insn).or_insert_with(|| Writer {
                wrote: 0,
                matched: 0,
                count: 0,
                form: access
                    .get("form")
                    .and_then(Value::as_str)
                    .unwrap_or("other")
                    .to_owned(),
                offset,
                base: access
                    .pointer("/base/0")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                text: access
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            });
            w.count = w.count.saturating_add(delta);
            if delta > 0 {
                wrote.insert(insn);
                if let (Some(n), Some(new)) = (read, h.get("new").and_then(Value::as_f64)) {
                    let same = match self.stored {
                        Some((stored, top)) => {
                            let (lo, hi) = stored.range(n, top);
                            lo <= new && new <= hi
                        }
                        None => (new - n).abs() <= tol,
                    };
                    if same {
                        matched.insert(insn);
                    }
                }
            }
        }
        if read.is_some() {
            self.rounds += 1;
            for insn in wrote {
                if let Some(w) = self.writers.get_mut(&insn) {
                    w.wrote += 1;
                }
            }
            for insn in matched {
                if let Some(w) = self.writers.get_mut(&insn) {
                    w.matched += 1;
                }
            }
        }
    }

    /// The instructions whose writes equalled the value on screen in every round.
    fn qualified(&self) -> Vec<u32> {
        if self.rounds == 0 {
            return Vec::new();
        }
        self.writers
            .iter()
            .filter(|(_, w)| w.matched == self.rounds)
            .map(|(insn, _)| *insn)
            .collect()
    }

    fn writers_json(&self) -> Value {
        self.writers
            .iter()
            .map(|(insn, w)| {
                json!({
                    "insn_rva": format!("{insn:#x}"),
                    "instruction": w.text,
                    "form": w.form,
                    "offset": w.offset.map(|o| format!("{o:#x}")),
                    "hits": w.count,
                    "rounds_written": w.wrote,
                    "rounds_matching_the_screen": w.matched,
                })
            })
            .collect()
    }
}

/// The instruction `promote` promoted.
#[derive(Debug, Clone)]
struct Promoted {
    insn_rva: u32,
    fn_rva: String,
    form: String,
    offset: Option<i64>,
    base: Option<String>,
}

struct Runner<'s> {
    server: &'s mut GoalsServer,
    recipe: Recipe,
    d: Directions,
    never: BTreeSet<String>,
    /// The values the recipe has read, by the state they were read on: a read after an
    /// input that leads there asks for them.
    shown_on: BTreeMap<String, BTreeSet<String>>,
    vars: BTreeMap<String, f64>,
    /// The latest number read of each value, and what they were at the last scan.
    seen: BTreeMap<String, f64>,
    at_scan: BTreeMap<String, f64>,
    /// The value the latest `read_screen` step read.
    hunted: Option<String>,
    /// The state the runner last confirmed in this game process.
    believed: Option<String>,
    /// By action: the keys the game ignored since the action last worked at its first try,
    /// and whether the last one was ignored.
    ignored: BTreeMap<String, (u32, bool)>,
    /// The latest agreed read, while no input was sent after it.
    fresh: Option<ScreenRead>,
    /// A read agreed in this game process.
    known: bool,
    ty: Option<ScanType>,
    watch: Option<Watch>,
    armed: bool,
    confirming: bool,
    rollback_guard_failed: bool,
    promoted: Option<Promoted>,
    /// Addresses this game process's scan or watch found (the only ones a `mutate` step
    /// may write to).
    found: BTreeSet<u64>,
    log: Vec<Value>,
    addresses: Vec<Value>,
    confirmations: Vec<Value>,
    pass: u32,
    boot: u64,
    hunt: action::Hunt,
    /// How the latest canary check ended.
    canary_word: &'static str,
    /// The value a `hunt_values` step is promoting, whose goal is not the recipe's.
    value_goal: Option<String>,
}

/// Runs `recipe` (checked against `d`; `refused` is the up-front refusal of an action a
/// `never` rule names) and answers what came of it.
pub(super) fn run(
    server: &mut GoalsServer,
    recipe: Recipe,
    d: Directions,
    refused: Option<String>,
) -> Ran {
    let Some(mode) = server.autopilot.as_ref() else {
        return Err("run_recipe runs only in an Autopilot run".to_owned()).into();
    };
    let boot = boot_seconds(mode.mission());
    let run_path = mode.run_path().to_path_buf();
    if let Err(e) = output_dir(&run_path) {
        return Err(e).into();
    }
    let recipe_json = json!(recipe);
    let started = match mode.journal().append(
        NewEntry::new(LIVE_STAGE, RECIPE_LINE, Status::Started)
            .tool("run_recipe")
            .goal(Some(&recipe.goal))
            .inputs(hash_value(&recipe_json)),
    ) {
        Ok(e) => e,
        Err(e) => {
            return Err(format!(
                "the run journal cannot be written ({e}), so the recipe did not start"
            ))
            .into()
        }
    };
    let mut r = Runner {
        never: never_actions(&d),
        server,
        recipe,
        d,
        shown_on: BTreeMap::new(),
        vars: BTreeMap::new(),
        seen: BTreeMap::new(),
        at_scan: BTreeMap::new(),
        hunted: None,
        believed: None,
        ignored: BTreeMap::new(),
        fresh: None,
        known: false,
        ty: None,
        watch: None,
        armed: false,
        confirming: false,
        rollback_guard_failed: false,
        promoted: None,
        found: BTreeSet::new(),
        log: Vec::new(),
        addresses: Vec::new(),
        confirmations: Vec::new(),
        pass: 1,
        boot,
        hunt: action::Hunt::default(),
        canary_word: "",
        value_goal: None,
    };
    let t0 = sledgehammer_autopilot::now_ms();
    let mut outcome = match refused {
        // The format's message names the step: `step 3 (action): ...`.
        Some(text) => Err(match text.split_once("): ") {
            Some((at, why)) if at.starts_with("step ") => Stop {
                refused: true,
                at: Some(format!("{at})")),
                why: why.to_owned(),
            },
            _ => Stop::refused(text),
        }),
        None => r.all(),
    };
    // A cancelled call may already have reached the game. A failed disarm
    // must not leave a watch running just because normal calls are now refused.
    if r.armed {
        if let Err(e) = r.disarm() {
            add_failure(&mut outcome, format!("watch cleanup failed: {}", e.text()));
        }
    }
    if r.armed || (r.confirming && outcome.is_err()) {
        if let Err(e) = r.end_existing(end_reason::ENDED, "recipe cleanup") {
            add_failure(&mut outcome, format!("session cleanup failed: {e}"));
        }
    }
    r.finish(&started, &run_path, &recipe_json, outcome, t0)
}

fn add_failure(outcome: &mut Result<(), Stop>, why: String) {
    match outcome {
        Ok(()) => *outcome = Err(Stop::failed(why)),
        Err(stop) => stop.why = format!("{}; {why}", stop.why),
    }
}

impl Runner<'_> {
    /// Cleanup only. Use the driver even after the owner has halted new calls.
    fn end_existing(&mut self, reason: &str, note: &str) -> Result<(), String> {
        let mode = self.server.autopilot.as_mut().ok_or("no run")?;
        if mode.live_parts().1.active_session().is_none() {
            return Ok(());
        }
        let ended = self.server.end_live_session(reason, note)?;
        let reply = &ended["game_reply"];
        if reply["ok"] == false
            || reply["ended"] == false
            || (reply["ok"] != true && reply["ended"] != true)
        {
            return Err(format!("game end unconfirmed: {}", reply["error"]));
        }
        self.armed = false;
        Ok(())
    }

    fn disarm(&mut self) -> Result<(), Stop> {
        if self.armed {
            let reply = self.call("live_watch", &json!({ "stop": true }))?;
            if reply["armed"].as_u64() != Some(0) {
                return Err(Stop::failed("the game did not confirm disarming the watch"));
            }
            self.armed = false;
        }
        Ok(())
    }

    /// One call, the way the model's own calls go.
    fn call(&mut self, tool: &str, args: &Value) -> Result<Value, Stop> {
        let goal = self
            .value_goal
            .clone()
            .unwrap_or_else(|| self.hunted_goal());
        let line = Line {
            stage: LIVE_STAGE,
            step: RECIPE_STEP_LINE,
            goal: Some(&goal),
            texts: false,
        };
        let c = self.server.checked_call(tool, args, &line);
        self.rollback_guard_failed = c.refused_by == Some("rollback_guard");
        let text = || {
            c.result
                .pointer("/content/0/text")
                .and_then(Value::as_str)
                .unwrap_or("no answer")
                .to_owned()
        };
        match (c.status, c.refused_by) {
            (_, Some(by)) => Err(Stop::refused(format!(
                "{tool} was refused by the {}: {}",
                by.replace('_', " "),
                text()
            ))),
            (Status::Refused, None) => {
                Err(Stop::refused(format!("{tool} was refused: {}", text())))
            }
            (Status::Done, None) if !is_error(&c.result) => Ok(c
                .result
                .get("structuredContent")
                .cloned()
                .unwrap_or(Value::Null)),
            _ => Err(Stop::failed(format!("{tool} failed: {}", text()))),
        }
    }

    fn note(&mut self, path: &str, s: &Step, found: Value) {
        self.log.push(json!({
            "pass": self.pass,
            "step": path,
            "do": s.kind(),
            "found": found,
        }));
    }

    fn sleep(&mut self, d: Duration) {
        if let Some(mode) = self.server.autopilot.as_mut() {
            mode.live_sleep(d);
        }
    }

    /// The whole recipe: the first pass, then the steps from the watch on.
    fn all(&mut self) -> Result<(), Stop> {
        // Harvest steps start their own game; cadence-only canary steps send no input
        // and need no screen navigation or vision read.
        if !self.recipe.is_harvest() && !self.recipe.is_cadence_only() {
            self.begin_pass()?;
        }
        let steps = self.recipe.steps.clone();
        self.steps("", &steps, None)?;
        self.unproven()
    }

    /// The start of a pass: the screen read (waiting while the game boots) and confirmed,
    /// then the way to `session.screen`.
    fn begin_pass(&mut self) -> Result<(), Stop> {
        let wait = if self.known { 0 } else { self.boot };
        let mut read = self.read(wait, &[])?;
        if !read.agreed && !self.d.boot_skip.is_empty() {
            let skips: Vec<Action> = self
                .d
                .boot_skip
                .iter()
                .filter(|id| !self.never.contains(*id))
                .filter_map(|id| self.d.action(id).cloned())
                .collect();
            for skip in &skips {
                let _ = self.call("session_confirm", &json!({ "state": UNKNOWN }));
                self.believed = None;
                if let Ok(next_read) = self.act(skip) {
                    read = next_read;
                    if read.agreed {
                        break;
                    }
                }
            }
        }
        if read.agreed {
            if self.believed.as_deref() != Some(read.state.as_str()) {
                self.call("session_confirm", &json!({ "state": read.state }))?;
                self.believed = Some(read.state.clone());
            }
        } else {
            self.believed = None;
        }
        let screen = self.recipe.session.screen.clone();
        let moves = self.goto(&screen).map_err(|e| e.at_start(&screen))?;
        self.log.push(json!({
            "pass": self.pass,
            "step": "start",
            "do": "goto",
            "found": { "state": screen, "moves": moves, "first_screen": read.state },
        }));
        Ok(())
    }

    fn steps(&mut self, prefix: &str, steps: &[Step], round: Option<u32>) -> Result<(), Stop> {
        for (i, s) in steps.iter().enumerate() {
            let path = if prefix.is_empty() {
                (i + 1).to_string()
            } else {
                format!("{prefix}.{}", i + 1)
            };
            self.step(&path, s, round)
                .map_err(|e| e.at(&path, s, round))?;
        }
        Ok(())
    }

    fn step(&mut self, path: &str, s: &Step, round: Option<u32>) -> Result<(), Stop> {
        match s {
            Step::Goto { state } => {
                let moves = self.goto(state)?;
                self.note(
                    path,
                    s,
                    json!({ "state": state, "moves": moves, "round": round }),
                );
            }
            Step::ReadScreen { value, var } => {
                let n = self.read_value(value)?;
                self.vars.insert(var.clone(), n);
                self.hunted = Some(value.clone());
                self.note(
                    path,
                    s,
                    json!({ "value": value, "as": var, "number": n, "state": self.believed, "round": round }),
                );
            }
            Step::Memscan {
                filter,
                value,
                ty,
                min,
                max,
            } => {
                let mut found =
                    self.memscan(*filter, value.as_ref(), *ty, min.as_ref(), max.as_ref())?;
                found["round"] = json!(round);
                self.note(path, s, found);
            }
            Step::Action { id, repeats } => {
                let a = self.d.action(id).cloned().ok_or_else(|| {
                    Stop::failed(format!("{id} is not an action of the directions"))
                })?;
                for _ in 0..repeats.unwrap_or(1) {
                    let read = self.act_again(&a)?;
                    if a.to != UNKNOWN_STATE && read.state != a.to {
                        return Err(Stop::failed(format!(
                            "after {id} the screen shows {}, and the directions say {}: nothing more is sent",
                            read.state, a.to
                        )));
                    }
                }
                self.note(
                    path,
                    s,
                    json!({ "action": id, "times": repeats.unwrap_or(1), "state": self.believed, "round": round }),
                );
            }
            Step::Walk {
                seconds,
                until,
                tries,
            } => {
                let mut found = self.walk(*seconds, until, tries.unwrap_or(1))?;
                found["round"] = json!(round);
                self.note(path, s, found);
            }
            Step::React {
                until,
                seconds,
                then,
            } => {
                let mut found = self.react(until, *seconds, then.as_deref())?;
                found["round"] = json!(round);
                self.note(path, s, found);
            }
            Step::Narrow {
                until_at_most,
                max_rounds,
                each_round,
            } => {
                let mut rounds = 0u32;
                let left = loop {
                    let left = self.candidates_left()?;
                    if left == 0 {
                        return Err(Stop::failed(
                            "the scan holds no address: the value is kept another way (another type, or a range scan)",
                        ));
                    }
                    if left <= u64::from(*until_at_most) {
                        break left;
                    }
                    if rounds == *max_rounds {
                        return Err(Stop::failed(format!(
                            "{left} addresses remain after {max_rounds} rounds, and the step wants at most {until_at_most}: more rounds, another action, or a larger until_at_most"
                        )));
                    }
                    rounds += 1;
                    self.steps(path, each_round, Some(rounds))?;
                };
                self.note(path, s, json!({ "rounds": rounds, "candidates": left }));
            }
            Step::HuntValues { values, max_rounds } => {
                let rounds = max_rounds.unwrap_or_else(|| default_hunt_rounds(values.len()));
                self.hunt_values(path, s, values, rounds)?;
            }
            Step::Watch {
                kind,
                seconds,
                during,
            } => {
                let found = self.arm_watch(path, *kind, *seconds, during)?;
                self.note(path, s, found);
            }
            Step::Promote { insn_rva, .. } => {
                let found = self.promote(insn_rva.map(|r| r.0))?;
                self.note(path, s, found);
            }
            Step::ConfirmInFreshSession {} => {
                let found = self.confirm()?;
                self.note(path, s, found.clone());
                self.confirming = false;
                self.confirmations.push(found);
            }
            Step::Trials { .. }
            | Step::Rank { .. }
            | Step::Freeze { .. }
            | Step::HeldOut { .. }
            | Step::Confirm {}
            | Step::VerifyNow { .. } => self.hunt_step(path, s)?,
            Step::Harvest {} => self.harvest_step(path, s)?,
            Step::Mutate { addr, test, ty } => {
                let found = self.mutate(path, s, addr.as_deref(), test.as_ref(), *ty)?;
                self.note(path, s, found);
            }
            Step::Canary {
                goal_id,
                candidate_rva,
                rivals,
                mode,
                action,
                after_action,
                competing,
                expect_screen,
                repeats,
                window_ms,
                min_hits,
                max_hits,
            } => {
                let params = canary::CanaryParams {
                    goal_id: goal_id.as_deref(),
                    candidate_rva: *candidate_rva,
                    rivals,
                    mode: *mode,
                    action: action.as_deref(),
                    after_action: after_action.as_deref(),
                    competing,
                    expect_screen: expect_screen.as_deref(),
                    repeats: *repeats,
                    window_ms: *window_ms,
                    min_hits: *min_hits,
                    max_hits: *max_hits,
                    home: None,
                };
                let found = self.canary(path, s, &params)?;
                self.note(path, s, found);
            }
            Step::VerifyTable {
                goal_id,
                candidate_rva,
                stride,
                max_entries,
                ptr_offset,
                name_offset,
                deref_first,
                min_valid_entries,
                min_module_ptrs,
                min_named_entries,
            } => {
                let params = verify_data::VerifyTableParams {
                    goal_id: goal_id.as_deref(),
                    candidate_rva: *candidate_rva,
                    stride: *stride,
                    max_entries: *max_entries,
                    ptr_offset: *ptr_offset,
                    name_offset: *name_offset,
                    deref_first: *deref_first,
                    min_valid_entries: *min_valid_entries,
                    min_module_ptrs: *min_module_ptrs,
                    min_named_entries: *min_named_entries,
                };
                let found = self.verify_table(path, s, &params)?;
                self.note(path, s, found);
            }
            Step::ProbeField {
                goal_id,
                candidate_rva,
                deref_offsets,
                ty,
                count,
                action,
                after_action,
                window_ms,
                check,
            } => {
                let params = verify_data::ProbeFieldParams {
                    goal_id: goal_id.as_deref(),
                    candidate_rva: *candidate_rva,
                    deref_offsets,
                    ty: *ty,
                    count: *count,
                    action: action.as_deref(),
                    after_action: after_action.as_deref(),
                    window_ms: *window_ms,
                    check,
                };
                let found = self.probe_field(path, s, &params)?;
                self.note(path, s, found);
            }
            Step::ExploreUi {
                keys,
                settle_ms,
                min_delta_ratio,
                min_dhash_bits,
                probe_subtabs,
                subtab_keys,
                canary_rvas,
            } => {
                let params = explore::ExploreParams {
                    keys,
                    settle_ms: *settle_ms,
                    min_delta_ratio: *min_delta_ratio,
                    min_dhash_bits: *min_dhash_bits,
                    probe_subtabs: *probe_subtabs,
                    subtab_keys,
                    canary_rvas,
                };
                let found = self.explore_ui(path, s, &params)?;
                self.note(path, s, found);
            }
            Step::VerifyHook {
                goal_id,
                candidate_rva,
                probe,
            } => {
                let params = verify_hook::VerifyHookParams {
                    goal_id: goal_id.as_deref(),
                    candidate_rva: *candidate_rva,
                    probe,
                };
                let found = self.verify_hook(path, s, &params)?;
                self.note(path, s, found);
            }
        }
        Ok(())
    }

    /// Reads the screen: a double read through `read_screen`, asking for `values`.
    fn read(&mut self, wait: u64, values: &[String]) -> Result<ScreenRead, Stop> {
        let r = self.call(
            "read_screen",
            &json!({ "values": values, "wait_for_known_s": wait }),
        )?;
        let hazards: Vec<&str> = r
            .get("hazards")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if !hazards.is_empty() {
            return Err(Stop::failed(format!(
                "read_screen saw {} on screen: the live session is over and the run stops",
                hazards.join(", ")
            )));
        }
        let agreed = r.get("agreed").and_then(Value::as_bool) == Some(true);
        let mut numbers = BTreeMap::new();
        for v in r
            .get("values")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(id), Some(n)) = (
                v.get("id").and_then(Value::as_str),
                v.get("number").and_then(Value::as_f64),
            ) {
                numbers.insert(id.to_owned(), n);
            }
        }
        let read = ScreenRead {
            state: r
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or(UNKNOWN)
                .to_owned(),
            agreed,
            values: numbers,
            why: r
                .get("why")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            ignored: false,
        };
        if agreed {
            self.known = true;
            for (id, n) in &read.values {
                self.seen.insert(id.clone(), *n);
            }
            self.fresh = Some(read.clone());
        } else {
            self.fresh = None;
        }
        Ok(read)
    }

    /// The number of `value` on screen now: from the read after the last input when no
    /// input followed it, or from a new read.
    fn read_value(&mut self, value: &str) -> Result<f64, Stop> {
        let read = match self.fresh.clone() {
            Some(r) if r.values.contains_key(value) => r,
            _ => {
                let r = self.read(0, &[value.to_owned()])?;
                if !r.agreed {
                    return Err(Stop::failed(format!(
                        "the screen reads did not agree ({}): nothing is confirmed",
                        r.why
                    )));
                }
                if self.believed.as_deref() != Some(r.state.as_str()) {
                    self.call("session_confirm", &json!({ "state": r.state }))?;
                    self.believed = Some(r.state.clone());
                }
                r
            }
        };
        let n = read.values.get(value).copied().ok_or_else(|| {
            Stop::failed(format!(
                "the screen reads agreed on {}, and neither read gave a number for {value}",
                read.state
            ))
        })?;
        self.shown_on
            .entry(read.state)
            .or_default()
            .insert(value.to_owned());
        Ok(n)
    }

    /// Sends one listed action through the directed session, then reads the screen and
    /// confirms the state the reads agreed on (or unknown, and stops).
    fn act(&mut self, a: &Action) -> Result<ScreenRead, Stop> {
        self.act_at_pace(a, false)
    }

    /// [`Runner::act`], or with `early` the same without waiting longer than the screen
    /// needs to settle. If the screen then does not show where the action leads, the rest
    /// of the settle time passes and it is read once more before anything is confirmed.
    ///
    /// A screen that did not change at all is read again after [`IGNORED_WAIT`]. If it then
    /// shows where the action leads, the screen is slower than the directions say, and that
    /// stops the run. If it still did not change, the read says the key was ignored.
    fn act_at_pace(&mut self, a: &Action, early: bool) -> Result<ScreenRead, Stop> {
        if self.never.contains(&a.id) {
            return Err(Stop::refused(format!(
                "a never rule of the directions names {}, so a recipe never sends it",
                a.id
            )));
        }
        self.fresh = None;
        let from = self.believed.clone();
        let sent = if early {
            json!({ "action": a.id, "early": true, "picture": false })
        } else {
            json!({ "action": a.id })
        };
        let sent = self.call("session_act", &sent)?;
        let left = sent
            .pointer("/settled/left_ms")
            .and_then(Value::as_u64)
            .filter(|_| sent.pointer("/settled/early") == Some(&json!(true)));
        let shown: Vec<String> = self
            .shown_on
            .get(&a.to)
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();
        let mut read = self.read(0, &shown)?;
        if let Some(left) = left {
            if !read.agreed || (a.to != UNKNOWN_STATE && read.state != a.to) {
                self.sleep(Duration::from_millis(left));
                read = self.read(0, &shown)?;
            }
        }
        let unchanged = |read: &ScreenRead| {
            read.agreed
                && a.to != UNKNOWN_STATE
                && read.state != a.to
                && from.as_deref() == Some(read.state.as_str())
        };
        let mut slow = None;
        if unchanged(&read) {
            let first = read.state;
            self.sleep(IGNORED_WAIT);
            read = self.read(0, &shown)?;
            if read.agreed && read.state == a.to {
                slow = Some(first);
            }
        }
        if !read.agreed && !shown.is_empty() {
            // The screen may not show the value this time: the state is what matters here.
            read = self.read(0, &[])?;
        }
        if !read.agreed {
            // The trial gets its verdict, so the directed session is not left waiting.
            let _ = self.call("session_confirm", &json!({ "state": UNKNOWN }));
            self.believed = None;
            return Err(Stop::failed(format!(
                "after {} the screen reads did not agree ({}): nothing more is sent",
                a.id, read.why
            )));
        }
        self.call("session_confirm", &json!({ "state": read.state }))?;
        self.believed = Some(read.state.clone());
        if let Some(first) = slow {
            return Err(Stop::failed(format!(
                "after {} the screen shows {first}, and shows {} only up to {} s later: the settle_ms of the directions is too short for it, and nothing more is sent",
                a.id,
                a.to,
                IGNORED_WAIT.as_secs()
            )));
        }
        if unchanged(&read) {
            let row = self.ignored.entry(a.id.clone()).or_default();
            row.0 += 1;
            row.1 = true;
            read.ignored = row.0 <= MAX_IGNORED;
        } else if let Some(row) = self.ignored.get_mut(&a.id) {
            // Right after an ignored key this may be that key's screen, coming late. Only
            // an action that works at its first try shows that the game is not just slow.
            if row.1 {
                row.1 = false;
            } else {
                self.ignored.remove(&a.id);
            }
        }
        Ok(read)
    }

    /// [`Runner::act`], sending the action again while the game ignores its key.
    fn act_again(&mut self, a: &Action) -> Result<ScreenRead, Stop> {
        loop {
            let read = self.act(a)?;
            if !read.ignored {
                return Ok(read);
            }
        }
    }

    /// Reaches `state` with the fewest listed actions no `never` rule names.
    fn goto(&mut self, state: &str) -> Result<Vec<String>, Stop> {
        let from = self.believed.clone();
        let path: Vec<Action> = route(&self.d, from.as_deref(), state, &self.never)
            .ok_or_else(|| {
                Stop::failed(format!(
                    "there is no way from {} to {state} with listed actions that no never rule names",
                    from.as_deref().unwrap_or("an unknown screen")
                ))
            })?
            .into_iter()
            .cloned()
            .collect();
        let mut moves = Vec::new();
        for a in &path {
            let read = self.act_again(a)?;
            moves.push(a.id.clone());
            if read.state != a.to {
                return Err(Stop::failed(format!(
                    "after {} the screen shows {}, and the directions say {}: the step stops",
                    a.id, read.state, a.to
                )));
            }
        }
        Ok(moves)
    }

    /// Addresses the scan holds now.
    fn candidates_left(&mut self) -> Result<u64, Stop> {
        let r = self.call("live_candidates", &json!({ "limit": 1 }))?;
        r.get("total")
            .and_then(Value::as_u64)
            .ok_or_else(|| Stop::failed("live_candidates gave no total"))
    }

    /// The change on screen since the last scan, for a `_by` scan without a value.
    fn screen_change(&self, filter: Filter) -> Result<f64, Stop> {
        let id = self.hunted.clone().ok_or_else(|| {
            Stop::failed(
                "no value was read yet: a read_screen step comes before a _by scan without a value",
            )
        })?;
        let (Some(before), Some(now)) = (self.at_scan.get(&id), self.seen.get(&id)) else {
            return Err(Stop::failed(format!(
                "{id} was not read both at the last scan and since: read it before the scan and after the action"
            )));
        };
        let change = match filter {
            Filter::IncreasedBy => now - before,
            _ => before - now,
        };
        if change > 0.0 {
            Ok(change)
        } else {
            Err(Stop::failed(format!(
                "{id} did not {} on screen since the last scan",
                if filter == Filter::IncreasedBy {
                    "increase"
                } else {
                    "decrease"
                }
            )))
        }
    }

    fn eval(&self, e: &Expr) -> Result<f64, Stop> {
        e.eval(|n| self.vars.get(n).copied()).map_err(Stop::failed)
    }

    fn memscan(
        &mut self,
        filter: Filter,
        value: Option<&Expr>,
        ty: Option<ScanType>,
        min: Option<&Expr>,
        max: Option<&Expr>,
    ) -> Result<Value, Stop> {
        let mut args = json!({ "op": filter.as_str() });
        let mut used = Value::Null;
        if let Some(t) = ty {
            args["type"] = json!(t.as_str());
        }
        let amount = match value {
            Some(e) => Some(self.eval(e)?),
            None if filter.by_amount() => Some(self.screen_change(filter)?),
            None => None,
        };
        if let Some(v) = amount {
            args["value"] = json!(v);
            used = json!(v);
        }
        if let (Some(lo), Some(hi)) = (min, max) {
            let (lo, hi) = (self.eval(lo)?, self.eval(hi)?);
            args["min"] = json!(lo);
            args["max"] = json!(hi);
            used = json!([lo, hi]);
        }
        let r = self.call("live_scan", &args)?;
        if let Some(t) = ty {
            self.ty = Some(t);
        }
        self.at_scan = self.seen.clone();
        Ok(json!({
            "filter": filter.as_str(),
            "value": used,
            "type": self.ty.map(ScanType::as_str),
            "candidates": r.get("candidates"),
        }))
    }

    /// The addresses a scan (`slot`, or the default one) holds, `most` of them at most.
    fn candidate_addrs(&mut self, slot: Option<&str>, most: usize) -> Result<Vec<String>, Stop> {
        let mut args = json!({ "limit": most + 1 });
        if let Some(slot) = slot {
            args["slot"] = json!(slot);
        }
        let list = self.call("live_candidates", &args)?;
        let total = list.get("total").and_then(Value::as_u64).unwrap_or(0);
        if total > u64::try_from(most).unwrap_or(u64::MAX) {
            return Err(Stop::failed(format!(
                "the scan holds {total} addresses and a watch takes at most {most}: narrow further"
            )));
        }
        Ok(list
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|i| i.get("addr").and_then(Value::as_str).map(str::to_owned))
            .collect())
    }

    /// Arms a watch on `addrs`, in place of any that was armed.
    fn arm(
        &mut self,
        path: &str,
        kind: WatchKind,
        ty: ScanType,
        addrs: &[String],
    ) -> Result<(), Stop> {
        self.found
            .extend(addrs.iter().filter_map(|a| parse_hex_u64(&json!(a))));
        self.disarm()?;
        // The reply may be lost after the game armed the watch.
        self.armed = true;
        self.call(
            "live_watch",
            &json!({ "addrs": addrs, "type": ty.as_str(), "kind": kind.as_str() }),
        )?;
        self.addresses.push(json!({
            "pass": self.pass,
            "step": path,
            "watched": addrs,
        }));
        self.watch = Some(Watch {
            addrs: addrs.to_vec(),
            kind,
            ty,
            stored: None,
            rounds: 0,
            writers: BTreeMap::new(),
            counts: BTreeMap::new(),
            hits_seen: false,
        });
        Ok(())
    }

    /// Arms the watch on what the scan holds, runs `during` (a `live_hits` after each read
    /// of the screen, one round each), waits up to `seconds` for a hit, reads the hits.
    /// The watch stays armed until `promote` has taken its instruction.
    fn arm_watch(
        &mut self,
        path: &str,
        kind: WatchKind,
        seconds: u32,
        during: &[Step],
    ) -> Result<Value, Stop> {
        let addrs = self.candidate_addrs(None, MAX_WATCHED)?;
        if addrs.is_empty() {
            return Err(Stop::failed("the scan holds no address to watch"));
        }
        let ty = self
            .ty
            .ok_or_else(|| Stop::failed("there is no scan: a memscan with a type comes first"))?;
        self.arm(path, kind, ty, &addrs)?;
        for (j, d) in during.iter().enumerate() {
            let p = format!("{path}.{}", j + 1);
            self.step(&p, d, None).map_err(|e| e.at(&p, d, None))?;
            if let Step::ReadScreen { value, .. } = d {
                let n = self.seen.get(value).copied();
                let hits = self.call("live_hits", &json!({}))?;
                if let Some(w) = self.watch.as_mut() {
                    w.observe(&hits, n);
                }
            }
        }
        // Wait for a hit, polling about ten times over the step's seconds.
        let poll = Duration::from_secs(u64::from((seconds / 10).max(1)));
        let mut waited = Duration::ZERO;
        loop {
            let hits = self.call("live_hits", &json!({}))?;
            let seen = self.watch.as_mut().is_some_and(|w| {
                w.observe(&hits, None);
                w.hits_seen
            });
            if seen || waited >= Duration::from_secs(u64::from(seconds)) {
                break;
            }
            self.sleep(poll);
            waited += poll;
        }
        let w = self
            .watch
            .as_ref()
            .ok_or_else(|| Stop::failed("no watch"))?;
        Ok(json!({
            "kind": w.kind.as_str(),
            "watched": w.addrs.len(),
            "rounds": w.rounds,
            "writers": w.writers_json(),
            "qualified": w.qualified().iter().map(|r| format!("{r:#x}")).collect::<Vec<_>>(),
        }))
    }

    /// Promotes the instruction that wrote the value on screen in every round of the
    /// watch (or the one the recipe names, which must be one of them).
    fn promote(&mut self, named: Option<u32>) -> Result<Value, Stop> {
        let w = self
            .watch
            .clone()
            .ok_or_else(|| Stop::failed("there is no watch to promote from"))?;
        let qualified = w.qualified();
        let list = |q: &[u32]| {
            q.iter()
                .map(|r| format!("{r:#x}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let chosen = match named {
            Some(r) if qualified.contains(&r) => r,
            Some(r) => {
                return Err(Stop::failed(format!(
                    "{r:#x} did not write the value on screen in every round of the watch; {}",
                    if qualified.is_empty() {
                        "no instruction did".to_owned()
                    } else {
                        format!("these did: {}", list(&qualified))
                    }
                )))
            }
            None => match qualified.as_slice() {
                [one] => *one,
                [] => {
                    return Err(Stop::failed(format!(
                        "no instruction wrote the value on screen in every round of the watch ({} round(s), {} writer(s) seen)",
                        w.rounds,
                        w.writers.len()
                    )))
                }
                many => {
                    return Err(Stop::failed(format!(
                        "{} instructions wrote the value on screen in every round of the watch: {}. A display copy and the value itself look alike: name the one to promote with insn_rva",
                        many.len(),
                        list(many)
                    )))
                }
            },
        };
        let writer = w
            .writers
            .get(&chosen)
            .ok_or_else(|| Stop::failed("missing writer"))?;
        if writer.offset.is_none() {
            return Err(Stop::failed(
                "the writer has no field offset; nothing was promoted",
            ));
        }
        let goal = self
            .value_goal
            .clone()
            .unwrap_or_else(|| self.recipe.goal.clone());
        let r = self.call(
            "live_promote_watchpoint",
            &json!({ "id": goal, "goal_id": goal, "insn_rva": format!("{chosen:#x}") }),
        )?;
        let update = r.get("goal_update").cloned().unwrap_or(Value::Null);
        if update.get("saved").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed(format!(
                "the writer was promoted, and goal {goal} was not updated: {}",
                update
                    .get("warning")
                    .and_then(Value::as_str)
                    .unwrap_or("no goal update")
            )));
        }
        self.promoted = Some(Promoted {
            insn_rva: chosen,
            fn_rva: r
                .get("fn_rva")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            form: writer.form.clone(),
            offset: writer.offset,
            base: writer.base.clone(),
        });
        self.disarm()?;
        Ok(json!({
            "insn_rva": format!("{chosen:#x}"),
            "fn_rva": r.get("fn_rva"),
            "offset": r.get("offset"),
            "width": r.get("width"),
            "goal_status": update.get("status"),
            "evidence": "a live watchpoint, attested by tool code",
            "chosen_by": if named.is_some() { "the recipe's insn_rva" } else { "the only writer that matched the screen in every round" },
        }))
    }

    /// Ends the session, starts a fresh one, runs the steps up to the watch again and
    /// checks the promoted instruction writes the value as the same field.
    fn confirm(&mut self) -> Result<Value, Stop> {
        let p = self
            .promoted
            .clone()
            .ok_or_else(|| Stop::failed("there is nothing promoted to confirm"))?;
        let goal = self.recipe.goal.clone();
        let status = self.call("live_session_status", &json!({}))?;
        if status.get("up").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed("no live session is up"));
        }
        let kind = status
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("trace")
            .to_owned();
        let offset = p.offset.ok_or_else(|| {
            Stop::failed("the promoted writer has no field offset; nothing was recorded")
        })?;
        let old_pid = self.pid()?;
        self.disarm()?;
        self.call(
            "live_session_end",
            &json!({ "reason": format!("live recipe for {goal}: a fresh game process confirms the promoted writer") }),
        )?;
        self.confirming = true;
        let up = self.call(
            "live_session_start",
            &json!({
                "kind": kind,
                "reason": format!("live recipe for {goal}: confirm in a fresh game process that the instruction promoted in the last session writes the value again"),
            }),
        )?;
        let session = up.get("session").cloned().unwrap_or(Value::Null);
        // A new game process: nothing the runner knew of the old one holds.
        self.believed = None;
        self.fresh = None;
        self.known = false;
        self.watch = None;
        self.found.clear();
        self.vars.clear();
        self.seen.clear();
        self.at_scan.clear();
        self.hunted = None;
        let new_pid = self.pid()?;
        if new_pid == old_pid {
            return Err(Stop::failed(format!(
                "the new session reached the same game process (pid {new_pid}): a confirmation needs a fresh one"
            )));
        }
        self.pass += 1;
        self.begin_pass()?;
        let rerun = self.recipe.rerun().to_vec();
        self.steps("", &rerun, None)?;
        let w = self
            .watch
            .clone()
            .ok_or_else(|| Stop::failed("the second run had no watch"))?;
        let qualified = w.qualified();
        let same = w.writers.get(&p.insn_rva).filter(|x| {
            qualified.contains(&p.insn_rva) && x.form == p.form && x.offset == Some(offset)
        });
        self.disarm()?;
        let Some(same) = same.cloned() else {
            return Err(Stop::failed(format!(
                "in the fresh game process {:#x} did not write the value on screen as [object + {}] in every round (qualified there: {}); nothing was recorded",
                p.insn_rva,
                p.offset.map_or_else(|| "?".to_owned(), |o| format!("{o:#x}")),
                if qualified.is_empty() {
                    "none".to_owned()
                } else {
                    qualified
                        .iter()
                        .map(|r| format!("{r:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            )));
        };

        let attested_by = Attestation::tool(
            tool_names::MCP_LIVE_RECIPE_CONFIRM,
            env!("CARGO_PKG_VERSION"),
        )
        .map_err(Stop::failed)?;
        let reference = format!("watchpoint:fn:{}@{:#x}", p.fn_rva, p.insn_rva);
        let attempt = record_replication_attempt(
            self.server.workspace.project_dir(),
            NewReplicationAttempt {
                goal_id: goal.clone(),
                strategy: ReplicationStrategy::LiveWatchpoint,
                hypothesis: format!(
                    "In a fresh game process the instruction at {:#x} writes the value on screen as [object + {offset:#x}] again.",
                    p.insn_rva
                ),
                command: format!(
                    "run_recipe confirm_in_fresh_session goal={goal} insn_rva={:#x}",
                    p.insn_rva
                ),
                outcome: ReplicationOutcome::Confirmed,
                summary: format!(
                    "In a fresh game process {:#x} wrote the value shown on screen in all {} round(s) of the watch, as [{} + {offset:#x}].",
                    p.insn_rva,
                    w.rounds,
                    same.base.as_deref().or(p.base.as_deref()).unwrap_or("object")
                ),
                evidence_refs: vec![reference],
                suggested_human_test: None,
                attested_by,
            },
        )
        .map_err(|e| Stop::failed(format!("the confirmation cannot be recorded: {e}")))?;
        Ok(json!({
            "session": session,
            "new_process": true,
            "insn_rva": format!("{:#x}", p.insn_rva),
            "offset": format!("{offset:#x}"),
            "rounds": w.rounds,
            "matched": true,
            "replication": attempt.id,
            "attested_by": attempt.attested_by.map(|a| a.to_string()),
        }))
    }

    /// The game's process ID, from the live link.
    fn pid(&mut self) -> Result<u64, Stop> {
        let st = self.call("live_status", &json!({}))?;
        st.get("pid")
            .and_then(Value::as_u64)
            .filter(|p| *p > 0 && u32::try_from(*p).is_ok())
            .ok_or_else(|| Stop::failed("the game did not report its process ID"))
    }

    /// Writes the result file, journals the `recipe` line's end and answers.
    fn finish(
        self,
        started: &Entry,
        run: &Path,
        recipe_json: &Value,
        outcome: Result<(), Stop>,
        t0: u64,
    ) -> Ran {
        let (word, status, why) = match &outcome {
            Ok(()) if self.hunt.pending_review => ("pending_owner_review", Status::Done, None),
            Ok(()) => ("done", Status::Done, None),
            Err(s) if s.refused => ("refused", Status::Refused, Some(s.text())),
            Err(s) => ("failed", Status::Failed, Some(s.text())),
        };
        let at = outcome.as_ref().err().and_then(|s| s.at.clone());
        let promoted = self.promoted.as_ref().map(|p| {
            json!({
                "insn_rva": format!("{:#x}", p.insn_rva),
                "fn_rva": p.fn_rva,
                "form": p.form,
                "offset": p.offset.map(|o| format!("{o:#x}")),
            })
        });
        let goal = self.recipe.goal.clone();
        let file = result_file(run, &goal);
        let body = ResultFile {
            schema: RECIPE_RESULT_SCHEMA,
            goal: &goal,
            outcome: word,
            why: why.as_deref(),
            started_ms: t0,
            ended_ms: sledgehammer_autopilot::now_ms(),
            recipe: recipe_json,
            steps: &self.log,
            addresses: &self.addresses,
            promoted: promoted.as_ref(),
            confirmations: &self.confirmations,
        };
        let written = file
            .as_ref()
            .map_err(Clone::clone)
            .and_then(|(path, _)| write_json_atomic(path, &body));
        let mut answer = json!({
            "outcome": word,
            "goal": goal,
            "steps": self.log,
            "promoted": promoted,
            "confirmations": self.confirmations,
        });
        if let Some(why) = &why {
            answer["why"] = json!(why);
        }
        match (&file, &written) {
            (Ok((_, name)), Ok(())) => answer["result_file"] = json!(name),
            (Err(e), _) | (_, Err(e)) => answer["result_file_error"] = json!(e),
        }
        let harvested = self.recipe.is_harvest();
        answer["next"] = json!(match word {
            "done" if harvested => "the merged harvest is loaded: the offline tools see its names now; the file stays private in the run folder",
            "done" if self.recipe.hunts_values() => "every value has live watchpoint evidence from this session; the recipe_starter hunt for one goal confirms it in a fresh game process, and judge_goal shows where it stands",
            "failed" if self.recipe.hunts_values() => "the hunt_values step says which values were proven, and those keep their evidence; hunt the others alone with recipe_starter, or change the directions",
            "done" if promoted.is_some() => "the goal has live watchpoint evidence; judge_goal shows where it stands",
            "done" => "every step ran; judge_goal shows where the goal stands",
            "refused" => "a rule refused the step: change the recipe, or do what the refusal says",
            _ => "change the recipe where it stopped (more rounds, another action, insn_rva) and run it again",
        });
        if let Some(next) = action::next_words(&self.recipe, word, self.hunt.applied.as_deref()) {
            answer["next"] = json!(next);
        }
        let note = match &at {
            Some(at) => format!("{word} at {at}"),
            None => word.to_owned(),
        };
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::ending(started, status)
                    .outputs(hash_value(&answer))
                    .note(note.clone()),
            );
        }
        let result = if status == Status::Done {
            ok_result(answer)
        } else {
            error_result(&answer.to_string())
        };
        Ran {
            result,
            status: Some(status),
            note: Some(note),
        }
    }
}

impl Stop {
    /// A stop on the way to `session.screen`, at the start of a pass.
    fn at_start(mut self, screen: &str) -> Self {
        if self.at.is_none() {
            self.at = Some(format!("the start (goto {screen})"));
        }
        self
    }
}

/// The result file (`sledgehammer.live-recipe-result/1`). Its own schema comes first: the
/// content guard reads the first 4 KiB of a file, and the recipe inside has a schema too.
#[derive(Serialize)]
struct ResultFile<'a> {
    schema: &'static str,
    goal: &'a str,
    outcome: &'a str,
    why: Option<&'a str>,
    started_ms: u64,
    ended_ms: u64,
    recipe: &'a Value,
    steps: &'a [Value],
    addresses: &'a [Value],
    promoted: Option<&'a Value>,
    confirmations: &'a [Value],
}

fn output_dir(run: &Path) -> Result<std::path::PathBuf, String> {
    let dir = run.join(RESULTS_DIR);
    match std::fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    let meta = std::fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() || sledgehammer_discover::inventory::linked(&meta) {
        return Err("recipe output needs a private directory without links".into());
    }
    Ok(dir)
}

/// `<run>/recipes/<goal>-<n>.json` for the next `n`, and its name in the run folder.
fn result_file(run: &Path, goal: &str) -> Result<(std::path::PathBuf, String), String> {
    let stem: String = goal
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
    let dir = output_dir(run)?;
    for n in 1..10_000u32 {
        let name = format!("{stem}-{n}.json");
        let path = dir.join(&name);
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok((path, format!("{RESULTS_DIR}/{name}")));
        }
    }
    Err(format!(
        "{}: too many result files for {goal}",
        dir.display()
    ))
}
