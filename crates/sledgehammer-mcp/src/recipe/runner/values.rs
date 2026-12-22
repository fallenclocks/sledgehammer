//! The `hunt_values` step: several numbers on screen, hunted together.
//!
//! One pass over memory seeds a scan for every value. Every action then narrows all of
//! them: the value it changed by how far the screen moved, the others by staying the same.
//! A value whose scans are small enough gets a hardware watch on its own action, and the
//! one instruction that wrote the number on screen in every round is promoted to its goal.

use std::collections::BTreeMap;

use serde_json::{json, Value};
use sledgehammer_autopilot::recipe::{
    value_change, value_slots, ScanType, Step, WatchKind, HUNT_WATCH_ROUNDS, MAX_WATCHED,
};
use sledgehammer_discover::run_directions::Action;

use super::{Runner, Stop};

/// How far a float in memory may be from the number on screen, or two of them from the
/// change on screen: the screen rounds both ends.
const FLOAT_TOLERANCE: f64 = 1.0;
/// Times a value's action may leave its number as it was before the hunt gives it up.
const MAX_STILL: u32 = 2;

/// One scan of a value: its slot in the game, its type and the addresses it holds.
struct Slot {
    name: String,
    ty: ScanType,
    left: u64,
    capped: bool,
}

/// One value of the hunt.
struct Hunted {
    id: String,
    action: Action,
    /// Where the action is sent from.
    from: String,
    slots: Vec<Slot>,
    /// The number on screen at the last scan.
    last: f64,
    rounds: u32,
    still: u32,
    /// How it ended: what was promoted, or why nothing was.
    end: Option<Result<Value, String>>,
}

impl Hunted {
    fn small_enough(&self) -> bool {
        let most = u64::try_from(MAX_WATCHED).unwrap_or(u64::MAX);
        self.slots.iter().all(|s| s.left <= most)
    }

    fn left(&self) -> u64 {
        self.slots.iter().map(|s| s.left).sum()
    }

    /// Drops the scans that hold nothing. With none left the value is given up.
    fn drop_empty(&mut self) {
        let capped = self.slots.iter().any(|s| s.capped);
        self.slots.retain(|s| s.left > 0);
        if self.slots.is_empty() && self.end.is_none() {
            self.end = Some(Err(if capped {
                "no address is left, and its first scan was cut short because the number is too common: change it to a rarer one first".to_owned()
            } else {
                "no address is left: the game keeps it as another type, or not as the number shown"
                    .to_owned()
            }));
        }
    }
}

impl Runner<'_> {
    /// Hunts `ids` together. A value that is not proven never stops the others; a refusal,
    /// a hazard, a lost screen or a watch that cannot be removed stops the recipe.
    pub(super) fn hunt_values(
        &mut self,
        path: &str,
        s: &Step,
        ids: &[String],
        max_rounds: u32,
    ) -> Result<(), Stop> {
        let mut hunt = self.seed_values(ids)?;
        let mut rounds = 0;
        let ended = self.hunt_all(path, &mut hunt, max_rounds, &mut rounds);
        // Also when the hunt was stopped: what was proven before that keeps its evidence.
        let results: Vec<Value> = hunt
            .iter()
            .map(|v| match &v.end {
                Some(Ok(found)) => {
                    json!({ "value": v.id, "proven": true, "rounds": v.rounds, "promoted": found })
                }
                Some(Err(why)) => {
                    json!({ "value": v.id, "proven": false, "rounds": v.rounds, "why": why })
                }
                None => json!({
                    "value": v.id, "proven": false, "rounds": v.rounds,
                    "why": "the hunt stopped before it was done with this value",
                }),
            })
            .collect();
        self.note(path, s, json!({ "rounds": rounds, "values": results }));
        ended?;
        let unproven: Vec<String> = hunt
            .iter()
            .filter_map(|v| match &v.end {
                Some(Err(why)) => Some(format!("{}: {why}", v.id)),
                _ => None,
            })
            .collect();
        if unproven.is_empty() {
            return Ok(());
        }
        Err(Stop::failed(format!(
            "{} of {} values were not proven ({})",
            unproven.len(),
            hunt.len(),
            unproven.join("; ")
        )))
    }

    /// Narrows, watches and promotes until every value of `hunt` has its end.
    fn hunt_all(
        &mut self,
        path: &str,
        hunt: &mut [Hunted],
        max_rounds: u32,
        rounds: &mut u32,
    ) -> Result<(), Stop> {
        loop {
            for v in hunt.iter_mut() {
                if v.end.is_none() && v.small_enough() {
                    let end = self.watch_value(path, v)?;
                    v.end = Some(end);
                }
            }
            // The value tried least goes next, so one stubborn value cannot use the rounds up.
            let Some(next) = hunt
                .iter()
                .enumerate()
                .filter(|(_, v)| v.end.is_none())
                .min_by_key(|(_, v)| v.rounds)
                .map(|(i, _)| i)
            else {
                return Ok(());
            };
            if *rounds == max_rounds {
                for v in hunt.iter_mut().filter(|v| v.end.is_none()) {
                    v.end = Some(Err(format!(
                        "{} addresses remain after the hunt's {max_rounds} rounds",
                        v.left()
                    )));
                }
                return Ok(());
            }
            *rounds += 1;
            self.values_round(hunt, next)?;
        }
    }

    /// Reads every value and starts all their scans in one pass over memory.
    fn seed_values(&mut self, ids: &[String]) -> Result<Vec<Hunted>, Stop> {
        let shown = self.read_values(ids)?;
        let mut hunt = Vec::new();
        let mut batch = Vec::new();
        for id in ids {
            let value =
                self.d.values.iter().find(|v| &v.id == id).ok_or_else(|| {
                    Stop::failed(format!("{id} is not a value of the directions"))
                })?;
            let action = value_change(value, &self.d, &self.never)
                .map_err(Stop::failed)?
                .action
                .clone();
            let types = value_slots(value).map_err(Stop::failed)?;
            let from = if self.d.state(&action.from).is_some() {
                action.from.clone()
            } else {
                self.recipe.session.screen.clone()
            };
            let mut v = Hunted {
                id: id.clone(),
                action,
                from,
                slots: Vec::new(),
                last: 0.0,
                rounds: 0,
                still: 0,
                end: None,
            };
            match shown.get(id) {
                None => {
                    v.end = Some(Err(format!(
                        "the reads of {} gave no agreed number for it",
                        self.recipe.session.screen
                    )));
                }
                // Most of a game's memory is zero.
                Some(n) if *n == 0.0 => {
                    v.end = Some(Err(
                        "it shows 0, which is too common to scan for: change it first".to_owned(),
                    ));
                }
                Some(n) => {
                    v.last = *n;
                    for ty in types {
                        let name = format!("hunt{}.{}", hunt.len(), ty.as_str());
                        let mut q = json!({
                            "slot": name, "type": ty.as_str(), "op": "exact", "value": n,
                        });
                        if ty.is_float() {
                            q["tolerance"] = json!(FLOAT_TOLERANCE);
                        }
                        batch.push(q);
                        v.slots.push(Slot {
                            name,
                            ty,
                            left: 0,
                            capped: false,
                        });
                    }
                }
            }
            hunt.push(v);
        }
        if batch.is_empty() {
            return Ok(hunt);
        }
        let r = self.call("live_scan", &json!({ "batch": batch }))?;
        let counted: BTreeMap<&str, (u64, bool)> = r
            .get("slots")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| {
                Some((
                    s.get("slot")?.as_str()?,
                    (
                        s.get("candidates")?.as_u64()?,
                        s.get("capped").and_then(Value::as_bool) == Some(true),
                    ),
                ))
            })
            .collect();
        for v in &mut hunt {
            for slot in &mut v.slots {
                (slot.left, slot.capped) = *counted
                    .get(slot.name.as_str())
                    .ok_or_else(|| Stop::failed("the scan did not answer for every value"))?;
            }
            v.drop_empty();
        }
        Ok(hunt)
    }

    /// The numbers of `ids` on the screen now. Values asked for together must all be shown
    /// for two reads to agree, so when they do not, each is read on its own.
    fn read_values(&mut self, ids: &[String]) -> Result<BTreeMap<String, f64>, Stop> {
        let screen = self.recipe.session.screen.clone();
        let together = self.read(0, ids)?;
        let mut reads = Vec::new();
        if together.agreed {
            reads.push(together);
        } else {
            for id in ids {
                reads.push(self.read(0, std::slice::from_ref(id))?);
            }
        }
        let mut out = BTreeMap::new();
        for read in reads.into_iter().filter(|r| r.agreed) {
            if read.state != screen {
                return Err(Stop::failed(format!(
                    "the screen shows {}, and the hunt reads its values on {screen}",
                    read.state
                )));
            }
            out.extend(read.values);
        }
        // Every later read of this screen asks for the values it showed.
        self.shown_on
            .entry(screen)
            .or_default()
            .extend(out.keys().cloned());
        Ok(out)
    }

    /// Sends the action of value `next` and narrows every open value by what the screen
    /// then shows.
    fn values_round(&mut self, hunt: &mut [Hunted], next: usize) -> Result<(), Stop> {
        hunt[next].rounds += 1;
        let (id, action, from) = {
            let v = &hunt[next];
            (v.id.clone(), v.action.clone(), v.from.clone())
        };
        let mut now = self.act_from(&from, &action)?;
        if !now.contains_key(&id) {
            let read = self.read(0, std::slice::from_ref(&id))?;
            if read.agreed {
                now.extend(read.values);
            }
        }
        let v = &mut hunt[next];
        let why = match now.get(&id) {
            Some(n) if *n != v.last => None,
            Some(_) => Some(format!("{} did not change it on screen", action.id)),
            None => Some(format!("the screen after {} did not show it", action.id)),
        };
        match why {
            None => v.still = 0,
            Some(why) => {
                v.still += 1;
                if v.still >= MAX_STILL {
                    v.end = Some(Err(format!("{why}, {MAX_STILL} times in a row")));
                }
            }
        }
        for v in hunt.iter_mut().filter(|v| v.end.is_none()) {
            let Some(n) = now.get(&v.id).copied() else {
                continue;
            };
            let change = n - v.last;
            let mut args = if change == 0.0 {
                json!({ "op": "unchanged" })
            } else if change > 0.0 {
                json!({ "op": "increased_by", "value": change })
            } else {
                json!({ "op": "decreased_by", "value": -change })
            };
            for slot in &mut v.slots {
                args["slot"] = json!(slot.name);
                slot.left = self
                    .call("live_scan", &args)?
                    .get("candidates")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| Stop::failed("live_scan gave no candidate count"))?;
            }
            v.last = n;
            v.drop_empty();
        }
        Ok(())
    }

    /// Goes to `from`, sends `action`, and gives the numbers the screen then shows.
    fn act_from(&mut self, from: &str, action: &Action) -> Result<BTreeMap<String, f64>, Stop> {
        self.goto(from)?;
        let read = self.act(action)?;
        if self.d.state(&action.to).is_some() && read.state != action.to {
            return Err(Stop::failed(format!(
                "after {} the screen shows {}, and the directions say {}: nothing more is sent",
                action.id, read.state, action.to
            )));
        }
        Ok(read.values)
    }

    /// Watches what the scans of `v` hold while its action runs, and promotes the one
    /// instruction that wrote the number on screen in every round. The inner result says
    /// why nothing was promoted.
    fn watch_value(&mut self, path: &str, v: &Hunted) -> Result<Result<Value, String>, Stop> {
        let mut why = "nothing was left to watch".to_owned();
        for slot in &v.slots {
            let addrs = self.candidate_addrs(Some(&slot.name))?;
            if addrs.is_empty() {
                continue;
            }
            self.arm(path, WatchKind::Write, slot.ty, &addrs)?;
            for _ in 0..HUNT_WATCH_ROUNDS {
                let now = self.act_from(&v.from, &v.action)?;
                let n = match now.get(&v.id) {
                    Some(n) => *n,
                    None => self.read_value(&v.id)?,
                };
                let hits = self.call("live_hits", &json!({}))?;
                if let Some(w) = self.watch.as_mut() {
                    w.observe(&hits, Some(n));
                }
            }
            let (qualified, has_field) = self.watch.as_ref().map_or((Vec::new(), false), |w| {
                let qualified = w.qualified();
                let has_field = qualified
                    .first()
                    .and_then(|insn| w.writers.get(insn))
                    .is_some_and(|x| x.offset.is_some());
                (qualified, has_field)
            });
            why = match qualified.as_slice() {
                [_] if has_field => {
                    self.value_goal = Some(v.id.clone());
                    let found = self.promote(None);
                    self.value_goal = None;
                    // Each value's own entry says what was promoted for it.
                    self.promoted = None;
                    match found {
                        Ok(found) => {
                            self.disarm()?;
                            return Ok(Ok(found));
                        }
                        Err(stop) if stop.refused => return Err(stop),
                        // For example an instruction no locator can tell from others.
                        Err(stop) => stop.why,
                    }
                }
                [_] => "the instruction that writes it has no field offset".to_owned(),
                [] => format!(
                    "no instruction wrote the number on screen in all {HUNT_WATCH_ROUNDS} rounds of the watch"
                ),
                many => format!(
                    "{} instructions wrote the number on screen every time ({}): a display copy looks like the value itself, so hunt it alone and name the one to promote with insn_rva",
                    many.len(),
                    many.iter()
                        .map(|r| format!("{r:#x}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            };
            self.disarm()?;
        }
        Ok(Err(why))
    }
}
