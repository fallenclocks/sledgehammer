//! The `walk` and `react` steps ([`sledgehammer_autopilot::roam`]): the recorder walks
//! and watches on its own, many times a second, and the runner looks at the screen once
//! it is over.

use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::roam::{bars, reflex_key, triggers};
use sledgehammer_autopilot::screen::UNKNOWN;
use sledgehammer_discover::run_directions::{Event, ANY_STATE, UNKNOWN_STATE};

use super::{Runner, Stop};

fn words(until: &[Event]) -> String {
    until
        .iter()
        .map(Event::words)
        .collect::<Vec<_>>()
        .join(" or ")
}

/// The event that ended a wait, in the directions' words; `None` when the time ran out.
fn happened(reply: &Value, until: &[Event]) -> Option<String> {
    if reply["triggered"] != true {
        return None;
    }
    let index = usize::try_from(reply.pointer("/trigger/index")?.as_u64()?).ok()?;
    until.get(index).map(Event::words)
}

impl Runner<'_> {
    /// Tells the recorder which screen areas the events are about.
    fn measure_bars(&mut self, until: &[Event]) -> Result<(), Stop> {
        let rois = bars(until, &self.d);
        if !rois.is_empty() {
            self.call("live_hud_watch", &json!({ "clear": true, "rois": rois }))?;
        }
        Ok(())
    }

    /// Reads and confirms the screen after input whose end the directions cannot promise,
    /// and stops unless it shows `state`.
    fn still_on(&mut self, state: &str, after: &str) -> Result<(), Stop> {
        let shown: Vec<String> = self
            .shown_on
            .get(state)
            .map(|v| v.iter().cloned().collect())
            .unwrap_or_default();
        let mut read = self.read(0, &shown)?;
        if !read.agreed && !shown.is_empty() {
            read = self.read(0, &[])?;
        }
        if !read.agreed {
            return Err(Stop::failed(format!(
                "after {after} the screen reads did not agree ({}): nothing more is sent",
                read.why
            )));
        }
        self.call("session_confirm", &json!({ "state": read.state }))?;
        self.believed = Some(read.state.clone());
        if read.state != state {
            return Err(Stop::failed(format!(
                "after {after} the screen shows {}, not {state}: nothing more is sent",
                read.state
            )));
        }
        Ok(())
    }

    /// A person at the controls ends the recipe: the recorder has let go of the keys.
    fn hands_off(reply: &Value) -> Result<(), Stop> {
        if reply["guard_latched"] == true {
            return Err(Stop::failed(
                "somebody used the keyboard or mouse: nothing more is sent",
            ));
        }
        Ok(())
    }

    /// `walk`: up to `tries` walks, until one of `until` happens.
    pub(super) fn walk(
        &mut self,
        seconds: Option<u32>,
        until: &[Event],
        tries: u32,
    ) -> Result<Value, Stop> {
        let roam = self.d.roam.clone().ok_or_else(|| {
            Stop::refused("the run directions have no roam entry, so a recipe never walks")
        })?;
        let seconds = seconds.unwrap_or(roam.max_seconds).min(roam.max_seconds);
        self.goto(&roam.state)?;
        self.measure_bars(until)?;
        let mut turned = 0;
        for n in 1..=tries.max(1) {
            self.fresh = None;
            self.believed = None;
            let r = self.call(
                "live_steer",
                &json!({
                    "move_key": roam.move_key,
                    "timeout_ms": u64::from(seconds) * 1000,
                    "triggers": triggers(until),
                }),
            )?;
            Self::hands_off(&r)?;
            turned += r["unstuck_count"].as_u64().unwrap_or(0);
            self.still_on(&roam.state, "the walk")?;
            let event = happened(&r, until);
            if event.is_some() || until.is_empty() {
                return Ok(json!({
                    "walks": n,
                    "last_walk_ms": r["elapsed_ms"],
                    "turned_away": turned,
                    "happened": event,
                    "state": self.believed,
                }));
            }
        }
        Err(Stop::failed(format!(
            "{tries} walk(s) of {seconds} s, and no sign of {}: stand somewhere it happens, or allow more tries",
            words(until)
        )))
    }

    /// `react`: waits for one of `until`, and answers it with the key of the action `then`.
    pub(super) fn react(
        &mut self,
        until: &[Event],
        seconds: u32,
        then: Option<&str>,
    ) -> Result<Value, Stop> {
        let from = self.believed.clone().ok_or_else(|| {
            Stop::failed("no known screen to wait on: a goto step comes before react")
        })?;
        let mut args = json!({
            "timeout_ms": u64::from(seconds) * 1000,
            "triggers": triggers(until),
        });
        let mut to = from.clone();
        let mut settle = 0;
        if let Some(id) = then {
            let a =
                self.d.action(id).cloned().ok_or_else(|| {
                    Stop::failed(format!("{id} is not an action of the directions"))
                })?;
            if self.never.contains(id) {
                return Err(Stop::refused(format!(
                    "a never rule of the directions names {id}, so a recipe never sends it"
                )));
            }
            if a.from != ANY_STATE && a.from != from {
                return Err(Stop::failed(format!(
                    "{id} starts in {}, and the screen shows {from}: goto {} first",
                    a.from, a.from
                )));
            }
            let key = reflex_key(&a)
                .ok_or_else(|| Stop::failed(format!("{id} is more than one key press")))?;
            args["actions"] = json!([{ "action": "press_key", "key": key }]);
            to = a.to;
            settle = a.settle_ms;
        }
        self.measure_bars(until)?;
        self.fresh = None;
        self.believed = None;
        let r = self.call("live_react", &args)?;
        Self::hands_off(&r)?;
        let event = happened(&r, until);
        if event.is_none() {
            // Nothing was sent, but the world moved on while the step waited.
            self.still_on(&from, "the wait")?;
            return Err(Stop::failed(format!(
                "{seconds} s went by with no sign of {}",
                words(until)
            )));
        }
        if let Some(bad) = r["action_results"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|x| x["ok"] == false)
        {
            return Err(Stop::failed(format!(
                "the answer was not sent: {}",
                bad["error"].as_str().unwrap_or("no reason given")
            )));
        }
        self.sleep(Duration::from_millis(settle));
        if to == UNKNOWN_STATE {
            let read = self.read(0, &[])?;
            let state = if read.agreed {
                read.state
            } else {
                UNKNOWN.to_owned()
            };
            self.call("session_confirm", &json!({ "state": state }))?;
            self.believed = read.agreed.then_some(state);
        } else {
            self.still_on(&to, then.unwrap_or("the wait"))?;
        }
        Ok(json!({
            "waited_ms": r["elapsed_ms"],
            "happened": event,
            "sent": then,
            "state": self.believed,
        }))
    }
}
