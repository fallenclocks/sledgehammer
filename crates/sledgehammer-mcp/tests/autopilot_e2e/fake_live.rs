//! The fake model's live mode (`fake-live`): an Autopilot run's live work in the order the
//! docs give it, through the real server's tools, checking every answer.
//!
//! Its plan is the `live` object of the control file ([`super::CONTROL_FILE`]): `value`
//! (the goal of the value hunt), `wish` (the goal of the action hunt; left out, no action
//! hunt), `wait_s` (how long `read_screen` keeps reading until the screen is known) and
//! `max_rounds` (the narrow's rounds; left out, the starter's). Then:
//!
//! 1. `live_session_start` (kind `trace`); the test plays the owner and answers yes;
//! 2. `read_screen` until the screen is a state of the directions, then
//!    `session_confirm` with that state;
//! 3. `recipe_starter` for the value goal; its narrow goes on until one address is left
//!    (`until_at_most: 1`) and the mutation check (`{"do":"mutate"}`) follows the hunt's
//!    steps; `run_recipe` runs it (the confirmation ends the session and starts a fresh
//!    one itself, and the check runs in that one);
//! 4. `live_session_end`;
//! 5. `recipe_starter` for the wish's goal (the action hunt), and when it gives one, a
//!    session of its own, `run_recipe` (`held_out` starts a fresh session itself) and
//!    `live_session_end` for the session left up;
//! 6. `harvest_registries`;
//! 7. the result line of a normal finish.
//!
//! A part that fails ends the session that is up (`live_session_status`, then
//! `live_session_end`) and the next part runs; when no picture can be taken, neither hunt
//! runs and nothing is sent to the game. Once the server says to end the session, nothing
//! more is called. Every call and its answer (pictures left out) goes to `<n>.live.jsonl`
//! in the record folder, one line each, with each part's outcome: what the test checks.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use serde_json::{json, Value};

use super::{End, Reply, Session};

/// The record file's extension: `<n>.live.jsonl`.
pub const SEEN_EXT: &str = "live.jsonl";

/// What the screen says when no picture can be taken (the recorder's capture of a
/// window that is not in front).
pub const NOT_IN_FRONT: &str = "not in front";

/// The control file's `live` object.
pub struct Plan {
    value: String,
    wish: Option<String>,
    wait_s: u64,
    max_rounds: Option<u64>,
}

impl Plan {
    /// The plan in `control`, when it has a `live` object.
    pub fn of(control: &Value) -> Result<Option<Self>, String> {
        let Some(live) = control.get("live") else {
            return Ok(None);
        };
        let value = live["value"]
            .as_str()
            .ok_or("control live.value names the value goal")?
            .to_owned();
        let wish = match &live["wish"] {
            Value::Null => None,
            v => Some(
                v.as_str()
                    .ok_or("control live.wish is a goal ID")?
                    .to_owned(),
            ),
        };
        let wait_s = match &live["wait_s"] {
            Value::Null => 30,
            v => v.as_u64().ok_or("control live.wait_s is seconds")?,
        };
        let max_rounds = match &live["max_rounds"] {
            Value::Null => None,
            v => Some(v.as_u64().ok_or("control live.max_rounds is a count")?),
        };
        Ok(Some(Self {
            value,
            wish,
            wait_s,
            max_rounds,
        }))
    }
}

/// The record of what the model saw.
pub struct Seen {
    file: File,
}

impl Seen {
    /// A record at `path`.
    pub fn create(path: &Path) -> Result<Self, String> {
        File::create(path)
            .map(|file| Self { file })
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn line(&mut self, v: &Value) {
        let _ = writeln!(self.file, "{v}");
    }

    /// One call, recorded with its answer.
    fn call(&mut self, s: &mut Session, step: &str, tool: &str, args: Value) -> Reply {
        let reply = s.call(tool, args.clone());
        let mut answer = if reply.value.is_null() {
            json!(reply.text)
        } else {
            reply.value.clone()
        };
        if let Some(o) = answer.as_object_mut() {
            o.remove("jpeg_base64");
        }
        self.line(&json!({
            "step": step, "tool": tool, "args": args, "error": reply.error, "answer": answer,
        }));
        reply
    }

    /// How a part of the plan went.
    fn outcome(&mut self, part: &str, outcome: &Result<String, String>) {
        let (ok, words) = match outcome {
            Ok(w) => (true, w),
            Err(w) => (false, w),
        };
        self.line(&json!({ "part": part, "ok": ok, "words": words }));
    }
}

/// Why a part of the plan stopped.
enum Stop {
    /// No picture could be taken: no hunt can run.
    NoPicture(String),
    /// Anything else.
    Failed(String),
}

impl Stop {
    fn words(&self) -> &str {
        match self {
            Self::NoPicture(w) | Self::Failed(w) => w,
        }
    }
}

/// What a reply that is no success says.
fn failure(r: &Reply) -> String {
    let words = r
        .value
        .get("why")
        .and_then(Value::as_str)
        .map_or_else(|| r.text.clone(), str::to_owned);
    if words.is_empty() {
        r.value.to_string()
    } else {
        words
    }
}

/// The live mode's session.
pub(super) fn run(s: &mut Session, plan: &Plan, seen: &mut Seen) -> End {
    if !s.tools.iter().any(|t| t == "live_session_start") {
        let words = "the server offers no live tools in this run, so nothing live was done";
        seen.outcome("live", &Err(words.to_owned()));
        return End::Done(format!("Stopped: {words}."));
    }
    let mut said = Vec::new();
    let value = value_part(s, plan, seen);
    finish_part(s, seen, "value", &value, &mut said);
    if let Some(wish) = &plan.wish {
        let action = match &value {
            Err(Stop::NoPicture(why)) => Err(Stop::NoPicture(why.clone())),
            _ => action_part(s, wish, seen),
        };
        finish_part(s, seen, "action", &action, &mut said);
    }
    if !s.stopped() {
        let harvest = seen.call(
            s,
            "harvest",
            "harvest_registries",
            json!({ "reason": "Take a live harvest of the build's registries, so the offline tools see the names the game builds at start." }),
        );
        let outcome = if harvest.ok() {
            Ok(format!(
                "harvest merged {} file(s)",
                harvest.value["harvest_files_merged"]
            ))
        } else {
            Err(failure(&harvest))
        };
        seen.outcome("harvest", &outcome);
        said.push(format!(
            "harvest: {}",
            outcome.unwrap_or_else(|e| format!("failed ({e})"))
        ));
    }
    End::Done(format!("Live work done. {}.", said.join("; ")))
}

/// Records how a part went; a part that stopped ends the session that is still up.
fn finish_part(
    s: &mut Session,
    seen: &mut Seen,
    part: &str,
    outcome: &Result<String, Stop>,
    said: &mut Vec<String>,
) {
    let recorded = match outcome {
        Ok(w) => Ok(w.clone()),
        Err(stop) => Err(stop.words().to_owned()),
    };
    seen.outcome(part, &recorded);
    said.push(format!(
        "{part}: {}",
        match &recorded {
            Ok(w) => w.clone(),
            Err(w) => format!("stopped ({w})"),
        }
    ));
    if outcome.is_err() && !s.stopped() {
        end_if_up(s, seen, part);
    }
}

/// Ends the live session when one is up.
fn end_if_up(s: &mut Session, seen: &mut Seen, part: &str) {
    let st = seen.call(
        s,
        &format!("{part}_status"),
        "live_session_status",
        json!({}),
    );
    if st.ok() && st.value["up"] == true && !s.stopped() {
        seen.call(
            s,
            &format!("{part}_end"),
            "live_session_end",
            json!({ "reason": "The step that needed the game stopped; nothing more is sent to it." }),
        );
    }
}

/// A session of kind trace, up with its link.
fn start(s: &mut Session, seen: &mut Seen, step: &str, reason: &str) -> Result<(), Stop> {
    let up = seen.call(
        s,
        step,
        "live_session_start",
        json!({ "kind": "trace", "reason": reason }),
    );
    if up.error || up.value["link_up"] != true {
        return Err(Stop::Failed(format!(
            "live_session_start: {}",
            failure(&up)
        )));
    }
    Ok(())
}

/// Reads the screen until it is a state of the directions: the state.
fn known_screen(s: &mut Session, seen: &mut Seen, wait_s: u64) -> Result<String, Stop> {
    let mut why = String::new();
    for _ in 0..3 {
        if s.stopped() {
            break;
        }
        let r = seen.call(
            s,
            "read_screen",
            "read_screen",
            json!({ "wait_for_known_s": wait_s }),
        );
        if r.ok() && r.value["agreed"] == true {
            if let Some(state) = r.value["state"].as_str().filter(|st| *st != "unknown") {
                return Ok(state.to_owned());
            }
        }
        why = failure(&r);
        if why.contains(NOT_IN_FRONT) {
            return Err(Stop::NoPicture(format!("read_screen: {why}")));
        }
    }
    Err(Stop::Failed(format!(
        "read_screen found no known screen: {why}"
    )))
}

/// Steps 1 to 4: the value hunt with its mutation check, in sessions of its own.
fn value_part(s: &mut Session, plan: &Plan, seen: &mut Seen) -> Result<String, Stop> {
    start(
        s,
        seen,
        "start",
        &format!(
            "Hunt where the game keeps {} and check it with a mutation check.",
            plan.value
        ),
    )?;
    let state = known_screen(s, seen, plan.wait_s)?;
    let c = seen.call(s, "confirm", "session_confirm", json!({ "state": state }));
    if c.error {
        return Err(Stop::Failed(format!("session_confirm: {}", failure(&c))));
    }
    let starter = seen.call(
        s,
        "value_starter",
        "recipe_starter",
        json!({ "goal": plan.value }),
    );
    let Some(mut recipe) = starter
        .value
        .get("recipe")
        .cloned()
        .filter(|_| starter.ok())
    else {
        return Err(Stop::Failed(format!(
            "recipe_starter: {}",
            failure(&starter)
        )));
    };
    let steps = recipe["steps"]
        .as_array_mut()
        .ok_or_else(|| Stop::Failed("the starter recipe has no steps".into()))?;
    let narrow = steps
        .iter_mut()
        .find(|st| st["do"] == "narrow")
        .ok_or_else(|| Stop::Failed("the starter recipe has no narrow step".into()))?;
    // The mutation check needs the scan to hold the one address.
    narrow["until_at_most"] = json!(1);
    if let Some(n) = plan.max_rounds {
        narrow["max_rounds"] = json!(n);
    }
    steps.push(json!({ "do": "mutate" }));
    let hunt = seen.call(s, "value_hunt", "run_recipe", json!({ "recipe": recipe }));
    if hunt.error || hunt.value["outcome"] != "done" {
        return Err(Stop::Failed(format!("run_recipe: {}", failure(&hunt))));
    }
    let end = seen.call(
        s,
        "value_end",
        "live_session_end",
        json!({ "reason": "The value hunt and its mutation check are done." }),
    );
    if end.error {
        return Err(Stop::Failed(format!("live_session_end: {}", failure(&end))));
    }
    Ok(format!(
        "promoted {} and checked it",
        hunt.value["promoted"]["insn_rva"]
    ))
}

/// Step 5: the action hunt for the wish's goal.
fn action_part(s: &mut Session, wish: &str, seen: &mut Seen) -> Result<String, Stop> {
    if s.stopped() {
        return Err(Stop::Failed("the server said to end the session".into()));
    }
    let starter = seen.call(
        s,
        "action_starter",
        "recipe_starter",
        json!({ "goal": wish }),
    );
    let Some(recipe) = starter
        .value
        .get("recipe")
        .cloned()
        .filter(|_| starter.ok())
    else {
        return Err(Stop::Failed(format!(
            "recipe_starter: {}",
            failure(&starter)
        )));
    };
    start(
        s,
        seen,
        "action_start",
        &format!("Find the function that runs when the game does what {wish} names."),
    )?;
    let hunt = seen.call(s, "action_hunt", "run_recipe", json!({ "recipe": recipe }));
    if hunt.error || hunt.value["outcome"] != "pending_owner_review" {
        return Err(Stop::Failed(format!("run_recipe: {}", failure(&hunt))));
    }
    // held_out started a session of its own, which is still up.
    let end = seen.call(
        s,
        "action_end",
        "live_session_end",
        json!({ "reason": "The action hunt is done." }),
    );
    if end.error {
        return Err(Stop::Failed(format!("live_session_end: {}", failure(&end))));
    }
    Ok(format!("action hunt awaiting owner review for {wish}"))
}
