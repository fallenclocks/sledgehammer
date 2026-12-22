//! Walking and reacting in a live recipe: the `walk` and `react` steps, and the value
//! hunt for a number only the game world changes.
//!
//! A recipe otherwise sends listed actions, each from one known screen to another. Some
//! numbers never move that way: health drops when something hits the player. The run
//! directions may allow walking (`roam`: in which state, with which key, how long, and
//! where it is safe), say where a value's bar is on screen (`bar`), and say how the world
//! changes the value (`while_walking`). Then:
//!
//! * `walk` holds the forward key through the recorder's steering, which turns away from
//!   walls, and stops at the first of its `until` events;
//! * `react` sends nothing while it waits for an event, then presses the key of one listed
//!   action on that very frame;
//! * [`starter`] hunts the value: scan, walk until the world changes it, narrow, watch the
//!   writes, promote the writer, confirm it in a fresh session.
//!
//! The recorder sees the events itself, 30 times a second. It sees that the picture
//! flashes, jumps or that a bar moves. It cannot tell a person or an enemy from the
//! scenery, so nothing here walks to somebody or aims. After every walk the screen is
//! read, and anything but the `roam` state stops the recipe.
//!
//! Without a `roam` entry no recipe walks, whatever it asks for.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use sledgehammer_discover::run_directions::{Action, Directions, Event};

use crate::recipe::{
    Expr, Filter, Problem, PromoteTo, Recipe, ScanType, SessionSpec, Step, WatchKind, DEFAULT_TYPE,
    MAX_WATCHED, RECIPE_SCHEMA, STARTER_WATCH_SECONDS,
};

/// Most events one step waits for (the recorder's trigger limit is 8).
pub const MAX_EVENTS: usize = 4;
/// Most walks one step tries.
pub const MAX_WALK_TRIES: u32 = 5;
/// Longest wait of one `react` step (the recorder's limit), in seconds.
pub const MAX_REACT_SECONDS: u32 = 30;
/// Walks per change in the [`starter`] hunt.
const STARTER_WALK_TRIES: u32 = 3;
/// Rounds of the [`starter`] hunt's narrowing, fewer than an ordinary value hunt's: each
/// takes up to [`STARTER_WALK_TRIES`] walks, and the confirmation runs them again.
const ROUNDS: u32 = 4;

/// Checks one `walk` or `react` step's own fields; other steps pass.
pub(crate) fn check_step(here: &str, s: &Step) -> Result<(), String> {
    let events = |until: &[Event]| {
        if until.len() > MAX_EVENTS {
            return Err(format!("{here}: until holds at most {MAX_EVENTS} events"));
        }
        for (i, e) in until.iter().enumerate() {
            if until[..i].contains(e) {
                return Err(format!("{here}: until lists {} twice", e.words()));
            }
        }
        Ok(())
    };
    match s {
        Step::Walk {
            seconds,
            until,
            tries,
        } => {
            events(until)?;
            if *seconds == Some(0) {
                return Err(format!("{here}: seconds is at least 1"));
            }
            if tries.is_some_and(|n| n == 0 || n > MAX_WALK_TRIES) {
                return Err(format!("{here}: tries is 1 to {MAX_WALK_TRIES}"));
            }
            if tries.is_some() && until.is_empty() {
                return Err(format!(
                    "{here}: tries goes with until: a walk that waits for nothing cannot miss"
                ));
            }
        }
        Step::React { until, seconds, .. } => {
            events(until)?;
            if until.is_empty() {
                return Err(format!("{here}: until names nothing to wait for"));
            }
            if *seconds == 0 || *seconds > MAX_REACT_SECONDS {
                return Err(format!("{here}: seconds is 1 to {MAX_REACT_SECONDS}"));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Checks one `walk` or `react` step against the directions; other steps pass.
pub(crate) fn check_with(
    here: &str,
    s: &Step,
    d: &Directions,
    never: &BTreeSet<String>,
) -> Result<(), Problem> {
    let (Step::Walk { until, .. } | Step::React { until, .. }) = s else {
        return Ok(());
    };
    for e in until {
        d.check_event(e)
            .map_err(|why| Problem::Invalid(format!("{here}: {why}")))?;
    }
    match s {
        Step::Walk { seconds, .. } => {
            let Some(roam) = &d.roam else {
                return Err(Problem::Refused(format!(
                    "{here}: the run directions have no roam entry, so a recipe never walks in this game"
                )));
            };
            if seconds.is_some_and(|n| n > roam.max_seconds) {
                return Err(Problem::Refused(format!(
                    "{here}: the run directions allow walks of at most {} seconds",
                    roam.max_seconds
                )));
            }
        }
        Step::React { then: Some(id), .. } => {
            let Some(a) = d.action(id) else {
                return Err(Problem::Invalid(format!(
                    "{here}: {id:?} is not an action of the directions"
                )));
            };
            if never.contains(id) {
                return Err(Problem::Refused(format!(
                    "{here}: a never rule of the directions names {id}, so a recipe never sends it"
                )));
            }
            if reflex_key(a).is_none() {
                return Err(Problem::Invalid(format!(
                    "{here}: {id} is more than one key press, and only one can be sent at once"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

/// The key of an action that is one plain key press: what the recorder can send on the
/// frame an event happens.
#[must_use]
pub fn reflex_key(a: &Action) -> Option<&str> {
    match a.steps.as_slice() {
        [one] => {
            let key = one.press.as_deref()?;
            let mut rest = one.clone();
            rest.press = None;
            rest.ms = None;
            (rest == Default::default()).then_some(key)
        }
        _ => None,
    }
}

/// The recorder's triggers for `events`.
#[must_use]
pub fn triggers(events: &[Event]) -> Vec<Value> {
    events
        .iter()
        .map(|e| match e {
            Event::DamageFlash {} => json!({ "kind": "damage_flash" }),
            Event::SceneChange {} => json!({ "kind": "scene_changed" }),
            Event::BarDrop { value } => json!({ "kind": "hud_bar_drop", "roi": value }),
            Event::BarRise { value } => json!({ "kind": "hud_bar_rise", "roi": value }),
        })
        .collect()
}

/// The screen areas the recorder must measure to see `events`, each named after its value.
#[must_use]
pub fn bars(events: &[Event], d: &Directions) -> Vec<Value> {
    let named: BTreeMap<&str, [u16; 4]> = events
        .iter()
        .filter_map(Event::bar)
        .filter_map(|id| {
            let v = d.values.iter().find(|v| v.id == id)?;
            Some((id, v.bar?))
        })
        .collect();
    named
        .into_iter()
        .map(|(name, crop)| json!({ "name": name, "crop": crop }))
        .collect()
}

/// The hunt for `goal`, a value the directions say the world changes while the player
/// walks about (`while_walking`).
///
/// # Errors
/// The directions list no such value, or do not say how walking changes it.
pub fn starter(goal: &str, d: &Directions) -> Result<Recipe, String> {
    let value = d
        .values
        .iter()
        .find(|v| v.id == goal)
        .ok_or_else(|| format!("the run directions list no value with ID {goal}"))?;
    let (Some(change), Some(roam)) = (&value.while_walking, &d.roam) else {
        return Err(format!(
            "the run directions do not say how walking about changes {goal} (while_walking)"
        ));
    };
    let filter = Filter::from_change_op(&change.op)
        .ok_or_else(|| format!("no scan filters {:?}", change.op))?;
    let ty = match &value.ty {
        Some(t) => ScanType::parse(t)?,
        None => DEFAULT_TYPE,
    };
    let read = |var: &str| Step::ReadScreen {
        value: goal.to_owned(),
        var: var.to_owned(),
    };
    let walk = Step::Walk {
        seconds: None,
        until: vec![change.until.clone()],
        tries: Some(STARTER_WALK_TRIES),
    };
    let recipe = Recipe {
        schema: RECIPE_SCHEMA.to_owned(),
        goal: goal.to_owned(),
        session: SessionSpec {
            screen: roam.state.clone(),
        },
        steps: vec![
            read("v0"),
            Step::Memscan {
                filter: Filter::Exact,
                value: Some(Expr::Var("v0".into())),
                ty: Some(ty),
                min: None,
                max: None,
            },
            Step::Narrow {
                until_at_most: u32::try_from(MAX_WATCHED).unwrap_or(4),
                max_rounds: ROUNDS,
                each_round: vec![
                    walk.clone(),
                    read("v1"),
                    Step::Memscan {
                        filter,
                        value: None,
                        ty: None,
                        min: None,
                        max: None,
                    },
                ],
            },
            Step::Watch {
                kind: WatchKind::Write,
                seconds: STARTER_WATCH_SECONDS,
                during: vec![walk, read("v2")],
            },
            Step::Promote {
                to: PromoteTo::FieldInsn,
                insn_rva: None,
            },
            Step::ConfirmInFreshSession {},
        ],
    };
    recipe.check()?;
    recipe.check_with(d).map_err(|p| p.text().to_owned())?;
    Ok(recipe)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Directions of a small game that lets a recipe walk; health falls when it does.
    pub(crate) fn field(edit: impl FnOnce(&mut Value)) -> Directions {
        let mut v = json!({
            "schema": "sledgehammer.run-directions/1",
            "id": "field", "version": 1, "maintained_in": "tests",
            "game": { "title": "field", "exe": "field.exe" },
            "mode": "Single player.",
            "never": ["Never send flee."],
            "states": [
                { "id": "world", "looks_like": "A field." },
                { "id": "map", "looks_like": "The map." }
            ],
            "start": "world",
            "actions": [
                { "id": "heal", "from": "world", "to": "world", "steps": [{ "press": "H" }], "settle_ms": 500 },
                { "id": "flee", "from": "world", "to": "world", "steps": [{ "press": "F" }], "settle_ms": 500 },
                { "id": "roll", "from": "world", "to": "world", "steps": [{ "press": "R" }, { "press": "R" }], "settle_ms": 500 }
            ],
            "wishes": [],
            "values": [{
                "id": "player.health", "shown": "The number by the bar.", "type": "i32",
                "bar": [40, 30, 180, 22],
                "while_walking": { "op": "decreased", "until": { "kind": "bar_drop", "value": "player.health" } }
            }],
            "roam": { "state": "world", "max_seconds": 8, "note": "One wolf." }
        });
        edit(&mut v);
        Directions::parse(v.to_string().as_bytes()).unwrap()
    }

    fn recipe(steps: Value) -> Result<Recipe, String> {
        Recipe::from_value(&json!({
            "schema": RECIPE_SCHEMA, "goal": "player.health",
            "session": { "screen": "world" }, "steps": steps,
        }))
    }

    #[test]
    fn the_starter_walks_until_the_bar_moves_and_narrows_on_it() {
        let d = field(|_| {});
        let r = starter("player.health", &d).unwrap();
        let kinds: Vec<&str> = r.all_steps().iter().map(|(_, s)| s.kind()).collect();
        assert_eq!(
            kinds,
            [
                "read_screen",
                "memscan",
                "narrow",
                "walk",
                "read_screen",
                "memscan",
                "watch",
                "walk",
                "read_screen",
                "promote",
                "confirm_in_fresh_session"
            ]
        );
        assert_eq!(Recipe::from_value(&json!(r)).unwrap(), r);
        let until = [Event::BarDrop {
            value: "player.health".into(),
        }];
        assert_eq!(
            triggers(&until),
            [json!({ "kind": "hud_bar_drop", "roi": "player.health" })]
        );
        assert_eq!(
            bars(&until, &d),
            [json!({ "name": "player.health", "crop": [40, 30, 180, 22] })]
        );
    }

    #[test]
    fn a_recipe_walks_only_where_the_directions_allow_it() {
        let walk = recipe(json!([{ "do": "walk" }])).unwrap();
        walk.check_with(&field(|_| {})).unwrap();
        let shut = field(|v| {
            v["values"] = json!([]);
            v.as_object_mut().unwrap().remove("roam");
        });
        assert!(
            matches!(walk.check_with(&shut), Err(Problem::Refused(w)) if w.contains("no roam entry"))
        );
        let long = recipe(json!([{ "do": "walk", "seconds": 9 }])).unwrap();
        assert!(
            matches!(long.check_with(&field(|_| {})), Err(Problem::Refused(w)) if w.contains("at most 8 seconds"))
        );
        assert!(starter("player.health", &shut).is_err());
    }

    #[test]
    fn a_reaction_waits_for_something_and_sends_only_what_no_never_rule_names() {
        let react = |then: &str| {
            recipe(json!([{ "do": "react", "seconds": 5, "then": then,
                            "until": [{ "kind": "damage_flash" }] }]))
            .unwrap()
            .check_with(&field(|_| {}))
        };
        react("heal").unwrap();
        assert!(matches!(react("flee"), Err(Problem::Refused(_))));
        assert!(matches!(react("dance"), Err(Problem::Invalid(_))));
        assert!(
            matches!(react("roll"), Err(Problem::Invalid(w)) if w.contains("more than one key press"))
        );
        for (step, want) in [
            (
                json!({ "do": "react", "seconds": 5, "until": [] }),
                "nothing to wait for",
            ),
            (
                json!({ "do": "react", "seconds": 31, "until": [{ "kind": "damage_flash" }] }),
                "seconds is 1 to 30",
            ),
            (json!({ "do": "walk", "tries": 2 }), "tries goes with until"),
            (
                json!({ "do": "walk", "tries": 6, "until": [{ "kind": "scene_change" }] }),
                "tries is 1 to 5",
            ),
            (
                json!({ "do": "walk", "until": [{ "kind": "scene_change" }, { "kind": "scene_change" }] }),
                "twice",
            ),
        ] {
            let err = recipe(json!([step])).unwrap_err();
            assert!(err.contains(want), "{want}: {err}");
        }
    }
}
