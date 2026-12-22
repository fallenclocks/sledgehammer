//! Following the run's plan through the goals server in an Autopilot run, against the
//! simulated game of `common/sim_game.rs`: `plan_next` says where the run stands and what
//! comes next, `follow_plan` works through it, and recipes walk and react where the run
//! directions allow it. No game runs and no model is called.

use crate::common;
use std::fs;
use std::sync::atomic::Ordering;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{Status, TOOL_CALL_STEP};
use sledgehammer_autopilot::keystone::{build_keystone_plan, KEYSTONE_PLAN_FILE};
use sledgehammer_autopilot::recipe::RECIPE_LINE;
use sledgehammer_discover::goals::load_from_project;

use common::sim_game::{SimOptions, SimWorld, AMMO, MAP_WISH, MONEY, SPEND, START_MONEY};

const SHOP_WISH: &str = "ui.shop.open";

/// Two wishes to test in the menus and a number that something changes.
fn menus_and_money() -> SimOptions {
    SimOptions {
        action_trace: true,
        shop_wish: true,
        ..SimOptions::default()
    }
}

/// Only walking in the world changes the money.
fn thief() -> SimOptions {
    SimOptions {
        thief: true,
        ..SimOptions::default()
    }
}

/// A call's answer, and whether it was an error (which carries its JSON as text).
fn answer(w: &mut SimWorld, tool: &str, args: &Value) -> (bool, Value) {
    let r = w.call(tool, args);
    if r["isError"] == true {
        let text = r["content"][0]["text"].as_str().unwrap();
        let v = serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }));
        (true, v)
    } else {
        (false, r["structuredContent"].clone())
    }
}

fn recipe(steps: Value) -> Value {
    json!({ "recipe": {
        "schema": "sledgehammer.live-recipe/1", "goal": MONEY,
        "session": { "screen": "hud" }, "steps": steps,
    } })
}

fn status(w: &SimWorld, id: &str) -> String {
    let catalog = load_from_project(&w.project()).unwrap().unwrap();
    let g = catalog.goals.iter().find(|g| g.id == id).unwrap();
    g.status.as_str().to_owned()
}

/// The state of `id` in an answer that lists the plan's phases.
fn state<'a>(out: &'a Value, id: &str) -> &'a Value {
    out["phases"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| p["goals"].as_array().unwrap())
        .find(|g| g["id"] == id)
        .unwrap_or_else(|| panic!("{id} is in no phase: {out}"))
}

#[test]
fn a_run_works_through_its_plan_from_numbers_to_menus_on_its_own() {
    let mut w = SimWorld::start("fplan", menus_and_money());
    let catalog = load_from_project(&w.project()).unwrap().unwrap();
    let plan = build_keystone_plan(&catalog, None, &[]);
    fs::write(
        w.run_dir().join(KEYSTONE_PLAN_FILE),
        serde_json::to_vec(&plan).unwrap(),
    )
    .unwrap();

    let p = w.ok("plan_next", &json!({}));
    assert_eq!(p["plan_read"], true, "{p}");
    assert_eq!(p["next"]["road"], "value_hunt", "{p}");
    assert_eq!(state(&p, MAP_WISH)["road"], "one_session", "{p}");
    assert!(w.game.played().is_empty(), "plan_next sent something");

    let (error, out) = answer(&mut w, "follow_plan", &json!({}));
    assert!(!error, "{out}");
    assert_eq!(out["recipes_run"], 2, "{out}");
    assert_eq!(out["goals_moved"], 3, "{out}");
    assert_eq!(out["ran"][0]["road"], "value_hunt");
    assert_eq!(out["ran"][1]["road"], "one_session");
    assert_eq!(out["stopped"], "no goal is ready to be tested in the game");
    assert_eq!(out["next_goals"], Value::Null);
    for id in [SHOP_WISH, MAP_WISH, MONEY] {
        assert_eq!(status(&w, id), "observed_live");
        assert_eq!(state(&out, id)["state"], "decide");
    }
    // The menus' two goals needed no restart; the number's confirmation took one.
    assert_eq!(w.game.generation(), 2);
    assert_eq!(w.yeses.load(Ordering::SeqCst), 2);

    // Following it again sends nothing: the plan is worked through.
    let sent = w.game.played().len();
    let (error, out) = answer(&mut w, "follow_plan", &json!({}));
    assert!(!error, "{out}");
    assert_eq!(out["recipes_run"], 0, "{out}");
    assert_eq!(w.game.played().len(), sent);
}

#[test]
fn numbers_are_hunted_together_and_one_that_is_not_proven_gets_its_own_hunt() {
    let two_numbers = || SimOptions {
        ammo: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("fboth", two_numbers());
    let (error, out) = answer(&mut w, "follow_plan", &json!({}));
    assert!(!error, "{out}");
    assert_eq!(out["recipes_run"], 1, "{out}");
    assert_eq!(out["ran"][0]["road"], "values_hunt");
    assert_eq!(out["goals_moved"], 2, "{out}");
    assert_eq!(w.game.generation(), 1);

    let mut w = SimWorld::start("fdeaf", two_numbers());
    w.game.with(|g| g.deaf_to = Some("fire"));
    let (error, out) = answer(&mut w, "follow_plan", &json!({}));
    assert!(!error, "one of the two was proven: {out}");
    assert_eq!(out["ran"][0]["moved"], json!([MONEY]), "{out}");
    assert_eq!(out["ran"][1]["road"], "value_hunt", "{out}");
    assert_eq!(out["ran"][1]["goals"], json!([AMMO]));
    assert_eq!(state(&out, AMMO)["state"], "tried", "{out}");
}

#[test]
fn a_goal_that_cannot_be_proven_gets_two_recipes_and_the_plan_goes_on() {
    let mut w = SimWorld::start("ftwice", menus_and_money());
    // Under the counters, opening the map also runs the shop's function: a shared one.
    let shop = w.exe.action_fn("shop.open");
    w.game
        .with(|g| g.canary_extra_runs.push(("map.open".into(), shop)));

    // One recipe a call: where the plan goes on comes from the journal, not from memory.
    let mut roads = Vec::new();
    for _ in 0..4 {
        let (_, out) = answer(&mut w, "follow_plan", &json!({ "max_recipes": 1 }));
        if out["recipes_run"] == 0 {
            break;
        }
        roads.push((
            out["ran"][0]["road"].as_str().unwrap().to_owned(),
            out["ran"][0]["moved"].clone(),
        ));
    }
    assert_eq!(roads.len(), 3, "{roads:?}");
    assert_eq!(roads[0], ("value_hunt".to_owned(), json!([MONEY])));
    // The shop has a candidate now, so it is only counted again.
    assert!(roads.contains(&("one_session".to_owned(), json!([MAP_WISH]))));
    assert!(
        roads.contains(&("canary".to_owned(), json!([]))),
        "{roads:?}"
    );
    let p = w.ok("plan_next", &json!({}));
    assert_eq!(state(&p, SHOP_WISH)["state"], "tried", "{p}");
    assert_eq!(state(&p, SHOP_WISH)["tries"], 2);
    assert_eq!(p["next"], Value::Null);
}

#[test]
fn following_the_plan_stops_for_a_pause_a_lost_screen_and_an_ended_session() {
    let mut w = SimWorld::start("fstop", menus_and_money());
    let why = w.refused("follow_plan", &json!({ "max_recipes": 9 }));
    assert!(why.contains("max_recipes is 1 to 8"), "{why}");
    let why = w.refused("follow_plan", &json!({ "phase": 1 }));
    assert!(why.contains("not phase"), "{why}");

    // The game is on no screen the directions know: the first recipe says so, and the
    // second one is not tried.
    w.game.with(|g| g.screen = "splash");
    let (error, out) = answer(&mut w, "follow_plan", &json!({}));
    assert!(error, "{out}");
    assert_eq!(out["recipes_run"], 1, "{out}");
    let stopped = out["stopped"].as_str().unwrap();
    assert!(stopped.contains("not where the recipe starts"), "{stopped}");
    let journal = w.journal();
    let last = journal
        .iter()
        .rfind(|e| e.step == TOOL_CALL_STEP && e.tool.as_deref() == Some("follow_plan"))
        .unwrap();
    assert_eq!(last.status, Status::Refused);
    assert_eq!(last.stage, "S6");

    fs::write(w.run_dir().join("pause"), b"1 the owner\n").unwrap();
    let why = w.refused("follow_plan", &json!({}));
    assert!(why.contains("paused"), "{why}");
    fs::remove_file(w.run_dir().join("pause")).unwrap();

    w.ok("live_session_end", &json!({ "reason": "done here" }));
    let why = w.refused("follow_plan", &json!({}));
    assert!(why.contains("live_session_start"), "{why}");
    let recipes = |w: &SimWorld| {
        let j = w.journal();
        j.iter().filter(|e| e.step == RECIPE_LINE).count()
    };
    assert_eq!(recipes(&w), 2, "one recipe started and ended");
    // The plan can still be read.
    assert!(w.ok("plan_next", &json!({}))["next"].is_object());
}

#[test]
fn a_number_only_the_world_changes_is_found_by_walking_about() {
    let mut w = SimWorld::start("fwalk", thief());
    let p = w.ok("plan_next", &json!({}));
    assert_eq!(p["next"]["road"], "walking_value_hunt", "{p}");
    let (error, out) = answer(&mut w, "follow_plan", &json!({}));
    assert!(!error, "{out}");
    assert_eq!(out["goals_moved"], 1, "{out}");
    assert_eq!(status(&w, MONEY), "observed_live");
    // Found in one game process and confirmed in a fresh one, on walks alone.
    assert_eq!(w.game.generation(), 2);
    assert!(w.game.money() < START_MONEY);
    assert_eq!((START_MONEY - w.game.money()) % SPEND, 0);
    assert!(!w.game.played().iter().any(|a| a.starts_with("shop")));

    let steers: Vec<Value> = w.game.with(|g| {
        g.sent
            .iter()
            .filter(|r| r["cmd"] == "steer")
            .cloned()
            .collect()
    });
    assert!(steers.len() >= 4, "{}", steers.len());
    for s in &steers {
        assert_eq!(s["move_key"], "W");
        assert_eq!(s["timeout_ms"], 6000);
        assert_eq!(s["triggers"][0]["kind"], "hud_bar_drop");
        assert_eq!(s["triggers"][0]["roi"], MONEY);
    }
    assert!(w.game.cmds().iter().any(|c| c == "hud_watch"));
}

#[test]
fn a_walk_that_ends_somewhere_else_stops_the_recipe() {
    let mut w = SimWorld::start("flost", thief());
    let walk = recipe(json!([{ "do": "walk", "seconds": 2 }]));
    let (error, out) = answer(&mut w, "run_recipe", &walk);
    assert!(!error, "{out}");
    assert_eq!(out["steps"][1]["found"]["walks"], 1, "{out}");

    w.game.with(|g| g.walk_ends_on = Some("shop"));
    let (error, out) = answer(&mut w, "run_recipe", &walk);
    assert!(error, "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(
        why.contains("after the walk the screen shows shop, not hud"),
        "{why}"
    );

    // Longer than the directions allow, or in a game whose directions do not allow it.
    let long = recipe(json!([{ "do": "walk", "seconds": 7 }]));
    let (_, out) = answer(&mut w, "run_recipe", &long);
    assert_eq!(out["outcome"], "refused", "{out}");
    let mut still = SimWorld::start("fstill", SimOptions::default());
    let (_, out) = answer(&mut still, "run_recipe", &walk);
    assert_eq!(out["outcome"], "refused", "{out}");
    assert!(out["why"].as_str().unwrap().contains("no roam entry"));
    assert!(!still.game.cmds().iter().any(|c| c == "steer"));
}

#[test]
fn a_reaction_presses_one_key_when_the_event_happens_and_nothing_otherwise() {
    let mut w = SimWorld::start("freact", thief());
    let react = |then: &str| {
        recipe(json!([{
            "do": "react", "until": [{ "kind": "damage_flash" }], "seconds": 5, "then": then
        }]))
    };
    let (error, out) = answer(&mut w, "run_recipe", &react("shop.open"));
    assert!(!error, "{out}");
    let found = &out["steps"][1]["found"];
    assert_eq!(found["happened"], "a damage flash", "{out}");
    assert_eq!(
        (&found["sent"], &found["state"]),
        (&json!("shop.open"), &json!("shop"))
    );

    w.game.with(|g| g.event_happens = false);
    let sent = w.game.played().len();
    let (error, out) = answer(&mut w, "run_recipe", &react("shop.open"));
    assert!(error, "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.contains("no sign of a damage flash"), "{why}");
    // Only the way back to the world was sent.
    assert_eq!(w.game.played().len(), sent + 1);

    // A never rule holds for a reaction too.
    let (_, out) = answer(&mut w, "run_recipe", &react("spend_all"));
    assert_eq!(out["outcome"], "refused", "{out}");
}
