//! Live recipes (AP-13) through the goals server in an Autopilot run, against the
//! simulated game of `common/sim_game.rs`: `recipe_starter` and `plan_live_check` give the
//! value hunt, `run_recipe` runs it step by step through the server's own checked path
//! (fence, live gate, screen gate, directed session, journal) and writes its private
//! result file. No game runs and no model is called: the game is a state machine with a
//! heap buffer behind the live link, the screens helper is the fake `claude`, and the
//! owner's yes comes from the fake clock.

use crate::common;
use std::fs;

use serde_json::{json, Value};
use sledgehammer_autopilot::fence::{per_build_schema, PER_BUILD_SCHEMAS};
use sledgehammer_autopilot::journal::{Entry, Status, TOOL_CALL_STEP};
use sledgehammer_autopilot::recipe::{RECIPE_LINE, RECIPE_STEP_LINE};
use sledgehammer_discover::approvals::{
    read_replications, ReplicationOutcome, ReplicationStrategy,
};

use common::sim_game::{
    AmmoBytes, SimOptions, SimWorld, AMMO, MONEY, MONEY_OFFSET, SPEND, START_MONEY,
};

/// The starter recipe for the money, as `recipe_starter` gives it.
fn starter(w: &mut SimWorld) -> Value {
    w.ok("recipe_starter", &json!({ "goal": MONEY }))["recipe"].clone()
}

/// A `run_recipe` call: whether it was an error, and its answer (the JSON an error
/// carries as its text).
fn run(w: &mut SimWorld, recipe: &Value) -> (bool, Value) {
    let r = w.call("run_recipe", &json!({ "recipe": recipe }));
    let error = r["isError"] == true;
    let out = if error {
        let text = r["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }))
    } else {
        r["structuredContent"].clone()
    };
    (error, out)
}

fn hex(rva: u32) -> String {
    format!("{rva:#x}")
}

fn lines<'a>(journal: &'a [Entry], step: &str) -> Vec<&'a Entry> {
    journal.iter().filter(|e| e.step == step).collect()
}

/// The goal as `goals.json` holds it.
fn goal(w: &SimWorld, id: &str) -> Value {
    let text = fs::read_to_string(w.project().join("goals.json")).unwrap();
    let goals: Value = serde_json::from_str(&text).unwrap();
    goals["goals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == id)
        .cloned()
        .unwrap()
}

#[test]
fn the_starter_recipe_and_plan_live_check_give_the_value_hunt() {
    let mut w = SimWorld::start("plan", SimOptions::default());
    let names: Vec<String> = w
        .tools()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect();
    assert!(names.iter().any(|n| n == "recipe_starter"), "{names:?}");
    assert!(names.iter().any(|n| n == "run_recipe"), "{names:?}");

    // The hunt for the money, from the directions: the shop is where spend starts, the
    // narrowing scan is the change the directions give.
    let s = w.ok("recipe_starter", &json!({ "goal": MONEY }));
    let recipe = &s["recipe"];
    assert_eq!(recipe["schema"], "sledgehammer.live-recipe/1");
    assert_eq!(recipe["goal"], MONEY);
    assert_eq!(recipe["session"], json!({ "screen": "shop" }));
    assert_eq!(
        recipe["steps"],
        json!([
            { "do": "read_screen", "value": MONEY, "as": "v0" },
            { "do": "memscan", "filter": "exact", "value": "$v0", "type": "i32" },
            { "do": "narrow", "until_at_most": 4, "max_rounds": 6, "each_round": [
                { "do": "action", "id": "spend" },
                { "do": "read_screen", "value": MONEY, "as": "v1" },
                { "do": "memscan", "filter": "decreased_by", "value": SPEND }
            ]},
            { "do": "watch", "kind": "write", "seconds": 20, "during": [
                { "do": "action", "id": "spend" },
                { "do": "read_screen", "value": MONEY, "as": "v2" }
            ]},
            { "do": "promote", "to": "field_insn" },
            { "do": "confirm_in_fresh_session" }
        ])
    );
    assert!(s["steps_counted_out"].as_u64().unwrap() <= 64);

    // A goal the directions list no value for gets the reason.
    let why = w.refused("recipe_starter", &json!({ "goal": "ui.shop.open" }));
    assert!(why.contains("no value with ID ui.shop.open"), "{why}");
    assert!(why.contains("player.money"), "{why}");
    let why = w.refused("recipe_starter", &json!({ "goal": MONEY, "screen": "hud" }));
    assert!(why.contains("not screen"), "{why}");

    // F2: plan_live_check gives the recipe for the value goal in place of prose, and
    // keeps the prose for a goal that is no value.
    let plan = w.ok("plan_live_check", &json!({ "goal_id": MONEY }));
    assert_eq!(plan["recipe"], s["recipe"], "{plan}");
    assert!(plan["next"].as_str().unwrap().contains("run_recipe"));
    let other = w.ok("plan_live_check", &json!({ "goal_id": "ui.shop.open" }));
    assert!(other.get("recipe").is_none(), "{other}");

    // A recipe that does not parse never starts: the fields are closed.
    let mut bad = s["recipe"].clone();
    bad["steps"][0]["wait_s"] = json!(3);
    let r = w.call("run_recipe", &json!({ "recipe": bad }));
    assert_eq!(r["isError"], true, "{r}");
    assert!(r["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("unknown field `wait_s`"));
    let mut bad = s["recipe"].clone();
    bad["steps"][2]["max_rounds"] = json!(13);
    let r = w.call("run_recipe", &json!({ "recipe": bad }));
    assert_eq!(r["isError"], true, "{r}");
    let mut bad = s["recipe"].clone();
    bad["steps"][1]["value"] = json!("$v0*2");
    let r = w.call("run_recipe", &json!({ "recipe": bad }));
    assert_eq!(r["isError"], true, "{r}");
    // A goal goals.json does not hold is no hunt either.
    let mut bad = s["recipe"].clone();
    bad["goal"] = json!("player.gold");
    let r = w.call("run_recipe", &json!({ "recipe": bad }));
    assert_eq!(r["isError"], true, "{r}");

    // None of it sent input, and none of it started a recipe.
    assert!(w.game.played().is_empty());
    assert!(lines(&w.journal(), RECIPE_LINE).is_empty());
}

#[test]
fn a_value_hunt_promotes_the_writer_and_confirms_it_in_a_fresh_game_process() {
    let mut w = SimWorld::start("hunt", SimOptions::default());
    let first_pid = w.game.pid();
    let first_addr = w.game.money_addr();
    let mut recipe = starter(&mut w);
    // Narrow to the money alone.
    recipe["steps"][2]["until_at_most"] = json!(1);

    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");
    let money_writer = hex(w.exe.money_writer);

    // Two game processes: a new pid and a new heap, the same instruction.
    let second_pid = w.game.pid();
    let second_addr = w.game.money_addr();
    assert_eq!(w.game.generation(), 2);
    assert_ne!(first_pid, second_pid);
    assert_ne!(first_addr, second_addr);
    // The owner said yes to both sessions.
    assert_eq!(w.yeses.load(std::sync::atomic::Ordering::SeqCst), 2);

    // The step log: what each step found, the screen's numbers, never an address.
    let steps = out["steps"].as_array().unwrap();
    let found = |pass: u64, step: &str| -> Value {
        steps
            .iter()
            .find(|s| s["pass"] == pass && s["step"] == step)
            .map(|s| s["found"].clone())
            .unwrap_or_else(|| panic!("no step {step} in pass {pass}: {out}"))
    };
    assert_eq!(
        found(1, "start"),
        json!({ "state": "shop", "moves": ["continue", "shop.open"], "first_screen": "title" })
    );
    assert_eq!(found(1, "1")["number"], f64::from(START_MONEY));
    assert_eq!(found(1, "2")["candidates"], 7);
    assert_eq!(found(1, "3"), json!({ "rounds": 2, "candidates": 1 }));
    assert_eq!(found(1, "3.2")["number"], f64::from(START_MONEY - SPEND));
    let watch = found(1, "4");
    assert_eq!(watch["watched"], 1);
    assert_eq!(watch["rounds"], 1);
    assert_eq!(watch["qualified"], json!([money_writer]));
    assert_eq!(watch["writers"][0]["offset"], format!("{MONEY_OFFSET:#x}"));
    let promoted = found(1, "5");
    assert_eq!(promoted["insn_rva"], money_writer);
    assert_eq!(promoted["width"], 4);
    assert_eq!(out["promoted"]["insn_rva"], money_writer);
    // The second pass starts over in the new process and checks the same writer.
    assert_eq!(found(2, "1")["number"], f64::from(START_MONEY));
    let confirmed = &out["confirmations"][0];
    assert_eq!(confirmed["matched"], true, "{out}");
    assert_eq!(confirmed["new_process"], true);
    assert_eq!(confirmed["insn_rva"], money_writer);
    assert_eq!(confirmed["offset"], format!("{MONEY_OFFSET:#x}"));
    assert!(confirmed["attested_by"]
        .as_str()
        .unwrap()
        .starts_with("tool:mcp-live-recipe-confirm@"));
    let text = out.to_string();
    for addr in [first_addr, second_addr] {
        assert!(!text.contains(&format!("{addr:x}")), "{text}");
    }

    // The goal holds the field: a FieldInsn locator, its evidence attested by tool code.
    let g = goal(&w, MONEY);
    assert_eq!(g["candidate"]["signatures"][0]["kind"], "field_insn", "{g}");
    assert!(
        g["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "live_watchpoint"
                && e["attested_by"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("tool:mcp-watch-promote@"))),
        "{g}"
    );
    // The confirmation is a LiveWatchpoint replication, attested by tool code.
    let reps = read_replications(&w.project()).unwrap();
    let confirm = reps
        .iter()
        .find(|r| {
            r.attested_by
                .as_ref()
                .is_some_and(|a| a.to_string().starts_with("tool:mcp-live-recipe-confirm@"))
        })
        .expect("the confirmation's replication");
    assert_eq!(confirm.goal_id, MONEY);
    assert_eq!(confirm.strategy, ReplicationStrategy::LiveWatchpoint);
    assert_eq!(confirm.outcome, ReplicationOutcome::Confirmed);

    // The result file is the run's private per-build data, with the addresses.
    assert_eq!(out["result_file"], "recipes/player.money-1.json");
    let bytes = fs::read(w.run_dir().join("recipes").join("player.money-1.json")).unwrap();
    assert_eq!(per_build_schema(&bytes), Some("live-recipe-result"));
    assert!(PER_BUILD_SCHEMAS.contains(&"live-recipe"));
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(file["schema"], "sledgehammer.live-recipe-result/1");
    assert_eq!(file["outcome"], "done");
    assert_eq!(file["recipe"], recipe);
    assert_eq!(
        file["addresses"],
        json!([
            { "pass": 1, "step": "4", "watched": [format!("{first_addr:#x}")] },
            { "pass": 2, "step": "4", "watched": [format!("{second_addr:#x}")] },
        ])
    );

    // The journal: the recipe's own lines and one line pair per inner call, digests
    // only, with no address and no number of the screen in them.
    let journal = w.journal();
    let recipe_lines = lines(&journal, RECIPE_LINE);
    assert_eq!(
        recipe_lines.iter().map(|e| e.status).collect::<Vec<_>>(),
        [Status::Started, Status::Done]
    );
    assert!(recipe_lines
        .iter()
        .all(|e| e.stage == "live" && e.goal.as_deref() == Some(MONEY)));
    let step_lines = lines(&journal, RECIPE_STEP_LINE);
    let tools: std::collections::BTreeSet<&str> = step_lines
        .iter()
        .filter_map(|e| e.tool.as_deref())
        .collect();
    for t in [
        "read_screen",
        "session_confirm",
        "session_act",
        "live_scan",
        "live_candidates",
        "live_watch",
        "live_hits",
        "live_promote_watchpoint",
        "live_session_status",
        "live_status",
        "live_session_end",
        "live_session_start",
    ] {
        assert!(tools.contains(t), "{t} is not journaled: {tools:?}");
    }
    assert!(step_lines.iter().all(|e| e.stage == "live"
        && e.goal.as_deref() == Some(MONEY)
        && e.inputs
            .iter()
            .chain(&e.outputs)
            .all(|d| d.starts_with("sha256:"))));
    assert!(step_lines
        .iter()
        .all(|e| matches!(e.status, Status::Started | Status::Done)));
    let raw = fs::read_to_string(w.run.journal().path()).unwrap();
    let numbers: Vec<String> = (0..8)
        .map(|k| (START_MONEY - k * SPEND).to_string())
        .collect();
    for e in &journal {
        let note = e.note.as_deref().unwrap_or_default();
        let words: Vec<&str> = note.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        assert!(
            !numbers.iter().any(|n| words.contains(&n.as_str())),
            "a number of the screen in {note}"
        );
    }
    for addr in [first_addr, second_addr] {
        assert!(
            !raw.contains(&format!("{addr:x}")),
            "an address in the journal"
        );
    }
    // The model's own call is journaled too, with the runner's outcome.
    assert!(journal.iter().any(|e| e.step == TOOL_CALL_STEP
        && e.tool.as_deref() == Some("run_recipe")
        && e.status == Status::Done));
    // Every input went through the directed session; spend_all never did.
    let played = w.game.played();
    assert!(!played.iter().any(|a| a == "spend_all"), "{played:?}");
    assert_eq!(played.iter().filter(|a| *a == "spend").count(), 6);
}

#[test]
fn a_display_copy_makes_promote_ambiguous_until_the_recipe_names_insn_rva() {
    let mut w = SimWorld::start(
        "copy",
        SimOptions {
            display_copy: true,
            ..SimOptions::default()
        },
    );
    let mut recipe = starter(&mut w);
    recipe["steps"].as_array_mut().unwrap().pop();
    let (money_writer, display_writer) = (hex(w.exe.money_writer), hex(w.exe.display_writer));

    // The money and its display copy change alike, so two writers match the screen.
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "failed", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.starts_with("step 5 (promote): 2 instructions"), "{why}");
    assert!(
        why.contains(&money_writer) && why.contains(&display_writer),
        "{why}"
    );
    assert!(why.contains("insn_rva"), "{why}");
    let watch = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["do"] == "watch")
        .unwrap()["found"]
        .clone();
    assert_eq!(watch["qualified"], json!([money_writer, display_writer]));
    assert!(out["promoted"].is_null());
    assert_eq!(out["result_file"], "recipes/player.money-1.json");
    assert!(goal(&w, MONEY)["candidate"].is_null());
    // The failed run disarmed its watch.
    assert_eq!(w.game.with(|g| g.specs.len()), 0);

    // The model names the money's writer: promoted.
    recipe["steps"][4]["insn_rva"] = json!(money_writer);
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done");
    assert_eq!(out["promoted"]["insn_rva"], money_writer);
    let promote = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["do"] == "promote")
        .unwrap()["found"]
        .clone();
    assert_eq!(promote["chosen_by"], "the recipe's insn_rva");
    assert_eq!(out["result_file"], "recipes/player.money-2.json");
    assert_eq!(
        goal(&w, MONEY)["candidate"]["signatures"][0]["kind"],
        "field_insn"
    );

    // An insn_rva that did not write the value on screen is not promoted.
    recipe["steps"][4]["insn_rva"] = json!(hex(w.exe.other_writer));
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(out["why"]
        .as_str()
        .unwrap()
        .contains("did not write the value on screen in every round"));
}

#[test]
fn a_never_action_is_refused_before_any_input() {
    let mut w = SimWorld::start("never", SimOptions::default());
    let mut recipe = starter(&mut w);
    recipe["steps"][2]["each_round"][0] = json!({ "do": "action", "id": "spend_all" });
    let before = w.game.cmds().len();
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "refused", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.starts_with("step 3.1 (action): a never rule"), "{why}");
    assert!(why.contains("spend_all"), "{why}");
    // Nothing went to the game, not even a picture.
    let sent = w.game.cmds()[before..].to_vec();
    assert!(sent.iter().all(|c| c == "status"), "{sent:?}");
    assert!(w.game.played().is_empty());
    let journal = w.journal();
    let ends: Vec<&Entry> = lines(&journal, RECIPE_LINE);
    assert_eq!(ends.last().unwrap().status, Status::Refused);
    assert!(ends
        .last()
        .unwrap()
        .note
        .as_deref()
        .unwrap()
        .contains("step 3.1 (action)"));
    assert!(lines(&journal, RECIPE_STEP_LINE).is_empty());
    let file: Value = serde_json::from_slice(
        &fs::read(w.run_dir().join("recipes").join("player.money-1.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(file["outcome"], "refused");
}

#[test]
fn a_writer_in_protected_code_is_refused_by_the_fence() {
    let mut w = SimWorld::start(
        "fence",
        SimOptions {
            packed_writer: true,
            ..SimOptions::default()
        },
    );
    let packed = hex(w.exe.packed_writer);

    // The runner finds the writer, and the fence refuses the promotion it asks for.
    let mut recipe = starter(&mut w);
    recipe["steps"].as_array_mut().unwrap().pop();
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "refused", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(
        why.starts_with("step 5 (promote): live_promote_watchpoint was refused by the fence"),
        "{why}"
    );
    assert!(why.contains(".code2"), "{why}");
    let watch = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["do"] == "watch")
        .unwrap()["found"]
        .clone();
    assert_eq!(watch["qualified"], json!([packed]));
    assert!(goal(&w, MONEY)["candidate"].is_null());
    let journal = w.journal();
    assert!(journal.iter().any(|e| e.step == RECIPE_STEP_LINE
        && e.tool.as_deref() == Some("live_promote_watchpoint")
        && e.status == Status::Refused
        && e.note.as_deref() == Some("refused by the fence")));
    assert_eq!(w.game.with(|g| g.specs.len()), 0);

    // A recipe that names the address is refused whole by the fence: nothing runs.
    recipe["steps"][4]["insn_rva"] = json!(packed);
    let before = w.game.cmds().len();
    let r = w.call("run_recipe", &json!({ "recipe": recipe }));
    assert_eq!(r["isError"], true, "{r}");
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(text.contains(".code2"), "{text}");
    let sent = w.game.cmds()[before..].to_vec();
    assert!(sent.iter().all(|c| c == "status"), "{sent:?}");
    assert_eq!(lines(&w.journal(), RECIPE_LINE).len(), 2);
}

#[test]
fn no_input_goes_to_a_game_before_a_known_screen() {
    let mut w = SimWorld::start(
        "gate",
        SimOptions {
            boot: "splash",
            boot_seconds: Some(1),
            ..SimOptions::default()
        },
    );
    let recipe = starter(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "refused", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(
        why.starts_with("the start (goto shop): session_act was refused by the screen gate: no input before a known screen"),
        "{why}"
    );
    // Pictures only: no play reached the game.
    assert!(w.game.played().is_empty());
    assert!(!w.game.cmds().iter().any(|c| c == "play"));
    // The step's line ends `failed`, as the model's own call would (a miss toward the
    // stop rule), and names the gate; the recipe ends `refused`.
    let journal = w.journal();
    assert!(journal.iter().any(|e| e.step == RECIPE_STEP_LINE
        && e.tool.as_deref() == Some("session_act")
        && e.status == Status::Failed
        && e.note.as_deref() == Some("refused by the screen gate")));
    assert_eq!(
        lines(&journal, RECIPE_LINE).last().unwrap().status,
        Status::Refused
    );
    // The model's own call is refused by the same gate, and journaled the same way.
    let why = w.refused("session_act", &json!({ "action": "back" }));
    assert!(why.contains("no input before a known screen"), "{why}");
    let last = w
        .journal()
        .into_iter()
        .rfind(|e| e.step == TOOL_CALL_STEP && e.tool.as_deref() == Some("session_act"))
        .unwrap();
    assert_eq!(last.status, Status::Failed);
    assert!(w.game.played().is_empty());
}

#[test]
fn run_recipe_needs_a_live_session() {
    let mut w = SimWorld::new("nosess", SimOptions::default());
    // The starter needs only the directions; running it needs the game.
    let recipe = starter(&mut w);
    let r = w.call("run_recipe", &json!({ "recipe": recipe }));
    assert_eq!(r["isError"], true, "{r}");
    let text = r["content"][0]["text"].as_str().unwrap();
    assert!(
        text.starts_with("run_recipe needs a live session: none is up"),
        "{text}"
    );
    assert!(w.game.cmds().is_empty());
    assert!(lines(&w.journal(), RECIPE_LINE).is_empty());
}

#[test]
fn failed_fresh_identity_check_ends_the_new_session() {
    let mut w = SimWorld::start("same-pid", SimOptions::default());
    let original = w.game.pid();
    let game = w.game.clone();
    w.server.set_live_link(Box::new(move |req| {
        let mut reply = game.answer(req)?;
        if req["cmd"] == "status" {
            // Simulate actual PID reuse, not a status spoof. The new recorder
            // must still verify its own PID when it receives guarded_end.
            game.with(|g| g.pid = original);
            reply["pid"] = json!(original);
        }
        Ok(reply)
    }));
    let mut recipe = starter(&mut w);
    recipe["steps"][2]["until_at_most"] = json!(1);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(
        out["why"].as_str().unwrap().contains("same game process"),
        "{out}"
    );
    assert_eq!(w.game.generation(), 2);
    assert!(w.game.with(|g| g.ended));
    assert!(out["confirmations"].as_array().unwrap().is_empty());
}

#[test]
fn a_failed_disarm_reports_failure_and_ends_the_session() {
    let mut w = SimWorld::start("disarm", SimOptions::default());
    let game = w.game.clone();
    w.server.set_live_link(Box::new(move |req| {
        if req["cmd"] == "unwatch" {
            return Err("synthetic disarm failure".into());
        }
        game.answer(req)
    }));
    let recipe = starter(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(
        out["why"].as_str().unwrap().contains("disarm failure"),
        "{out}"
    );
    assert!(w.game.with(|g| g.ended));
}

#[test]
fn missing_second_offset_never_confirms_a_writer() {
    let mut w = SimWorld::start("missing-offset", SimOptions::default());
    let game = w.game.clone();
    w.server.set_live_link(Box::new(move |req| {
        let mut reply = game.answer(req)?;
        if req["cmd"] == "hits" && game.generation() == 2 {
            for hit in reply["hits"].as_array_mut().unwrap() {
                hit["access"]["offset"] = Value::Null;
            }
        }
        Ok(reply)
    }));
    let mut recipe = starter(&mut w);
    recipe["steps"][2]["until_at_most"] = json!(1);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(w.game.generation(), 2);
    assert!(w.game.with(|g| g.ended));
    assert!(out["confirmations"].as_array().unwrap().is_empty());
    // First-pass promotion is independent. Only fresh confirmation must be absent.
    assert!(!read_replications(&w.project()).unwrap().iter().any(|r| {
        r.attested_by
            .as_ref()
            .is_some_and(|a| a.to_string().starts_with("tool:mcp-live-recipe-confirm@"))
    }));
}

#[test]
fn recipe_output_must_be_a_private_directory() {
    let mut w = SimWorld::start("output-dir", SimOptions::default());
    let recipe = starter(&mut w);
    let path = w.run_dir().join("recipes");
    fs::write(&path, b"not a directory").unwrap();
    let (error, _) = run(&mut w, &recipe);
    assert!(error);
    assert_eq!(fs::read(path).unwrap(), b"not a directory");
    assert!(w.game.played().is_empty());
}

/// The game with two numbers on screen, and the recipe that hunts both.
fn two_values(tag: &str, opts: SimOptions) -> (SimWorld, Value) {
    let mut w = SimWorld::start(tag, SimOptions { ammo: true, ..opts });
    let s = w.ok("recipe_starter", &json!({ "kind": "values" }));
    assert_eq!(s["left_out"], json!([]), "{s}");
    let recipe = s["recipe"].clone();
    assert_eq!(recipe["session"], json!({ "screen": "shop" }));
    assert_eq!(
        recipe["steps"],
        json!([{ "do": "hunt_values", "values": [MONEY, AMMO] }])
    );
    (w, recipe)
}

/// What the `hunt_values` step says of value `id`.
fn hunted(out: &Value, id: &str) -> Value {
    out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step"] == "1")
        .and_then(|s| s["found"]["values"].as_array())
        .and_then(|v| v.iter().find(|v| v["value"] == id))
        .cloned()
        .unwrap_or_else(|| panic!("nothing on {id}: {out}"))
}

fn observed_live(w: &SimWorld, id: &str) -> bool {
    goal(w, id)["evidence"].as_array().is_some_and(|e| {
        e.iter().any(|e| {
            e["kind"] == "live_watchpoint"
                && e["attested_by"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("tool:mcp-watch-promote@"))
        })
    })
}

#[test]
fn two_numbers_are_hunted_together_and_each_writer_is_promoted_to_its_own_goal() {
    let (mut w, recipe) = two_values("both", SimOptions::default());
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    let money = hunted(&out, MONEY);
    assert_eq!(money["proven"], true, "{out}");
    assert_eq!(money["promoted"]["insn_rva"], hex(w.exe.money_writer));
    let ammo = hunted(&out, AMMO);
    assert_eq!(ammo["proven"], true, "{out}");
    assert_eq!(ammo["promoted"]["insn_rva"], hex(w.exe.ammo_writer));
    assert!(observed_live(&w, MONEY) && observed_live(&w, AMMO));
    assert_eq!(
        goal(&w, AMMO)["candidate"]["signatures"][0]["kind"],
        "field_insn"
    );

    // One pass over memory for both, in one game process.
    assert_eq!(w.game.generation(), 1);
    let (batches, firsts, watching) = w.game.with(|g| {
        let count = |cmd: &str| g.sent.iter().filter(|r| r["cmd"] == cmd).count();
        (
            count("scan_batch"),
            count("scan_first"),
            !g.specs.is_empty(),
        )
    });
    assert_eq!((batches, firsts), (1, 0));
    assert!(!watching, "the watch is taken off");

    // Neither the answer nor the journal holds an address.
    let journal = serde_json::to_string(&w.journal()).unwrap();
    for addr in w.game.with(|g| [g.money_addr(), g.ammo_addr()]) {
        let addr = format!("{addr:x}");
        assert!(!out.to_string().contains(&addr), "{out}");
        assert!(!journal.contains(&addr));
    }

    // Both goals have their evidence now, so there is nothing open to hunt.
    let why = w.refused("recipe_starter", &json!({ "kind": "values" }));
    assert!(why.contains("no open goal"), "{why}");
}

/// Cyberpunk 2077, 2026-12-22: every shot took 1, ten addresses followed the ammo, and
/// floats that never moved passed as "one less, give or take 1" for all the rounds.
#[test]
fn copies_of_a_number_and_floats_that_never_move_do_not_stop_the_hunt() {
    let (mut w, recipe) = two_values(
        "copies",
        SimOptions {
            ammo_copies: true,
            ..SimOptions::default()
        },
    );
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    let ammo = hunted(&out, AMMO);
    assert_eq!(ammo["proven"], true, "{out}");
    assert_eq!(ammo["promoted"]["insn_rva"], hex(w.exe.ammo_writer));
    assert_eq!(hunted(&out, MONEY)["proven"], true, "{out}");
    assert!(observed_live(&w, MONEY) && observed_live(&w, AMMO));
}

#[test]
fn a_number_that_is_not_proven_does_not_stop_the_other() {
    // The game ignores `fire`, so the ammo never moves.
    let (mut w, recipe) = two_values("still", SimOptions::default());
    w.game.with(|g| g.deaf_to = Some("fire"));
    let (_, out) = run(&mut w, &recipe);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert_eq!(hunted(&out, MONEY)["proven"], true, "{out}");
    let ammo = hunted(&out, AMMO);
    assert_eq!(ammo["proven"], false, "{out}");
    let why = ammo["why"].as_str().unwrap();
    assert!(why.contains("fire did not change it on screen"), "{why}");
    assert!(observed_live(&w, MONEY));
    assert!(!observed_live(&w, AMMO));

    // The ammo's writer cannot be promoted: the money, hunted before it, keeps its own.
    let (mut w, recipe) = two_values("plain", SimOptions::default());
    w.game.with(|g| g.plain_ammo_writer = true);
    let (_, out) = run(&mut w, &recipe);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert_eq!(hunted(&out, MONEY)["proven"], true, "{out}");
    let ammo = hunted(&out, AMMO);
    assert_eq!(ammo["proven"], false, "{out}");
    let why = ammo["why"].as_str().unwrap();
    assert!(why.contains("live_promote_watchpoint failed"), "{why}");
    assert!(
        w.game.with(|g| g.specs.is_empty()),
        "the watch is taken off"
    );
    assert!(!observed_live(&w, AMMO));

    // Two instructions write the money the same way: neither is taken for it.
    let (mut w, recipe) = two_values(
        "copy",
        SimOptions {
            display_copy: true,
            ..SimOptions::default()
        },
    );
    let (_, out) = run(&mut w, &recipe);
    assert_eq!(out["outcome"], "failed", "{out}");
    let money = hunted(&out, MONEY);
    assert_eq!(money["proven"], false, "{out}");
    let why = money["why"].as_str().unwrap();
    assert!(why.contains(&hex(w.exe.display_writer)), "{why}");
    assert_eq!(hunted(&out, AMMO)["proven"], true, "{out}");
    assert!(!observed_live(&w, MONEY));
    assert!(observed_live(&w, AMMO));
}

/// The ways a game may store the ammo it shows, by the words the hunt has for them.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn ways_to_store() -> Vec<(&'static str, AmmoBytes)> {
    vec![
        ("i32", |n, _| (n as i32).to_le_bytes().to_vec()),
        ("f32", |n, _| (n as f32).to_le_bytes().to_vec()),
        ("f32", |n, _| (n as f32 + 0.37).to_le_bytes().to_vec()),
        ("f64", |n, _| (n + 0.2).to_le_bytes().to_vec()),
        ("i16", |n, _| (n as i16).to_le_bytes().to_vec()),
        ("u8", |n, _| vec![n as u8]),
        ("i32, the number times 10", |n, _| {
            (n as i32 * 10 + 4).to_le_bytes().to_vec()
        }),
        ("i32, the number times 100", |n, _| {
            (n as i32 * 100 + 99).to_le_bytes().to_vec()
        }),
        ("f32, a percentage of the highest number shown", |n, top| {
            ((100.0 * (n + 0.2) / (top + 0.2)) as f32)
                .to_le_bytes()
                .to_vec()
        }),
        ("f32, a share of the highest number shown", |n, top| {
            ((n / top) as f32).to_le_bytes().to_vec()
        }),
        ("f64, a share of the highest number shown", |n, top| {
            (n / top).to_le_bytes().to_vec()
        }),
        (
            "f32, what is missing from the highest number shown",
            |n, top| ((top - n) as f32).to_le_bytes().to_vec(),
        ),
        (
            "i32, what is missing from the highest number shown",
            |n, top| ((top - n) as i32).to_le_bytes().to_vec(),
        ),
    ]
}

#[test]
fn a_number_is_found_however_the_game_stores_it() {
    for (i, (stored, bytes)) in ways_to_store().into_iter().enumerate() {
        let opts = SimOptions {
            ammo_bytes: Some(bytes),
            ..SimOptions::default()
        };
        let (mut w, recipe) = two_values(&format!("stored{i}"), opts);
        let (error, out) = run(&mut w, &recipe);
        assert!(!error, "{stored}: {out}");
        assert_eq!(hunted(&out, MONEY)["proven"], true, "{stored}: {out}");
        let ammo = hunted(&out, AMMO);
        assert_eq!(ammo["promoted"]["stored_as"], stored, "{out}");
        assert_eq!(ammo["promoted"]["insn_rva"], hex(w.exe.ammo_writer));
        assert!(observed_live(&w, AMMO), "{stored}");
    }
}

#[test]
fn a_number_stored_in_no_known_way_is_not_proven() {
    // Mixed with a constant, as a game that hides its numbers does.
    let opts = SimOptions {
        ammo_bytes: Some(|n, _| (n as i32 ^ 0x5A5A_1234).to_le_bytes().to_vec()),
        ..SimOptions::default()
    };
    let (mut w, recipe) = two_values("hidden", opts);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let ammo = hunted(&out, AMMO);
    assert_eq!(ammo["proven"], false, "{out}");
    let why = ammo["why"].as_str().unwrap();
    assert!(why.contains("none held it as another type"), "{why}");
    assert_eq!(hunted(&out, MONEY)["proven"], true, "{out}");
    assert!(!observed_live(&w, AMMO));
}
