//! The action hunt (AP-14) through the goals server in an Autopilot run, against the
//! simulated game of `common/sim_game.rs` with its trace: `recipe_starter` and
//! `plan_live_check` give the hunt for a goal a wish names; `run_recipe` runs the wish's
//! trials with its idle negative and its rival, ranks the functions with `trace_rank`,
//! freezes the top candidate with `trace_freeze`, records held-out trials in a fresh game
//! process and confirms with `trace_confirm`, every call through the server's checked
//! path. No game runs and no model is called: the game is a state machine that writes the
//! trace a recorder would, the screens helper is the fake `claude`, and the owner's yes
//! comes from the fake clock.

use crate::common;
use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::Ordering;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{Entry, Status, TOOL_CALL_STEP};
use sledgehammer_autopilot::recipe::{RECIPE_LINE, RECIPE_STEP_LINE};
use sledgehammer_discover::approvals::{
    read_replications, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_trace::Trace;

use common::sim_game::{sha, SimOptions, SimWorld, MAP_WISH};

/// The simulated game with its trace, and the map wish in its directions.
fn traced() -> SimOptions {
    SimOptions {
        action_trace: true,
        ..SimOptions::default()
    }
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

/// What the step `step` of a recipe's answer found.
fn found(out: &Value, step: &str) -> Value {
    out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["step"] == step)
        .map(|s| s["found"].clone())
        .unwrap_or_else(|| panic!("no step {step}: {out}"))
}

/// Simulate the local owner's separate CLI calls on generated recordings only.
fn review_fixture(w: &SimWorld, out: &Value, verdict: &str) {
    use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
    use sledgehammer_discover::goals_trace::{trace_attest, trace_confirm};
    assert_eq!(out["outcome"], "pending_owner_review");
    let confirm = found(out, "5");
    assert_eq!(confirm["comparison_only"], true);
    assert_eq!(confirm["owner_confirmed"], false);
    assert_eq!(confirm["goal_status"], "pending");
    assert_eq!(confirm.get("replication_id"), Some(&Value::Null));
    for key in ["verdict", "candidate_rva", "rival_rva", "test", "reasons"] {
        assert!(confirm.get(key).is_none(), "{confirm}");
    }
    let dir = w.run_dir().join("live/out-1");
    let file = w
        .run_dir()
        .join(confirm["experiment_file"].as_str().unwrap());
    assert_eq!(file.parent().unwrap(), dir);
    let plan = fs::read(file).unwrap();
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(w.project())).unwrap();
    let compared = trace_confirm(&mut ws, &dir, MAP_WISH, &plan, false).unwrap();
    assert_eq!(compared["verdict"], verdict);
    assert_eq!(compared["comparison_only"], true);
    let g = goal(w, MAP_WISH);
    assert_eq!(g["status"], "pending");
    assert!(g["evidence"].as_array().unwrap().is_empty());
    assert!(!read_replications(&w.project())
        .unwrap()
        .iter()
        .any(|r| r.goal_id == MAP_WISH));
    trace_attest(&mut ws, &dir, MAP_WISH, &plan).unwrap();
    assert_eq!(goal(w, MAP_WISH), g);
    let applied = trace_confirm(&mut ws, &dir, MAP_WISH, &plan, false).unwrap();
    assert_eq!(applied["verdict"], verdict);
    assert_eq!(applied["owner_confirmed"], true);
    assert_eq!(applied["comparison_only"], false);
}

/// The labels of a frozen or confirmed experiment, by trace.
fn label_traces(experiment: &Value) -> BTreeSet<String> {
    experiment["labels"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["trace"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_starter_hunts_the_action_a_wish_names_and_plan_live_check_gives_it() {
    let mut w = SimWorld::start("astart", traced());

    // The wish's own goal: matched by its ID.
    let s = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }));
    assert_eq!(s["hunt"], "action", "{s}");
    assert_eq!(s["matched"], "wish_id");
    assert_eq!(s["wish"], MAP_WISH);
    assert_eq!(s["action"], "map.open");
    assert_eq!(s["negative"], "idle");
    assert_eq!(s["competing"], json!(["shop.open"]));
    assert_eq!(s["repeats"], 5);
    let recipe = &s["recipe"];
    assert_eq!(recipe["schema"], "sledgehammer.live-recipe/1");
    assert_eq!(recipe["goal"], MAP_WISH);
    assert_eq!(recipe["session"], json!({ "screen": "hud" }));
    assert_eq!(
        recipe["steps"],
        json!([
            { "do": "trials", "wish": MAP_WISH, "repeats": 5 },
            { "do": "rank" },
            { "do": "freeze" },
            { "do": "held_out", "repeats": 5 },
            { "do": "confirm" }
        ])
    );
    assert!(s["steps_counted_out"].as_u64().unwrap() <= 64);
    assert!(s["next"].as_str().unwrap().contains("run_recipe"));

    // A function goal no wish has by ID, in the wish's domain: matched by the domain.
    let p = w.ok("recipe_starter", &json!({ "goal": "core.pause_menu" }));
    assert_eq!(p["matched"], "domain", "{p}");
    assert_eq!(p["wish"], MAP_WISH);
    assert_eq!(p["recipe"]["goal"], "core.pause_menu");
    assert_eq!(p["recipe"]["steps"], recipe["steps"]);

    // A wish with no idle negative and no rival is no hunt: the reason, and the value
    // hunt's reason with it.
    let why = w.refused("recipe_starter", &json!({ "goal": "ui.shop.open" }));
    assert!(why.contains("negative"), "{why}");
    assert!(why.contains("no value with ID ui.shop.open"), "{why}");
    // The value hunt is still the value hunt.
    let v = w.ok("recipe_starter", &json!({ "goal": "player.money" }));
    assert!(v.get("hunt").is_none(), "{v}");
    assert_eq!(v["recipe"]["steps"][0]["do"], "read_screen");

    // plan_live_check in autopilot mode gives the hunt under `recipe`, and says which
    // way the wish matched.
    let plan = w.ok("plan_live_check", &json!({ "goal_id": MAP_WISH }));
    assert_eq!(plan["recipe"], s["recipe"], "{plan}");
    assert_eq!(plan["recipe_matched"], "wish_id");
    assert!(plan["next"].as_str().unwrap().contains("run_recipe"));
    let other = w.ok("plan_live_check", &json!({ "goal_id": "ui.shop.open" }));
    assert!(other.get("recipe").is_none(), "{other}");
    assert!(other["recipe_note"].as_str().unwrap().contains("negative"));

    // A hunt for a goal that is no function never starts.
    let mut bad = recipe.clone();
    bad["goal"] = json!("player.money");
    let r = w.call("run_recipe", &json!({ "recipe": bad }));
    assert_eq!(r["isError"], true, "{r}");
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("an action hunt finds a function"),
        "{r}"
    );
    // None of it sent input.
    assert!(w.game.played().is_empty());
    assert!(lines(&w.journal(), RECIPE_LINE).is_empty());
}

#[test]
fn an_action_hunt_confirms_the_function_on_held_out_trials_in_a_fresh_game_process() {
    let mut w = SimWorld::start("ahunt", traced());
    let first_pid = w.game.pid();
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();

    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "pending_owner_review", "{out}");
    let target = hex(w.exe.action_fn("map.open"));

    // Two game processes, and the owner said yes to both sessions.
    assert_eq!(w.game.generation(), 2);
    assert_ne!(w.game.pid(), first_pid);
    assert_eq!(w.yeses.load(Ordering::SeqCst), 2);

    // The trials: five of each, counted by the directed session.
    let trials = found(&out, "1");
    assert_eq!(
        trials["counted"],
        json!({ "idle": 5, "map.open": 5, "shop.open": 5 }),
        "{out}"
    );
    // rank: the training recording in the first session's folder, the map's function on
    // top, the rival from the directed session's score.
    let rank = found(&out, "2");
    assert_eq!(rank["verdict"], "ranked", "{rank}");
    assert_eq!(rank["candidate_rva"], target);
    let rival = rank["rival_rva"].as_str().unwrap().to_owned();
    assert_ne!(rival, target);
    assert_eq!(rank["recording"]["folder"], "live/out-1");
    let train_sha = rank["recording"]["trace_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    // freeze: the commitment over the training trials only.
    let freeze = found(&out, "3");
    assert_eq!(freeze["candidate_rva"], target);
    assert_eq!(freeze["known_traces"], 1);
    // held_out: a fresh process, its own recording in its own folder.
    let held = found(&out, "4");
    assert_eq!(held["new_process"], true);
    assert_eq!(held["recording"]["folder"], "live/out-2");
    let test_sha = held["recording"]["trace_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(test_sha, train_sha);
    assert_eq!(
        held["trials"]["counted"],
        json!({ "idle": 5, "map.open": 5, "shop.open": 5 })
    );
    // The original snapshots stay in their sessions. The held-out copy and completed
    // plan sit beside the frozen training snapshot.
    let out1 = w.run_dir().join("live").join("out-1");
    let out2 = w.run_dir().join("live").join("out-2");
    let stem = format!("action-hunt-{MAP_WISH}-1");
    let train = fs::read(out1.join(format!("{stem}-train.shtrace"))).unwrap();
    assert_eq!(sha(&train), train_sha);
    let test = fs::read(out2.join(format!("{stem}-test.shtrace"))).unwrap();
    assert_eq!(sha(&test), test_sha);
    assert_eq!(
        fs::read(out1.join(format!("{stem}-test.shtrace"))).unwrap(),
        test
    );
    // Held-out trials never feed the training commitment: the frozen experiment knows the
    // training recording alone, labels nothing but it, and the test recording is one it
    // never saw.
    let frozen: Value =
        serde_json::from_slice(&fs::read(out1.join(format!("{stem}-experiment.json"))).unwrap())
            .unwrap();
    assert_eq!(frozen["schema"], "sledgehammer.experiment/1");
    assert_eq!(frozen["test"], json!([]));
    assert_eq!(frozen["labels"], json!([]));
    assert_eq!(frozen["frozen"]["known_traces"], json!([train_sha]));
    assert_eq!(
        label_traces(&frozen["frozen"]["prediction"]["training"]),
        BTreeSet::from([train_sha.clone()])
    );
    let confirmed: Value =
        serde_json::from_slice(&fs::read(out1.join(format!("{stem}-confirm.json"))).unwrap())
            .unwrap();
    assert_eq!(confirmed["commitment"], frozen["commitment"]);
    assert_eq!(confirmed["frozen"], frozen["frozen"]);
    assert_eq!(confirmed["test"], json!([test_sha]));
    assert_eq!(label_traces(&confirmed), BTreeSet::from([test_sha.clone()]));
    // The held-out recording is a game process of its own: its markers are its own.
    let t = Trace::read(&test).unwrap();
    assert_eq!(
        t.events.iter().filter(|e| e.detail == "map.open").count(),
        5
    );
    // A prediction frozen where the held-out recording lies knows it, so those trials can
    // never confirm it: the model's own freeze over the original pinned folder, then its
    // own confirm with the held-out trials.
    let pinned = out1.to_str().unwrap();
    let again = w.ok(
        "trace_freeze",
        &json!({ "goal_id": MAP_WISH, "recordings_dir": pinned, "proposal": frozen["frozen"]["prediction"] }),
    );
    let mut late = again["frozen"].clone();
    assert!(
        late["frozen"]["known_traces"]
            .as_array()
            .unwrap()
            .contains(&json!(test_sha)),
        "{late}"
    );
    late["test"] = json!([test_sha]);
    late["labels"] = confirmed["labels"].clone();
    let why = w.refused(
        "trace_confirm",
        &json!({ "goal_id": MAP_WISH, "recordings_dir": pinned, "plan": late }),
    );
    assert!(why.contains("use fresh test recordings"), "{why}");

    review_fixture(&w, &out, "supported");
    // The goal: the map's function, held-out differential evidence and a LiveActionTrace
    // replication, both attested by tool code.
    let g = goal(&w, MAP_WISH);
    assert_eq!(g["status"], "observed_live", "{g}");
    assert_eq!(
        g["candidate"]["rva"].as_u64(),
        Some(u64::from(w.exe.action_fn("map.open")))
    );
    assert!(
        g["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "live_differential"
                && e["stance"] == "supporting"
                && e["attested_by"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("tool:goals-trace-confirm-reviewed@"))),
        "{g}"
    );
    let reps = read_replications(&w.project()).unwrap();
    let rep = reps
        .iter()
        .find(|r| r.goal_id == MAP_WISH)
        .expect("the confirmation's replication");
    assert_eq!(rep.strategy, ReplicationStrategy::LiveActionTrace);
    assert_eq!(rep.outcome, ReplicationOutcome::Confirmed);
    assert!(rep.attested_by.as_ref().is_some_and(|a| a
        .to_string()
        .starts_with("tool:goals-trace-confirm-reviewed@")));

    // The journal: the recipe's lines and one line pair per inner call, digests only;
    // no path and no function address in any note.
    let journal = w.journal();
    let recipe_lines = lines(&journal, RECIPE_LINE);
    assert_eq!(
        recipe_lines.iter().map(|e| e.status).collect::<Vec<_>>(),
        [Status::Started, Status::Done]
    );
    let step_lines = lines(&journal, RECIPE_STEP_LINE);
    let tools: BTreeSet<&str> = step_lines
        .iter()
        .filter_map(|e| e.tool.as_deref())
        .collect();
    for t in [
        "session_brief",
        "session_next",
        "session_act",
        "session_confirm",
        "read_screen",
        "live_status",
        "live_session_status",
        "trace_rank",
        "trace_freeze",
        "live_session_end",
        "live_session_start",
        "trace_confirm",
    ] {
        assert!(tools.contains(t), "{t} is not journaled: {tools:?}");
    }
    assert!(step_lines.iter().all(|e| e.stage == "live"
        && e.goal.as_deref() == Some(MAP_WISH)
        && e.inputs
            .iter()
            .chain(&e.outputs)
            .all(|d| d.starts_with("sha256:"))));
    let raw = fs::read_to_string(w.run.journal().path()).unwrap();
    for word in [
        target.as_str(),
        rival.as_str(),
        "out-1",
        "out-2",
        "shtrace",
        w.root.to_str().unwrap(),
    ] {
        assert!(!raw.contains(word), "the journal holds {word}");
    }
    assert!(journal.iter().any(|e| e.step == TOOL_CALL_STEP
        && e.tool.as_deref() == Some("run_recipe")
        && e.status == Status::Done));
    // Every input went through the directed session, and spend_all never did.
    let played = w.game.played();
    assert!(!played.iter().any(|a| a == "spend_all"), "{played:?}");
    assert_eq!(played.iter().filter(|a| *a == "map.open").count(), 10);
}

#[test]
fn a_rival_that_runs_the_function_on_held_out_trials_rejects_it_and_nothing_is_promoted() {
    // The training process is clean; in the fresh one, every other shop.open runs the
    // map's function as well.
    let mut w = SimWorld::start(
        "arival",
        SimOptions {
            rival_runs_target_from: Some(2),
            ..traced()
        },
    );
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(
        found(&out, "2")["candidate_rva"],
        hex(w.exe.action_fn("map.open"))
    );
    review_fixture(&w, &out, "rejected");

    // No promotion: no candidate on the goal, which is not observed live; the held-out
    // evaluation is contradicting evidence and a failed replication, attested by tool code.
    let g = goal(&w, MAP_WISH);
    assert_ne!(g["status"], "observed_live", "{g}");
    assert!(g.get("candidate").is_none(), "{g}");
    assert!(
        g["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "live_differential"
                && e["stance"] == "contradictory"
                && e["attested_by"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("tool:goals-trace-confirm-reviewed@"))),
        "{g}"
    );
    assert!(!g["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["stance"] == "supporting"));
    let reps = read_replications(&w.project()).unwrap();
    let rep = reps.iter().find(|r| r.goal_id == MAP_WISH).unwrap();
    assert_eq!(rep.strategy, ReplicationStrategy::LiveActionTrace);
    assert_eq!(rep.outcome, ReplicationOutcome::Failed);
    let journal = w.journal();
    assert_eq!(
        lines(&journal, RECIPE_LINE).last().unwrap().status,
        Status::Done
    );
}

/// The traced game under a framework policy that lets the run confirm its own trials.
fn own_trials() -> SimOptions {
    SimOptions {
        own_trials: true,
        ..traced()
    }
}

#[test]
fn a_run_confirms_its_own_trials_when_the_games_policy_allows_it() {
    let mut w = SimWorld::start("aown", own_trials());
    let status = w.ok("autopilot_status", &json!({}));
    assert_eq!(status["approvals"]["confirm_own_trials"], true, "{status}");
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");
    assert!(out["next"]
        .as_str()
        .unwrap()
        .contains("support the candidate"));
    let confirm = found(&out, "5");
    assert_eq!(confirm["verdict"], "supported", "{confirm}");
    assert_eq!(confirm["owner_confirmed"], false);
    assert_eq!(confirm["comparison_only"], false);
    assert_eq!(confirm["goal_status"], "observed_live");
    // Both sessions still asked the owner.
    assert_eq!(w.yeses.load(Ordering::SeqCst), 2);

    let g = goal(&w, MAP_WISH);
    assert_eq!(g["status"], "observed_live", "{g}");
    let e = g["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["kind"] == "live_differential")
        .unwrap();
    assert!(e["attested_by"]
        .as_str()
        .unwrap()
        .starts_with("tool:goals-trace-confirm-own-session@"));
    assert!(e["summary"]
        .as_str()
        .unwrap()
        .contains("no person reviewed"));
    let judged = w.ok("judge_goal", &json!({ "goal_id": MAP_WISH }));
    assert!(judged.to_string().contains("semantic_observed"), "{judged}");

    // The permission was for that one comparison. The same plan sent by the model compares
    // only, and it cannot name the permission.
    let out1 = w.run_dir().join("live").join("out-1");
    let plan: Value = serde_json::from_slice(
        &fs::read(out1.join(format!("action-hunt-{MAP_WISH}-1-confirm.json"))).unwrap(),
    )
    .unwrap();
    let before = read_replications(&w.project()).unwrap().len();
    let mut args =
        json!({ "goal_id": MAP_WISH, "recordings_dir": out1.to_str().unwrap(), "plan": plan });
    let again = w.call("trace_confirm", &args);
    assert!(
        again["isError"] == true || again["structuredContent"]["comparison_only"] == true,
        "{again}"
    );
    args["own_trials"] = json!(true);
    w.refused("trace_confirm", &args);
    assert_eq!(read_replications(&w.project()).unwrap().len(), before);
}

#[test]
fn a_runs_own_trials_reject_a_wrong_candidate_too() {
    let mut w = SimWorld::start(
        "aownrival",
        SimOptions {
            rival_runs_target_from: Some(2),
            ..own_trials()
        },
    );
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(found(&out, "5")["verdict"], "rejected", "{out}");
    let g = goal(&w, MAP_WISH);
    assert_ne!(g["status"], "observed_live", "{g}");
    assert!(g.get("candidate").is_none(), "{g}");
    let reps = read_replications(&w.project()).unwrap();
    let rep = reps.iter().find(|r| r.goal_id == MAP_WISH).unwrap();
    assert_eq!(rep.outcome, ReplicationOutcome::Failed);
}

#[test]
fn a_rival_that_runs_the_function_in_training_leaves_nothing_to_freeze() {
    let mut w = SimWorld::start(
        "atrain",
        SimOptions {
            rival_runs_target_from: Some(1),
            ..traced()
        },
    );
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "failed", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.starts_with("step 2 (rank): trace_rank found"), "{why}");
    // One game process, nothing frozen, no evidence and no replication.
    assert_eq!(w.game.generation(), 1);
    assert_eq!(w.yeses.load(Ordering::SeqCst), 1);
    let g = goal(&w, MAP_WISH);
    assert_eq!(g["status"], "pending", "{g}");
    assert!(g.get("candidate").is_none(), "{g}");
    assert!(g["evidence"].as_array().unwrap().is_empty(), "{g}");
    assert!(!read_replications(&w.project())
        .unwrap()
        .iter()
        .any(|r| r.goal_id == MAP_WISH));
    let out1 = w.run_dir().join("live").join("out-1");
    assert!(!out1
        .join(format!("action-hunt-{MAP_WISH}-1-experiment.json"))
        .exists());
}

#[test]
fn held_out_trials_never_feed_the_frozen_prediction() {
    let mut w = SimWorld::start("aorder", traced());
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    let steps = |list: Value| {
        let mut r = recipe.clone();
        r["steps"] = list;
        r
    };
    let trials = json!({ "do": "trials", "wish": MAP_WISH, "repeats": 5 });
    let held = json!({ "do": "held_out", "repeats": 5 });
    for (bad, words) in [
        // Held-out trials before the freeze would be trials the prediction saw.
        (
            steps(json!([trials, { "do": "rank" }, held, { "do": "freeze" }, { "do": "confirm" }])),
            "step 3 (held_out): freeze comes first",
        ),
        // A ranking or a freeze after them would be trained on them.
        (
            steps(
                json!([trials, { "do": "rank" }, { "do": "freeze" }, held, { "do": "rank" }, { "do": "freeze" }, { "do": "confirm" }]),
            ),
            "step 5 (rank): a recipe has one rank step",
        ),
        (
            steps(
                json!([trials, { "do": "rank" }, { "do": "freeze" }, held, { "do": "freeze" }, { "do": "confirm" }]),
            ),
            "step 5 (freeze): a recipe has one freeze step",
        ),
        // So would more trials, and the training trials are no held-out trials.
        (
            steps(
                json!([trials, { "do": "rank" }, { "do": "freeze" }, held, trials, { "do": "confirm" }]),
            ),
            "step 5 (trials): a recipe has one trials step",
        ),
        (
            steps(json!([trials, { "do": "rank" }, { "do": "freeze" }, { "do": "confirm" }])),
            "step 4 (confirm): there is nothing to confirm on: a held_out step comes first",
        ),
    ] {
        let r = w.call("run_recipe", &json!({ "recipe": bad }));
        assert_eq!(r["isError"], true, "{r}");
        let text = r["content"][0]["text"].as_str().unwrap();
        assert!(text.contains(words), "{words}: {text}");
    }
    // None of it reached the game or started a recipe.
    assert!(w.game.played().is_empty());
    assert!(lines(&w.journal(), RECIPE_LINE).is_empty());
}

#[test]
fn no_trial_goes_to_a_game_before_a_known_screen() {
    let mut w = SimWorld::start(
        "agate",
        SimOptions {
            boot: "splash",
            boot_seconds: Some(1),
            ..traced()
        },
    );
    let recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "refused", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(
        why.starts_with("the start (goto hud): session_act was refused by the screen gate: no input before a known screen"),
        "{why}"
    );
    // Pictures only: no play, no trial and no trace step.
    assert!(w.game.played().is_empty());
    assert!(!w.game.cmds().iter().any(|c| c == "play"));
    let journal = w.journal();
    assert!(!journal.iter().any(|e| e.step == RECIPE_STEP_LINE
        && matches!(
            e.tool.as_deref(),
            Some("session_brief" | "trace_rank" | "trace_freeze" | "trace_confirm")
        )));
    assert_eq!(
        lines(&journal, RECIPE_LINE).last().unwrap().status,
        Status::Refused
    );
    assert!(goal(&w, MAP_WISH)["evidence"]
        .as_array()
        .unwrap()
        .is_empty());
}

/// Both wishes of the simulated game can be hunted.
fn two_wishes() -> SimOptions {
    SimOptions {
        shop_wish: true,
        ..traced()
    }
}

const SHOP_WISH: &str = "ui.shop.open";

/// The run's play score, from the files the server and the simulated game really wrote.
/// The server's working folder is the test's here and the run folder in a real run, and
/// the simulated game records outside the session's folder, so both are copied over.
fn play_score(w: &SimWorld) -> sledgehammer_autopilot::score::play::PlayScore {
    let dir = w.run.dir();
    let (local, out) = (
        dir.path().join(".sledgehammer-local"),
        dir.path().join("live/out-1"),
    );
    fs::create_dir_all(&local).unwrap();
    fs::create_dir_all(&out).unwrap();
    for (from, to, end) in [
        (std::path::Path::new(".sledgehammer-local"), &local, ".json"),
        (w.root.as_path(), &out, ".shtrace"),
    ] {
        for e in fs::read_dir(from).unwrap().flatten() {
            let name = e.file_name().into_string().unwrap();
            let trace = w.game.with(|g| g.trace_name());
            if name.contains(&trace) && name.ends_with(end) {
                fs::copy(e.path(), to.join(name)).unwrap();
            }
        }
    }
    sledgehammer_autopilot::score::play::score_run(dir)
        .unwrap()
        .unwrap()
}

#[test]
fn one_session_finds_and_tests_two_goals_without_a_restart_or_a_label_review() {
    let mut w = SimWorld::start("aone", two_wishes());
    let s = w.ok("recipe_starter", &json!({ "kind": "one_session" }));
    assert_eq!(s["left_out"], json!([]), "{s}");
    assert_eq!(
        s["recipe"]["steps"],
        json!([
            { "do": "trials", "wish": SHOP_WISH, "repeats": 5, "goal_id": SHOP_WISH },
            { "do": "rank" },
            { "do": "verify_now" },
            { "do": "trials", "wish": MAP_WISH, "repeats": 5, "goal_id": MAP_WISH },
            { "do": "rank" },
            { "do": "verify_now" }
        ])
    );

    let (error, out) = run(&mut w, &s["recipe"].clone());
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    // One game process and one yes for both goals.
    assert_eq!(w.game.generation(), 1);
    assert_eq!(w.yeses.load(Ordering::SeqCst), 1);
    // The second goal's trials were all sent already, for the first.
    assert!(found(&out, "1")["actions_sent"].as_u64().unwrap() > 0);
    assert_eq!(found(&out, "4")["actions_sent"], 0, "{out}");

    for (step, id, action) in [("3", SHOP_WISH, "shop.open"), ("6", MAP_WISH, "map.open")] {
        let f = found(&out, step);
        assert_eq!(f["proven"], true, "{f}");
        assert_eq!(f["disarmed"], true, "{f}");
        let g = goal(&w, id);
        assert_eq!(g["status"], "observed_live", "{g}");
        assert_eq!(g["candidate"]["rva"], w.exe.action_fn(action));
        assert!(g["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "live_canary"));
    }
    assert!(w.game.with(|g| g.canary_armed.is_empty()));
    let score = play_score(&w);
    assert_eq!(score.goals.proven, [MAP_WISH, SHOP_WISH]);
    assert_eq!(score.goals.tried, score.goals.proven);
    assert_eq!(score.pace.actions, w.game.played().len());
    assert!(score.trials.sent > 0 && score.trials.moves > 0, "{score:?}");
    assert_eq!(
        (score.trials.wasted, score.trials.unchecked),
        (0, 0),
        "{score:?}"
    );
    assert_eq!(score.notes, Vec::<String>::new());

    // Nothing is left to hunt, and the starter says why.
    let why = w.refused("recipe_starter", &json!({ "kind": "one_session" }));
    assert!(why.contains("already observed_live"), "{why}");
}

#[test]
fn a_goal_that_fails_its_test_keeps_no_live_evidence_and_does_not_stop_the_next() {
    let mut w = SimWorld::start("aoneno", two_wishes());
    // Under the counters, opening the map also runs the shop's function: a shared one.
    let shop = w.exe.action_fn("shop.open");
    w.game
        .with(|g| g.canary_extra_runs.push(("map.open".into(), shop)));
    let recipe = w.ok("recipe_starter", &json!({ "kind": "one_session" }))["recipe"].clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "failed", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.contains("1 of 2 goals"), "{why}");
    assert!(why.contains(SHOP_WISH), "{why}");

    assert_eq!(found(&out, "3")["proven"], false, "{out}");
    let g = goal(&w, SHOP_WISH);
    assert_eq!(g["status"], "lead", "{g}");
    assert!(!g["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["kind"] == "live_canary"));
    assert!(read_replications(&w.project())
        .unwrap()
        .iter()
        .any(|r| r.goal_id == SHOP_WISH && r.outcome == ReplicationOutcome::Failed));

    assert_eq!(found(&out, "6")["proven"], true, "{out}");
    assert_eq!(goal(&w, MAP_WISH)["status"], "observed_live");
    assert_eq!(w.game.generation(), 1);
}

#[test]
fn one_session_never_replaces_a_candidate_the_goal_already_has() {
    let mut w = SimWorld::start("aonekeep", traced());
    let other = w.exe.action_fn("shop.open");
    w.ok(
        "propose_candidate",
        &json!({
            "goal_id": MAP_WISH,
            "rva": hex(other),
            "counterevidence": "The map's own dispatcher is a rival; only a live test can separate the two functions.",
            "evidence": [{
                "kind": "ai_proposal",
                "summary": "Guessed from the call graph.",
                "source_ref": format!("fn:0x{other:08X}"),
            }],
        }),
    );
    let recipe = w.ok(
        "recipe_starter",
        &json!({ "kind": "one_session", "goal": MAP_WISH }),
    )["recipe"]
        .clone();
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let why = found(&out, "3")["why"].as_str().unwrap().to_owned();
    assert!(why.contains("nothing was replaced or tested"), "{why}");
    assert_eq!(goal(&w, MAP_WISH)["candidate"]["rva"], other);
    assert!(!w.game.cmds().iter().any(|c| c == "canary_arm"));
}

#[test]
fn one_session_and_held_out_steps_do_not_mix() {
    let mut w = SimWorld::start("aonemix", traced());
    for (steps, says) in [
        (
            json!([
                { "do": "trials", "wish": MAP_WISH },
                { "do": "verify_now" }
            ]),
            "trials and rank come first",
        ),
        (
            json!([
                { "do": "trials", "wish": MAP_WISH },
                { "do": "rank" },
                { "do": "verify_now" },
                { "do": "rank" }
            ]),
            "a trials step comes first",
        ),
        (
            json!([
                { "do": "trials", "wish": MAP_WISH },
                { "do": "rank" },
                { "do": "freeze" },
                { "do": "verify_now" }
            ]),
            "not both",
        ),
        (
            json!([
                { "do": "trials", "wish": MAP_WISH, "goal_id": MAP_WISH },
                { "do": "rank" }
            ]),
            "only in a recipe with verify_now",
        ),
    ] {
        let why = w.refused(
            "run_recipe",
            &json!({ "recipe": {
                "schema": "sledgehammer.live-recipe/1", "goal": MAP_WISH,
                "session": { "screen": "hud" }, "steps": steps,
            } }),
        );
        assert!(why.contains(says), "{why}");
    }
}

/// The hunt's trials and ranking alone.
fn trials_and_rank(w: &mut SimWorld) -> Value {
    let mut recipe = w.ok("recipe_starter", &json!({ "goal": MAP_WISH }))["recipe"].clone();
    recipe["steps"].as_array_mut().unwrap().truncate(2);
    recipe
}

/// The steps of every play sent.
fn plays(w: &SimWorld) -> Vec<Value> {
    let game = w.game.with(|g| g.sent.clone());
    game.iter()
        .filter(|r| r["cmd"] == "play")
        .map(|r| r["script"]["steps"].clone())
        .collect()
}

#[test]
fn known_menus_skip_the_model_and_an_action_ends_when_its_screen_has_settled() {
    // The menu appears 900 ms after the key; the directions wait 2500 ms.
    let opts = SimOptions {
        grids: Some(900),
        ..traced()
    };
    let mut w = SimWorld::start("afast", opts);
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    let trials = found(&out, "1");
    assert_eq!(
        trials["counted"],
        json!({ "idle": 5, "map.open": 5, "shop.open": 5 }),
        "{out}"
    );
    let rank = found(&out, "2");
    assert_eq!(rank["candidate_rva"], hex(w.exe.action_fn("map.open")));

    // The helper reads each of the four screens on its first visit and never again.
    let journal = w.journal();
    let reads: Vec<&str> = lines(&journal, "read_screen")
        .into_iter()
        .filter(|e| e.status == Status::Done)
        .map(|e| e.note.as_deref().unwrap_or_default())
        .collect();
    let known = reads.iter().filter(|n| n.ends_with("known screen")).count();
    assert_eq!(known, reads.len() - 4, "{reads:?}");
    let sent = usize::try_from(trials["actions_sent"].as_u64().unwrap()).unwrap();
    let helpers = lines(&journal, "helper_call")
        .iter()
        .filter(|e| e.status == Status::Done)
        .count();
    assert_eq!(helpers, 2 * (reads.len() - known), "{sent} actions");

    // Every play held only the short floor, and no trial had to be read twice.
    // (The start read the title and then the screen `continue` led to, at full length.)
    assert_eq!(reads.len(), sent + 2, "{reads:?}");
    for steps in plays(&w).into_iter().skip(1) {
        let last = steps.as_array().unwrap().last().unwrap();
        assert_eq!(last["wait_ms"], 600, "{steps}");
    }
    // The settle ended once the new screen was there and at rest: four looks, 200 ms of the
    // simulated clock apart, from about 900 ms on. Waiting out the 2500 ms takes more than
    // eight. An idle trial has nothing to settle and ends at the first look.
    let mut looks: Vec<(bool, usize)> = Vec::new();
    for request in w.game.with(|g| g.sent.clone()) {
        if request["cmd"] == "play" {
            let steps = request["script"]["steps"].as_array().unwrap();
            looks.push((steps.iter().any(|s| s.get("press").is_some()), 0));
        } else if request["cmd"] == "thumbnail" {
            looks.last_mut().unwrap().1 += 1;
        }
    }
    assert_eq!(looks.len(), sent + 1);
    for (input, n) in &looks[1..] {
        assert_eq!(*n, if *input { 4 } else { 1 }, "{looks:?}");
    }
}

#[test]
fn a_screen_slower_than_the_directions_say_still_stops_the_hunt() {
    let opts = SimOptions {
        boot: "hud",
        grids: Some(60_000),
        ..traced()
    };
    let mut w = SimWorld::start("aslow", opts);
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.contains("the screen shows hud"), "{why}");
}

#[test]
fn a_trial_the_recorder_missed_is_sent_again_at_once() {
    let opts = SimOptions {
        // The start's `continue`, a shop visit and its close come first.
        missed_marks: &[3],
        ..traced()
    };
    let mut w = SimWorld::start("amiss", opts);
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    let trials = found(&out, "1");
    assert_eq!(
        trials["counted"],
        json!({ "idle": 5, "map.open": 5, "shop.open": 5 }),
        "{out}"
    );
    assert_eq!(trials["recording_missed"], 1, "{out}");
    assert_eq!(found(&out, "2")["verdict"], "ranked", "{out}");
    // The same action went out again, before the plan's next one.
    let wished: Vec<String> = w
        .game
        .played()
        .into_iter()
        .filter(|a| !a.ends_with(".close") && a != "continue" && a != "back")
        .collect();
    assert_eq!(wished[1], wished[2], "{wished:?}");
    assert_eq!(wished.len(), 16, "{wished:?}");
}

#[test]
fn a_recorder_that_misses_everything_ends_the_hunt() {
    let all: &'static [usize] = Box::leak((0..500).collect::<Vec<usize>>().into_boxed_slice());
    let opts = SimOptions {
        missed_marks: all,
        ..traced()
    };
    let mut w = SimWorld::start("amissall", opts);
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(
        out["why"]
            .as_str()
            .unwrap()
            .contains("counted too few trials"),
        "{out}"
    );
    assert!(w.game.played().len() < 100);
}

#[test]
fn a_hazard_over_a_known_screen_still_ends_the_run() {
    // By then every screen of the hunt has been seen and learned.
    let opts = SimOptions {
        grids: Some(300),
        alert_after_plays: Some(20),
        ..traced()
    };
    let mut w = SimWorld::start("afasthaz", opts);
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    assert!(
        out["why"]
            .as_str()
            .unwrap()
            .contains("error_or_crash_dialog"),
        "{out}"
    );
    assert_eq!(w.game.played().len(), 20, "nothing was sent after it");
    assert!(w.game.with(|g| g.ended));
    assert!(!lines(&w.journal(), "hazard").is_empty());
}

/// Whether a goal got its proof from a live check of the running game.
fn proven_live(w: &SimWorld, id: &str) -> bool {
    goal(w, id)["evidence"].as_array().is_some_and(|e| {
        e.iter()
            .any(|e| e["kind"] == "live_canary" || e["kind"] == "live_watchpoint")
    })
}

#[test]
fn a_hunt_survives_the_keys_a_game_ignores() {
    for seed in 1..=6 {
        let opts = SimOptions {
            ignored_keys: Some((seed, 500)),
            ..two_wishes()
        };
        let mut w = SimWorld::start(&format!("aignored{seed}"), opts);
        let s = w.ok("recipe_starter", &json!({ "kind": "one_session" }));
        let (error, out) = run(&mut w, &s["recipe"].clone());
        assert!(!error, "seed {seed}: {out}");
        for (id, action) in [(SHOP_WISH, "shop.open"), (MAP_WISH, "map.open")] {
            assert!(proven_live(&w, id), "seed {seed}: {id}");
            assert_eq!(
                goal(&w, id)["candidate"]["rva"],
                w.exe.action_fn(action),
                "seed {seed}"
            );
        }
    }
}

#[test]
fn a_key_the_game_never_takes_stops_the_hunt_after_three_presses() {
    let mut w = SimWorld::start("adeaf", traced());
    w.game.with(|g| g.deaf_to = Some("map.open"));
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(
        why.contains("after map.open the screen shows hud, and the directions say map"),
        "{why}"
    );
    let sent = w.game.played().iter().filter(|a| *a == "map.open").count();
    assert_eq!(sent, 3);
}

#[test]
fn a_screen_that_comes_a_few_seconds_late_is_named_and_the_key_is_not_sent_again() {
    let opts = SimOptions {
        boot: "hud",
        grids: Some(8_000),
        ..traced()
    };
    let mut w = SimWorld::start("alate", opts);
    let recipe = trials_and_rank(&mut w);
    let (error, out) = run(&mut w, &recipe);
    assert!(error, "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(
        why.contains("the screen shows hud")
            && why.contains("settle_ms of the directions is too short"),
        "{why}"
    );
    assert_eq!(w.game.played().len(), 1);
}

/// How often the hunts finish when the game ignores a share of the key presses. Prints a
/// table: `cargo test -p sledgehammer-mcp --test integration -- ignored_keys_table
/// --ignored --nocapture`, with `RUNS` for the runs per row.
#[test]
#[ignore = "a measurement, not a check"]
fn ignored_keys_table() {
    let runs: u64 = std::env::var("RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(24);
    for values in [false, true] {
        for share in [0, 100, 200, 500] {
            let next = std::sync::atomic::AtomicU64::new(1);
            let done = std::sync::atomic::AtomicU64::new(0);
            std::thread::scope(|s| {
                for _ in 0..4 {
                    s.spawn(|| loop {
                        let seed = next.fetch_add(1, Ordering::SeqCst);
                        if seed > runs {
                            break;
                        }
                        let base = if values {
                            SimOptions {
                                ammo: true,
                                ..SimOptions::default()
                            }
                        } else {
                            two_wishes()
                        };
                        let opts = SimOptions {
                            ignored_keys: Some((seed, share)),
                            ..base
                        };
                        let mut w = SimWorld::start(&format!("atable{values}{share}-{seed}"), opts);
                        let kind = if values { "values" } else { "one_session" };
                        let s = w.ok("recipe_starter", &json!({ "kind": kind }));
                        run(&mut w, &s["recipe"].clone());
                        let goals = if values {
                            ["player.money", "player.ammo"]
                        } else {
                            [SHOP_WISH, MAP_WISH]
                        };
                        if goals.iter().all(|id| proven_live(&w, id)) {
                            done.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }
            });
            println!(
                "{} hunt, {}% ignored: {} of {runs} finished",
                if values { "value" } else { "action" },
                share / 100,
                done.load(Ordering::SeqCst)
            );
        }
    }
}
