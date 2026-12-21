//! The mutation check (AP-16) through the goals server in an Autopilot run, against the
//! simulated game of `common/sim_game.rs`: a recipe narrows the scan to the money, then
//! `mutate` reads the value at the address and on screen, writes a test value, sees it on
//! screen and restores the original. The tests leave the game in every kind of trouble
//! after the write and look at the money afterwards: it is back every time, except when
//! the game itself refuses the restore, and then the run stops and says so.

use crate::common;
use std::fs;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{Entry, Status};
use sledgehammer_autopilot::recipe::{MUTATION_CHECK_LINE, RESTORE_FAILED_LINE};
use sledgehammer_discover::approvals::{
    read_replications, ReplicationOutcome, ReplicationStrategy,
};

use common::sim_game::{SimOptions, SimWorld, Trouble, MONEY, SPEND, START_MONEY};

/// The money when the check starts: the narrowing spent twice.
const BEFORE: i32 = START_MONEY - 2 * SPEND;
/// What the check writes by default: seven more.
const TEST: i32 = BEFORE + 7;

/// A recipe that narrows the scan to the money (two spends) and then runs `mutate`.
fn recipe(mutate: &Value) -> Value {
    json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MONEY,
        "session": { "screen": "shop" },
        "steps": [
            { "do": "read_screen", "value": MONEY, "as": "v0" },
            { "do": "memscan", "filter": "exact", "value": "$v0", "type": "i32" },
            { "do": "narrow", "until_at_most": 1, "max_rounds": 6, "each_round": [
                { "do": "action", "id": "spend" },
                { "do": "read_screen", "value": MONEY, "as": "v1" },
                { "do": "memscan", "filter": "decreased_by", "value": SPEND }
            ]},
            mutate
        ]
    })
}

/// A `run_recipe` call: whether it was an error, and its answer.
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

fn lines<'a>(journal: &'a [Entry], step: &str) -> Vec<&'a Entry> {
    journal.iter().filter(|e| e.step == step).collect()
}

/// The `write` requests the game took, as the values written.
fn writes(w: &SimWorld) -> Vec<f64> {
    w.game.with(|g| {
        g.sent
            .iter()
            .filter(|r| r["cmd"] == "write")
            .map(|r| r["value"].as_f64().unwrap())
            .collect()
    })
}

/// The index of the last request of `cmd`, and of the first `end`.
fn position(w: &SimWorld, cmd: &str) -> Option<usize> {
    w.game.cmds().iter().rposition(|c| c == cmd)
}

/// The mutation check's own line of the journal, by how it ended.
fn check_line(journal: &[Entry]) -> &Entry {
    let all = lines(journal, MUTATION_CHECK_LINE);
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].status, Status::Started);
    all[1]
}

/// No value of the check and no address of the game anywhere in the journal's words.
fn assert_journal_is_clean(w: &SimWorld) {
    let raw = fs::read_to_string(w.run.journal().path()).unwrap();
    let addr = w.game.money_addr();
    assert!(
        !raw.contains(&format!("{addr:x}")),
        "an address in the journal"
    );
    for e in w.journal() {
        let note = e.note.as_deref().unwrap_or_default();
        let words: Vec<&str> = note.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        for n in [BEFORE, TEST, START_MONEY] {
            assert!(
                !words.contains(&n.to_string().as_str()),
                "a value in {note}"
            );
        }
    }
}

#[test]
fn a_passing_check_writes_a_test_value_sees_it_and_restores_the_original() {
    let mut w = SimWorld::start("pass", SimOptions::default());
    let addr = w.game.with(|g| g.money_addr());
    let (error, out) = run(&mut w, &recipe(&json!({ "do": "mutate" })));
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    // The money is back; the game was written the test value, then the original.
    assert_eq!(w.game.money(), BEFORE);
    assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
    let found = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["do"] == "mutate")
        .map(|s| s["found"].clone())
        .unwrap();
    assert_eq!(found["passed"], true, "{out}");
    assert_eq!(found["restored"], true);
    assert!(found["attested_by"]
        .as_str()
        .unwrap()
        .starts_with("tool:mcp-live-mutation@"));
    // What the model is told holds no number and no address.
    let text = out.to_string();
    assert!(!text.contains(&format!("{addr:x}")), "{text}");

    // The result file keeps the address and the values.
    let file: Value = serde_json::from_slice(
        &fs::read(w.run_dir().join("recipes").join("player.money-1.json")).unwrap(),
    )
    .unwrap();
    let m = &file["addresses"][0]["mutation"];
    assert_eq!(m["addr"], format!("{addr:#x}"), "{file}");
    assert_eq!(m["type"], "i32");
    assert_eq!(m["original"], f64::from(BEFORE));
    assert_eq!(m["screen_before"], f64::from(BEFORE));
    assert_eq!(m["test"], f64::from(TEST));
    assert_eq!(m["restored"], true);
    assert_eq!(m["outcome"], "passed");

    // The tool records its outcome. The journal alone cannot prove the goal's meaning.
    let reps = read_replications(&w.project()).unwrap();
    let rep = reps
        .iter()
        .find(|r| r.strategy == ReplicationStrategy::LiveMutation)
        .expect("the mutation check's replication");
    assert_eq!(rep.goal_id, MONEY);
    assert_eq!(rep.outcome, ReplicationOutcome::Confirmed);
    assert!(rep
        .attested_by
        .as_ref()
        .unwrap()
        .to_string()
        .starts_with("tool:mcp-live-mutation@"));
    assert!(!rep.summary.contains(&format!("{addr:x}")));
    let judged = w.ok("judge_goal", &json!({ "goal_id": MONEY }));
    let road = judged["judgements"][0]["roads"]
        .as_array()
        .unwrap_or_else(|| panic!("{judged}"))
        .iter()
        .find(|r| r["road"] == "replication:live_mutation")
        .unwrap_or_else(|| panic!("no live_mutation road: {judged}"));
    assert_eq!(road["class"], "asserted", "{judged}");
    assert_eq!(judged["judgements"][0]["semantic_road_checked"], false);
    assert!(road["attested_by"]
        .as_str()
        .unwrap()
        .starts_with("tool:mcp-live-mutation@"));

    // The journal: started and done with an outcome word.
    let journal = w.journal();
    let done = check_line(&journal);
    assert_eq!(done.status, Status::Done);
    assert_eq!(done.note.as_deref(), Some("passed"));
    assert_eq!(done.stage, "live");
    assert!(lines(&journal, RESTORE_FAILED_LINE).is_empty());
    assert_journal_is_clean(&w);
}

#[test]
fn a_named_test_value_and_a_named_address_the_scan_holds_are_used() {
    let mut w = SimWorld::start("named", SimOptions::default());
    let addr = w.game.with(|g| g.money_addr());
    let step = json!({ "do": "mutate", "addr": format!("{addr:#x}"), "test": 99, "type": "i32" });
    let (error, out) = run(&mut w, &recipe(&step));
    assert!(!error, "{out}");
    assert_eq!(writes(&w), [99.0, f64::from(BEFORE)]);
    assert_eq!(w.game.money(), BEFORE);
}

#[test]
fn an_address_the_session_did_not_find_is_refused_before_any_write() {
    let mut w = SimWorld::start("foreign", SimOptions::default());
    // A decoy: it held the number once, but the narrowing dropped it.
    let decoy = w.game.with(|g| g.known_addrs()[2]);
    let step = json!({ "do": "mutate", "addr": format!("{decoy:#x}") });
    let (error, out) = run(&mut w, &recipe(&step));
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "refused", "{out}");
    assert!(out["why"]
        .as_str()
        .unwrap()
        .contains("not an address this game process's scan or watch found"));
    assert!(position(&w, "write").is_none(), "{:?}", w.game.cmds());
    assert!(position(&w, "read").is_none(), "{:?}", w.game.cmds());
    assert_eq!(w.game.money(), BEFORE);
    let journal = w.journal();
    assert_eq!(check_line(&journal).status, Status::Refused);
    assert!(read_replications(&w.project())
        .unwrap()
        .iter()
        .all(|r| r.strategy != ReplicationStrategy::LiveMutation));
}

#[test]
fn a_scan_that_holds_more_than_one_address_is_not_guessed_at() {
    let mut w = SimWorld::start("many", SimOptions::default());
    let mut r = recipe(&json!({ "do": "mutate" }));
    r["steps"][2]["until_at_most"] = json!(7);
    let (error, out) = run(&mut w, &r);
    assert!(error, "{out}");
    assert!(
        out["why"].as_str().unwrap().contains("needs exactly one"),
        "{out}"
    );
    assert!(position(&w, "write").is_none());
}

/// Runs the check with `trouble` waiting for the first write, and answers what came back
/// and the journal's end line of the check.
fn troubled(tag: &str, opts: SimOptions, trouble: Trouble) -> (SimWorld, Value) {
    let mut w = SimWorld::start(tag, opts);
    w.game.with(|g| g.trouble = trouble);
    let (error, out) = run(&mut w, &recipe(&json!({ "do": "mutate" })));
    assert!(error, "{out}");
    (w, out)
}

#[test]
fn the_value_is_restored_when_the_screen_never_shows_the_test_value() {
    let (w, out) = troubled("deaf", SimOptions::default(), Trouble::DeafScreen);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert!(
        out["why"].as_str().unwrap().contains("did not show"),
        "{out}"
    );
    assert!(out["why"].as_str().unwrap().contains("restored"));
    assert_eq!(w.game.money(), BEFORE);
    assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
    let journal = w.journal();
    let end = check_line(&journal);
    assert_eq!(
        (end.status, end.note.as_deref()),
        (Status::Failed, Some("never_showed"))
    );
    // No evidence from a check that did not pass, and the session stays up.
    assert!(read_replications(&w.project())
        .unwrap()
        .iter()
        .all(|r| r.strategy != ReplicationStrategy::LiveMutation));
    assert!(!w.game.with(|g| g.ended));
    assert_journal_is_clean(&w);
}

#[test]
fn the_value_is_restored_before_the_session_ends_on_a_hazard() {
    let (mut w, out) = troubled("hazard", SimOptions::default(), Trouble::Hazard);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert!(out["why"].as_str().unwrap().contains("hazard"), "{out}");
    assert_eq!(w.game.money(), BEFORE);
    // The restore reached the game before the session's end did.
    let restore = position(&w, "write").unwrap();
    let end = position(&w, "guarded_end").expect("the session ended");
    assert!(restore < end, "{:?}", w.game.cmds());
    assert_eq!(w.game.with(|g| g.writes), 2);
    // The hazard path: a hazard line (the run stops), the session record's end reason.
    let journal = w.journal();
    assert!(journal.iter().any(|e| e.step == "hazard"
        && e.note
            .as_deref()
            .is_some_and(|n| n.contains("error_or_crash_dialog"))));
    assert_eq!(check_line(&journal).note.as_deref(), Some("hazard"));
    let records = sledgehammer_autopilot::live_session::read_records(w.run.dir()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("hazard"));
    let why = w.refused("live_status", &json!({}));
    assert!(why.contains("hazard") || why.contains("stopped"), "{why}");
}

#[test]
fn the_value_is_restored_before_the_session_ends_when_the_input_guard_latches() {
    let opts = SimOptions {
        input_pause: true,
        ..SimOptions::default()
    };
    let (w, out) = troubled("guard", opts, Trouble::Guard);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert!(
        out["why"].as_str().unwrap().contains("input guard"),
        "{out}"
    );
    assert_eq!(w.game.money(), BEFORE);
    let restore = position(&w, "write").unwrap();
    let end = position(&w, "guarded_end").expect("the session ended");
    assert!(restore < end, "{:?}", w.game.cmds());
    // The guard's own path: a foreign_input line, the run paused.
    let journal = w.journal();
    assert!(journal.iter().any(|e| e.step == "foreign_input"));
    assert!(w.run_dir().join("pause").exists());
    assert_eq!(check_line(&journal).note.as_deref(), Some("input_guard"));
    let records = sledgehammer_autopilot::live_session::read_records(w.run.dir()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("foreign_input"));
}

#[test]
fn the_value_is_restored_when_the_run_is_stopped_in_the_middle_of_the_check() {
    let mut w = SimWorld::start("stop", SimOptions::default());
    let flag = w.run_dir().join("stop");
    w.game.with(|g| g.trouble = Trouble::StopFlag(flag));
    let (error, out) = run(&mut w, &recipe(&json!({ "do": "mutate" })));
    assert!(error, "{out}");
    assert_eq!(out["outcome"], "refused", "{out}");
    assert!(out["why"].as_str().unwrap().contains("stopped"), "{out}");
    assert_eq!(w.game.money(), BEFORE);
    assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
    assert!(w.game.with(|g| g.ended));
    assert!(position(&w, "write").unwrap() < position(&w, "guarded_end").unwrap());
    let journal = w.journal();
    let end = check_line(&journal);
    assert_eq!(
        (end.status, end.note.as_deref()),
        (Status::Refused, Some("refused"))
    );
    assert!(lines(&journal, RESTORE_FAILED_LINE).is_empty());
}

#[test]
fn the_value_is_restored_when_a_read_of_the_screen_fails() {
    let (w, out) = troubled("shot", SimOptions::default(), Trouble::ScreenshotFails);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert!(out["why"].as_str().unwrap().contains("restored"), "{out}");
    assert_eq!(w.game.money(), BEFORE);
    assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
    let journal = w.journal();
    assert_eq!(check_line(&journal).status, Status::Failed);
}

#[test]
fn a_restore_the_game_refuses_stops_the_run_and_says_the_value_may_be_left_changed() {
    let (mut w, out) = troubled("refuse", SimOptions::default(), Trouble::WritesRefused);
    assert_eq!(out["outcome"], "failed", "{out}");
    let why = out["why"].as_str().unwrap();
    assert!(why.contains("may be left in the game"), "{why}");
    assert!(why.contains("saves restore --backup"), "{why}");
    // The money still holds the test value: nothing could put it back.
    assert_eq!(w.game.money(), TEST);

    assert!(w.run.dir().flags().stop);
    fs::remove_file(w.run_dir().join("stop")).unwrap();
    let journal = w.journal();
    let failed = lines(&journal, RESTORE_FAILED_LINE);
    assert_eq!(failed.len(), 1);
    assert_eq!(
        (failed[0].stage.as_str(), failed[0].status),
        ("live", Status::Failed)
    );
    assert_eq!(check_line(&journal).note.as_deref(), Some("restore_failed"));
    // The run stops on a hazard line, and the session is over.
    assert!(journal
        .iter()
        .any(|e| e.step == "hazard" && e.note.as_deref().is_some_and(|n| n.contains("restore"))));
    assert!(position(&w, "guarded_end").is_some());
    let records = sledgehammer_autopilot::live_session::read_records(w.run.dir()).unwrap();
    assert_eq!(records[0].end_reason.as_deref(), Some("restore_failed"));
    let why = w.refused("live_status", &json!({}));
    assert!(why.contains("stopped"), "{why}");
    assert!(read_replications(&w.project())
        .unwrap()
        .iter()
        .all(|r| r.strategy != ReplicationStrategy::LiveMutation));
    // The result file keeps what was written and that the restore failed.
    let file: Value = serde_json::from_slice(
        &fs::read(w.run_dir().join("recipes").join("player.money-1.json")).unwrap(),
    )
    .unwrap();
    let m = &file["addresses"][0]["mutation"];
    assert_eq!(
        (m["restored"].clone(), m["outcome"].clone()),
        (json!(false), json!("restore_failed"))
    );
    assert_journal_is_clean(&w);
}

#[test]
fn a_game_that_is_gone_after_the_write_is_a_failed_restore() {
    let (w, out) = troubled("gone", SimOptions::default(), Trouble::GameGone);
    assert_eq!(out["outcome"], "failed", "{out}");
    assert!(
        out["why"]
            .as_str()
            .unwrap()
            .contains("may be left in the game"),
        "{out}"
    );
    let journal = w.journal();
    assert_eq!(lines(&journal, RESTORE_FAILED_LINE).len(), 1);
    assert_eq!(check_line(&journal).note.as_deref(), Some("restore_failed"));
}

#[test]
fn a_read_that_fails_after_the_write_cannot_confirm_the_restore() {
    let (w, out) = troubled("readfail", SimOptions::default(), Trouble::ReadFails);
    assert_eq!(out["outcome"], "failed", "{out}");
    // The value was written back, but nothing could read it: not confirmed, so the run stops.
    assert_eq!(w.game.money(), BEFORE);
    let journal = w.journal();
    assert_eq!(lines(&journal, RESTORE_FAILED_LINE).len(), 1);
}

#[test]
fn a_step_that_needs_no_scan_names_an_address_and_reads_the_screen_first() {
    let mut w = SimWorld::start("format", SimOptions::default());
    let bad = |step: Value, steps: Vec<Value>| {
        let mut r = recipe(&step);
        r["steps"] = json!(steps);
        r
    };
    // No scan and no address.
    let r = bad(
        json!({ "do": "mutate" }),
        vec![
            json!({ "do": "read_screen", "value": MONEY, "as": "v0" }),
            json!({ "do": "mutate" }),
        ],
    );
    let t = w.refused("run_recipe", &json!({ "recipe": r }));
    assert!(t.contains("no scan to take the address from"), "{t}");
    // No read of the screen.
    let r = bad(
        json!({ "do": "mutate", "addr": "0x1000" }),
        vec![json!({ "do": "mutate", "addr": "0x1000" })],
    );
    let t = w.refused("run_recipe", &json!({ "recipe": r }));
    assert!(t.contains("a read_screen step comes first"), "{t}");
    // Not an address, and a field that is none of the step's.
    for step in [
        json!({ "do": "mutate", "addr": "1000" }),
        json!({ "do": "mutate", "value": 5 }),
    ] {
        let t = w.refused("run_recipe", &json!({ "recipe": recipe(&step) }));
        assert!(
            t.contains("addr must be a hex address") || t.contains("unknown field"),
            "{t}"
        );
    }
    assert!(position(&w, "write").is_none());
}

#[test]
fn missing_guard_during_a_trial_never_confirms_and_restores_before_cleanup() {
    let opts = SimOptions {
        input_pause: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("guard-missing", opts);
    let game = w.game.clone();
    w.server.set_live_link(Box::new(move |req| {
        let mut reply = game.answer(req)?;
        if req["cmd"] == "status" && game.with(|g| g.writes == 1) {
            reply["session"]["input_guard"] = Value::Null;
        }
        Ok(reply)
    }));
    let (error, out) = run(&mut w, &recipe(&json!({"do":"mutate"})));
    assert!(error, "{out}");
    assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
    assert!(w.run.dir().flags().pause);
    assert!(w.game.with(|g| g.ended));
    assert!(read_replications(&w.project()).unwrap().is_empty());
}

#[test]
fn an_inexact_original_refuses_the_trial_before_any_write() {
    let mut w = SimWorld::start("inexact", SimOptions::default());
    let game = w.game.clone();
    w.server.set_live_link(Box::new(move |req| {
        if req["cmd"] == "read" {
            return Ok(json!({"ok":true,"value":9_007_199_254_740_993_i64}));
        }
        game.answer(req)
    }));
    let (error, out) = run(&mut w, &recipe(&json!({"do":"mutate","type":"i64"})));
    assert!(error, "{out}");
    assert!(
        out["why"].as_str().unwrap().contains("restored exactly"),
        "{out}"
    );
    assert!(writes(&w).is_empty());
}

#[test]
fn a_guard_trip_at_screen_admission_defers_end_until_rollback() {
    let opts = SimOptions {
        input_pause: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("guard-race", opts);
    let game = w.game.clone();
    let mut checks = 0;
    w.server.set_live_link(Box::new(move |req| {
        if req["cmd"] == "status" && game.with(|g| g.writes == 1) {
            checks += 1;
            if checks == 2 {
                game.with(|g| g.guard = Some(json!({"on":true,"latched":true,"kind":"keyboard"})));
            }
        }
        game.answer(req)
    }));
    let (error, out) = run(&mut w, &recipe(&json!({"do":"mutate"})));
    assert!(error, "{out}");
    assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
    assert!(w.run.dir().flags().pause);
    assert_eq!(w.game.with(|g| g.ended_with.clone()), [(1, BEFORE)]);
}

#[test]
fn owner_stop_on_a_clean_guard_restores_and_ends_without_a_foreign_input_pause() {
    for at_capture in [false, true] {
        let opts = SimOptions {
            input_pause: true,
            ..SimOptions::default()
        };
        let mut w = SimWorld::start(
            if at_capture {
                "stop-capture"
            } else {
                "stop-admission"
            },
            opts,
        );
        let game = w.game.clone();
        let flag = w.run_dir().join("stop");
        let mut checks = 0;
        w.server.set_live_link(Box::new(move |req| {
            let reply = game.answer(req)?;
            if game.with(|g| g.writes == 1) {
                if req["cmd"] == "status" {
                    checks += 1;
                }
                if (at_capture && req["cmd"] == "screenshot") || (!at_capture && checks == 2) {
                    fs::write(&flag, "synthetic stop").unwrap();
                }
            }
            Ok(reply)
        }));
        let (error, out) = run(&mut w, &recipe(&json!({"do":"mutate"})));
        assert!(error, "{out}");
        assert_eq!(out["outcome"], "refused", "{out}");
        assert_eq!(writes(&w), [f64::from(TEST), f64::from(BEFORE)]);
        assert!(w.run.dir().flags().stop);
        assert!(!w.run.dir().flags().pause);
        assert_eq!(w.game.with(|g| g.ended_with.clone()), [(1, BEFORE)]);
        let journal = w.journal();
        assert!(lines(&journal, "foreign_input").is_empty());
        assert_eq!(check_line(&journal).status, Status::Refused);
        assert!(read_replications(&w.project()).unwrap().is_empty());
        let cmds = w.game.cmds();
        let first = cmds.iter().position(|c| c == "write").unwrap();
        assert_eq!(
            cmds[first..]
                .iter()
                .filter(|c| c.as_str() == "screenshot")
                .count(),
            usize::from(at_capture)
        );
    }
}
