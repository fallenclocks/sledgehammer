//! The play score on generated run folders: a hunt whose recorder missed a trial, whose
//! owner touched the controls and whose game crashed long before anyone noticed. Every
//! file is written here in the shape the harness, the MCP server and the recorder write;
//! nothing comes from a real game.

use crate::common;
use std::fs;
use std::path::PathBuf;

use common::World;
use serde_json::{json, Value};
use sledgehammer_autopilot::cli;
use sledgehammer_autopilot::journal::{Journal, NewEntry, Status};
use sledgehammer_autopilot::policy::{run_policy, write_run_policy};
use sledgehammer_autopilot::report;
use sledgehammer_autopilot::rundir::{RunDir, RunState, RunStatus, STATE_SCHEMA};
use sledgehammer_autopilot::score::play::{self, PlayScore, PLAY_SCORE_FILE};
use sledgehammer_discover::project::{self, IndexOptions};
use sledgehammer_trace::format::TraceWriter;

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CREATED: u64 = 1_000_000;
const LINK_UP: u64 = 1_010_000;
/// Where the recording ends, on its own clock.
const TRACE_END: u64 = 120_000;

/// The trials of the session, `t_ms` 10 s apart: action, what became of it.
const SENT: [(&str, &str); 9] = [
    ("map.open", "counted"),
    ("map.close", "counted"),
    ("idle", "gap"),
    ("map.open", "voided"),
    ("map.close", "counted"),
    ("map.open", "elsewhere"),
    ("idle", "missed"),
    ("map.open", "loading"),
    // Sent under the canary's counters, which do not read the recording.
    ("map.open", "gap"),
];

fn at(i: usize) -> u64 {
    10_000 * (i as u64 + 1)
}

fn new_run(w: &World, id: &str) -> RunDir {
    if !w.project.join("project.json").exists() {
        let options = IndexOptions {
            exe: Some(w.exe.clone()),
            exe_only: true,
            ..IndexOptions::default()
        };
        project::index(&w.game, &w.project, &options).unwrap();
    }
    let dir = RunDir::create(&w.project, Some(id)).unwrap();
    fs::copy(&w.mission_path, dir.mission_path()).unwrap();
    write_run_policy(&dir, &run_policy(&w.mission()).unwrap()).unwrap();
    dir.write_state(&RunState {
        schema: STATE_SCHEMA.to_owned(),
        run_id: id.to_owned(),
        status: RunStatus::Finished,
        stage: "S4".to_owned(),
        reason: None,
        created_ms: CREATED,
        updated_ms: CREATED + 900_000,
        finished_ms: Some(CREATED + 900_000),
    })
    .unwrap();
    let journal = Journal::new(dir.journal_path());
    journal
        .append(NewEntry::new("run", "start", Status::Done))
        .unwrap();
    dir
}

fn write(dir: &RunDir, rel: &str, value: &Value) {
    let path = dir.path().join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value.to_string()).unwrap();
}

fn session(dir: &RunDir) {
    write(
        dir,
        "live/session-1.json",
        &json!({
            "schema": "sledgehammer.autopilot-live-session/1", "n": 1, "kind": "trace",
            "consent": { "basis": "ask", "request_id": "c1", "answer": "yes", "by": "person:owner" },
            "preflight": [], "backup": { "id": null, "why": "off" },
            "launcher": { "kind": "program", "command": ["x"] },
            "selftest_out": "live/out-1", "launch_conditions": [],
            "started_ms": LINK_UP - 5_000, "link_up_ms": LINK_UP,
            // Nobody noticed the crash for ten minutes.
            "ended_ms": LINK_UP + 720_000, "end_reason": "crash", "crashed": true
        }),
    );
}

/// 100 ms windows to [`TRACE_END`], a marker 1.5 s into each trial, one window missing
/// after the marker of a `gap` trial and a loading screen over a `loading` one.
fn recording(dir: &RunDir) {
    let mut t = TraceWriter::new(Vec::new(), 100, SHA).unwrap();
    let missing: Vec<u64> = SENT
        .iter()
        .enumerate()
        .filter(|(_, (_, what))| *what == "gap")
        .map(|(i, _)| at(i) + 1_700)
        .collect();
    for ms in (0..TRACE_END).step_by(100) {
        for (i, (action, what)) in SENT.iter().enumerate() {
            if ms == at(i) + 1_500 {
                t.event(ms, "script", action).unwrap();
            }
            if *what == "loading" && ms == at(i) + 1_400 {
                t.event(ms, "load", "begin").unwrap();
            }
            if *what == "loading" && ms == at(i) + 3_000 {
                t.event(ms, "load", "end").unwrap();
            }
        }
        if !missing.contains(&ms) {
            t.window(ms, 1, &mut [(0x1000, 1)]).unwrap();
        }
    }
    let path = dir.path().join("live/out-1/record/t.shtrace");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, t.finish().unwrap()).unwrap();
}

fn trials() -> Vec<Value> {
    SENT.iter()
        .enumerate()
        .map(|(i, (action, what))| {
            let lost = matches!(*what, "voided" | "elsewhere" | "missed");
            let mut t = json!({
                "n": i, "action": action, "from": "world", "expected": "map",
                "t_ms": at(i), "completed": true, "paused_ms": 0, "refused_clicks": 0,
                "picture": null, "saw": "map", "counted": !lost,
                "verdict": if *what == "elsewhere" { "elsewhere" } else { "as_expected" },
                "a_later_field": 1
            });
            if *what == "voided" {
                t["voided"] = json!(true);
            }
            if *what == "missed" {
                t["missed"] = json!("the recorder missed part of the time around it");
            }
            t
        })
        .collect()
}

/// The hunt's files and journal lines. `canary`: the last action ran under the canary.
fn hunt(dir: &RunDir, canary: bool) {
    session(dir);
    recording(dir);
    write(
        dir,
        ".sledgehammer-local/ai-session-game-t-0.json",
        &json!({
            "schema": "sledgehammer.ai-session/1", "directions": "game", "version": 1,
            "directions_sha256": SHA, "exe": "Game.exe", "exe_sha256": SHA,
            "trace": "t.shtrace", "lead_ms": 1500, "seed": 0, "wishes": ["ui.map.open"],
            "ended": true, "trials": trials()
        }),
    );
    write(
        dir,
        "recipes/ui.map.open-1.json",
        &json!({
            "schema": "sledgehammer.live-recipe-result/1", "goal": "ui.map.open",
            "outcome": "failed", "why": null, "started_ms": LINK_UP, "ended_ms": LINK_UP + 90_000,
            "recipe": { "goal": "ui.map.open", "steps": [
                { "do": "trials", "goal_id": "ui.map.open", "wish": "ui.map.open" },
                { "do": "trials", "goal_id": "ui.journal.open", "wish": "ui.journal.open" }
            ] },
            "steps": [{ "do": "trials", "step": "1", "pass": 1, "found": {
                "action": "map.open", "negative": "idle", "competing": ["hub.open"]
            } }],
            "addresses": [], "promoted": null, "confirmations": []
        }),
    );
    let journal = Journal::new(dir.journal_path());
    let line = |step: &str, tool: &str, status, ms: Option<u64>| {
        let mut e = NewEntry::new("live", step, status)
            .tool(tool)
            .goal(Some("ui.map.open"));
        e.ms = ms;
        journal.append(e).unwrap();
    };
    line("recipe", "run_recipe", Status::Started, None);
    line("recipe_step", "session_brief", Status::Started, None);
    line("recipe_step", "session_brief", Status::Done, Some(1));
    for i in 0..SENT.len() {
        if canary && i == SENT.len() - 1 {
            line("recipe_step", "trace_rank", Status::Started, None);
            line("canary_check", "run_recipe", Status::Started, None);
        }
        line("recipe_step", "session_act", Status::Started, None);
        line("recipe_step", "session_act", Status::Done, Some(4_000));
        line("helper_call", "read_screen", Status::Started, None);
        line(
            "recipe_step",
            "read_screen",
            Status::Done,
            Some(5_000 + i as u64),
        );
    }
    line("recipe", "run_recipe", Status::Failed, None);
}

/// One replication line as the project keeps it.
fn attempt(w: &World, goal: &str, at: u64, strategy: &str, outcome: &str, by: &str) {
    let path = w.project.join("approvals/replications.jsonl");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut text = fs::read_to_string(&path).unwrap_or_default();
    let line = json!({
        "schema": "sledgehammer.replication-attempt/1", "id": format!("rep-{at}-1"),
        "created_ms": at, "goal_id": goal, "build": SHA, "strategy": strategy,
        "hypothesis": "h", "command": "c", "outcome": outcome, "summary": "s",
        "recorded_by": by, "attested_by": by
    });
    text.push_str(&format!("{line}\n"));
    fs::write(path, text).unwrap();
}

fn scored(dir: &RunDir) -> PlayScore {
    play::score_run(dir).unwrap().unwrap()
}

#[test]
fn a_hunt_is_scored_by_what_its_trials_were_worth() {
    let w = World::new("Game.exe");
    let dir = new_run(&w, "r1");
    hunt(&dir, true);
    let s = scored(&dir);

    assert_eq!(s.pace.actions, 9);
    assert_eq!(s.trials.moves, 2, "closing the map compares nothing");
    assert_eq!(s.trials.sent, 7);
    let by: Vec<(&str, usize)> = s
        .trials
        .wasted_by
        .iter()
        .map(|(k, n)| (k.as_str(), *n))
        .collect();
    assert_eq!(
        by,
        [
            ("interrupted", 1),
            // One the session caught, and one it counted although a window is missing.
            // The canary's trial misses a window too and is not wasted.
            ("recording_missed", 2),
            ("owner_input", 1),
            ("wrong_screen", 1),
        ]
        .into_iter()
        .collect::<std::collections::BTreeMap<_, _>>()
        .into_iter()
        .collect::<Vec<_>>()
    );
    assert_eq!(s.trials.wasted, 5);
    assert_eq!(s.trials.unchecked, 0);
    assert_eq!(s.pace.median_ms, Some(10_000));
    assert_eq!(s.pace.mean_ms, Some(10_000));
    assert_eq!(s.pace.act_median_ms, Some(4_000));
    assert_eq!(s.pace.read_median_ms, Some(5_004));
    assert_eq!(s.pace.screen_calls, 9);
    assert_eq!(s.goals.tried, ["ui.journal.open", "ui.map.open"]);
    assert_eq!(s.recipe_ms, 90_000);
    assert_eq!(s.notes, Vec::<String>::new());
}

#[test]
fn without_a_canary_the_same_missing_window_wastes_the_trial() {
    let w = World::new("Game.exe");
    let dir = new_run(&w, "r1");
    hunt(&dir, false);
    let s = scored(&dir);
    assert_eq!(s.trials.wasted_by["recording_missed"], 3);
    assert_eq!(s.trials.wasted, 6);
}

#[test]
fn a_crash_ends_the_game_time_where_the_recording_ends() {
    let w = World::new("Game.exe");
    let dir = new_run(&w, "r1");
    hunt(&dir, true);
    assert_eq!(scored(&dir).game_ms, TRACE_END);

    // Without the recording the session's own end is all there is, and the score says so.
    fs::remove_dir_all(dir.path().join("live/out-1")).unwrap();
    let s = scored(&dir);
    assert_eq!(s.game_ms, 720_000);
    assert_eq!(s.trials.unchecked, 3, "{:?}", s.trials);
    assert_eq!(s.notes.len(), 2, "{:?}", s.notes);
}

#[test]
fn only_the_last_live_check_a_tool_ran_in_this_run_proves_a_goal() {
    let w = World::new("Game.exe");
    let dir = new_run(&w, "r1");
    hunt(&dir, true);
    let (tool, agent) = ("tool:mcp.live_recipe.canary@1.0.0", "agent:claude");
    let t = CREATED + 60_000;
    attempt(&w, "a.proven", t, "live_canary", "confirmed", tool);
    attempt(&w, "a.proven", t + 1, "live_mutation", "confirmed", tool);
    attempt(&w, "b.overturned", t, "live_canary", "confirmed", tool);
    attempt(&w, "b.overturned", t + 1, "live_canary", "failed", tool);
    attempt(&w, "c.claimed", t, "live_canary", "confirmed", agent);
    attempt(&w, "d.offline", t, "rival_elimination", "confirmed", tool);
    attempt(
        &w,
        "e.before",
        CREATED - 1,
        "live_canary",
        "confirmed",
        tool,
    );
    attempt(
        &w,
        "f.after",
        CREATED + 900_001,
        "live_canary",
        "confirmed",
        tool,
    );
    let s = scored(&dir);
    assert_eq!(s.goals.proven, ["a.proven"]);
    // One goal in two minutes.
    assert!((s.proven_per_game_minute.unwrap() - 0.5).abs() < 1e-9);
}

#[test]
fn a_run_that_never_reached_the_game_has_no_play_score() {
    let w = World::new("Game.exe");
    let dir = new_run(&w, "r1");
    assert_eq!(play::save(&dir).unwrap(), None);
    assert!(!dir.path().join(PLAY_SCORE_FILE).exists());
    let args = |v: &[&str]| -> Vec<String> { v.iter().map(|s| (*s).to_owned()).collect() };
    let mission = w.mission_path.to_str().unwrap();
    let e = cli::run(&args(&["score", "--mission", mission])).unwrap_err();
    assert!(e.contains("no play to score"), "{e}");
    assert!(report::build(&dir, &[]).unwrap().play.is_none());
}

#[test]
fn runs_compare_as_folders_or_saved_scores_and_the_report_shows_the_score() {
    let w = World::new("Game.exe");
    let one = new_run(&w, "r1");
    hunt(&one, true);
    let two = new_run(&w, "r2");
    hunt(&two, false);
    let saved = play::save(&one).unwrap().unwrap();
    let file = one.path().join(PLAY_SCORE_FILE);
    assert_eq!(play::load(&file).unwrap(), saved);
    assert_eq!(play::load(one.path()).unwrap(), saved);
    assert!(play::is_play(&file).unwrap() && play::is_play(two.path()).unwrap());
    assert!(play::is_play(&w.root.join("gone.json")).is_err());

    let table = play::compare(&[saved, scored(&two)]);
    assert!(table.contains("| | r1 | r2 |"), "{table}");
    assert!(
        table.contains("| Wasted trials | 5 of 7 (71%) | 6 of 7 (85%) |"),
        "{table}"
    );
    assert!(
        table.contains("| Time per action, median | 10.0 s | 10.0 s |"),
        "{table}"
    );
    assert!(!table.contains("did not try the same goals"), "{table}");

    let path = |p: PathBuf| p.to_str().unwrap().to_owned();
    let args = |a: String, b: String| {
        [
            "score".to_owned(),
            "--compare".into(),
            a,
            "--compare".into(),
            b,
        ]
        .to_vec()
    };
    let (a, b) = (path(file), path(two.path().to_path_buf()));
    assert_eq!(cli::run(&args(a.clone(), b)).unwrap(), 0);
    // A score against an answer key is another kind of score.
    let other = path(w.root.join("other.json"));
    fs::write(&other, r#"{"schema":"sledgehammer.autopilot-score/1"}"#).unwrap();
    let e = cli::run(&args(a, other)).unwrap_err();
    assert!(e.contains("cannot mix"), "{e}");

    let r = report::build(&one, &[]).unwrap();
    assert!(report::to_markdown(&r).contains("## Play score"));
}
