//! The model runner against a fake `claude`: the command line, `mcp.json`, and what each
//! way a session can end does to the run. No real `claude` runs and no model is called.

use crate::common;
use std::fs;
use std::path::Path;
use std::time::Duration;

use common::{
    args_of, fake_model, invocations, ok_result, script, script_dir, script_journal, script_linger,
    script_sleep, stdin_of, World, FN_RVA,
};
use serde_json::{json, Value};
use sledgehammer_autopilot::backend::{ModelBackend, NoneBackend, EMPTY_MCP_FILE, MCP_FILE};
use sledgehammer_autopilot::harness::{Run, RunEnd, RunOptions, LEAD_SESSION_STEP, PLAYBOOK_STEP};
use sledgehammer_autopilot::helper::{HelperCall, Outcome, READ_SCREEN_SCHEMA};
use sledgehammer_autopilot::journal::{self, CrashAt, Entry, Status};
use sledgehammer_autopilot::lead::{backend_of, call_helper, REFUSAL_HOLD_STEP};
use sledgehammer_autopilot::playbook::{FIRST_PASS_FILE, INDEX_STEP};
use sledgehammer_autopilot::prompt::STARTING_PROMPT;
use sledgehammer_autopilot::recon::mcp_server_file;
use sledgehammer_autopilot::rundir::{RunDir, RunStatus};
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{
    open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
    GoalCandidate, GoalStatus,
};
use sledgehammer_discover::goals_ops::synthesize_candidate_signatures;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_scan::{PeImage, TargetKind};

fn opts(tools: &Path) -> RunOptions {
    let mut o = RunOptions::new(tools.to_path_buf());
    o.min_free_bytes = 0;
    o
}

/// A world whose mission runs the fake claude, with the MCP server file in place.
fn world(model_more: &str, settings: &str) -> World {
    let w = World::new("Game.exe");
    w.write_mission(&format!("{}\n{settings}\n", fake_model(model_more)));
    fs::write(w.root.join(mcp_server_file()), b"").unwrap();
    w
}

fn new_run(w: &World) -> Run {
    Run::create(&w.mission(), &opts(&w.root)).unwrap()
}

/// Indexes the fixture game into the project and adds one goal.
fn index_project(w: &World) {
    let mut o = OfflineOptions {
        root: w.game.clone(),
        out: w.project.clone(),
        ..OfflineOptions::default()
    };
    o.index.exe = Some(w.exe.clone());
    o.index.exe_only = true;
    run_offline(&o, || false, |_| {}).unwrap();
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    catalog
        .add_custom_goal(
            Some("ui.map.open"),
            "Open World Map",
            "Opens the map",
            None,
            None,
        )
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
}

fn entries(run: &Run) -> Vec<Entry> {
    journal::read(run.journal().path()).unwrap().entries
}

fn lead_lines(run: &Run) -> Vec<Entry> {
    entries(run)
        .into_iter()
        .filter(|e| e.step == LEAD_SESSION_STEP && e.status != Status::Started)
        .collect()
}

fn stopped_reason(end: RunEnd) -> String {
    match end {
        RunEnd::Stopped { reason } => reason,
        other => panic!("expected a stop, got {other:?}"),
    }
}

/// A tool call of the lead model, as the MCP server journals it (started and done).
fn tool_call(goal: &str) -> String {
    let zero = format!("sha256:{}", "0".repeat(64));
    format!(
        "{{\"seq\":{{seq}},\"stage\":\"S4\",\"step\":\"tool_call\",\"tool\":\"goals_list\",\"goal\":\"{goal}\",\"inputs\":\"{zero}\",\"status\":\"started\"}}\n\
         {{\"seq\":{{seq}},\"stage\":\"S4\",\"step\":\"tool_call\",\"tool\":\"goals_list\",\"goal\":\"{goal}\",\"inputs\":\"{zero}\",\"outputs\":\"{zero}\",\"status\":\"done\"}}\n"
    )
}

const REFUSAL: &str = "{\"type\":\"assistant\",\"message\":{\"stop_reason\":\"refusal\",\"content\":[]},\"session_id\":\"sess-r\"}\n\
{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"session_id\":\"sess-r\",\"num_turns\":3,\"total_cost_usd\":0.4}\n";

#[test]
fn a_session_runs_with_every_lockdown_flag_and_its_cost_is_journaled() {
    let w = world("", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &ok_result(1.25), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);

    let mcp_path = dir.join(MCP_FILE);
    let want: Vec<String> = [
        "-p",
        "--output-format",
        "stream-json",
        "--verbose",
        "--model",
        "claude-opus-5-5",
        "--mcp-config",
        mcp_path.to_str().unwrap(),
        "--allowedTools",
        "mcp__sledgehammer",
        "--tools",
        "",
        "--strict-mcp-config",
        "--permission-mode",
        "dontAsk",
        "--setting-sources",
        "project,local",
        "--no-session-persistence",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    assert_eq!(args_of(&dir, 0), want);
    assert!(!args_of(&dir, 0)
        .iter()
        .any(|a| a == "--bare" || a == "--max-budget-usd"));

    // The prompt came on stdin: the starting prompt, then the summary.
    let prompt = stdin_of(&dir, 0);
    assert!(prompt.starts_with(STARTING_PROMPT));
    assert!(prompt.contains("## Where things stand"));
    assert!(prompt.contains("lead session 1 of at most 40"));

    // mcp.json names one server with the right arguments.
    let mcp: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    let servers = mcp["mcpServers"].as_object().unwrap();
    assert_eq!(servers.len(), 1);
    let s = &servers["sledgehammer"];
    assert_eq!(
        s["command"].as_str().unwrap(),
        w.root.join(mcp_server_file()).to_str().unwrap()
    );
    let args: Vec<&str> = s["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    assert_eq!(args[0], "--goals-project");
    assert_eq!(args[1], w.project.to_str().unwrap());
    let pos = |flag: &str| args.iter().position(|a| *a == flag).unwrap();
    assert_eq!(args[pos("--exe") + 1], w.exe.to_str().unwrap());
    assert_eq!(args[pos("--install") + 1], w.game.to_str().unwrap());
    assert!(args.contains(&"--redact"), "redact is on by default");
    assert_eq!(args[pos("--autopilot") + 1], dir.to_str().unwrap());

    // The session's spend, turns and ID are on its done line, and in the run's spend.
    let lines = lead_lines(&run);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].status, Status::Done);
    assert_eq!(lines[0].cost_usd, Some(1.25));
    let note = lines[0].note.clone().unwrap();
    assert!(
        note.contains("sess-1") && note.contains("12 turns"),
        "{note}"
    );
    assert!((run.summary().unwrap().cost_usd() - 1.25).abs() < 1e-9);
    assert!(run.summary().unwrap().open_steps().is_empty());
}

#[test]
fn the_first_pass_runs_before_the_first_lead_session() {
    let w = world("", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &ok_result(0.5), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);

    // The first pass indexed the EXE and finished before the session started.
    let lines = entries(&run);
    let seq_of = |stage: &str, step: &str, status: Status| {
        lines
            .iter()
            .find(|e| e.stage == stage && e.step == step && e.status == status)
            .unwrap_or_else(|| panic!("no {stage} {step} {status:?} line"))
            .seq
    };
    let index = seq_of("S2", INDEX_STEP, Status::Done);
    let pass = seq_of("S2", PLAYBOOK_STEP, Status::Done);
    let session = seq_of("S4", LEAD_SESSION_STEP, Status::Started);
    assert!(index < pass && pass < session, "{lines:#?}");
    assert!(dir.join(FIRST_PASS_FILE).is_file());
    assert!(w.project.join("goals.json").is_file());

    // The session's summary says so.
    let prompt = stdin_of(&dir, 0);
    let state = &prompt[STARTING_PROMPT.len()..];
    assert!(
        state.contains("First pass: done before the first lead session"),
        "{state}"
    );
}

#[test]
fn a_first_pass_that_ends_the_run_starts_no_session() {
    let w = world("", "");
    index_project(&w);
    // The game changed since the project was indexed: indexing over it would orphan its
    // goals, so the first pass refuses and the run stops before any model runs.
    let mut exe = fs::read(&w.exe).unwrap();
    let last = exe.len() - 1;
    exe[last] ^= 0xFF;
    fs::write(&w.exe, exe).unwrap();
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &ok_result(0.5), 0);
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("first pass"), "{reason}");
    assert_eq!(invocations(&dir), 0);
    assert!(lead_lines(&run).is_empty());
}

#[test]
fn max_budget_is_passed_only_with_a_cap_and_is_what_is_left() {
    let w = world("", "[settings]\nmodel_usd = 5\n");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &ok_result(1.25), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let args = args_of(&dir, 0);
    let i = args.iter().position(|a| a == "--max-budget-usd").unwrap();
    assert_eq!(args[i + 1], "5.0000");
    assert!(stdin_of(&dir, 0).contains("of the owner's $5.00 cap"));

    // A second session of the same run is capped at what is left.
    let w = world("", "[settings]\nmodel_usd = 5\n");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, "garbage\n", 0);
    script(&dir, 1, &ok_result(1.0), 0);
    run.journal()
        .append(journal::NewEntry::new("S4", "earlier", Status::Done).cost_usd(1.5))
        .unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let args = args_of(&dir, 1);
    let i = args.iter().position(|a| a == "--max-budget-usd").unwrap();
    assert_eq!(args[i + 1], "3.5000");
}

#[test]
fn bad_output_is_a_crash_and_two_crashes_stop_the_run() {
    let w = world("", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, "this is not json\n{broken\n", 0);
    script(&dir, 1, "", 3);
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("crashed 2 times"), "{reason}");
    assert_eq!(invocations(&dir), 2);
    let lines = lead_lines(&run);
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|e| e.status == Status::Failed));
    assert!(lines[0].note.as_deref().unwrap().contains("unreadable"));
    assert!(lines[1].note.as_deref().unwrap().contains("no result line"));
    assert_eq!(run.summary().unwrap().crashes, 2);
    assert_eq!(run.dir().read_state().unwrap().status, RunStatus::Stopped);
}

#[test]
fn a_crash_then_a_good_session_finishes() {
    let w = world("", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, "", 1);
    script(&dir, 1, &ok_result(0.2), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    assert_eq!(run.summary().unwrap().crashes, 1);
}

#[test]
fn a_session_past_its_wall_clock_limit_is_killed_and_counts_as_a_crash() {
    let w = world("session_seconds = 1\n", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    for n in 0..2 {
        script(&dir, n, &ok_result(1.0), 0);
        script_sleep(&dir, n, 20_000);
    }
    let t0 = std::time::Instant::now();
    let reason = stopped_reason(run.drive().unwrap());
    assert!(
        t0.elapsed() < Duration::from_secs(15),
        "the sleeping child was not killed"
    );
    assert!(reason.contains("crashed 2 times"), "{reason}");
    let lines = lead_lines(&run);
    assert!(lines[0]
        .note
        .as_deref()
        .unwrap()
        .contains("wall-clock limit of 1 s"));
    assert_eq!(lines[0].cost_usd, None);
}

#[test]
fn a_killed_session_takes_the_processes_it_started_with_it() {
    let w = world("session_seconds = 1\n", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    for n in 0..2 {
        script(&dir, n, &ok_result(1.0), 0);
        script_sleep(&dir, n, 20_000);
        script_linger(&dir, n, 3_000);
    }
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("crashed 2 times"), "{reason}");
    // Each session started a process that would leave a mark 3 s after it started; both
    // sessions were killed after 1 s, and their processes with them.
    std::thread::sleep(Duration::from_secs(4));
    let marks = script_dir(&dir);
    for n in 0..2 {
        assert!(
            marks.join(format!("{n}.lingerer_started")).exists(),
            "session {n} started no process"
        );
        assert!(
            !marks.join(format!("{n}.lingered")).exists(),
            "a process session {n} started outlived the kill"
        );
    }
}

#[test]
fn going_over_budget_stops_the_run_by_the_cap_rule() {
    let w = world("", "[settings]\nmodel_usd = 1\n");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(
        &dir,
        0,
        "{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"s\"}\n\
         {\"type\":\"result\",\"subtype\":\"error_max_budget_usd\",\"is_error\":true,\"session_id\":\"s\",\"num_turns\":9,\"total_cost_usd\":1.02}\n",
        1,
    );
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("spending cap"), "{reason}");
    assert!(args_of(&dir, 0).iter().any(|a| a == "--max-budget-usd"));
    assert_eq!(invocations(&dir), 1, "no second session after the cap");
    let lines = lead_lines(&run);
    assert_eq!(lines[0].cost_usd, Some(1.02));
    assert!(lines[0].note.as_deref().unwrap().contains("over budget"));
    assert!(run.summary().unwrap().cost_usd() >= 1.0);
}

#[test]
fn a_usage_limit_pauses_the_run_and_a_resume_starts_a_new_session_from_the_journal() {
    let w = world("", "");
    let dir;
    {
        let run = new_run(&w);
        dir = run.dir().path().to_path_buf();
        script(
            &dir,
            0,
            "{\"type\":\"system\",\"subtype\":\"init\",\"session_id\":\"s\"}\n\
             {\"type\":\"result\",\"subtype\":\"success\",\"is_error\":true,\"result\":\"You've hit your limit. It resets at 5pm.\",\"total_cost_usd\":0.3}\n",
            1,
        );
        match run.drive().unwrap() {
            RunEnd::Paused { reason } => {
                assert!(reason.contains("usage or rate limit"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(run.dir().read_state().unwrap().status, RunStatus::Paused);
        let lines = lead_lines(&run);
        assert_eq!(lines[0].status, Status::Refused);
        assert!(lines[0].note.as_deref().unwrap().starts_with("usage limit"));
        assert_eq!(lines[0].cost_usd, Some(0.3));
        // A pause is not a miss and not a crash.
        let s = run.summary().unwrap();
        assert_eq!((s.consecutive_misses, s.crashes), (0, 0));
    }
    script(&dir, 1, &ok_result(0.7), 0);
    let run = Run::open(
        sledgehammer_autopilot::rundir::RunDir::open(&dir).unwrap(),
        &opts(&w.root),
    )
    .unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let prompt = stdin_of(&dir, 1);
    assert!(prompt.starts_with(STARTING_PROMPT));
    assert!(prompt.contains("lead session 2 of at most 40"));
    assert!(
        prompt.contains("usage limit"),
        "the summary lists the earlier session: {prompt}"
    );
    assert!((run.summary().unwrap().cost_usd() - 1.0).abs() < 1e-9);
    // The resumed run went straight to the next session: the first pass ran once.
    assert_eq!(
        entries(&run)
            .iter()
            .filter(|e| e.step == PLAYBOOK_STEP && e.status == Status::Started)
            .count(),
        1
    );
}

#[test]
fn a_refusal_holds_the_goal_and_the_next_session_gets_the_same_prompt() {
    let w = world("", "");
    index_project(&w);
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script_journal(&dir, 0, &tool_call("ui.map.open"));
    script(&dir, 0, REFUSAL, 0);
    script(&dir, 1, &ok_result(0.1), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);

    // The goal is held, with the reason.
    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    let goal = catalog.get("ui.map.open").unwrap();
    assert_eq!(goal.status, GoalStatus::Held);
    let reason = goal.hold_reason.clone().unwrap();
    assert!(
        reason.contains("refused") && reason.contains("not reworded"),
        "{reason}"
    );

    // The session and the hold are journaled `refused`.
    let all = entries(&run);
    let lead = lead_lines(&run);
    assert_eq!(lead[0].status, Status::Refused);
    assert_eq!(lead[0].cost_usd, Some(0.4));
    assert_eq!(lead[1].status, Status::Done);
    let hold = all.iter().find(|e| e.step == REFUSAL_HOLD_STEP).unwrap();
    assert_eq!(hold.status, Status::Refused);
    assert_eq!(hold.goal.as_deref(), Some("ui.map.open"));

    // The same starting prompt; the summary now lists the held goal, and nothing
    // refers to the refusal's wording.
    let (first, second) = (stdin_of(&dir, 0), stdin_of(&dir, 1));
    assert!(first.starts_with(STARTING_PROMPT) && second.starts_with(STARTING_PROMPT));
    assert!(!first.contains("Held goals"));
    assert!(second.contains("Held goals, with the reason"));
    assert!(second.contains("ui.map.open: the model refused"));
    assert!(second.contains("lead session 2"));
    assert_eq!(args_of(&dir, 0), args_of(&dir, 1));
}

#[test]
fn a_hold_lost_between_the_refusal_and_the_hold_is_redone_on_resume() {
    let refusing_run = |w: &World| {
        index_project(w);
        let run = new_run(w);
        let dir = run.dir().path().to_path_buf();
        script_journal(&dir, 0, &tool_call("ui.map.open"));
        script(&dir, 0, REFUSAL, 0);
        script(&dir, 1, &ok_result(0.1), 0);
        run
    };
    // Where the hold's journal line falls, from a run that is not cut.
    let hold_seq = {
        let w = world("", "");
        let run = refusing_run(&w);
        assert_eq!(run.drive().unwrap(), RunEnd::Finished);
        entries(&run)
            .iter()
            .find(|e| e.step == REFUSAL_HOLD_STEP)
            .unwrap()
            .seq
    };

    let w = world("", "");
    let mut run = refusing_run(&w);
    let dir = run.dir().path().to_path_buf();
    let goals_file = w.project.join("goals.json");
    let goals_before = fs::read(&goals_file).unwrap();
    run.set_crash_at(Some(CrashAt {
        seq: hold_seq,
        torn: false,
    }));
    assert!(run.drive().unwrap_err().contains("simulated crash"));
    drop(run);
    // The process died after the `refused` line and before the hold reached goals.json.
    fs::write(&goals_file, &goals_before).unwrap();

    let run = Run::open(RunDir::open(&dir).unwrap(), &opts(&w.root)).unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    let goal = catalog.get("ui.map.open").unwrap();
    assert_eq!(goal.status, GoalStatus::Held);
    let refused = lead_lines(&run)[0].clone();
    assert_eq!(refused.status, Status::Refused);
    assert!(goal
        .hold_reason
        .as_deref()
        .unwrap()
        .contains(&format!("journal line {}", refused.seq)));

    // One hold, journaled before the next session starts; that session sees the held goal.
    let all = entries(&run);
    let holds: Vec<&Entry> = all.iter().filter(|e| e.step == REFUSAL_HOLD_STEP).collect();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].status, Status::Refused);
    assert_eq!(holds[0].goal.as_deref(), Some("ui.map.open"));
    let second_start = all
        .iter()
        .filter(|e| e.step == LEAD_SESSION_STEP && e.status == Status::Started)
        .nth(1)
        .unwrap();
    assert!(holds[0].seq < second_start.seq);
    assert!(stdin_of(&dir, 1).contains("ui.map.open: the model refused"));
}

#[test]
fn a_refusal_in_the_result_line_counts_too() {
    let w = world("", "");
    index_project(&w);
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script_journal(&dir, 0, &tool_call("ui.map.open"));
    script(
        &dir,
        0,
        "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"stop_reason\":\"refusal\",\"total_cost_usd\":0.2}\n",
        0,
    );
    script(&dir, 1, &ok_result(0.1), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    assert_eq!(catalog.get("ui.map.open").unwrap().status, GoalStatus::Held);
}

#[test]
fn a_refusal_with_no_goal_in_progress_stops_the_run() {
    let w = world("", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, REFUSAL, 0);
    script(&dir, 1, &ok_result(0.1), 0);
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("no goal in progress"), "{reason}");
    assert_eq!(invocations(&dir), 1);
}

/// The owner approves `ui.map.open` at the fixture's function, as `goals approve` does.
fn owner_approves_the_map_goal(w: &World) {
    let exe = fs::read(&w.exe).unwrap();
    let img = PeImage::from_file_bytes(&exe).unwrap();
    let build = file_sha256(&exe);
    let (mut catalog, _) = open_or_init_project(&w.project).unwrap();
    let signatures =
        synthesize_candidate_signatures(&img, None, TargetKind::Function, FN_RVA, None, &[], &[])
            .unwrap();
    catalog
        .propose_lead(
            "ui.map.open",
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(FN_RVA),
                fn_rva: None,
                signatures,
                contract: None,
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: None,
            },
            vec![EvidenceItem {
                id: "ev-owner".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "The owner traced the map key to this function".into(),
                source_ref: format!("fn:0x{FN_RVA:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(FN_RVA),
                stale: false,
                attested_by: Some(Attestation::person("owner").unwrap()),
            }],
        )
        .unwrap();
    catalog
        .approve_goal(
            "ui.map.open",
            "Checked in game by the owner.",
            false,
            &img,
            &build,
        )
        .unwrap();
    save_to_project(&w.project, &catalog).unwrap();
}

#[test]
fn a_refusal_never_holds_a_goal_the_owner_approved() {
    let w = world("", "");
    index_project(&w);
    owner_approves_the_map_goal(&w);
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script_journal(&dir, 0, &tool_call("ui.map.open"));
    script(&dir, 0, REFUSAL, 0);
    script(&dir, 1, &ok_result(0.1), 0);
    // The goal cannot be held, so the run stops, as for any goal that cannot be held.
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("cannot hold ui.map.open"), "{reason}");
    assert!(
        reason.contains("not this run's own model approval"),
        "{reason}"
    );
    let (catalog, _) = open_or_init_project(&w.project).unwrap();
    let goal = catalog.get("ui.map.open").unwrap();
    assert_eq!(goal.status, GoalStatus::Approved);
    assert!(goal.approval.is_some());
    assert!(!entries(&run).iter().any(|e| e.step == REFUSAL_HOLD_STEP));
}

#[test]
fn a_refusal_of_an_unknown_goal_stops_the_run_instead_of_losing_it() {
    let w = world("", "");
    index_project(&w);
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script_journal(&dir, 0, &tool_call("no.such.goal"));
    script(&dir, 0, REFUSAL, 0);
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("cannot hold no.such.goal"), "{reason}");
}

#[test]
fn the_number_of_sessions_is_capped() {
    let w = world("max_sessions = 2\n", "");
    index_project(&w);
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    // A crash is not two in a row here: a refusal in between keeps the loop going.
    script(&dir, 0, "", 1);
    script(&dir, 1, REFUSAL, 0);
    script_journal(&dir, 1, &tool_call("ui.map.open"));
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("2 lead sessions"), "{reason}");
    assert_eq!(invocations(&dir), 2);
}

#[test]
fn the_none_backend_runs_no_model() {
    let b = NoneBackend;
    assert_eq!(b.name(), "none");
    let report = b.lead_session(&sledgehammer_autopilot::backend::LeadRequest {
        prompt: String::new(),
        model: "m".into(),
        effort: None,
        budget_usd: None,
        timeout: Duration::from_secs(1),
    });
    assert_eq!(
        report.outcome,
        sledgehammer_autopilot::runner::SessionOutcome::NoModel
    );
    let call = HelperCall::new("c1", "read_screen", "m", json!({}), READ_SCREEN_SCHEMA);
    let a = b.helper_call(&sledgehammer_autopilot::backend::HelperRequest {
        call,
        input: json!({}),
        timeout: Duration::from_secs(1),
    });
    assert_eq!(a.outcome, Outcome::NoAnswer);
}

// ---- helper calls ----

const GOOD_ANSWER: &str = "{\"state\":\"map.open\",\"confidence\":\"high\",\"values\":[{\"name\":\"money\",\"value\":120,\"unit\":\"gold\"}],\"hazards\":[]}";

fn helper_result(structured: &str, extra: &str) -> String {
    format!(
        "{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"\",\"structured_output\":{structured},\"total_cost_usd\":0.0003{extra}}}\n"
    )
}

fn call() -> HelperCall {
    HelperCall::new(
        "call-000412",
        "read_screen",
        "claude-haiku-5-5",
        json!({ "screenshot": "shots/000412.png", "note": "saved in /home/someone/Games/x" }),
        READ_SCREEN_SCHEMA,
    )
}

fn helper_run() -> (World, Run, Box<dyn ModelBackend>) {
    let w = world("", "");
    let run = new_run(&w);
    let backend = backend_of(&run).unwrap();
    (w, run, backend)
}

#[test]
fn a_helper_answer_is_checked_journaled_with_its_cost_and_sent_redacted() {
    let (_w, run, backend) = helper_run();
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &helper_result(GOOD_ANSWER, ""), 0);
    let a = call_helper(&run, backend.as_ref(), &call(), Duration::from_secs(20)).unwrap();
    assert_eq!(a.outcome, Outcome::Answer);
    assert_eq!(a.answer.unwrap()["state"], "map.open");
    assert_eq!(a.cost_usd, Some(0.0003));
    assert_eq!(a.call, "call-000412");

    let args = args_of(&dir, 0);
    for flag in [
        "-p",
        "--strict-mcp-config",
        "--no-session-persistence",
        "--json-schema",
        "--tools",
        "dontAsk",
        "project,local",
    ] {
        assert!(args.iter().any(|x| x == flag), "{flag} in {args:?}");
    }
    assert!(!args.iter().any(|x| x == "--allowedTools" || x == "--bare"));
    let i = args.iter().position(|x| x == "--output-format").unwrap();
    assert_eq!(args[i + 1], "json");
    let i = args.iter().position(|x| x == "--mcp-config").unwrap();
    assert!(args[i + 1].ends_with(EMPTY_MCP_FILE));
    let empty: Value = serde_json::from_str(&fs::read_to_string(&args[i + 1]).unwrap()).unwrap();
    assert_eq!(empty["mcpServers"], json!({}));
    let i = args.iter().position(|x| x == "--json-schema").unwrap();
    let schema: Value = serde_json::from_str(&args[i + 1]).unwrap();
    assert_eq!(schema["required"][0], "state");

    // Redaction is on by default: the path left as [path], never as it was.
    let sent = stdin_of(&dir, 0);
    assert!(sent.contains("shots/000412.png"));
    assert!(
        sent.contains("[path]") && !sent.contains("/home/someone"),
        "{sent}"
    );

    let last = entries(&run)
        .into_iter()
        .rev()
        .find(|e| e.step == "helper_call")
        .unwrap();
    assert_eq!(last.status, Status::Done);
    assert_eq!(last.cost_usd, Some(0.0003));
    assert_eq!(last.tool.as_deref(), Some("read_screen"));
    assert!(run.summary().unwrap().cost_usd() > 0.0);
}

#[test]
fn a_helper_answer_that_misses_its_schema_or_is_not_json_is_no_answer() {
    let (_w, run, backend) = helper_run();
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &helper_result("{\"state\":\"map.open\"}", ""), 0);
    script(&dir, 1, "this is not json\n", 0);
    // The answer as text in `result`, not valid JSON.
    script(
        &dir,
        2,
        "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":\"I think it is the map\",\"total_cost_usd\":0.001}\n",
        0,
    );
    // The answer as JSON text in `result`: fine when it matches.
    script(
        &dir,
        3,
        &format!(
            "{{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"result\":{},\"total_cost_usd\":0.001}}\n",
            Value::String(GOOD_ANSWER.to_owned())
        ),
        0,
    );
    let t = Duration::from_secs(20);
    let a = call_helper(&run, backend.as_ref(), &call(), t).unwrap();
    assert_eq!(a.outcome, Outcome::NoAnswer);
    assert!(a.reason.unwrap().contains("schema"));
    assert!(a.answer.is_none());
    let a = call_helper(&run, backend.as_ref(), &call(), t).unwrap();
    assert_eq!(a.outcome, Outcome::NoAnswer);
    let a = call_helper(&run, backend.as_ref(), &call(), t).unwrap();
    assert_eq!(a.outcome, Outcome::NoAnswer);
    assert_eq!(a.cost_usd, Some(0.001));
    let a = call_helper(&run, backend.as_ref(), &call(), t).unwrap();
    assert_eq!(a.outcome, Outcome::Answer);
    let failed = entries(&run)
        .iter()
        .filter(|e| e.step == "helper_call" && e.status == Status::Failed)
        .count();
    assert_eq!(failed, 3);
}

#[test]
fn a_helper_refusal_is_refused_and_never_retried() {
    let (_w, run, backend) = helper_run();
    let dir = run.dir().path().to_path_buf();
    script(
        &dir,
        0,
        "{\"type\":\"result\",\"subtype\":\"success\",\"is_error\":false,\"stop_reason\":\"refusal\",\"result\":\"\",\"total_cost_usd\":0.0002}\n",
        0,
    );
    script(&dir, 1, &helper_result(GOOD_ANSWER, ""), 0);
    let a = call_helper(&run, backend.as_ref(), &call(), Duration::from_secs(20)).unwrap();
    assert_eq!(a.outcome, Outcome::Refused);
    assert_eq!(a.cost_usd, Some(0.0002));
    assert_eq!(invocations(&dir), 1, "a refusal is not asked again");
    let last = entries(&run)
        .into_iter()
        .rev()
        .find(|e| e.step == "helper_call")
        .unwrap();
    assert_eq!(last.status, Status::Refused);
}

#[test]
fn a_helper_that_runs_too_long_is_no_answer() {
    let (_w, run, backend) = helper_run();
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &helper_result(GOOD_ANSWER, ""), 0);
    script_sleep(&dir, 0, 20_000);
    let t0 = std::time::Instant::now();
    let a = call_helper(&run, backend.as_ref(), &call(), Duration::from_secs(1)).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(15));
    assert_eq!(a.outcome, Outcome::NoAnswer);
    assert!(a.reason.unwrap().contains("past 1 s"));
}

#[test]
fn a_helper_call_must_name_a_shipped_schema() {
    let (_w, run, backend) = helper_run();
    let mut bad = call();
    bad.answer_schema = "schemas/other.json".into();
    assert!(call_helper(&run, backend.as_ref(), &bad, Duration::from_secs(1)).is_err());
    assert_eq!(invocations(run.dir().path()), 0);
}

#[test]
fn without_redaction_the_input_goes_as_it_is() {
    let w = world("", "[settings]\nredact = false\n");
    let run = new_run(&w);
    let backend = backend_of(&run).unwrap();
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &helper_result(GOOD_ANSWER, ""), 0);
    call_helper(&run, backend.as_ref(), &call(), Duration::from_secs(20)).unwrap();
    assert!(stdin_of(&dir, 0).contains("/home/someone/Games/x"));
    // And the server is started without --redact.
    let mcp: Value =
        serde_json::from_str(&fs::read_to_string(dir.join(MCP_FILE)).unwrap()).unwrap();
    assert!(!mcp["mcpServers"]["sledgehammer"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a == "--redact"));
}

#[test]
fn a_missing_claude_stops_the_run_with_a_clear_reason() {
    let w = World::new("Game.exe");
    w.write_mission(
        "[model]\nbackend = \"claude-code\"\nclaude = \"definitely-not-installed-claude\"\n",
    );
    fs::write(w.root.join(mcp_server_file()), b"").unwrap();
    let run = new_run(&w);
    let reason = stopped_reason(run.drive().unwrap());
    assert!(reason.contains("not on PATH"), "{reason}");
}

#[test]
fn the_missions_effort_reaches_the_lead_command_line_and_a_missing_one_does_not() {
    let w = world("effort = \"low\"", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &ok_result(0.1), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    let args = args_of(&dir, 0);
    let i = args.iter().position(|a| a == "--effort").expect("--effort");
    assert_eq!(args[i + 1], "low");
    assert_eq!(args.iter().filter(|a| *a == "--effort").count(), 1);

    let w = world("", "");
    let run = new_run(&w);
    let dir = run.dir().path().to_path_buf();
    script(&dir, 0, &ok_result(0.1), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    assert!(!args_of(&dir, 0).iter().any(|a| a == "--effort"));
}
