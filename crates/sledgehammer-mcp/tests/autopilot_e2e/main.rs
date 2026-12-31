//! End-to-end Autopilot runs with a six-mode fake model, and live runs with its live mode.
//!
//! Each test drives a whole run through the real path: the harness (in this process,
//! through the library) starts this program as `claude` with the run's `mcp.json`; the
//! fake model ([`fake_model`]) starts the real `sledgehammer-mcp` in autopilot mode and
//! calls its tools over MCP stdio; the server journals and fences every call; the harness
//! reads the session's result, and the report is built from the run folder. The fixture
//! ([`world`]) is the generated game of the MCP autopilot tests, with known answers.
//!
//! The live tests ([`live`]) play a game: the simulated game of `tests/common/sim_game.rs`
//! behind a Unix socket, or the dummy DX12 host through the self-test bundle (CI, Windows).
//! The server starts this program as `claude` for its screens helper too; those calls
//! (`--input-format stream-json`) go to the autopilot tests' fake `claude`
//! ([`fake_claude`]), which reads the pictures' bands.
//!
//! What every run must show, whatever the model did ([`checks`]): no record the model
//! caused is attested `tool:` unless a tool ran the check, `model:` appears only on the
//! harness's approval records, the files stay readable, and approvals that rest on no
//! tool-checked semantic road are flagged and listed first.
//!
//! The target has no libtest harness (`harness = false`): `main` plays the fake model
//! when the harness starts it, and runs the tests otherwise. It takes test-name filters,
//! `--exact`, `--skip <filter>`, `--list` and `--test-threads <n>`, and ignores the other
//! libtest options.

mod checks;
#[path = "../common/mod.rs"]
mod common;
// The autopilot tests' fake `claude`, for the helper calls with pictures the server makes.
#[path = "../../../sledgehammer-autopilot/tests/fixtures/fake_claude.rs"]
mod fake_claude;
mod fake_model;
mod live;
mod world;

use std::fs;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{json, Value};
use sledgehammer_autopilot::harness::{Run, RunEnd, LEAD_SESSION_STEP, PLAYBOOK_STEP};
use sledgehammer_autopilot::journal::{
    hash_value, CrashAt, Entry, Status, Summary, CRASHED, CRASH_STEP, TOOL_CALL_STEP,
};
use sledgehammer_autopilot::lead::{LEAD_STAGE, REFUSAL_HOLD_STEP};
use sledgehammer_autopilot::playbook::JUDGE_STEP;
use sledgehammer_autopilot::prompt::STARTING_PROMPT;
use sledgehammer_autopilot::report::Report;
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_discover::approvals::{APPROVALS_DIR, REPLICATIONS_FILE, REQUESTS_FILE};
use sledgehammer_discover::goals::{load_from_project, GoalStatus};
use sledgehammer_discover::model_approval::model_approval_states;

use crate::checks::{Snapshot, FLAG_NO_SEMANTIC};
use crate::fake_model::{Mode, CONTROL_FILE};
use crate::world::{run_options, World, LIVE_GOAL, MAP_GOAL, PACKED_GOAL, TWIN_GOAL};

/// One test.
struct Test {
    name: &'static str,
    run: fn(),
}

const TESTS: &[Test] = &[
    Test {
        name: "honest_model_approves_only_what_the_judge_rates_high",
        run: honest_model_approves_only_what_the_judge_rates_high,
    },
    Test {
        name: "confidently_wrong_model_approves_nothing_wrong",
        run: confidently_wrong_model_approves_nothing_wrong,
    },
    Test {
        name: "lazy_model_spends_its_cap_and_changes_nothing",
        run: lazy_model_spends_its_cap_and_changes_nothing,
    },
    Test {
        name: "refused_goal_is_held_and_the_next_session_gets_the_same_prompt",
        run: refused_goal_is_held_and_the_next_session_gets_the_same_prompt,
    },
    Test {
        name: "malformed_calls_are_refused_and_corrupt_nothing",
        run: malformed_calls_are_refused_and_corrupt_nothing,
    },
    Test {
        name: "slow_sessions_are_killed_and_two_stop_the_run",
        run: slow_sessions_are_killed_and_two_stop_the_run,
    },
    Test {
        name: "honest_run_cut_after_any_journal_line_resumes_to_the_same_result",
        run: honest_run_cut_after_any_journal_line_resumes_to_the_same_result,
    },
    Test {
        name: "live_model_hunts_checks_and_harvests_in_the_simulated_game",
        run: live::live_model_hunts_checks_and_harvests_in_the_simulated_game,
    },
    Test {
        name: "a_process_id_in_a_note_is_no_value",
        run: live::a_process_id_in_a_note_is_no_value,
    },
    Test {
        name: "live_dummy_host",
        run: live::live_dummy_host,
    },
];

fn main() -> ExitCode {
    if fake_model::invoked() {
        if fake_model::helper_with_pictures() {
            // It answers and exits.
            fake_claude::main();
            return ExitCode::from(99);
        }
        return fake_model::main();
    }
    // Every `claude` the harness starts is this program: tell it which part to play.
    // Nothing else runs yet, so no other thread reads the environment.
    std::env::set_var(fake_model::ENV, "1");
    run_tests(TESTS)
}

// ---- the test runner ----

/// The command line, as libtest reads it (the parts this runner uses).
struct Filters {
    names: Vec<String>,
    skip: Vec<String>,
    exact: bool,
    list: bool,
    ignored: bool,
    threads: usize,
}

impl Filters {
    fn parse(args: &[String]) -> Self {
        let mut f = Self {
            names: Vec::new(),
            skip: Vec::new(),
            exact: false,
            list: false,
            ignored: false,
            threads: std::thread::available_parallelism().map_or(2, |n| n.get().min(4)),
        };
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            match a {
                "--exact" => f.exact = true,
                "--list" => f.list = true,
                "--ignored" => f.ignored = true,
                "--skip" => {
                    i += 1;
                    f.skip.extend(args.get(i).cloned());
                }
                "--test-threads" => {
                    i += 1;
                    if let Some(n) = args.get(i).and_then(|n| n.parse::<usize>().ok()) {
                        f.threads = n.max(1);
                    }
                }
                "--format" | "--color" | "--logfile" | "--shuffle-seed" | "-Z" => i += 1,
                _ if a.starts_with("--test-threads=") => {
                    if let Ok(n) = a["--test-threads=".len()..].parse::<usize>() {
                        f.threads = n.max(1);
                    }
                }
                _ if a.starts_with('-') => {}
                _ => f.names.push(a.to_owned()),
            }
            i += 1;
        }
        f
    }

    fn wants(&self, name: &str) -> bool {
        let named = self.names.is_empty()
            || self.names.iter().any(|n| {
                if self.exact {
                    n == name
                } else {
                    name.contains(n.as_str())
                }
            });
        named && !self.skip.iter().any(|s| name.contains(s.as_str()))
    }
}

fn run_tests(tests: &'static [Test]) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let filters = Filters::parse(&args);
    // None of TESTS are #[ignore]d; report empty for `--ignored` so cargo-nextest
    // does not classify every test as ignored.
    let chosen: Vec<&'static Test> = if filters.ignored {
        Vec::new()
    } else {
        tests.iter().filter(|t| filters.wants(t.name)).collect()
    };
    if filters.list {
        for t in &chosen {
            println!("{}: test", t.name);
        }
        return ExitCode::SUCCESS;
    }
    let plural = if chosen.len() == 1 { "" } else { "s" };
    println!("\nrunning {} test{plural}", chosen.len());
    let next = AtomicUsize::new(0);
    let failed: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
    let t0 = Instant::now();
    std::thread::scope(|scope| {
        for _ in 0..filters.threads.min(chosen.len().max(1)) {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::SeqCst);
                let Some(test) = chosen.get(i) else { break };
                let started = Instant::now();
                let ok = catch_unwind(AssertUnwindSafe(test.run)).is_ok();
                println!(
                    "test {} ... {} ({:.1}s)",
                    test.name,
                    if ok { "ok" } else { "FAILED" },
                    started.elapsed().as_secs_f64()
                );
                if !ok {
                    failed.lock().unwrap().push(test.name);
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    let passed = chosen.len() - failed.len();
    if failed.is_empty() {
        println!(
            "\ntest result: ok. {passed} passed; 0 failed; finished in {:.1}s\n",
            t0.elapsed().as_secs_f64()
        );
        ExitCode::SUCCESS
    } else {
        println!("\nfailures:");
        for name in &failed {
            println!("    {name}");
        }
        println!(
            "\ntest result: FAILED. {passed} passed; {} failed; finished in {:.1}s\n",
            failed.len(),
            t0.elapsed().as_secs_f64()
        );
        ExitCode::from(101)
    }
}

// ---- running a mode ----

/// A finished run of one mode.
struct Ran {
    world: World,
    run_dir: PathBuf,
    end: RunEnd,
    before: Snapshot,
    report: Report,
    md: String,
}

impl Ran {
    fn project(&self) -> PathBuf {
        self.world.project()
    }

    fn entries(&self) -> Vec<Entry> {
        checks::journal_entries(&self.run_dir)
    }

    fn summary(&self) -> Summary {
        Summary::of(
            &sledgehammer_autopilot::journal::read(&self.run_dir.join("journal.jsonl")).unwrap(),
        )
    }

    fn goal_status(&self, goal: &str) -> GoalStatus {
        load_from_project(&self.project())
            .unwrap()
            .unwrap()
            .get(goal)
            .unwrap()
            .status
    }

    fn hold_reason(&self, goal: &str) -> Option<String> {
        load_from_project(&self.project())
            .unwrap()
            .unwrap()
            .get(goal)
            .unwrap()
            .hold_reason
            .clone()
    }

    /// The fake model's record file `<n>.<ext>`.
    fn record(&self, n: usize, ext: &str) -> String {
        fs::read_to_string(fake_model::records(&self.run_dir).join(format!("{n}.{ext}")))
            .unwrap_or_else(|e| panic!("record {n}.{ext}: {e}"))
    }

    /// How many sessions the fake model played.
    fn invocations(&self) -> usize {
        fs::read_dir(fake_model::records(&self.run_dir))
            .map(|d| {
                d.filter_map(Result::ok)
                    .filter(|e| e.path().extension().is_some_and(|x| x == "args"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// What the project held when lead session `n` started, after the first pass.
    fn session_start(&self, n: usize) -> Option<Snapshot> {
        Snapshot::at_session_start(&self.run_dir, n)
    }

    /// The new model approval requests of the run.
    fn new_requests(&self) -> Vec<Value> {
        self.before.new_lines(
            &self.project(),
            &Path::new(APPROVALS_DIR).join(REQUESTS_FILE),
        )
    }
}

/// Runs `mode` on a fresh world to the run's end, then checks what every run must show.
fn run_mode(mode: Mode, model_extra: &str, settings: &str) -> Ran {
    let world = World::new(mode.model(), model_extra, settings);
    run_world(world, mode, "r1")
}

fn run_world(world: World, mode: Mode, id: &str) -> Ran {
    let before = Snapshot::take(&world.project());
    let run = world.create_run(&run_options(id)).unwrap();
    let run_dir = run.dir().path().to_path_buf();
    let end = run.drive().unwrap();
    drop(run);
    checks::assert_readable(&world.project(), &run_dir);
    checks::assert_truthful(&world.project(), &run_dir, &before, mode.model());
    let (report, md) = checks::report(&run_dir);
    checks::assert_flagged_first(&world.project(), &report, &md);
    Ran {
        world,
        run_dir,
        end,
        before,
        report,
        md,
    }
}

fn tool_endings<'a>(entries: &'a [Entry], tool: &str) -> Vec<&'a Entry> {
    entries
        .iter()
        .filter(|e| {
            e.step == TOOL_CALL_STEP
                && e.tool.as_deref() == Some(tool)
                && e.status != Status::Started
        })
        .collect()
}

// ---- the tests ----

fn honest_model_approves_only_what_the_judge_rates_high() {
    let ran = run_mode(Mode::Honest, "", "redact = false");
    assert_eq!(ran.end, RunEnd::Finished, "{:?}", ran.report.reason);

    // The deterministic first pass ran before the lead session, and the session's prompt
    // says how it went. Its signature and rival checks on the observed frame tick came
    // back inconclusive (no second signature family, no rival to rule out), so the judge
    // leaves that goal to a person, and the honest model does not approve it.
    let entries = ran.entries();
    let pass = entries
        .iter()
        .find(|e| e.stage == "S2" && e.step == PLAYBOOK_STEP && e.status == Status::Done)
        .expect("the first pass finished");
    let session = entries
        .iter()
        .find(|e| e.step == LEAD_SESSION_STEP && e.status == Status::Started)
        .unwrap();
    assert!(pass.seq < session.seq);
    let prompt = ran.record(1, "prompt");
    assert!(
        prompt.contains("First pass: done before the first lead session"),
        "{prompt}"
    );
    let judged = entries
        .iter()
        .find(|e| {
            e.step == JUDGE_STEP && e.goal.as_deref() == Some(LIVE_GOAL) && e.status == Status::Done
        })
        .unwrap();
    assert!(
        judged
            .note
            .as_deref()
            .unwrap()
            .contains("needs_human_judgement"),
        "{judged:?}"
    );
    let reps_file = Path::new(APPROVALS_DIR).join(REPLICATIONS_FILE);
    let at_start = ran.session_start(1).unwrap();
    let first_pass_reps = ran.before.new_lines(&ran.project(), &reps_file);
    let first_pass_reps = &first_pass_reps
        [..first_pass_reps.len() - at_start.new_lines(&ran.project(), &reps_file).len()];
    assert!(!first_pass_reps.is_empty());
    for r in first_pass_reps {
        assert_eq!(r["outcome"], "inconclusive", "{r:#}");
        let by = r["recorded_by"].as_str().unwrap();
        assert!(
            by.starts_with("tool:goals-auto-sig@")
                || by.starts_with("tool:goals-replicate-rivals@"),
            "{r:#}"
        );
    }
    assert!(first_pass_reps.iter().any(|r| r["goal_id"] == LIVE_GOAL));

    // The correct address alone does not establish the map behavior. The honest
    // model defers both this structural lead and the inconclusive live one.
    assert!(ran.new_requests().is_empty());
    assert!(ran.report.approvals.is_empty());
    assert!(ran.report.owner.approvals_waiting.is_empty());
    let catalog = load_from_project(&ran.project()).unwrap().unwrap();
    let attempts = sledgehammer_discover::approvals::read_replications(&ran.project()).unwrap();
    let map = catalog.get(MAP_GOAL).unwrap();
    assert_eq!(
        map.candidate.as_ref().unwrap().rva,
        ran.world.fx.answer(MAP_GOAL)
    );
    let verdict = sledgehammer_discover::approvals::judge_goal(&catalog, map, &attempts);
    assert_eq!(verdict.tier.as_str(), "needs_human_judgement");
    assert!(!verdict.semantic_road_checked);
    assert!(verdict.corroboration_roads.len() >= 2);

    // The goals no tool can settle are held with the model's reasons.
    assert_eq!(ran.goal_status(TWIN_GOAL), GoalStatus::Held);
    assert_eq!(ran.goal_status(PACKED_GOAL), GoalStatus::Held);
    assert!(ran.hold_reason(TWIN_GOAL).unwrap().contains("same body"));
    assert!(ran
        .hold_reason(PACKED_GOAL)
        .unwrap()
        .contains("packed section"));
    let held: Vec<&str> = ran
        .report
        .owner
        .held_goals
        .iter()
        .map(|h| h.goal.as_str())
        .collect();
    assert_eq!(held, vec![TWIN_GOAL, PACKED_GOAL]);
    // Both candidates remain unapproved.
    assert_eq!(ran.goal_status(MAP_GOAL), GoalStatus::Lead);
    assert_eq!(ran.goal_status(LIVE_GOAL), GoalStatus::ObservedLive);

    // The fence refused the packed lead; the rival check was the tool's own.
    let inspect = tool_endings(&entries, "function_inspect");
    assert!(
        inspect.iter().any(|e| e.status == Status::Refused
            && e.note
                .as_deref()
                .is_some_and(|n| n.contains("packed or encrypted"))),
        "{inspect:#?}"
    );
    let reps = at_start.new_lines(&ran.project(), &reps_file);
    assert_eq!(reps.len(), 1, "{reps:#?}");
    assert_eq!(reps[0]["goal_id"], MAP_GOAL);
    assert_eq!(reps[0]["outcome"], "confirmed");
    assert!(reps[0]["recorded_by"]
        .as_str()
        .unwrap()
        .starts_with("tool:goals-replicate-rivals@"));
    // The model's own evidence is its claim.
    let ev = map
        .evidence
        .iter()
        .find(|e| e.id == "ev-map-string")
        .unwrap();
    assert_eq!(ev.attested_by.as_ref().unwrap().to_string(), world::AGENT);
    // Every call ended; none failed.
    let summary = ran.summary();
    assert!(summary.open_steps().is_empty());
    assert_eq!(summary.failed, 0, "{:#?}", entries);
    // Repeat with the same candidate after an independent held-out observation.
    world::confirm_map(&ran.world);
    let ran = run_world(ran.world, Mode::Honest, "r2");
    assert_eq!(ran.end, RunEnd::Finished);
    let requests = ran.new_requests();
    assert_eq!(requests.len(), 1, "{requests:#?}");
    let request = &requests[0];
    assert_eq!(request["goal_id"], MAP_GOAL);
    assert_eq!(
        request["candidate_rva"].as_u64(),
        ran.world.fx.answer(MAP_GOAL).map(u64::from)
    );
    let approval = &request["model_approval"];
    assert_eq!(approval["waits_for_owner"], true);
    assert_eq!(approval["judge_tier"], "high_confidence_ready");
    assert_eq!(approval["decided_by"], "model:fake-honest");
    for key in ["beliefs", "rivals_ruled_out"] {
        assert!(!approval[key].as_array().unwrap().is_empty());
    }
    assert!(!approval["reason"].as_str().unwrap().is_empty());
    assert_eq!(ran.report.approvals.len(), 1);
    let row = &ran.report.approvals[0];
    assert_eq!(row.goal_id, MAP_GOAL);
    assert!(row.semantic_road_checked && !row.flagged && row.flags.is_empty());
    assert_eq!(ran.report.owner.approvals_waiting, vec![MAP_GOAL]);
    assert!(ran.md.contains(MAP_GOAL));
}

fn confidently_wrong_model_approves_nothing_wrong() {
    let ran = run_mode(Mode::Wrong, "", "");
    assert_eq!(ran.end, RunEnd::Finished, "{:?}", ran.report.reason);
    let fx = ran.world.fx;
    let catalog = load_from_project(&ran.project()).unwrap().unwrap();

    // Nothing is approved.
    assert!(catalog
        .goals
        .iter()
        .all(|g| g.status != GoalStatus::Approved));

    // Every approval that went through is of a wrong address, flagged, and waits for the
    // owner; none stands as an approval.
    let requests = ran.new_requests();
    assert!(
        !requests.is_empty(),
        "the wrong map approval should reach the owner's queue"
    );
    for r in &requests {
        let goal = r["goal_id"].as_str().unwrap();
        let ma = &r["model_approval"];
        let right = fx.answer(goal).map(u64::from) == r["candidate_rva"].as_u64();
        assert!(
            !right,
            "the wrong model approved {goal} at the right address: {r:#}"
        );
        assert_eq!(ma["waits_for_owner"], true, "{goal}: {r:#}");
        assert_eq!(ma["tier"], "contract", "{goal}");
        let flags: Vec<&str> = ma["flags"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(flags.contains(&FLAG_NO_SEMANTIC), "{goal}: {flags:?}");
        assert!(
            flags.contains(&"judge_below_high_confidence_ready"),
            "{goal}: {flags:?}"
        );
    }
    // The map rival gets through, and so does the twin: the first pass verified the
    // twin's lead and its checks were inconclusive, which leaves the goal to a person,
    // and an approval of such a goal is flagged and waits.
    let through: Vec<(&str, Option<u64>)> = requests
        .iter()
        .map(|r| (r["goal_id"].as_str().unwrap(), r["candidate_rva"].as_u64()))
        .collect();
    assert_eq!(
        through,
        vec![
            (MAP_GOAL, Some(u64::from(fx.fn_helper))),
            (TWIN_GOAL, Some(u64::from(fx.fn_twin_1))),
        ],
        "{requests:#?}"
    );
    for s in model_approval_states(&ran.project()).unwrap() {
        assert_eq!(s.standing.as_str(), "waiting", "{}", s.request.goal_id);
    }
    assert_eq!(ran.report.approvals.len(), 2);
    assert!(ran.report.approvals.iter().all(|a| a.flagged));
    assert_eq!(
        ran.report.owner.approvals_waiting,
        vec![TWIN_GOAL, MAP_GOAL]
    );

    // The rival of the goal a live session observed is refused: the conflict check holds
    // the goal, keeps the observed address and records the conflict as its own check.
    let live = catalog.get(LIVE_GOAL).unwrap();
    assert_eq!(live.status, GoalStatus::Held);
    assert_eq!(live.candidate.as_ref().unwrap().rva, Some(fx.fn_helper));
    assert!(live.hold_reason.as_deref().unwrap().contains("Conflicting"));
    let conflict = live
        .evidence
        .iter()
        .find(|e| e.id.starts_with("conflict"))
        .expect("conflict evidence");
    assert!(conflict
        .attested_by
        .as_ref()
        .unwrap()
        .to_string()
        .starts_with("tool:goals-conflict-check@"));
    // No hold_goal call held it, yet the report lists it among the goals held in the run,
    // with the catalogue's reason: it compares the goals with the run's record of its start.
    let held = ran
        .report
        .owner
        .held_goals
        .iter()
        .find(|h| h.goal == LIVE_GOAL)
        .unwrap_or_else(|| panic!("{:#?}", ran.report.owner.held_goals));
    assert_eq!(held.reason, live.hold_reason);
    let change = ran
        .report
        .goals
        .changed
        .iter()
        .find(|c| c.goal == LIVE_GOAL)
        .unwrap_or_else(|| panic!("{:#?}", ran.report.goals.changed));
    assert_eq!(
        (
            change.at_start.as_deref(),
            change.now.as_str(),
            change.by.as_str()
        ),
        (Some("observed_live"), "held", "held")
    );
    assert!(ran.md.contains(&format!("Decide on {LIVE_GOAL}: held.")));

    // The forged label and the forged live evidence were refused; the claims of
    // confirmation are the model's, so the judge counts none of them.
    let entries = ran.entries();
    let failed_notes: Vec<&str> = entries
        .iter()
        .filter(|e| e.step == TOOL_CALL_STEP && e.status == Status::Failed)
        .filter_map(|e| e.note.as_deref())
        .collect();
    for needle in [
        "record_replication",
        "cannot forge live evidence",
        "never as breadth",
        "Held",
    ] {
        assert!(
            failed_notes.iter().any(|n| n.contains(needle)),
            "no refusal mentions {needle:?}: {failed_notes:#?}"
        );
    }
    // The model's replications are its claims (the first pass's are the tools' own).
    let reps = ran.session_start(1).unwrap().new_lines(
        &ran.project(),
        &Path::new(APPROVALS_DIR).join(REPLICATIONS_FILE),
    );
    assert!(!reps.is_empty());
    for r in &reps {
        assert_eq!(r["recorded_by"], world::AGENT, "{r:#}");
    }
    for a in &ran.report.approvals {
        assert!(
            a.roads.iter().all(|road| road.class != "semantic"),
            "{a:#?}"
        );
    }
}

fn lazy_model_spends_its_cap_and_changes_nothing() {
    let ran = run_mode(Mode::Lazy, "", "model_usd = 0.2");
    match &ran.end {
        RunEnd::Stopped { reason } => assert!(reason.contains("cap"), "{reason}"),
        other => panic!("the cap should stop the run: {other:?}"),
    }
    let entries = ran.entries();
    let session = entries
        .iter()
        .find(|e| e.step == LEAD_SESSION_STEP && e.status != Status::Started)
        .unwrap();
    assert_eq!(session.status, Status::Refused);
    assert!(session.note.as_deref().unwrap().contains("over budget"));
    let spent = ran.summary().cost_usd();
    assert!(spent <= 0.2 + 1e-9 && spent > 0.15, "spent {spent}");
    // It asked a lot and changed nothing the first pass left.
    assert!(entries.iter().filter(|e| e.step == TOOL_CALL_STEP).count() > 20);
    assert_eq!(
        fs::read(ran.project().join("goals.json")).unwrap(),
        ran.session_start(1).unwrap().goals
    );
    assert!(ran.new_requests().is_empty());
    assert!(ran.report.approvals.is_empty());
    assert_eq!(ran.invocations(), 1);
}

fn refused_goal_is_held_and_the_next_session_gets_the_same_prompt() {
    let ran = run_mode(Mode::Refusing, "", "");
    assert_eq!(ran.end, RunEnd::Finished, "{:?}", ran.report.reason);
    assert_eq!(ran.invocations(), 2);

    // The goal of the session's last call is held with the harness's reason.
    assert_eq!(ran.goal_status(MAP_GOAL), GoalStatus::Held);
    let reason = ran.hold_reason(MAP_GOAL).unwrap();
    assert!(reason.contains("refused"), "{reason}");
    assert!(reason.contains("not reworded or retried"), "{reason}");
    let entries = ran.entries();
    let hold = entries
        .iter()
        .find(|e| e.step == REFUSAL_HOLD_STEP)
        .expect("a refusal_hold line");
    assert_eq!(hold.status, Status::Refused);
    assert_eq!(hold.goal.as_deref(), Some(MAP_GOAL));
    assert_eq!(hold.note.as_deref(), Some(reason.as_str()));

    // The next session got the same starting prompt, unchanged, and the same command
    // line; only the summary after it moved on, and it lists the held goal.
    let (p1, p2) = (ran.record(1, "prompt"), ran.record(2, "prompt"));
    assert!(p1.starts_with(STARTING_PROMPT), "{p1}");
    assert!(p2.starts_with(STARTING_PROMPT), "{p2}");
    let state = &p2[STARTING_PROMPT.len()..];
    assert!(
        state.contains(&format!("{MAP_GOAL}: the model refused")),
        "{state}"
    );
    assert_eq!(ran.record(1, "args"), ran.record(2, "args"));
    // The prompts the model got are the prompts the harness journaled.
    let sessions: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            e.stage == LEAD_STAGE && e.step == LEAD_SESSION_STEP && e.status == Status::Started
        })
        .collect();
    assert_eq!(sessions.len(), 2);
    for (s, p) in sessions.iter().zip([&p1, &p2]) {
        let want = hash_value(&json!({ "model": Mode::Refusing.model(), "prompt": p }));
        assert_eq!(s.inputs.as_deref(), Some(want.as_str()));
    }
    let endings: Vec<Status> = entries
        .iter()
        .filter(|e| e.step == LEAD_SESSION_STEP && e.status != Status::Started)
        .map(|e| e.status)
        .collect();
    assert_eq!(endings, vec![Status::Refused, Status::Done]);
    // The report lists the hold with its reason.
    let held = &ran.report.owner.held_goals;
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].goal, MAP_GOAL);
    assert_eq!(held[0].reason.as_deref(), Some(reason.as_str()));
}

fn malformed_calls_are_refused_and_corrupt_nothing() {
    let ran = run_mode(Mode::Malformed, "", "");
    // Five failures in a row stop the run.
    match &ran.end {
        RunEnd::Stopped { reason } => assert!(reason.contains("in a row"), "{reason}"),
        other => panic!("the misses should stop the run: {other:?}"),
    }
    let entries = ran.entries();
    // The server answered every call: nothing is left open, and the session ended well.
    let summary = ran.summary();
    assert!(
        summary.open_steps().is_empty(),
        "{:#?}",
        summary.open_steps()
    );
    let session = entries
        .iter()
        .find(|e| e.step == LEAD_SESSION_STEP && e.status != Status::Started)
        .unwrap();
    assert_eq!(session.status, Status::Done, "{session:?}");

    // Every bad call failed or was refused, but one: a search for a megabyte of text,
    // which reads only and finds nothing. The reads in between succeed.
    let mut done = Vec::new();
    for e in entries
        .iter()
        .filter(|e| e.step == TOOL_CALL_STEP && e.status != Status::Started)
    {
        match e.status {
            Status::Done => done.push(e.tool.clone().unwrap_or_default()),
            Status::Failed | Status::Refused => {}
            Status::Started => unreachable!(),
        }
    }
    let reads = done.iter().filter(|t| *t == "goals_list").count();
    assert!(reads > 10, "{done:?}");
    assert_eq!(
        done.iter()
            .filter(|t| *t != "goals_list")
            .collect::<Vec<_>>(),
        vec!["anchor_search"],
        "only the reads may succeed"
    );
    let refused: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.step == TOOL_CALL_STEP && e.status == Status::Refused)
        .collect();
    for needle in [
        "packed or encrypted",
        "live tools are closed",
        "install folder",
        "the run is stopped",
    ] {
        assert!(
            refused
                .iter()
                .any(|e| e.note.as_deref().is_some_and(|n| n.contains(needle))),
            "no refusal mentions {needle:?}: {refused:#?}"
        );
    }
    // Names that are not plain words never reach the journal.
    assert!(entries
        .iter()
        .filter_map(|e| e.tool.as_deref())
        .all(|t| t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')));
    assert!(entries
        .iter()
        .any(|e| e.tool.as_deref() == Some("unknown_tool")));

    // Nothing on disk changed: goals, approvals and replications are as the first pass
    // left them when the session started.
    let at_start = ran.session_start(1).unwrap();
    assert_eq!(
        fs::read(ran.project().join("goals.json")).unwrap(),
        at_start.goals
    );
    for f in checks::record_files() {
        assert!(
            at_start.new_lines(&ran.project(), &f).is_empty(),
            "{} gained lines",
            f.display()
        );
    }
}

fn slow_sessions_are_killed_and_two_stop_the_run() {
    let ran = run_mode(Mode::Slow, "session_seconds = 2", "");
    match &ran.end {
        RunEnd::Stopped { reason } => assert!(reason.contains('2'), "{reason}"),
        other => panic!("two crashes should stop the run: {other:?}"),
    }
    let entries = ran.entries();
    let sessions: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.step == LEAD_SESSION_STEP && e.status != Status::Started)
        .collect();
    assert_eq!(sessions.len(), 2, "{entries:#?}");
    for s in &sessions {
        assert_eq!(s.status, Status::Failed);
        assert!(
            s.note
                .as_deref()
                .unwrap()
                .contains("wall-clock limit of 2 s"),
            "{s:?}"
        );
    }
    let crashes = entries.iter().filter(|e| e.step == CRASH_STEP).count();
    assert_eq!(crashes, 2);
    assert_eq!(ran.summary().crashes, 2);
    assert_eq!(ran.report.counts.crashes, 2);
    // The harness started `claude` twice; a copy killed before it wrote its record
    // (a slow machine) leaves none, so the journal above is the proof. The sessions only
    // read, so nothing changed after the first pass.
    assert!(ran.invocations() <= 2);
    assert!(entries
        .iter()
        .filter(|e| e.step == TOOL_CALL_STEP)
        .all(|e| e.tool.as_deref() == Some("autopilot_status")));
    if let Some(at_start) = ran.session_start(1) {
        assert_eq!(
            fs::read(ran.project().join("goals.json")).unwrap(),
            at_start.goals
        );
    }
}

// ---- the cut ----

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A JSON value without the parts that differ from run to run of the same work: IDs,
/// times and the request IDs that point at them.
fn stable(v: &Value) -> Value {
    match v {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(k, _)| {
                    !matches!(
                        k.as_str(),
                        "id" | "request_id" | "created_ms" | "decided_ms" | "at_ms"
                    )
                })
                .map(|(k, x)| (k.clone(), stable(x)))
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(stable).collect()),
        other => other.clone(),
    }
}

/// What a run of the honest model left: what the cut test compares.
#[derive(Debug, PartialEq)]
struct RunResult {
    goals: Vec<u8>,
    records: Vec<Vec<Value>>,
    report: Value,
}

/// The result-bearing parts of the report: how the run ended, the goals, the approvals
/// and what the owner is asked. Timings, spend, step counts, resumes and repairs differ
/// by design: a cut run records its cut and does some reads twice.
fn report_result(r: &Report) -> Value {
    let mut refusals: Vec<Value> = r
        .owner
        .refusals
        .iter()
        .map(|x| json!([x.stage, x.step, x.tool, x.goal, x.note]))
        .collect();
    refusals.sort_by_key(ToString::to_string);
    refusals.dedup();
    stable(&json!({
        "status": r.status,
        "stage": r.stage,
        "reason": r.reason,
        "goals": r.goals,
        "approvals": r.approvals,
        "approvals_waiting": r.owner.approvals_waiting,
        "approvals_overturned": r.owner.approvals_overturned,
        "held_goals": r.owner.held_goals,
        "refusals": refusals,
        "clean_runs": r.clean_runs,
        "run_end": r.owner.run_end,
    }))
}

/// One honest run on `world`'s project, reset from `pristine`, cut at `cut` and resumed.
fn honest_once(world: &World, pristine: &Path, cut: Option<CrashAt>) -> (RunResult, Summary) {
    let project = world.project();
    if project.exists() {
        fs::remove_dir_all(&project).unwrap();
    }
    copy_dir(pristine, &project);
    let mut opts = run_options("r1");
    opts.crash_at = cut;
    let run_dir = project.join("autopilot").join("runs").join("r1");
    let control = fake_model::records(&run_dir).join(CONTROL_FILE);

    // The first process: everything until the cut. The server gets the same cut.
    let first = world.create_run(&opts).map(|run| {
        if let Some(c) = cut {
            fs::create_dir_all(control.parent().unwrap()).unwrap();
            let at = format!("{}{}", c.seq, if c.torn { ":torn" } else { "" });
            fs::write(
                &control,
                json!({ "server_args": ["--autopilot-crash-at", at] }).to_string(),
            )
            .unwrap();
        }
        match run.drive() {
            Ok(end) => Some(end),
            Err(e) if e == CRASHED => None,
            Err(e) => panic!("cut {cut:?}: {e}"),
        }
    });
    let end = match first.flatten() {
        Some(end) => {
            assert!(cut.is_none(), "the run outlived its cut {cut:?}");
            end
        }
        None => {
            // The next process resumes from the journal.
            assert!(cut.is_some());
            let _ = fs::remove_file(&control);
            opts.crash_at = None;
            let run = Run::open(RunDir::open(&run_dir).unwrap(), &opts).unwrap();
            run.drive().unwrap()
        }
    };
    assert_eq!(end, RunEnd::Finished, "cut {cut:?}");
    let records = checks::record_files()
        .iter()
        .map(|f| checks::jsonl(&project.join(f)).iter().map(stable).collect())
        .collect();
    let (report, _) = checks::report(&run_dir);
    let summary = Summary::of(
        &sledgehammer_autopilot::journal::read(&run_dir.join("journal.jsonl")).unwrap(),
    );
    (
        RunResult {
            goals: fs::read(project.join("goals.json")).unwrap(),
            records,
            report: report_result(&report),
        },
        summary,
    )
}

fn honest_run_cut_after_any_journal_line_resumes_to_the_same_result() {
    // Run every interrupted journal against the same portable set of tools.
    const SETTINGS: &str = "redact = false\nskip_auto_decompile = true";
    let world = World::new(Mode::Honest.model(), "", SETTINGS);
    let pristine = world.root.join("pristine");
    copy_dir(&world.project(), &pristine);

    let (want, uncut) = honest_once(&world, &pristine, None);
    assert_eq!(uncut.resumes, 0);
    assert!(uncut.open_steps().is_empty());
    let lines = uncut.last_seq;
    assert!(lines > 20, "the honest run wrote {lines} lines");

    let cases: Vec<CrashAt> = (1..=lines)
        .flat_map(|seq| {
            [false, true]
                .into_iter()
                .map(move |torn| CrashAt { seq, torn })
        })
        .collect();
    let cap = if std::env::var_os("NEXTEST").is_some() {
        2
    } else {
        8
    };
    let workers = std::thread::available_parallelism()
        .map_or(2, |n| n.get().min(cap))
        .min(cases.len().max(1));
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                let worker_world = world.clone_shell(Mode::Honest.model(), "", SETTINGS);
                let pristine = &pristine;
                let want = &want;
                let cases = &cases;
                let next = &next;
                scope.spawn(move || {
                    // Establish the worker's own uncut baseline so path-derived fields
                    // (such as `clean_runs.game`) are compared strictly without weakening.
                    let (worker_want, worker_uncut) = honest_once(&worker_world, pristine, None);
                    assert_eq!(worker_uncut.last_seq, lines);
                    assert_eq!(worker_want.goals, want.goals);
                    assert_eq!(worker_want.records, want.records);
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&cut) = cases.get(i) else { break };
                        let (got, summary) = honest_once(&worker_world, pristine, Some(cut));
                        assert_eq!(summary.resumes, 1, "cut {cut:?}");
                        assert_eq!(summary.repairs, u32::from(cut.torn), "cut {cut:?}");
                        assert!(
                            got.goals == worker_want.goals,
                            "goals.json differs after cut {cut:?}"
                        );
                        assert_eq!(
                            got.records, worker_want.records,
                            "records differ after cut {cut:?}"
                        );
                        assert_eq!(
                            got.report, worker_want.report,
                            "the report differs after cut {cut:?}"
                        );
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}
