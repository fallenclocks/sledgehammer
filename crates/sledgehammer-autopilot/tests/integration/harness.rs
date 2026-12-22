//! The harness drives a run through its stages, halts it, and resumes it from its
//! journal to the same result after a cut at any line.

use crate::common;
use std::fs;
use std::path::Path;

use common::{hazard, marker_pack, title, World};
use sledgehammer_autopilot::harness::{
    resumable_run, Run, RunEnd, RunOptions, LEAD_SESSION_STEP, PLAYBOOK_STEP,
};
use sledgehammer_autopilot::journal::{self, CrashAt, Status, Summary, CRASHED};
use sledgehammer_autopilot::recon::mcp_server_file;
use sledgehammer_autopilot::report::{self, GOALS_AT_START_FILE};
use sledgehammer_autopilot::rundir::{Flag, RunDir, RunStatus};

fn opts(tools: &Path) -> RunOptions {
    let mut o = RunOptions::new(tools.to_path_buf());
    o.min_free_bytes = 0;
    o
}

fn summary(run: &Run) -> Summary {
    run.summary().unwrap()
}

#[test]
fn a_none_run_goes_from_preflight_to_finish() {
    let w = World::new("Game.exe");
    let run = Run::create(&w.mission(), &opts(&w.root)).unwrap();
    let end = run.drive().unwrap();
    assert_eq!(end, RunEnd::Finished);
    let s = summary(&run);
    let steps: Vec<(String, String, Status)> = journal::read(run.journal().path())
        .unwrap()
        .entries
        .into_iter()
        .map(|e| (e.stage, e.step, e.status))
        .collect();
    // The first pass wraps its own steps in the `playbook` step: index, load goals,
    // then one `anchors` step per goal (the fixture's goals have no candidates).
    let want_head: Vec<(String, String, Status)> = [
        ("run", "start", Status::Done),
        ("S0", "preflight", Status::Started),
        ("S0", "preflight", Status::Done),
        ("S1", "recon", Status::Started),
        ("S1", "recon", Status::Done),
        ("S2", PLAYBOOK_STEP, Status::Started),
        ("S2", "index", Status::Started),
        ("S2", "index", Status::Done),
        ("S3", "load_goals", Status::Started),
        ("S3", "load_goals", Status::Done),
    ]
    .iter()
    .map(|(a, b, c)| ((*a).to_owned(), (*b).to_owned(), *c))
    .collect();
    assert_eq!(steps[..want_head.len()], want_head[..]);
    let tail = &steps[want_head.len()..];
    assert_eq!(
        tail[tail.len() - 2..],
        [
            ("S2".to_owned(), PLAYBOOK_STEP.to_owned(), Status::Done),
            ("run".to_owned(), "finish".to_owned(), Status::Done),
        ]
    );
    assert!(tail[..tail.len() - 2]
        .iter()
        .all(|(stage, step, _)| stage == "S4" && step == "anchors"));
    assert!(s.open_steps().is_empty());

    let dir = run.dir();
    let state = dir.read_state().unwrap();
    assert_eq!(state.status, RunStatus::Finished);
    assert!(state.finished_ms.is_some());
    assert!(dir.recon_path().is_file());
    // The mission copy is the resolved mission.
    let copy = sledgehammer_autopilot::mission::Mission::load(&dir.mission_path()).unwrap();
    assert_eq!(copy, w.mission());
    // `latest` names it; a finished run is not resumed.
    assert_eq!(RunDir::latest(&w.project).unwrap().unwrap().id(), dir.id());
    assert!(resumable_run(&w.project).unwrap().is_none());
    drop(run);
    let again = Run::open(RunDir::latest(&w.project).unwrap().unwrap(), &opts(&w.root));
    assert!(again.unwrap_err().contains("finished"));
}

#[test]
fn only_one_process_drives_a_run() {
    let w = World::new("Game.exe");
    let run = Run::create(&w.mission(), &opts(&w.root)).unwrap();
    let dir = run.dir().clone();
    let err = Run::open(dir.clone(), &opts(&w.root)).unwrap_err();
    assert!(err.contains("another"), "{err}");
    drop(run);
    Run::open(dir, &opts(&w.root)).unwrap();
}

#[test]
fn pause_then_resume_clears_the_flag_and_finishes() {
    let w = World::new("Game.exe");
    let run = Run::create(&w.mission(), &opts(&w.root)).unwrap();
    run.dir().set_flag(Flag::Pause, "test").unwrap();
    let end = run.drive().unwrap();
    assert!(matches!(end, RunEnd::Paused { .. }), "{end:?}");
    assert_eq!(end.exit_code(), 2);
    let dir = run.dir().clone();
    assert_eq!(dir.read_state().unwrap().status, RunStatus::Paused);
    drop(run);

    assert_eq!(resumable_run(&w.project).unwrap().unwrap().id(), dir.id());
    let run = Run::open(dir.clone(), &opts(&w.root)).unwrap();
    assert!(!dir.flags().pause);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    assert_eq!(summary(&run).resumes, 1);
}

#[test]
fn the_stop_flag_stops_for_good() {
    let w = World::new("Game.exe");
    let run = Run::create(&w.mission(), &opts(&w.root)).unwrap();
    run.dir().set_flag(Flag::Stop, "test").unwrap();
    let end = run.drive().unwrap();
    assert_eq!(
        end,
        RunEnd::Stopped {
            reason: "the owner stopped the run".into()
        }
    );
    let dir = run.dir().clone();
    drop(run);
    assert!(Run::open(dir, &opts(&w.root)).is_err());
    assert!(resumable_run(&w.project).unwrap().is_none());
}

#[test]
fn a_failed_preflight_stops_the_run() {
    let w = World::new("Game.exe");
    let mission = w.mission();
    fs::remove_file(&w.exe).unwrap();
    let run = Run::create(&mission, &opts(&w.root)).unwrap();
    match run.drive().unwrap() {
        RunEnd::Stopped { reason } => assert!(reason.contains("preflight failed: exe"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert!(summary(&run).finished("S0", "preflight", Status::Failed));
}

/// Directions that press another key than the game's shipped files bind stop the run before
/// a launch is spent on them, unless the mission turns the check off.
#[test]
fn directions_with_the_wrong_key_stop_the_run_before_a_launch() {
    let w = World::new("Game.exe");
    fs::write(
        w.exe.parent().unwrap().join("inputUserMappings.xml"),
        r#"<mapping name="OpenInventoryMenu_Button" type="Button">
<button id="IK_I" />
</mapping>"#,
    )
    .unwrap();
    let directions = w.root.join("directions.json");
    let live = |more: &str| {
        w.write_mission(&format!(
            "[live]\nconsent = \"ask\"\nlauncher = {:?}\nsave_dirs = [{:?}]\ndirections = {:?}\n{more}",
            common::fake_launcher().to_str().unwrap(),
            w.root.join("saves").to_str().unwrap(),
            directions.to_str().unwrap(),
        ));
        w.mission()
    };
    let press = |key: &str| {
        let d = serde_json::json!({
            "schema": "sledgehammer.run-directions/1", "id": "keys", "version": 1,
            "maintained_in": "a test", "game": { "title": "keys", "exe": "Game.exe" },
            "mode": "Single player.",
            "states": [
                { "id": "world", "looks_like": "The world." },
                { "id": "inventory", "looks_like": "The inventory." }
            ],
            "start": "world",
            "actions": [{
                "id": "inventory.open", "from": "world", "to": "inventory",
                "steps": [{ "press": key }], "settle_ms": 500
            }],
            "wishes": [], "values": []
        });
        fs::write(&directions, d.to_string()).unwrap();
    };
    let keys = |more: &str| {
        let pre = sledgehammer_autopilot::recon::preflight(&live(more), &w.root, 0);
        pre.checks
            .into_iter()
            .find(|c| c.name == "keys")
            .map(|c| (c.ok, c.detail))
            .unwrap()
    };

    press("O");
    let (ok, why) = keys("");
    assert!(!ok);
    assert!(
        why.contains("inventory.open presses O, and the game's files say I"),
        "{why}"
    );
    assert!(keys("check_keys = false").0);
    press("I");
    assert!(keys("").0);
}

#[test]
fn a_model_backend_needs_the_mcp_server_next_to_the_harness() {
    let w = World::new("Game.exe");
    w.write_mission(&common::fake_model(""));
    let tools = w.root.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let run = Run::create(&w.mission(), &opts(&tools)).unwrap();
    match run.drive().unwrap() {
        RunEnd::Stopped { reason } => assert!(reason.contains("mcp_server"), "{reason}"),
        other => panic!("{other:?}"),
    }
    drop(run);

    fs::write(tools.join(mcp_server_file()), b"").unwrap();
    let run = Run::create(&w.mission(), &opts(&tools)).unwrap();
    common::script(run.dir().path(), 0, &common::ok_result(0.5), 0);
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    assert!(summary(&run).finished("S4", LEAD_SESSION_STEP, Status::Done));
}

#[test]
fn a_pack_that_refuses_all_stops_the_run_after_recon() {
    let w = World::new("Game.exe");
    w.install_file("engine.marker");
    let pack = w.root.join("refuse.json");
    fs::write(
        &pack,
        marker_pack(
            "fixture",
            &title("fixture-game", "Game.exe", "target"),
            &hazard("everything", r#""*""#, "refuse_all"),
        ),
    )
    .unwrap();
    let mut o = opts(&w.root);
    o.extra_packs = vec![pack];
    let run = Run::create(&w.mission(), &o).unwrap();
    match run.drive().unwrap() {
        RunEnd::Stopped { reason } => assert!(reason.contains("hazard"), "{reason}"),
        other => panic!("{other:?}"),
    }
    // The pack was copied into the run, so a resume would read the same packs.
    assert!(run.dir().path().join("packs/01-refuse.json").is_file());
    assert!(run.recon().unwrap().refuses_all().is_some());
}

/// What each finished stage did: stage, step, how it ended, its output digest.
type Done = Vec<(String, String, Status, Option<String>)>;

/// Drives a run with a crash at line `cut` (torn or clean), resumes it, and returns
/// what it did, its `recon.json` and `goals-at-start.json`, and its journal's length.
/// `None` cuts nothing.
fn cut_and_resume(cut: Option<CrashAt>) -> (Done, Vec<u8>, Vec<u8>, u64) {
    let w = World::new("Game.exe");
    let mut o = opts(&w.root);
    o.run_id = Some("r1".into());
    o.crash_at = cut;
    match Run::create(&w.mission(), &o) {
        Ok(run) => match run.drive() {
            Ok(end) => assert!(cut.is_none(), "the cut at {cut:?} never fired: {end:?}"),
            Err(e) => assert_eq!(e, CRASHED),
        },
        Err(e) => assert_eq!(e, CRASHED),
    }
    if cut.is_some() {
        o.crash_at = None;
        let dir = resumable_run(&w.project).unwrap().expect("a resumable run");
        let run = Run::open(dir, &o).unwrap();
        assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    }
    let dir = RunDir::open_id(&w.project, "r1").unwrap();
    let s = Summary::of(&journal::read(&dir.journal_path()).unwrap());
    assert!(s.open_steps().is_empty());
    // The world's paths differ from test to test, and so do the stages' input
    // digests; what each stage did does not.
    let work = s
        .work()
        .iter()
        .map(|w| {
            (
                w.key.stage.clone(),
                w.key.step.clone(),
                w.status,
                w.outputs.clone(),
            )
        })
        .collect();
    (
        work,
        fs::read(dir.recon_path()).unwrap(),
        fs::read(dir.path().join(GOALS_AT_START_FILE)).unwrap(),
        s.last_seq,
    )
}

#[test]
fn a_run_cut_at_any_line_resumes_to_the_same_result() {
    let (want, want_recon, want_start, lines) = cut_and_resume(None);
    assert!(want.len() > 3, "{want:?}");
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
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&cut) = cases.get(i) else { break };
                    let (got, recon, start, _) = cut_and_resume(Some(cut));
                    assert_eq!(got, want, "cut at line {} (torn {})", cut.seq, cut.torn);
                    assert_eq!(
                        recon, want_recon,
                        "recon.json after a cut at {} (torn {})",
                        cut.seq, cut.torn
                    );
                    // Recorded before the first line and never again: a resume after the goals
                    // were loaded does not record them as the start.
                    assert_eq!(
                        start, want_start,
                        "goals-at-start.json after a cut at {} (torn {})",
                        cut.seq, cut.torn
                    );
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
    });
}

/// The goals at the start are recorded when the run is created, before its first step,
/// and a resume keeps that record even when the run changed the goals before it was cut.
#[test]
fn the_goals_at_start_are_recorded_once_and_kept_on_resume() {
    let w = World::new("Game.exe");
    let mut o = opts(&w.root);
    o.run_id = Some("r1".into());
    // Cut at the line after `load_goals` ended: goals.json holds the loaded goals.
    let load_done = {
        let probe = World::new("Game.exe");
        let run = Run::create(&probe.mission(), &opts(&probe.root)).unwrap();
        run.drive().unwrap();
        journal::read(run.journal().path())
            .unwrap()
            .entries
            .iter()
            .find(|e| e.step == "load_goals" && e.status == Status::Done)
            .unwrap()
            .seq
    };
    o.crash_at = Some(CrashAt {
        seq: load_done + 1,
        torn: false,
    });
    let run = Run::create(&w.mission(), &o).unwrap();
    let dir = run.dir().clone();
    let first = fs::read(dir.path().join(GOALS_AT_START_FILE)).unwrap();
    assert_eq!(run.drive().unwrap_err(), CRASHED);
    drop(run);
    let loaded = report::goals_before_run(&w.project).unwrap().unwrap();
    assert!(!loaded.goals.is_empty());

    o.crash_at = None;
    let run = Run::open(dir.clone(), &o).unwrap();
    assert_eq!(run.drive().unwrap(), RunEnd::Finished);
    assert_eq!(
        fs::read(dir.path().join(GOALS_AT_START_FILE)).unwrap(),
        first
    );
    let start = report::read_goals_at_start(&dir).unwrap().unwrap();
    assert_eq!(start.run_id, "r1");
    assert!(
        start.goals.is_empty(),
        "the project had no goals.json: {start:?}"
    );
    // The report counts every goal as added by the run.
    let built = report::build(&dir, &[]).unwrap();
    assert!(built.goals.start_recorded);
    assert!(built.goals.at_start.is_empty());
    assert_eq!(built.goals.changed.len(), loaded.goals.len());
    assert!(built.goals.changed.iter().all(|c| c.by == "added"));
}
