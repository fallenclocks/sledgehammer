//! The owner's live commands: `consent`, `supervised`, `trust`, `saves`, and the live
//! section of the report, on generated fixtures. Nothing launches.

use crate::common;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use common::World;
use serde_json::Value;
use sledgehammer_autopilot::consent::{self, Basis, ConsentRequest, CONSENT_REQUEST_SCHEMA};
use sledgehammer_autopilot::fence::LaunchCondition;
use sledgehammer_autopilot::launch::{LauncherKind, SessionKind};
use sledgehammer_autopilot::live_session::{
    self, BackupRecord, ConsentRecord, LauncherRecord, SessionRecord, LIVE_SESSION_SCHEMA,
};
use sledgehammer_autopilot::rundir::{write_json_atomic, RunDir};
use sledgehammer_autopilot::saves::{self, SaveDir};

fn autopilot(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A finished run of the world's mission (no model, no live play).
fn new_run(w: &World) -> RunDir {
    let out = autopilot(&w.root, &["run"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    RunDir::latest(&w.project).unwrap().unwrap()
}

fn request(id: &str, now: u64, expires: u64) -> ConsentRequest {
    ConsentRequest {
        schema: CONSENT_REQUEST_SCHEMA.to_owned(),
        id: id.to_owned(),
        created_ms: now,
        expires_ms: expires,
        session: 1,
        kind: SessionKind::Trace,
        game: "Game.exe".to_owned(),
        reason: "trace the save menu".to_owned(),
        launch_conditions: vec![
            LaunchCondition::GatePreflight,
            LaunchCondition::AskOwnerFirst,
        ],
        basis: Basis::Ask,
    }
}

/// Session `n`'s record, as the driver writes it.
fn record(n: u32, answer: Option<consent::Answer>, by: Option<&str>) -> SessionRecord {
    SessionRecord {
        schema: LIVE_SESSION_SCHEMA.to_owned(),
        n,
        kind: SessionKind::Trace,
        consent: ConsentRecord {
            basis: Basis::Ask,
            request_id: Some(format!("c{n}-1")),
            answer,
            by: by.map(str::to_owned),
        },
        preflight: Vec::new(),
        backup: BackupRecord {
            id: None,
            why: "[settings] save_backup is false".into(),
        },
        launcher: LauncherRecord {
            kind: LauncherKind::Program,
            command: vec!["launcher".into()],
        },
        selftest_out: Some(format!("live/out-{n}")),
        launch_conditions: vec![LaunchCondition::StoryModeOnly],
        started_ms: Some(1_000),
        link_up_ms: Some(2_000),
        ended_ms: Some(61_000),
        end_reason: Some("crash".into()),
        crashed: true,
        reason: "trace".into(),
        end_note: None,
        exit_code: Some(3),
        game_pid: None,
    }
}

fn write_record(dir: &RunDir, r: &SessionRecord) {
    let path = live_session::record_path(dir, r.n);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    write_json_atomic(&path, r).unwrap();
}

#[test]
fn the_owner_answers_a_consent_request_from_the_command_line() {
    let w = World::new("Game.exe");
    let dir = new_run(&w);
    let id = dir.id().to_owned();

    // Nothing to answer yet.
    let out = autopilot(&w.root, &["consent", "--yes", "--request", "c1-7"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("no open consent request"),
        "{}",
        stderr(&out)
    );

    let now = sledgehammer_autopilot::now_ms();
    write_json_atomic(
        &consent::request_path(&dir),
        &request("c1-7", now, now + 600_000),
    )
    .unwrap();
    for (args, says) in [
        (&["consent"][..], "--yes or --no"),
        (&["consent", "--yes"][..], "--request"),
        (
            &["consent", "--no", "--request", "stale"][..],
            "no longer open",
        ),
        (&["consent", "--yes", "--no"][..], "--yes or --no"),
        (
            &["consent", "--yes", "--by", "tool:desktop@1"][..],
            "tool check",
        ),
        (
            &["consent", "--yes", "--by", "model:claude-opus-5-5"][..],
            "model approval",
        ),
        (
            &["consent", "--yes", "--by", "agent:claude-code"][..],
            "only a person",
        ),
    ] {
        let out = autopilot(&w.root, args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(stderr(&out).contains(says), "{args:?}: {}", stderr(&out));
    }
    assert!(!consent::answer_path(&dir).exists());

    let status = json_of(&autopilot(&w.root, &["status", "--run", &id]));
    assert_eq!(status["consent_request"]["id"], "c1-7");
    let v = json_of(&autopilot(
        &w.root,
        &["consent", "--yes", "--run", &id, "--request", "c1-7"],
    ));
    assert_eq!(v["request_id"], "c1-7", "{v}");
    assert_eq!(v["answer"], "yes");
    assert_eq!(v["by"], "person:owner");
    let answer: Value =
        serde_json::from_slice(&fs::read(consent::answer_path(&dir)).unwrap()).unwrap();
    assert_eq!(answer["schema"], consent::CONSENT_ANSWER_SCHEMA);
    assert_eq!(answer["request_id"], "c1-7");
    assert_eq!(answer["by"], "person:owner");
    let read = consent::read_answer(&dir).unwrap().unwrap();
    assert_eq!(read.answer, consent::Answer::Yes);

    // One answer per request.
    let again = autopilot(&w.root, &["consent", "--no", "--request", "c1-7"]);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        stderr(&again).contains("already has an answer"),
        "{}",
        stderr(&again)
    );

    // An expired request is not answered.
    fs::remove_file(consent::answer_path(&dir)).unwrap();
    write_json_atomic(
        &consent::request_path(&dir),
        &request("c2-8", now - 10, now - 5),
    )
    .unwrap();
    let late = autopilot(
        &w.root,
        &["consent", "--no", "--by", "the-owner", "--request", "c2-8"],
    );
    assert_eq!(late.status.code(), Some(1));
    assert!(stderr(&late).contains("expired"), "{}", stderr(&late));
    assert!(!consent::answer_path(&dir).exists());

    // The report names the lapsed request.
    let report = json_of(&autopilot(&w.root, &["report", "--run", &id, "--json"]));
    assert_eq!(report["live"]["consent_request"]["id"], "c2-8", "{report}");
    assert_eq!(report["live"]["consent_request"]["expired"], true);
}

#[test]
fn a_supervised_verdict_needs_a_session_the_owner_said_yes_to() {
    let w = World::new("Game.exe");
    let dir = new_run(&w);

    // No session yet: refused.
    let out = autopilot(&w.root, &["supervised", "--pass"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("no live session"), "{}", stderr(&out));

    // A session that started unasked (standing consent) does not count either.
    let mut unasked = record(1, None, None);
    unasked.consent.basis = Basis::Standing;
    unasked.consent.request_id = None;
    write_record(&dir, &unasked);
    assert_eq!(
        autopilot(&w.root, &["supervised", "--pass"]).status.code(),
        Some(1)
    );

    // A session the owner said yes to.
    write_record(
        &dir,
        &record(2, Some(consent::Answer::Yes), Some("person:owner")),
    );
    let out = autopilot(&w.root, &["supervised", "--pass", "--by", "tool:x@1"]);
    assert_eq!(out.status.code(), Some(1));
    let v = json_of(&autopilot(
        &w.root,
        &[
            "supervised",
            "--pass",
            "--note",
            "watched   the whole\nsession",
        ],
    ));
    assert_eq!(v["verdict"], "pass", "{v}");
    assert_eq!(v["by"], "person:owner");
    assert_eq!(v["standing_consent_earned"], true);

    let trust = json_of(&autopilot(&w.root, &["trust"]));
    assert_eq!(trust["standing_consent_earned"], true, "{trust}");
    let runs = trust["supervised_runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["run_id"], dir.id());
    assert_eq!(runs[0]["note"], "watched the whole session");
    // Clean runs do not count supervised lines.
    assert_eq!(trust["trust"]["clean_runs"], 0, "{trust}");

    // A later fail takes standing consent back.
    let v = json_of(&autopilot(&w.root, &["supervised", "--fail"]));
    assert_eq!(v["standing_consent_earned"], false, "{v}");
    let trust = json_of(&autopilot(&w.root, &["trust"]));
    assert_eq!(trust["supervised_runs"].as_array().unwrap().len(), 2);
    assert_eq!(trust["standing_consent_earned"], false);

    // The report lists the sessions.
    let report = json_of(&autopilot(
        &w.root,
        &["report", "--run", dir.id(), "--json"],
    ));
    let sessions = report["live"]["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2, "{report}");
    assert_eq!(sessions[1]["consent_basis"], "ask");
    assert_eq!(sessions[1]["answered_by"], "person:owner");
    assert_eq!(sessions[1]["duration_ms"], 60_000);
    assert_eq!(sessions[1]["end_reason"], "crash");
    assert_eq!(sessions[1]["crashed"], true);
    let md = String::from_utf8_lossy(&autopilot(&w.root, &["report", "--run", dir.id()]).stdout)
        .into_owned();
    assert!(md.contains("## Live sessions"), "{md}");
    assert!(md.contains("2 live session(s) ran; 2 crashed."), "{md}");
}

#[test]
fn saves_are_listed_and_restored_from_the_command_line() {
    let w = World::new("Game.exe");
    let saves_dir = w.root.join("docs").join("Saves");
    w.write_mission(&format!(
        "[live]\nsave_dirs = [{:?}]\n",
        saves_dir.display().to_string()
    ));
    let dir = new_run(&w);
    fs::create_dir_all(&saves_dir).unwrap();
    fs::write(saves_dir.join("one.sav"), b"first").unwrap();
    let m = saves::backup(
        &dir,
        &[SaveDir {
            given: saves_dir.display().to_string(),
            expanded: Ok(saves_dir.clone()),
        }],
        Some(1),
        5,
    )
    .unwrap();

    let list = json_of(&autopilot(&w.root, &["saves", "list"]));
    assert_eq!(list["backups"][0]["id"], m.id.as_str(), "{list}");
    assert_eq!(list["backups"][0]["complete"], true);
    assert_eq!(list["backups"][0]["session"], 1);

    fs::write(saves_dir.join("one.sav"), b"second").unwrap();
    let out = autopilot(&w.root, &["saves", "restore", "--backup", &m.id]);
    let v = json_of(&out);
    assert_eq!(out.status.code(), Some(0), "{v}");
    assert_eq!(v["restored"]["files"], 1);
    assert_eq!(v["restored"]["replaced"], 1);
    assert_eq!(fs::read(saves_dir.join("one.sav")).unwrap(), b"first");

    for args in [
        &["saves", "restore"][..],
        &["saves", "restore", "--backup", "no-such-backup"][..],
        &["saves", "restore", "--backup", "../x"][..],
        &["saves", "wipe"][..],
        &["saves"][..],
    ] {
        assert_eq!(autopilot(&w.root, args).status.code(), Some(1), "{args:?}");
    }
}

#[test]
fn failed_startup_never_earns_standing_consent() {
    let w = World::new("Game.exe");
    let dir = new_run(&w);
    let mut r = record(1, Some(consent::Answer::Yes), Some("person:owner"));
    for reason in [
        "wrong_build",
        "boot_timeout",
        "input_guard_unavailable",
        "launch_failed",
    ] {
        r.end_reason = Some(reason.into());
        write_record(&dir, &r);
        assert!(
            !live_session::has_owner_yes_session(&dir).unwrap(),
            "{reason}"
        );
    }
    r.end_reason = Some("crash".into());
    r.link_up_ms = None;
    write_record(&dir, &r);
    assert!(!live_session::has_owner_yes_session(&dir).unwrap());
}
