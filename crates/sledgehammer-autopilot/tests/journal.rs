//! The journal: locked appends, a torn last line, read-back for a resume.

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::json;
use sledgehammer_autopilot::journal::{
    hash_value, read, CrashAt, Follower, Journal, NewEntry, Status, Summary, CRASHED, CRASH_STEP,
    HAZARD_STEP, REPAIR_STEP, RUN_STAGE, TOOL_CALL_STEP,
};

fn journal_in(dir: &tempfile::TempDir) -> (PathBuf, Journal) {
    let path = dir.path().join("journal.jsonl");
    (path.clone(), Journal::new(path))
}

fn tool(name: &str, args: &serde_json::Value, status: Status) -> NewEntry {
    NewEntry::new("S4", TOOL_CALL_STEP, status)
        .tool(name)
        .inputs(hash_value(args))
}

#[test]
fn appends_number_lines_and_read_back_pairs_them() {
    let dir = tempfile::tempdir().unwrap();
    let (path, j) = journal_in(&dir);
    let args = json!({ "goal_id": "player.money" });
    let started = j
        .append(tool("goal_brief", &args, Status::Started).goal(Some("player.money")))
        .unwrap();
    assert_eq!(started.seq, 1);
    let done = j
        .append(
            NewEntry::ending(&started, Status::Done)
                .outputs(hash_value(&json!({"ok": true})))
                .ms(3),
        )
        .unwrap();
    assert_eq!(done.seq, 2);
    assert_eq!(done.inputs, started.inputs);
    assert_eq!(done.goal.as_deref(), Some("player.money"));
    let open = j
        .append(tool("goals_list", &json!({}), Status::Started))
        .unwrap();

    let back = read(&path).unwrap();
    assert_eq!(back.entries.len(), 3);
    assert!(back.torn.is_none());
    let s = Summary::of(&back);
    assert_eq!((s.started, s.done), (2, 1));
    let steps = s.open_steps();
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0].seq, open.seq);
    assert_eq!(s.work().len(), 1);

    // Every line is one JSON object with the documented fields.
    let text = fs::read_to_string(&path).unwrap();
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(first["status"], "started");
    assert_eq!(first["stage"], "S4");
    assert!(first["inputs"].as_str().unwrap().starts_with("sha256:"));
}

#[test]
fn a_torn_last_line_is_tolerated_reported_and_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let (path, j) = journal_in(&dir);
    j.append(NewEntry::new(RUN_STAGE, "start", Status::Done))
        .unwrap();
    j.append(tool("goals_list", &json!({}), Status::Started))
        .unwrap();
    // The writer died halfway through a line.
    let half: &[u8] = br#"{"seq":3,"stage":"S4","step":"tool_c"#;
    let mut f = fs::OpenOptions::new().append(true).open(&path).unwrap();
    f.write_all(half).unwrap();
    drop(f);

    let back = read(&path).unwrap();
    assert_eq!(back.entries.len(), 2);
    let torn = back.torn.expect("torn line reported");
    assert_eq!(torn.bytes, half.len() as u64);
    let mut follower = Follower::new(path.clone());
    assert_eq!(follower.refresh().unwrap().entries, 2);
    assert!(follower.summary().torn.is_some());

    // The next append drops the torn bytes and says so.
    let e = j
        .append(tool("goals_list", &json!({}), Status::Started))
        .unwrap();
    assert_eq!(e.seq, 4);
    let back = read(&path).unwrap();
    assert!(back.torn.is_none());
    assert_eq!(back.entries[2].step, REPAIR_STEP);
    assert_eq!(back.entries[2].seq, 3);
    let s = Summary::of(&back);
    assert_eq!(s.repairs, 1);
    // The follower had stopped before the torn bytes, so it reads on cleanly.
    assert_eq!(follower.refresh().unwrap().entries, 4);
    assert!(follower.summary().torn.is_none());
}

#[test]
fn a_corrupt_or_edited_journal_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let (path, j) = journal_in(&dir);
    j.append(NewEntry::new(RUN_STAGE, "start", Status::Done))
        .unwrap();
    let good = fs::read_to_string(&path).unwrap();

    fs::write(&path, format!("{good}not json\n")).unwrap();
    assert!(read(&path).is_err());
    assert!(j
        .append(NewEntry::new(RUN_STAGE, "x", Status::Done))
        .is_err());

    // A gap in seq.
    fs::write(&path, good.replace("\"seq\":1", "\"seq\":2")).unwrap();
    assert!(read(&path).unwrap_err().contains("gap"));

    // An unknown field.
    fs::write(&path, good.replace("\"seq\":1", "\"seq\":1,\"extra\":true")).unwrap();
    assert!(read(&path).is_err());

    // A missing journal reads as empty.
    fs::remove_file(&path).unwrap();
    assert!(read(&path).unwrap().entries.is_empty());
}

#[test]
fn concurrent_appends_keep_one_unbroken_sequence() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("journal.jsonl");
    let threads = 4;
    let per = 25;
    let path = Arc::new(path);
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let path = Arc::clone(&path);
            std::thread::spawn(move || {
                // Each thread is its own writer, as the harness and the server are.
                let j = Journal::new((*path).clone());
                for i in 0..per {
                    j.append(
                        NewEntry::new("S4", TOOL_CALL_STEP, Status::Done)
                            .tool("goals_list")
                            .note(format!("writer {t} line {i}")),
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    let back = read(&path).unwrap();
    assert_eq!(back.entries.len(), threads * per);
    for (i, e) in back.entries.iter().enumerate() {
        assert_eq!(e.seq, i as u64 + 1);
    }
}

#[test]
fn read_back_answers_what_a_resume_needs() {
    let dir = tempfile::tempdir().unwrap();
    let (path, j) = journal_in(&dir);
    for i in 0..3 {
        let s = j
            .append(tool(
                "verify_candidates",
                &json!({ "i": i }),
                Status::Started,
            ))
            .unwrap();
        j.append(NewEntry::ending(&s, Status::Failed).note("no match"))
            .unwrap();
    }
    j.append(
        NewEntry::new("S4", "lead_turn", Status::Done)
            .cost_usd(0.125)
            .note("model spend"),
    )
    .unwrap();
    j.append(NewEntry::new("S4", "lead_turn", Status::Done).cost_usd(0.25))
        .unwrap();
    j.append(NewEntry::new("S6", CRASH_STEP, Status::Done).note("the game closed"))
        .unwrap();
    // A refusal is not a miss and does not reset the count.
    let s = j
        .append(tool("live_status", &json!({}), Status::Started))
        .unwrap();
    j.append(NewEntry::ending(&s, Status::Refused)).unwrap();

    let summary = Summary::of(&read(&path).unwrap());
    // The two lead turns succeeded, which reset the misses.
    assert_eq!(summary.consecutive_misses, 0);
    assert_eq!(summary.cost_micro_usd, 375_000);
    assert!((summary.cost_usd() - 0.375).abs() < 1e-9);
    assert_eq!(summary.crashes, 1);
    assert_eq!(summary.refused, 1);
    assert!(summary.open_steps().is_empty());

    for i in 3..5 {
        let s = j
            .append(tool(
                "verify_candidates",
                &json!({ "i": i }),
                Status::Started,
            ))
            .unwrap();
        j.append(NewEntry::ending(&s, Status::Failed)).unwrap();
    }
    j.append(NewEntry::new("S6", HAZARD_STEP, Status::Done).note("an online prompt"))
        .unwrap();
    let summary = Summary::of(&read(&path).unwrap());
    assert_eq!(summary.consecutive_misses, 2);
    assert_eq!(summary.hazards, vec!["an online prompt".to_owned()]);
    // The outcome leaves out how the run was driven, and keeps what it did.
    let outcome = summary.outcome();
    assert_eq!(outcome.work.len(), summary.work().len());
    assert_eq!(outcome.cost_micro_usd, 375_000);
}

#[test]
fn bad_entries_are_refused_before_they_reach_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let (path, j) = journal_in(&dir);
    assert!(j.append(NewEntry::new("S 4", "x", Status::Done)).is_err());
    assert!(j.append(NewEntry::new("S4", "", Status::Done)).is_err());
    assert!(j
        .append(NewEntry::new("S4", "x", Status::Done).inputs("sha256:zz".into()))
        .is_err());
    assert!(j
        .append(NewEntry::new("S4", "x", Status::Done).cost_usd(f64::NAN))
        .is_err());
    assert!(j
        .append(NewEntry::new("S4", "x", Status::Done).cost_usd(-1.0))
        .is_err());
    assert!(read(&path).unwrap().entries.is_empty());
    // A long note is cut, not refused.
    let e = j
        .append(NewEntry::new("S4", "x", Status::Done).note("n".repeat(5000)))
        .unwrap();
    assert_eq!(e.note.unwrap().chars().count(), 600);
}

#[test]
fn the_crash_seam_leaves_a_clean_cut_or_a_torn_line() {
    for torn in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (path, mut j) = journal_in(&dir);
        j.set_crash_at(Some(CrashAt { seq: 2, torn }));
        j.append(NewEntry::new(RUN_STAGE, "start", Status::Done))
            .unwrap();
        let err = j
            .append(NewEntry::new(RUN_STAGE, "x", Status::Done))
            .unwrap_err();
        assert_eq!(err, CRASHED);
        assert_eq!(
            j.append(NewEntry::new(RUN_STAGE, "y", Status::Done))
                .unwrap_err(),
            CRASHED
        );
        let back = read(&path).unwrap();
        assert_eq!(back.entries.len(), 1);
        assert_eq!(back.torn.is_some(), torn);
    }
}
