// Tests of the Autopilot view, in the accessibility-tree style of the rest of `ui.rs`.
use super::*;
use crate::autopilot as run;
use serde_json::json;
use std::{fs, path::Path, time::Duration};

/// A 16 by 8 gradient, written by an encoder for this test. Not a picture of anything.
const GRADIENT_JPEG: &[u8] = &[
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x14, 0x0e, 0x0f, 0x12, 0x0f, 0x0d, 0x14,
    0x12, 0x10, 0x12, 0x17, 0x15, 0x14, 0x18, 0x1e, 0x32, 0x21, 0x1e, 0x1c, 0x1c, 0x1e, 0x3d, 0x2c,
    0x2e, 0x24, 0x32, 0x49, 0x40, 0x4c, 0x4b, 0x47, 0x40, 0x46, 0x45, 0x50, 0x5a, 0x73, 0x62, 0x50,
    0x55, 0x6d, 0x56, 0x45, 0x46, 0x64, 0x88, 0x65, 0x6d, 0x77, 0x7b, 0x81, 0x82, 0x81, 0x4e, 0x60,
    0x8d, 0x97, 0x8c, 0x7d, 0x96, 0x73, 0x7e, 0x81, 0x7c, 0xff, 0xdb, 0x00, 0x43, 0x01, 0x15, 0x17,
    0x17, 0x1e, 0x1a, 0x1e, 0x3b, 0x21, 0x21, 0x3b, 0x7c, 0x53, 0x46, 0x53, 0x7c, 0x7c, 0x7c, 0x7c,
    0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c,
    0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c,
    0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0x7c, 0xff, 0xc0,
    0x00, 0x11, 0x08, 0x00, 0x08, 0x00, 0x10, 0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11,
    0x01, 0xff, 0xc4, 0x00, 0x1f, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0a, 0x0b, 0xff, 0xc4, 0x00, 0xb5, 0x10, 0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04, 0x03, 0x05,
    0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7d, 0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21,
    0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23,
    0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a,
    0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a,
    0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
    0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7,
    0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5,
    0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1,
    0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xff, 0xc4, 0x00, 0x1f, 0x01, 0x00, 0x03,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0xff, 0xc4, 0x00, 0xb5, 0x11, 0x00,
    0x02, 0x01, 0x02, 0x04, 0x04, 0x03, 0x04, 0x07, 0x05, 0x04, 0x04, 0x00, 0x01, 0x02, 0x77, 0x00,
    0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71, 0x13,
    0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0, 0x15,
    0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26, 0x27,
    0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88,
    0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
    0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4,
    0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
    0xfa, 0xff, 0xda, 0x00, 0x0c, 0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00, 0xad,
    0x0d, 0x5f, 0x86, 0x8a, 0x2b, 0x86, 0xa1, 0xea, 0x55, 0x3f, 0xff, 0xd9,
];

const RUN: &str = "20261219T061530Z-01";

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    run: PathBuf,
}

fn project() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let (root, _) = crate::fixture::fixture(tmp.path(), 0);
    let run = run::runs_root(&root).join(RUN);
    Fixture {
        _tmp: tmp,
        root,
        run,
    }
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn journal_line(seq: u64, step: &str, status: &str, cost: Option<f64>) -> String {
    let mut v = json!({"seq": seq, "stage": "S4", "step": step, "status": status, "goal": "core.tick", "tool": "judge", "note": "ok"});
    if let Some(c) = cost {
        v["cost_usd"] = json!(c);
    }
    format!("{v}\n")
}

/// A run folder the way the harness leaves one mid-run.
fn make_run(f: &Fixture, cap: f64) {
    write(
        &f.run.join("state.json"),
        &json!({"schema": "sledgehammer.autopilot-state/1", "run_id": RUN, "status": "running", "stage": "S4",
                "created_ms": run::now_ms() - 120_000, "updated_ms": run::now_ms()})
        .to_string(),
    );
    write(
        &f.run.join("journal.jsonl"),
        &(journal_line(1, "anchors", "started", None)
            + &journal_line(2, "anchors", "done", Some(0.5))
            + &journal_line(3, "judge", "done", Some(0.73))),
    );
    write(
        &f.run.join("mission.toml"),
        &format!("[settings]\nmodel_usd = {cap}\n"),
    );
    write(&run::runs_root(&f.root).join("latest"), &format!("{RUN}\n"));
}

fn request(id: &str, expires_in_ms: i64) -> String {
    let now = i64::try_from(run::now_ms()).unwrap();
    json!({
        "schema": "sledgehammer.autopilot-consent-request/1",
        "id": id, "created_ms": now - 10_000,
        "expires_ms": now + expires_in_ms,
        "session": 1, "kind": "trace", "game": "Mini RPG",
        "reason": "I need a live trace to settle the frame tick.",
        "launch_conditions": ["gate_preflight", "no_online_flags"],
        "basis": "ask",
    })
    .to_string()
}

fn open(f: &Fixture) -> Harness {
    let ctx = Context::default();
    ctx.enable_accesskit();
    let mut app = Desktop::new(&ctx, Launch::Path(f.root.clone()), false, None, false);
    settle(&mut app);
    app.advanced_inspector = true;
    let mut h = Harness {
        ctx,
        app,
        scale: 1.,
    };
    h.frame(vec![]);
    h
}

impl Harness {
    /// Reads the run folder now (no thread) and draws a frame.
    fn sync(&mut self) -> TreeUpdate {
        let root = self.app.request.root.clone();
        let open = self.app.autopilot_open();
        self.app.autopilot.refresh_now(&self.ctx, &root, open);
        self.frame(vec![])
    }
    fn view(&mut self) -> TreeUpdate {
        self.app.switch(View::Autopilot);
        self.sync()
    }
}

fn has(tree: &TreeUpdate, label: &str) -> bool {
    tree.nodes
        .iter()
        .any(|(_, n)| n.label() == Some(label) || n.value() == Some(label))
}

fn has_part(tree: &TreeUpdate, part: &str) -> bool {
    tree.nodes.iter().any(|(_, n)| {
        n.label().is_some_and(|l| l.contains(part)) || n.value().is_some_and(|l| l.contains(part))
    })
}

#[test]
fn the_view_appears_only_when_the_project_has_runs() {
    let f = project();
    let mut h = open(&f);
    h.sync();
    assert!(!h.app.autopilot.visible);
    let tree = h.frame(vec![]);
    assert!(!has(&tree, "Autopilot"));
    fs::create_dir_all(run::runs_root(&f.root)).unwrap();
    let tree = h.sync();
    assert!(h.app.autopilot.visible);
    find(&tree, "Autopilot");
}

#[test]
fn spend_is_shown_against_the_cap_or_with_no_cap() {
    let f = project();
    make_run(&f, 20.);
    let mut h = open(&f);
    let tree = h.view();
    find(&tree, "Spend: $1.23 of $20.00");
    find(&tree, "Running, stage S4, working the open goals");
    write(&f.run.join("mission.toml"), "[settings]\nmodel_usd = 0\n");
    let tree = h.sync();
    find(&tree, "Spend: $1.23, no cap");
    fs::remove_file(f.run.join("mission.toml")).unwrap();
    let tree = h.sync();
    find(&tree, "Spend: $1.23, no cap");
}

#[test]
fn pause_resume_and_stop_write_and_remove_the_flags() {
    let f = project();
    make_run(&f, 20.);
    let mut h = open(&f);
    h.view();
    h.click("Pause");
    let flag = fs::read_to_string(f.run.join("pause")).unwrap();
    let (ms, note) = flag.trim_end().split_once(' ').unwrap();
    assert!(ms.parse::<u64>().unwrap() > 0);
    assert_eq!(note, "by person:owner from Desktop");
    assert!(flag.ends_with('\n'));
    let tree = h.sync();
    find(&tree, "Resume");
    assert!(!has(&tree, "Pause"));
    h.click("Resume");
    assert!(!f.run.join("pause").exists());
    let tree = h.sync();
    find(&tree, "Pause");

    // Stop asks first; Cancel leaves the run alone.
    h.click("Stop");
    assert!(!f.run.join("stop").exists());
    let tree = h.frame(vec![]);
    find(&tree, "Stop this run for good?");
    h.click("Cancel");
    assert!(!f.run.join("stop").exists());
    let tree = h.frame(vec![]);
    assert!(!has(&tree, "Stop this run for good?"));
    h.click("Stop");
    h.click("Stop");
    let flag = fs::read_to_string(f.run.join("stop")).unwrap();
    assert!(
        flag.trim_end().ends_with("by person:owner from Desktop"),
        "{flag}"
    );
    let tree = h.sync();
    assert!(!has(&tree, "Pause") && !has(&tree, "Stop"));
    find(&tree, "Stop is set. The run halts at its next check.");
}

#[test]
fn an_open_consent_request_is_answered_by_a_click_and_only_once() {
    let f = project();
    make_run(&f, 20.);
    write(
        &f.run.join("consent-request.json"),
        &request("req-7", 600_000),
    );
    let mut h = open(&f);
    let tree = h.view();
    find(&tree, "Autopilot asks to launch Mini RPG");
    find(&tree, "The model's reason");
    find(&tree, "I need a live trace to settle the frame tick.");
    find(&tree, "Launch conditions: gate_preflight; no_online_flags");
    find(&tree, "Basis: ask");
    assert!(has_part(&tree, "Time left: 10 min 00 s") || has_part(&tree, "Time left: 9 min 5"));
    // Nothing is written without a click.
    assert!(!f.run.join("consent-answer.json").exists());
    h.click("Yes, launch Mini RPG");
    let answer: serde_json::Value =
        serde_json::from_slice(&fs::read(f.run.join("consent-answer.json")).unwrap()).unwrap();
    assert_eq!(answer["request_id"], "req-7");
    assert_eq!(answer["answer"], "yes");
    assert_eq!(answer["by"], "person:owner");
    assert!(answer["at_ms"].as_u64().unwrap() > 0);
    assert_eq!(answer["schema"], "sledgehammer.autopilot-consent-answer/1");
    // The card shows the answer, with no buttons.
    let tree = h.sync();
    assert!(has_part(&tree, "Answered yes by person:owner"));
    assert!(!has(&tree, "Yes, launch Mini RPG") && !has(&tree, "No"));
    // A second answer is refused, whoever asks.
    let before = fs::read(f.run.join("consent-answer.json")).unwrap();
    let again = run::answer_consent(&f.run, "req-7", false, run::now_ms());
    assert!(again.is_err());
    assert_eq!(fs::read(f.run.join("consent-answer.json")).unwrap(), before);
}

#[test]
fn no_writes_a_no_answer() {
    let f = project();
    make_run(&f, 20.);
    write(
        &f.run.join("consent-request.json"),
        &request("req-8", 600_000),
    );
    let mut h = open(&f);
    h.view();
    h.click("No");
    let answer: serde_json::Value =
        serde_json::from_slice(&fs::read(f.run.join("consent-answer.json")).unwrap()).unwrap();
    assert_eq!(answer["answer"], "no");
    assert_eq!(answer["request_id"], "req-8");
}

#[test]
fn an_expired_request_is_shown_without_buttons_and_never_answered() {
    let f = project();
    make_run(&f, 20.);
    write(
        &f.run.join("consent-request.json"),
        &request("req-9", -5_000),
    );
    let mut h = open(&f);
    let tree = h.view();
    assert!(has_part(&tree, "This request expired"));
    assert!(!has(&tree, "Yes, launch Mini RPG") && !has(&tree, "No"));
    assert!(run::answer_consent(&f.run, "req-9", true, run::now_ms()).is_err());
    assert!(!f.run.join("consent-answer.json").exists());
    // A request that lapses while the card is open cannot be answered by a late click.
    write(
        &f.run.join("consent-request.json"),
        &request("req-10", 60_000),
    );
    let tree = h.sync();
    find(&tree, "Yes, launch Mini RPG");
    write(&f.run.join("consent-request.json"), &request("req-10", -1));
    h.app.autopilot.answer("req-10", true);
    assert!(!f.run.join("consent-answer.json").exists());
    // A conflicting answer must never be overwritten.
    write(
        &f.run.join("consent-answer.json"),
        &json!({"schema": "sledgehammer.autopilot-consent-answer/1", "request_id": "old", "answer": "yes", "by": "person:owner", "at_ms": 1})
            .to_string(),
    );
    write(
        &f.run.join("consent-request.json"),
        &request("req-11", 60_000),
    );
    let tree = h.sync();
    assert!(!has(&tree, "Yes, launch Mini RPG"));
    assert!(run::answer_consent(&f.run, "req-11", true, run::now_ms()).is_err());
}

#[test]
fn unreadable_consent_files_offer_no_answer() {
    let f = project();
    make_run(&f, 20.);
    write(&f.run.join("consent-request.json"), "{not json");
    let mut h = open(&f);
    let tree = h.view();
    assert!(has_part(&tree, "Consent files cannot be read"));
    assert!(!has_part(&tree, "Yes, launch"));
    write(
        &f.run.join("consent-request.json"),
        &request("req-12", 60_000),
    );
    write(&f.run.join("consent-answer.json"), "[]");
    let tree = h.sync();
    assert!(has_part(&tree, "Consent files cannot be read"));
    assert!(run::answer_consent(&f.run, "req-12", true, run::now_ms()).is_err());
}

#[test]
fn the_overview_says_while_a_request_is_open() {
    let f = project();
    make_run(&f, 20.);
    let mut h = open(&f);
    h.app.switch(View::Overview);
    let tree = h.sync();
    assert!(!has_part(&tree, "Autopilot asks"));
    write(
        &f.run.join("consent-request.json"),
        &request("req-13", 600_000),
    );
    let tree = h.sync();
    find(&tree, "Autopilot asks to launch Mini RPG");
    h.click("Review");
    assert_eq!(h.app.request.view, View::Autopilot);
    write(&f.run.join("consent-request.json"), &request("req-13", -1));
    h.app.switch(View::Overview);
    let tree = h.sync();
    assert!(!has_part(&tree, "Autopilot asks"));
}

#[test]
fn a_malformed_state_file_is_an_error_line_not_a_panic() {
    let f = project();
    make_run(&f, 20.);
    write(&f.run.join("state.json"), "{ this is not json");
    write(&f.run.join("report.json"), "42");
    write(&f.run.join("live/session-1.json"), "[1,");
    let mut h = open(&f);
    let tree = h.view();
    assert!(has_part(
        &tree,
        "The run state cannot be read: state.json: not valid JSON"
    ));
    // The rest of the view still draws.
    find(&tree, "Now");
    assert!(has_part(&tree, "The session file cannot be read"));
    write(&f.run.join("state.json"), &"x".repeat(70_000));
    let tree = h.sync();
    assert!(has_part(&tree, "larger than 65536 bytes"));
}

#[test]
fn the_panel_follows_the_journal_as_it_grows() {
    let f = project();
    make_run(&f, 20.);
    let mut h = open(&f);
    h.app.switch(View::Autopilot);
    let wait = |h: &mut Harness, want: &str| {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let tree = h.frame(vec![]);
            if has_part(&tree, want) {
                return tree;
            }
            assert!(std::time::Instant::now() < until, "never saw {want}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    // The reader thread answers by itself; nothing here reads the folder.
    wait(&mut h, "3  S4 / judge  judge  core.tick  [done]  ok");
    let mut file = fs::OpenOptions::new()
        .append(true)
        .open(f.run.join("journal.jsonl"))
        .unwrap();
    use std::io::Write;
    file.write_all(journal_line(4, "verify", "failed", Some(0.27)).as_bytes())
        .unwrap();
    let tree = wait(&mut h, "4  S4 / verify  judge  core.tick  [failed]  ok");
    find(&tree, "Spend: $1.50 of $20.00");
}

#[test]
fn the_session_card_shows_the_link_a_crash_and_the_newest_picture() {
    let f = project();
    make_run(&f, 20.);
    let now = run::now_ms();
    write(
        &f.run.join("live/session-1.json"),
        &json!({"n": 1, "kind": "launch", "consent": {"basis": "owner said yes", "by": "person:owner"},
                "launcher": "selftest", "selftest_out": "selftest/out",
                "started_ms": now - 60_000, "link_up_ms": now - 50_000, "ended_ms": null, "end_reason": null,
                "crashed": false}).to_string(),
    );
    let frames = f.run.join("selftest/out/frames");
    fs::create_dir_all(&frames).unwrap();
    fs::write(frames.join("ab12-000001-map.jpg"), b"not a picture").unwrap();
    fs::write(frames.join("ab12-000002-menu.jpg"), GRADIENT_JPEG).unwrap();
    let mut h = open(&f);
    let tree = h.view();
    find(&tree, "Session 1, launch");
    find(&tree, "Launcher: selftest");
    find(&tree, "Consent: owner said yes, answered by person:owner");
    assert!(has_part(&tree, "Link is up"));
    find(&tree, "This picture never leaves the PC through Desktop.");
    assert!(h.app.autopilot.texture.is_some());
    assert!(!has_part(&tree, "crashed"));
    // The session ends in a crash: warning text.
    write(
        &f.run.join("live/session-2.json"),
        &json!({"n": 2, "kind": "launch", "started_ms": now - 5_000, "ended_ms": now - 1_000,
                "end_reason": "the game exited", "crashed": true})
        .to_string(),
    );
    let tree = h.sync();
    find(&tree, "Session 2, launch");
    find(&tree, "The game crashed in this session.");
    assert!(has_part(&tree, "Link never came up"));
}

#[test]
fn a_picture_folder_that_leaves_the_run_folder_is_refused() {
    let f = project();
    make_run(&f, 20.);
    let outside = f.root.join("elsewhere/frames");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("ab12-000001-map.jpg"), GRADIENT_JPEG).unwrap();
    write(
        &f.run.join("live/session-1.json"),
        &json!({"n": 1, "kind": "launch", "selftest_out": "../../../elsewhere"}).to_string(),
    );
    let mut h = open(&f);
    let tree = h.view();
    find(
        &tree,
        "The picture folder is not inside the run folder. Refused.",
    );
    assert!(h.app.autopilot.texture.is_none());
    assert!(!has(
        &tree,
        "This picture never leaves the PC through Desktop."
    ));
}

#[test]
fn a_picture_that_is_too_large_or_not_a_jpeg_is_an_error_line() {
    let f = project();
    make_run(&f, 20.);
    write(
        &f.run.join("live/session-1.json"),
        &json!({"n": 1, "kind": "launch", "selftest_out": "out"}).to_string(),
    );
    let frames = f.run.join("out/frames");
    fs::create_dir_all(&frames).unwrap();
    fs::write(frames.join("ab12-000001-a.jpg"), b"nope").unwrap();
    let mut h = open(&f);
    let tree = h.view();
    assert!(has_part(&tree, "The picture is not a JPEG"));
    let big = fs::File::create(frames.join("ab12-000002-b.jpg")).unwrap();
    big.set_len(run::PICTURE_MAX + 1).unwrap();
    let tree = h.sync();
    assert!(has_part(&tree, "The picture cannot be read: larger than"));
}

#[test]
fn goals_by_state_show_the_change_since_the_run_started() {
    let f = project();
    make_run(&f, 20.);
    let mut h = open(&f);
    let (catalog, _) = sledgehammer_discover::goals::open_or_init_project(&f.root).unwrap();
    let total = catalog.goals.len();
    assert!(total > 0);
    // At the start every goal was held; now they are all pending.
    write(
        &f.run.join("goals-at-start.json"),
        &json!({"schema": "sledgehammer.autopilot-goals-at-start/1", "run_id": RUN,
                "goals": catalog.goals.iter().map(|g| json!({"id": g.id, "status": "held"})).collect::<Vec<_>>()})
        .to_string(),
    );
    h.app.snapshot.as_mut().unwrap().goals = Some(catalog);
    let tree = h.view();
    find(&tree, "Goals by state");
    assert!(has_part(
        &tree,
        &format!("Pending: {total}   (+{total} since the run started)")
    ));
    assert!(has_part(
        &tree,
        &format!("Held: 0   (-{total} since the run started)")
    ));
}

#[test]
fn the_report_shows_the_models_approvals_with_their_evidence() {
    let f = project();
    make_run(&f, 20.);
    write(
        &f.run.join("report.json"),
        &json!({"schema": "sledgehammer.autopilot-report/2", "run_id": RUN,
                "counts": {"tool_calls": 40, "refused_calls": 2, "misses": 1, "crashes": 0, "resumes": 0, "hazards": []},
                "approvals": [{"goal_id": "core.tick", "tier": "contract", "flags": ["no_tool_checked_semantic_road"],
                    "beliefs": ["It runs once per frame."], "rivals_ruled_out": ["The helper only clears buffers."],
                    "reason": "The roads agree on one function.", "waits_for_owner": true,
                    "roads": [{"road": "signature", "tool_checked": true}, {"road": "semantic", "tool_checked": false}],
                    "unknown_field": 1}]})
        .to_string(),
    );
    let mut h = open(&f);
    let tree = h.view();
    find(&tree, "Goal core.tick, contract tier");
    find(&tree, "Flags: no_tool_checked_semantic_road");
    find(&tree, "Roads: 1 checked by a tool, 1 only asserted");
    find(&tree, "Belief: It runs once per frame.");
    find(&tree, "Rival ruled out: The helper only clears buffers.");
    find(&tree, "Reason: The roads agree on one function.");
    find(
        &tree,
        "40 tool calls, 2 refused, 1 misses, 0 game crashes, 0 resumes, 0 hazards",
    );
    find(&tree, "Open the approvals inbox");
    // The button sits far down the page: use a tall window.
    let size = egui::vec2(840., 3000.);
    let tree = h.sized_frame(vec![], size);
    let r = find(&tree, "Open the approvals inbox").bounds().unwrap();
    let pos = egui::pos2((r.x0 + r.x1) as f32 / 2., (r.y0 + r.y1) as f32 / 2.);
    for pressed in [true, false] {
        h.sized_frame(
            vec![
                Event::PointerMoved(pos),
                Event::PointerButton {
                    pos,
                    pressed,
                    button: egui::PointerButton::Primary,
                    modifiers: Modifiers::NONE,
                },
            ],
            size,
        );
    }
    assert!(!h.app.advanced_inspector);
    assert_eq!(h.app.guided.step, goals::GuidedStep::Goals);
}

#[test]
fn the_view_fits_the_test_viewport_and_the_buttons_can_be_reached() {
    let f = project();
    make_run(&f, 20.);
    write(
        &f.run.join("consent-request.json"),
        &request("req-14", 600_000),
    );
    write(
        &f.run.join("live/session-1.json"),
        &json!({"n": 1, "kind": "launch", "launcher": "l".repeat(400), "crashed": true,
                "end_reason": "r ".repeat(300), "ended_ms": run::now_ms()})
        .to_string(),
    );
    let mut h = open(&f);
    let tree = h.view();
    for (_, node) in &tree.nodes {
        if let Some(b) = node.bounds() {
            assert!(b.x1 <= 840., "{:?} overflows: {b:?}", node.label());
        }
    }
    for label in ["Yes, launch Mini RPG", "No"] {
        let r = find(&tree, label).bounds().unwrap();
        assert!(r.x1 <= 840. && r.y1 <= 540., "{label} at {r:?}");
    }
    // A narrow, high-scale window as well.
    h.scale = 2.;
    let tree = h.frame(vec![]);
    for (_, node) in &tree.nodes {
        if let Some(b) = node.bounds() {
            assert!(b.x1 <= 840. * 2., "{:?} overflows: {b:?}", node.label());
        }
    }
}

#[test]
fn a_run_can_be_picked_from_the_list_newest_first() {
    let f = project();
    make_run(&f, 20.);
    let older = run::runs_root(&f.root).join("20250101T000000Z-01");
    write(
        &older.join("state.json"),
        &json!({"status": "finished", "stage": "S4", "reason": "all goals done"}).to_string(),
    );
    assert_eq!(
        run::list_runs(&f.root),
        vec![RUN.to_owned(), "20250101T000000Z-01".to_owned()]
    );
    // `latest` naming a path out of the folder is ignored.
    write(
        &run::runs_root(&f.root).join("latest"),
        "../../project.json\n",
    );
    assert_eq!(run::latest(&f.root), None);
    write(&run::runs_root(&f.root).join("latest"), &format!("{RUN}\n"));
    let mut h = open(&f);
    let tree = h.view();
    find(&tree, &format!("{RUN} (newest)"));
    h.app.autopilot.selected = Some("20250101T000000Z-01".into());
    let tree = h.sync();
    find(&tree, "Finished, stage S4, working the open goals");
    find(&tree, "Why: all goals done");
    find(&tree, "This run is over.");
}

#[test]
fn attach_labels_and_changed_target_are_checked_before_answering() {
    let f = project();
    make_run(&f, 20.);
    let path = f.run.join("consent-request.json");
    let mut req: serde_json::Value = serde_json::from_str(&request("attach-1", 60_000)).unwrap();
    req["kind"] = json!("attach");
    write(&path, &req.to_string());
    let mut h = open(&f);
    h.sync();
    assert_eq!(
        h.app.autopilot.ask_line().as_deref(),
        Some("Autopilot asks to attach to Mini RPG")
    );
    let tree = h.view();
    find(&tree, "Autopilot asks to attach to Mini RPG");
    find(&tree, "Yes, attach to Mini RPG");
    assert!(!has_part(&tree, "Yes, launch"));
    req["game"] = json!("Changed target");
    write(&path, &req.to_string());
    h.app.autopilot.answer("attach-1", true);
    assert!(!f.run.join("consent-answer.json").exists());
}

#[test]
fn invalid_consent_fields_and_answer_conflicts_fail_closed() {
    let f = project();
    make_run(&f, 20.);
    let path = f.run.join("consent-request.json");
    let reply = f.run.join("consent-answer.json");
    let mut req: serde_json::Value = serde_json::from_str(&request("req", 60_000)).unwrap();
    req["created_ms"] = json!(100);
    req["expires_ms"] = json!(200);
    for (key, value) in [
        ("schema", json!("other")),
        ("id", json!("bad id")),
        ("id", json!("x".repeat(129))),
        ("created_ms", json!(null)),
        ("expires_ms", json!(100)),
        ("expires_ms", json!(86_400_101)),
        ("session", json!(0)),
        ("session", json!("1")),
        ("session", json!(4294967296_u64)),
        ("game", json!("  ")),
        ("kind", json!("launch")),
        ("basis", json!("standing")),
        ("launch_conditions", json!([1])),
        ("reason", json!(false)),
        ("reason", json!("x".repeat(301))),
        ("reason", json!("check\nthis")),
        ("launch_conditions", json!(vec!["gate_preflight"; 7])),
        ("extra", json!(1)),
    ] {
        let mut bad = req.clone();
        bad[key] = value;
        write(&path, &bad.to_string());
        assert!(
            matches!(run::read_consent(&f.run).stage(140), run::Stage::Error(_)),
            "{key}"
        );
        assert!(run::answer_consent(&f.run, "req", true, 140).is_err());
        assert!(!reply.exists());
    }
    write(&path, &req.to_string());
    assert!(matches!(
        run::read_consent(&f.run).stage(99),
        run::Stage::Error(_)
    ));
    for (id, now) in [("req", 99), ("req", 200), ("other", 150)] {
        assert!(run::answer_consent(&f.run, id, true, now).is_err());
    }
    for (key, value) in [
        ("schema", json!("unknown")),
        ("request_id", json!("other")),
        ("answer", json!("maybe")),
        ("at_ms", json!(99)),
        ("at_ms", json!(200)),
        ("by", json!("agent:owner")),
        ("by", json!("person:")),
        ("by", json!("owner")),
        ("extra", json!(true)),
    ] {
        let mut bad = json!({"schema":"sledgehammer.autopilot-consent-answer/1","request_id":"req", "answer":"yes", "by":"person:owner", "at_ms":120});
        bad[key] = value;
        write(&reply, &bad.to_string());
        assert!(
            matches!(run::read_consent(&f.run).stage(150), run::Stage::Error(_)),
            "{key}"
        );
        assert!(run::answer_consent(&f.run, "req", false, 150).is_err());
        assert_eq!(fs::read_to_string(&reply).unwrap(), bad.to_string());
    }
    write(
        &reply,
        &json!({"request_id":"req", "answer":"yes", "by":"person:owner", "at_ms":120}).to_string(),
    );
    assert!(matches!(run::read_consent(&f.run), run::Consent::Bad(_)));
    fs::remove_file(&reply).unwrap();
    let lock = fs::File::create(f.run.join("consent.lock")).unwrap();
    lock.try_lock().unwrap();
    assert!(run::answer_consent(&f.run, "req", false, 150)
        .unwrap_err()
        .contains("busy"));
    assert!(!reply.exists());
    drop(lock);
    run::answer_consent(&f.run, "req", false, 100).unwrap();
    assert!(run::answer_consent(&f.run, "req", true, 101).is_err());
    assert!(
        matches!(run::read_consent(&f.run).stage(101), run::Stage::Answered(a) if a.answer == "no")
    );
}

#[test]
fn changing_latest_while_confirming_stop_cannot_stop_either_run() {
    let f = project();
    make_run(&f, 20.);
    let mut h = open(&f);
    h.view();
    h.click("Stop");
    let other = run::runs_root(&f.root).join("new-run");
    write(&other.join("state.json"), r#"{"status":"running"}"#);
    write(&run::runs_root(&f.root).join("latest"), "new-run");
    h.click("Stop");
    assert!(!f.run.join("stop").exists());
    assert!(!other.join("stop").exists());
    let tree = h.sync();
    assert!(!has(&tree, "Stop this run for good?"));
}

#[test]
fn a_changed_reason_or_owner_flag_blocks_a_pending_answer() {
    let f = project();
    make_run(&f, 20.);
    let path = f.run.join("consent-request.json");
    let mut req: serde_json::Value = serde_json::from_str(&request("req", 60_000)).unwrap();
    req["reason"] = json!("x".repeat(300));
    write(&path, &req.to_string());
    let run::Consent::Request(seen, None) = run::read_consent(&f.run) else {
        panic!("expected a valid request")
    };
    req["reason"] = json!(format!("{} ", "x".repeat(299)));
    write(&path, &req.to_string());
    assert!(run::answer_seen(&f.run, &seen, true).is_err());
    req["reason"] = json!(seen.reason);
    write(&path, &req.to_string());
    for flag in [run::Flag::Pause, run::Flag::Stop] {
        run::set_flag(&f.run, flag).unwrap();
        assert!(matches!(run::read_consent(&f.run), run::Consent::Bad(_)));
        assert!(run::answer_seen(&f.run, &seen, true).is_err());
        assert!(!f.run.join("consent-answer.json").exists());
        run::clear_flag(&f.run, flag).unwrap();
    }
}
