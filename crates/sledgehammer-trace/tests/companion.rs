//! Card 22, the parts that run without Windows: companion formats, path checks,
//! ordering by capture time, missing companions and state kept apart from UI.
use std::fs;

use serde_json::json;
use sledgehammer_trace::companion::{
    copy_into, read_visual, resolve, Companions, Entry, GapReason, PathTable, Queue,
};

fn write_lines(path: &std::path::Path, lines: &[serde_json::Value]) {
    let text: Vec<String> = lines.iter().map(ToString::to_string).collect();
    fs::write(path, text.join("\n") + "\n").unwrap();
}

#[test]
fn capture_off_stores_no_visuals_and_breaks_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let c = Companions::load(dir.path(), "s1");
    assert!(c.visual.frames.is_empty() && c.visual.gaps.is_empty());
    assert!(c.paths.paths.is_empty() && c.state.is_empty());
    assert!(c.refused.is_empty());
    assert!(c.timeline().is_empty());
}

#[test]
fn references_outside_the_run_and_non_game_windows_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let run = dir.path().join("run");
    fs::create_dir_all(run.join("frames")).unwrap();
    fs::write(run.join("frames/a.jpg"), b"jpg").unwrap();
    fs::write(dir.path().join("outside.jpg"), b"x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path(), run.join("link")).unwrap();
    let frame = |file: &str, game: bool| json!({"type":"frame","session":"s1","captured_ms":100,"written_ms":100,"file":file,"keep":"rolling","game_window":game});
    write_lines(
        &run.join("visual.jsonl"),
        &[
            frame("frames/a.jpg", true),
            frame("../outside.jpg", true),
            frame("/etc/passwd", true),
            frame("link/outside.jpg", true),
            frame("frames/desktop.jpg", false),
            frame("frames/a.jpg", true)
                .as_object()
                .unwrap()
                .clone()
                .into_iter()
                .map(|(k, v)| (k, if v == json!("s1") { json!("other") } else { v }))
                .collect::<serde_json::Map<_, _>>()
                .into(),
        ],
    );
    let v = read_visual(&run, "s1");
    assert_eq!(v.frames[0].file, "frames/a.jpg");
    assert!(v.frames[0].present);
    if cfg!(unix) {
        // The link is refused.
        assert_eq!(v.frames.len(), 1, "{v:#?}");
        assert_eq!(v.refused.len(), 4, "{:#?}", v.refused);
    } else {
        // No link was made: the reference is a plain missing file, flagged absent.
        assert_eq!(v.frames.len(), 2, "{v:#?}");
        assert!(!v.frames[1].present);
        assert_eq!(v.refused.len(), 3, "{:#?}", v.refused);
    }
    assert!(resolve(&run, "frames/../../outside.jpg").is_err());
}

#[test]
fn a_delayed_frame_is_placed_by_capture_time() {
    let dir = tempfile::tempdir().unwrap();
    write_lines(
        &dir.path().join("visual.jsonl"),
        &[
            json!({"type":"frame","session":"s","captured_ms":2000,"written_ms":2010,"file":"b.jpg","keep":"rolling","game_window":true}),
            json!({"type":"frame","session":"s","captured_ms":1000,"written_ms":2500,"file":"a.jpg","keep":"marker","game_window":true}),
            json!({"type":"gap","session":"s","from_ms":3000,"to_ms":4000,"reason":"focus_lost"}),
        ],
    );
    let v = read_visual(dir.path(), "s");
    let order: Vec<_> = v.frames.iter().map(|f| f.captured_ms).collect();
    assert_eq!(order, [1000, 2000]);
    assert!(
        v.frames.iter().all(|f| !f.present),
        "missing files are flagged, not fatal"
    );
    assert_eq!(v.gaps, [(3000, 4000, GapReason::FocusLost)]);
}

#[test]
fn damaged_companions_are_skipped_line_by_line() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("state.jsonl"), "{not json\n").unwrap();
    fs::write(
        dir.path().join("paths.jsonl"),
        "{\"type\":\"count\",\"session\":\"s\",\"t_ms\":0,\"id\":9,\"count\":1}\n",
    )
    .unwrap();
    let c = Companions::load(dir.path(), "s");
    assert_eq!(c.refused.len(), 2, "{:#?}", c.refused);
    assert!(c.state.is_empty() && c.paths.counts.is_empty());
}

#[test]
fn unresolved_frames_are_never_bridged_into_calls() {
    let dir = tempfile::tempdir().unwrap();
    write_lines(
        &dir.path().join("paths.jsonl"),
        &[
            json!({"type":"path","session":"s","id":1,"thread":7,"frames":[16, null, 32, 48]}),
            json!({"type":"path","session":"other","id":2,"thread":7,"frames":[1, 2]}),
            json!({"type":"count","session":"s","t_ms":0,"id":1,"count":3}),
            json!({"type":"dropped","session":"s","t_ms":0,"count":2}),
        ],
    );
    let t = PathTable::read(dir.path(), "s");
    assert_eq!(t.paths.len(), 1, "another session's paths stay out");
    let edges = t.edges();
    assert_eq!(edges.get(&(32, 48)), Some(&3));
    assert!(
        !edges.contains_key(&(16, 32)),
        "no call across an unknown frame"
    );
    assert_eq!(t.dropped[&0], 2);
}

#[test]
fn a_state_change_and_a_later_ui_update_stay_distinguishable() {
    let dir = tempfile::tempdir().unwrap();
    write_lines(
        &dir.path().join("state.jsonl"),
        &[
            json!({"session":"s","t_ms":1000,"subject":"player","confidence":0.9,"field":"health","previous":100,"current":80,"units":"points","source":"live_watch"}),
            json!({"session":"s","t_ms":5000,"subject":"player","confidence":0.9,"field":"health","previous":null,"current":80,"source":"live_scan"}),
        ],
    );
    write_lines(
        &dir.path().join("visual.jsonl"),
        &[
            json!({"type":"frame","session":"s","captured_ms":1300,"written_ms":1300,"file":"hud.jpg","keep":"high_change","game_window":true}),
        ],
    );
    let c = Companions::load(dir.path(), "s");
    let t = c.timeline();
    assert!(matches!(&t[0], Entry::State { t_ms: 1000, field, .. } if field == "health"));
    assert!(matches!(&t[1], Entry::Frame { t_ms: 1300, .. }));
    // A missing previous value stays missing; nothing is filled in between.
    assert!(matches!(&t[2], Entry::State { previous: None, .. }));
    assert_eq!(t.len(), 3);
}

#[test]
fn companions_are_copied_into_the_completed_run() {
    let dir = tempfile::tempdir().unwrap();
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(scratch.join("f")).unwrap();
    fs::write(scratch.join("f/a.jpg"), b"a").unwrap();
    write_lines(
        &scratch.join("visual.jsonl"),
        &[
            json!({"type":"frame","session":"s","captured_ms":0,"written_ms":0,"file":"f/a.jpg","keep":"rolling","game_window":true}),
            json!({"type":"frame","session":"s","captured_ms":1,"written_ms":1,"file":"../x.jpg","keep":"rolling","game_window":true}),
        ],
    );
    let run = dir.path().join("run");
    assert_eq!(copy_into(&scratch, &run, "s").unwrap(), 2);
    assert_eq!(fs::read(run.join("f/a.jpg")).unwrap(), b"a");
    assert!(read_visual(&run, "s").frames[0].present);
}

#[test]
fn the_queue_drops_optional_media_first_and_counts_it() {
    let mut q = Queue::new(3);
    assert!(q.push("sample1", false));
    assert!(q.push("frame1", true));
    assert!(q.push("sample2", false));
    assert!(q.push("sample3", false), "a frame makes room for a sample");
    assert_eq!(q.dropped_optional, 1);
    assert!(!q.push("frame2", true), "no room: the frame is dropped");
    assert_eq!(q.dropped_optional, 2);
    assert!(!q.push("sample4", false));
    assert_eq!(q.refused_required, 1);
    assert_eq!(q.pop(), Some("sample1"));
    assert_eq!(q.len(), 2);
}
