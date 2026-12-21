//! A synthetic play session: write it, read it back, cut it and query it.

use sledgehammer_trace::query::{functions_seen, key_code, key_name, was_seen};
use sledgehammer_trace::{
    around, contrast, contrast_by, episodes, has_leaf, timeline, Count, Trace, TraceWriter, Trigger,
};

const MAIN: u32 = 0x1000;
const WALK: u32 = 0x2000;
const JUMP: u32 = 0x3000;
const LOAD: u32 = 0x4000;
const W: u32 = 0x57;
const SPACE: u32 = 0x20;
const SHA: &str = "ab12";

/// 60 s at 100 ms windows: idle 0-10 s, W held 10-20 s, Space tapped at 21/23/25/27 s,
/// a loading screen 35-40 s, idle after.
fn session() -> Vec<u8> {
    let mut w = TraceWriter::new(Vec::new(), 100, SHA).unwrap();
    let jumps = [21_000u64, 23_000, 25_000, 27_000];
    for i in 0..600u64 {
        let t = i * 100;
        if t == 10_000 {
            w.input(t, W, true).unwrap();
        }
        if t == 20_000 {
            w.input(t, W, false).unwrap();
        }
        if jumps.contains(&t) {
            w.input(t, SPACE, true).unwrap();
            w.input(t + 50, SPACE, false).unwrap();
        }
        if t == 35_000 {
            w.event(t, "load", "region").unwrap();
        }
        let mut hits = vec![(MAIN, 10)];
        if (10_000..20_000).contains(&t) {
            hits.push((WALK, 3));
        }
        if jumps.iter().any(|j| (*j..j + 400).contains(&t)) {
            hits.push((JUMP, 2));
        }
        if (35_000..40_000).contains(&t) {
            hits.push((LOAD, 7));
        }
        w.window(t, 10, &mut hits).unwrap();
    }
    w.screenshot(59_000, "shot-0001.jpg").unwrap();
    w.finish().unwrap()
}

#[test]
fn round_trip_and_truncation() {
    let bytes = session();
    let trace = Trace::read(&bytes).unwrap();
    assert_eq!(trace.window_ms, 100);
    assert_eq!(trace.exe_sha256, SHA);
    assert_eq!(trace.windows.len(), 600);
    assert_eq!(trace.inputs.len(), 10);
    assert_eq!(trace.events[0].detail, "region");
    assert_eq!(trace.screenshots[0].file, "shot-0001.jpg");
    assert!(!trace.truncated);
    assert_eq!(functions_seen(&trace), 4);
    assert_eq!(trace.duration_ms(), 60_000);
    // Compact: 600 windows plus records in a few KB.
    assert!(bytes.len() < 8_000, "{}", bytes.len());

    // A crash mid-record keeps everything before it.
    let cut = Trace::read(&bytes[..bytes.len() - 3]).unwrap();
    assert!(cut.truncated);
    assert_eq!(cut.windows.len(), 600);
    assert!(cut.screenshots.is_empty());

    assert!(Trace::read(b"nope").is_err());
}

#[test]
fn episodes_follow_keys_and_events() {
    let trace = Trace::read(&session()).unwrap();
    let eps = episodes(&trace);
    let walk = eps
        .iter()
        .find(|e| e.keys == ["W"])
        .expect("walking episode");
    assert_eq!((walk.start, walk.end), (10_000, 20_000));
    let load = eps
        .iter()
        .find(|e| e.events.iter().any(|x| x == "load: region"))
        .unwrap();
    assert_eq!(load.start, 35_000);
    // Space taps are 100 ms each: too short for their own episodes.
    assert!(
        eps.iter().all(|e| !e.keys.contains(&"SPACE".to_owned())),
        "{eps:#?}"
    );
    // Episodes cover the trace without gaps.
    for pair in eps.windows(2) {
        assert_eq!(pair[0].end, pair[1].start);
    }
}

#[test]
fn queries_find_walk_jump_and_load() {
    let trace = Trace::read(&session()).unwrap();
    let eps = episodes(&trace);
    let walking: Vec<_> = eps
        .iter()
        .filter(|e| e.keys == ["W"])
        .map(|e| e.windows.clone())
        .collect();
    let others: Vec<_> = eps
        .iter()
        .filter(|e| e.keys != ["W"])
        .map(|e| e.windows.clone())
        .collect();
    let c = contrast(&trace, &walking, &others, 0.5, 10);
    assert_eq!(c[0].rva, WALK, "{c:?}");
    assert!(c.iter().all(|x| x.rva != MAIN));

    let jump = around(&trace, &Trigger::Key(SPACE), 1000, 500, 10);
    assert_eq!(jump.occurrences, 4);
    assert_eq!(jump.functions[0].rva, JUMP, "{jump:?}");
    assert!(jump.functions[0].a > 0.7 && jump.functions[0].b == 0.0);

    let load = around(
        &trace,
        &Trigger::Event("load".into(), String::new()),
        2000,
        2000,
        10,
    );
    assert_eq!(load.functions[0].rva, LOAD);

    let tl = timeline(&trace, JUMP, 100);
    assert_eq!(tl.len(), 16);
    assert_eq!(tl[0], (21_000, 2));
    assert_eq!(timeline(&trace, MAIN, 10).len(), 10);
    assert!(was_seen(&trace, LOAD) && !was_seen(&trace, 0x9999));
}

#[test]
fn key_names_round_trip() {
    for k in [0x20, 0x57, 0x31, 0x70, 0x1003, 0x01] {
        assert_eq!(key_code(&key_name(k)), Some(k), "{}", key_name(k));
    }
    assert_eq!(key_code("space"), Some(0x20));
}

#[test]
fn version_1_traces_read_with_no_leaf_counts() {
    // magic, version 1, window_ms 100, empty sha, one window: dt 0, 1 sample, 1 hit.
    let mut bytes = b"SHTRACE1".to_vec();
    bytes.extend([1, 100, 0, 0x01, 0, 1, 1, 5, 1]);
    let t = Trace::read(&bytes).unwrap();
    assert!(!t.truncated);
    assert_eq!(t.windows[0].hits, vec![(5, 1)]);
    assert!(t.windows[0].leaf.is_empty());
    assert!(!has_leaf(&t));
}

/// A worker function on the stack in every window (it calls everything), which does its
/// own work only while W is held: stack counts cannot tell, leaf counts can.
#[test]
fn leaf_counts_separate_what_stack_counts_cannot() {
    let mut w = TraceWriter::new(Vec::new(), 100, SHA).unwrap();
    for i in 0..200u64 {
        let t = i * 100;
        let walking = i >= 100;
        let mut hits = vec![(MAIN, 10), (WALK, 10)];
        let mut leaf = if walking {
            vec![(WALK, 6), (MAIN, 4)]
        } else {
            vec![(MAIN, 10)]
        };
        w.window_with_leaf(t, 10, &mut hits, &mut leaf).unwrap();
    }
    let t = Trace::read(&w.finish().unwrap()).unwrap();
    assert!(has_leaf(&t));
    let (a, b) = (
        std::slice::from_ref(&(100..200)),
        std::slice::from_ref(&(0..100)),
    );
    assert!(contrast(&t, a, b, 0.5, 10).is_empty());
    let leaf = contrast_by(&t, a, b, 0.25, 10, Count::Leaf);
    assert_eq!(leaf.len(), 1);
    assert_eq!(leaf[0].rva, WALK);
    assert!((leaf[0].a - 1.0).abs() < 1e-6 && leaf[0].b.abs() < 1e-6);
}

#[test]
fn rare_handlers_outrank_busy_systems() {
    use sledgehammer_trace::query::specificity;
    // 0% -> 35% beats 50% -> 95%.
    assert!(specificity(0.35, 0.0) > specificity(0.95, 0.5));
    assert!(specificity(0.5, 0.5).abs() < 1e-6);
    assert!(specificity(0.9, 0.1) > specificity(0.9, 0.3));
}
