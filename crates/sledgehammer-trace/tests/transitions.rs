//! Card 18: moments in unmarked free roam, on generated traces.
use sledgehammer_trace::{detect, review, Count, Direction, Params, Trace, TraceWriter};

/// `secs` seconds of 100 ms windows; `per_second(s)` distinct leaves in second `s`,
/// spread evenly over its ten windows. Windows in `skip` seconds are left out.
fn session(secs: u64, per_second: impl Fn(u64) -> u32, skip: &[u64], leaf: bool) -> Trace {
    let mut w = TraceWriter::new(Vec::new(), 100, &"ab".repeat(32)).unwrap();
    for s in 0..secs {
        if skip.contains(&s) {
            continue;
        }
        let n = per_second(s);
        let each = n / 10;
        for i in 0..10u32 {
            let mut hits: Vec<(u32, u32)> = (0..each).map(|j| (0x1000 + i * each + j, 1)).collect();
            hits.push((0x10, 1)); // the main loop, on every stack
            let mut l: Vec<(u32, u32)> = hits[..hits.len() - 1].to_vec();
            if leaf {
                w.window_with_leaf(s * 1000 + u64::from(i) * 100, 10, &mut hits, &mut l)
                    .unwrap();
            } else {
                w.window(s * 1000 + u64::from(i) * 100, 10, &mut hits)
                    .unwrap();
            }
        }
    }
    Trace::read(&w.finish().unwrap()).unwrap()
}

#[test]
fn a_drop_without_inputs_appears_near_the_boundary() {
    let t = session(30, |s| if s < 15 { 300 } else { 60 }, &[], true);
    let d = detect(&t, None, &Params::default());
    assert!(d.supported && !d.stack_fallback);
    assert_eq!(d.count, Count::Leaf);
    assert_eq!(d.bins, 30);
    assert_eq!(d.complete_bins, 30);
    assert_eq!(d.moments.len(), 1, "{:#?}", d.moments);
    let m = &d.moments[0];
    assert_eq!((m.before, m.after, m.direction), (300, 60, Direction::Drop));
    // The medians change up to two seconds early; ties go to the earlier second.
    assert!((13_000..=15_000).contains(&m.t_ms), "{}", m.t_ms);
    assert_eq!(m.uncertainty_ms, 2000);
    assert!((m.score - (301f64 / 61.0).log2()).abs() < 1e-9);
    assert_eq!(m.nearby_inputs, 0);
}

#[test]
fn steady_activity_gives_nothing() {
    let t = session(30, |_| 200, &[], true);
    let d = detect(&t, None, &Params::default());
    assert!(d.moments.is_empty());
    assert!(d.candidates > 0);
}

#[test]
fn a_time_gap_is_not_a_behavioral_change() {
    // Steady play with three seconds missing: every bin either side is equal, and the
    // bins that hold the gap are incomplete, so no candidate straddles it.
    let t = session(30, |_| 200, &[14, 15, 16], true);
    let d = detect(&t, None, &Params::default());
    assert!(d.moments.is_empty(), "{:#?}", d.moments);
    assert_eq!(d.complete_bins, 27);
    // A real change hidden inside the gap is not reported either.
    let t = session(
        30,
        |s| if s < 15 { 300 } else { 60 },
        &[13, 14, 15, 16],
        true,
    );
    let d = detect(&t, None, &Params::default());
    assert!(d.moments.is_empty(), "{:#?}", d.moments);
}

#[test]
fn a_load_breaks_bins() {
    let mut t = session(30, |s| if s < 15 { 300 } else { 60 }, &[], true);
    t.events.push(sledgehammer_trace::Event {
        t: 15_200,
        kind: "load".into(),
        detail: String::new(),
    });
    let d = detect(&t, None, &Params::default());
    assert_eq!(d.complete_bins, 29);
    assert!(d.moments.is_empty(), "the load explains the drop");
}

#[test]
fn version_1_reports_its_stack_fallback() {
    let t = session(30, |s| if s < 15 { 300 } else { 60 }, &[], false);
    let d = detect(&t, None, &Params::default());
    assert!(d.stack_fallback && d.supported);
    assert_eq!(d.count, Count::Stack);
    assert_eq!(d.moments.len(), 1);
    // Leaf counts asked of a stack-only trace: unsupported, never mixed.
    let leaf = detect(&t, Some(Count::Leaf), &Params::default());
    assert!(!leaf.supported && leaf.moments.is_empty());
}

#[test]
fn widths_that_cannot_form_bins_are_unsupported() {
    let mut t = session(30, |_| 100, &[], true);
    t.window_ms = 300;
    let d = detect(&t, None, &Params::default());
    assert!(!d.supported);
    assert!(d.reason.unwrap().contains("300 ms"));
}

#[test]
fn review_shows_the_selection_beside_its_neighbors() {
    let mut t = session(30, |s| if s < 15 { 300 } else { 60 }, &[], true);
    t.events.push(sledgehammer_trace::Event {
        t: 15_500,
        kind: "marker".into(),
        detail: "here".into(),
    });
    let r = review(&t, 15_000, 3000, None, 5);
    assert_eq!(
        r.spans,
        [(12_000, 15_000), (15_000, 18_000), (18_000, 21_000)]
    );
    assert_eq!(r.windows, [30, 30, 30]);
    assert_eq!(r.distinct, [300, 60, 60]);
    assert!(r.rising.is_empty());
    assert_eq!(r.falling.len(), 5);
    assert_eq!(r.events, vec![(15_500, "marker: here".to_owned())]);
}

#[test]
fn an_unfocused_stretch_is_left_out_whole() {
    let mut t = session(40, |s| if s < 20 { 300 } else { 60 }, &[], true);
    for (at, detail) in [(15_000, "lost"), (25_000, "gained")] {
        t.events.push(sledgehammer_trace::Event {
            t: at,
            kind: "focus".into(),
            detail: detail.into(),
        });
    }
    let d = detect(&t, None, &Params::default());
    assert_eq!(d.complete_bins, 30);
    assert!(d.moments.is_empty(), "{:#?}", d.moments);
}
