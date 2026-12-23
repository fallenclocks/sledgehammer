//! Card 20: the deterministic occurrence fixture and its failure cases.
use sledgehammer_trace::occurrence::{score, trial_gap, Gap, Label, Params, Role, Source, Status};
use sledgehammer_trace::{Event, Trace, TraceWriter};

const BRIEF: u32 = 0x100;
const PANEL: u32 = 0x200;
const REWARD: u32 = 0x300;
const LOOP: u32 = 0x400;
const ID: &str = "trace-a";

/// 30 disjoint trials, 3 s apart: 10 positives, 10 conversations, 10 rewards. Each
/// trial has five 100 ms windows after its trigger. The brief handler runs in one
/// window of 7 positive trials (7/50 windows), the panel in every window of positives
/// and conversations, the reward UI in 4 of 5 windows of positives and rewards, and
/// the background loop everywhere. None but the loop runs in the second before.
fn fixture(leaf: bool) -> (Trace, Vec<Label>) {
    let mut w = TraceWriter::new(Vec::new(), 100, &"ab".repeat(32)).unwrap();
    let mut labels = Vec::new();
    let trigger = |k: u64| 2000 + k * 3000;
    for i in 0..(30 * 30 + 20) {
        let t = i * 100;
        let mut hits = vec![(LOOP, 1)];
        if let Some(k) = (0..30u64).find(|&k| (trigger(k)..trigger(k) + 500).contains(&t)) {
            let slot = (t - trigger(k)) / 100;
            let (group, n) = (k / 10, k % 10);
            if group == 0 && n < 7 && slot == n % 5 {
                hits.push((BRIEF, 1));
            }
            if group < 2 {
                hits.push((PANEL, 1));
            }
            if (group == 0 || group == 2) && slot < 4 {
                hits.push((REWARD, 1));
            }
        }
        let mut l = hits.clone();
        if leaf {
            w.window_with_leaf(t, 10, &mut hits, &mut l).unwrap();
        } else {
            w.window(t, 10, &mut hits).unwrap();
        }
    }
    for k in 0..30u64 {
        let (role, cohort) = match k / 10 {
            0 => (Role::Positive, "brief"),
            1 => (Role::MatchedNegative, "conversation"),
            _ => (Role::Confounder, "reward"),
        };
        labels.push(Label {
            trace: ID.into(),
            t_ms: trigger(k),
            uncertainty_ms: 0,
            role,
            cohort: cohort.into(),
            source: Source::Marker,
            instant: Default::default(),
            notes: None,
        });
    }
    (Trace::read(&w.finish().unwrap()).unwrap(), labels)
}

fn find(o: &sledgehammer_trace::occurrence::Occurrences, rva: u32) -> f64 {
    o.functions
        .iter()
        .find(|f| f.rva == rva)
        .and_then(|f| f.score)
        .unwrap()
}

#[test]
fn the_brief_handler_ranks_first_at_a_14_percent_window_rate() {
    let (t, labels) = fixture(true);
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.status, Status::Scored);
    assert!(o.can_certify);
    assert_eq!(o.trials["positive/brief"], 10);
    assert_eq!(o.trials["matched_negative/conversation"], 10);
    assert_eq!(o.trials["confounder/reward"], 10);
    let first = &o.functions[0];
    assert_eq!(first.rva, BRIEF, "{:#?}", o.functions);
    assert_eq!((first.positive, first.positive_trials), (7, 10));
    assert!((first.score.unwrap() - 0.7).abs() < 1e-9);
    assert_eq!(first.controls["matched_negative/conversation"], (0, 10));
    assert_eq!(first.sessions, 1);
    assert_eq!(find(&o, PANEL), 0.0);
    assert_eq!(find(&o, REWARD), 0.0);
    assert_eq!(find(&o, LOOP), 0.0);
    // The loop also ran before every trigger; nothing else did.
    let lp = o.functions.iter().find(|f| f.rva == LOOP).unwrap();
    assert_eq!(lp.preceding, Some(0.0));
}

#[test]
fn duplicate_triggers_leave_the_result_unchanged() {
    let (t, mut labels) = fixture(true);
    let base = score(&[(ID, &t)], &labels, &Params::default());
    let dups: Vec<Label> = labels
        .iter()
        .filter(|l| l.role == Role::Positive)
        .map(|l| Label {
            t_ms: l.t_ms + 40,
            ..l.clone()
        })
        .collect();
    labels.extend(dups);
    let again = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(again.dropped.merged_duplicates, 10);
    assert_eq!(again.functions, base.functions);
}

#[test]
fn missing_controls_give_counts_only() {
    let (t, labels) = fixture(true);
    let only: Vec<Label> = labels
        .into_iter()
        .filter(|l| l.role == Role::Positive)
        .collect();
    let o = score(&[(ID, &t)], &only, &Params::default());
    assert_eq!(o.status, Status::InsufficientControls);
    assert!(!o.can_certify);
    assert!(o.functions.iter().all(|f| f.score.is_none()));
    assert!(o
        .functions
        .iter()
        .any(|f| f.rva == BRIEF && f.positive == 7));
}

#[test]
fn stack_only_traces_never_certify() {
    let (t, labels) = fixture(false);
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.functions[0].rva, BRIEF);
    assert!(!o.can_certify);
}

#[test]
fn a_single_positive_is_exploratory() {
    let (t, labels) = fixture(true);
    let mut one: Vec<Label> = labels
        .iter()
        .filter(|l| l.role != Role::Positive)
        .cloned()
        .collect();
    one.push(labels[0].clone());
    let o = score(&[(ID, &t)], &one, &Params::default());
    assert_eq!(o.status, Status::Exploratory);
    assert!(!o.can_certify);
}

#[test]
fn focus_loss_overlap_and_detector_labels_are_dropped_with_reasons() {
    let (mut t, mut labels) = fixture(true);
    // Focus lost inside the first positive trial.
    for (at, detail) in [(2200, "lost"), (2300, "gained")] {
        t.events.push(Event {
            t: at,
            kind: "focus".into(),
            detail: detail.into(),
        });
    }
    // A second positive overlapping the second trial, in another cohort.
    labels.push(Label {
        cohort: "other".into(),
        t_ms: 5000 + 600,
        ..labels[1].clone()
    });
    // A detector's own spike.
    labels.push(Label {
        source: Source::Detector,
        t_ms: 80_000,
        ..labels[2].clone()
    });
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.loading_or_focus, 1);
    assert_eq!(o.dropped.overlapping, 2);
    assert_eq!(o.dropped.detector, 1);
    assert_eq!(o.trials["positive/brief"], 8);
}

#[test]
fn labels_off_the_window_clock_lose_only_the_straddling_windows() {
    let (t, mut labels) = fixture(true);
    for l in &mut labels {
        l.t_ms += 37;
    }
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.incomplete, 0);
    assert_eq!(o.status, Status::Scored);
    assert_eq!(o.trials["positive/brief"], 10);
    // The window at the trigger straddles it and is left out: two brief-handler
    // windows (slot 0) are lost, the rest still rank first.
    assert_eq!(o.functions[0].rva, BRIEF);
    assert_eq!(o.functions[0].positive, 5);
}

#[test]
fn everything_between_focus_lost_and_gained_is_left_out() {
    let (mut t, labels) = fixture(true);
    for (at, detail) in [(1_000, "lost"), (95_000, "gained")] {
        t.events.push(Event {
            t: at,
            kind: "focus".into(),
            detail: detail.into(),
        });
    }
    t.events.sort_by_key(|e| e.t);
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.loading_or_focus, 30);
    assert!(!o.can_certify);
    assert_eq!(o.status, Status::InsufficientControls);
}

#[test]
fn press_and_release_of_one_action_merge_and_weak_labels_never_certify() {
    use sledgehammer_trace::occurrence::Instant;
    let (t, mut labels) = fixture(true);
    let releases: Vec<Label> = labels
        .iter()
        .filter(|l| l.role == Role::Positive)
        .map(|l| Label {
            t_ms: l.t_ms + 80,
            instant: Instant::KeyUp,
            ..l.clone()
        })
        .collect();
    labels.extend(releases);
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.merged_duplicates, 10);
    assert_eq!(o.dropped.overlapping, 0);
    assert!(o.can_certify);
    let p = Params {
        instant: Some(Instant::KeyUp),
        ..Params::default()
    };
    let o = score(&[(ID, &t)], &labels, &p);
    assert_eq!(o.dropped.other_instant, 30);

    // Recollected times are scored but never certify.
    let (t, mut labels) = fixture(true);
    for l in labels.iter_mut().filter(|l| l.role == Role::Positive) {
        l.source = Source::Recollection;
    }
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.status, Status::Scored);
    assert!(!o.can_certify);

    // One control trial is not enough.
    let (t, labels) = fixture(true);
    let few: Vec<Label> = labels
        .iter()
        .filter(|l| l.role == Role::Positive || l.t_ms == 32_000)
        .cloned()
        .collect();
    let o = score(&[(ID, &t)], &few, &Params::default());
    assert_eq!(o.status, Status::Scored);
    assert!(!o.can_certify);

    // A label less certain than the span after is left out.
    let (t, mut labels) = fixture(true);
    labels[0].uncertainty_ms = 2000;
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.uncertain, 1);
}

/// A leaf trace of `n` windows of 100 ms, with what `hits` answers for each window.
fn trace_of(n: u64, hits: impl Fn(u64) -> Vec<u32>) -> Trace {
    let mut w = TraceWriter::new(Vec::new(), 100, &"ab".repeat(32)).unwrap();
    for i in 0..n {
        let mut h: Vec<(u32, u32)> = hits(i).into_iter().map(|f| (f, 1)).collect();
        h.push((LOOP, 1));
        let mut l = h.clone();
        w.window_with_leaf(i * 100, 10, &mut h, &mut l).unwrap();
    }
    Trace::read(&w.finish().unwrap()).unwrap()
}

fn label(t_ms: u64, role: Role) -> Label {
    Label {
        trace: ID.into(),
        t_ms,
        uncertainty_ms: 0,
        role,
        cohort: "a".into(),
        source: Source::Marker,
        instant: Default::default(),
        notes: None,
    }
}

/// Positives at 2 s, 5 s, ... and as many controls after them.
fn alternating(each: u64) -> Vec<Label> {
    (0..2 * each)
        .map(|k| {
            let role = if k < each {
                Role::Positive
            } else {
                Role::MatchedNegative
            };
            label(2000 + k * 3000, role)
        })
        .collect()
}

/// A function that is busy all through the recording and happens to miss the controls
/// scores higher, but the one that runs only after the action comes first.
#[test]
fn a_function_that_runs_all_the_time_ranks_below_one_that_does_not() {
    const BUSY: u32 = 0x50;
    let labels = alternating(10);
    let trial = |t: u64| {
        labels
            .iter()
            .position(|l| (l.t_ms..l.t_ms + 500).contains(&t))
    };
    let t = trace_of(640, |i| {
        let mut f = Vec::new();
        match trial(i * 100) {
            Some(k) if k < 7 => f.extend([BRIEF, BUSY]),
            Some(k) if k < 9 => f.push(BUSY),
            Some(_) => {}
            None if i % 2 == 0 => f.push(BUSY),
            None => {}
        }
        f
    });
    let o = score(&[(ID, &t)], &labels, &Params::default());
    let order: Vec<u32> = o.functions.iter().map(|f| f.rva).collect();
    assert_eq!(order, [BRIEF, LOOP, BUSY]);
    // The scores say what they always said.
    assert!((find(&o, BRIEF) - 0.7).abs() < 1e-9);
    assert!((find(&o, BUSY) - 0.9).abs() < 1e-9);
    assert_eq!(o.functions[0].background, Some(0.0));
    assert_eq!(o.functions[1].background, Some(1.0));
    assert!(o.functions[2].background.unwrap() > 0.8);
}

/// Of two functions alike in the trials, the one that runs less elsewhere comes first.
#[test]
fn ties_go_to_the_function_that_runs_least_elsewhere() {
    let labels = alternating(5);
    let t = trace_of(400, |i| match i * 100 {
        // Every positive has both.
        t if t < 17_000 && (t + 1000) % 3000 < 500 && t >= 2000 => vec![BRIEF, PANEL, REWARD],
        // The first control has all three, so the score is 0.8 for each.
        17_000 => vec![BRIEF, PANEL, REWARD],
        38_000 => vec![BRIEF],
        39_000 => vec![BRIEF, PANEL],
        _ => vec![],
    });
    let o = score(&[(ID, &t)], &labels, &Params::default());
    let order: Vec<u32> = o.functions.iter().map(|f| f.rva).collect();
    assert_eq!(order, [REWARD, PANEL, BRIEF, LOOP]);
    // 400 windows less the 25 after the positives; a window counts for the five spans that
    // hold it.
    let elsewhere: Vec<f64> = o.functions.iter().map(|f| f.background.unwrap()).collect();
    let share = |spans: f64| spans / 375.0;
    assert_eq!(elsewhere[..3], [share(5.0), share(10.0), share(15.0)]);
}

/// Windows close together share spans, and those are counted once.
#[test]
fn a_run_of_windows_counts_each_span_once() {
    let labels = alternating(5);
    let t = trace_of(400, |i| match i {
        20 | 370..=379 => vec![BRIEF],
        _ => vec![],
    });
    let o = score(&[(ID, &t)], &labels, &Params::default());
    let brief = o.functions.iter().find(|f| f.rva == BRIEF).unwrap();
    assert_eq!(brief.background, Some(14.0 / 375.0));
}

/// The span after a positive nobody could use is still not the rest of the recording.
#[test]
fn dropped_positives_do_not_count_as_background() {
    let labels = alternating(5);
    let mut t = trace_of(400, |i| match i {
        20..=24 | 50..=54 => vec![BRIEF],
        _ => vec![],
    });
    // The second positive lacks a window.
    t.windows.remove(51);
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.incomplete, 1);
    let brief = o.functions.iter().find(|f| f.rva == BRIEF).unwrap();
    assert_eq!(brief.background, Some(0.0));
}

/// Too little besides the trials: no background, and the score alone orders.
#[test]
fn a_short_recording_has_no_background() {
    let labels = [
        label(1000, Role::Positive),
        label(3000, Role::Positive),
        label(5000, Role::MatchedNegative),
    ];
    let hits = |i| match i {
        10 | 30 => vec![BRIEF],
        _ => vec![],
    };
    // Ten windows belong to the positives, so 109 leave 99 and 110 leave 100.
    for (n, some) in [(109, false), (110, true)] {
        let t = trace_of(n, hits);
        let o = score(&[(ID, &t)], &labels, &Params::default());
        assert_eq!(o.functions[0].rva, BRIEF);
        assert_eq!(o.functions[0].background.is_some(), some, "{n} windows");
    }
}

#[test]
fn a_trial_needs_every_whole_window_after_its_trigger() {
    let p = Params::default();
    let full = trace_of(60, |_| vec![]);
    let without = |t: u64| {
        let mut x = full.clone();
        x.windows.retain(|w| w.t != t);
        trial_gap(&x, 2000, &p)
    };
    assert_eq!(trial_gap(&full, 2000, &p), None);
    // The first and last window of [2000, 2500) are needed, their neighbours are not.
    for (t, gap) in [
        (1000, None),
        (1900, None),
        (2000, Some(Gap::Incomplete)),
        (2400, Some(Gap::Incomplete)),
        (2500, None),
    ] {
        assert_eq!(without(t), gap, "without the window at {t}");
    }
    assert_eq!(trial_gap(&full, 999, &p), Some(Gap::Incomplete));
    assert_eq!(trial_gap(&full, 1000, &p), None);
    // A span after the trigger that holds no whole window says nothing.
    let short = Params { after_ms: 50, ..p };
    assert_eq!(trial_gap(&full, 2000, &short), Some(Gap::Incomplete));
}

#[test]
fn labels_nobody_can_score_are_counted_by_reason() {
    let (t, mut labels) = fixture(true);
    labels[0].role = Role::Unknown;
    labels[1].trace = "another".into();
    // As uncertain as the span after is long: still usable.
    labels[2].uncertainty_ms = 500;
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.dropped.unknown_role, 1);
    assert_eq!(o.dropped.unknown_trace, 1);
    assert_eq!(o.dropped.uncertain, 0);
    assert_eq!(o.trials["positive/brief"], 8);
}

/// Triggers merge below 500 ms, and spans that only touch do not overlap.
#[test]
fn triggers_merge_and_overlap_at_their_exact_limits() {
    let t = trace_of(200, |_| vec![]);
    let run = |gap: u64, same: bool| {
        let mut b = label(3000 + gap, Role::Positive);
        if !same {
            b.cohort = "b".into();
        }
        let labels = [label(3000, Role::Positive), b];
        score(&[(ID, &t)], &labels, &Params::default()).dropped
    };
    assert_eq!(run(499, true).merged_duplicates, 1);
    assert_eq!(run(500, true).merged_duplicates, 0);
    assert_eq!(run(499, false).merged_duplicates, 0);
    assert_eq!(run(1400, true).overlapping, 2);
    assert_eq!(run(1500, true).overlapping, 0);
    // The same with the control first.
    for (t_ms, dropped) in [(4400, 2), (4500, 0)] {
        let labels = [
            label(3000, Role::MatchedNegative),
            label(t_ms, Role::Positive),
        ];
        let o = score(&[(ID, &t)], &labels, &Params::default());
        assert_eq!(o.dropped.overlapping, dropped, "{t_ms}");
    }
}

/// The same times in two recordings are different trials.
#[test]
fn trials_of_two_recordings_neither_merge_nor_overlap() {
    let (t, labels) = fixture(true);
    let mut both = labels.clone();
    both.extend(labels.iter().map(|l| Label {
        trace: "trace-b".into(),
        ..l.clone()
    }));
    let o = score(&[(ID, &t), ("trace-b", &t)], &both, &Params::default());
    assert_eq!(o.dropped, Default::default());
    let brief = &o.functions[0];
    assert_eq!((brief.rva, brief.positive), (BRIEF, 14));
    assert_eq!(brief.sessions, 2);
}

/// The time to the first window a function ran in, and what ran before the trigger.
#[test]
fn lag_and_the_span_before_are_told_apart() {
    let labels = alternating(5);
    let t = trace_of(400, |i| {
        let t = i * 100;
        let k = labels
            .iter()
            .position(|l| t >= l.t_ms - 1000 && t < l.t_ms + 500);
        match k {
            Some(k) if k < 5 && t == labels[k].t_ms + 200 => vec![BRIEF],
            Some(k) if k < 5 && t == labels[k].t_ms + 300 => vec![BRIEF, PANEL],
            Some(k) if k < 5 && t == labels[k].t_ms - 100 => vec![PANEL],
            _ => vec![],
        }
    });
    let o = score(&[(ID, &t)], &labels, &Params::default());
    let row = |rva| o.functions.iter().find(|f| f.rva == rva).unwrap();
    assert_eq!(row(BRIEF).median_lag_ms, Some(200));
    assert_eq!(row(BRIEF).preceding, Some(0.0));
    assert_eq!(row(PANEL).preceding, Some(1.0));
    assert_eq!(row(PANEL).examples.len(), 3);
    // The middle one of 0, 0, 100, 300 and 400 ms.
    let t = trace_of(400, |i| match i {
        20 | 50 | 81 | 113 | 144 => vec![BRIEF],
        _ => vec![],
    });
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.functions[0].median_lag_ms, Some(100));
}

/// Exactly the fewest positives and controls are enough to certify.
#[test]
fn certification_starts_at_the_smallest_allowed_counts() {
    let t = trace_of(400, |i| if i == 20 { vec![BRIEF] } else { vec![] });
    for (each, ok) in [(4, false), (5, true)] {
        let o = score(&[(ID, &t)], &alternating(each), &Params::default());
        assert_eq!(o.status, Status::Scored);
        assert_eq!(o.can_certify, ok, "{each} of each");
    }
    let two = Params {
        min_positives: 2,
        min_controls: 2,
        ..Params::default()
    };
    let o = score(&[(ID, &t)], &alternating(2), &two);
    assert_eq!(o.status, Status::Scored);
    assert!(o.can_certify);
}

/// The score never looks before the trigger, so a window missing there costs no trial. The
/// comparison of the spans before uses the trials that have theirs whole.
#[test]
fn a_gap_before_the_trigger_keeps_the_trial() {
    let (t, labels) = fixture(true);
    let whole = score(&[(ID, &t)], &labels, &Params::default());
    let mut cut = t.clone();
    // One window before each of the first three positives.
    cut.windows.retain(|w| ![1900, 4000, 7500].contains(&w.t));
    let o = score(&[(ID, &cut)], &labels, &Params::default());
    assert_eq!(o.trials, whole.trials);
    assert_eq!(o.dropped, whole.dropped);
    assert!(o.can_certify);
    for (a, b) in o.functions.iter().zip(&whole.functions) {
        assert_eq!((a.rva, a.score, a.preceding), (b.rva, b.score, b.preceding));
    }
    // No control has its span before whole: nothing to compare there.
    cut.windows
        .retain(|w| !(31_000..61_000).contains(&w.t) || w.t % 3000 != 1900);
    let o = score(&[(ID, &cut)], &labels, &Params::default());
    assert_eq!(o.trials, whole.trials);
    assert_eq!(o.functions[0].score, whole.functions[0].score);
    assert_eq!(o.functions[0].preceding, None);
}

/// A function that ran before three of the four whole positives, and none of the controls.
#[test]
fn the_span_before_is_a_rate_over_the_trials_that_have_it() {
    let labels = alternating(5);
    let mut t = trace_of(400, |i| match i {
        15 | 45 | 75 => vec![BRIEF],
        20 | 50 | 80 | 110 | 140 => vec![BRIEF],
        _ => vec![],
    });
    t.windows.retain(|w| w.t != 13_500);
    let o = score(&[(ID, &t)], &labels, &Params::default());
    assert_eq!(o.functions[0].rva, BRIEF);
    assert_eq!(o.functions[0].score, Some(1.0));
    assert_eq!(o.functions[0].preceding, Some(0.75));
}
