//! Card 20: the deterministic occurrence fixture and its failure cases.
use sledgehammer_trace::occurrence::{score, Label, Params, Role, Source, Status};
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
