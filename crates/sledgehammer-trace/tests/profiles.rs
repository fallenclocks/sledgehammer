//! Card 21: tell a keyless transition, a repeated short event, a background loop and
//! an unrelated UI action apart, then group and check on held-out occurrences.
use std::collections::BTreeSet;

use sledgehammer_trace::profiles::{changes, group, held_out, idf, Kind, Member, Params, Verdict};
use sledgehammer_trace::{Count, Trace, TraceWriter};

const LOOP: u32 = 0x10;

fn set(base: u32, n: u32) -> Vec<(u32, u32)> {
    (0..n).map(|i| (base + i, 1)).collect()
}

/// 60 s: set A until 20 s, then set B (a keyless transition); the loop throughout;
/// set C for one window at each of `repeats`; set E for one window at `ui`.
fn session(repeats: &[u64], ui: Option<u64>) -> Trace {
    let mut w = TraceWriter::new(Vec::new(), 100, &"ab".repeat(32)).unwrap();
    for i in 0..600u64 {
        let t = i * 100;
        let mut hits = vec![(LOOP, 1)];
        hits.extend(if t < 20_000 {
            set(0x100, 16)
        } else {
            set(0x200, 16)
        });
        if repeats.contains(&t) {
            hits.extend(set(0x300, 5));
        }
        if ui == Some(t) {
            hits.extend(set(0x500, 5));
        }
        let mut leaf = hits.clone();
        w.window_with_leaf(t, 0, &mut hits, &mut leaf).unwrap();
    }
    Trace::read(&w.finish().unwrap()).unwrap()
}

#[test]
fn four_kinds_of_activity_are_told_apart() {
    let t = session(&[25_000, 30_000, 35_000, 40_000, 45_000], Some(52_000));
    let weights = idf(&[&t], Count::Leaf);
    assert_eq!(weights[&LOOP], 0.0, "the background loop weighs nothing");
    let found = changes(&t, None, &weights, &Params::default());
    let sustained: Vec<_> = found.iter().filter(|c| c.kind == Kind::Sustained).collect();
    let bursts: Vec<_> = found.iter().filter(|c| c.kind == Kind::Burst).collect();
    assert_eq!(sustained.len(), 1, "{found:#?}");
    assert_eq!(sustained[0].t_ms, 20_000);
    let times: Vec<u64> = bursts.iter().map(|c| c.t_ms).collect();
    assert_eq!(times, [25_000, 30_000, 35_000, 40_000, 45_000, 52_000]);

    let members: Vec<Member> = found
        .into_iter()
        .map(|change| Member {
            session: "s1".into(),
            change,
        })
        .collect();
    let groups = group(&members, 0.3, &[]);
    let repeated = groups
        .iter()
        .find(|g| g.kind == Kind::Burst && g.members.len() == 5)
        .expect("one group of five bursts");
    assert!(!repeated.one_off);
    assert!(repeated.specificity > 0.5, "{}", repeated.specificity);
    let ui = groups
        .iter()
        .find(|g| g.members == [6])
        .expect("the UI action stays alone");
    assert!(ui.one_off);
    let transition = groups.iter().find(|g| g.kind == Kind::Sustained).unwrap();
    assert_eq!(transition.members.len(), 1);
    let json = serde_json::to_string(&groups).unwrap();
    let back: Vec<sledgehammer_trace::profiles::Group> = serde_json::from_str(&json).unwrap();
    assert_eq!(back.len(), groups.len());
    assert_eq!(back[0].members, groups[0].members);
    assert_eq!(back[0].centroid.len(), groups[0].centroid.len());
    // Ranked: the repeated event first, one-offs last.
    assert_eq!(groups[0].members, repeated.members);
    assert!(groups.last().unwrap().one_off);
}

#[test]
fn labels_stay_pending_until_held_out_support_and_one_offs_never_upgrade() {
    let train = session(&[25_000, 30_000, 35_000], Some(52_000));
    let test = session(&[26_000, 33_000, 41_000], None);
    let weights = idf(&[&train, &test], Count::Leaf);
    let p = Params::default();
    let members: Vec<Member> = changes(&train, None, &weights, &p)
        .into_iter()
        .map(|change| Member {
            session: "train".into(),
            change,
        })
        .collect();
    let mut groups = group(&members, 0.3, &[]);
    let g = groups.iter_mut().find(|g| g.members.len() == 3).unwrap();
    g.label("broad: some repeated action");
    assert!(matches!(g.verdict, Verdict::Pending(_)));
    let held: Vec<_> = changes(&test, None, &weights, &p)
        .into_iter()
        .filter(|c| c.kind == Kind::Burst)
        .map(|c| c.profile)
        .collect();
    assert_eq!(held.len(), 3);
    let controls: Vec<_> = changes(&train, None, &weights, &p)
        .into_iter()
        .filter(|c| c.t_ms == 52_000)
        .map(|c| c.profile)
        .collect();
    let support = held_out(g, &held, &controls, 0.3);
    assert!((support - 1.0).abs() < 1e-9, "{support}");
    assert!(g.confirm(support, 0.8));

    let one = groups
        .iter_mut()
        .find(|g| g.one_off && g.kind == Kind::Burst)
        .unwrap();
    one.label("menu opened");
    assert!(!one.confirm(1.0, 0.1), "a one-off is never upgraded");
    one.reject();
    assert_eq!(one.verdict, Verdict::Rejected);
}

#[test]
fn a_user_split_keeps_members_apart() {
    let t = session(&[25_000, 30_000, 35_000, 40_000], None);
    let weights = idf(&[&t], Count::Leaf);
    let members: Vec<Member> = changes(&t, None, &weights, &Params::default())
        .into_iter()
        .filter(|c| c.kind == Kind::Burst)
        .map(|change| Member {
            session: "s".into(),
            change,
        })
        .collect();
    assert_eq!(group(&members, 0.3, &[]).len(), 1);
    let split = group(&members, 0.3, &[BTreeSet::from([2, 3])]);
    assert_eq!(split.len(), 2);
    assert!(split.iter().any(|g| g.members == [2, 3]));
    assert!(split.iter().any(|g| g.members == [0, 1]));
}

#[test]
fn steady_play_has_no_changes() {
    let mut w = TraceWriter::new(Vec::new(), 100, "x").unwrap();
    for i in 0..300u64 {
        let mut hits = set(0x100, 10);
        let mut leaf = hits.clone();
        w.window_with_leaf(i * 100, 0, &mut hits, &mut leaf)
            .unwrap();
    }
    let t = Trace::read(&w.finish().unwrap()).unwrap();
    let weights = idf(&[&t], Count::Leaf);
    assert!(changes(&t, None, &weights, &Params::default()).is_empty());
}

#[test]
fn a_recording_gap_is_not_a_change() {
    let mut w = TraceWriter::new(Vec::new(), 100, "x").unwrap();
    for i in (0..100u64).chain(300..400) {
        let mut hits = if i < 100 {
            set(0x100, 16)
        } else {
            set(0x200, 16)
        };
        hits.push((LOOP, 1));
        let mut leaf = hits.clone();
        w.window_with_leaf(i * 100, 0, &mut hits, &mut leaf)
            .unwrap();
    }
    let t = Trace::read(&w.finish().unwrap()).unwrap();
    let weights = idf(&[&t], Count::Leaf);
    let found = changes(&t, None, &weights, &Params::default());
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn an_unfocused_stretch_hides_changes_inside_it() {
    let mut t = session(&[25_000], None);
    for (at, detail) in [(18_000, "lost"), (27_000, "gained")] {
        t.events.push(sledgehammer_trace::Event {
            t: at,
            kind: "focus".into(),
            detail: detail.into(),
        });
    }
    t.events.sort_by_key(|e| e.t);
    let weights = idf(&[&t], Count::Leaf);
    let found = changes(&t, None, &weights, &Params::default());
    assert!(
        found.iter().all(|c| !(17_000..28_000).contains(&c.t_ms)),
        "{found:#?}"
    );
}
