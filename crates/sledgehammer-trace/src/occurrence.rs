//! Score brief actions by occurrence, not by window.
//!
//! A handler that runs for one 100 ms window after each of a few actions has a low
//! window rate (the 15 % leaf cutoff of [`crate::around_by`] can hide it) but a high
//! occurrence rate. [`score`] counts a function at most once per valid occurrence and
//! compares labelled positives with matched controls:
//!
//! `score = positive rate - highest control cohort rate`
//!
//! * Intervals are half-open: `[t - before_ms, t)` before and `[t, t + after_ms)`
//!   after. A window that straddles a boundary is left out, not the trial; a trial
//!   missing a window wholly inside its span after is incomplete. One missing a window
//!   of its span before still counts for the score, which never looks there, but not for
//!   [`Scored::preceding`].
//! * Incomplete, overlapping, out-of-focus and loading trials are dropped from the
//!   comparison, with a count per reason. Duplicate triggers of one event merge.
//! * A label from the detector itself is never independent proof and is not used.
//! * Without a valid control the result is `insufficient_controls` with counts only.
//!   A single positive is exploratory. Stack-only counts, recollected times, too few
//!   controls and labels less certain than the span after never certify a role.
//! * Functions are ordered by the score or, when that is lower, by the positive rate minus
//!   how often the function runs in the rest of the recording ([`Scored::background`]).
//!   Ties go to the function that runs least elsewhere. The score itself never changes.
//! * Co-occurrence is not a call: nothing here says one function called another or
//!   how many times it ran.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::format::Trace;
use crate::query::Count;
use crate::transitions::Breaks;

/// What a label says about its moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// The action of interest happened.
    Positive,
    /// A matched moment without the action.
    MatchedNegative,
    /// A moment with something easily confused with the action.
    Confounder,
    /// Not known; not scored.
    Unknown,
}

/// Where a label's time came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A marker written at the moment (play script, hotkey).
    #[default]
    Marker,
    /// The user's recollection: time uncertain.
    Recollection,
    /// A detector's own spike. Never independent proof.
    Detector,
}

/// Which instant the time marks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Instant {
    /// Key or button pressed.
    #[default]
    KeyDown,
    /// Key or button released.
    KeyUp,
    /// A state change observed by a tool.
    StateChange,
    /// A visible confirmation on screen (can lag the change).
    VisibleConfirmation,
}

/// One labelled moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Label {
    /// Digest of the trace it belongs to.
    pub trace: String,
    /// Start or trigger time, ms since the trace began.
    pub t_ms: u64,
    /// How far off `t_ms` may be.
    #[serde(default)]
    pub uncertainty_ms: u64,
    /// Positive, control or unknown.
    pub role: Role,
    /// Group of comparable moments (for example `conversation`, `reward`).
    #[serde(default)]
    pub cohort: String,
    /// Where the time came from.
    #[serde(default)]
    pub source: Source,
    /// Which instant it marks.
    #[serde(default)]
    pub instant: Instant,
    /// Free notes, kept private.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Settings for [`score`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Params {
    /// Span before the trigger.
    pub before_ms: u64,
    /// Span after the trigger.
    pub after_ms: u64,
    /// Triggers of one role and cohort closer than this merge into one event.
    pub merge_ms: u64,
    /// Fewest valid positives for a result that can certify a role.
    pub min_positives: usize,
    /// Fewest valid control trials for a result that can certify a role.
    pub min_controls: usize,
    /// Score only labels of this instant (key down, key up, ...). `None` uses all,
    /// and labels of one event at different instants merge into the earliest.
    pub instant: Option<Instant>,
    /// Most functions returned.
    pub limit: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            before_ms: 1000,
            after_ms: 500,
            merge_ms: 500,
            min_positives: 5,
            min_controls: 5,
            instant: None,
            limit: 20,
        }
    }
}

/// Overall state of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Positives and controls were compared.
    Scored,
    /// No valid control: descriptive counts only.
    InsufficientControls,
    /// Too few positives: a lead, not a result.
    Exploratory,
}

/// Trials left out, by reason.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dropped {
    /// A window after the trigger was missing.
    pub incomplete: usize,
    /// Its span overlaps another trial.
    pub overlapping: usize,
    /// It overlaps a load, a pause or a stretch without focus.
    pub loading_or_focus: usize,
    /// Its trace was not given.
    pub unknown_trace: usize,
    /// Its role is unknown.
    pub unknown_role: usize,
    /// It came from the detector itself.
    pub detector: usize,
    /// Duplicate triggers merged into an earlier one.
    pub merged_duplicates: usize,
    /// Its time is less certain than the span after the trigger.
    pub uncertain: usize,
    /// Another instant than the one asked for.
    pub other_instant: usize,
}

/// One function's occurrence counts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Scored {
    /// The function.
    pub rva: u32,
    /// Positive trials it was seen after.
    pub positive: usize,
    /// Valid positive trials.
    pub positive_trials: usize,
    /// Per control cohort: trials it was seen after, of valid trials.
    pub controls: BTreeMap<String, (usize, usize)>,
    /// Positive rate minus the highest control rate (`None` without controls).
    pub score: Option<f64>,
    /// The same comparison over the span before the trigger: for changes that can
    /// precede what the label marks (a visible confirmation lags its cause). Only trials
    /// with every window before the trigger count; `None` when a group has none.
    pub preceding: Option<f64>,
    /// How often it runs when none of the positives did: the share of spans as long as the
    /// one after a trigger, anywhere else in the same recordings, that hold it. `None`
    /// when too little else was recorded. Only the order of the functions uses it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<f64>,
    /// Median ms from the trigger to the first window it was seen in, positives only.
    pub median_lag_ms: Option<u64>,
    /// Sessions its positive trials came from.
    pub sessions: usize,
    /// Up to three positive trigger times, as `(trace, t_ms)`.
    pub examples: Vec<(String, u64)>,
}

/// Result of [`score`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Occurrences {
    /// Overall state.
    pub status: Status,
    /// `true` only for a scored result on leaf counts with enough positives and
    /// controls, every positive timed by a marker.
    pub can_certify: bool,
    /// Counts used. Stack and leaf results are never mixed.
    pub count: Count,
    /// Valid trials by role and cohort, as `role/cohort`.
    pub trials: BTreeMap<String, usize>,
    /// Trials left out.
    pub dropped: Dropped,
    /// Functions, best first.
    pub functions: Vec<Scored>,
}

/// Fewest spans outside the positive trials that say how often a function runs anyway.
const MIN_BACKGROUND_SPANS: u64 = 100;

/// For each of `candidates`, the share of spans of `after_ms`, one starting at every window
/// slot, that hold the function. Windows after a trigger of `positives` (usable as a trial or
/// not) are left out.
fn background(
    traces: &BTreeMap<&str, &Trace>,
    positives: &[&Label],
    candidates: &BTreeSet<u32>,
    after_ms: u64,
    leaf: bool,
) -> Option<BTreeMap<u32, f64>> {
    let mut covered: BTreeMap<u32, u64> = candidates.iter().map(|&f| (f, 0)).collect();
    let mut spans = 0;
    for (id, trace) in traces {
        let w = u64::from(trace.window_ms.max(1));
        let long = (after_ms / w).max(1);
        let after: Vec<u64> = positives
            .iter()
            .filter(|t| t.trace == *id)
            .map(|t| t.t_ms)
            .collect();
        // The first span start of each function not counted yet.
        let mut next: BTreeMap<u32, u64> = BTreeMap::new();
        for win in &trace.windows {
            if after
                .iter()
                .any(|&t| win.t + w > t && win.t < t.saturating_add(after_ms))
            {
                continue;
            }
            spans += 1;
            let slot = win.t / w;
            for (f, _) in if leaf { &win.leaf } else { &win.hits } {
                let Some(n) = covered.get_mut(f) else {
                    continue;
                };
                let from = next
                    .get(f)
                    .copied()
                    .unwrap_or(0)
                    .max((slot + 1).saturating_sub(long));
                *n += (slot + 1).saturating_sub(from);
                next.insert(*f, slot + 1);
            }
        }
    }
    #[allow(clippy::cast_precision_loss)]
    (spans >= MIN_BACKGROUND_SPANS).then(|| {
        covered
            .into_iter()
            .map(|(f, n)| (f, (n as f64 / spans as f64).min(1.0)))
            .collect()
    })
}

struct Trial<'a> {
    trace: &'a str,
    source: Source,
    t: u64,
    role: Role,
    cohort: String,
    /// `None` when the recorder missed a window of the span before.
    pre: Option<BTreeSet<u32>>,
    post: BTreeMap<u32, u64>,
}

/// The rate of the positives minus the highest rate of a control cohort. `None` without
/// controls, or when a group has no rate.
fn over_controls(
    positives: &[&Trial],
    cohorts: &BTreeMap<String, Vec<&Trial>>,
    rate: impl Fn(&[&Trial]) -> Option<f64>,
) -> Option<f64> {
    if cohorts.is_empty() {
        return None;
    }
    let mut worst = 0.0_f64;
    for trials in cohorts.values() {
        worst = worst.max(rate(trials)?);
    }
    Some(rate(positives)? - worst)
}

const fn word(role: &Role) -> &'static str {
    match role {
        Role::Positive => "positive",
        Role::MatchedNegative => "matched_negative",
        Role::Confounder => "confounder",
        Role::Unknown => "unknown",
    }
}

/// Why [`score`] cannot use a trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gap {
    /// A window wholly inside the span after is missing, or the span before reaches before
    /// the trace.
    Incomplete,
    /// The game was loading or out of focus.
    Interrupted,
}

/// Why [`score`] would drop a trial at `t_ms` of `trace`, or `None` when it can use it.
/// Ask only once the trace reaches past the trial's span after.
#[must_use]
pub fn trial_gap(trace: &Trace, t_ms: u64, p: &Params) -> Option<Gap> {
    gap(trace, &Breaks::of(trace), t_ms, p)
}

fn gap(trace: &Trace, breaks: &Breaks, t_ms: u64, p: &Params) -> Option<Gap> {
    let Some(lo) = t_ms.checked_sub(p.before_ms) else {
        return Some(Gap::Incomplete);
    };
    let hi = t_ms + p.after_ms;
    if breaks.interrupts(lo, hi) {
        return Some(Gap::Interrupted);
    }
    (!complete(trace, t_ms, hi)).then_some(Gap::Incomplete)
}

/// Whether the trace holds every window slot wholly inside `[a, b)` on the window clock, and
/// there is one. A window that straddles a boundary is left out; the trial stays.
fn complete(trace: &Trace, a: u64, b: u64) -> bool {
    let w = u64::from(trace.window_ms.max(1));
    let want = (b / w).saturating_sub(a.div_ceil(w));
    let have = trace.windows.iter().filter(|x| x.t >= a && x.t + w <= b);
    want != 0 && u64::try_from(have.count()) == Ok(want)
}

/// Scores functions by occurrence. `sessions` pairs each trace digest with its trace.
#[must_use]
pub fn score(sessions: &[(&str, &Trace)], labels: &[Label], p: &Params) -> Occurrences {
    let traces: BTreeMap<&str, &Trace> = sessions.iter().copied().collect();
    let leaf = !sessions.is_empty()
        && sessions
            .iter()
            .all(|(_, t)| t.windows.iter().any(|w| !w.leaf.is_empty()));
    let count = if leaf { Count::Leaf } else { Count::Stack };
    let mut dropped = Dropped::default();

    // Usable labels, duplicates merged.
    let mut sorted: Vec<&Label> = labels.iter().collect();
    sorted.sort_by(|a, b| {
        (&a.trace, a.role, &a.cohort, a.t_ms, a.instant)
            .cmp(&(&b.trace, b.role, &b.cohort, b.t_ms, b.instant))
    });
    let mut events: Vec<&Label> = Vec::new();
    for l in sorted {
        if !traces.contains_key(l.trace.as_str()) {
            dropped.unknown_trace += 1;
            continue;
        }
        if l.role == Role::Unknown {
            dropped.unknown_role += 1;
            continue;
        }
        if l.source == Source::Detector {
            dropped.detector += 1;
            continue;
        }
        if p.instant.is_some_and(|i| i != l.instant) {
            dropped.other_instant += 1;
            continue;
        }
        if l.uncertainty_ms > p.after_ms {
            dropped.uncertain += 1;
            continue;
        }
        if let Some(prev) = events.last() {
            if prev.trace == l.trace
                && prev.role == l.role
                && prev.cohort == l.cohort
                && l.t_ms.saturating_sub(prev.t_ms) < p.merge_ms
            {
                dropped.merged_duplicates += 1;
                continue;
            }
        }
        events.push(l);
    }

    // Overlapping spans in one trace drop every trial involved.
    let span = |l: &Label| (l.t_ms.saturating_sub(p.before_ms), l.t_ms + p.after_ms);
    let mut overlapping = vec![false; events.len()];
    for i in 0..events.len() {
        for j in i + 1..events.len() {
            let (a, b) = (span(events[i]), span(events[j]));
            if events[i].trace == events[j].trace && a.0 < b.1 && b.0 < a.1 {
                overlapping[i] = true;
                overlapping[j] = true;
            }
        }
    }

    let breaks: BTreeMap<&str, Breaks> = traces.iter().map(|(k, t)| (*k, Breaks::of(t))).collect();
    let mut trials = Vec::new();
    for (i, l) in events.iter().enumerate() {
        if overlapping[i] {
            dropped.overlapping += 1;
            continue;
        }
        let t = traces[l.trace.as_str()];
        let w = u64::from(t.window_ms.max(1));
        let (lo, hi) = span(l);
        match gap(t, &breaks[l.trace.as_str()], l.t_ms, p) {
            Some(Gap::Incomplete) => {
                dropped.incomplete += 1;
                continue;
            }
            Some(Gap::Interrupted) => {
                dropped.loading_or_focus += 1;
                continue;
            }
            None => {}
        }
        let mut pre = BTreeSet::new();
        let mut post = BTreeMap::new();
        for win in &t.windows {
            let list = if leaf { &win.leaf } else { &win.hits };
            if win.t >= lo && win.t + w <= l.t_ms {
                pre.extend(list.iter().map(|h| h.0));
            } else if win.t >= l.t_ms && win.t + w <= hi {
                for h in list {
                    post.entry(h.0).or_insert(win.t - l.t_ms);
                }
            }
        }
        trials.push(Trial {
            trace: l.trace.as_str(),
            source: l.source,
            t: l.t_ms,
            role: l.role,
            cohort: l.cohort.clone(),
            pre: complete(t, lo, l.t_ms).then_some(pre),
            post,
        });
    }

    let mut by_group: BTreeMap<String, usize> = BTreeMap::new();
    for tr in &trials {
        *by_group
            .entry(format!("{}/{}", word(&tr.role), tr.cohort))
            .or_default() += 1;
    }
    let positives: Vec<&Trial> = trials.iter().filter(|t| t.role == Role::Positive).collect();
    let mut cohorts: BTreeMap<String, Vec<&Trial>> = BTreeMap::new();
    for tr in trials.iter().filter(|t| t.role != Role::Positive) {
        cohorts
            .entry(format!("{}/{}", word(&tr.role), tr.cohort))
            .or_default()
            .push(tr);
    }
    let status = if cohorts.is_empty() {
        Status::InsufficientControls
    } else if positives.len() < 2 {
        Status::Exploratory
    } else {
        Status::Scored
    };

    let candidates: BTreeSet<u32> = positives
        .iter()
        .flat_map(|t| t.post.keys().copied())
        .collect();
    let triggers: Vec<&Label> = events
        .iter()
        .copied()
        .filter(|l| l.role == Role::Positive)
        .collect();
    let elsewhere = background(&traces, &triggers, &candidates, p.after_ms, leaf);
    #[allow(clippy::cast_precision_loss)]
    let rate = |n: usize, d: usize| if d == 0 { 0.0 } else { n as f64 / d as f64 };
    let mut functions: Vec<Scored> = candidates
        .into_iter()
        .map(|rva| {
            let seen: Vec<&&Trial> = positives
                .iter()
                .filter(|t| t.post.contains_key(&rva))
                .collect();
            let controls: BTreeMap<String, (usize, usize)> = cohorts
                .iter()
                .map(|(k, ts)| {
                    (
                        k.clone(),
                        (
                            ts.iter().filter(|t| t.post.contains_key(&rva)).count(),
                            ts.len(),
                        ),
                    )
                })
                .collect();
            let after = |ts: &[&Trial]| {
                let n = ts.iter().filter(|t| t.post.contains_key(&rva)).count();
                Some(rate(n, ts.len()))
            };
            let before = |ts: &[&Trial]| {
                let whole: Vec<_> = ts.iter().filter_map(|t| t.pre.as_ref()).collect();
                let n = whole.iter().filter(|p| p.contains(&rva)).count();
                (!whole.is_empty()).then(|| rate(n, whole.len()))
            };
            let mut lags: Vec<u64> = seen.iter().map(|t| t.post[&rva]).collect();
            lags.sort_unstable();
            let sessions: BTreeSet<&str> = seen.iter().map(|t| t.trace).collect();
            Scored {
                rva,
                positive: seen.len(),
                positive_trials: positives.len(),
                controls,
                score: over_controls(&positives, &cohorts, after),
                preceding: over_controls(&positives, &cohorts, before),
                background: elsewhere.as_ref().and_then(|b| b.get(&rva).copied()),
                median_lag_ms: lags.get(lags.len() / 2).copied(),
                sessions: sessions.len(),
                examples: seen
                    .iter()
                    .take(3)
                    .map(|t| (t.trace.to_owned(), t.t))
                    .collect(),
            }
        })
        .collect();
    // The rest of the recording is one more control for the order: a function that runs all
    // the time may miss the few control trials by chance.
    let order = |f: &Scored| {
        #[allow(clippy::cast_precision_loss)]
        let seen = f.positive as f64 / f.positive_trials.max(1) as f64;
        f.score
            .map_or(f64::MIN, |s| f.background.map_or(s, |b| s.min(seen - b)))
    };
    functions.sort_by(|a, b| {
        order(b)
            .total_cmp(&order(a))
            .then(b.positive.cmp(&a.positive))
            .then(
                a.background
                    .unwrap_or(0.0)
                    .total_cmp(&b.background.unwrap_or(0.0)),
            )
            .then(a.rva.cmp(&b.rva))
    });
    functions.truncate(p.limit);
    Occurrences {
        status,
        can_certify: status == Status::Scored
            && leaf
            && positives.len() >= p.min_positives
            && positives.iter().all(|t| t.source == Source::Marker)
            && cohorts.values().map(Vec::len).sum::<usize>() >= p.min_controls,
        count,
        trials: by_group,
        dropped,
        functions,
    }
}
