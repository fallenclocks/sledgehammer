//! Useful moments in unmarked free roam: where the amount of distinct code running
//! changes sharply, with no key or marker needed.
//!
//! The reference calculation ([`detect`] with [`Params::default`]) is kept exactly as
//! specified so it can serve as a regression mode:
//!
//! 1. Cut the trace into clock-aligned one-second bins. A bin is complete when all ten
//!    of its 100 ms windows are present and it is free of loads, pauses and the
//!    whole stretch between losing and regaining focus.
//! 2. A bin's value is the number of distinct functions seen in it (leaf counts when
//!    the trace has them, otherwise stack counts, reported as such).
//! 3. At every whole second with five complete, consecutive bins on each side, `a` and
//!    `b` are the medians of the bins before and after; the score is
//!    `|log2((b + 1) / (a + 1))|`.
//! 4. Sort by score (descending) then time; keep scores of at least 1; drop candidates
//!    strictly less than ten seconds from one already kept; keep at most ten.
//!
//! The medians can move up to two seconds before the real change, so every moment
//! carries that uncertainty. Unknown events stay unnamed: a moment is a time and two
//! counts, never a label.

use std::collections::BTreeSet;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::format::Trace;
use crate::query::{has_leaf, Count};

/// Event kinds that make the moment they mark unusable (a loading screen, a pause).
pub const BREAKING_EVENTS: &[&str] = &["load", "pause"];

/// Stretches of a trace that must not be scored: everything between losing and
/// regaining focus (the recorder writes `focus` with `lost` or `gained` and keeps
/// sampling), plus the instants of loads and pauses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Breaks {
    /// `[start, end)` spans without focus; `end` is `u64::MAX` when never regained.
    pub spans: Vec<(u64, u64)>,
    /// Instants of breaking events.
    pub points: Vec<u64>,
}

impl Breaks {
    /// Reads the breaks of `trace`. `focus_lost` and `focus_gained` kinds are accepted
    /// too.
    #[must_use]
    pub fn of(trace: &Trace) -> Self {
        let mut b = Self::default();
        let mut lost: Option<u64> = None;
        for e in &trace.events {
            let kind = e.kind.as_str();
            let detail = e.detail.as_str();
            if (kind == "focus" && detail == "lost") || kind == "focus_lost" {
                lost.get_or_insert(e.t);
            } else if (kind == "focus" && detail == "gained") || kind == "focus_gained" {
                if let Some(start) = lost.take() {
                    b.spans.push((start, e.t));
                }
            } else if BREAKING_EVENTS.contains(&kind) {
                b.points.push(e.t);
            }
        }
        if let Some(start) = lost {
            b.spans.push((start, u64::MAX));
        }
        b
    }

    /// `true` when `[lo, hi)` overlaps an unfocused span or holds a breaking instant.
    #[must_use]
    pub fn interrupts(&self, lo: u64, hi: u64) -> bool {
        self.spans.iter().any(|&(a, b)| a < hi && lo < b)
            || self.points.iter().any(|&t| (lo..hi).contains(&t))
    }
}

/// Settings for [`detect`]. The defaults are the reference calculation.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Params {
    /// Bin length in milliseconds.
    pub bin_ms: u64,
    /// Complete bins needed on each side of a candidate.
    pub side_bins: usize,
    /// Least score kept.
    pub min_score: f64,
    /// Candidates strictly closer than this to a kept one are dropped.
    pub suppress_ms: u64,
    /// Most moments returned.
    pub limit: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            bin_ms: 1000,
            side_bins: 5,
            min_score: 1.0,
            suppress_ms: 10_000,
            limit: 10,
        }
    }
}

/// Which way the activity moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// More distinct functions after.
    Rise,
    /// Fewer distinct functions after.
    Drop,
}

/// One candidate moment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Moment {
    /// The whole second, in ms since the trace began.
    pub t_ms: u64,
    /// Median distinct functions per bin before.
    pub before: u32,
    /// Median distinct functions per bin after.
    pub after: u32,
    /// Rise or drop.
    pub direction: Direction,
    /// `|log2((after + 1) / (before + 1))|`.
    pub score: f64,
    /// The real change can lie this far before `t_ms` (and one bin after).
    pub uncertainty_ms: u64,
    /// Key changes within the uncertainty span: independent of the detector.
    pub nearby_inputs: usize,
    /// Events (markers, script steps) within the span, as `kind: detail`.
    pub nearby_events: Vec<String>,
}

/// Result of [`detect`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    /// The counts used.
    pub count: Count,
    /// `true` when the trace has no leaf counts and stack counts stood in.
    pub stack_fallback: bool,
    /// `false` when this detector cannot run on this trace; see `reason`.
    pub supported: bool,
    /// Why it is unsupported.
    pub reason: Option<String>,
    /// Bins the trace spans.
    pub bins: usize,
    /// Of those, complete.
    pub complete_bins: usize,
    /// Candidate seconds that had enough complete bins on both sides.
    pub candidates: usize,
    /// Moments kept, best first.
    pub moments: Vec<Moment>,
}

fn rvas(trace: &Trace, i: usize, count: Count) -> &[(u32, u32)] {
    let w = &trace.windows[i];
    match count {
        Count::Leaf => &w.leaf,
        Count::Stack => &w.hits,
    }
}

/// Per-bin distinct counts, `None` for an incomplete bin.
#[must_use]
pub fn bins(trace: &Trace, bin_ms: u64, count: Count) -> Vec<Option<u32>> {
    let w = u64::from(trace.window_ms);
    if w == 0 || bin_ms == 0 || !bin_ms.is_multiple_of(w) {
        return Vec::new();
    }
    let per = bin_ms / w;
    let n = usize::try_from(trace.duration_ms().div_ceil(bin_ms)).unwrap_or(0);
    let mut seen: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
    let mut windows = vec![BTreeSet::new(); n];
    for (i, win) in trace.windows.iter().enumerate() {
        // Only windows aligned to the window clock count.
        if win.t % w != 0 {
            continue;
        }
        let b = usize::try_from(win.t / bin_ms).unwrap_or(usize::MAX);
        if b >= n {
            continue;
        }
        windows[b].insert(win.t);
        seen[b].extend(rvas(trace, i, count).iter().map(|h| h.0));
    }
    let breaks = Breaks::of(trace);
    (0..n)
        .map(|b| {
            let lo = b as u64 * bin_ms;
            (windows[b].len() as u64 == per && !breaks.interrupts(lo, lo + bin_ms))
                .then(|| u32::try_from(seen[b].len()).unwrap_or(u32::MAX))
        })
        .collect()
}

fn median(v: &mut [u32]) -> u32 {
    v.sort_unstable();
    v[v.len() / 2]
}

/// Finds candidate moments. `count` `None` means leaf counts when present.
#[must_use]
pub fn detect(trace: &Trace, count: Option<Count>, p: &Params) -> Detection {
    let leaf = has_leaf(trace);
    let count = count.unwrap_or(if leaf { Count::Leaf } else { Count::Stack });
    let mut out = Detection {
        count,
        stack_fallback: !leaf && count == Count::Stack,
        supported: true,
        reason: None,
        bins: 0,
        complete_bins: 0,
        candidates: 0,
        moments: Vec::new(),
    };
    let w = u64::from(trace.window_ms);
    if w == 0 || !p.bin_ms.is_multiple_of(w) || p.bin_ms / w < 2 {
        out.supported = false;
        out.reason = Some(format!(
            "{} ms windows cannot form complete {} ms bins",
            trace.window_ms, p.bin_ms
        ));
        return out;
    }
    if count == Count::Leaf && !leaf {
        out.supported = false;
        out.reason = Some("no leaf counts in this trace".into());
        return out;
    }
    let values = bins(trace, p.bin_ms, count);
    out.bins = values.len();
    out.complete_bins = values.iter().flatten().count();
    let k = p.side_bins.max(1);
    let mut found = Vec::new();
    for s in k..=values.len().saturating_sub(k) {
        let side = |r: Range<usize>| -> Option<Vec<u32>> { values[r].iter().copied().collect() };
        let (Some(mut before), Some(mut after)) = (side(s - k..s), side(s..s + k)) else {
            continue;
        };
        out.candidates += 1;
        let a = median(&mut before);
        let b = median(&mut after);
        let score = ((f64::from(b) + 1.0) / (f64::from(a) + 1.0)).log2().abs();
        found.push((s as u64 * p.bin_ms, a, b, score));
    }
    found.sort_by(|x, y| y.3.total_cmp(&x.3).then(x.0.cmp(&y.0)));
    let uncertainty_ms = p.bin_ms * (k as u64 / 2);
    for (t, a, b, score) in found {
        if out.moments.len() >= p.limit || score < p.min_score {
            break;
        }
        if out
            .moments
            .iter()
            .any(|m| m.t_ms.abs_diff(t) < p.suppress_ms)
        {
            continue;
        }
        let lo = t.saturating_sub(uncertainty_ms);
        let hi = t.saturating_add(p.bin_ms);
        out.moments.push(Moment {
            t_ms: t,
            before: a,
            after: b,
            direction: if b > a {
                Direction::Rise
            } else {
                Direction::Drop
            },
            score,
            uncertainty_ms,
            nearby_inputs: trace
                .inputs
                .iter()
                .filter(|i| (lo..hi).contains(&i.t))
                .count(),
            nearby_events: trace
                .events
                .iter()
                .filter(|e| (lo..hi).contains(&e.t))
                .map(|e| format!("{}: {}", e.kind, e.detail))
                .collect(),
        });
    }
    out
}

/// One function's presence around a selected time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Presence {
    /// The function.
    pub rva: u32,
    /// Share of windows it was seen in before, during and after the selection.
    pub rates: [f32; 3],
}

/// The selected interval beside the activity before and after it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Review {
    /// Counts used.
    pub count: Count,
    /// `true` when stack counts stood in for missing leaf counts.
    pub stack_fallback: bool,
    /// `[start, end)` of before, selected and after, in ms.
    pub spans: [(u64, u64); 3],
    /// Windows present in each span.
    pub windows: [usize; 3],
    /// Distinct functions seen in each span.
    pub distinct: [usize; 3],
    /// Functions seen more in the selection than on either side, strongest first.
    pub rising: Vec<Presence>,
    /// Functions seen on either side but less in the selection, strongest first.
    pub falling: Vec<Presence>,
    /// Inputs inside the three spans (counts only).
    pub inputs: usize,
    /// Events inside the three spans, as `(t_ms, kind: detail)`.
    pub events: Vec<(u64, String)>,
}

/// Compares `[at_ms, at_ms + span_ms)` with the span before and after it. Raw review:
/// works at any time, whatever [`detect`] found.
#[must_use]
pub fn review(
    trace: &Trace,
    at_ms: u64,
    span_ms: u64,
    count: Option<Count>,
    limit: usize,
) -> Review {
    let leaf = has_leaf(trace);
    let count = count.unwrap_or(if leaf { Count::Leaf } else { Count::Stack });
    let span = span_ms.max(1);
    let spans = [
        (at_ms.saturating_sub(span), at_ms),
        (at_ms, at_ms.saturating_add(span)),
        (
            at_ms.saturating_add(span),
            at_ms.saturating_add(span.saturating_mul(2)),
        ),
    ];
    let mut windows = [0usize; 3];
    let mut hits: std::collections::BTreeMap<u32, [u32; 3]> = std::collections::BTreeMap::new();
    for (i, w) in trace.windows.iter().enumerate() {
        let Some(k) = spans.iter().position(|(a, b)| (*a..*b).contains(&w.t)) else {
            continue;
        };
        windows[k] += 1;
        for h in rvas(trace, i, count) {
            hits.entry(h.0).or_default()[k] += 1;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let rate = |n: u32, k: usize| {
        if windows[k] == 0 {
            0.0
        } else {
            n as f32 / windows[k] as f32
        }
    };
    let mut distinct = [0usize; 3];
    let mut rising = Vec::new();
    let mut falling = Vec::new();
    for (&rva, n) in &hits {
        for k in 0..3 {
            distinct[k] += usize::from(n[k] > 0);
        }
        let rates = [rate(n[0], 0), rate(n[1], 1), rate(n[2], 2)];
        let side = rates[0].max(rates[2]);
        if rates[1] > side {
            rising.push(Presence { rva, rates });
        } else if rates[1] < side {
            falling.push(Presence { rva, rates });
        }
    }
    let gap = |p: &Presence| p.rates[1] - p.rates[0].max(p.rates[2]);
    rising.sort_by(|a, b| gap(b).total_cmp(&gap(a)).then(a.rva.cmp(&b.rva)));
    falling.sort_by(|a, b| gap(a).total_cmp(&gap(b)).then(a.rva.cmp(&b.rva)));
    rising.truncate(limit);
    falling.truncate(limit);
    let (lo, hi) = (spans[0].0, spans[2].1);
    Review {
        count,
        stack_fallback: !leaf && count == Count::Stack,
        spans,
        windows,
        distinct,
        rising,
        falling,
        inputs: trace
            .inputs
            .iter()
            .filter(|i| (lo..hi).contains(&i.t))
            .count(),
        events: trace
            .events
            .iter()
            .filter(|e| (lo..hi).contains(&e.t))
            .map(|e| (e.t, format!("{}: {}", e.kind, e.detail)))
            .collect(),
    }
}
