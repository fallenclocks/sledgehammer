//! Episodes and the questions an AI model asks of a trace.
//!
//! Nobody reads a trace from start to end. [`episodes`] cuts it into stretches of
//! steady play (same keys held, no loading screen in between), and the queries answer
//! one exact question each, returning a short ranked list:
//!
//! * [`contrast`]: functions common in one set of episodes and rare in another
//!   ("runs while swimming, never while walking").
//! * [`around`]: functions that start running right after a trigger, averaged over every
//!   time it happened ("what starts when Space goes down").
//! * [`timeline`]: when one function ran.
//!
//! Rates are the share of windows in which a function was seen at all, which is robust
//! to sampling noise and to how long each episode lasted. They can come from the stack
//! counts or, in traces that have them, the leaf counts ([`Count`]): leaf rates ignore
//! callers that are on the stack for everything, so actions separate much more cleanly.

use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::format::Trace;

/// Episodes shorter than this merge into the one before them.
pub const MIN_EPISODE_MS: u64 = 1000;

/// A stretch of steady play.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Episode {
    /// Index in [`episodes`]' result.
    pub id: usize,
    /// Start, ms since the trace began.
    pub start: u64,
    /// End, ms since the trace began.
    pub end: u64,
    /// Keys held for most of the episode, by name.
    pub keys: Vec<String>,
    /// Events inside it, as `kind: detail`.
    pub events: Vec<String>,
    /// Indices into [`Trace::windows`].
    #[serde(skip)]
    pub windows: Range<usize>,
}

/// Cuts a trace into episodes: a new one starts at every event and whenever the set of
/// held keys changes. Pieces shorter than [`MIN_EPISODE_MS`] merge into the episode
/// before them, and so does a following piece with that episode's keys.
#[must_use]
pub fn episodes(trace: &Trace) -> Vec<Episode> {
    let w = u64::from(trace.window_ms.max(1));
    // Held keys at the start of each window, and whether an event falls inside it.
    let mut held: BTreeSet<u32> = BTreeSet::new();
    let mut inputs = trace.inputs.iter().peekable();
    let mut events = trace.events.iter().peekable();
    let mut pieces: Vec<(BTreeSet<u32>, usize, Vec<String>)> = Vec::new();
    for (i, win) in trace.windows.iter().enumerate() {
        // A window's keys are those held at its midpoint, so a tap that ends early in
        // the window, or a release right at its start, does not count.
        while let Some(inp) = inputs.next_if(|inp| inp.t < win.t + w / 2) {
            if inp.down {
                held.insert(inp.key);
            } else {
                held.remove(&inp.key);
            }
        }
        let seen_keys = held.clone();
        while let Some(inp) = inputs.next_if(|inp| inp.t < win.t + w) {
            if inp.down {
                held.insert(inp.key);
            } else {
                held.remove(&inp.key);
            }
        }
        let mut evs = Vec::new();
        while let Some(e) = events.next_if(|e| e.t < win.t + w) {
            evs.push(format!("{}: {}", e.kind, e.detail));
        }
        let starts_new = match pieces.last() {
            None => true,
            Some((keys, _, _)) => !evs.is_empty() || *keys != seen_keys,
        };
        if starts_new {
            pieces.push((seen_keys, i, evs));
        } else if let Some(last) = pieces.last_mut() {
            last.2.extend(evs);
        }
    }

    let end_of = |p: usize| -> usize { pieces.get(p + 1).map_or(trace.windows.len(), |n| n.1) };
    let mut out: Vec<Episode> = Vec::new();
    for (p, (keys, first, evs)) in pieces.iter().enumerate() {
        let range = *first..end_of(p);
        let start = trace.windows[range.start].t;
        let end = trace.windows[range.end - 1].t + w;
        let short = end - start < MIN_EPISODE_MS;
        // VK_SHIFT and VK_LSHIFT (and the like) share a name: list it once.
        let mut names: Vec<String> = Vec::new();
        for n in keys.iter().map(|k| key_name(*k)) {
            if !names.contains(&n) {
                names.push(n);
            }
        }
        match out.last_mut() {
            Some(prev) if evs.is_empty() && (short || prev.keys == names) => {
                prev.end = end;
                prev.windows.end = range.end;
            }
            _ => out.push(Episode {
                id: out.len(),
                start,
                end,
                keys: names,
                events: evs.clone(),
                windows: range,
            }),
        }
    }
    out
}

/// A function's rate in two sets of windows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Contrast {
    /// The function.
    pub rva: u32,
    /// Share of windows in set A where it ran.
    pub a: f32,
    /// Share of windows in set B where it ran.
    pub b: f32,
}

/// Which counts a query reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Count {
    /// Every function on a sampled stack.
    #[default]
    Stack,
    /// Only the innermost game function of each sample.
    Leaf,
}

/// `true` when the trace carries leaf counts (written by a version 2 recorder).
#[must_use]
pub fn has_leaf(trace: &Trace) -> bool {
    trace.windows.iter().any(|w| !w.leaf.is_empty())
}

/// Functions that run in at least `min_a` of set A's windows, ranked by how specific
/// they are to A ([`specificity`]). At most `limit` results. Reads the stack counts.
#[must_use]
pub fn contrast(
    trace: &Trace,
    a: &[Range<usize>],
    b: &[Range<usize>],
    min_a: f32,
    limit: usize,
) -> Vec<Contrast> {
    contrast_by(trace, a, b, min_a, limit, Count::Stack)
}

/// [`contrast`] on the chosen counts.
#[must_use]
pub fn contrast_by(
    trace: &Trace,
    a: &[Range<usize>],
    b: &[Range<usize>],
    min_a: f32,
    limit: usize,
    count: Count,
) -> Vec<Contrast> {
    let ra = presence(trace, a, count);
    let rb = presence(trace, b, count);
    let mut out: Vec<Contrast> = ra
        .into_iter()
        .filter(|(_, r)| *r >= min_a)
        .map(|(rva, r)| Contrast {
            rva,
            a: r,
            b: rb.get(&rva).copied().unwrap_or(0.0),
        })
        .filter(|c| c.a > c.b)
        .collect();
    sort_by_gap(&mut out);
    out.truncate(limit);
    out
}

/// What sets off [`around`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "on", content = "value")]
pub enum Trigger {
    /// A key or button going down.
    Key(u32),
    /// An event of this kind (and, if not empty, this detail).
    Event(String, String),
}

/// Result of [`around`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Around {
    /// How many times the trigger happened.
    pub occurrences: usize,
    /// Functions ranked by how much more often they ran after than before; `a` is the
    /// rate after, `b` the rate before.
    pub functions: Vec<Contrast>,
}

/// Least rate after the trigger for [`around`] on stack counts.
pub const AROUND_MIN_STACK: f32 = 0.3;
/// Least rate after the trigger for [`around_by`] on leaf counts, which are sparser.
pub const AROUND_MIN_LEAF: f32 = 0.15;

/// Functions that start running within `after_ms` of the trigger compared with the
/// `before_ms` leading up to it, over every occurrence. Reads the stack counts.
#[must_use]
pub fn around(
    trace: &Trace,
    trigger: &Trigger,
    before_ms: u64,
    after_ms: u64,
    limit: usize,
) -> Around {
    around_by(trace, trigger, before_ms, after_ms, limit, Count::Stack)
}

/// [`around`] on the chosen counts.
#[must_use]
pub fn around_by(
    trace: &Trace,
    trigger: &Trigger,
    before_ms: u64,
    after_ms: u64,
    limit: usize,
    count: Count,
) -> Around {
    let times: Vec<u64> = match trigger {
        Trigger::Key(k) => trace
            .inputs
            .iter()
            .filter(|i| i.down && i.key == *k)
            .map(|i| i.t)
            .collect(),
        Trigger::Event(kind, detail) => trace
            .events
            .iter()
            .filter(|e| e.kind == *kind && (detail.is_empty() || e.detail == *detail))
            .map(|e| e.t)
            .collect(),
    };
    let w = u64::from(trace.window_ms.max(1));
    let span = |from: u64, to: u64| -> Range<usize> {
        let s = trace.windows.partition_point(|x| x.t + w <= from);
        let e = trace.windows.partition_point(|x| x.t < to);
        s..e.max(s)
    };
    let after: Vec<Range<usize>> = times.iter().map(|&t| span(t, t + after_ms)).collect();
    let before: Vec<Range<usize>> = times
        .iter()
        .map(|&t| span(t.saturating_sub(before_ms), t))
        .collect();
    Around {
        occurrences: times.len(),
        functions: contrast_by(
            trace,
            &after,
            &before,
            match count {
                Count::Stack => AROUND_MIN_STACK,
                Count::Leaf => AROUND_MIN_LEAF,
            },
            limit,
            count,
        ),
    }
}

/// Windows in which `rva` ran: `(start ms, count)`, at most `limit`, spread evenly
/// across the trace when there are more.
#[must_use]
pub fn timeline(trace: &Trace, rva: u32, limit: usize) -> Vec<(u64, u32)> {
    let all: Vec<(u64, u32)> = trace
        .windows
        .iter()
        .filter_map(|w| {
            w.hits
                .binary_search_by_key(&rva, |h| h.0)
                .ok()
                .map(|i| (w.t, w.hits[i].1))
        })
        .collect();
    if all.len() <= limit || limit == 0 {
        return all;
    }
    let step = all.len().div_ceil(limit);
    all.into_iter().step_by(step).collect()
}

/// Distinct functions seen anywhere in the trace.
#[must_use]
pub fn functions_seen(trace: &Trace) -> usize {
    trace
        .windows
        .iter()
        .flat_map(|w| w.hits.iter().map(|h| h.0))
        .collect::<BTreeSet<_>>()
        .len()
}

/// `true` when `rva` was seen in at least one window.
#[must_use]
pub fn was_seen(trace: &Trace, rva: u32) -> bool {
    trace
        .windows
        .iter()
        .any(|w| w.hits.binary_search_by_key(&rva, |h| h.0).is_ok())
}

fn presence(trace: &Trace, ranges: &[Range<usize>], count: Count) -> HashMap<u32, f32> {
    let mut seen: HashMap<u32, u32> = HashMap::new();
    let mut total = 0u32;
    for r in ranges {
        for w in &trace.windows[r.start.min(trace.windows.len())..r.end.min(trace.windows.len())] {
            total += 1;
            let hits = match count {
                Count::Stack => &w.hits,
                Count::Leaf => &w.leaf,
            };
            for &(rva, _) in hits {
                *seen.entry(rva).or_default() += 1;
            }
        }
    }
    if total == 0 {
        return HashMap::new();
    }
    #[allow(clippy::cast_precision_loss)]
    seen.into_iter()
        .map(|(k, v)| (k, v as f32 / total as f32))
        .collect()
}

/// How specific a function is to set A: `a * ln((a + 0.01) / (b + 0.01))`, so a
/// function that goes from never to sometimes outranks a busy one that goes from often
/// to more often; never seen in B scores half again.
#[must_use]
pub fn specificity(a: f32, b: f32) -> f32 {
    let s = a * ((a + 0.01) / (b + 0.01)).ln();
    if b == 0.0 {
        s * 1.5
    } else {
        s
    }
}

fn sort_by_gap(v: &mut [Contrast]) {
    v.sort_by(|x, y| {
        specificity(y.a, y.b)
            .total_cmp(&specificity(x.a, x.b))
            .then(x.rva.cmp(&y.rva))
    });
}

/// A readable name for a virtual-key code or controller button.
#[must_use]
pub fn key_name(key: u32) -> String {
    let named = match key {
        0x01 => "MOUSE_LEFT",
        0x02 => "MOUSE_RIGHT",
        0x04 => "MOUSE_MIDDLE",
        0x08 => "BACKSPACE",
        0x09 => "TAB",
        0x0D => "ENTER",
        0x10 | 0xA0 => "SHIFT",
        0xA1 => "RSHIFT",
        0x11 | 0xA2 => "CTRL",
        0xA3 => "RCTRL",
        0x12 | 0xA4 => "ALT",
        0x1B => "ESC",
        0x20 => "SPACE",
        0x25 => "LEFT",
        0x26 => "UP",
        0x27 => "RIGHT",
        0x28 => "DOWN",
        _ => "",
    };
    if !named.is_empty() {
        return named.to_owned();
    }
    match key {
        0x30..=0x39 | 0x41..=0x5A => char::from_u32(key).map_or_else(String::new, String::from),
        0x70..=0x87 => format!("F{}", key - 0x6F),
        0x1000.. => format!("PAD_{}", key - 0x1000),
        _ => format!("VK_{key:#04X}"),
    }
}

/// The key code for a name [`key_name`] gives (case-insensitive), or a decimal number
/// that is not also a key name.
#[must_use]
pub fn key_code(name: &str) -> Option<u32> {
    let upper = name.trim().to_ascii_uppercase();
    if let Some(h) = upper.strip_prefix("VK_0X") {
        return u32::from_str_radix(h, 16).ok();
    }
    (0u32..0x100)
        .chain(0x1000..0x1020)
        .find(|k| key_name(*k) == upper)
        .or_else(|| upper.parse().ok())
}
