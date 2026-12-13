//! Group repeated moments by their activity profile, then pick the best comparison.
//!
//! This extends [`crate::transitions`] without touching its reference calculation:
//!
//! * Each window becomes a sparse vector of count divided by samples, weighted by
//!   inverse window frequency so functions present everywhere (the main loop) weigh
//!   nothing. Empty vectors are skipped.
//! * [`changes`] compares the windows before and after every boundary by cosine
//!   distance (sustained transitions) and each window with its surroundings (brief
//!   bursts), merges neighboring peaks, and keeps the two kinds apart.
//! * [`group`] clusters before/during/after profiles of one build and count type.
//!   Groups are ranked by repeatability, specificity and independent support, with an
//!   example and a contrasting interval. A user can label, reject or split a group.
//!   [`held_out`] checks a group on occurrences that did not form it. A one-off stays
//!   a one-off, and a label stays pending until held-out support confirms it.
//!
//! Results are leads: a group is a recurring pattern, not a named action.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::format::Trace;
use crate::query::{has_leaf, Count};

/// A sparse vector keyed by function.
pub type Vector = BTreeMap<u32, f64>;

/// A sparse profile keyed by `(phase, function)`: 0 before, 1 during, 2 after.
pub type Profile = BTreeMap<(u8, u32), f64>;

/// Settings for [`changes`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Params {
    /// Windows on each side of a boundary or burst.
    pub side: usize,
    /// Least cosine distance for a sustained transition.
    pub min_sustained: f64,
    /// Least cosine distance between a window and its surroundings for a burst.
    pub min_burst: f64,
    /// Peaks closer than this many windows merge into the strongest.
    pub merge_windows: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            side: 5,
            min_sustained: 0.5,
            min_burst: 0.5,
            merge_windows: 5,
        }
    }
}

/// Sustained transition or brief burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The activity before and after differ.
    Sustained,
    /// One window differs from the activity around it, which itself is steady.
    Burst,
}

/// One change found by [`changes`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Change {
    /// Start of the boundary or burst window, ms.
    pub t_ms: u64,
    /// Kind.
    pub kind: Kind,
    /// Cosine distance that found it.
    pub distance: f64,
    /// Before, during and after, weighted. In JSON, a list of `[phase, rva, weight]`.
    #[serde(with = "as_list")]
    pub profile: Profile,
    /// `[start, end)` of the interval before, for a contrasting view.
    pub contrast_ms: (u64, u64),
    /// Inputs and events within the during span: independent support.
    pub support: usize,
}

fn norm(v: &Vector) -> f64 {
    v.values().map(|x| x * x).sum::<f64>().sqrt()
}

/// `1 - cos(a, b)`; `None` when either is empty.
#[must_use]
pub fn distance<K: Ord>(a: &BTreeMap<K, f64>, b: &BTreeMap<K, f64>) -> Option<f64> {
    let na = a.values().map(|x| x * x).sum::<f64>().sqrt();
    let nb = b.values().map(|x| x * x).sum::<f64>().sqrt();
    if na == 0.0 || nb == 0.0 {
        return None;
    }
    let dot: f64 = a.iter().filter_map(|(k, x)| b.get(k).map(|y| x * y)).sum();
    Some(1.0 - dot / (na * nb))
}

/// Inverse window frequency per function, over every window of `traces`.
#[must_use]
pub fn idf(traces: &[&Trace], count: Count) -> Vector {
    let mut df: BTreeMap<u32, usize> = BTreeMap::new();
    let mut n = 0usize;
    for t in traces {
        for w in &t.windows {
            let list = if count == Count::Leaf {
                &w.leaf
            } else {
                &w.hits
            };
            if list.is_empty() {
                continue;
            }
            n += 1;
            for h in list {
                *df.entry(h.0).or_default() += 1;
            }
        }
    }
    #[allow(clippy::cast_precision_loss)]
    df.into_iter()
        .map(|(f, d)| (f, (n as f64 / d as f64).ln()))
        .collect()
}

/// Weighted per-window vectors, `None` for an empty window.
#[must_use]
pub fn vectors(t: &Trace, count: Count, idf: &Vector) -> Vec<Option<Vector>> {
    t.windows
        .iter()
        .map(|w| {
            let list = if count == Count::Leaf {
                &w.leaf
            } else {
                &w.hits
            };
            let total: u32 = list.iter().map(|h| h.1).sum();
            let denom = if w.samples > 0 { w.samples } else { total };
            if denom == 0 {
                return None;
            }
            let v: Vector = list
                .iter()
                .map(|h| {
                    (
                        h.0,
                        f64::from(h.1) / f64::from(denom) * idf.get(&h.0).copied().unwrap_or(0.0),
                    )
                })
                .filter(|(_, x)| *x > 0.0)
                .collect();
            Some(v)
        })
        .collect()
}

fn mean<'a>(vs: impl Iterator<Item = &'a Option<Vector>>) -> Option<Vector> {
    let mut sum = Vector::new();
    let mut n = 0u32;
    for v in vs.flatten() {
        n += 1;
        for (k, x) in v {
            *sum.entry(*k).or_default() += x;
        }
    }
    if n == 0 {
        return None;
    }
    for x in sum.values_mut() {
        *x /= f64::from(n);
    }
    Some(sum)
}

fn profile(before: &Vector, during: &Vector, after: &Vector) -> Profile {
    let mut p = Profile::new();
    for (phase, v) in [(0u8, before), (1, during), (2, after)] {
        for (k, x) in v {
            p.insert((phase, *k), *x);
        }
    }
    p
}

/// Finds sustained transitions and brief bursts in one trace. `idf` normally covers
/// every same-build session (see [`idf`]).
#[must_use]
pub fn changes(t: &Trace, count: Option<Count>, idf: &Vector, p: &Params) -> Vec<Change> {
    let count = count.unwrap_or(if has_leaf(t) {
        Count::Leaf
    } else {
        Count::Stack
    });
    let v = vectors(t, count, idf);
    let k = p.side.max(1);
    let w = u64::from(t.window_ms.max(1));
    // Same continuity rule as the reference detector: neighbours must be consecutive
    // on the window clock and free of loads, pauses and unfocused stretches.
    let breaks = crate::transitions::Breaks::of(t);
    let usable: Vec<bool> = t
        .windows
        .iter()
        .map(|x| !breaks.interrupts(x.t, x.t + w))
        .collect();
    let contiguous = |a: usize, b: usize| {
        usable[a..b].iter().all(|&u| u) && t.windows[a..b].windows(2).all(|p| p[1].t == p[0].t + w)
    };
    let mut found: Vec<(f64, usize, Kind, Profile)> = Vec::new();
    for i in k..v.len().saturating_sub(k) {
        if !contiguous(i - k, (i + k + 1).min(v.len())) {
            continue;
        }
        let (Some(before), Some(after)) = (mean(v[i - k..i].iter()), mean(v[i..i + k].iter()))
        else {
            continue;
        };
        // A sustained change must still hold one span later; a burst does not.
        // Persistence cannot be confirmed across a gap or break: no sustained change.
        let far = (i + 2 * k).min(v.len());
        let later_ok = contiguous(i, far);
        let later = mean(v[(i + k).min(v.len())..far].iter()).unwrap_or_else(|| after.clone());
        let held = later_ok && distance(&before, &later).is_some_and(|d| d >= p.min_sustained);
        if let Some(d) = distance(&before, &after).filter(|d| held && *d >= p.min_sustained) {
            found.push((d, i, Kind::Sustained, profile(&before, &after, &later)));
            continue;
        }
        let Some(during) = v[i].as_ref().filter(|x| norm(x) > 0.0) else {
            continue;
        };
        let (Some(pre), Some(post)) = (
            mean(v[i - k..i].iter()),
            mean(v[i + 1..(i + 1 + k).min(v.len())].iter()),
        ) else {
            continue;
        };
        // Surroundings with only ubiquitous functions weigh nothing: steady, and any
        // weighted window among them is wholly different.
        let quiet = norm(&pre) == 0.0 && norm(&post) == 0.0;
        let steady = quiet || distance(&pre, &post).is_some_and(|d| d < p.min_sustained);
        let context = mean([Some(pre.clone()), Some(post.clone())].iter()).unwrap_or_default();
        let d = if quiet {
            Some(1.0)
        } else {
            distance(during, &context)
        };
        if let Some(d) = d.filter(|d| steady && *d >= p.min_burst) {
            found.push((d, i, Kind::Burst, profile(&pre, during, &post)));
        }
    }
    // Merge neighboring peaks of one kind into the strongest.
    found.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    let mut kept: Vec<(f64, usize, Kind, Profile)> = Vec::new();
    for c in found {
        if kept
            .iter()
            .any(|k2| k2.2 == c.2 && k2.1.abs_diff(c.1) < p.merge_windows)
        {
            continue;
        }
        kept.push(c);
    }
    kept.sort_by_key(|c| c.1);
    kept.into_iter()
        .map(|(d, i, kind, profile)| {
            let t0 = t.windows[i].t;
            let during_end = t0 + if kind == Kind::Burst { w } else { w * k as u64 };
            Change {
                t_ms: t0,
                kind,
                distance: d,
                profile,
                contrast_ms: (t.windows[i - k].t, t0),
                support: t
                    .inputs
                    .iter()
                    .filter(|x| (t0..during_end).contains(&x.t))
                    .count()
                    + t.events
                        .iter()
                        .filter(|e| (t0..during_end).contains(&e.t))
                        .count(),
            }
        })
        .collect()
}

/// One occurrence handed to [`group`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Member {
    /// Session (trace digest).
    pub session: String,
    /// The change.
    pub change: Change,
}

/// What a user decided about a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state", content = "label")]
pub enum Verdict {
    /// Nothing yet.
    Open,
    /// A label the user gave, pending held-out support.
    Pending(String),
    /// The label held on held-out occurrences.
    Confirmed(String),
    /// The user rejected the group.
    Rejected,
}

/// One group of similar moments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Group {
    /// Position in [`group`]'s result.
    pub id: usize,
    /// Sustained or burst: never mixed.
    pub kind: Kind,
    /// Indices into the members given to [`group`].
    pub members: Vec<usize>,
    /// Distinct sessions.
    pub sessions: usize,
    /// Mean profile. In JSON, a list of `[phase, rva, weight]`.
    #[serde(with = "as_list")]
    pub centroid: Profile,
    /// Members over sessions: how often it recurs.
    pub repeatability: f64,
    /// Weight of the during phase not present before: how specific it is.
    pub specificity: f64,
    /// Members with an input or event at the moment.
    pub supported: usize,
    /// Best example (index into members).
    pub example: usize,
    /// Its contrasting interval.
    pub contrast_ms: (u64, u64),
    /// A single occurrence: kept, never upgraded.
    pub one_off: bool,
    /// The user's decision.
    pub verdict: Verdict,
}

fn centroid<'a>(ps: impl Iterator<Item = &'a Profile>) -> Profile {
    let mut sum = Profile::new();
    let mut n = 0u32;
    for p in ps {
        n += 1;
        for (k, x) in p {
            *sum.entry(*k).or_default() += x;
        }
    }
    if n > 0 {
        for x in sum.values_mut() {
            *x /= f64::from(n);
        }
    }
    sum
}

/// Groups members of one build and count type: a member joins the first group of its
/// kind whose centroid is within `max_distance`. `forced` keeps listed members apart
/// (a user's split): each listed set starts its own group.
#[must_use]
pub fn group(members: &[Member], max_distance: f64, forced: &[BTreeSet<usize>]) -> Vec<Group> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut kinds: Vec<Kind> = Vec::new();
    let pinned: BTreeMap<usize, usize> = forced
        .iter()
        .enumerate()
        .flat_map(|(g, set)| set.iter().map(move |&m| (m, g)))
        .collect();
    let mut forced_groups: BTreeMap<usize, usize> = BTreeMap::new();
    for (i, m) in members.iter().enumerate() {
        if let Some(&f) = pinned.get(&i) {
            if let Some(&g) = forced_groups.get(&f) {
                groups[g].push(i);
            } else {
                forced_groups.insert(f, groups.len());
                groups.push(vec![i]);
                kinds.push(m.change.kind);
            }
            continue;
        }
        let forced_ids: BTreeSet<usize> = forced_groups.values().copied().collect();
        let best = groups
            .iter()
            .enumerate()
            .filter(|(g, _)| kinds[*g] == m.change.kind && !forced_ids.contains(g))
            .filter_map(|(g, idx)| {
                let c = centroid(idx.iter().map(|&j| &members[j].change.profile));
                distance(&c, &m.change.profile).map(|d| (d, g))
            })
            .filter(|(d, _)| *d <= max_distance)
            .min_by(|a, b| a.0.total_cmp(&b.0));
        match best {
            Some((_, g)) => groups[g].push(i),
            None => {
                groups.push(vec![i]);
                kinds.push(m.change.kind);
            }
        }
    }
    let mut out: Vec<Group> = groups
        .into_iter()
        .zip(kinds)
        .map(|(idx, kind)| {
            let c = centroid(idx.iter().map(|&j| &members[j].change.profile));
            let sessions: BTreeSet<&str> =
                idx.iter().map(|&j| members[j].session.as_str()).collect();
            let during: f64 = c
                .iter()
                .filter(|((ph, _), _)| *ph == 1)
                .map(|(_, x)| x)
                .sum();
            let new: f64 = c
                .iter()
                .filter(|((ph, f), _)| *ph == 1 && !c.contains_key(&(0, *f)))
                .map(|(_, x)| x)
                .sum();
            let example = *idx
                .iter()
                .min_by(|&&a, &&b| {
                    let da = distance(&c, &members[a].change.profile).unwrap_or(1.0);
                    let db = distance(&c, &members[b].change.profile).unwrap_or(1.0);
                    da.total_cmp(&db).then(a.cmp(&b))
                })
                .unwrap_or(&0);
            #[allow(clippy::cast_precision_loss)]
            Group {
                id: 0,
                kind,
                sessions: sessions.len(),
                repeatability: idx.len() as f64 / sessions.len().max(1) as f64,
                specificity: if during > 0.0 { new / during } else { 0.0 },
                supported: idx
                    .iter()
                    .filter(|&&j| members[j].change.support > 0)
                    .count(),
                example,
                contrast_ms: members[example].change.contrast_ms,
                one_off: idx.len() == 1,
                verdict: Verdict::Open,
                centroid: c,
                members: idx,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        a.one_off
            .cmp(&b.one_off)
            .then(b.repeatability.total_cmp(&a.repeatability))
            .then(b.specificity.total_cmp(&a.specificity))
            .then(b.supported.cmp(&a.supported))
            .then(a.members.cmp(&b.members))
    });
    for (i, g) in out.iter_mut().enumerate() {
        g.id = i;
    }
    out
}

/// Held-out support for a group: the share of held-out positives within
/// `max_distance` of its centroid, minus the share of held-out controls.
#[must_use]
pub fn held_out(
    group: &Group,
    positives: &[Profile],
    controls: &[Profile],
    max_distance: f64,
) -> f64 {
    #[allow(clippy::cast_precision_loss)]
    let share = |ps: &[Profile]| {
        if ps.is_empty() {
            return 0.0;
        }
        ps.iter()
            .filter(|p| distance(&group.centroid, p).is_some_and(|d| d <= max_distance))
            .count() as f64
            / ps.len() as f64
    };
    share(positives) - share(controls)
}

impl Group {
    /// Gives the group a label. It stays pending until [`Group::confirm`].
    pub fn label(&mut self, label: &str) {
        self.verdict = Verdict::Pending(label.to_owned());
    }

    /// Rejects the group.
    pub fn reject(&mut self) {
        self.verdict = Verdict::Rejected;
    }

    /// Confirms a pending label when held-out support reaches `min_support`. A one-off
    /// is never upgraded. Returns whether the label is now confirmed.
    pub fn confirm(&mut self, support: f64, min_support: f64) -> bool {
        if let Verdict::Pending(l) = &self.verdict {
            if !self.one_off && support >= min_support {
                self.verdict = Verdict::Confirmed(l.clone());
            }
        }
        matches!(self.verdict, Verdict::Confirmed(_))
    }
}

// JSON object keys must be strings: store a profile as a list of triples.
mod as_list {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::Profile;

    pub fn serialize<S: Serializer>(p: &Profile, s: S) -> Result<S::Ok, S::Error> {
        p.iter()
            .map(|(&(ph, f), &x)| (ph, f, x))
            .collect::<Vec<_>>()
            .serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Profile, D::Error> {
        Ok(Vec::<(u8, u32, f64)>::deserialize(d)?
            .into_iter()
            .map(|(ph, f, x)| ((ph, f), x))
            .collect())
    }
}
