//! What changed each time that something happened, such as a villager who got angry.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard, PoisonError};

use super::learn::{address, Happened, Member, Spotted};
use super::log::Change;
use super::Session;
use crate::library::ids::number;
use crate::library::numbers::Spot;
use crate::library::traces::{Here, Sizes, Trace};
use crate::living::memory::{in_parallel, Moment, Place};
use crate::living::names::ValueType;

/// Members of things that are kept for the next start of the game to tell apart.
const NEXT: usize = 2000;
/// Places and fields that are told for something that happened.
const TOLD: usize = 25;
/// Single places that are kept for something that happened.
const MOST_ALIKE: usize = 50_000;
/// Bytes of an object that are looked at.
const LARGEST: u64 = 0x4000;
/// The least chance that something goes along by luck. So much changes in a game that a place
/// that did so once is no wonder.
const LUCK: f64 = 0.005;
/// How often a value goes along with what it stands for.
const ALONG: f64 = 0.9;
/// What each time says that a place changed by the same number again, as a counter does, and the
/// most that this can say.
const AGAIN: [f64; 2] = [1.0, 6.0];
/// Times that are looked at for one case. There is a bit for each.
const TIMES: usize = 128;
/// How often a found value has to jump before what goes along with it is looked for.
const JUMPS: usize = 4;
/// Milliseconds around the jump of a found value in which what somebody noted happened.
const EXACT: u32 = 700;
/// How much has to say that a found value jumps whenever something happens.
const PROVES: f64 = 6.0;

/// What went along with each case.
pub(super) struct Events {
    places: Vec<Mutex<Vec<Going>>>,
    members: Vec<Mutex<HashMap<(u64, u32), Along>>>,
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

fn as_number(four: u32, form: ValueType) -> f64 {
    number(u64::from(four).to_le_bytes(), form)
}

impl Events {
    pub(super) fn new(cases: usize) -> Self {
        Self {
            places: (0..cases).map(|_| Mutex::default()).collect(),
            members: (0..cases).map(|_| Mutex::default()).collect(),
        }
    }

    /// Takes in part of the changes, by address and time.
    pub(super) fn take(
        &self,
        changes: &[Change],
        things: &Things,
        cases: &[Case],
        session: &Session,
    ) {
        if cases.is_empty() || changes.is_empty() {
            return;
        }
        // Cut where the next number begins.
        let mut cuts = vec![0];
        let step = changes.len() / 64 + 1;
        for at in (step..changes.len()).step_by(step) {
            let own = changes[at].at;
            cuts.push(at + changes[at..].partition_point(|c| c.at == own));
        }
        cuts.push(changes.len());
        cuts.dedup();
        in_parallel(cuts.len() - 1, |i| {
            let some = &changes[cuts[i]..cuts[i + 1]];
            one_part(some, things, cases, session, self);
        });
    }

    /// What went along with each case, the best first.
    pub(super) fn tell<'l>(
        self,
        cases: &[Case],
        before: &dyn Fn(&str) -> Option<&'l Happened>,
        (moment, things): (&Moment<'_>, &Things),
        session: &Session,
        sizes: &Sizes,
    ) -> Vec<Happened> {
        let places = self.places.into_iter();
        let places: Vec<(usize, Vec<Going>)> = places
            .map(|places| {
                let mut places = places.into_inner().unwrap_or_else(PoisonError::into_inner);
                let best = places.first().map_or(0.0, |p| p.0);
                let alike = places.iter().take_while(|p| p.0 >= best - 0.01).count();
                places.truncate(TOLD);
                (alike, places)
            })
            .collect();
        // One search goes over all of the memory, so it is for all of them. Only a clear winner
        // is worth it.
        let clear = places.iter().filter(|(alike, _)| *alike <= TOLD);
        let mut at: Vec<Here> = (clear.flat_map(|(_, places)| places))
            .filter_map(|(_, at, along)| {
                let (_, old, new) = along.first?;
                Some(Here {
                    at: *at,
                    value: sort_of(old, new).0,
                    divide: 1,
                    moved: true,
                })
            })
            .collect();
        at.sort_by_key(|h| h.at);
        at.dedup_by_key(|h| h.at);
        let trace = Trace {
            shown: Vec::new(),
            places: at,
        };
        let word = |at: u64| Some(moment.words_at(&[at])[0]);
        let mut spots: HashMap<u64, Spot> = HashMap::new();
        if !trace.places.is_empty() {
            for spot in trace.spots(moment, session.base, sizes) {
                if let Some(at) = address(&spot, session.base, &word) {
                    spots.entry(at).or_insert(spot);
                }
            }
        }
        let members = self.members.into_iter();
        let members = members.map(|m| m.into_inner().unwrap_or_else(PoisonError::into_inner));
        (cases.iter().zip(places).zip(members))
            .map(|((case, (alike, places)), members)| Happened {
                what: case.what.clone(),
                times: case.windows.len(),
                by: case.by.clone(),
                members: told(case, before(&case.what), members, things, session),
                places: (places.into_iter())
                    .map(|(score, at, along)| Spotted {
                        spot: spots.get(&at).cloned(),
                        at,
                        along: along.times(),
                        other: along.other,
                        score: score as f32,
                        example: along.first.map_or((0.0, 0.0), |f| example(f.1, f.2)),
                    })
                    .collect(),
                alike,
            })
            .collect()
    }
}

/// What happened, with every time.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Case {
    pub(super) what: String,
    /// When it happened, by time.
    windows: Vec<(u32, u32)>,
    /// Only what changed until then counts.
    until: u32,
    /// The found value whose jumps say when it happened. With it the times are exact.
    by: Option<String>,
    /// The latest end of all windows until each one, so that a change finds its windows quickly.
    ends: Vec<u32>,
}

impl Case {
    pub(super) fn new(what: &str, mut windows: Vec<(u32, u32)>, until: u32) -> Self {
        windows.sort_unstable();
        let until = windows.get(TIMES).map_or(until, |w| w.0);
        windows.truncate(TIMES);
        let mut last = 0;
        let ends = windows.iter().map(|w| {
            last = last.max(w.1);
            last
        });
        Self {
            what: what.into(),
            ends: ends.collect(),
            windows,
            until,
            by: None,
        }
    }

    /// The windows that something between these times can be in, a bit for each.
    fn hits(&self, before: u32, after: u32) -> u128 {
        let from = self.ends.partition_point(|end| *end < before);
        let some = self.windows.iter().enumerate().skip(from);
        let some = some.take_while(|(_, w)| w.0 <= after);
        some.filter(|(_, w)| w.1 >= before)
            .fold(0, |all, (i, _)| all | 1 << i)
    }

    /// What goes along with a value that was found: each time that it jumps up, and down.
    pub(super) fn of_value(id: &str, steps: &[(u32, u32, bool)], until: u32) -> Vec<Self> {
        let ways = [(true, "goes up"), (false, "goes down")];
        (ways.into_iter())
            .filter_map(|(up, word)| {
                let own = steps.iter().filter(|s| s.2 == up).map(|s| (s.0, s.1));
                let own: Vec<(u32, u32)> = own.collect();
                (own.len() >= JUMPS).then(|| Self {
                    by: Some(id.into()),
                    ..Self::new(&format!("{id} {word}"), own, until)
                })
            })
            .collect()
    }

    /// Makes the times exact when a value that was found jumps nearly every time.
    pub(super) fn sharpen(&mut self, values: &[Self], session: &Session) {
        let score = |value: &Self| {
            let mut along = Along::default();
            for w in &value.windows {
                along.count(w.0, w.1, self);
            }
            (along.score(self, session), along.hit)
        };
        let all = values.iter().map(|v| (score(v), v));
        let best = all.max_by(|a, b| a.0 .0.total_cmp(&b.0 .0));
        let Some(((_, hit), value)) = best.filter(|b| b.0 .0 >= PROVES) else {
            return;
        };
        let windows = self.windows.iter().enumerate().map(|(i, w)| {
            if hit >> i & 1 == 0 {
                return *w;
            }
            let own = value.windows.iter().filter(|v| v.0 <= w.1 && v.1 >= w.0);
            let (from, to) = own.fold((u32::MAX, 0), |a, v| (a.0.min(v.0), a.1.max(v.1)));
            (from.saturating_sub(EXACT), to + EXACT)
        });
        *self = Self {
            by: Some(value.what.clone()),
            ..Self::new(&self.what, windows.collect(), self.until)
        };
    }
}

/// How often something went along, and how often it changed besides.
#[derive(Clone, Copy, Default)]
struct Along {
    /// A bit for each time that it happened.
    hit: u128,
    other: usize,
    /// How many changes there are, and the milliseconds between the looks before and after them.
    changes: usize,
    wide: u64,
    /// The first that went along: its address, and the number before and after.
    first: Option<(u64, u32, u32)>,
    /// It went along by another number than the first time.
    differs: bool,
}

impl Along {
    fn join(&mut self, more: &Self) {
        self.hit |= more.hit;
        self.other += more.other;
        self.changes += more.changes;
        self.wide += more.wide;
        self.differs |= more.differs;
        // The lowest address, so that it does not matter which part is done first.
        self.first = match (self.first, more.first) {
            (Some(a), Some(b)) => {
                self.differs |= step(a.1, a.2) != step(b.1, b.2);
                Some(if b.0 < a.0 { b } else { a })
            }
            (a, b) => a.or(b),
        };
    }

    /// Says whether it went along.
    fn count(&mut self, before: u32, after: u32, case: &Case) -> bool {
        if before > case.until {
            return false;
        }
        let some = case.hits(before, after);
        self.hit |= some;
        self.changes += 1;
        self.wide += u64::from(after.saturating_sub(before));
        self.other += usize::from(some == 0);
        some != 0
    }

    fn add(&mut self, c: &Change, case: &Case) {
        if self.count(c.before, c.after, case) {
            match self.first {
                Some((_, old, new)) => self.differs |= step(old, new) != step(c.old, c.new),
                None => self.first = Some((c.at, c.old, c.new)),
            }
        }
    }

    fn times(&self) -> usize {
        self.hit.count_ones() as usize
    }

    /// How much more likely this is when it belongs together than when it does not, as a
    /// logarithm. What changes often goes along by chance.
    fn score(&self, case: &Case, session: &Session) -> f64 {
        let wide = self.wide as f64 / self.changes.max(1) as f64 + 1.0;
        let windows = &case.windows;
        let inside: f64 = windows.iter().map(|w| f64::from(w.1 - w.0) + wide).sum();
        let all = f64::from(case.until.saturating_sub(session.from_ms));
        let outside = (all - inside).max(all / 20.0).max(1000.0);
        let rate = (self.other as f64 + 0.5) / outside;
        let one = |(i, w): (usize, &(u32, u32))| {
            let chance = 1.0 - (-rate * (f64::from(w.1 - w.0) + wide)).exp();
            let chance = chance.clamp(LUCK, 1.0 - LUCK);
            if self.hit >> i & 1 == 1 {
                (ALONG / chance).ln()
            } else {
                // That it did not go along speaks for nothing, however busy it is.
                ((1.0 - ALONG) / (1.0 - chance)).ln().min(0.0)
            }
        };
        let along: f64 = windows.iter().enumerate().map(one).sum();
        let Some((_, old, new)) = self.first else {
            return along;
        };
        let again = match self.differs {
            // What counts all the time does so by the same number too.
            false => {
                let times = self.times() as f64;
                let share = times / (times + self.other as f64).max(1.0);
                (AGAIN[0] * (times - 1.0)).clamp(0.0, AGAIN[1]) * share
            }
            true => 0.0,
        };
        let number = if sort_of(old, new).1 { 0.0 } else { 3.0 };
        along + again - number
    }
}

/// By how much a number changed. None when it is no number.
fn step(old: u32, new: u32) -> Option<i64> {
    match sort_of(old, new) {
        (_, false) => None,
        (ValueType::I32, _) => Some(i64::from(new as i32) - i64::from(old as i32)),
        (form, _) => Some(((as_number(new, form) - as_number(old, form)) * 100.0).round() as i64),
    }
}

/// How a number is probably kept, and whether it looks like one at all. Addresses, colours and
/// parts of texts do not.
fn sort_of(old: u32, new: u32) -> (ValueType, bool) {
    let whole = |v: u32| (v as i32).unsigned_abs() < 10_000_000;
    let decimal = |v: u32| {
        let v = f32::from_bits(v);
        v == 0.0 || (v.is_finite() && (1e-4..1e7).contains(&v.abs()))
    };
    if whole(old) && whole(new) {
        (ValueType::I32, true)
    } else if decimal(old) && decimal(new) {
        (ValueType::F32, true)
    } else {
        (ValueType::I32, false)
    }
}

fn example(old: u32, new: u32) -> (f64, f64) {
    let form = sort_of(old, new).0;
    (as_number(old, form), as_number(new, form))
}

/// Where the things of the game begin, and by which table.
pub(super) struct Things {
    starts: Vec<(u64, u64)>,
    count: HashMap<u64, usize>,
}

impl Things {
    pub(super) fn find(moment: &Moment<'_>, base: u64) -> Self {
        // A table begins with a function.
        let found = moment.scan(moment.live(), |start, words| {
            let all = words.iter().enumerate();
            let to_table = all.filter(|(_, w)| {
                w.is_multiple_of(8) && moment.is_in(base, **w) && moment.place(**w) == Place::Fixed
            });
            let to_table = to_table.map(|(i, w)| (start + i as u64 * 8, *w));
            to_table.collect::<Vec<_>>()
        });
        let mut starts: Vec<(u64, u64)> = found.into_iter().flatten().collect();
        let tables: HashSet<u64> = starts.iter().map(|s| s.1).collect();
        let tables: Vec<u64> = tables.into_iter().collect();
        let firsts = moment.words_at(&tables);
        let good: HashSet<u64> = (tables.iter().zip(firsts))
            .filter(|(_, first)| moment.place(*first) == Place::Code)
            .map(|(t, _)| *t)
            .collect();
        starts.retain(|s| good.contains(&s.1));
        let mut count = HashMap::new();
        for s in &starts {
            *count.entry(s.1).or_default() += 1;
        }
        Self { starts, count }
    }

    /// The thing that an address is in: its start and its table.
    fn of(&self, address: u64) -> Option<(u64, u64)> {
        let past = self.starts.partition_point(|s| s.0 <= address);
        let thing = self.starts[past.checked_sub(1)?];
        (address - thing.0 < LARGEST).then_some(thing)
    }
}

/// A place that went along with something, with how much speaks for it.
type Going = (f64, u64, Along);

fn trim_places(all: &mut Vec<Going>) {
    all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    all.truncate(MOST_ALIKE);
}

fn one_part(
    changes: &[Change],
    things: &Things,
    cases: &[Case],
    session: &Session,
    found: &Events,
) {
    let mut places: Vec<Vec<Going>> = cases.iter().map(|_| Vec::new()).collect();
    let mut members: Vec<HashMap<(u64, u32), Along>> =
        cases.iter().map(|_| HashMap::new()).collect();
    for own in changes.chunk_by(|a, b| a.at == b.at) {
        let thing = things.of(own[0].at);
        for (n, case) in cases.iter().enumerate() {
            let mut along = Along::default();
            own.iter().for_each(|c| along.add(c, case));
            if let Some((start, table)) = thing {
                let key = (table, (own[0].at - start) as u32);
                members[n].entry(key).or_default().join(&along);
            }
            let score = along.first.map(|_| along.score(case, session));
            // What is more likely by chance is of no use.
            if let Some(score) = score.filter(|s| *s > 0.0) {
                places[n].push((score, own[0].at, along));
                if places[n].len() >= 2 * MOST_ALIKE {
                    trim_places(&mut places[n]);
                }
            }
        }
    }
    // Each part goes in as soon as it is done, so that they do not wait for each other in memory.
    for (all, some) in found.places.iter().zip(places) {
        let mut all = lock(all);
        all.extend(some);
        trim_places(&mut all);
    }
    for (all, some) in found.members.iter().zip(members) {
        let mut all = lock(all);
        for (key, along) in some {
            all.entry(key).or_default().join(&along);
        }
    }
}

/// The members of things that went along, the best first.
fn told(
    case: &Case,
    before: Option<&Happened>,
    members: HashMap<(u64, u32), Along>,
    things: &Things,
    session: &Session,
) -> Vec<Member> {
    // The same member of the same sort of thing goes along in every start, chance does not.
    let before: HashMap<(u64, u32), f32> = (before.iter().flat_map(|b| &b.members))
        .map(|m| ((m.table, m.offset), m.score))
        .collect();
    let mut found: Vec<Member> = members
        .into_iter()
        .filter_map(|((table, offset), along)| {
            let (at, old, new) = along.first?;
            let mut score = along.score(case, session);
            let table_at = table - session.base;
            let earlier = before.get(&(table_at, offset)).copied();
            score += f64::from(earlier.unwrap_or(0.0));
            Some(Member {
                earlier,
                table: table_at,
                offset,
                along: along.times(),
                other: along.other,
                score: score as f32,
                things: things.count.get(&table).copied().unwrap_or_default(),
                example: example(old, new),
                at: at - u64::from(offset),
            })
        })
        .collect();
    found.sort_by(|a, b| {
        // Far from its table, a member may belong to something else.
        (b.score.total_cmp(&a.score)).then((a.offset, a.table).cmp(&(b.offset, b.table)))
    });
    found.truncate(NEXT);
    found
}
