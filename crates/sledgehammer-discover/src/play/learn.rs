//! Works out which values went along with what happened.
//!
//! Two sorts of notes help in two ways. When the screen showed a number, the place had that
//! number at that time, so each further number leaves fewer places. When something happened, such
//! as a villager who got angry, the place changed then and hardly ever at another time. That is
//! weaker, so it only gives a ranking.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path as File;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::log::{self, Change, Saved, CHUNK};
use super::{Note, Session};
use crate::library::ids::number;
use crate::library::numbers::{Numbers, Shown, Spot};
use crate::library::traces::{Here, Sizes, Trace};
use crate::living::memory::{in_parallel, Moment, Place};
use crate::living::names::ValueType;
use crate::living::trace::Path;

/// Schema of [`Learned`].
pub const LEARNED_SCHEMA: &str = "sledgehammer.learned/1";

/// Changes that are in memory at once.
const AT_ONCE: u64 = 20_000_000;
/// Milliseconds that a screen may be behind the memory, or ahead of it.
const LAG: u32 = 1500;
/// Milliseconds before and after a note in which what it tells happened.
const AROUND: [u32; 2] = [10_000, 15_000];
/// One of so many notes may be wrong: pictures are misread.
const WRONG: usize = 5;
/// Notes that a place has to meet and not only go past, when there are many.
const ENOUGH: usize = 3;
/// Places that are kept for a value, the best ones.
const KEPT: usize = 20_000;
/// Places whose history is looked at to ask for more.
const FOLLOWED: usize = 2000;
/// What speaks against a place that had a number, for the notes on it that do not fit. The screen
/// is behind when a number begins and ends.
const LATE: f64 = 0.3;
/// What speaks against a place that only went past a number: a little when it was close to it, and
/// more the further it went at once.
const PAST: [f64; 2] = [0.25, 0.25];
/// Places that do this much worse than the best one still count as fitting.
const NEAR: f64 = 0.5;
/// What speaks against hundredths when the screen never showed any.
const HUNDREDTHS: f64 = 1.0;
/// The most that may speak against a way, for each number, when it is said to be proven.
const PROVEN: f64 = 0.3;
/// Members of things that are kept for the next start of the game to tell apart.
const NEXT: usize = 2000;
/// So much rarer than the places that are tried has to be a number that is seen again, if it is
/// the only one.
const RARER: f64 = 20.0;
/// The least number that proves something when it is the only one.
const RARE: f64 = 100.0;
/// Places that ways are looked for.
const FEW: usize = 40;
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
/// How a number can be kept, and by what it is then divided.
const FORMS: [(ValueType, u32); 4] = [
    (ValueType::F32, 1),
    (ValueType::I32, 1),
    (ValueType::F64, 1),
    (ValueType::I32, 100),
];

/// What came out of a session.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Learned {
    /// Always [`LEARNED_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// The start of the game that this comes from.
    pub start: u64,
    /// Values that the notes have an ID for.
    pub values: BTreeMap<String, Value>,
    /// What happened, and what went along with it.
    pub happened: Vec<Happened>,
}

/// Where a value can be.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Value {
    /// The numbers that the screen showed.
    pub shown: Vec<String>,
    /// How many notes there are on it.
    #[serde(default)]
    pub notes: usize,
    /// How often it was told by how much the value changed.
    pub steps: usize,
    /// Places in memory that went along with all of it.
    pub places: usize,
    /// Notes that these places do not fit, so they are probably misread. By their time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wrong: Vec<u32>,
    /// Notes that the best place only went past between two looks, instead of having the very
    /// number.
    #[serde(default, skip_serializing_if = "is_none")]
    pub passed: usize,
    /// Ways to them, the best first.
    pub spots: Vec<Spot>,
    /// The ways are from another start of the game, and lead to the right place in this one too.
    pub held: bool,
    /// The ways are from another start of the game and fit in this one, but the notes are too few
    /// to prove them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fits_again: bool,
    /// Milliseconds from the start at which one more number would help the most.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub look_at: Vec<u32>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde asks for it
const fn is_none(n: &usize) -> bool {
    *n == 0
}

/// Something that happened, once or more.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Happened {
    /// The words of the notes.
    pub what: String,
    /// How often.
    pub times: usize,
    /// Members of a sort of thing. Another villager each time still is the same member.
    pub members: Vec<Member>,
    /// Single places, with ways to them.
    pub places: Vec<Spotted>,
    /// Places that fit as well as the first one. With many, nothing is told by it.
    pub alike: usize,
}

/// A member of a sort of thing that went along.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// Table of virtual functions, from the start of the program.
    pub table: u64,
    /// Bytes from the start of the thing.
    pub offset: u32,
    /// How often it changed when it should.
    pub along: usize,
    /// How often it changed at other times.
    pub other: usize,
    /// How much speaks for it. Below 3 is no more than chance.
    pub score: f32,
    /// How many things of this sort the game had at the end.
    pub things: usize,
    /// The first change that went along: the number before and after.
    pub example: (f64, f64),
    /// Address of the thing in that example, in this start of the game.
    pub at: u64,
    /// How much spoke for it in an earlier start of the game. It is part of the score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earlier: Option<f32>,
}

/// A single place that went along.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spotted {
    /// Where, with a way when there is one.
    pub spot: Option<Spot>,
    /// The address in this start of the game.
    pub at: u64,
    /// How often it changed when it should.
    pub along: usize,
    /// How often it changed at other times.
    pub other: usize,
    /// How much speaks for it.
    pub score: f32,
    /// The first change that went along.
    pub example: (f64, f64),
}

/// All that a note says about a value.
struct Told {
    t_ms: u32,
    from: u32,
    to: u32,
    says: Says,
    /// From the smallest number that was shown to the largest.
    span: f64,
}

enum Says {
    Shown(Shown),
    By(f64),
}

/// What one number did, by time.
#[derive(Clone, Copy)]
struct Track<'a> {
    changes: &'a [Change],
    /// What it is at the end.
    end: u32,
}

impl Track<'_> {
    /// What it was before `from`, and everything that it can have been until `to`.
    fn between(&self, from: u32, to: u32, out: &mut Vec<u32>) {
        out.clear();
        let past = self.changes.partition_point(|c| c.after < from);
        out.push(match (past.checked_sub(1), self.changes.first()) {
            (Some(last), _) => self.changes[last].new,
            (None, Some(first)) => first.old,
            (None, None) => self.end,
        });
        for c in self.changes[past..].iter().take_while(|c| c.before <= to) {
            for v in [c.old, c.new] {
                if !out.contains(&v) {
                    out.push(v);
                }
            }
        }
    }
}

impl Track<'_> {
    /// Whether it changed without anybody noticing in this time. A number that changes in every
    /// look is not written down until it is quiet again.
    fn unknown(&self, from: u32, to: u32) -> bool {
        let after = self.changes.partition_point(|c| c.before <= to);
        let last = after.checked_sub(1).map(|i| &self.changes[i]);
        let Some(last) = last.filter(|l| l.after <= to) else {
            return false;
        };
        // From the last change before the end of this time to the next one.
        let next = self.changes.get(after).map_or(self.end, |c| c.old);
        let inside = self.changes[..after].windows(2);
        next != last.new || {
            let mut inside = inside.filter(|two| two[1].before >= from);
            inside.any(|two| two[0].new != two[1].old)
        }
    }
}

/// How well a place goes with a note.
#[derive(Clone, Copy, PartialEq)]
enum Fit {
    /// It had what was shown.
    Exact,
    /// It went past it between two looks, or nobody knows what it was then. With how far it went,
    /// from 0 to 1.
    Passed(f64),
    No,
}

/// The changes of one number, the low half and the high half of eight bytes.
struct Pair<'a> {
    low: Track<'a>,
    high: Track<'a>,
}

impl<'a> Pair<'a> {
    fn new(low: &'a [Change], high: &'a [Change], end: u64) -> Self {
        let track = |changes, end| Track { changes, end };
        Self {
            low: track(low, end as u32),
            high: track(high, (end >> 32) as u32),
        }
    }

    /// Everything that it can have been in this time, as a number of this sort.
    fn between(&self, form: ValueType, odd: bool, from: u32, to: u32) -> Vec<f64> {
        let (mut low, mut high) = (Vec::new(), Vec::new());
        if form.size() == 8 {
            self.low.between(from, to, &mut low);
            self.high.between(from, to, &mut high);
            let all = low.iter().flat_map(|l| high.iter().map(move |h| (*l, *h)));
            return all.map(|(l, h)| as_number(l, h, form)).collect();
        }
        let track = if odd { &self.high } else { &self.low };
        track.between(from, to, &mut low);
        low.iter().map(|v| as_number(*v, 0, form)).collect()
    }
}

fn as_number(low: u32, high: u32, form: ValueType) -> f64 {
    let bytes = (u64::from(high) << 32 | u64::from(low)).to_le_bytes();
    number(bytes, form)
}

impl Told {
    fn of(note: &Note) -> Option<Self> {
        let says = match (&note.shows, note.by) {
            (Some(shown), _) => Says::Shown(Shown::parse(shown)?),
            (None, Some(by)) => Says::By(by),
            _ => return None,
        };
        let (from, to) = match says {
            Says::Shown(_) => {
                let to = note.until_ms.unwrap_or(note.t_ms);
                (note.t_ms.saturating_sub(LAG), to + LAG)
            }
            Says::By(_) => window(note),
        };
        Some(Self {
            t_ms: note.t_ms,
            from,
            to,
            says,
            span: 1.0,
        })
    }

    /// The number that the screen showed.
    fn number(&self) -> Option<f64> {
        match self.says {
            Says::Shown(Shown::Number(n) | Shown::Cents(n)) => Some(n),
            _ => None,
        }
    }

    fn fits(&self, pair: &Pair<'_>, form: ValueType, divide: u32, odd: bool) -> Fit {
        let good = match self.says {
            Says::Shown(shown) => {
                let all = pair.between(form, odd, self.from, self.to);
                if (all.iter()).any(|v| v.is_finite() && shown.fits(*v, divide, false)) {
                    return Fit::Exact;
                }
                let (Shown::Number(n) | Shown::Cents(n)) = shown else {
                    return Fit::No;
                };
                let n = n * f64::from(divide);
                let past = all.iter().any(|v| *v < n) && all.iter().any(|v| *v > n);
                let tracks = [&pair.low, &pair.high].into_iter().enumerate();
                let unknown = tracks
                    .filter(|(i, _)| form.size() == 8 || (*i == 1) == odd)
                    .any(|(_, t)| t.unknown(self.from, self.to));
                let far = |v: &&f64| (**v - n).abs() / f64::from(divide) / self.span;
                return if unknown {
                    Fit::Passed(1.0)
                } else if past {
                    Fit::Passed(all.iter().map(|v| far(&v)).fold(0.0, f64::max).min(1.0))
                } else {
                    Fit::No
                };
            }
            Says::By(by) => {
                let by = by * f64::from(divide);
                let before = pair.between(form, odd, self.from, self.from);
                let after = pair.between(form, odd, self.to, self.to);
                let near: f64 = if form == ValueType::I32 { 0.01 } else { 0.51 };
                (before.iter()).any(|b| {
                    let good = |a: &f64| a != b && (a - b - by).abs() <= near.min(by.abs() / 4.0);
                    after.iter().any(good)
                })
            }
        };
        if good {
            Fit::Exact
        } else {
            Fit::No
        }
    }
}

/// When it happened.
fn window(note: &Note) -> (u32, u32) {
    match note.until_ms {
        Some(until) => (note.t_ms, until),
        None => (
            note.t_ms.saturating_sub(AROUND[0]),
            note.t_ms.saturating_add(AROUND[1]),
        ),
    }
}

/// A place that a value can be at.
#[derive(Clone)]
struct Left {
    here: Here,
    /// How well it fits.
    score: Score,
    /// How often it changed.
    changes: usize,
}

/// How well a place goes with all notes on a value.
#[derive(Clone, Default)]
struct Score {
    /// Which notes it does not fit.
    wrong: Vec<u32>,
    /// Which notes it only went past.
    passed: Vec<u32>,
    /// What speaks against it. Nothing for a place that had each number when it was shown.
    against: f64,
}

/// All notes on one value, by time.
struct Asked {
    told: Vec<Told>,
    /// Where each run of notes with the same number begins and ends. Ten pictures of the same
    /// number say hardly more than one.
    runs: Vec<(usize, usize)>,
}

impl Asked {
    fn of(notes: &[&Note]) -> Self {
        let mut told: Vec<Told> = notes.iter().filter_map(|n| Told::of(n)).collect();
        told.sort_by_key(|t| t.t_ms);
        let shown = told.iter().filter_map(Told::number);
        let (low, high) = shown.fold((f64::MAX, f64::MIN), |(l, h), n| (l.min(n), h.max(n)));
        let span = if high > low {
            high - low
        } else {
            high.abs().max(1.0)
        };
        let mut runs: Vec<(usize, usize)> = Vec::new();
        for i in 0..told.len() {
            told[i].span = span;
            let same = i > 0
                && match (&told[i - 1].says, &told[i].says) {
                    (Says::Shown(a), Says::Shown(b)) => a == b,
                    _ => false,
                };
            match runs.last_mut() {
                Some(run) if same => run.1 = i + 1,
                _ => runs.push((i, i + 1)),
            }
        }
        Self { told, runs }
    }

    /// Whether a place can have had one of the numbers at all. Most did not, and this is quick.
    fn can(&self, pair: &Pair<'_>, form: ValueType, divide: u32, odd: bool) -> bool {
        if self.told.iter().any(|t| matches!(t.says, Says::By(_))) {
            return true;
        }
        let own = if odd || form.size() == 8 {
            &pair.high
        } else {
            &pair.low
        };
        let first = own.changes.first().map_or(own.end, |c| c.old);
        let mut all = std::iter::once(first).chain(own.changes.iter().map(|c| c.new));
        all.any(|v| {
            self.runs.iter().any(|run| match self.told[run.0].says {
                Says::Shown(shown) if form.size() == 4 => {
                    shown.fits(as_number(v, 0, form), divide, false)
                }
                // Half of the number is enough to know about where it is.
                _ => self.told[run.0].number().is_none_or(|n| {
                    let n = n * f64::from(divide);
                    (as_number(0, v, form) - n).abs() <= 1.0 + n.abs() * 1e-5
                }),
            })
        })
    }

    /// How well a place fits. None when too much speaks against it.
    fn judge(&self, pair: &Pair<'_>, form: ValueType, divide: u32, odd: bool) -> Option<Score> {
        let mut out = Score::default();
        if divide != 1
            && !(self.told.iter()).any(|t| matches!(t.says, Says::Shown(Shown::Cents(_))))
        {
            out.against = HUNDREDTHS;
        }
        let (mut met, mut missed) = (0, 0);
        for run in &self.runs {
            let (mut exact, mut wrong, mut past) = (0, 0, 0.0);
            let told = &self.told[run.0..run.1];
            for one in told {
                match one.fits(pair, form, divide, odd) {
                    Fit::Exact => exact += 1,
                    Fit::Passed(far) => {
                        out.passed.push(one.t_ms);
                        past += PAST[0] + PAST[1] * far;
                    }
                    Fit::No => {
                        wrong += 1;
                        out.wrong.push(one.t_ms);
                    }
                }
            }
            met += exact;
            let all = told.len() as f64;
            let against = (f64::from(wrong) + past) / all;
            out.against += if exact > 0 { LATE * against } else { against };
            missed += usize::from(exact == 0 && wrong > 0);
            if missed > self.runs.len() / WRONG {
                return None;
            }
        }
        // To go past a number is easy, so some have to be met.
        let enough = met >= ENOUGH || met * 2 >= self.told.len();
        (enough && out.wrong.len() * 2 <= self.told.len()).then_some(out)
    }

    /// Whether so little speaks against a way that it can be the right one. It is not picked from
    /// millions of places, so it has to fit better than the best of those.
    fn is_good(&self, score: &Score) -> bool {
        score.against <= PROVEN * self.runs.len() as f64
    }

    /// Whether a place that fits proves something, when so many were tried: it had two different
    /// numbers, or one that is much rarer than that.
    fn proves(&self, tried: usize, score: &Score, divide: u32) -> bool {
        // To go past a number proves nothing.
        let bad = |t: u32| score.wrong.contains(&t) || score.passed.contains(&t);
        let good = self.told.iter().filter(|t| !bad(t.t_ms));
        let mut numbers: Vec<f64> = good.clone().filter_map(Told::number).collect();
        numbers.sort_by(f64::total_cmp);
        numbers.dedup();
        let steps = good.filter(|t| matches!(t.says, Says::By(_))).count();
        let rare = |n: &f64| n.abs() * f64::from(divide) >= RARE.max(RARER * tried as f64);
        numbers.len() + steps >= 2 || numbers.first().is_some_and(rare)
    }
}

/// What happened, with every time.
struct Case<'n> {
    what: &'n str,
    windows: Vec<(u32, u32)>,
}

/// How often something went along, and how often it changed besides.
#[derive(Clone, Copy, Default)]
struct Along {
    /// A bit for each time that it happened.
    hit: u128,
    other: usize,
    /// The first that went along: its address, and the number before and after.
    first: Option<(u64, u32, u32)>,
}

impl Along {
    fn join(&mut self, more: &Self) {
        self.hit |= more.hit;
        self.other += more.other;
        // The lowest address, so that it does not matter which part is done first.
        self.first = match (self.first, more.first) {
            (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
            (a, b) => a.or(b),
        };
    }

    fn add(&mut self, c: &Change, windows: &[(u32, u32)]) {
        let in_it = |w: &(u32, u32)| c.before <= w.1 && c.after >= w.0;
        let bits = windows.iter().enumerate().filter(|(_, w)| in_it(w));
        let some = bits.fold(0, |all, (i, _)| all | 1_u128 << i);
        self.hit |= some;
        if some == 0 {
            self.other += 1;
        } else if self.first.is_none() {
            self.first = Some((c.at, c.old, c.new));
        }
    }

    fn count(&self) -> usize {
        self.hit.count_ones() as usize
    }

    /// How much more likely this is when it belongs together than when it does not, as a
    /// logarithm. What changes often goes along by chance.
    fn score(&self, windows: &[(u32, u32)], session: &Session) -> f64 {
        let every = f64::from(session.every_ms.max(1));
        let inside: f64 = windows.iter().map(|w| f64::from(w.1 - w.0) + every).sum();
        let outside = (f64::from(session.ms - session.from_ms.min(session.ms)) - inside).max(every);
        let rate = (self.other as f64 + 0.5) / outside;
        let one = |(i, w): (usize, &(u32, u32))| {
            let chance = 1.0 - (-rate * (f64::from(w.1 - w.0) + every)).exp();
            let chance = chance.clamp(LUCK, 1.0 - LUCK);
            if self.hit >> i & 1 == 1 {
                (ALONG / chance).ln()
            } else {
                ((1.0 - ALONG) / (1.0 - chance)).ln()
            }
        };
        windows.iter().enumerate().map(one).sum()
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
    (as_number(old, 0, form), as_number(new, 0, form))
}

/// Where the things of the game begin, and by which table.
struct Things {
    starts: Vec<(u64, u64)>,
    count: HashMap<u64, usize>,
}

impl Things {
    fn find(moment: &Moment<'_>, base: u64) -> Self {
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

/// A place that fits a value, with what it did.
type Fitting = (Left, Vec<Change>);
/// A place that went along with something, with how much speaks for it.
type Going = (f64, u64, Along);

/// What all parts of the memory say.
struct Found {
    values: Vec<Mutex<Vec<Fitting>>>,
    places: Vec<Mutex<Vec<Going>>>,
    members: Vec<Mutex<HashMap<(u64, u32), Along>>>,
}

fn better(a: &Left, b: &Left) -> std::cmp::Ordering {
    let rest = |l: &Left| (l.here.divide, l.changes, l.here.at);
    (a.score.against.total_cmp(&b.score.against)).then(rest(a).cmp(&rest(b)))
}

/// Leaves only the best, so that there are never very many in memory.
fn trim_values(all: &mut Vec<Fitting>) {
    all.sort_by(|a, b| better(&a.0, &b.0));
    all.truncate(KEPT);
}

fn trim_places(all: &mut Vec<Going>) {
    all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    all.truncate(MOST_ALIKE);
}

fn lock<T>(what: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    what.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Puts the changes of a session beside the notes. `earlier` is what an earlier start of the
/// game left, whose ways are tried in this one.
///
/// # Errors
/// When the notes or the files of the session cannot be used.
pub fn learn(
    folder: &File,
    session: &Session,
    notes: &[Note],
    earlier: Option<&Learned>,
    sizes: &Sizes,
    say: &dyn Fn(&str),
) -> Result<Learned, String> {
    for (i, note) in notes.iter().enumerate() {
        note.check().map_err(|e| format!("note {}: {e}", i + 1))?;
    }
    if earlier.is_some_and(|e| e.build != session.build) {
        return Err("the earlier session is of another version of the game".into());
    }
    let mut values: BTreeMap<&str, Vec<&Note>> = BTreeMap::new();
    let mut cases: BTreeMap<&str, Case<'_>> = BTreeMap::new();
    for note in notes {
        if let Some(id) = &note.id {
            values.entry(id).or_default().push(note);
        }
        if let Some(what) = &note.what {
            let case = cases.entry(what).or_insert_with(|| Case {
                what,
                windows: Vec::new(),
            });
            // A bit for each. Nobody notes the same thing more often.
            if case.windows.len() < 128 {
                case.windows.push(window(note));
            }
        }
    }
    let asked: Vec<Asked> = values.values().map(|notes| Asked::of(notes)).collect();
    let cases: Vec<Case<'_>> = cases.into_values().collect();

    say("reading the game's memory");
    let saved = Saved::open(&folder.join(super::files::MEMORY))?;
    let moment = Moment::with_images(&saved, &saved.images);
    let things = Things::find(&moment, session.base);
    let word = |at: u64| Some(moment.words_at(&[at])[0]);

    // Where the ways of an earlier start lead in this one. What is there is looked at also when
    // it never changed.
    let known = earlier.filter(|e| e.start != session.start);
    let leads: Vec<Vec<(Spot, u64)>> = (values.keys())
        .map(|id| {
            let spots = known.and_then(|e| e.values.get(*id)).map(|v| &v.spots);
            let to = |s: &Spot| Some((s.clone(), address(s, session.base, &word)?));
            let to = spots.into_iter().flatten().filter_map(to);
            to.filter(|(s, a)| a.is_multiple_of(s.value.size().into()) && moment.is_live(*a))
                .collect()
        })
        .collect();
    let mut led: HashMap<u64, Vec<Change>> = (leads.iter().flatten())
        .map(|(_, a)| (a & !7, Vec::new()))
        .collect();

    let parts = session.changes / AT_ONCE + 1;
    let found = Found {
        values: asked.iter().map(|_| Mutex::default()).collect(),
        places: cases.iter().map(|_| Mutex::default()).collect(),
        members: cases.iter().map(|_| Mutex::default()).collect(),
    };
    for part in 0..parts {
        say(&format!(
            "reading the changes, part {} of {parts}",
            part + 1
        ));
        // Some more than its share, as growing takes twice the memory for a moment.
        let mut changes: Vec<Change> =
            Vec::with_capacity((session.changes / parts * 5 / 4) as usize);
        log::read(&folder.join(super::files::CHANGES), |c| {
            if c.chunk / CHUNK as u64 % parts == part {
                changes.extend(c.words.iter().map(|&(place, old, new)| Change {
                    at: c.chunk + u64::from(place) * 4,
                    before: c.before,
                    after: c.after,
                    old,
                    new,
                }));
            }
        })?;
        changes.sort_unstable_by_key(|c| (c.at, c.after));
        for (at, own) in &mut led {
            let from = changes.partition_point(|c| c.at < *at);
            let some = changes[from..].iter().take_while(|c| c.at < at + 8);
            own.extend(some);
        }
        // Eight bytes at a time, cut where the next eight begin.
        let mut cuts = vec![0];
        let step = changes.len() / 64 + 1;
        for at in (step..changes.len()).step_by(step) {
            let eight = changes[at].at / 8;
            let more = changes[at..].partition_point(|c| c.at / 8 == eight);
            cuts.push(at + more);
        }
        cuts.push(changes.len());
        cuts.dedup();
        in_parallel(cuts.len() - 1, |i| {
            let some = &changes[cuts[i]..cuts[i + 1]];
            one_part(some, &moment, &things, &asked, &cases, session, &found);
        });
    }

    let mut out = Learned {
        schema: LEARNED_SCHEMA.into(),
        build: session.build.clone(),
        start: session.start,
        ..Learned::default()
    };
    let left = found.values.into_iter().map(inner);
    for (((id, notes), left), (asked, leads)) in
        values.into_iter().zip(left).zip(asked.iter().zip(leads))
    {
        say(&format!("the ways to {id}"));
        let least = left.first().map_or(0.0, |l| l.0.score.against);
        let near = left.partition_point(|l| l.0.score.against <= least + NEAR);
        // The low half of an eight-byte number is told as a number of its own too.
        let mut value = Value {
            shown: Vec::new(),
            steps: notes.iter().filter(|n| n.by.is_some()).count(),
            places: near,
            wrong: left
                .first()
                .map(|l| l.0.score.wrong.clone())
                .unwrap_or_default(),
            notes: notes.len(),
            passed: left.first().map_or(0, |l| l.0.score.passed.len()),
            ..Value::default()
        };
        for shown in notes.iter().filter_map(|n| n.shows.as_ref()) {
            if !value.shown.contains(shown) {
                value.shown.push(shown.clone());
            }
        }
        let tried: HashSet<u64> = leads.iter().map(|l| l.1).collect();
        let still: Vec<(Spot, Score)> = (leads.into_iter())
            .filter_map(|(spot, at)| {
                let end = word(at & !7)?;
                let own = &led[&(at & !7)];
                let (low, high) = own.split_at(own.partition_point(|c| c.at % 8 == 0));
                let pair = Pair::new(low, high, end);
                let score = asked.judge(&pair, spot.value, spot.divide, at % 8 != 0)?;
                asked.is_good(&score).then_some((spot, score))
            })
            .collect();
        let least = (still.iter().map(|s| s.1.against)).fold(f64::MAX, f64::min);
        let still: Vec<(Spot, Score)> = (still.into_iter())
            .filter(|s| s.1.against <= least + NEAR)
            .collect();
        value.held = (still.iter()).any(|(s, score)| asked.proves(tried.len(), score, s.divide));
        value.fits_again = !still.is_empty() && !value.held;
        if let Some((_, score)) = still.first() {
            value.passed = score.passed.len();
            value.wrong.clone_from(&score.wrong);
            value.places = value.places.max(1);
        }
        value.spots = if !still.is_empty() {
            still.into_iter().map(|s| s.0).collect()
        } else if value.shown.len() + value.steps >= 2 {
            let trace = Trace {
                shown: value.shown.clone(),
                places: left.iter().take(FEW).map(|l| l.0.here).collect(),
            };
            let mut spots = trace.spots(&moment, session.base, sizes);
            // The shortest way to each place, the best place first. Then the next ways to them.
            let best: HashMap<(u64, u32), usize> = (left.iter().take(FEW).enumerate())
                .map(|(i, l)| ((l.0.here.at, l.0.here.divide), i))
                .collect();
            let mut ways = [0; FEW + 1];
            spots.sort_by_cached_key(|s| {
                let at = address(s, session.base, &word);
                let place = at.and_then(|a| best.get(&(a, s.divide)));
                let place = place.map_or(FEW, |i| *i);
                ways[place] += 1;
                (ways[place], place)
            });
            spots
        } else {
            Vec::new()
        };
        value.look_at = look_at(&left[..near.min(FOLLOWED)], &notes, session);
        out.values.insert(id.to_owned(), value);
    }
    for ((case, places), members) in (cases.iter())
        .zip(found.places.into_iter().map(inner))
        .zip(found.members.into_iter().map(inner))
    {
        say(&format!(
            "the ways to what went along with \"{}\"",
            case.what
        ));
        let before = known.and_then(|e| e.happened.iter().find(|h| h.what == case.what));
        out.happened.push(happened(
            case,
            before,
            places,
            members,
            (&moment, &things),
            session,
            sizes,
        ));
    }
    Ok(out)
}

fn inner<T>(what: Mutex<T>) -> T {
    (what.into_inner()).unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Whether a followed value changed at once by so much that something happened. Health that fills
/// up again bit by bit does not.
#[must_use]
pub fn jumped(sort: ValueType, old: f64, new: f64) -> bool {
    match sort {
        ValueType::F32 | ValueType::F64 => (new - old).abs() > 0.01 * old.abs().max(new.abs()),
        _ => old != new,
    }
}

/// The address that a spot leads to.
pub fn address(spot: &Spot, base: u64, word: &dyn Fn(u64) -> Option<u64>) -> Option<u64> {
    let global = spot.global?;
    let Some(steps) = &spot.steps else {
        return base.checked_add(global)?.checked_add(spot.offset.into());
    };
    let path = Path {
        global,
        steps: steps.clone(),
        offset: spot.offset,
    };
    path.place(base, word)
}

fn one_part(
    changes: &[Change],
    moment: &Moment<'_>,
    things: &Things,
    asked: &[Asked],
    cases: &[Case<'_>],
    session: &Session,
    found: &Found,
) {
    let mut values: Vec<Vec<Fitting>> = asked.iter().map(|_| Vec::new()).collect();
    let mut places: Vec<Vec<Going>> = cases.iter().map(|_| Vec::new()).collect();
    let mut members: Vec<HashMap<(u64, u32), Along>> =
        cases.iter().map(|_| HashMap::new()).collect();
    let eights: Vec<&[Change]> = changes.chunk_by(|a, b| a.at / 8 == b.at / 8).collect();
    // Without notes on values nobody asks for the end.
    let ends = match asked.is_empty() {
        true => vec![0; eights.len()],
        false => {
            let places: Vec<u64> = eights.iter().map(|e| e[0].at & !7).collect();
            moment.words_at(&places)
        }
    };
    for (eight, end) in eights.into_iter().zip(ends) {
        let at = eight[0].at & !7;
        let half = eight.partition_point(|c| c.at == at);
        let (low, high) = eight.split_at(half);
        let pair = Pair::new(low, high, end);
        for (asked, values) in asked.iter().zip(&mut values) {
            for (value, divide) in FORMS {
                for odd in [false, true] {
                    let own = if odd { high } else { low };
                    let eight_bytes = value.size() == 8;
                    if (eight_bytes && odd) || (!eight_bytes && own.is_empty()) {
                        continue;
                    }
                    if !asked.can(&pair, value, divide, odd) {
                        continue;
                    }
                    let Some(score) = asked.judge(&pair, value, divide, odd) else {
                        continue;
                    };
                    let here = Here {
                        at: at + u64::from(odd) * 4,
                        value,
                        divide,
                        moved: true,
                    };
                    let own = if eight_bytes { eight } else { own };
                    let left = Left {
                        here,
                        score,
                        changes: own.len(),
                    };
                    values.push((left, own.to_vec()));
                    if values.len() >= 2 * KEPT {
                        trim_values(values);
                    }
                }
            }
        }
        for own in [low, high].into_iter().filter(|o| !o.is_empty()) {
            let thing = things.of(own[0].at);
            for (n, case) in cases.iter().enumerate() {
                let mut along = Along::default();
                own.iter().for_each(|c| along.add(c, &case.windows));
                if let Some((start, table)) = thing {
                    let key = (table, (own[0].at - start) as u32);
                    members[n].entry(key).or_default().join(&along);
                }
                let Some((_, old, new)) = along.first else {
                    continue;
                };
                let mut score = along.score(&case.windows, session);
                if !sort_of(old, new).1 {
                    score -= 3.0;
                }
                // What is more likely by chance is of no use.
                if score > 0.0 {
                    places[n].push((score, own[0].at, along));
                    if places[n].len() >= 2 * MOST_ALIKE {
                        trim_places(&mut places[n]);
                    }
                }
            }
        }
    }
    // Each part goes in as soon as it is done, so that they do not wait for each other in memory.
    for (all, some) in found.values.iter().zip(values) {
        let mut all = lock(all);
        all.extend(some);
        trim_values(&mut all);
    }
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

/// The times at which the places that are left differ the most, so that one more number tells
/// the most of them apart.
fn look_at(left: &[Fitting], notes: &[&Note], session: &Session) -> Vec<u32> {
    const TIMES: u32 = 400;
    const ASKED: usize = 3;
    let from = session.from_ms;
    let times = (0..TIMES).map(|i| from + (session.ms - from.min(session.ms)) / TIMES * i);
    let left: Vec<&Fitting> = left.iter().filter(|l| !l.1.is_empty()).collect();
    if left.is_empty() || notes.is_empty() {
        return Vec::new();
    }
    let mut best: Vec<(usize, u32)> = times
        .filter_map(|t| {
            let mut same: HashMap<i64, usize> = HashMap::new();
            for (l, changes) in &left {
                // A time in the middle of a change tells nothing for sure.
                if changes
                    .iter()
                    .any(|c| c.before <= t + LAG && c.after + LAG >= t)
                {
                    return None;
                }
                let odd = l.here.at % 8 != 0;
                let split = changes.partition_point(|c| c.at % 8 == 0);
                let [low, high] =
                    [&changes[..split], &changes[split..]].map(|c| Track { changes: c, end: 0 });
                let has = Pair { low, high }.between(l.here.value, odd, t, t);
                let shown = has[0] / f64::from(l.here.divide);
                *same.entry(shown.round() as i64).or_default() += 1;
            }
            let most = same.values().copied().max()?;
            Some((most, t))
        })
        .collect();
    best.sort_unstable();
    let mut out: Vec<u32> = Vec::new();
    for (most, t) in best {
        let far = |o: &u32| o.abs_diff(t) > 30_000;
        if most < left.len() && out.len() < ASKED && out.iter().all(far) {
            out.push(t);
        }
    }
    out
}

fn happened(
    case: &Case<'_>,
    before: Option<&Happened>,
    mut places: Vec<Going>,
    members: HashMap<(u64, u32), Along>,
    (moment, things): (&Moment<'_>, &Things),
    session: &Session,
    sizes: &Sizes,
) -> Happened {
    let best = places.first().map_or(0.0, |p| p.0);
    let alike = places.iter().take_while(|p| p.0 >= best - 0.01).count();
    places.truncate(TOLD);
    let spots: Vec<Option<Spot>> = places
        .iter()
        .map(|(_, at, along)| {
            let (_, old, new) = along.first?;
            let trace = Trace {
                shown: Vec::new(),
                places: vec![Here {
                    at: *at,
                    value: sort_of(old, new).0,
                    divide: 1,
                    moved: true,
                }],
            };
            // Each search goes over all of the memory, so only a clear winner is worth it.
            let clear = alike <= TOLD && places.len() <= TOLD;
            clear
                .then(|| trace.spots(moment, session.base, sizes))?
                .into_iter()
                .next()
        })
        .collect();
    // The same member of the same sort of thing goes along in every start, chance does not.
    let before: HashMap<(u64, u32), f32> = (before.iter().flat_map(|b| &b.members))
        .map(|m| ((m.table, m.offset), m.score))
        .collect();
    let mut found: Vec<Member> = members
        .into_iter()
        .filter_map(|((table, offset), along)| {
            let (at, old, new) = along.first?;
            let mut score = along.score(&case.windows, session);
            if !sort_of(old, new).1 {
                score -= 3.0;
            }
            let table_at = table - session.base;
            let earlier = before.get(&(table_at, offset)).copied();
            score += f64::from(earlier.unwrap_or(0.0));
            Some(Member {
                earlier,
                table: table_at,
                offset,
                along: along.count(),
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
    Happened {
        what: case.what.into(),
        times: case.windows.len(),
        members: found,
        places: (places.into_iter().zip(spots))
            .map(|((score, at, along), spot)| Spotted {
                spot,
                at,
                along: along.count(),
                other: along.other,
                score: score as f32,
                example: along.first.map_or((0.0, 0.0), |f| example(f.1, f.2)),
            })
            .collect(),
        alike,
    }
}

impl Value {
    /// The same as the numbers that somebody passed by hand to `library`.
    #[must_use]
    pub fn numbers(&self) -> Numbers {
        let mut numbers = Numbers::default();
        numbers.take_in(&self.shown, self.spots.clone());
        numbers.restarted = self.held;
        numbers
    }
}
