//! Works out which values went along with what happened.
//!
//! Two sorts of notes help in two ways. When the screen showed a number, the place had that
//! number at that time, so each further number leaves fewer places. When something happened, such
//! as a villager who got angry, the place changed then and hardly ever at another time. That is
//! weaker, so it only gives a ranking.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path as File;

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
const AT_ONCE: u64 = 40_000_000;
/// Milliseconds that a screen may be behind the memory, or ahead of it.
const LAG: u32 = 1500;
/// Milliseconds before and after a note in which what it tells happened.
const AROUND: [u32; 2] = [10_000, 15_000];
/// One of so many notes may be wrong: pictures are misread.
const WRONG: usize = 5;
/// Notes that a place has to meet and not only go past, when there are many.
const ENOUGH: usize = 3;
/// Places whose history is kept to ask for more.
const FOLLOWED: usize = 2000;
/// Places that ways are looked for.
const FEW: usize = 40;
/// Places and fields that are told for something that happened.
const TOLD: usize = 25;
/// Single places that are kept for something that happened.
const MOST_ALIKE: usize = 200_000;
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
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fit {
    /// It had what was shown.
    Exact,
    /// It went past it between two looks, or nobody knows what it was then.
    Passed,
    No,
}

/// The changes of one number, the low half and the high half of eight bytes.
struct Pair<'a> {
    low: Track<'a>,
    high: Track<'a>,
}

impl Pair<'_> {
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
        })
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
                return if past || unknown {
                    Fit::Passed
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
    /// Which notes it does not fit.
    wrong: Vec<u32>,
    /// How many notes it only went past.
    passed: usize,
    /// How often it changed.
    changes: usize,
}

/// What happened, with every time.
struct Case<'n> {
    what: &'n str,
    windows: Vec<(u32, u32)>,
}

/// How often something went along, and how often it changed besides.
#[derive(Clone, Default)]
struct Along {
    hit: Vec<bool>,
    other: usize,
    /// The first that went along: its address, and the number before and after.
    first: Option<(u64, u32, u32)>,
}

impl Along {
    fn new(windows: usize) -> Self {
        Self {
            hit: vec![false; windows],
            ..Self::default()
        }
    }

    fn add(&mut self, c: &Change, windows: &[(u32, u32)]) {
        let mut some = false;
        for (hit, w) in self.hit.iter_mut().zip(windows) {
            if c.before <= w.1 && c.after >= w.0 {
                *hit = true;
                some = true;
            }
        }
        if !some {
            self.other += 1;
        } else if self.first.is_none() {
            self.first = Some((c.at, c.old, c.new));
        }
    }

    fn count(&self) -> usize {
        self.hit.iter().filter(|h| **h).count()
    }

    /// How much more likely this is when it belongs together than when it does not, as a
    /// logarithm. What changes often goes along by chance.
    fn score(&self, windows: &[(u32, u32)], session: &Session) -> f64 {
        let every = f64::from(session.every_ms.max(1));
        let inside: f64 = windows.iter().map(|w| f64::from(w.1 - w.0) + every).sum();
        let outside = (f64::from(session.ms - session.from_ms.min(session.ms)) - inside).max(every);
        let rate = (self.other as f64 + 0.5) / outside;
        let one = |(hit, w): (&bool, &(u32, u32))| {
            let chance = 1.0 - (-rate * (f64::from(w.1 - w.0) + every)).exp();
            let chance = chance.clamp(LUCK, 1.0 - LUCK);
            if *hit {
                (ALONG / chance).ln()
            } else {
                ((1.0 - ALONG) / (1.0 - chance)).ln()
            }
        };
        self.hit.iter().zip(windows).map(one).sum()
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

/// What one part of the memory says.
struct Part {
    values: Vec<Vec<(Left, Vec<Change>)>>,
    places: Vec<Vec<(f64, u64, Along)>>,
    members: Vec<HashMap<(u64, u32), Along>>,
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
            case.windows.push(window(note));
        }
    }
    let told: Vec<Vec<Told>> = (values.values())
        .map(|notes| notes.iter().filter_map(|n| Told::of(n)).collect())
        .collect();
    let cases: Vec<Case<'_>> = cases.into_values().collect();

    say("reading the game's memory");
    let saved = Saved::open(&folder.join(super::files::MEMORY))?;
    let moment = Moment::with_images(&saved, &saved.images);
    let things = Things::find(&moment, session.base);
    let word = |at: u64| Some(moment.words_at(&[at])[0]);

    let parts = session.changes / AT_ONCE + 1;
    let mut left: Vec<Vec<(Left, Vec<Change>)>> = told.iter().map(|_| Vec::new()).collect();
    let mut places: Vec<Vec<(f64, u64, Along)>> = cases.iter().map(|_| Vec::new()).collect();
    let mut members: Vec<HashMap<(u64, u32), Along>> =
        cases.iter().map(|_| HashMap::new()).collect();
    for part in 0..parts {
        say(&format!(
            "reading the changes, part {} of {parts}",
            part + 1
        ));
        let mut changes: Vec<Change> = Vec::new();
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
        let some = in_parallel(cuts.len() - 1, |i| {
            one_part(
                &changes[cuts[i]..cuts[i + 1]],
                &moment,
                &things,
                &told,
                &cases,
                session,
            )
        });
        for one in some {
            for (to, from) in left.iter_mut().zip(one.values) {
                to.extend(from);
            }
            for (to, from) in places.iter_mut().zip(one.places) {
                to.extend(from);
            }
            for (to, from) in members.iter_mut().zip(one.members) {
                for (key, along) in from {
                    match to.entry(key) {
                        std::collections::hash_map::Entry::Vacant(v) => {
                            v.insert(along);
                        }
                        std::collections::hash_map::Entry::Occupied(mut o) => {
                            let all = o.get_mut();
                            for (a, b) in all.hit.iter_mut().zip(along.hit) {
                                *a |= b;
                            }
                            all.other += along.other;
                            all.first = all.first.or(along.first);
                        }
                    }
                }
            }
        }
        for all in &mut places {
            all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
            all.truncate(MOST_ALIKE);
        }
    }

    let mut out = Learned {
        schema: LEARNED_SCHEMA.into(),
        build: session.build.clone(),
        start: session.start,
        ..Learned::default()
    };
    for ((id, notes), mut left) in values.into_iter().zip(left) {
        say(&format!("the ways to {id}"));
        let fewest = left.iter().map(|l| l.0.wrong.len()).min();
        left.retain(|l| Some(l.0.wrong.len()) == fewest);
        left.sort_by_key(|(l, _)| (l.here.divide, l.passed, l.changes, l.here.at));
        // The low half of an eight-byte number is told as a number of its own too.
        let mut value = Value {
            shown: Vec::new(),
            steps: notes.iter().filter(|n| n.by.is_some()).count(),
            places: left.len(),
            wrong: left.first().map(|l| l.0.wrong.clone()).unwrap_or_default(),
            notes: notes.len(),
            passed: left.first().map_or(0, |l| l.0.passed),
            ..Value::default()
        };
        for shown in notes.iter().filter_map(|n| n.shows.as_ref()) {
            if !value.shown.contains(shown) {
                value.shown.push(shown.clone());
            }
        }
        let known = earlier.and_then(|e| e.values.get(id));
        let was = known.filter(|_| earlier.is_some_and(|e| e.start != session.start));
        let good: HashSet<(u64, u32)> = left
            .iter()
            .map(|l| (l.0.here.at, l.0.here.divide))
            .collect();
        let held: Vec<Spot> = (was.iter().flat_map(|v| &v.spots))
            .filter(|s| {
                address(s, session.base, &word).is_some_and(|a| good.contains(&(a, s.divide)))
            })
            .cloned()
            .collect();
        value.held = !held.is_empty();
        value.spots = if value.held {
            held
        } else if value.shown.len() + value.steps >= 2 {
            let trace = Trace {
                shown: value.shown.clone(),
                places: left.iter().take(FEW).map(|l| l.0.here).collect(),
            };
            trace.spots(&moment, session.base, sizes)
        } else {
            Vec::new()
        };
        value.look_at = look_at(&left, &notes, session);
        out.values.insert(id.to_owned(), value);
    }
    for ((case, places), members) in cases.iter().zip(places).zip(members) {
        say(&format!(
            "the ways to what went along with \"{}\"",
            case.what
        ));
        out.happened.push(happened(
            case,
            places,
            members,
            (&moment, &things),
            session,
            sizes,
        ));
    }
    Ok(out)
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
    told: &[Vec<Told>],
    cases: &[Case<'_>],
    session: &Session,
) -> Part {
    let mut out = Part {
        values: told.iter().map(|_| Vec::new()).collect(),
        places: cases.iter().map(|_| Vec::new()).collect(),
        members: cases.iter().map(|_| HashMap::new()).collect(),
    };
    let eights: Vec<&[Change]> = changes.chunk_by(|a, b| a.at / 8 == b.at / 8).collect();
    // Without notes on values nobody asks for the end.
    let ends = match told.is_empty() {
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
        for (n, told) in told.iter().enumerate() {
            let pair = Pair {
                low: Track {
                    changes: low,
                    end: end as u32,
                },
                high: Track {
                    changes: high,
                    end: (end >> 32) as u32,
                },
            };
            for (value, divide) in FORMS {
                for odd in [false, true] {
                    let own = if odd { high } else { low };
                    let eight_bytes = value.size() == 8;
                    if (eight_bytes && odd) || (!eight_bytes && own.is_empty()) {
                        continue;
                    }
                    if let Some((wrong, passed)) = check(told, &pair, value, divide, odd) {
                        let here = Here {
                            at: at + u64::from(odd) * 4,
                            value,
                            divide,
                            moved: true,
                        };
                        let own = if eight_bytes { eight } else { own };
                        let left = Left {
                            here,
                            wrong,
                            passed,
                            changes: own.len(),
                        };
                        let keep = out.values[n].len() < FOLLOWED;
                        let history = if keep { own.to_vec() } else { Vec::new() };
                        out.values[n].push((left, history));
                    }
                }
            }
        }
        for own in [low, high].into_iter().filter(|o| !o.is_empty()) {
            for (n, case) in cases.iter().enumerate() {
                let mut along = Along::new(case.windows.len());
                own.iter().for_each(|c| along.add(c, &case.windows));
                if let Some((start, table)) = things.of(own[0].at) {
                    let key = (table, (own[0].at - start) as u32);
                    let all = out.members[n]
                        .entry(key)
                        .or_insert_with(|| Along::new(case.windows.len()));
                    all.hit
                        .iter_mut()
                        .zip(&along.hit)
                        .for_each(|(a, b)| *a |= b);
                    all.other += along.other;
                    all.first = all.first.or(along.first);
                }
                let Some((_, old, new)) = along.first else {
                    continue;
                };
                let mut score = along.score(&case.windows, session);
                if !sort_of(old, new).1 {
                    score -= 3.0;
                }
                out.places[n].push((score, own[0].at, along));
            }
        }
    }
    for all in &mut out.places {
        all.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    }
    out
}

/// The notes that a place does not fit, and how many it only went past. None when they are too
/// many.
fn check(
    told: &[Told],
    pair: &Pair<'_>,
    value: ValueType,
    divide: u32,
    odd: bool,
) -> Option<(Vec<u32>, usize)> {
    let (mut wrong, mut passed) = (Vec::new(), 0);
    for one in told {
        match one.fits(pair, value, divide, odd) {
            Fit::Exact => {}
            Fit::Passed => passed += 1,
            Fit::No => wrong.push(one.t_ms),
        }
        if wrong.len() > told.len() / WRONG {
            return None;
        }
    }
    // To go past a number is easy, so some have to be met.
    let met = told.len() - wrong.len() - passed;
    (met >= ENOUGH || met * 2 >= told.len()).then_some((wrong, passed))
}

/// The times at which the places that are left differ the most, so that one more number tells
/// the most of them apart.
fn look_at(left: &[(Left, Vec<Change>)], notes: &[&Note], session: &Session) -> Vec<u32> {
    const TIMES: u32 = 400;
    const ASKED: usize = 3;
    let from = session.from_ms;
    let times = (0..TIMES).map(|i| from + (session.ms - from.min(session.ms)) / TIMES * i);
    let left: Vec<&(Left, Vec<Change>)> = left.iter().filter(|l| !l.1.is_empty()).collect();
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
    mut places: Vec<(f64, u64, Along)>,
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
    let mut found: Vec<Member> = members
        .into_iter()
        .filter_map(|((table, offset), along)| {
            let (at, old, new) = along.first?;
            let mut score = along.score(&case.windows, session);
            if !sort_of(old, new).1 {
                score -= 3.0;
            }
            Some(Member {
                table: table - session.base,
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
        (b.score.total_cmp(&a.score)).then((a.table, a.offset).cmp(&(b.table, b.offset)))
    });
    found.truncate(TOLD);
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
