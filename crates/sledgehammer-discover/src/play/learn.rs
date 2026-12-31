//! Works out which values went along with what happened.
//!
//! Two sorts of notes help in two ways. When the screen showed a number, the place had that
//! number at that time, so each further number leaves fewer places. When something happened, such
//! as a villager who got angry, the place changed then and hardly ever at another time. That is
//! weaker, so it only gives a ranking.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path as File;
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use super::events::{Case, Events, Things};
use super::fit::{window, Asked, Eight, Form, Line, Score, Sort};
use super::lists::{lists, List};
use super::log::{self, Change, Saved, CHUNK};
use super::together::{Rare, Sieve, REACH};
use super::values::{anchors, count, Best, Fitting, Hunt};
use super::{Note, Session};
use crate::library::numbers::{Numbers, Spot};
use crate::library::traces::{Sizes, Trace};
use crate::living::memory::{in_parallel, Moment};
use crate::living::names::ValueType;
use crate::living::trace::Path;

/// Schema of [`Learned`].
pub const LEARNED_SCHEMA: &str = "sledgehammer.learned/1";

/// Changes that are in memory at once.
const AT_ONCE: u64 = 20_000_000;
/// Places whose history is looked at to ask for more.
const FOLLOWED: usize = 2000;
/// Chunks that tell how common each number is.
const COUNTED: usize = 2000;
/// Ways that do this much worse than the best one still count as fitting.
const NEAR: f64 = 0.5;
/// How sure a number can be that never changed, when the others of its screen are not beside it.
const ALONE: f64 = 0.4;
/// Ways that are looked over for lists.
const LISTED: usize = 3;
/// As many places can be copies of one value.
const COPIES: usize = 20;
/// How much of what speaks for all places has to speak for a few of them, for a number that was
/// the same all the time.
const SURE: f64 = 0.5;
/// How well a number has to fit its place, before nothing else is tried for it.
const HALF: f64 = 0.5;
/// Places that ways are looked for.
const FEW: usize = 40;

/// When a found value changed: between which times, and whether it went up.
type Steps = Vec<(u32, u32, bool)>;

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
    /// How much of everything that speaks for any place speaks for these, from 0 to 1.
    #[serde(default)]
    pub sure: f64,
    /// Ways to them, the best first.
    pub spots: Vec<Spot>,
    /// Lists that it is one entry of, such as everything that the player has.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<List>,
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
    /// The found value whose jumps say exactly when it happened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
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
    let mut cases: BTreeMap<&str, Vec<(u32, u32)>> = BTreeMap::new();
    for note in notes {
        if let Some(id) = &note.id {
            values.entry(id).or_default().push(note);
        }
        if let Some(what) = &note.what {
            cases.entry(what).or_default().push(window(note));
        }
    }
    let mut cases: Vec<Case> = (cases.into_iter())
        .map(|(what, own)| Case::new(what, own, session.ms))
        .collect();
    let mut asked = Asked::all(values.iter().map(|(id, notes)| (*id, notes.as_slice())));

    say("reading the game's memory");
    let saved = Saved::open(&folder.join(super::files::MEMORY))?;
    let moment = Moment::with_images(&saved, &saved.images);
    let program = session.base..moment.end_of(session.base).unwrap_or(session.base);
    let things = Things::find(&moment, session.base);
    let word = |at: u64| Some(moment.words_at(&[at])[0]);

    let parts = session.changes / AT_ONCE + 1;
    let read = |changes: &mut Vec<Change>, wanted: &dyn Fn(u64) -> bool| {
        changes.clear();
        log::read(&folder.join(super::files::CHANGES), |c| {
            if wanted(c.chunk) {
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
        Ok::<(), String>(())
    };
    let read_part = |changes: &mut Vec<Change>, part: u64| {
        say(&format!(
            "reading the changes, part {} of {parts}",
            part + 1
        ));
        // Some more than its share, as growing takes twice the memory for a moment.
        changes.clear();
        changes.reserve((session.changes / parts * 5 / 4) as usize);
        read(changes, &|chunk| chunk / CHUNK as u64 % parts == part)
    };
    let live = |at: u64| {
        let live = (0..16).filter(|p| moment.is_live(at + p * log::PAGE as u64));
        live.fold(0, |bits, p| bits | 1 << p)
    };
    let look_for = |asked: &[Asked], changes: &mut Vec<Change>| {
        let sieve = Sieve::new(asked);
        let mut rare = Rare::new(asked.len());
        let found: Vec<Mutex<Best>> = asked.iter().map(|_| Mutex::default()).collect();
        for part in (0..parts).filter(|_| !asked.is_empty()) {
            // The only part is still there.
            if parts > 1 || changes.is_empty() {
                read_part(changes, part)?;
            }
            // Keep only references while distributing work. Each worker
            // expands at most its current sparse chunk for the dense scans.
            let chunks: Vec<_> = saved
                .compact_chunks()
                .filter(|c| c.0 / CHUNK as u64 % parts == part)
                .map(|(at, pages, bytes)| (at, pages & live(at), bytes, own(changes, at)))
                .collect();
            // Some chunks tell how common each number is.
            if part == 0 {
                let far = chunks.len().div_ceil(COUNTED).max(1);
                let counts = in_parallel(chunks.len().div_ceil(far), |i| {
                    let (at, mask, pages, own) = chunks[i * far];
                    count((at, mask, &pages.contiguous(), own), asked, &sieve)
                });
                counts.iter().for_each(|c| rare.join(c));
            }
            let hunt = Hunt {
                asked,
                sieve: &sieve,
                rare: &rare,
                program: &program,
            };
            in_parallel(chunks.len(), |i| {
                let (at, mask, pages, own) = chunks[i];
                hunt.search((at, mask, &pages.contiguous(), own), &found);
            });
        }
        let found = found.into_iter().map(|v| {
            let mut best = v.into_inner().unwrap_or_else(PoisonError::into_inner);
            best.trim();
            best
        });
        Ok::<_, String>((found.collect::<Vec<Best>>(), rare))
    };
    let mut changes: Vec<Change> = Vec::new();
    let (mut found, mut rare) = look_for(&asked, &mut changes)?;
    // The game may keep what two numbers are together, when one of them is nowhere itself.
    let there = |(best, asked): (&Best, &Asked)| {
        let first = best.places.first();
        best.near() <= COPIES && first.is_some_and(|l| asked.trust(&l.0.score) >= HALF)
    };
    let there: Vec<bool> = found.iter().zip(&asked).map(there).collect();
    let (of, sums) = Asked::sums(&asked, &there);
    if !sums.is_empty() {
        let mut some: Vec<Asked> = of.iter().map(|i| asked[*i].clone()).collect();
        some.extend(sums.iter().cloned());
        let (more, common) = look_for(&some, &mut changes)?;
        found.extend(more.into_iter().skip(of.len()));
        rare.fits.extend(common.fits.into_iter().skip(of.len()));
        asked.extend(sums);
    }

    // Where the ways of an earlier start lead in this one. What is there is looked at also when
    // it never changed.
    let known = earlier.filter(|e| e.start != session.start);
    let leads: Vec<Vec<(Spot, u64)>> = (asked.iter())
        .map(|asked| {
            let spots = known.and_then(|e| e.values.get(&asked.id));
            let to = |s: &Spot| Some((s.clone(), address(s, session.base, &word)?));
            let to = (spots.into_iter().flat_map(|v| &v.spots)).filter_map(to);
            to.filter(|(s, a)| a.is_multiple_of(s.value.size().into()) && moment.is_live(*a))
                .collect()
        })
        .collect();
    let led = (leads.iter().flatten()).flat_map(|(_, a)| [a & !7, (a + 4) & !7]);
    let mut led: HashMap<u64, Vec<Change>> = led.map(|a| (a, Vec::new())).collect();
    // And once more where some numbers are for sure, as the others are probably beside them.
    let anchors = anchors(&found, &asked);
    let near: HashSet<u64> = (anchors.iter().flat_map(|a| [a - REACH, a + REACH]))
        .map(|a| a - a % CHUNK as u64)
        .collect();
    let there: HashSet<u64> = (led.keys().map(|a| a - a % CHUNK as u64))
        .chain(near.iter().copied())
        .collect();
    if !there.is_empty() {
        let mut some = Vec::new();
        read(&mut some, &|chunk| there.contains(&chunk))?;
        for (at, did) in &mut led {
            did.extend(
                own(&some, at - at % CHUNK as u64)
                    .iter()
                    .filter(|c| c.at & !7 == *at),
            );
        }
        let hunt = Hunt {
            asked: &asked,
            sieve: &Sieve::new(&asked),
            rare: &rare,
            program: &program,
        };
        for (at, pages, data) in saved.compact_chunks().filter(|c| near.contains(&c.0)) {
            let bytes = data.contiguous();
            let chunk = (at, pages & live(at), bytes.as_ref(), own(&some, at));
            hunt.pull(chunk, &anchors, &mut found);
        }
        found.iter_mut().for_each(Best::trim);
    }

    let mut out = Learned {
        schema: LEARNED_SCHEMA.into(),
        build: session.build.clone(),
        start: session.start,
        ..Learned::default()
    };
    let mut jumps: Vec<(String, Steps)> = Vec::new();
    let judge = |i: usize, spot: &Spot, at: u64| {
        let one = |n: usize, at: u64, divide: u32| {
            let eight = Eight::new(&led[&(at & !7)], word(at & !7)?);
            let form = Form(spot.value, divide, (at % 8) as u8);
            let mut line = Line::default();
            eight.line(form, &mut line);
            Some((n, asked[n].judge(&line, form)?))
        };
        let part = |sort: Sort| asked.iter().position(|a| a.sort == sort);
        if spot.minutes_behind {
            one(part(Sort::Hour(i))?, at, 1)?;
            return one(part(Sort::Minute(i))?, at + 4, 1);
        }
        let whole = |a: &Asked| a.sort == Sort::Whole(i) && a.divide(Form::PLAIN) == spot.divide;
        match asked.iter().position(whole) {
            Some(n) => one(n, at, 1),
            None => one(i, at, spot.divide),
        }
    };
    for (i, (one, leads)) in asked.iter().zip(leads).enumerate() {
        let own;
        let (best, notes) = match one.sort {
            Sort::Own if one.notes() == 0 => {
                own = Best::clock(&found, &asked, i);
                (&own, values[one.id.as_str()].as_slice())
            }
            Sort::Own => (&found[i], values[one.id.as_str()].as_slice()),
            Sort::Of(..) => (&found[i], &[] as &[&Note]),
            _ => continue,
        };
        say(&format!("the ways to {}", one.id));
        let good = best.places.first().is_some_and(|l| match one.notes() {
            // An hour and a minute were each looked at on their own.
            0 => true,
            _ => one.is_good(&l.0.score),
        });
        if matches!(one.sort, Sort::Of(..)) && !good {
            continue;
        }
        let near = best.near();
        if let Some(first) = best.places.first().filter(|_| good && near <= COPIES) {
            jumps.push((one.id.clone(), steps(first)));
        }
        let first = best.places.first();
        // Many numbers that never changed are together somewhere by chance.
        let alone = anchors.is_empty() && first.is_some_and(|l| l.1.is_empty());
        let sure = best.sure(near) * if alone { ALONE } else { 1.0 };
        let mut value = Value {
            shown: Vec::new(),
            steps: notes.iter().filter(|n| n.by.is_some()).count(),
            places: near,
            wrong: first.map(|l| l.0.score.wrong.clone()).unwrap_or_default(),
            notes: notes.len().max(one.notes()),
            passed: first.map_or(0, |l| l.0.score.passed.len()),
            sure: (sure * 100.0).round() / 100.0,
            ..Value::default()
        };
        for shown in notes
            .iter()
            .filter_map(|n| n.shows.clone())
            .chain(one.shown(notes))
        {
            if !value.shown.contains(&shown) {
                value.shown.push(shown);
            }
        }
        let tried: HashSet<u64> = leads.iter().map(|l| l.1).collect();
        let still: Vec<(Spot, usize, Score)> = (leads.into_iter())
            .filter_map(|(spot, at)| {
                let (n, score) = judge(i, &spot, at)?;
                asked[n].is_good(&score).then_some((spot, n, score))
            })
            .collect();
        let least = (still.iter().map(|s| s.2.against)).fold(f64::MAX, f64::min);
        let still: Vec<(Spot, usize, Score)> = (still.into_iter())
            .filter(|s| s.2.against <= least + NEAR)
            .collect();
        let proves = |(s, n, score): &(Spot, usize, Score)| {
            asked[*n].proves(tried.len(), score, if *n == i { s.divide } else { 1 })
        };
        value.held = still.iter().any(proves);
        value.fits_again = !still.is_empty() && !value.held;
        if let Some((_, _, score)) = still.first() {
            value.passed = score.passed.len();
            value.wrong.clone_from(&score.wrong);
            value.places = value.places.max(1);
        }
        let known = value.shown.len() + value.steps >= 2 || (value.sure >= SURE && near <= FEW);
        value.spots = if !still.is_empty() {
            still.into_iter().map(|s| s.0).collect()
        } else if known {
            ways(&best.places, &value.shown, &moment, session.base, sizes)
        } else {
            Vec::new()
        };
        for spot in value.spots.iter().take(LISTED) {
            for list in lists(spot, session.base, &moment) {
                let same = |l: &List| l.entries == list.entries;
                if !value.lists.iter().any(same) {
                    value.lists.push(list);
                }
            }
        }
        value.look_at = look_at(&best.places[..near.min(FOLLOWED)], session);
        out.values.insert(one.id.clone(), value);
    }
    // Each jump of a value that was found is something that happened too, and says when.
    let jumps: Vec<Case> = (jumps.into_iter())
        .flat_map(|(id, steps)| Case::of_value(&id, &steps, session.ms))
        .collect();
    cases.iter_mut().for_each(|c| c.sharpen(&jumps, session));
    cases.extend(jumps);
    if cases.is_empty() {
        return Ok(out);
    }
    say("what changed when something happened");
    let events = Events::new(cases.len());
    for part in 0..parts {
        // The only part is still there.
        if parts > 1 || changes.is_empty() {
            read_part(&mut changes, part)?;
        }
        events.take(&changes, &things, &cases, session);
    }
    let known = |what: &str| known.and_then(|e| e.happened.iter().find(|h| h.what == what));
    out.happened = events.tell(&cases, &known, (&moment, &things), session, sizes);
    Ok(out)
}

/// The changes of a chunk.
fn own(changes: &[Change], at: u64) -> &[Change] {
    let from = changes.partition_point(|c| c.at < at);
    let to = changes.partition_point(|c| c.at < at + CHUNK as u64);
    &changes[from..to]
}

/// When a value jumped, and whether it went up.
fn steps((left, changes): &Fitting) -> Steps {
    let mut line = Line::default();
    Eight::new(changes, left.end).line(left.form, &mut line);
    let jumps = line.steps().filter(|s| jumped(left.form.0, s.2, s.3));
    jumps.map(|s| (s.0, s.1, s.3 > s.2)).collect()
}

/// The shortest way to each place, the best place first. Then the next ways to them.
fn ways(
    left: &[Fitting],
    shown: &[String],
    moment: &Moment<'_>,
    base: u64,
    sizes: &Sizes,
) -> Vec<Spot> {
    let word = |at: u64| Some(moment.words_at(&[at])[0]);
    let trace = Trace {
        shown: shown.to_vec(),
        places: left.iter().take(FEW).map(|l| l.0.here).collect(),
    };
    let best: HashMap<(u64, u32), (usize, bool)> = (left.iter().take(FEW).enumerate())
        .map(|(i, l)| ((l.0.here.at, l.0.here.divide), (i, l.0.minute)))
        .collect();
    let mut ways = [0; FEW + 1];
    let mut spots: Vec<((usize, usize), Spot)> = (trace.spots(moment, base, sizes).into_iter())
        .map(|mut spot| {
            let at = address(&spot, base, &word);
            let place = at.and_then(|a| best.get(&(a, spot.divide)));
            let (place, minute) = place.copied().unwrap_or((FEW, false));
            ways[place] += 1;
            spot.minutes_behind = minute;
            ((ways[place], place), spot)
        })
        .collect();
    spots.sort_by_key(|s| s.0);
    spots.into_iter().map(|s| s.1).collect()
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

/// The times at which the places that are left differ the most, so that one more number tells
/// the most of them apart.
fn look_at(left: &[Fitting], session: &Session) -> Vec<u32> {
    const TIMES: u32 = 400;
    const ASKED: usize = 3;
    let from = session.from_ms;
    let times = (0..TIMES).map(|i| from + (session.ms - from.min(session.ms)) / TIMES * i);
    let left: Vec<(Line, u32)> = (left.iter().filter(|l| !l.1.is_empty()))
        .map(|(l, changes)| {
            let mut line = Line::default();
            Eight::new(changes, l.end).line(l.form, &mut line);
            (line, l.here.divide)
        })
        .collect();
    if left.is_empty() {
        return Vec::new();
    }
    let mut best: Vec<(usize, u32)> = times
        .filter_map(|t| {
            let mut same: HashMap<i64, usize> = HashMap::new();
            for (line, divide) in &left {
                // A time in the middle of a change tells nothing for sure.
                let shown = line.at(t)? / f64::from(*divide);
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

impl Value {
    /// The same as the numbers that somebody passed by hand to `library`.
    #[must_use]
    pub fn numbers(&self) -> Numbers {
        let mut numbers = Numbers::default();
        numbers.take_in(&self.shown, self.spots.clone());
        numbers.restarted = self.held;
        numbers.uncertain = !self.wrong.is_empty()
            || self.passed > 0
            || self.fits_again
            || self.places != 1
            || !self.look_at.is_empty();
        numbers
    }
}
