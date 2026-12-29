//! Finds single places by what they do, and how the program gets there.
//!
//! The map of a world tells what the game keeps many of. The one thing that a mod needs most,
//! the player, can be one of many there, and its table can be too rare to stand out. So this
//! goes the other way round: it looks at all of the game's memory for a place that does what
//! somebody sees on the screen. A number is there whenever the screen shows it. A position
//! moves when the player walks and rests when the player stands. What is left is followed back,
//! over the pointers that lead there, to a global of the program.
//!
//! The ways are leads. A pointer into the room in front of a place need not belong to it. One
//! that holds by chance does not survive another start of the game, so test them there.

use std::cell::Cell;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::memory::{in_parallel, Moment, Place};

/// Bytes in front of a place in which the start of its object is looked for.
const LARGEST: u64 = 0x2000;
/// Starts that are tried for each place, the nearest first.
const STARTS: usize = 6;
/// Places that are gone on from in each step back.
const WIDEST: usize = 6000;
/// Ways that are told for each place.
const TOLD: usize = 8;

/// How to get to a place from a global that holds an address.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Path {
    /// The global, from the start of the program.
    pub global: u64,
    /// What to add before each further address is read.
    pub steps: Vec<u32>,
    /// Bytes from the last address to the place.
    pub offset: u32,
}

impl Path {
    /// The address of the object that has the place.
    #[must_use]
    pub fn object(&self, base: u64, word: &dyn Fn(u64) -> Option<u64>) -> Option<u64> {
        let mut at = word(base.checked_add(self.global)?)?;
        for &step in &self.steps {
            at = word(at.checked_add(step.into())?)?;
        }
        (at != 0).then_some(at)
    }

    /// The address of the place.
    #[must_use]
    pub fn place(&self, base: u64, word: &dyn Fn(u64) -> Option<u64>) -> Option<u64> {
        self.object(base, word)?.checked_add(self.offset.into())
    }

    /// Whether it leaves an object on its way over the end, which only leads there by chance.
    /// `sizes` has the bytes of an object by its table, from the start of the program.
    #[must_use]
    pub fn leaves(
        &self,
        base: u64,
        word: &dyn Fn(u64) -> Option<u64>,
        sizes: &HashMap<u64, u32>,
    ) -> bool {
        let mut at = base.checked_add(self.global).and_then(word);
        for &step in self.steps.iter().chain([&self.offset]) {
            let Some(object) = at.filter(|&at| at != 0) else {
                return false;
            };
            let table = word(object).and_then(|table| table.checked_sub(base));
            if table
                .and_then(|t| sizes.get(&t))
                .is_some_and(|&size| step >= size)
            {
                return true;
            }
            at = object.checked_add(step.into()).and_then(word);
        }
        false
    }
}

/// Every place in live memory for which `fits` says something, by address. It gets each 4 bytes
/// with the 4 behind them.
#[must_use]
pub fn places<T: Send>(
    moment: &Moment<'_>,
    fits: &(dyn Fn(u64, [u8; 8]) -> Vec<T> + Sync),
) -> Vec<(u64, T)> {
    let found = moment.scan(moment.live(), |start, words| {
        let mut out = Vec::new();
        for (i, &word) in words.iter().enumerate() {
            let next = words.get(i + 1).copied().unwrap_or(0);
            let at = start + i as u64 * 8;
            for (at, bytes) in [(at, word), (at + 4, word >> 32 | next << 32)] {
                let all = fits(at, bytes.to_le_bytes());
                out.extend(all.into_iter().map(|t| (at, t)));
            }
        }
        out
    });
    found.into_iter().flatten().collect()
}

/// A place that a pointer has to lead to.
struct Wanted {
    address: u64,
    /// Which of the places it is for.
    goal: usize,
    /// What follows, the nearest to the global first.
    after: Vec<u32>,
    /// Bytes that were skipped on the way so far.
    far: u64,
}

/// The ways to each of `goals`, over at most `deepest` pointers besides the global. The short
/// ones come first, and of those the ones that stay near the start of the objects.
#[must_use]
pub fn paths(moment: &Moment<'_>, base: u64, goals: &[u64], deepest: usize) -> Vec<Vec<Path>> {
    let mut out: Vec<Vec<(u64, Path)>> = goals.iter().map(|_| Vec::new()).collect();
    let end = moment.end_of(base).unwrap_or(base);
    let mut wanted: Vec<Wanted> = (goals.iter().enumerate())
        .map(|(goal, &address)| Wanted {
            address,
            goal,
            after: Vec::new(),
            far: 0,
        })
        .collect();
    // The same pointer can stand in the way of many places of one object. It leads to all.
    let mut seen: HashSet<(usize, u64)> = HashSet::new();
    for depth in 0..=deepest {
        if wanted.is_empty() {
            break;
        }
        let mut next: Vec<Wanted> = Vec::new();
        let hits = pointing(moment, &wanted);
        for (what, hits) in wanted.iter().zip(hits) {
            for (to, from) in starts(moment, what.address, hits) {
                let step = (what.address - to) as u32;
                let far = what.far + u64::from(step);
                let after: Vec<u32> = [step].iter().chain(&what.after).copied().collect();
                for at in from {
                    if (base..end).contains(&at) {
                        let (offset, steps) = after.split_last().expect("one step");
                        let path = Path {
                            global: at - base,
                            steps: steps.to_vec(),
                            offset: *offset,
                        };
                        out[what.goal].push((far, path));
                    } else if depth < deepest
                        && moment.place(at) == Place::Heap
                        && seen.insert((what.goal, at))
                    {
                        next.push(Wanted {
                            address: at,
                            goal: what.goal,
                            after: after.clone(),
                            far,
                        });
                    }
                }
            }
        }
        // Each goal gets its share, so that one that much points at does not push out others.
        let share = (WIDEST / goals.len().max(1)).max(8);
        next.sort_by_key(|w| (w.goal, w.far, w.address));
        let mut kept: HashMap<usize, usize> = HashMap::new();
        next.retain(|w| {
            let n = kept.entry(w.goal).or_default();
            *n += 1;
            *n <= share
        });
        wanted = next;
    }
    out.into_iter()
        .map(|mut paths| {
            paths.sort_by(|a, b| (a.1.steps.len(), a.0, &a.1).cmp(&(b.1.steps.len(), b.0, &b.1)));
            paths.dedup();
            paths.into_iter().take(TOLD).map(|p| p.1).collect()
        })
        .collect()
}

/// Which addresses in the room in front of `address` something points at, the nearest first,
/// each with the places of the pointers. An object with a table starts at it, so nothing in
/// front of that is looked at.
fn starts(moment: &Moment<'_>, address: u64, mut hits: Vec<(u64, u64)>) -> Vec<(u64, Vec<u64>)> {
    hits.sort_by_key(|&(to, at)| (std::cmp::Reverse(to), at));
    let mut out: Vec<(u64, Vec<u64>)> = Vec::new();
    for hits in hits.chunk_by(|a, b| a.0 == b.0) {
        let to = hits[0].0;
        // What the object has points into itself, which leads nowhere.
        let from = hits.iter().map(|h| h.1);
        let from: Vec<u64> = from.filter(|at| !(to..=address).contains(at)).collect();
        if !from.is_empty() {
            out.push((to, from));
        }
        let first = moment.words_at(&[to])[0];
        if out.len() == STARTS || moment.place(first) == Place::Fixed {
            break;
        }
    }
    out
}

/// Looks through all memory of the game once, and gives for each of `wanted` where something
/// points to and from where.
fn pointing(moment: &Moment<'_>, wanted: &[Wanted]) -> Vec<Vec<(u64, u64)>> {
    let mut order: Vec<(u64, usize)> = (wanted.iter().enumerate())
        .map(|(i, w)| (w.address, i))
        .collect();
    order.sort_unstable();
    // Most words are far from everything, which the pages tell fast.
    let pages: HashSet<u64> = order
        .iter()
        .flat_map(|o| (o.0.saturating_sub(LARGEST) >> 12)..=(o.0 >> 12))
        .collect();
    let found = moment.scan(moment.live(), |start, words| {
        let mut hits = Vec::new();
        for (i, &to) in words.iter().enumerate() {
            if !moment.is_object(to) || !pages.contains(&(to >> 12)) {
                continue;
            }
            let from = order.partition_point(|o| o.0 < to);
            let near = order[from..].iter().take_while(|o| o.0 - to < LARGEST);
            hits.extend(near.map(|o| (o.1, to, start + i as u64 * 8)));
        }
        hits
    });
    let mut out: Vec<Vec<(u64, u64)>> = wanted.iter().map(|_| Vec::new()).collect();
    for (i, to, at) in found.into_iter().flatten() {
        out[i].push((to, at));
    }
    out
}

/// Ways to walk that are looked at in each part of the world.
const WAYS_EACH: usize = 40;

/// Three decimals beside each other that moved like something that walks.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(from = "Flat", into = "Flat")]
pub struct Walker {
    /// Address of the first.
    pub address: u64,
    /// Where it was last.
    pub at: [f32; 3],
    /// How far it goes in a second. 0 when that is not known yet.
    pub speed: f32,
    /// How far, and which way. Zeros when that is not known yet.
    pub by: [f32; 3],
}

/// There can be a million of them in a file, so it goes without names.
type Flat = (u64, [f32; 3], f32, [f32; 3]);

impl From<Flat> for Walker {
    fn from((address, at, speed, by): Flat) -> Self {
        Self {
            address,
            at,
            speed,
            by,
        }
    }
}

impl From<Walker> for Flat {
    fn from(w: Walker) -> Self {
        (w.address, w.at, w.speed, w.by)
    }
}

/// What somebody lets a thing do while it is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Does {
    /// It walks straight ahead.
    Walks,
    /// It stands still.
    Stands,
}

/// Least and most that a walk goes in a second. Games count in metres or in centimetres.
const SPEEDS: std::ops::Range<f32> = 0.2..2000.0;
/// Largest number that a place in a world is made of.
const FAR: f32 = 1e7;
/// Part of its way that something may move and still count as standing.
const RESTS: f32 = 0.05;
/// Time between two looks.
const GAP: Duration = Duration::from_millis(500);
/// Looks at what walks or stands.
const LOOKS: usize = 6;
/// How much the ways of two things may differ, as a part of how far they go, when they are at
/// one spot.
const ALIKE: f32 = 0.25;

/// Looks at the game one after the other: at the running game, or at copies of it.
pub struct Eyes<'a, 's> {
    looks: &'a [Moment<'s>],
    /// Seconds between the copies. Empty for a running game.
    seconds: &'a [f32],
    at: Cell<usize>,
    last: Cell<Instant>,
}

impl<'a, 's> Eyes<'a, 's> {
    /// Looks at the game while it runs.
    #[must_use]
    pub fn running(game: &'a Moment<'s>) -> Self {
        Self::copies(std::slice::from_ref(game), &[])
    }

    /// Looks at copies, with the seconds from each to the next.
    #[must_use]
    pub fn copies(looks: &'a [Moment<'s>], seconds: &'a [f32]) -> Self {
        Self {
            looks,
            seconds,
            at: Cell::new(0),
            last: Cell::new(Instant::now()),
        }
    }

    /// The game as it is now.
    #[must_use]
    pub fn now(&self) -> &'a Moment<'s> {
        &self.looks[self.at.get()]
    }

    /// Goes on to the next look, and says how many seconds later that is.
    pub fn next(&self) -> Option<f32> {
        if self.seconds.is_empty() {
            std::thread::sleep(GAP);
            return Some(self.last.replace(Instant::now()).elapsed().as_secs_f32());
        }
        let at = self.at.get();
        let seconds = self.seconds.get(at).filter(|_| at + 1 < self.looks.len())?;
        self.at.set(at + 1);
        Some(*seconds)
    }

    /// Everything that walks now.
    fn walkers(&self) -> Vec<Walker> {
        let first = self.now();
        if self.seconds.is_empty() {
            return walkers(first, first, None);
        }
        let seconds = self.next();
        seconds.map_or_else(Vec::new, |s| walkers(first, self.now(), Some(s)))
    }

    /// Reads where these are, and keeps those that do this for a few looks. Without any, all of
    /// the memory is searched for what walks.
    #[must_use]
    pub fn watch(&self, all: Option<&[Walker]>, does: Does) -> Vec<Walker> {
        let mut left = match all {
            Some(all) => again(self.now(), all),
            None => again(self.now(), &self.walkers()),
        };
        // It may walk another way than the last time, but not turn while it is looked at.
        if all.is_some() && does == Does::Walks {
            left.iter_mut().for_each(|w| w.by = [0.0; 3]);
        }
        self.last.set(Instant::now());
        for _ in 0..LOOKS {
            let Some(seconds) = self.next() else { break };
            left = keep(self.now(), &left, does, seconds);
        }
        left
    }
}

fn three(a: u64, b: u64, odd: bool) -> [f32; 3] {
    let all = [a as u32, (a >> 32) as u32, b as u32, (b >> 32) as u32];
    let from = usize::from(odd);
    [all[from], all[from + 1], all[from + 2]].map(f32::from_bits)
}

pub(crate) fn apart(a: [f32; 3], b: [f32; 3]) -> [f32; 3] {
    [b[0] - a[0], b[1] - a[1], b[2] - a[2]]
}

pub(crate) fn length(a: [f32; 3]) -> f32 {
    a.iter().map(|x| x * x).sum::<f32>().sqrt()
}

/// How fast three decimals went from `a` to `b`, if they did as something that walks does. The
/// first of them has to move and another one too: a world has two directions to walk in, and one
/// up.
fn walked(a: [f32; 3], b: [f32; 3], seconds: f32) -> Option<[f32; 3]> {
    let good = |x: &f32| x.is_finite() && x.abs() < FAR && (*x == 0.0 || x.abs() > 1e-6);
    if !a.iter().chain(&b).all(good) {
        return None;
    }
    // A place that was empty and is filled now did not walk there.
    if [a, b].contains(&[0.0; 3]) {
        return None;
    }
    let by = apart(a, b);
    let step = length(by);
    // Directions and parts of a turn stay within one.
    let world = b.iter().any(|x| x.abs() > 1.5);
    let moved = |x: f32| x.abs() > step * 0.01;
    let seconds = seconds.max(0.001);
    (SPEEDS.contains(&(step / seconds)) && world && moved(by[0]) && (moved(by[1]) || moved(by[2])))
        .then(|| by.map(|x| x / seconds))
}

/// Every place that walks right now. `later` is the same game after so many `seconds`. Without
/// them the game runs, and `later` is the same.
#[must_use]
pub fn walkers(moment: &Moment<'_>, later: &Moment<'_>, seconds: Option<f32>) -> Vec<Walker> {
    let gap = if seconds.is_some() {
        Duration::ZERO
    } else {
        GAP
    };
    let found = moment.scan_twice(later, gap, |start, old, new, passed| {
        let seconds = seconds.unwrap_or(passed);
        let mut out: Vec<Walker> = Vec::new();
        for i in 0..old.len().saturating_sub(1) {
            if old[i] == new[i] {
                continue;
            }
            for odd in [false, true] {
                let address = start + i as u64 * 8 + u64::from(odd) * 4;
                let (a, b) = (
                    three(old[i], old[i + 1], odd),
                    three(new[i], new[i + 1], odd),
                );
                // The second and third of a place that was just found are no other place.
                let part = out.last().is_some_and(|w| address - w.address < 12);
                if let Some(by) = walked(a, b, seconds).filter(|_| !part) {
                    out.push(Walker {
                        address,
                        at: b,
                        speed: length(by),
                        by,
                    });
                }
            }
        }
        out
    });
    found.into_iter().flatten().collect()
}

/// Reads where all of them are now. Those that cannot be read are gone.
#[must_use]
pub fn again(moment: &Moment<'_>, all: &[Walker]) -> Vec<Walker> {
    let addresses: Vec<u64> = all.iter().map(|w| w.address).collect();
    let rows = moment.gather(&addresses, 12);
    let part = |i: usize, n: usize| f32::from_bits(rows.half(i, n * 4));
    (all.iter().enumerate())
        .filter(|(i, _)| rows.read[*i])
        .map(|(i, w)| Walker {
            at: [part(i, 0), part(i, 1), part(i, 2)],
            ..*w
        })
        .collect()
}

/// Reads them again after so many `seconds`, and keeps those that did what the thing does. A
/// walk goes on about as fast as before, and straight ahead.
#[must_use]
pub fn keep(moment: &Moment<'_>, all: &[Walker], does: Does, seconds: f32) -> Vec<Walker> {
    let now: HashMap<u64, Walker> = (again(moment, all).into_iter())
        .map(|w| (w.address, w))
        .collect();
    let mut out = Vec::new();
    for w in all {
        let Some(new) = now.get(&w.address) else {
            continue;
        };
        let done = match does {
            Does::Stands => {
                let rests =
                    length(apart(w.at, new.at)) <= w.speed.max(SPEEDS.start) * seconds * RESTS;
                rests.then_some((w.speed, w.by))
            }
            Does::Walks => walked(w.at, new.at, seconds)
                .map(|by| (length(by), by))
                .filter(|(s, _)| w.speed == 0.0 || (*s > w.speed * 0.4 && *s < w.speed * 2.5))
                .filter(|(s, by)| {
                    let turn: f32 = by.iter().zip(w.by).map(|(a, b)| a * b).sum();
                    w.by == [0.0; 3] || turn > 0.8 * s * length(w.by)
                }),
        };
        if let Some((speed, by)) = done {
            out.push(Walker { speed, by, ..*new });
        }
    }
    out
}

/// The places that are at one spot and go the same way, for each of the `most` spots that take up
/// the most memory: the thing itself, what it wears, and every copy of where it is. The world has
/// many things, and only the one that somebody moves does so on demand.
#[must_use]
pub fn spots(all: &[Walker], most: usize) -> Vec<Vec<Walker>> {
    // Things at one spot go equally fast, so each is only compared with those about as fast.
    // That also tells what is near: as far as it goes in two seconds.
    let pace = |w: &Walker| w.speed.max(SPEEDS.start).log2().floor() as i32;
    let near = |pace: i32| 2f32.powi(pace) * 2.0;
    let cell = |at: [f32; 3], pace: i32| at.map(|x| (x / near(pace)).floor() as i64);
    let mut cells: HashMap<(i32, [i64; 3]), Vec<usize>> = HashMap::new();
    for (i, w) in all.iter().enumerate() {
        cells
            .entry((pace(w), cell(w.at, pace(w))))
            .or_default()
            .push(i);
    }
    let around = |w: &Walker| -> Vec<usize> {
        let mut out = Vec::new();
        for pace in pace(w) - 1..=pace(w) + 1 {
            let [x, y, z] = cell(w.at, pace);
            for (a, b, c) in (0..27).map(|n| (n / 9 - 1, n / 3 % 3 - 1, n % 3 - 1)) {
                let there = cells.get(&(pace, [x + a, y + b, z + c]));
                out.extend(there.into_iter().flatten().filter(|&&i| {
                    let one = &all[i];
                    length(apart(one.at, w.at)) <= w.speed * 2.0
                        && length(apart(one.by, w.by)) <= w.speed * ALIKE
                }));
            }
        }
        out
    };
    // One thing has its place in many objects. A row of numbers that change is in few.
    let pages = |spot: &[usize]| {
        let pages: HashSet<u64> = spot.iter().map(|&i| all[i].address >> 12).collect();
        pages.len()
    };
    // One of each way in each cell stands for the others, or a crowd would be compared with
    // itself.
    let mut firsts: Vec<usize> = Vec::new();
    for cell in cells.values() {
        let mut ways: Vec<usize> = Vec::new();
        for &i in cell {
            let is_new =
                |&f: &usize| length(apart(all[f].by, all[i].by)) > all[i].speed * ALIKE / 2.0;
            if ways.len() < WAYS_EACH && ways.iter().all(is_new) {
                ways.push(i);
            }
        }
        firsts.extend(ways);
    }
    let sizes = in_parallel(firsts.len(), |n| pages(&around(&all[firsts[n]])));
    let firsts = firsts.into_iter().map(std::cmp::Reverse);
    let mut order: BinaryHeap<_> = sizes.into_iter().zip(firsts).collect();
    let mut taken: HashSet<usize> = HashSet::new();
    let mut out = Vec::new();
    while let Some((size, first)) = order.pop().filter(|_| out.len() < most) {
        let mut spot = around(&all[first.0]);
        spot.retain(|i| !taken.contains(i));
        // What a larger spot took is gone from this one, so it may not be the next any more.
        let left = pages(&spot);
        if left < size {
            if left > 0 {
                order.push((left, first));
            }
            continue;
        }
        spot.sort_unstable();
        taken.extend(&spot);
        out.push(spot.into_iter().map(|i| all[i]).collect());
    }
    out
}
