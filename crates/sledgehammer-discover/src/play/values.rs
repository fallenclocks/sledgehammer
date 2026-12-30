//! Which places in memory had the numbers that the screen showed.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Mutex;

use super::fit::{Asked, Eight, Form, Line, Score, Sort, FORMS};
use super::log::Change;
use super::together::{kind, pages, seldom, Dense, Fits, Rare, Sieve, REACH};
use crate::library::traces::Here;

/// Places that are kept for a value, the best ones.
const KEPT: usize = 20_000;
/// Places that do this much worse than the best one still count as fitting.
const NEAR: f64 = 1.5;

/// The best places of a number that are looked at for what stands together.
const GOOD: usize = 2000;
/// How many numbers have to be sure of one part of the memory, before the others are looked for
/// there. Two that are half sure are one.
const TOGETHER: f64 = 1.2;
/// How much more they have to say than those of any other part.
const TWICE: f64 = 2.0;
/// So many parts of the memory that are about as good leave it open where the numbers are.
const RIVALS: usize = 4;
/// Bytes within which it says nothing which of two places is closer to them.
const NEXT: u64 = 32;
/// What speaks for a place in the program's own data, as a logarithm. That is a small part of the
/// memory, and many games keep there what there is only one of.
const PROGRAM: f64 = 3.0;
/// What speaks for a place because other numbers of the screen are around it, as a logarithm.
const PULL: f64 = 8.0;
/// So many numbers in a row that go up or down evenly are a table.
const EVEN: usize = 5;
/// How much two steps of a table can differ, as a share of both.
const CURVE: f64 = 0.1;
/// Numbers from one entry of a list to the next, at most.
const STRIDE: usize = 16;

/// A place that a value can be at.
#[derive(Clone)]
pub(super) struct Left {
    pub(super) here: Here,
    pub(super) form: Form,
    /// How well it fits.
    pub(super) score: Score,
    /// How often it changed.
    pub(super) changes: usize,
    /// It is the hour of a clock, and the minute stands behind it.
    pub(super) minute: bool,
    /// The eight bytes there at the end.
    pub(super) end: u64,
}

/// A place that fits a value, with what it did.
pub(super) type Fitting = (Left, Vec<Change>);

/// The best places for one value, and how much speaks for all of them together.
#[derive(Default)]
pub(super) struct Best {
    pub(super) places: Vec<Fitting>,
    /// The sum of what speaks for each, no logarithm.
    all: f64,
}

/// Part of the memory: where it begins, which pages are looked at, what it is at the end, and
/// what it was before.
pub(super) type Chunk<'c> = (u64, u16, &'c [u8], &'c [Change]);

fn better(a: &Left, b: &Left) -> std::cmp::Ordering {
    let rest = |l: &Left| (l.here.divide, l.changes, l.here.at);
    (b.score.total().total_cmp(&a.score.total())).then(rest(a).cmp(&rest(b)))
}

/// How likely a place is beside others.
fn weight(left: &Left) -> f64 {
    left.score.total().min(500.0).exp()
}

impl Best {
    fn take(&mut self, more: impl Iterator<Item = Fitting>) {
        for one in more {
            self.all += weight(&one.0);
            self.places.push(one);
        }
        // Leaves only the best, so that there are never very many in memory.
        if self.places.len() >= 2 * KEPT {
            self.trim();
        }
    }

    /// Puts in what is known better now.
    fn replace(&mut self, one: Fitting) {
        let at = one.0.here.at;
        if let Some(i) = self.places.iter().position(|l| l.0.here.at == at) {
            self.all -= weight(&self.places.swap_remove(i).0);
        }
        self.all += weight(&one.0);
        self.places.push(one);
    }

    pub(super) fn trim(&mut self) {
        self.places.sort_by(|a, b| better(&a.0, &b.0));
        self.places.truncate(KEPT);
    }

    /// How many do nearly as well as the first.
    pub(super) fn near(&self) -> usize {
        let most = self.places.first().map_or(0.0, |l| l.0.score.total());
        let near = |l: &Fitting| l.0.score.total() >= most - NEAR;
        self.places.partition_point(near)
    }

    /// How sure it is that one of the first `near` is right, if any is: from 0 to 1.
    pub(super) fn sure(&self, near: usize) -> f64 {
        let near = self.places.iter().take(near);
        let near: f64 = near.map(|l| weight(&l.0)).sum();
        if near > 0.0 {
            near / self.all.max(near)
        } else {
            0.0
        }
    }

    /// The places of the hour that have the minute behind them, and all other ways to keep a
    /// clock.
    pub(super) fn clock(all: &[Self], asked: &[Asked], of: usize) -> Self {
        let mut out = Self::default();
        for (own, asked) in all.iter().zip(asked) {
            match asked.sort {
                Sort::Whole(i) if i == of => {
                    out.all += own.all;
                    out.places.extend(own.places.iter().cloned());
                }
                Sort::Hour(i) if i == of => {
                    let hours = own.places.iter().filter(|l| l.0.minute).cloned();
                    out.take(hours);
                }
                _ => {}
            }
        }
        out.trim();
        out
    }
}

/// Whether a number is part of a list that goes up or down evenly, such as 1, 2, 3 or a curve.
/// Those have all numbers of a screen beside each other.
fn is_table(bytes: &[u8], place: usize, form: Form) -> bool {
    let size = form.size() as usize;
    let number = |place: Option<usize>| -> Option<f64> {
        let place = place?;
        let mut eight = [0; 8];
        eight[..size].copy_from_slice(bytes.get(place..place + size)?);
        Some(Form(form.0, 1, 0).of(u64::from_le_bytes(eight)))
    };
    let even = |a: f64, b: f64, c: f64| {
        let (one, two) = (b - a, c - b);
        one * two > 0.0 && (two - one).abs() <= CURVE * (one + two).abs()
    };
    let Some(own) = number(Some(place)) else {
        return false;
    };
    (1..=STRIDE).any(|n| {
        let far = n * size;
        // From here to each side, as long as it goes on evenly.
        let run = |to: &dyn Fn(usize) -> Option<usize>| {
            let mut last = [None, Some(own)];
            let mut len = 0;
            while let Some(next) = number(to(len + 1)).filter(|_| len + 1 < EVEN) {
                if last[0].is_some_and(|a| !even(a, last[1].unwrap_or(own), next)) || next == own {
                    break;
                }
                last = [last[1], Some(next)];
                len += 1;
            }
            len
        };
        let before = |k: usize| place.checked_sub(k * far);
        let after = |k: usize| Some(place + k * far);
        let (Some(a), Some(b)) = (number(before(1)), number(after(1))) else {
            return run(&before).max(run(&after)) + 1 >= EVEN;
        };
        if even(a, own, b) {
            return run(&before) + run(&after) + 1 >= EVEN;
        }
        // It can begin or end right here.
        run(&before).max(run(&after)) + 1 >= EVEN
    })
}

/// The places of a chunk that fit each number, by address, with what they did. Counts how many
/// there are.
fn fits<'c>(
    (at, bits, bytes, changes): Chunk<'c>,
    asked: &[Asked],
    sieve: &Sieve,
    count: &mut Rare,
) -> Vec<Vec<(Left, &'c [Change])>> {
    let mut out: Vec<Vec<(Left, &[Change])>> = asked.iter().map(|_| Vec::new()).collect();
    let mut rest = changes;
    let mut line = Line::default();
    for page in pages(bits) {
        for (i, eight) in bytes[page.clone()].as_chunks::<8>().0.iter().enumerate() {
            let at = at + (page.start + i * 8) as u64;
            let end = u64::from_le_bytes(*eight);
            while rest.first().is_some_and(|c| c.at < at) {
                rest = &rest[1..];
            }
            let mine = match rest.first() {
                Some(c) if c.at < at + 8 => rest.partition_point(|c| c.at < at + 8),
                _ => 0,
            };
            let (mine, more) = rest.split_at(mine);
            rest = more;
            if mine.is_empty() && end == 0 {
                continue;
            }
            let eight = Eight::new(mine, end);
            for form in FORMS {
                let may = match mine.is_empty() {
                    true => sieve.may(end, form),
                    false => u64::MAX,
                };
                if may == 0 {
                    continue;
                }
                eight.line(form, &mut line);
                let still = line.is_still();
                let mut table = None;
                if still && line.end() == 0.0 {
                    continue;
                }
                for (n, asked) in asked.iter().enumerate() {
                    if may >> (n % 64) & 1 == 0
                        || (still && asked.steady.is_none())
                        || !asked.takes(form)
                        || !asked.can(&line, form)
                    {
                        continue;
                    }
                    let Some(mut score) = asked.judge(&line, form) else {
                        continue;
                    };
                    let place = page.start + i * 8 + usize::from(form.2);
                    if *table.get_or_insert_with(|| is_table(bytes, place, form)) {
                        break;
                    }
                    score.with = -seldom(kind(form));
                    let here = Here {
                        at: at + u64::from(form.2),
                        value: form.0,
                        divide: asked.divide(form),
                        moved: true,
                    };
                    let left = Left {
                        here,
                        form,
                        score,
                        changes: line.changes(),
                        minute: false,
                        end,
                    };
                    let own = eight.own(form);
                    // The same number in another form is no second place.
                    match out[n].last_mut() {
                        Some(last) if last.0.here.at == here.at => {
                            if better(&left, &last.0).is_lt() {
                                *last = (left, own);
                            }
                        }
                        _ => out[n].push((left, own)),
                    }
                }
            }
        }
        count.bytes += page.len() as u64;
    }
    for (count, fits) in count.fits.iter_mut().zip(&out) {
        for (left, _) in fits {
            count[kind(left.form)] += 1;
        }
    }
    out
}

/// Counts how common each number is.
pub(super) fn count(chunk: Chunk<'_>, asked: &[Asked], sieve: &Sieve) -> Rare {
    let mut rare = Rare::new(asked.len());
    rare.add(&Dense::new(chunk.0, chunk.2));
    fits(chunk, asked, sieve, &mut rare);
    rare
}

/// Places of numbers that stand together, when much speaks for that they are the right ones. The
/// other numbers of the screen are probably there too. Empty when nothing is sure.
///
/// No place alone has to be sure for that. When three numbers have a few good places each, only
/// one part of the memory has a good place for all of them.
pub(super) fn anchors(found: &[Best], asked: &[Asked]) -> Vec<u64> {
    // For each part of the memory which numbers have a good place there, how much they say for
    // it, and the best place.
    let mut parts: BTreeMap<u64, Vec<(usize, f64, u64)>> = BTreeMap::new();
    for (n, (best, own)) in found.iter().zip(asked).enumerate() {
        // Two numbers that are always the same say the same.
        if asked[..n].iter().any(|a| a.is_same(own)) || best.all <= 0.0 {
            continue;
        }
        let mut says: BTreeMap<u64, (f64, u64)> = BTreeMap::new();
        let good = best.places.iter().take(GOOD);
        for (left, _) in good.filter(|l| own.is_good(&l.0.score)) {
            let part = (says.entry(left.here.at / REACH)).or_insert((0.0, left.here.at));
            part.0 += own.trust(&left.score) * weight(left) / best.all;
        }
        for (part, (says, at)) in says {
            parts.entry(part).or_default().push((n, says, at));
        }
    }
    let mut out = Vec::new();
    let mut left: Vec<usize> = (0..found.len()).collect();
    loop {
        let both = |part: u64, of: &[usize]| {
            let two = [part, part + 1].into_iter().filter_map(|p| parts.get(&p));
            let own = two.flatten().filter(|s| of.contains(&s.0)).copied();
            own.collect::<Vec<_>>()
        };
        let sum = |own: &[(usize, f64, u64)]| own.iter().map(|s| s.1).sum::<f64>();
        let all = parts.keys().map(|p| (sum(&both(*p, &left)), *p));
        let Some((says, part)) = all.max_by(|a, b| a.0.total_cmp(&b.0)) else {
            break;
        };
        let group = both(part, &left);
        let mut at: Vec<u64> = group.iter().map(|s| s.2).collect();
        at.sort_unstable();
        at.dedup();
        if says < TOGETHER || at.len() < 2 {
            break;
        }
        let of: Vec<usize> = group.iter().map(|s| s.0).collect();
        // Other parts that are about as good can be the right one too, as many games keep a copy
        // for the screen. When there are many, none of them says anything.
        let others = parts.keys().filter(|p| p.abs_diff(part) > 1);
        let others = others.map(|p| both(*p, &of));
        let others: Vec<_> = others.filter(|o| TWICE * sum(o) > says).collect();
        if others.len() < RIVALS {
            at.extend(others.iter().flatten().map(|s| s.2));
            out.extend(at);
        }
        left.retain(|n| !of.contains(n));
    }
    out
}

/// What is looked for, and what there is to know about it before.
#[derive(Clone, Copy)]
pub(super) struct Hunt<'h> {
    pub(super) asked: &'h [Asked],
    pub(super) sieve: &'h Sieve,
    pub(super) rare: &'h Rare,
    /// Where the program and its own data are.
    pub(super) program: &'h Range<u64>,
}

impl Hunt<'_> {
    /// Looks again at the chunks where some numbers are, as the others are probably beside them.
    pub(super) fn pull(&self, chunk: Chunk<'_>, anchors: &[u64], found: &mut [Best]) {
        let all = fits(
            chunk,
            self.asked,
            self.sieve,
            &mut Rare::new(self.asked.len()),
        );
        let light = light(&all, self.asked);
        let dense = Dense::new(chunk.0, chunk.2);
        for (n, fits) in all.into_iter().enumerate() {
            for (mut left, own) in fits {
                let others = anchors.iter().filter(|a| **a != left.here.at);
                let far = others.map(|a| a.abs_diff(left.here.at)).min();
                if let Some(far) = far.filter(|far| *far <= REACH) {
                    let trust = self.asked[n].trust(&left.score);
                    self.say(&mut left, n, &light, &dense);
                    let (at, own_kind) = (left.here.at, kind(left.form));
                    let close = self.rare.close(n, own_kind, &dense, at, far.max(NEXT));
                    left.score.with += trust * (PULL + close);
                    found[n].replace((left, own.to_vec()));
                }
            }
        }
    }

    /// Puts the places of a chunk that fit into `found`.
    pub(super) fn search(&self, chunk: Chunk<'_>, found: &[Mutex<Best>]) {
        let mut all = fits(
            chunk,
            self.asked,
            self.sieve,
            &mut Rare::new(self.asked.len()),
        );
        if all.iter().all(Vec::is_empty) {
            return;
        }
        let light = light(&all, self.asked);
        let dense = Dense::new(chunk.0, chunk.2);
        for (n, fits) in all.iter_mut().enumerate().filter(|(_, f)| !f.is_empty()) {
            for (left, _) in fits.iter_mut() {
                self.say(left, n, &light, &dense);
            }
            let mut found = (found[n].lock()).unwrap_or_else(std::sync::PoisonError::into_inner);
            found.take(fits.iter().map(|(l, c)| (l.clone(), c.to_vec())));
        }
    }

    /// Adds what the numbers beside a place say, and where it is.
    fn say(&self, left: &mut Left, n: usize, light: &[Fits], dense: &Dense) {
        let asked = self.asked;
        let with = |other: usize| asked[n].is_beside(n, &asked[other], other);
        let own = kind(left.form);
        let trust = asked[n].trust(&left.score);
        if trust > 0.0 {
            left.score.with += trust * self.rare.beside(left.here.at, own, light, dense, &with);
        }
        if self.program.contains(&left.here.at) {
            left.score.with += PROGRAM;
        }
        let behind = asked.iter().position(|a| match (a.sort, asked[n].sort) {
            (Sort::Minute(a), Sort::Hour(b)) => a == b,
            _ => false,
        });
        left.minute = behind.is_some_and(|minute| {
            let at = left.here.at + 4;
            own == kind(Form::PLAIN)
                && light[minute][own]
                    .binary_search_by_key(&at, |f| f.0)
                    .is_ok()
        });
    }
}

fn light(all: &[Vec<(Left, &[Change])>], asked: &[Asked]) -> Vec<Fits> {
    let light = all.iter().zip(asked).map(|(fits, asked)| {
        let mut light = Fits::default();
        for (left, _) in fits {
            let own = &mut light[kind(left.form)];
            let score = &left.score;
            own.push((left.here.at, score.against, asked.trust(score)));
        }
        light
    });
    light.collect()
}
