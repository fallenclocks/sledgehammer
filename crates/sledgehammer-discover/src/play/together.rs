//! What stands together on the screen stands together in memory.
//!
//! A number such as 12 is in a million places, and so is 16. But an hour of 12 with a minute of
//! 16 right behind it is a clock. The same goes for the numbers of a character sheet, a page of
//! statistics or a shop. So each place that fits one number gets a part of its proof from the
//! places beside it that fit other numbers. That needs no change at all, so one copy of the
//! memory can be enough for a page with many numbers.

use super::fit::{Asked, Form, SCALED};
use super::log::{CHUNK, PAGE};
use crate::living::names::ValueType;

/// Bytes to each side in which other numbers of the same screen are looked for.
pub(super) const REACH: u64 = 512;
/// Bytes to each side that tell how common a number is around here.
const AROUND: u64 = 2048;
/// The most that one number beside a place can speak for it.
const MOST: f64 = 12.0;
/// Ways to keep a number, as far as it is another chance to have it: in one byte, in two, in four,
/// in tenths or hundredths, and as a decimal of four or eight bytes.
pub(super) const KINDS: usize = 6;
/// What speaks against each of them, as most games take four bytes.
const SELDOM: [f64; KINDS] = [3.0, 3.0, 0.0, 0.0, 0.0, 0.5];
/// What speaks against a number beside a place that is kept in another way.
const OTHER: f64 = 2.0;
/// How many other numbers beside a place there have to be for it to count, as a logarithm.
const BESIDE: f64 = 1.0;
/// So many places by chance to each side still leave something to say, when none or a few of them
/// are there.
const ENOUGH: f64 = 0.25;
/// Places to each side that are looked at for each other number.
const CLOSEST: usize = 3;

/// The places of a chunk that fit a number, by kind and address, each with what speaks against
/// it, and with how much it is to be trusted, from 0 to 1.
pub(super) type Fits = [Vec<(u64, f64, f64)>; KINDS];

/// Bytes from one number of a kind to the next.
const SIZE: [usize; KINDS] = [1, 2, 4, 4, 4, 8];

/// How many numbers of each kind there are up to each place of a chunk, whatever they are.
///
/// Where a table has all numbers from 1 to 99, it says nothing that the numbers of a screen are
/// there too. Where there is hardly any number, each one that fits says much.
pub(super) struct Dense {
    at: u64,
    upto: [Vec<u32>; KINDS],
}

impl Dense {
    pub(super) fn new(at: u64, bytes: &[u8]) -> Self {
        fn upto<const N: usize>(bytes: &[u8], is_one: impl Fn([u8; N]) -> bool) -> Vec<u32> {
            let mut sum = 0;
            let all = bytes.as_chunks::<N>().0.iter().map(|b| {
                sum += u32::from(is_one(*b));
                sum
            });
            std::iter::once(0).chain(all).collect()
        }
        // What a game may show, so no address and no part of a text or a picture.
        let decimal = |n: f64| (0.01..1e7).contains(&n.abs());
        let whole = |b, most| {
            let n = i32::from_le_bytes(b).unsigned_abs();
            n > 0 && n < most
        };
        Self {
            at,
            upto: [
                upto(bytes, |[b]| b != 0),
                upto(bytes, |b| {
                    (1..=10_000).contains(&i16::from_le_bytes(b).unsigned_abs())
                }),
                upto(bytes, |b| whole(b, 1_000_000)),
                upto(bytes, |b| whole(b, 100_000_000)),
                upto(bytes, |b| decimal(f32::from_le_bytes(b).into())),
                upto(bytes, |b| decimal(f64::from_le_bytes(b))),
            ],
        }
    }

    /// Numbers of a kind that are no further from a place than `far`, without the place itself.
    /// There is one at least, the one that this is about.
    fn within(&self, kind: usize, at: u64, far: u64) -> u32 {
        let (size, upto) = (SIZE[kind], &self.upto[kind]);
        let place = |at: u64| (at.saturating_sub(self.at) as usize / size).min(upto.len() - 1);
        let sum = |from: usize, to: usize| upto[to.max(from)] - upto[from];
        let all = sum(place(at.saturating_sub(far)), place(at + far + size as u64));
        let own = sum(place(at), place(at + size as u64));
        (all - own.min(all)).max(1)
    }

    fn all(&self, kind: usize) -> u64 {
        u64::from(*self.upto[kind].last().unwrap_or(&0))
    }
}

pub(super) const fn kind(form: Form) -> usize {
    match form {
        Form(ValueType::U8, ..) => 0,
        Form(ValueType::I16, ..) => 1,
        Form(_, SCALED, _) => 3,
        Form(ValueType::F32, ..) => 4,
        Form(ValueType::F64, ..) => 5,
        _ => 2,
    }
}

/// How seldom a number is kept in this way, as a logarithm.
pub(super) const fn seldom(kind: usize) -> f64 {
    SELDOM[kind]
}

/// How rare it is that a place fits a number by chance, for each kind.
#[derive(Debug, Clone, Default)]
pub(super) struct Rare {
    pub(super) bytes: u64,
    /// All numbers of each kind.
    all: [u64; KINDS],
    pub(super) fits: Vec<[u64; KINDS]>,
}

impl Rare {
    pub(super) fn new(numbers: usize) -> Self {
        Self {
            bytes: 0,
            all: [0; KINDS],
            fits: vec![[0; KINDS]; numbers],
        }
    }

    pub(super) fn join(&mut self, other: &Self) {
        self.bytes += other.bytes;
        for (own, other) in self.all.iter_mut().zip(other.all) {
            *own += other;
        }
        for (own, other) in self.fits.iter_mut().zip(&other.fits) {
            for (own, other) in own.iter_mut().zip(other) {
                *own += other;
            }
        }
    }

    /// Places that fit a number, for each byte of memory.
    fn share(&self, number: usize, kind: usize) -> f64 {
        (self.fits[number][kind] as f64 + 1.0) / (self.bytes as f64 + 8.0)
    }

    pub(super) fn add(&mut self, dense: &Dense) {
        for (kind, own) in self.all.iter_mut().enumerate() {
            *own += dense.all(kind);
        }
    }

    /// How many places fit a number by chance that are no further from `at` than `far`.
    fn chance(&self, number: usize, kind: usize, dense: &Dense, at: u64, far: u64) -> f64 {
        let of = (self.fits[number][kind] as f64 + 1.0) / (self.all[kind] as f64 + 100.0);
        of.min(1.0) * f64::from(dense.within(kind, at, far))
    }

    /// How much it says that a place is so close to one that is sure.
    pub(super) fn close(
        &self,
        number: usize,
        kind: usize,
        dense: &Dense,
        at: u64,
        far: u64,
    ) -> f64 {
        let chance = 1.0 - (-self.chance(number, kind, dense, at, far)).exp();
        -chance.max(1e-9).ln()
    }

    /// What the numbers beside a place say about it. `all` has the places that fit each number,
    /// and `with` says which numbers can be on the same screen.
    pub(super) fn beside(
        &self,
        at: u64,
        own: usize,
        all: &[Fits],
        dense: &Dense,
        with: &dyn Fn(usize) -> bool,
    ) -> f64 {
        let mut near: Vec<(u64, f64)> = Vec::new();
        for (other, fits) in all.iter().enumerate().filter(|(other, _)| with(*other)) {
            let mut best: Option<(u64, f64)> = None;
            for (kind, fits) in fits.iter().enumerate().filter(|(_, f)| !f.is_empty()) {
                // Further away, a number that is so common says nothing.
                let reach = (ENOUGH / self.share(other, kind)) as u64;
                if reach == 0 {
                    continue;
                }
                let find = |to: u64| fits.partition_point(|f| f.0 < to);
                let middle = find(at);
                let is_near = |f: &&(u64, f64, f64)| f.0.abs_diff(at) <= REACH.min(reach);
                let next = fits[middle..].iter().find(|f| f.0 != at);
                let last = middle.checked_sub(1).map(|i| &fits[i]);
                if !next.is_some_and(|f| is_near(&f)) && !last.is_some_and(|f| is_near(&f)) {
                    continue;
                }
                let here = find(at + AROUND) - find(at.saturating_sub(AROUND));
                let local = here.saturating_sub(1) as f64 / (AROUND as f64 * 2.0);
                let kept = if kind == own { 0.0 } else { OTHER };
                // The nearest say the most, unless something speaks against them.
                let before = fits[..middle].iter().rev().take(CLOSEST);
                let after = fits[middle..].iter().filter(|f| f.0 != at).take(CLOSEST);
                for f in before.chain(after).filter(|f| f.0.abs_diff(at) <= REACH) {
                    // As many places are as near as this one.
                    let far = f.0.abs_diff(at);
                    let same = local * 2.0 * far as f64;
                    let any = self.chance(other, kind, dense, at, far).max(same);
                    let chance = (1.0 - (-any).exp()).max(1e-9);
                    let says = ((-chance.ln()).min(MOST) - BESIDE - kept) * f.2 - 3.0 * f.1;
                    if best.is_none_or(|b| says > b.1) {
                        best = Some((f.0, says));
                    }
                }
            }
            near.extend(best.filter(|b| b.1 > 0.0));
        }
        // Two numbers that are the same have the same place beside them, which counts once.
        near.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1)));
        near.dedup_by_key(|n| n.0);
        near.iter().map(|n| n.1).sum()
    }
}

/// Tells quickly which numbers something that never changed can be. Nearly all of the memory is
/// like that.
pub(super) struct Sieve {
    /// For each number of one byte, a bit for each number that the screen showed.
    bytes: Vec<u64>,
    /// The same for two bytes.
    shorts: Vec<u64>,
    /// Upper halves of four bytes that one of them can have.
    high: Vec<bool>,
    /// Upper halves of large decimals.
    wide: Vec<bool>,
}

impl Sieve {
    pub(super) fn new(asked: &[Asked]) -> Self {
        const MANY: usize = 1 << 16;
        let mut sieve = Self {
            bytes: vec![0; 256],
            shorts: vec![0; MANY],
            high: vec![false; MANY],
            wide: vec![false; MANY],
        };
        for (i, asked) in asked.iter().enumerate() {
            let Some(n) = asked.steady.filter(|n| *n != 0.0) else {
                continue;
            };
            let bit = 1 << (i % 64);
            for (v, may) in sieve.bytes.iter_mut().enumerate().skip(1) {
                *may |= if asked.may_be(v as f64) { bit } else { 0 };
            }
            for (v, may) in sieve.shorts.iter_mut().enumerate().skip(1) {
                let v = f64::from(v as u16 as i16);
                *may |= if asked.may_be(v) { bit } else { 0 };
            }
            let scale = f64::from(asked.divide(Form(ValueType::I32, SCALED, 0)));
            for whole in [n.floor(), n.ceil(), (n * scale).round()] {
                sieve.high[(whole as i32 as u32 >> 16) as usize] = true;
            }
            // Around 0 there are too many, and none says anything.
            let far = (n - 1.0) * (n + 1.0) > 0.0;
            let two = if far { [n - 1.0, n + 1.0] } else { [n; 2] };
            let mark = |own: &mut Vec<bool>, two: [u64; 2]| {
                (two[0].min(two[1])..=two[0].max(two[1])).for_each(|i| own[i as usize] = true);
            };
            mark(
                &mut sieve.high,
                two.map(|n| u64::from((n as f32).to_bits() >> 16)),
            );
            mark(&mut sieve.wide, two.map(|n| n.to_bits() >> 48));
        }
        sieve
    }

    /// The numbers that eight bytes can be in this form, a bit for each.
    pub(super) fn may(&self, eight: u64, form: Form) -> u64 {
        let own = eight >> (u32::from(form.2) * 8);
        let all = |may: bool| if may { u64::MAX } else { 0 };
        match form {
            Form(ValueType::U8, ..) => self.bytes[own as usize & 0xFF],
            Form(ValueType::I16, ..) => self.shorts[own as usize & 0xFFFF],
            Form(ValueType::F64, ..) => all(self.wide[(own >> 48) as usize]),
            Form(ValueType::I32, 1, _) if own as u32 >> 15 == 0 => {
                self.shorts[own as usize & 0x7FFF]
            }
            _ => all(self.high[(own as u32 >> 16) as usize]),
        }
    }
}

/// Pages of a chunk, for a walk over all of its numbers.
pub(super) fn pages(bits: u16) -> impl Iterator<Item = std::ops::Range<usize>> {
    (0..CHUNK / PAGE)
        .filter(move |p| bits >> p & 1 == 1)
        .map(|p| p * PAGE..(p + 1) * PAGE)
}
