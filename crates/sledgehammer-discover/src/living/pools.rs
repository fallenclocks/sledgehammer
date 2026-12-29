//! Pools: one block of memory with room for a fixed number of things of one size.
//!
//! Large games make their people, cars and objects in such blocks, so that they never ask for
//! memory while the game runs. Nothing lists who is there. A row of bytes, one for each place,
//! tells which places are free, and the pool's description says where both rows are, how many
//! places there are and how large one is. That these four fit each other is rarely chance.

use std::collections::{HashMap, HashSet};

use super::kinds::Kinds;
use super::memory::{in_parallel, Moment, Place};
use super::ways::Slots;

/// Fewest places of a pool, and fewest that are taken.
const FEWEST: u64 = 8;
const TAKEN: usize = 3;
/// Most places, and the most bytes that one of them has.
const MOST: u64 = 1 << 20;
const LARGEST: u64 = 1 << 20;
/// Words behind the address of the first place that the rest of the description is in.
const NEAR: usize = 8;
/// Part of the taken places that has to hold a thing with a table, and one of the same kind.
const SAME: f64 = 0.9;
/// What the byte of a free place has.
const FREE: [u8; 2] = [0x80, 0x01];

/// A pool, and what is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    /// Where the address of its first place stands.
    pub at: u64,
    /// Its first place.
    pub first: u64,
    /// Bytes from one place to the next.
    pub step: u32,
    /// How many places it has.
    pub room: u32,
    /// Where the rest of its description is.
    pub slots: Slots,
    /// The places that are taken.
    pub things: Vec<u64>,
}

impl Pool {
    /// The thing that `address` is in.
    #[must_use]
    pub fn thing(&self, address: u64) -> Option<u64> {
        let i = self.things.partition_point(|&t| t <= address);
        let thing = self.things[i.checked_sub(1)?];
        (address - thing < u64::from(self.step)).then_some(thing)
    }

    /// The number of the place that a thing is in.
    #[must_use]
    pub fn number(&self, thing: u64) -> u32 {
        ((thing - self.first) / u64::from(self.step)) as u32
    }

    /// The kind that nearly all of its things are of.
    #[must_use]
    pub fn kind(&self, kinds: &Kinds) -> Option<usize> {
        let mut often: HashMap<usize, usize> = HashMap::new();
        for kind in self.things.iter().filter_map(|&t| kinds.of(t)) {
            *often.entry(kind).or_default() += 1;
        }
        let (kind, n) = (often.into_iter()).max_by_key(|&(k, n)| (n, std::cmp::Reverse(k)))?;
        (n as f64 >= SAME * self.things.len() as f64).then_some(kind)
    }
}

/// The four numbers of a description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Told {
    at: u64,
    first: u64,
    count: u64,
    step: u64,
    flags_at: u32,
    count_at: u32,
}

/// Finds the pools whose things have a table of virtual functions.
#[must_use]
pub fn pools(moment: &Moment<'_>) -> Vec<Pool> {
    let found = moment.scan(moment.live(), |start, words| {
        let mut out = Vec::new();
        for (i, &first) in words.iter().enumerate() {
            if !moment.is_object(first) {
                continue;
            }
            let behind = &words[i + 1..words.len().min(i + 1 + NEAR)];
            let at = start + i as u64 * 8;
            out.extend(told(moment, at, first, behind));
        }
        out
    });
    let all: Vec<Told> = found.into_iter().flatten().collect();
    let pools = in_parallel(all.len(), |i| taken(moment, &all[i]));
    let mut seen = HashSet::new();
    let mut out: Vec<Pool> = pools.into_iter().flatten().collect();
    out.retain(|p| seen.insert(p.at));
    out
}

/// What can be the rest of a description.
fn told(moment: &Moment<'_>, at: u64, first: u64, behind: &[u64]) -> Vec<Told> {
    let mut out = Vec::new();
    let half = |n: usize| -> u64 {
        let word = behind[n / 2];
        if n.is_multiple_of(2) {
            word & 0xFFFF_FFFF
        } else {
            word >> 32
        }
    };
    for (f, &flags) in behind.iter().enumerate() {
        // The bytes stand right behind the last place.
        let Some(room) = flags.checked_sub(first).filter(|&r| r >= FEWEST * 16) else {
            continue;
        };
        if room > MOST * LARGEST || !moment.is_live(flags) {
            continue;
        }
        for n in 0..behind.len() * 2 - 1 {
            if n / 2 == f || n.div_ceil(2) == f {
                continue;
            }
            for (count, step, count_at) in [(n, n + 1, n), (n + 1, n, n + 1)] {
                let (count, step) = (half(count), half(step));
                let good = (FEWEST..=MOST).contains(&count)
                    && (16..=LARGEST).contains(&step)
                    && step.is_multiple_of(8)
                    && count * step == room
                    && moment.is_one_piece(first, flags + count);
                if good {
                    out.push(Told {
                        at,
                        first,
                        count,
                        step,
                        flags_at: (f as u32 + 1) * 8,
                        count_at: count_at as u32 * 4 + 8,
                    });
                }
            }
        }
    }
    out
}

/// Looks at what is in the places, and gives the pool when it fits.
fn taken(moment: &Moment<'_>, told: &Told) -> Option<Pool> {
    let mut bytes = vec![0; told.count as usize];
    moment
        .read(told.first + told.count * told.step, &mut bytes)
        .then_some(())?;
    let of = |free: u8| -> Option<Pool> {
        let things: Vec<u64> = (0..told.count)
            .filter(|&i| bytes[i as usize] & free == 0)
            .map(|i| told.first + i * told.step)
            .collect();
        if things.len() < TAKEN {
            return None;
        }
        // Each starts with its table, or the bytes say something else.
        let tables = moment.words_at(&things);
        let classed = tables.iter().filter(|&&t| moment.place(t) == Place::Fixed);
        (classed.count() as f64 >= SAME * things.len() as f64).then_some(Pool {
            at: told.at,
            first: told.first,
            step: told.step as u32,
            room: told.count as u32,
            slots: Slots {
                flags: told.flags_at,
                count: told.count_at,
                free,
            },
            things,
        })
    };
    FREE.into_iter().find_map(of)
}
