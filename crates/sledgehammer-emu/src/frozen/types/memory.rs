//! Lists, class tables, objects and texts in the frozen memory.

use std::collections::BTreeMap;

use super::super::survey::{blocks, read_block, BLOCK};
use super::super::world::World;
use super::super::{in_parallel, FastMap, FastSet};

/// Longest name.
const LONGEST: usize = 250;
/// Most elements of one list.
const MOST: u64 = 20_000;
/// Addresses below this are never memory.
const LOWEST: u64 = 0x1_0000;

/// How a game keeps a list of pointers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Shape {
    /// The address of the elements, room for how many as 32 bits, and how many as 32 bits.
    #[default]
    RoomCount,
    /// The same with the two numbers the other way round.
    CountRoom,
    /// The addresses of the first element, past the last one, and past the room.
    Ends,
}

impl Shape {
    pub(super) const ALL: [Self; 3] = [Self::RoomCount, Self::CountRoom, Self::Ends];

    /// The elements of the list at `at`: none when it is empty, or no list of pointers.
    pub(super) fn read(self, world: &World<'_>, at: u64) -> Vec<u64> {
        let elements = || {
            let first = world.u64(at)?;
            let second = world.u64(at + 8)?;
            let (low, high) = (second & 0xFFFF_FFFF, second >> 32);
            let (count, room) = match self {
                Self::RoomCount => (high, low),
                Self::CountRoom => (low, high),
                Self::Ends => {
                    let bytes = second.checked_sub(first)?;
                    let room = world.u64(at + 16)?.checked_sub(first)?;
                    (bytes / 8, if bytes % 8 == 0 { room / 8 } else { 0 })
                }
            };
            let fits = (1..=room).contains(&count) && room <= MOST;
            if !fits || !is_pointer(first) {
                return None;
            }
            (0..count)
                .map(|i| world.u64(first + i * 8).filter(|e| is_pointer(*e)))
                .collect()
        };
        elements().unwrap_or_default()
    }
}

fn is_pointer(value: u64) -> bool {
    value >= LOWEST && value.is_multiple_of(8)
}

/// Whether an object of a class with virtual functions stands at `at`, in the game's own
/// data.
pub(super) fn is_object(world: &World<'_>, at: u64) -> bool {
    is_pointer(at)
        && world.is_own_data(at)
        && world
            .u64(at)
            .and_then(|table| world.u64(table))
            .is_some_and(|first| world.in_code(first))
}

/// Whether most of `records` hold an address at `at`. Half of one is easily taken for a
/// number that differs from record to record.
pub(super) fn holds_addresses(world: &World<'_>, records: &[u64], at: u64) -> bool {
    let is_one = |word: &u64| *word > u64::from(u32::MAX) && world.region(*word).is_some();
    let words = records.iter().filter_map(|record| world.u64(record + at));
    words.filter(is_one).count() * 2 > records.len()
}

/// Offsets of the 8-byte parts of a record, up to `end`.
pub(super) fn parts(end: u64) -> impl Iterator<Item = u64> + Clone {
    (0..end / 8).map(|i| i * 8)
}

/// The offset with the most votes, and how many. The first one of several with as many.
pub(super) fn vote(
    offsets: impl Iterator<Item = u64>,
    count: impl Fn(u64) -> usize,
) -> Option<(u64, usize)> {
    offsets
        .map(|at| (count(at), std::cmp::Reverse(at)))
        .max()
        .filter(|best| best.0 > 0)
        .map(|(votes, at)| (at.0, votes))
}

/// The first offset that has nearly as many votes as the best one.
pub(super) fn first_of_best(votes: &[(u64, usize)]) -> Option<u64> {
    let most = votes.iter().map(|v| v.1).max().filter(|m| *m > 0)?;
    votes.iter().find(|v| v.1 * 10 >= most * 9).map(|v| v.0)
}

/// The addresses of class tables that the game's code takes, as the code that makes an
/// object does.
fn tables_in_code(world: &World<'_>) -> Vec<u64> {
    let mut out = Vec::new();
    for (section, bytes) in world.image().code_sections() {
        let start = world.base + u64::from(section.virtual_address);
        for (at, code) in (start..).zip(bytes.windows(7)) {
            // lea register, [rip + distance]
            if !matches!(code, [0x48 | 0x4C, 0x8D, ..]) || code[2] & 0xC7 != 0x05 {
                continue;
            }
            let distance = i32::from_le_bytes([code[3], code[4], code[5], code[6]]);
            let to = (at + 7).wrapping_add_signed(i64::from(distance));
            if world.is_class_table(to) {
                out.push(to);
            }
        }
    }
    out
}

/// Every class table that something in the game's memory points to, or its code.
pub(super) fn class_tables(world: &World<'_>) -> Vec<u64> {
    let blocks = blocks(world);
    let parts = in_parallel(
        blocks.len(),
        1,
        || (vec![0; BLOCK], FastSet::<u64>::default()),
        |(buffer, seen), i| {
            let (start, len) = blocks[i];
            words(world, start, &mut buffer[..len])
                .map(|(_, word)| word)
                .filter(|word| world.is_program(*word) && seen.insert(*word))
                .filter(|word| world.is_class_table(*word))
                .collect::<Vec<u64>>()
        },
    );
    let mut out: Vec<u64> = parts.into_iter().flatten().collect();
    out.extend(tables_in_code(world));
    out.sort_unstable();
    out.dedup();
    out
}

/// Every place in memory that starts with one of `tables`, with that table, sorted.
pub(super) fn objects(world: &World<'_>, tables: &BTreeMap<u64, u64>) -> Vec<(u64, u64)> {
    let blocks = blocks(world);
    let wanted: FastSet<u64> = tables.keys().copied().collect();
    in_parallel(
        blocks.len(),
        1,
        || vec![0; BLOCK],
        |buffer, i| {
            let (start, len) = blocks[i];
            words(world, start, &mut buffer[..len])
                .filter(|(_, word)| world.is_program(*word) && wanted.contains(word))
                .collect::<Vec<_>>()
        },
    )
    .into_iter()
    .flatten()
    .collect()
}

fn words<'b>(
    world: &World<'_>,
    start: u64,
    buffer: &'b mut [u8],
) -> impl Iterator<Item = (u64, u64)> + 'b {
    let words = read_block(world, start, buffer).as_chunks::<8>().0;
    (start..)
        .step_by(8)
        .zip(words.iter().map(|word| u64::from_le_bytes(*word)))
}

/// Texts by what stands for them in a record: a pointer to the text, or its 64-bit FNV-1a
/// hash.
#[derive(Default)]
pub(super) struct Names {
    known: FastMap<u64, String>,
    asked: FastSet<u64>,
}

impl Names {
    /// The text that `value` stands for, if it is known to stand for one.
    pub(super) fn of(&self, value: u64) -> Option<&str> {
        self.known.get(&value).map(String::as_str)
    }

    /// The text that the 8 bytes at `at` stand for.
    pub(super) fn at(&self, world: &World<'_>, at: u64) -> Option<&str> {
        self.of(world.u64(at)?)
    }

    /// Finds out which of `values` stand for a text. `false` when none of them is new.
    pub(super) fn learn(
        &mut self,
        world: &World<'_>,
        values: impl IntoIterator<Item = u64>,
    ) -> bool {
        let mut hashes = FastSet::default();
        for value in values {
            if value < LOWEST || !self.asked.insert(value) {
                continue;
            }
            if let Some(text) = text(world, value) {
                self.known.insert(value, text);
            } else if value > u64::from(u32::MAX) {
                hashes.insert(value);
            }
        }
        if !hashes.is_empty() {
            self.known.extend(hashed(world, &hashes));
        }
        !hashes.is_empty()
    }
}

fn is_letter(byte: u8) -> bool {
    (0x20..0x7F).contains(&byte)
}

/// The zero-terminated text at `at`.
fn text(world: &World<'_>, at: u64) -> Option<String> {
    let mut out = String::new();
    let mut piece = [0; 8];
    for from in (at..).step_by(8).take(LONGEST / 8 + 1) {
        if !world.read(from, &mut piece) {
            return None;
        }
        for byte in piece {
            match byte {
                0 => return (!out.is_empty()).then_some(out),
                byte if is_letter(byte) => out.push(char::from(byte)),
                _ => return None,
            }
        }
    }
    None
}

const FNV_START: u64 = 0xCBF2_9CE4_8422_2325;

fn fnv(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01B3)
}

/// Reads every text in the game's memory and returns those whose hash is one of `wanted`.
fn hashed(world: &World<'_>, wanted: &FastSet<u64>) -> Vec<(u64, String)> {
    /// The bytes before a text may look like letters too.
    const STARTS: usize = 8;
    let pieces: Vec<(u64, usize)> = world
        .source()
        .regions()
        .iter()
        .filter(|r| r.private || world.is_program(r.start))
        .flat_map(|r| {
            (0..r.len).step_by(BLOCK).map(|at| {
                let len = (r.len - at).min((BLOCK + LONGEST) as u64);
                (r.start + at, len as usize)
            })
        })
        .collect();
    in_parallel(
        pieces.len(),
        1,
        // The same text stands in many places, often millions.
        || (vec![0; BLOCK + LONGEST], FastSet::<u64>::default()),
        |(buffer, seen), i| {
            let (start, len) = pieces[i];
            let bytes = read_block(world, start, &mut buffer[..len]);
            let mut found = Vec::new();
            for run in bytes.split(|byte| !is_letter(*byte)) {
                if run.is_empty() || run.len() > LONGEST {
                    continue;
                }
                for from in 0..run.len().min(STARTS) {
                    let text = &run[from..];
                    let hash = text.iter().fold(FNV_START, |hash, b| fnv(hash, *b));
                    if wanted.contains(&hash) && seen.insert(hash) {
                        found.push((hash, String::from_utf8_lossy(text).into_owned()));
                    }
                }
            }
            found
        },
    )
    .into_iter()
    .flatten()
    .collect()
}
