//! Finds what a player sees in the frozen moment: the numbers on the screen, and the
//! game's objects.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::world::{World, PAGE};
use super::{in_parallel, FastMap};

/// A number read off the screen, such as health 87.
#[derive(Debug, Clone, PartialEq)]
pub struct Number {
    /// What the player calls it.
    pub name: String,
    /// What the screen shows, a whole number above zero.
    pub value: u32,
}

/// How a cell holds its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A 32-bit whole number.
    Whole,
    /// A 32-bit decimal number.
    Decimal,
}

impl Kind {
    /// The number that `bits` hold.
    #[must_use]
    pub fn read(self, bits: u32) -> f64 {
        match self {
            Self::Whole => f64::from(bits as i32),
            Self::Decimal => f64::from(f32::from_bits(bits)),
        }
    }

    /// The bits that hold `value`.
    #[must_use]
    pub fn write(self, value: f64) -> u32 {
        match self {
            Self::Whole => value as i32 as u32,
            Self::Decimal => (value as f32).to_bits(),
        }
    }
}

/// Four bytes that hold one of the numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cell {
    /// Where.
    pub at: u64,
    /// Which number, by position in the list that was asked for.
    pub number: usize,
    /// How.
    pub kind: Kind,
}

/// The objects of one class: heap blocks whose first word points at the same virtual table.
#[derive(Debug, Clone, Default)]
pub struct Class {
    /// How many there are.
    pub count: usize,
    /// A few of them, the lowest addresses.
    pub objects: Vec<u64>,
}

/// What [`survey`] found.
#[derive(Debug, Default)]
pub struct Survey {
    /// How many places hold each number.
    pub places: Vec<usize>,
    /// The cells that are worth watching.
    pub cells: Vec<Cell>,
    /// Classes by the address of their virtual table.
    pub classes: BTreeMap<u64, Class>,
    /// Addresses a little below the watched cells that pointers lead to, likely objects first.
    pub objects: Vec<u64>,
    /// Bytes looked through.
    pub bytes: u64,
}

/// Two numbers this close together may belong to one object.
const WINDOW: u64 = 4096;
/// Places with several of the numbers that are watched.
const WINDOWS: usize = 6;
/// A number with no more places than this is watched wherever it is.
const FEW: usize = 100;
/// A number with more places than this says nothing about where the player is.
const TOO_MANY: usize = 1 << 20;
/// Most cells watched.
const MAX_CELLS: usize = 400;
/// How far below a number its object may start.
pub(super) const OBJECT_REACH: u64 = 0x2000;
/// Addresses below one number that may be the start of its object.
const MAX_CLOSEST: usize = 6;
/// Most addresses around the numbers that count as objects.
const MAX_OBJECTS: usize = 150;
/// Objects kept for each class.
const KEPT: usize = 3;
/// Bytes searched in one go.
pub(super) const BLOCK: usize = 1 << 20;

struct Found {
    cells: Vec<Cell>,
    classes: FastMap<u64, Class>,
}

/// Reads all the memory the game keeps objects in, once, and finds the cells that hold
/// `numbers` and the objects.
#[must_use]
pub fn survey(world: &World<'_>, numbers: &[Number]) -> Survey {
    let blocks = blocks(world);
    let patterns: Vec<(usize, i32, f32)> = numbers
        .iter()
        .enumerate()
        .map(|(i, n)| (i, n.value as i32, n.value as f32))
        .collect();
    let places: Vec<AtomicUsize> = numbers.iter().map(|_| AtomicUsize::new(0)).collect();
    // Which words are virtual tables is asked again and again for the same few thousand.
    let parts = in_parallel(
        blocks.len(),
        1,
        || (vec![0; BLOCK], FastMap::<u64, bool>::default()),
        |(buffer, tables), i| {
            let (start, len) = blocks[i];
            let mut found = Found {
                cells: Vec::new(),
                classes: FastMap::default(),
            };
            let bytes = read_block(world, start, &mut buffer[..len]);
            for (n, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
                let word = u64::from_le_bytes(*word);
                if word == 0 {
                    continue;
                }
                let at = start + n as u64 * 8;
                for (half, bits) in [word as u32, (word >> 32) as u32].into_iter().enumerate() {
                    for &(number, whole, decimal) in &patterns {
                        let kind = if bits as i32 == whole {
                            Kind::Whole
                        } else if shows(f32::from_bits(bits), decimal) {
                            Kind::Decimal
                        } else {
                            continue;
                        };
                        if places[number].fetch_add(1, Ordering::Relaxed) < TOO_MANY {
                            found.cells.push(Cell {
                                at: at + half as u64 * 4,
                                number,
                                kind,
                            });
                        }
                    }
                }
                if world.is_program(word)
                    && *tables
                        .entry(word)
                        .or_insert_with(|| world.virtual_table(word).next().is_some())
                {
                    let class = found.classes.entry(word).or_default();
                    class.count += 1;
                    if class.objects.len() < KEPT {
                        class.objects.push(at);
                    }
                }
            }
            found
        },
    );
    let mut out = Survey {
        places: places.into_iter().map(AtomicUsize::into_inner).collect(),
        bytes: blocks.iter().map(|b| b.1 as u64).sum(),
        ..Survey::default()
    };
    let mut cells = Vec::new();
    for part in parts {
        cells.extend(
            part.cells
                .into_iter()
                .filter(|c| out.places[c.number] <= TOO_MANY),
        );
        for (table, class) in part.classes {
            let all = out.classes.entry(table).or_default();
            all.count += class.count;
            let room = KEPT - all.objects.len();
            all.objects.extend(class.objects.into_iter().take(room));
        }
    }
    cells.sort_unstable();
    out.cells = worth_watching(&cells, &out.places);
    out.objects = pointed_to(world, &blocks, &out.cells, &out.places);
    out
}

/// The memory the game keeps objects in, in pieces.
pub(super) fn blocks(world: &World<'_>) -> Vec<(u64, usize)> {
    world
        .source()
        .regions()
        .iter()
        .filter(|r| r.writable && !r.executable && (r.private || world.is_program(r.start)))
        .flat_map(|r| {
            (0..r.len)
                .step_by(BLOCK)
                .map(|at| (r.start + at, (r.len - at).min(BLOCK as u64) as usize))
        })
        .collect()
}

/// Reads one piece, page by page when some of it has gone away.
pub(super) fn read_block<'b>(world: &World<'_>, start: u64, bytes: &'b mut [u8]) -> &'b [u8] {
    if !world.source().read(start, bytes) {
        for (n, page) in bytes.chunks_mut(PAGE).enumerate() {
            if !world.source().read(start + (n * PAGE) as u64, page) {
                page.fill(0);
            }
        }
    }
    bytes
}

/// The addresses a little below the cells that pointers in the game's memory lead to. The
/// object that holds a number starts at one of them, whether or not it has a virtual table.
/// The closest ones come first, and the cells of rare numbers before those of common ones.
fn pointed_to(
    world: &World<'_>,
    blocks: &[(u64, usize)],
    cells: &[Cell],
    places: &[usize],
) -> Vec<u64> {
    let (Some(low), Some(high)) = (cells.first(), cells.last()) else {
        return Vec::new();
    };
    let (low, high) = (low.at.saturating_sub(OBJECT_REACH), high.at);
    let mut leads: Vec<u64> = in_parallel(
        blocks.len(),
        1,
        || vec![0; BLOCK],
        |buffer, i| {
            let (start, len) = blocks[i];
            read_block(world, start, &mut buffer[..len])
                .as_chunks::<8>()
                .0
                .iter()
                .map(|word| u64::from_le_bytes(*word))
                .filter(|to| (low..=high).contains(to) && to % 8 == 0)
                .filter(|to| {
                    let next = cells.partition_point(|c| c.at < *to);
                    cells.get(next).is_some_and(|c| c.at - to < OBJECT_REACH)
                })
                .collect::<Vec<u64>>()
        },
    )
    .into_iter()
    .flatten()
    .collect();
    leads.sort_unstable();
    leads.dedup();
    let mut ranked: Vec<(usize, usize, u64)> = Vec::new();
    for cell in cells {
        let below = leads.partition_point(|to| *to <= cell.at);
        ranked.extend(
            leads[..below]
                .iter()
                .rev()
                .take_while(|to| cell.at - **to < OBJECT_REACH)
                .take(MAX_CLOSEST)
                .enumerate()
                .map(|(rank, to)| (rank, places[cell.number], *to)),
        );
    }
    ranked.sort_unstable();
    let mut out: Vec<u64> = Vec::new();
    for (_, _, to) in ranked {
        if out.len() == MAX_OBJECTS {
            break;
        }
        if !out.contains(&to) {
            out.push(to);
        }
    }
    out
}

/// Whether the screen would show `value` as the whole number `shown`: games keep health as
/// a decimal number and round it either way.
fn shows(value: f32, shown: f32) -> bool {
    (value - shown).abs() < 1.0
}

/// The cells of rare numbers, and those in the places where most of the numbers stand
/// close together, which is where the player is.
fn worth_watching(cells: &[Cell], places: &[usize]) -> Vec<Cell> {
    struct Window {
        first: usize,
        end: usize,
        numbers: usize,
        rarity: f64,
        span: u64,
    }
    let mut windows: Vec<Window> = Vec::new();
    let mut inside = vec![0usize; places.len()];
    let mut end = 0;
    for (first, cell) in cells.iter().enumerate() {
        while end < cells.len() && cells[end].at < cell.at + WINDOW {
            inside[cells[end].number] += 1;
            end += 1;
        }
        let here = || inside.iter().zip(places).filter(|(n, _)| **n > 0);
        let numbers = here().count();
        if numbers > 1 {
            windows.push(Window {
                first,
                end,
                numbers,
                rarity: -here().map(|(_, all)| (*all as f64).ln()).sum::<f64>(),
                span: cells[end - 1].at - cell.at,
            });
        }
        inside[cell.number] -= 1;
    }
    windows.sort_by(|a, b| {
        (b.numbers.cmp(&a.numbers))
            .then(b.rarity.total_cmp(&a.rarity))
            .then(a.span.cmp(&b.span))
            .then(a.first.cmp(&b.first))
    });
    let mut best: Vec<&Window> = Vec::new();
    for window in &windows {
        if best.len() == WINDOWS {
            break;
        }
        if best
            .iter()
            .all(|b| window.end <= b.first || window.first >= b.end)
        {
            best.push(window);
        }
    }
    let mut out: Vec<Cell> = best
        .iter()
        .flat_map(|w| &cells[w.first..w.end])
        .take(MAX_CELLS)
        .copied()
        .collect();
    let mut few: Vec<Cell> = cells
        .iter()
        .filter(|c| places[c.number] <= FEW)
        .copied()
        .collect();
    few.truncate(MAX_CELLS);
    out.extend(few);
    out.sort_unstable();
    out.dedup();
    out
}
