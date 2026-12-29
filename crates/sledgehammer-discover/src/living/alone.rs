//! Things that stand alone: the player, the clock, the world that holds the lists of everyone.
//!
//! What many things have in common shows by comparing them. A single thing has nothing to be
//! compared with, so it is found from the other side: a global of the program leads to it, or
//! something that a global leads to does. Its values are read once and told as they look.

use std::collections::{BTreeMap, HashSet, VecDeque};

use super::kinds::Kinds;
use super::memory::{Moment, Place};
use super::values::{Field, Role};
use super::ways::{walk, Step, Way};

/// Pointers from a global to the last thing that is looked at.
const DEEPEST: usize = 3;
/// Things that are looked at.
const MOST: usize = 2000;
/// Bytes of a thing that are looked at.
const LARGEST: usize = 0x2000;

/// A thing without many like it.
#[derive(Default)]
pub(super) struct Alone {
    /// How to get there. None when nothing else of its kind may be there and it is.
    pub(super) way: Option<Way>,
    /// Bytes of it. Where the program file does not tell them, up to the next thing.
    pub(super) size: usize,
    /// What it holds.
    pub(super) fields: Vec<Field>,
}

struct Next {
    kind: usize,
    address: u64,
    way: Option<Way>,
    depth: usize,
}

/// Looks at what stands alone: `first` at the kinds that are asked for, then at what holds the
/// things that `ways` lead to, and then at everything that globals of the program lead to.
pub(super) fn alone(
    moment: &Moment<'_>,
    kinds: &Kinds,
    base: u64,
    first: &[usize],
    ways: &[Way],
) -> BTreeMap<usize, Alone> {
    let is_few = |k: usize| k >= kinds.few_from;
    let mut next: VecDeque<Next> = VecDeque::new();
    let mut offer = |address: u64, way: Option<Way>| {
        let Some(kind) = kinds.of(address).filter(|&k| is_few(k)) else {
            return;
        };
        next.push_back(Next {
            kind,
            address,
            way,
            depth: 0,
        });
    };
    let global = |at: u64| Way {
        global: at - base,
        steps: Vec::new(),
        list: None,
    };
    for way in ways {
        for used in 0..=way.steps.len() {
            let part = Way {
                steps: way.steps[..used].to_vec(),
                list: None,
                ..way.clone()
            };
            // The last step to a list says where the list stands, and leads no further.
            if used == way.steps.len() && way.list.is_some() && used > 0 {
                break;
            }
            if let Some(at) = walk(moment, base, &part) {
                offer(at, Some(part));
            }
        }
    }
    let end = moment.end_of(base).unwrap_or(base);
    let found = moment.scan(moment.live(), |start, words| {
        let all = words.iter().enumerate();
        let all = all.map(|(i, &to)| (start + i as u64 * 8, to));
        all.filter(|(at, to)| (base..end).contains(at) && moment.is_object(*to))
            .collect::<Vec<_>>()
    });
    for (at, to) in found.into_iter().flatten() {
        offer(to, Some(global(at)));
    }
    for &k in first {
        if let Some(&address) = kinds.kinds[k].members.first() {
            offer(address, None);
        }
    }

    let mut out: BTreeMap<usize, Alone> = BTreeMap::new();
    let mut queued: HashSet<usize> = HashSet::new();
    while let Some(Next {
        kind,
        address,
        way,
        depth,
    }) = next.pop_front()
    {
        if !out.contains_key(&kind) && out.len() >= MOST {
            continue;
        }
        if out.contains_key(&kind) {
            continue;
        }
        let of = &kinds.kinds[kind];
        let size = match of.size {
            0 => kinds.room(moment, address, LARGEST),
            told => told,
        };
        let fields = fields(moment, kinds, address, size.min(LARGEST));
        if depth < DEEPEST {
            for f in fields.iter().filter(|f| f.role == Role::Pointer) {
                let Some(to) = f.to.filter(|&to| is_few(to) && queued.insert(to)) else {
                    continue;
                };
                let step = Step {
                    of: None,
                    table: of.table.map(|t| t.wrapping_sub(base)),
                    offset: f.offset,
                };
                let way = way.clone().map(|mut w| {
                    w.steps.push(step);
                    w
                });
                next.push_back(Next {
                    kind: to,
                    address: moment.words_at(&[address + u64::from(f.offset)])[0],
                    way,
                    depth: depth + 1,
                });
            }
        }
        // With more than one of it, a way leads to one of them and not to all.
        let way = way.filter(|_| of.members.len() == 1);
        out.insert(kind, Alone { way, size, fields });
    }
    // What was left out has nothing to tell.
    let known: HashSet<usize> = out.keys().copied().collect();
    for f in out.values_mut().flat_map(|a| &mut a.fields) {
        f.to = f.to.filter(|to| !is_few(*to) || known.contains(to));
    }
    out
}

/// What one thing holds, as it looks.
fn fields(moment: &Moment<'_>, kinds: &Kinds, address: u64, size: usize) -> Vec<Field> {
    let places: Vec<u64> = (0..size as u64 / 8).map(|i| address + i * 8).collect();
    let words = moment.words_at(&places);
    let members = |to: usize| kinds.kinds[to].members.len();
    let mut out = Vec::new();
    for (i, &word) in words.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)]
        let offset = i as u32 * 8;
        let one = |offset: u32, width: u8, role: Role| Field {
            offset,
            width,
            role,
            to: None,
            share: 0.0,
            to_offset: None,
            distinct: 1,
            filled: None,
            changes: 0.0,
            change: None,
            range: None,
            values: Vec::new(),
            texts: Vec::new(),
            step: None,
        };
        let place = moment.place(word);
        if i == 0 && place == Place::Fixed {
            out.push(one(offset, 8, Role::Table));
            continue;
        }
        if place == Place::Heap {
            if (address..address + size as u64).contains(&word) {
                out.push(one(offset, 8, Role::Own));
                continue;
            }
            // Only the start of a thing is that thing.
            let to = kinds.of(word).filter(|&k| members(k) > 0);
            out.push(Field {
                to,
                share: if to.is_some() { 1.0 } else { 0.0 },
                filled: Some(1),
                ..one(offset, 8, Role::Pointer)
            });
            continue;
        }
        if place.is_somewhere() {
            out.push(one(offset, 8, Role::Program));
            continue;
        }
        for (half, bits) in [(0, word as u32), (4, (word >> 32) as u32)] {
            let decimal = f32::from_bits(bits);
            let is_decimal = decimal.is_normal() && (1e-4..1e8).contains(&decimal.abs());
            let (role, value) = if is_decimal {
                (Role::Decimal, f64::from(decimal))
            } else {
                (Role::Number, f64::from(bits as i32))
            };
            out.push(Field {
                range: Some((value, value)),
                ..one(offset + half, 4, role)
            });
        }
    }
    out
}
