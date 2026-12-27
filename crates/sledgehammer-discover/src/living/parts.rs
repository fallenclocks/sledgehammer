//! What stands between a thing and the one it is tied to: a row of loose parts that each hang
//! on the next, and the numbers that a record has beside the tie.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::kinds::{percentile, spread};
use super::memory::{Place, Rows};
use super::ties::{different, keep, Found, Links, Step, Tie, Ties, FEWEST, LINK_SIZE};
use super::values::{Field, Role};

/// Where a part can keep the next one: behind its table and a number, or right behind the
/// table. The number can be one byte, and what is left of an address beside it.
const NEXT: [u32; 3] = [16, 8, 24];
/// Parts that a thing can have.
const MOST_PARTS: usize = 64;
/// Records that are read for the numbers beside a tie.
const READ: usize = 20_000;
/// Bytes of a record that are looked at for them.
const RECORD: usize = 64;
/// Bytes of a loose record that are looked at for somebody.
const ROOM: u32 = 32;
/// Numbers beside a tie.
const MOST_BESIDE: usize = 8;

/// A number that a record has beside a tie: a rank, how strong the tie is.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Beside {
    /// Bytes from the start of the record.
    pub offset: u32,
    /// Bytes of the number.
    pub width: u8,
    /// It is a decimal number.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decimal: bool,
    /// Smallest and largest value.
    pub range: (f64, f64),
    /// Different values.
    pub distinct: usize,
}

impl Ties<'_, '_> {
    /// The loose parts that hang on the pointer `field` of `records`, one behind the other:
    /// the owner and address of each, and where a part keeps the next. Games give a thing
    /// what only a few have in this way, such as an owner. The parts are of several classes.
    fn parts(&self, records: &Links, field: u32) -> Option<(u32, Links)> {
        let at: Vec<u64> = records.iter().map(|r| r.1 + u64::from(field)).collect();
        let first = self.moment.words_at(&at);
        let heads: Links = (records.iter().zip(first))
            .filter(|(_, to)| self.moment.is_object(*to))
            .map(|(r, to)| (r.0, to))
            .collect();
        let some = spread(&heads, 300);
        let fitting = |next: &u32| {
            self.walk(&some, *next)
                .is_some_and(|parts| self.are_loose(&some, &parts))
        };
        let next = NEXT.into_iter().find(fitting)?;
        let all = self.walk(&heads, next)?;
        // Each is a part of one thing alone.
        (different(all.iter().map(|p| p.1)) * 20 >= all.len() * 19).then_some((next, all))
    }

    /// Goes from part to part. None when they lead to something else.
    fn walk(&self, heads: &Links, next: u32) -> Option<Links> {
        if heads.len() < FEWEST {
            return None;
        }
        let mut out = heads.clone();
        let mut now = heads.clone();
        let mut broken = 0;
        for _ in 0..MOST_PARTS {
            let at: Vec<u64> = now.iter().map(|p| p.1).collect();
            let rows = self.moment.gather(&at, next as usize + 8);
            let mut then = Vec::new();
            for (i, &(owner, this)) in now.iter().enumerate() {
                let to = rows.word(i, next as usize);
                if !self.has_table(&rows, i)
                    || to == this
                    || !(to == 0 || self.moment.is_object(to))
                {
                    broken += 1;
                } else if to != 0 {
                    then.push((owner, to));
                }
            }
            if broken * 20 > heads.len() {
                return None;
            }
            if then.is_empty() {
                return Some(out);
            }
            out.extend(&then);
            now = then;
        }
        None
    }

    fn has_table(&self, rows: &Rows, i: usize) -> bool {
        rows.read[i]
            && matches!(
                self.moment.place(rows.word(i, 0)),
                Place::Fixed | Place::Data
            )
    }

    /// Whether the parts of a thing are of different classes. The elements of a list are of
    /// one, and so are the rooms of a building.
    fn are_loose(&self, heads: &Links, parts: &Links) -> bool {
        let at: Vec<u64> = parts.iter().map(|p| p.1).collect();
        let tables = self.moment.words_at(&at);
        let sorts: HashSet<u64> = tables.iter().copied().collect();
        let once: HashSet<(u64, u64)> = parts.iter().map(|p| p.0).zip(tables).collect();
        let more = parts.len() - heads.len();
        more >= FEWEST && sorts.len() >= 3 && once.len() * 10 >= parts.len() * 9
    }

    /// The ties of the loose parts of `records`.
    /// Returns where the first part of each row is.
    pub(super) fn loose(
        &self,
        k: usize,
        records: &Links,
        path: &[Step],
        out: &mut Vec<Found>,
    ) -> Vec<u32> {
        let mut heads = Vec::new();
        let is_pointer = |f: &&Field| f.role == Role::Pointer;
        for field in self.values.fields[k].iter().filter(is_pointer) {
            let Some((next, parts)) = self.parts(records, field.offset) else {
                continue;
            };
            heads.push(field.offset);
            // These are parts themselves, and this is where the next one is.
            if next == field.offset {
                continue;
            }
            let mut path = path.to_vec();
            path.push(Step {
                kind: k,
                offset: field.offset,
                list: true,
                next: Some(next),
            });
            for (part, links) in self.by_kind(&parts) {
                if links.len() < FEWEST {
                    continue;
                }
                let mut found = Vec::new();
                self.ends(part, &links, &path, &mut found);
                self.mixed(part, &links, &path, &mut found);
                // What stands in front of the next one is a number.
                let is_tie = |s: &Step| s.offset != next && (next != 16 || s.offset > 8);
                found.retain(|f| f.path.last().is_none_or(is_tie));
                out.append(&mut found);
                keep(out, path.clone(), part, links);
            }
        }
        heads
    }

    /// The ties of records whose pointers lead to things of several kinds: one owner is a
    /// person and the next one a guild, and people carry all sorts of things.
    pub(super) fn mixed(&self, k: usize, records: &Links, path: &[Step], out: &mut Vec<Found>) {
        let pointers = self.values.fields[k].iter();
        let pointers = pointers.filter(|f| f.role == Role::Pointer);
        let mut places: Vec<u32> = pointers.map(|f| f.offset).collect();
        let kind = &self.kinds.kinds[k];
        if kind.table.is_none() && kind.size > LINK_SIZE {
            places.clear(); // a thing in its own right, or no size that is of use
        }
        // Small records of many sorts can look like one kind, and what they hold is only told
        // by those that are reached on one way. Without an ID, whose they are says little.
        let of_someone = path
            .first()
            .is_some_and(|s| !self.values.ids[s.kind].is_empty());
        if of_someone && self.is_lost(k, records) {
            places.extend((0..self.room(records)).step_by(8));
            places.sort_unstable();
            places.dedup();
        }
        // Without a list, all that is sure is that there is a small record.
        if self.is_loose(k) && !path.iter().any(|s| s.list) {
            places.retain(|&p| p < 16);
        }
        for offset in places {
            let to = self.led_to(records, offset);
            let mut path = path.to_vec();
            path.push(Step {
                kind: k,
                offset,
                list: false,
                next: None,
            });
            for (kind, links) in self.by_kind(&to) {
                if links.len() * 50 >= to.len() {
                    keep(out, path.clone(), kind, links);
                }
            }
        }
    }

    /// Whether the members of a kind have neither a class nor an ID.
    pub(super) fn is_loose(&self, k: usize) -> bool {
        self.kinds.kinds[k].table.is_none() && self.values.ids[k].is_empty()
    }

    /// Whether loose records are lost among others of the same kind.
    fn is_lost(&self, k: usize, records: &Links) -> bool {
        let count = different(records.iter().map(|r| r.1));
        self.is_loose(k) && count * 2 < self.kinds.kinds[k].members.len()
    }

    /// Bytes from the start of loose records that are their own for sure, by how close they
    /// stand to each other.
    fn room(&self, records: &Links) -> u32 {
        let mut at: Vec<u64> = records.iter().map(|r| r.1).collect();
        at.sort_unstable();
        at.dedup();
        let mut gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
        let gap = percentile(&mut gaps, 0.05).unwrap_or(16);
        gap.clamp(8, u64::from(ROOM)) as u32
    }

    /// Where the pointers at `offset` of the records lead to, if that is what stands there.
    fn led_to(&self, records: &Links, offset: u32) -> Links {
        let at: Vec<u64> = records.iter().map(|r| r.1 + u64::from(offset)).collect();
        let words = self.moment.words_at(&at);
        let mut links: Links = records.iter().map(|r| r.0).zip(words).collect();
        links.retain(|l| l.1 != 0);
        let all = links.len();
        // A small number with what is left of an address behind it leads somewhere at times.
        links.retain(|l| self.moment.place(l.1).is_live() && l.1.is_multiple_of(8));
        let known = links
            .iter()
            .filter(|l| self.kinds.of(l.1).is_some())
            .count();
        let ranks = links.iter().filter(|l| l.1 & 0xFF < 16).count();
        let is_number =
            different(links.iter().map(|l| l.1)) >= FEWEST && ranks * 10 >= links.len() * 9;
        if links.len() * 10 < all * 9 || known * 2 < all || is_number {
            links.clear();
        }
        links
    }

    /// The numbers beside a tie, when it is told in records of its own.
    pub(super) fn beside(&self, k: usize, tie: &Tie) -> Vec<Beside> {
        let Some((last, way)) = tie.path.split_last() else {
            return Vec::new();
        };
        let is_listed = tie.path.iter().any(|s| s.list);
        // Something without a class and an ID that leads to another thing can be the only
        // entry of a list.
        let is_loose = self.is_loose(last.kind);
        let is_record = !way.is_empty() && is_loose;
        if !is_listed && !is_record {
            return Vec::new();
        }
        // A large record is a thing in its own right, and its numbers are its own.
        let is_large = !last.list && self.kinds.kinds[last.kind].size > LINK_SIZE;
        if is_large && !is_loose {
            return Vec::new();
        }
        let mut records = self.all(k);
        for (i, step) in way.iter().enumerate() {
            let to = tie.path[i + 1].kind;
            records = self.along(step, &records);
            records.retain(|r| self.kinds.of(r.1) == Some(to));
        }
        let (size, taken) = if last.list {
            // Small records inside of the list, with an ID in them.
            let (list, elements) = self.elements(last.kind, last.offset, &records);
            match list.filter(|l| last.next.is_none() && !l.pointers && l.step > 4) {
                Some(list) => {
                    records = elements;
                    (list.step, None)
                }
                None => return Vec::new(),
            }
        } else {
            if is_large && !self.is_lost(last.kind, &records) {
                return Vec::new();
            }
            // Those that lead there: a sword has another count than an arrow.
            let to = self.led_to(&records, last.offset);
            let there: HashSet<u64> = (to.iter())
                .filter(|l| self.kinds.of(l.1) == Some(tie.to))
                .map(|l| l.1)
                .collect();
            if !there.is_empty() {
                let at = |r: &(u64, u64)| r.1 + u64::from(last.offset);
                let words = (self.moment).words_at(&records.iter().map(at).collect::<Vec<_>>());
                let mut leads = words.iter().map(|w| there.contains(w));
                records.retain(|_| leads.next() == Some(true));
            }
            let size = if is_loose {
                self.room(&records).max(last.offset + 8) as usize
            } else {
                self.kinds.kinds[last.kind].size
            };
            (size, Some(last.offset))
        };
        let from = if last.list || self.kinds.kinds[last.kind].table.is_none() {
            0
        } else {
            8
        };
        let at: Vec<u64> = spread(&records, READ).iter().map(|r| r.1).collect();
        // How large a record is that is in no list is not sure.
        let near = if is_listed {
            RECORD
        } else {
            (last.offset as usize + 8).next_multiple_of(16)
        };
        let size = size.min(RECORD).min(near) / 4 * 4;
        let rows = self.moment.gather(&at, size.next_multiple_of(8));
        let next = way.last().and_then(|s| s.next);
        let beside: Vec<Beside> = (from..size)
            .step_by(4)
            .take_while(|&at| !is_heap_header(&rows, at))
            .filter(|&at| {
                let at = at as u32;
                taken != Some(at) && next != Some(at)
            })
            .filter_map(|at| {
                let number = self.number_at(&rows, at)?;
                let is_the_tie = taken.is_none() && {
                    let numbers = (0..rows.len()).map(|i| u64::from(rows.half(i, at)));
                    let link = self.index.link(&self.values.numberings, numbers, None);
                    link.is_some_and(|l| l.to == tie.to)
                };
                (!is_the_tie).then_some(number)
            })
            .collect();
        // With that many it is a thing of its own, such as a face.
        if beside.len() > MOST_BESIDE {
            return Vec::new();
        }
        beside
    }

    /// The records at the other end of a step.
    fn along(&self, step: &Step, records: &Links) -> Links {
        if step.next.is_some() {
            return self
                .parts(records, step.offset)
                .map_or_else(Vec::new, |p| p.1);
        }
        if step.list {
            return self.elements(step.kind, step.offset, records).1;
        }
        let at: Vec<u64> = records
            .iter()
            .map(|r| r.1 + u64::from(step.offset))
            .collect();
        let to = self.moment.words_at(&at);
        records.iter().zip(to).map(|(r, to)| (r.0, to)).collect()
    }

    /// The number at `at` of records, if there is one and it is not the same in all.
    fn number_at(&self, rows: &Rows, at: usize) -> Option<Beside> {
        let good: Vec<usize> = (0..rows.len()).filter(|&i| rows.read[i]).collect();
        if good.len() < FEWEST {
            return None;
        }
        let part = |n: usize, of: f64| n as f64 >= of * good.len() as f64;
        // Bytes that nobody set can hold most of an address.
        let addresses = (good.iter())
            .filter(|&&i| self.moment.place(rows.word(i, at / 8 * 8)).is_somewhere())
            .count();
        let is_number = !part(addresses, 0.1);
        let whole = |i: &usize| f64::from(rows.half(*i, at).cast_signed());
        let decimal = |i: &usize| f64::from(f32::from_bits(rows.half(*i, at)));
        let small = |i: &usize| f64::from(rows.row(*i)[at].cast_signed());
        // An address ends in a multiple of 8, and a byte in front of its rest does not have to.
        let is_odd = |i: &&usize| !rows.row(**i)[at].is_multiple_of(8);
        let tell = |value: &dyn Fn(&usize) -> f64, fits: &dyn Fn(f64) -> bool| {
            let all: Vec<f64> = good.iter().map(value).filter(|&v| fits(v)).collect();
            let different = different(all.iter().map(|v| v.to_bits()));
            let low = all.iter().copied().fold(f64::INFINITY, f64::min);
            let high = all.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            part(all.len(), 0.98).then_some((different, (low, high)))
        };
        // Bytes that nobody set are mostly 0 behind a number of 4 bytes.
        let filled = good.iter().filter(|&&i| rows.half(i, at) != 0).count();
        if self.is_upper_half(rows, &good, at) || at % 8 == 4 && !part(filled, 0.05) {
            return None;
        }
        let (width, is_decimal, (distinct, range)) = if is_number {
            if let Some(found) = tell(&whole, &|v| v.abs() <= 1e6) {
                (4, false, found)
            } else {
                let fits = |v: f64| v == 0.0 || (1e-4..1e7).contains(&v.abs());
                (4, true, tell(&decimal, &fits)?)
            }
        } else if at.is_multiple_of(8) && good.iter().filter(|i| is_odd(i)).count() >= 3 {
            let found = tell(&small, &|v| (-1.0..=100.0).contains(&v))?;
            (1, false, found)
        } else {
            return None;
        };
        (distinct > 1).then_some(Beside {
            offset: at as u32,
            width,
            decimal: is_decimal,
            range,
            distinct,
        })
    }

    /// Whether the numbers are what is left of addresses: the upper half of one, or 0.
    fn is_upper_half(&self, rows: &Rows, good: &[usize], at: usize) -> bool {
        if at % 8 != 4 {
            return false;
        }
        let mut all: Vec<u64> = good.iter().map(|&i| u64::from(rows.half(i, at))).collect();
        all.retain(|&v| v != 0);
        let is_upper = |v: &&u64| {
            let regions = self.moment.live().iter();
            **v > 15 && { regions }.any(|r| (r.start >> 32..=(r.start + r.len) >> 32).contains(*v))
        };
        !all.is_empty() && all.iter().filter(is_upper).count() * 20 >= all.len() * 19
    }
}

/// Whether the size of the next piece of memory stands there, as the heap of Linux keeps it:
/// a multiple of 16 with some low bits set. The record ends before it.
fn is_heap_header(rows: &Rows, at: usize) -> bool {
    let good = (0..rows.len()).filter(|&i| rows.read[i]);
    let is_size = |&i: &usize| {
        let word = rows.word(i, at / 8 * 8);
        (0x20..1 << 30).contains(&word) && matches!(word & 15, 1 | 5)
    };
    at % 16 == 8 && good.clone().filter(is_size).count() * 20 >= good.count() * 19
}
