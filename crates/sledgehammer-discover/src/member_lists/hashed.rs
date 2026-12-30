//! Finds lists whose names are kept only as hashes, by everything else about them.
//!
//! A program that ships without the texts still has the list, so no name helps to find it. What
//! is left is just as clear when many lists are taken together: the places in each list rise,
//! the hashes spread evenly over all numbers, the same member names come back in other types,
//! and every type has another hash.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::find::{size, Length, FAR, FEWEST_BARE, LENGTHS, LONGEST, NEAR, TOO_FAR};
use super::held::{Held, Part};
use super::slots::Sieve;
use super::words::names;
use super::{Found, Layout, Member, Type};

/// Ways to read the lists that are looked at closely.
const CANDIDATES: usize = 40;
/// Lists of each kind that are kept from one stretch of memory, to judge the kind by.
const SAMPLE: usize = 1024;
/// Bytes for each member that few types exceed.
const WIDEST: usize = 200;
/// Bytes of a record that are searched for a place and for a hash.
const RECORD: u64 = 128;

/// How a list holds its entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Form {
    /// The entries stand in the list, one every `step` bytes.
    Rows { step: u64 },
    /// The list holds pointers to records.
    Pointers,
}

/// Where the place of a member stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Place {
    /// In its record, that many bytes from the start.
    Inside(u64),
    /// In a second list, whose pointer stands that many words from the first one.
    Beside(i32),
}

/// One way to read lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Shape {
    form: Form,
    place: Place,
    /// `None` when an empty entry ends the list.
    length: Option<Length>,
    /// Where the hash stands in a record.
    hash: u64,
}

/// A pointer to a list.
#[derive(Debug, Clone, Copy)]
struct Owner {
    at: u64,
    list: u64,
    /// The list of places, when there is one.
    places: u64,
    len: usize,
    /// Its places come in order, as in most lists.
    in_order: bool,
}

/// Whether `x` could be a hash of 32 bits, and no small number, text or round fraction.
fn looks(x: u32) -> bool {
    let bytes = x.to_le_bytes();
    !matches!(bytes[3], 0 | 0xFF)
        && x.trailing_zeros() < 12
        && (7..=25).contains(&x.count_ones())
        && !bytes.iter().all(|b| matches!(b, b' '..=b'~'))
}

/// Whether numbers spread over all values in each of their bytes, as only hashes do.
fn is_even(numbers: &HashSet<u32>) -> bool {
    let wanted = 256.0 * (1.0 - (-(numbers.len() as f64) / 256.0).exp());
    (0..4).all(|b| {
        let seen: HashSet<u8> = numbers.iter().map(|n| n.to_le_bytes()[b]).collect();
        seen.len() as f64 >= wanted * 0.8
    })
}

/// Whether the places come in the order of a type's members.
fn in_order(places: &[u32]) -> bool {
    let rise = places.windows(2).filter(|w| w[0] < w[1]).count();
    places.first().is_some_and(|&p| p < 1 << 16) && rise * 10 >= (places.len() - 1) * 8
}

/// Lists of one shape that passed every check.
struct Checked {
    shape: Shape,
    owners: Vec<Owner>,
    /// Where the type's hash stands from its pointer to the list.
    by_type: i64,
    records: Vec<u64>,
}

pub(super) struct Hashed<'h, 'b> {
    held: &'h Held<'b>,
}

impl<'h, 'b> Hashed<'h, 'b> {
    pub(super) const fn new(held: &'h Held<'b>) -> Self {
        Self { held }
    }

    /// The address that stands at `at`, when it leads to a record.
    fn pointer(&self, at: u64) -> Option<u64> {
        let to = self.held.word(at)?;
        (to.is_multiple_of(4) && self.held.find(to).is_some()).then_some(to)
    }

    fn record(&self, form: Form, list: u64, i: usize) -> Option<u64> {
        match form {
            Form::Rows { step } => Some(list + i as u64 * step),
            Form::Pointers => self.pointer(list + i as u64 * 8),
        }
    }

    fn place(&self, shape: Shape, owner: &Owner, i: usize) -> Option<u32> {
        match shape.place {
            Place::Inside(by) => self
                .held
                .half(self.record(shape.form, owner.list, i)?.checked_add(by)?),
            Place::Beside(_) => self.held.half(owner.places + i as u64 * 4),
        }
    }

    /// The hash of a record; none when half a pointer or a small number stands there.
    fn hash(&self, record: u64, by: u64) -> Option<u32> {
        let at = record + by;
        let word = self.held.word(at & !7);
        let half = self.held.half(at)?;
        (half >> 16 != 0 && word.is_none_or(|w| self.held.find(w).is_none())).then_some(half)
    }

    /// The same, when it [looks](looks) like one. About one real hash in fifty does not.
    fn clear_hash(&self, record: u64, by: u64) -> Option<u32> {
        self.hash(record, by).filter(|&h| looks(h))
    }

    /// Entries up to the first empty one.
    fn until_empty(&self, form: Form, list: u64) -> usize {
        let step = if let Form::Rows { step } = form {
            step
        } else {
            8
        };
        for i in 0..LONGEST {
            let at = list + i as u64 * step;
            let Some(row) = self.held.from(at).and_then(|b| b.get(..step as usize)) else {
                return 0;
            };
            if row.iter().all(|&b| b == 0) {
                return i;
            }
            if form == Form::Pointers && self.pointer(at).is_none() {
                return 0;
            }
        }
        0
    }

    fn len(&self, part: &Part<'_>, i: usize, shape: (Form, Option<Length>), list: u64) -> usize {
        let step = if let Form::Rows { step } = shape.0 {
            step
        } else {
            8
        };
        shape.1.map_or_else(
            || self.until_empty(shape.0, list),
            |how| how.read(part, i, list, step),
        )
    }

    /// The owner at word `i` of `part`, when it has a list of this shape.
    fn owner(&self, part: &Part<'_>, i: usize, shape: Shape) -> Option<Owner> {
        let list = part.at(i);
        if !list.is_multiple_of(4) || self.held.find(list).is_none() {
            return None;
        }
        let places = match shape.place {
            Place::Inside(_) => 0,
            Place::Beside(word) => {
                let at = i.checked_add_signed(word as isize)?;
                (at < part.bytes.len() / 8).then(|| part.at(at))?
            }
        };
        let len = self.len(part, i, (shape.form, shape.length), list);
        let owner = Owner {
            at: part.start + i as u64 * 8,
            list,
            places,
            len,
            in_order: false,
        };
        let in_order = self.fits(shape, &owner)?;
        (len > 0).then_some(Owner { in_order, ..owner })
    }

    /// Whether every entry has another name and another place; then, whether they are in order.
    fn fits(&self, shape: Shape, owner: &Owner) -> Option<bool> {
        let (mut names, mut different) = (HashSet::new(), HashSet::new());
        let mut places = Vec::with_capacity(owner.len);
        let mut clear = 0;
        for i in 0..owner.len {
            let hash = self
                .held
                .half(self.record(shape.form, owner.list, i)? + shape.hash)?;
            let place = self.place(shape, owner, i)?;
            if hash == 0 || place >= FAR || !names.insert(hash) || !different.insert(place) {
                return None;
            }
            clear += usize::from(looks(hash));
            places.push(place);
        }
        (clear * 2 + 1 >= owner.len).then(|| in_order(&places))
    }

    /// Every way to read a list from word `i` of `part` that gives four or more members.
    fn shapes(&self, part: &Part<'_>, i: usize, out: &mut Vec<(Shape, Owner)>) {
        let list = part.at(i);
        if !list.is_multiple_of(4) || self.held.find(list).is_none() {
            return;
        }
        let half = |at: u64| self.held.half(at);
        let mut lengths: Vec<(Option<Length>, usize)> = Vec::new();
        let mut add = |shape: Shape, places: u64, len: usize| {
            let owner = Owner {
                at: part.start + i as u64 * 8,
                list,
                places,
                len,
                in_order: true,
            };
            if self.fits(shape, &owner) == Some(true) {
                out.push((shape, owner));
            }
        };
        let counts = LENGTHS.iter().filter(|l| **l != Length::End);
        if let Some(first) = self.pointer(list) {
            let form = Form::Pointers;
            let (Some(second), Some(third), Some(fourth)) = (
                self.pointer(list + 8),
                self.pointer(list + 16),
                self.pointer(list + 24),
            ) else {
                return;
            };
            let records = [first, second, third, fourth];
            let hashes: Vec<u64> = (0..RECORD)
                .step_by(4)
                .filter(|&by| records.iter().all(|r| self.clear_hash(*r, by).is_some()))
                .collect();
            if hashes.is_empty() {
                return;
            }
            let mut places: Vec<(Place, u64)> = Vec::new();
            for by in [-4, -3, -2, -1, 1, 2, 3, 4] {
                let at = i.checked_add_signed(by as isize);
                let Some(at) = at.filter(|&at| at < part.bytes.len() / 8) else {
                    continue;
                };
                let row = part.at(at);
                let rises = row.is_multiple_of(4)
                    && matches!((half(row), half(row + 4)), (Some(a), Some(b)) if a < 1 << 16 && a < b && b < FAR);
                if rises {
                    places.push((Place::Beside(by), row));
                }
            }
            for by in (0..RECORD).step_by(4) {
                let [a, b, c, d] = records.map(|r| half(r + by).unwrap_or(0));
                if a < b && b < c && c < d && d < FAR {
                    places.push((Place::Inside(by), 0));
                }
            }
            // Cheap to see, and rarely so.
            if places.is_empty() {
                return;
            }
            lengths.push((None, self.until_empty(form, list)));
            for how in counts.chain([&Length::End]) {
                lengths.push((Some(*how), how.read(part, i, list, 8)));
            }
            lengths.retain(|l| l.1 >= 4);
            for &(length, len) in &lengths {
                for &(place, row) in &places {
                    for &hash in &hashes {
                        let shape = Shape {
                            form,
                            place,
                            length,
                            hash,
                        };
                        add(shape, row, len);
                    }
                }
            }
            return;
        }
        for hash in [0, 4, 8] {
            if self.clear_hash(list, hash).is_none() {
                continue;
            }
            for step in (8..=RECORD).step_by(4) {
                let rows = [0, 1, 2, 3].map(|i| list + i * step);
                if hash >= step || rows.iter().any(|r| self.clear_hash(*r, hash).is_none()) {
                    continue;
                }
                let form = Form::Rows { step };
                let rises = |&by: &u64| {
                    let [a, b, c, d] = rows.map(|r| half(r + by).unwrap_or(0));
                    a < b && b < c && c < d && d < FAR
                };
                let places: Vec<u64> = (0..step).step_by(4).filter(rises).collect();
                if places.is_empty() {
                    continue;
                }
                lengths.clear();
                lengths.push((None, self.until_empty(form, list)));
                for how in counts.clone().chain([&Length::End]) {
                    lengths.push((Some(*how), how.read(part, i, list, step)));
                }
                for by in places {
                    for &(length, len) in lengths.iter().filter(|l| l.1 >= 4) {
                        let shape = Shape {
                            form,
                            place: Place::Inside(by),
                            length,
                            hash,
                        };
                        add(shape, 0, len);
                    }
                }
            }
        }
    }

    /// Where the type's own hash stands near its pointer to the list: nearly every owner has
    /// another one there. The closest of the good ones is taken.
    fn type_hash(&self, owners: &[Owner]) -> Option<i64> {
        let mut best: Option<(usize, i64)> = None;
        for by in (-NEAR..=NEAR).step_by(4) {
            let seen: Vec<u32> = (owners.iter())
                .filter_map(|o| self.clear_hash(o.at.wrapping_add_signed(by), 0))
                .collect();
            let different: HashSet<u32> = seen.iter().copied().collect();
            let good = seen.len() * 10 >= owners.len() * 9
                && different.len() * 100 >= seen.len() * 95
                && is_even(&different);
            let better = |(n, at): (usize, i64)| {
                different.len() * 10 > n * 11
                    || (different.len() * 11 > n * 10 && by.abs() < at.abs())
            };
            if good && best.is_none_or(better) {
                best = Some((different.len(), by));
            }
        }
        best.map(|b| b.1)
    }

    /// The size of the types from another record that has the same hash. All those records are
    /// of one class, so they share a pointer to something in the program.
    fn size_elsewhere(&self, types: &BTreeMap<u32, u32>) -> Option<HashMap<u32, u32>> {
        let sieve = Sieve::new(types.keys().map(|&t| t.into()));
        let hits = self.held.scan(|p, words| {
            let part = &self.held.parts()[p];
            let mut out = Vec::new();
            for i in words {
                let word = part.at(i);
                for (by, half) in [(0, word as u32), (4, (word >> 32) as u32)] {
                    if sieve.may_hold(half.into()) && types.contains_key(&half) {
                        out.push((part.start + i as u64 * 8 + by, half));
                    }
                }
            }
            out
        });
        let hits: Vec<(u64, u32)> = hits.into_iter().flatten().collect();
        let mut best: Option<(usize, Vec<(u64, u32)>)> = None;
        for by in (-NEAR..=NEAR).step_by(4) {
            let mut groups: HashMap<u64, Vec<(u64, u32)>> = HashMap::new();
            for &(at, hash) in &hits {
                let from = at.wrapping_add_signed(by);
                if !from.is_multiple_of(8) {
                    continue;
                }
                let Some(word) = self.held.word(from) else {
                    continue;
                };
                let of_program = |(p, _): (usize, usize)| self.held.parts()[p].program;
                if self.held.find(word).is_some_and(of_program) {
                    groups.entry(word).or_default().push((at, hash));
                }
            }
            for group in groups.into_values() {
                let known = group.iter().map(|h| h.1).collect::<HashSet<_>>().len();
                if known * 2 > types.len() && best.as_ref().is_none_or(|b| known > b.0) {
                    best = Some((known, group));
                }
            }
        }
        let records = best?.1;
        let owners: Vec<(u64, usize, Option<u32>)> = (records.iter())
            .map(|&(at, hash)| (at, 2, types.get(&hash).copied()))
            .collect();
        let (by, middle) = size(self.held, &owners, NEAR)?;
        if middle > 3.0 {
            return None;
        }
        let of = |&(at, hash): &(u64, u32)| {
            let size = self.held.half(at.wrapping_add_signed(by))?;
            (size < TOO_FAR).then_some((hash, size))
        };
        Some(records.iter().filter_map(of).collect())
    }

    /// The upper or lower half that belongs to a hash of 64 bits, seen from the half at `by`.
    fn other_half(&self, at: &[u64], by: i64) -> Option<i64> {
        let start = at.first()?.wrapping_add_signed(by);
        let other = if start.is_multiple_of(8) {
            by + 4
        } else {
            by - 4
        };
        let halves: Vec<u32> = (at.iter())
            .filter_map(|a| self.held.half(a.wrapping_add_signed(other)))
            .collect();
        let different: HashSet<u32> = halves.iter().copied().collect();
        let good = halves.iter().filter(|h| looks(**h)).count() * 10 >= at.len() * 9;
        (good && is_even(&different)).then(|| by.min(other))
    }

    /// The lists of one shape that belong to types, or why there are none.
    fn check(&self, shape: Shape, owners: Vec<Owner>) -> Result<Checked, String> {
        // Short lists count where long ones stand.
        let part = |at: u64| self.held.find(at).map(|f| f.0);
        let mut homes: BTreeMap<_, usize> = BTreeMap::new();
        for owner in owners.iter().filter(|o| o.len >= 4 && o.in_order) {
            *homes.entry((part(owner.at), part(owner.list))).or_default() += 1;
        }
        let long: Vec<Owner> = owners
            .iter()
            .copied()
            .filter(|o| o.len >= 4 && o.in_order)
            .collect();
        let by_type = self.type_hash(&long).ok_or("the types have no hash")?;
        let mut seen = HashSet::new();
        let owners: Vec<Owner> = (owners.into_iter())
            .filter(|o| {
                (homes.get(&(part(o.at), part(o.list)))).is_some_and(|&n| n >= 5)
                    && self.hash(o.at.wrapping_add_signed(by_type), 0).is_some()
                    && seen.insert(o.list)
            })
            .collect();

        let records: Vec<u64> = (owners.iter())
            .flat_map(|o| (0..o.len).filter_map(|i| self.record(shape.form, o.list, i)))
            .collect();
        let halves: Vec<u32> = (records.iter())
            .filter_map(|r| self.held.half(r + shape.hash))
            .collect();
        let different: HashSet<u32> = halves.iter().copied().collect();
        if !is_even(&different) {
            return Err("the numbers are no hashes".into());
        }
        if owners.len() < FEWEST_BARE.0 || records.len() < FEWEST_BARE.1 {
            return Err(format!(
                "{} members of {} types",
                records.len(),
                owners.len()
            ));
        }
        if different.len() * 100 > halves.len() * 98 {
            return Err("no name comes back in another type".into());
        }
        let places = || (owners.iter()).flat_map(|o| (0..o.len).map(|i| self.place(shape, o, i)));
        let odd = places().filter(|p| p.is_some_and(|p| p % 2 != 0)).count();
        if odd * 5 > places().count() {
            return Err("too many odd numbers for places".into());
        }
        // Members stand close together, however large the type before them is.
        let long = || owners.iter().filter(|o| o.len >= 4);
        let wide = long().filter(|o| {
            let places = || (0..o.len).filter_map(|i| self.place(shape, o, i));
            let (first, last) = (places().min(), places().max());
            last.zip(first)
                .is_some_and(|(l, f)| (l - f) as usize > WIDEST * o.len)
        });
        if wide.count() * 2 > long().count() {
            return Err("the numbers are too far apart for places".into());
        }
        Ok(Checked {
            shape,
            owners,
            by_type,
            records,
        })
    }

    /// Reads the types of the lists, with their names and sizes.
    fn read(&self, lists: Checked, words: &[String], tell: &dyn Fn(String)) -> Found {
        let Checked {
            shape,
            owners,
            by_type,
            records,
        } = lists;
        let at: Vec<u64> = owners.iter().map(|o| o.at).collect();
        let whole = self.other_half(&records, shape.hash as i64);
        let whole = whole.and_then(|m| Some((self.other_half(&at, by_type)?, m)));
        let bits = if whole.is_some() { 64 } else { 32 };
        let (type_at, member_at) = whole.unwrap_or((by_type, shape.hash as i64));
        let hash = |at: u64| match bits {
            64 => self.held.word(at),
            _ => self.held.half(at).map(u64::from),
        };

        let last = |o: &Owner| (0..o.len).filter_map(|i| self.place(shape, o, i)).max();
        let short_hash = |o: &Owner| self.held.half(o.at.wrapping_add_signed(by_type));
        let lasts: Vec<(u64, usize, Option<u32>)> =
            owners.iter().map(|o| (o.at, o.len, last(o))).collect();
        let near = size(self.held, &lasts, NEAR).filter(|s| s.1 <= 3.0);
        let mut sizes = HashMap::new();
        if let Some((by, _)) = near {
            let of = |o: &Owner| {
                let size = self.held.half(o.at.wrapping_add_signed(by))?;
                (size < TOO_FAR).then_some((short_hash(o)?, size))
            };
            sizes = owners.iter().filter_map(of).collect();
        } else {
            let types = owners
                .iter()
                .filter_map(|o| Some((short_hash(o)?, last(o)?)));
            if let Some(found) = self.size_elsewhere(&types.collect()) {
                sizes = found;
            }
        }

        let hashes: HashSet<u64> = (records.iter().map(|r| r.wrapping_add_signed(member_at)))
            .chain(at.iter().map(|a| a.wrapping_add_signed(type_at)))
            .filter_map(hash)
            .collect();
        let names = names(self.held, words, &hashes, bits, tell);
        let name = |hash: u64| {
            let digits = bits as usize / 4;
            (names.get(&hash).cloned()).unwrap_or_else(|| format!("#{hash:0digits$X}"))
        };
        let mut types: BTreeMap<u64, Type> = BTreeMap::new();
        for owner in &owners {
            let Some(own) = hash(owner.at.wrapping_add_signed(type_at)) else {
                continue;
            };
            let size = short_hash(owner).and_then(|h| sizes.get(&h).copied());
            let of_type = types.entry(own).or_insert_with(|| Type {
                name: name(own),
                size: size.unwrap_or(0),
                members: Vec::new(),
            });
            for i in 0..owner.len {
                let member = Member {
                    name: (self.record(shape.form, owner.list, i))
                        .and_then(|r| hash(r.wrapping_add_signed(member_at)))
                        .map(name)
                        .unwrap_or_default(),
                    place: self.place(shape, owner, i),
                    getter: None,
                    kind: None,
                    kind_size: 0,
                };
                if !of_type.members.contains(&member) {
                    of_type.members.push(member);
                }
            }
        }
        let layout = Layout {
            form: format!(
                "{:?}, places {:?}, hashes of {bits} bits",
                shape.form, shape.place
            ),
            name: member_at.unsigned_abs(),
            place: match shape.place {
                Place::Inside(by) => by as i64,
                Place::Beside(_) => 0,
            },
            length: format!("{:?}", shape.length),
            type_name: type_at,
            type_size: near.map_or(0, |s| s.0),
            kind: None,
        };
        Found {
            good: types.values().filter(|t| t.members.len() > 1).count(),
            types: types.into_values().collect(),
            layout,
            entries: records,
        }
    }

    /// Finds the kind of list with the most types. A program has one such list of its types, and
    /// what else passes are parts of it, read from a wrong end.
    pub(super) fn find(&self, words: &[String], tell: &(dyn Fn(String) + Sync)) -> Option<Found> {
        let votes = self
            .held
            .scan_with_progress("unnamed lists", tell, |p, range| {
                let part = &self.held.parts()[p];
                let mut votes: HashMap<Shape, Vec<Owner>> = HashMap::new();
                let mut shapes = Vec::new();
                for i in range {
                    self.shapes(part, i, &mut shapes);
                    for (shape, owner) in shapes.drain(..) {
                        let lists = votes.entry(shape).or_default();
                        if lists.len() < SAMPLE {
                            lists.push(owner);
                        }
                    }
                }
                votes
            });
        let mut sums: BTreeMap<Shape, Vec<Owner>> = BTreeMap::new();
        for (shape, lists) in votes.into_iter().flatten() {
            sums.entry(shape).or_default().extend(lists);
        }
        let all = sums.len();
        // A big program is full of tables that look like this, but they belong to no type.
        let mut shapes: Vec<(Shape, usize)> = (sums.into_iter())
            .filter_map(|(shape, mut lists)| {
                let mut seen = HashSet::new();
                lists.retain(|o| seen.insert(o.list));
                (lists.len() >= 8 && self.type_hash(&lists).is_some())
                    .then_some((shape, lists.len()))
            })
            .collect();
        tell(format!(
            "{all} ways to read lists without names, {} of them with a hash for each type",
            shapes.len()
        ));
        shapes.sort_by_key(|s| std::cmp::Reverse(s.1));
        shapes.truncate(CANDIDATES);

        let owners = self
            .held
            .scan_with_progress("list owners", tell, |p, range| {
                let part = &self.held.parts()[p];
                let mut out = Vec::new();
                for i in range {
                    for (s, (shape, _)) in shapes.iter().enumerate() {
                        out.extend(self.owner(part, i, *shape).map(|o| (s, o)));
                    }
                }
                out
            });
        let mut of_shape = vec![Vec::new(); shapes.len()];
        for (s, owner) in owners.into_iter().flatten() {
            of_shape[s].push(owner);
        }
        let mut best: Option<Checked> = None;
        for ((shape, _), owners) in shapes.iter().zip(of_shape) {
            match self.check(*shape, owners) {
                Ok(lists) => {
                    tell(format!("{shape:?}: {} types", lists.owners.len()));
                    // Of two that are as good, the hash closest to the start is the record's own.
                    let rank = |l: &Checked| (l.records.len(), std::cmp::Reverse(l.shape.hash));
                    if best.as_ref().is_none_or(|b| rank(&lists) > rank(b)) {
                        best = Some(lists);
                    }
                }
                Err(why) => tell(format!("{shape:?} left out: {why}")),
            }
        }
        best.map(|lists| {
            tell("matching names to records".into());
            self.read(lists, words, tell)
        })
    }
}
