//! Finds the lists: what an entry looks like, who owns a list, and what the owner is called.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::getters;
use super::held::{in_parallel, Held, Part};
use super::slots::{Sieve, Slots};
use super::{Found, Layout, Member, Program, Type};

/// Longest list of members.
pub(super) const LONGEST: usize = 4000;
/// Layouts that are looked at closely.
const CANDIDATES: usize = 60;
/// Largest place that a layout is recognised by.
pub(super) const FAR: u32 = 1 << 20;
/// Largest place or size at all.
pub(super) const TOO_FAR: u32 = 1 << 24;
/// Bytes on each side of a pointer that are searched for a name and a size.
pub(super) const NEAR: i64 = 160;
/// The same around a pointer to a list that ends with an empty entry. Such a pointer is one of
/// many things in a record that somebody wrote by hand, so it can stand further from the name.
const NEAR_BARE: i64 = 256;
/// Entries of a list that is no accident, and lists that make a place known for them.
const CLEAR: usize = 3;
/// Bytes of an owner that can stand before its list.
const BODY: u64 = 512;
/// Fewest types that a layout has to give.
const FEWEST: usize = 5;
/// Fewest types and members when nothing tells the size of a type.
pub(super) const FEWEST_BARE: (usize, usize) = (30, 150);

/// How a list holds its entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Form {
    /// The entries stand in the list, one every `step` bytes.
    Rows { step: u64 },
    /// The list holds pointers to records, which have their name at `name`.
    Pointers { name: u64 },
    /// The entries hold a name and a pointer to a record, that many bytes from the name.
    Pairs { step: u64, record: i64 },
}

impl Form {
    const fn step(self) -> u64 {
        match self {
            Self::Rows { step } | Self::Pairs { step, .. } => step,
            Self::Pointers { .. } => 8,
        }
    }
}

const fn plus(address: u64, by: i64) -> u64 {
    address.wrapping_add_signed(by)
}

/// The start of a list that has `names` in every entry.
#[derive(Debug, Clone, Copy)]
struct List {
    /// Address of the first name, or of the first pointer.
    at: u64,
    len: usize,
    /// It is in the order of its names, so its places can come in any order.
    by_name: bool,
}

/// What an entry looks like: the form, and where the place stands from the name of a row or
/// the start of a record.
type Shape = (Form, i64);

/// How the owner tells the length of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Length {
    /// The next word points behind the last entry.
    End,
    /// A number, that many words from the pointer, in its lower or upper half.
    Count { word: i32, upper: bool },
    /// The same with the number of the last entry, where the first is number 0.
    Last { word: i32, upper: bool },
    /// It does not: the list ends with an empty entry.
    Empty,
}

impl Length {
    /// The length of the list at `start`, from the words around the pointer to it, which is word
    /// `i` of its part; 0 when they tell none.
    pub(super) fn read(self, part: &Part<'_>, i: usize, start: u64, step: u64) -> usize {
        let word = |by: i32| {
            let at = i.checked_add_signed(by as isize)?;
            (at < part.bytes.len() / 8).then(|| part.at(at))
        };
        let half = |by, upper| word(by).map(|w| if upper { w >> 32 } else { w & 0xFFFF_FFFF });
        let len = match self {
            Self::End => word(1)
                .and_then(|end| end.checked_sub(start))
                .filter(|bytes| bytes.is_multiple_of(step))
                .map(|bytes| bytes / step),
            Self::Count { word: by, upper } => half(by, upper),
            // A list of one says too little for a zero to be its last number.
            Self::Last { word: by, upper } => half(by, upper).filter(|&n| n > 0).map(|n| n + 1),
            Self::Empty => None,
        };
        len.filter(|&len| (1..=LONGEST as u64).contains(&len))
            .unwrap_or(0) as usize
    }
}

pub(super) const LENGTHS: [Length; 29] = {
    let mut all = [Length::End; 29];
    let mut i = 0;
    while i < 14 {
        let word = [1, -1, 2, -2, 3, -3, 4][i / 2];
        let upper = i % 2 == 1;
        all[i + 1] = Length::Count { word, upper };
        all[i + 15] = Length::Last { word, upper };
        i += 1;
    }
    all
};

/// A pointer to a list together with its length.
#[derive(Debug, Clone, Copy)]
struct Owner {
    at: u64,
    /// The start of the list.
    list: u64,
    len: usize,
}

pub(super) struct Finder<'h, 'b> {
    slots: Slots<'h, 'b>,
    program: Option<Program<'h>>,
}

/// Whether the numbers can be the places of members: they rise, by steps of different length,
/// and most are aligned.
fn are_places(values: &[u32]) -> bool {
    let (Some(first), Some(last)) = (values.first(), values.last()) else {
        return false;
    };
    let rise = values.windows(2).all(|w| w[0] < w[1]);
    let steps: BTreeSet<u32> = values.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    let aligned = values[1..].iter().filter(|v| v.is_multiple_of(4)).count();
    rise && *first < 1 << 16 && *last < FAR && steps.len() >= 2 && aligned * 2 >= values.len() - 1
}

const fn near(how: Length) -> i64 {
    match how {
        Length::Empty => NEAR_BARE,
        _ => NEAR,
    }
}

/// Where the size stands: never below the last place, and close to it. Also how many times
/// larger than the last place it is, in the middle.
///
/// Each owner comes with its address, the length of its list and the last place in it.
pub(super) fn size(
    held: &Held<'_>,
    owners: &[(u64, usize, Option<u32>)],
    near: i64,
) -> Option<(i64, f64)> {
    // Of lists that only a zero ends, more turn out to be something else.
    let share = if near == NEAR { 85 } else { 65 };
    let mut best: Option<(i64, f64)> = None;
    for by in (-near..=near).step_by(4) {
        let mut sizes = BTreeSet::new();
        let mut ratios = Vec::new();
        let mut all = 0;
        for &(at, _, last) in owners.iter().filter(|o| o.1 > 1) {
            let (Some(last), Some(size)) = (last, held.half(plus(at, by))) else {
                continue;
            };
            all += 1;
            if size > last && size < TOO_FAR {
                ratios.push((f64::from(size) + 16.0) / (f64::from(last) + 16.0));
                sizes.insert(size);
            }
        }
        if all <= 5 || ratios.len() * 100 < all * share || sizes.len() <= 5 {
            continue;
        }
        ratios.sort_unstable_by(f64::total_cmp);
        let middle = ratios[ratios.len() / 2];
        if best.is_none_or(|b| middle < b.1) {
            best = Some((by, middle));
        }
    }
    best
}

impl<'h, 'b> Finder<'h, 'b> {
    pub(super) const fn new(slots: Slots<'h, 'b>, program: Option<Program<'h>>) -> Self {
        Self { slots, program }
    }

    const fn held(&self) -> &'h Held<'b> {
        self.slots.held
    }

    /// Where the name of entry `i` stands, and the record that its place is counted from.
    fn entry(&self, form: Form, first: u64, i: usize) -> Option<(u64, u64)> {
        let at = first + i as u64 * form.step();
        match form {
            Form::Rows { .. } => Some((at, at)),
            Form::Pointers { name } => {
                let record = self.held().word(at)?;
                Some((record.wrapping_add(name), record))
            }
            Form::Pairs { record, .. } => Some((at, self.held().word(plus(at, record))?)),
        }
    }

    fn numbers(&self, (form, place): Shape, list: &List) -> Option<Vec<u32>> {
        (0..list.len)
            .map(|i| {
                let (_, record) = self.entry(form, list.at, i)?;
                self.held().half(plus(record, place))
            })
            .collect()
    }

    /// Whether what stands at `place` looks like the places of the members of `list`.
    fn fits(&self, shape: Shape, list: &List) -> bool {
        let Some(mut numbers) = self.numbers(shape, list) else {
            return false;
        };
        if list.by_name {
            numbers.sort_unstable();
            // Some members have no place, which leaves nothing or a mark there.
            let all = numbers.len();
            numbers.retain(|&n| n < FAR);
            if numbers.windows(2).any(|w| w[0] == w[1] && w[0] != 0) {
                return false;
            }
            numbers.dedup();
            if numbers.len() < 4 || numbers.len() * 2 < all {
                return false;
            }
        }
        are_places(&numbers) && !self.are_addresses(shape, list)
    }

    /// Whether the numbers at the place of `shape` are halves of addresses. Those of texts that
    /// stand one behind the other rise as well.
    fn are_addresses(&self, (form, place): Shape, list: &List) -> bool {
        let is_address = |&i: &usize| {
            let record = self.entry(form, list.at, i).map(|e| e.1);
            let word = record.and_then(|r| self.held().word(plus(r, place) & !7));
            word.is_some_and(|w| self.held().find(w).is_some())
        };
        (0..list.len).filter(is_address).count() * 2 > list.len
    }

    /// Whether the names of a list are in order: as texts, or by their hashes.
    fn by_name(&self, names: &[u64]) -> bool {
        let words = || names.iter().filter_map(|&n| self.held().word(n));
        if words().all(|w| w >> 47 != 0) {
            return words().is_sorted();
        }
        names.iter().filter_map(|&n| self.slots.name(n)).is_sorted()
    }

    /// Lists whose names stand at the same distance from each other.
    fn rows(&self) -> Vec<(u64, List)> {
        let all = self.slots.all();
        let steps: Vec<u64> = (2..=32).map(|i| i * 8).collect();
        in_parallel(steps.len(), |s| {
            let step = steps[s];
            let mut out = Vec::new();
            for &at in &all {
                if self.slots.is_name(at.wrapping_sub(step)) {
                    continue;
                }
                let is_name = |i: usize| self.slots.is_name(at + i as u64 * step);
                let len = (1..LONGEST).find(|&i| !is_name(i)).unwrap_or(LONGEST);
                if len < 4 {
                    continue;
                }
                let names: Vec<u64> = (0..len as u64).map(|i| at + i * step).collect();
                let words: HashSet<_> = names.iter().map(|&n| self.held().word(n)).collect();
                if words.len() < len || names.iter().any(|&n| self.slots.member(n).is_none()) {
                    continue;
                }
                let by_name = self.by_name(&names);
                out.push((step, List { at, len, by_name }));
            }
            out
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// Lists of pointers to records that have their name at the same place.
    fn pointers(&self) -> Vec<(u64, List)> {
        let runs = self.slots.pointer_runs();
        in_parallel(runs.len(), |r| {
            let (start, len) = runs[r];
            let len = len.min(LONGEST);
            let records: Vec<u64> = (0..len as u64)
                .filter_map(|i| self.held().word(start + i * 8))
                .collect();
            let mut out = Vec::new();
            for name in (0..=120).step_by(8) {
                let mut from = 0;
                while from < records.len() {
                    let mut seen = HashSet::new();
                    let entries = records[from..].iter();
                    let len = entries
                        .take_while(|&&r| {
                            self.slots.member(r + name).is_some_and(|n| seen.insert(n))
                        })
                        .count();
                    if len >= 4 {
                        let names: Vec<u64> =
                            records[from..from + len].iter().map(|r| r + name).collect();
                        let at = start + from as u64 * 8;
                        let by_name = self.by_name(&names);
                        out.push((name, List { at, len, by_name }));
                    }
                    from += len.max(1);
                }
            }
            out
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// Every way to read these lists that gives places, with how much speaks for it.
    fn shapes(&self, of: Form, lists: &[&List]) -> Vec<(Shape, f64, usize)> {
        let votes = in_parallel(lists.len(), |l| {
            let list = lists[l];
            let mut out: Vec<Shape> = Vec::new();
            match of {
                Form::Rows { step } => {
                    let step = step as i64;
                    // Behind the name itself, which can be a hash.
                    let places = (8 - step..=step - 4)
                        .step_by(4)
                        .filter(|p| ![0, 4].contains(p));
                    out.extend(places.map(|p| (of, p)));
                    for record in (8 - step..step).step_by(8).filter(|&r| r != 0) {
                        let form = Form::Pairs {
                            step: step as u64,
                            record,
                        };
                        let records: Option<HashSet<u64>> = (0..list.len)
                            .map(|i| self.entry(form, list.at, i).map(|e| e.1))
                            .collect();
                        let is_record =
                            |&r: &u64| r.is_multiple_of(8) && self.held().find(r).is_some();
                        if records.is_some_and(|r| r.len() == list.len && r.iter().all(is_record)) {
                            out.extend((0..=252).step_by(4).map(|p| (form, p)));
                        }
                    }
                }
                Form::Pointers { name } => {
                    let name = name as i64;
                    let places = (0..=252)
                        .step_by(4)
                        .filter(|p| ![name, name + 4].contains(p));
                    out.extend(places.map(|p| (of, p)));
                }
                Form::Pairs { .. } => {}
            }
            out.retain(|&shape| self.fits(shape, list));
            out.into_iter()
                .map(|s| (s, list.len.min(20) as f64))
                .collect::<Vec<_>>()
        });
        let mut sums: BTreeMap<Shape, (f64, usize)> = BTreeMap::new();
        for (shape, weight) in votes.into_iter().flatten() {
            let sum = sums.entry(shape).or_default();
            sum.0 += weight;
            sum.1 += 1;
        }
        sums.into_iter().map(|(s, (w, n))| (s, w, n)).collect()
    }

    /// Entries of the list at `list` up to an empty one, when it starts there.
    fn until_empty(&self, form: Form, list: u64, name: u64) -> usize {
        let step = form.step();
        let is_entry = |at: u64| match form {
            Form::Pointers { .. } => {
                (self.entry(form, at, 0)).is_some_and(|(n, _)| self.slots.listed(n).is_some())
            }
            _ => self.slots.listed(at).is_some(),
        };
        let first = list + name;
        if !is_entry(first) || is_entry(first.wrapping_sub(step)) {
            return 0;
        }
        let ends = |&i: &usize| {
            self.held()
                .word(first + i as u64 * step)
                .is_none_or(|w| w == 0)
        };
        let len = (1..LONGEST).find(ends).unwrap_or(0);
        // It has to be a zero, and not the end of what is held.
        let end = self.held().word(first + len as u64 * step);
        if end == Some(0) {
            len
        } else {
            0
        }
    }

    /// For each shape: where the name stands in a row, and how the length is told, from the
    /// lists that are known to fit.
    fn ways(&self, shapes: &[Shape], lists: &[Vec<&List>]) -> Vec<Option<(u64, Length)>> {
        let mut starts: HashMap<u64, Vec<(u32, u32, u64)>> = HashMap::new();
        for (s, &(form, place)) in shapes.iter().enumerate() {
            // What an entry holds has to stand in it, and not in the one before or behind it.
            let (held, step) = match form {
                Form::Pointers { .. } => (0, 8),
                Form::Rows { step } => (place, step as i64),
                Form::Pairs { step, record } => (record, step as i64),
            };
            let names: Vec<u64> = (0..step)
                .step_by(8)
                .filter(|name| (0..step).contains(&(name + held)))
                .map(|name| name as u64)
                .collect();
            for list in &lists[s] {
                for &name in &names {
                    let at = list.at - name;
                    let to = (s as u32, list.len as u32, name);
                    starts.entry(at).or_default().push(to);
                }
            }
        }
        let sieve = Sieve::new(starts.keys().copied());
        let found = self.held().scan(|p, words| {
            let part = &self.held().parts()[p];
            let mut seen: HashMap<(u32, u64, Length), usize> = HashMap::new();
            for i in words {
                let start = part.at(i);
                if start == 0 || !sieve.may_hold(start) {
                    continue;
                }
                for &(s, len, name) in starts.get(&start).into_iter().flatten() {
                    let step = shapes[s as usize].0.step();
                    let how = LENGTHS
                        .into_iter()
                        .find(|&how| how.read(part, i, start, step) == len as usize);
                    let ended = || {
                        let (form, _) = shapes[s as usize];
                        !matches!(form, Form::Pairs { .. })
                            && self.until_empty(form, start, name) == len as usize
                    };
                    if let Some(how) = how.or_else(|| ended().then_some(Length::Empty)) {
                        *seen.entry((s, name, how)).or_default() += 1;
                    }
                }
            }
            seen
        });
        let mut sums: BTreeMap<(u32, u64, Length), usize> = BTreeMap::new();
        for (key, n) in found.into_iter().flatten() {
            *sums.entry(key).or_default() += n;
        }
        let mut best = vec![None; shapes.len()];
        let mut most = vec![0; shapes.len()];
        for ((s, name, how), n) in sums {
            // Whatever points to such a list has none that tells its length, so this counts
            // for less than a length that is right.
            let n = if how == Length::Empty { n / 4 } else { n };
            if n > most[s as usize] {
                most[s as usize] = n;
                best[s as usize] = Some((name, how));
            }
        }
        best
    }

    /// Whether `len` entries from `first` all have a name, and most a place.
    fn is_list(&self, (form, place): Shape, first: u64, len: usize) -> bool {
        let mut names = HashSet::new();
        let (mut unknown, mut placed, mut up, mut last) = (0, 0, 0, None);
        let mut hashes = 0;
        for i in 0..len {
            let Some((name, record)) = self.entry(form, first, i) else {
                return false;
            };
            let Some(word) = self.held().word(name) else {
                return false;
            };
            hashes += usize::from(self.slots.is_hash(word));
            match self.slots.listed(name) {
                Some(text) if names.insert(text) => {}
                Some(_) => return false,
                // The hash of a name that stands nowhere.
                None if word >> 47 != 0 => unknown += 1,
                None => return false,
            }
            if unknown > 1.max(len / 10) {
                return false;
            }
            let Some(number) = self.held().half(plus(record, place)) else {
                return false;
            };
            placed += usize::from(number < TOO_FAR);
            up += usize::from(last.is_some_and(|l| number >= l));
            last = Some(number);
        }
        if hashes > 0 && hashes + unknown == len {
            // That such a number has a text says enough. Places can be missing.
            return true;
        }
        if unknown * 10 > len {
            return false;
        }
        if matches!(form, Form::Pairs { .. }) {
            return placed * 2 >= len;
        }
        placed == len && up * 10 >= (len - 1) * 8
    }

    /// Every pointer to a list, by shape.
    fn owners(&self, shapes: &[Shape], ways: &[Option<(u64, Length)>]) -> Vec<Vec<Owner>> {
        let found = self.held().scan(|p, words| {
            let part = &self.held().parts()[p];
            let mut out = Vec::new();
            for i in words {
                let list = part.at(i);
                if !list.is_multiple_of(8) || self.held().find(list).is_none() {
                    continue;
                }
                for (s, way) in ways.iter().enumerate() {
                    let Some((name, how)) = *way else { continue };
                    let form = shapes[s].0;
                    let len = match how {
                        Length::Empty => self.until_empty(form, list, name),
                        _ => how.read(part, i, list, form.step()),
                    };
                    if len > 0 && self.is_list(shapes[s], list + name, len) {
                        let at = part.start + i as u64 * 8;
                        out.push((s, Owner { at, list, len }));
                    }
                }
            }
            out
        });
        let mut owners = vec![Vec::new(); shapes.len()];
        for (s, owner) in found.into_iter().flatten() {
            owners[s].push(owner);
        }
        for (owners, way) in owners.iter_mut().zip(ways) {
            if way.is_some_and(|w| w.1 == Length::Empty) {
                self.keep_clear(owners);
            }
        }
        owners
    }

    /// Any text with a zero somewhere behind it is a list of one entry, when only a zero ends a
    /// list. So short ones count only where the long ones stand.
    fn keep_clear(&self, owners: &mut Vec<Owner>) {
        let part = |at: u64| self.held().find(at).map(|f| f.0);
        let home = |o: &Owner| (part(o.at), part(o.list));
        let mut homes: HashMap<_, usize> = HashMap::new();
        for owner in owners.iter().filter(|o| o.len >= CLEAR) {
            *homes.entry(home(owner)).or_default() += 1;
        }
        owners.retain(|o| o.len >= CLEAR || homes.get(&home(o)).is_some_and(|&n| n >= CLEAR));
    }

    /// The place near each of `at` that has the most different names, and how many. Where two
    /// are about as good, one of them belongs to a neighbour, and the closer one is taken.
    fn label(&self, at: &[u64], near: i64) -> (i64, usize) {
        let counts: Vec<(i64, usize)> = (-near..=near)
            .step_by(8)
            // The pointer itself is no name, also when what it leads to can be read as one.
            .filter(|&by| by != 0)
            .map(|by| {
                let names = at.iter().filter_map(|&a| self.slots.name(plus(a, by)));
                (by, names.collect::<HashSet<&str>>().len())
            })
            .collect();
        let most = counts.iter().map(|c| c.1).max().unwrap_or(0);
        let good = counts.into_iter().filter(|c| c.1 * 10 >= most * 9);
        let Some(near) = good.clone().min_by_key(|c| c.0.abs()) else {
            return (0, 0);
        };
        // A name can stand there twice, as a text and as its hash. Not every hash has a text.
        let same = |by: i64| {
            let name = |a: u64, by| self.slots.name(plus(a, by));
            let both = (at.iter()).filter_map(|&a| Some((name(a, near.0)?, name(a, by)?)));
            let (all, same) = both.fold((0, 0), |n, (x, y)| (n.0 + 1, n.1 + usize::from(x == y)));
            all > 0 && same * 100 >= all * 99
        };
        let twice = good.filter(|c| c.1 > near.1 && same(c.0));
        twice.max_by_key(|c| c.1).unwrap_or(near)
    }

    /// For the shapes whose owners have no name: who points to an owner and has one. Gives the
    /// owners as seen from there, with the distance of the name. Owners that lie side by side
    /// can lead to the names of their neighbours, so there can be more than one answer.
    fn one_up(&self, owners: &[&[Owner]]) -> Vec<Vec<(i64, usize, Vec<Owner>)>> {
        let mut starts: HashMap<u64, Vec<(u32, u32, u64)>> = HashMap::new();
        for (s, owners) in owners.iter().enumerate() {
            for (o, owner) in owners.iter().enumerate() {
                for by in (0..=BODY).step_by(8) {
                    let to = (s as u32, o as u32, by);
                    starts
                        .entry(owner.at.wrapping_sub(by))
                        .or_default()
                        .push(to);
                }
            }
        }
        let sieve = Sieve::new(starts.keys().copied());
        let found = self.held().scan(|p, words| {
            let part = &self.held().parts()[p];
            let mut out = Vec::new();
            for i in words {
                let to = part.at(i);
                if to != 0 && sieve.may_hold(to) {
                    let at = part.start + i as u64 * 8;
                    let known = starts.get(&to).into_iter().flatten();
                    out.extend(known.map(|&(s, o, by)| ((s, by), (at, o))));
                }
            }
            out
        });
        let mut groups: BTreeMap<(u32, u64), Vec<(u64, u32)>> = BTreeMap::new();
        for (key, holder) in found.into_iter().flatten() {
            groups.entry(key).or_default().push(holder);
        }
        let groups: Vec<_> = groups.into_iter().filter(|g| g.1.len() < 200_000).collect();
        let labels = in_parallel(groups.len(), |g| {
            let at: Vec<u64> = groups[g].1.iter().map(|h| h.0).collect();
            self.label(&at, NEAR)
        });
        let mut most = vec![0; owners.len()];
        for (((s, _), _), (_, names)) in groups.iter().zip(&labels) {
            most[*s as usize] = most[*s as usize].max(*names);
        }
        let mut out = vec![Vec::new(); owners.len()];
        for (((s, _), holders), (by, names)) in groups.iter().zip(labels) {
            let s = *s as usize;
            if names > 1 && names * 10 >= most[s] * 8 && out[s].len() < 8 {
                let holders = self.pointed_back(holders, owners[s], by);
                // Without the others it is clearer where the name stands.
                let at: Vec<u64> = holders.iter().map(|h| h.0).collect();
                let (by, names) = self.label(&at, NEAR);
                let up = holders.iter().map(|&(at, o)| Owner {
                    at,
                    ..owners[s][o as usize]
                });
                out[s].push((by, names, up.collect()));
            }
        }
        out
    }

    /// Of the records that lead to an owner, those that it points back to, when nearly every
    /// owner does so from the same place. The others belong to something else that uses the
    /// type. `holders` are addresses with the number of the owner, and `name` is where the name
    /// stands from there.
    fn pointed_back(&self, holders: &[(u64, u32)], owners: &[Owner], name: i64) -> Vec<(u64, u32)> {
        let named: Vec<(u64, u32)> = (holders.iter().copied())
            .filter(|h| self.slots.of_type(plus(h.0, name)).is_some())
            .collect();
        let all: HashSet<u32> = named.iter().map(|h| h.1).collect();
        // From which place of the owner, and to which one of the record.
        let mut votes: BTreeMap<(i64, i64), HashSet<u32>> = BTreeMap::new();
        for &(at, o) in &named {
            for from in (-(BODY as i64)..=NEAR).step_by(8) {
                let Some(word) = self.held().word(plus(owners[o as usize].at, from)) else {
                    continue;
                };
                let to = word.wrapping_sub(at).cast_signed();
                if (-NEAR..=NEAR).contains(&to) {
                    votes.entry((from, to)).or_default().insert(o);
                }
            }
        }
        let best = votes.into_iter().max_by_key(|v| v.1.len());
        match best {
            Some(((from, to), known)) if known.len() * 10 >= all.len() * 9 => {
                let back = |h: &(u64, u32)| {
                    self.held().word(plus(owners[h.1 as usize].at, from)) == Some(plus(h.0, to))
                };
                holders.iter().copied().filter(back).collect()
            }
            _ => holders.to_vec(),
        }
    }

    /// The largest place in the list of `owner`.
    fn last(&self, shape: Shape, name: u64, owner: &Owner) -> Option<u32> {
        (0..owner.len)
            .filter_map(|i| {
                let (_, record) = self.entry(shape.0, owner.list + name, i)?;
                self.held().half(plus(record, shape.1)).filter(|&n| n < FAR)
            })
            .max()
    }

    /// Where a record says what kind of value it has: a pointer to another record, and the
    /// distance of the name there. `types` are the types of the list with their sizes, and
    /// `to_size` is how far the size stands from the name in them.
    fn kind(
        &self,
        records: &[u64],
        types: &HashMap<&str, u32>,
        to_size: i64,
    ) -> Option<(i64, i64)> {
        let sample: Vec<u64> = (records.iter().copied())
            .step_by(records.len().div_ceil(2000).max(1))
            .collect();
        let mut best = ((0, 0), None);
        for at in (0..=120).step_by(8) {
            for name in (0..=64).step_by(8) {
                let names: Vec<(&str, u64)> = sample
                    .iter()
                    .filter_map(|&r| self.held().word(plus(r, at)))
                    .filter(|&p| p >> 47 == 0 && self.held().find(p).is_some())
                    .filter_map(|p| Some((self.slots.name(plus(p, name))?, p)))
                    .collect();
                let different: HashSet<&str> = names.iter().map(|n| n.0).collect();
                let known = different.iter().filter(|n| types.contains_key(*n)).count();
                let same = |&&(n, p): &&(&str, u64)| {
                    let size = self.held().half(plus(p, name + to_size));
                    size.is_some() && size.as_ref() == types.get(n)
                };
                let score = (names.len(), names.iter().filter(same).count());
                // A kind is shared by many members, and some kinds are types of the list.
                let fits = names.len() * 10 > sample.len()
                    && different.len() >= 3
                    && different.len() * 2 < names.len()
                    && known >= 3;
                if fits && score > best.0 {
                    best = (score, Some((at, name)));
                }
            }
        }
        best.1
    }

    /// Reads the types of one shape, or says why it is none.
    fn read(
        &self,
        shape: Shape,
        (name, how): (u64, Length),
        by_name: i64,
        owners: &[Owner],
    ) -> Result<Found, String> {
        let mut owners: Vec<(Owner, Option<u32>)> = owners
            .iter()
            .filter(|o| self.slots.of_type(plus(o.at, by_name)).is_some())
            .map(|o| (*o, self.last(shape, name, o)))
            .collect();
        // Only a zero ends such a list, so many other things look like a short one.
        let bare = how == Length::Empty;
        let long = owners.iter().filter(|o| o.0.len >= CLEAR).count();
        if long * if bare { 5 } else { 3 } < owners.len() {
            return Err(format!("only {long} of {} lists are long", owners.len()));
        }
        // The short ones are judged by what the long ones show.
        let lasts: Vec<_> = (owners.iter())
            .filter(|(o, _)| !bare || o.len >= CLEAR)
            .map(|(o, last)| (o.at, o.len, *last))
            .collect();
        let by_size = match size(self.held(), &lasts, near(how)) {
            Some((by, middle)) if middle <= 3.0 => Some(by),
            // Programs with such lists often keep no size. Then it takes more types to be sure.
            _ if bare => None,
            Some(_) => return Err("the size does not belong to the lists".into()),
            None => return Err("no size fits the lists".into()),
        };
        if bare {
            owners.retain(|(o, last)| {
                let name = self.slots.of_type(plus(o.at, by_name)).unwrap_or_default();
                // Half an address would leave a lot of room behind the last member.
                let fits = |size: u32, last: u32| size > last && size - last < 1 << 16;
                let holds = by_size.is_none_or(|by| {
                    let size = self.held().half(plus(o.at, by));
                    size.zip(*last).is_some_and(|(size, last)| fits(size, last))
                });
                last.is_some() && holds && (o.len >= CLEAR || name.len() > 2 && !name.contains(' '))
            });
        }
        let mut same = 0;
        let mut entries = Vec::new();
        let mut types: BTreeMap<(&str, u32), BTreeMap<u64, Member>> = BTreeMap::new();
        for (owner, _) in &owners {
            let Some(text) = self.slots.of_type(plus(owner.at, by_name)) else {
                continue;
            };
            let size = by_size.and_then(|by| self.held().half(plus(owner.at, by)));
            let size = size.unwrap_or(0);
            let size = if size < TOO_FAR { size } else { 0 };
            same += usize::from(size as usize == text.len());
            let members = types.entry((text, size)).or_default();
            for i in 0..owner.len {
                let Some((at, record)) = self.entry(shape.0, owner.list + name, i) else {
                    continue;
                };
                let place = self.held().half(plus(record, shape.1));
                let row = owner.list + i as u64 * shape.0.step();
                entries.extend([if at == record { row } else { record }, at]);
                members.entry(record).or_insert_with(|| Member {
                    name: self.slots.listed(at).unwrap_or_default().into(),
                    place: place.filter(|&p| p < FAR),
                    getter: None,
                    kind: None,
                    kind_size: 0,
                });
            }
        }
        if same * 3 > owners.len() {
            return Err("the size is the length of the name".into());
        }
        let (mut placed, mut places) = (0, 0);
        for members in types.values().filter(|m| m.len() >= 3) {
            // What has no place of its own can have a zero there.
            let all = || members.values().filter_map(|m| m.place).filter(|&p| p > 0);
            placed += all().count();
            places += all().collect::<HashSet<u32>>().len();
        }
        if places * 5 < placed * 3 {
            return Err("many members would share a place".into());
        }
        // Where only a zero ends a list, a size can fit by chance, and little else shows that the
        // numbers are places.
        let many = || types.values().filter(|m| m.len() > 1);
        let apart = many().filter(|members| {
            let mut seen = HashSet::new();
            let mut places = members.values().filter_map(|m| m.place).filter(|&p| p > 0);
            places.all(|p| seen.insert(p))
        });
        let least = if by_size.is_some() { 8 } else { 9 };
        let (apart, many) = (apart.count(), many().count());
        if bare && apart * 10 < many * least {
            return Err(format!(
                "members share a place in {} of {many} types",
                many - apart
            ));
        }
        // Every second name of an enumeration, say, comes with 0, 2 and 4.
        let steps = types.values().filter(|m| m.len() >= CLEAR).map(|members| {
            let places: BTreeSet<u32> = members.values().filter_map(|m| m.place).collect();
            let places: Vec<u32> = places.into_iter().collect();
            let steps: HashSet<u32> = places.windows(2).map(|w| w[1] - w[0]).collect();
            steps.len() < 2
        });
        let steps: Vec<bool> = steps.collect();
        if by_size.is_none() && steps.iter().filter(|&&even| even).count() * 2 > steps.len() {
            return Err("the numbers only count the names".into());
        }
        let names = || types.values().flat_map(|m| m.values().map(|m| &m.name));
        if names().collect::<HashSet<_>>().len() * 5 < names().count() * 2 {
            return Err("the same few names stand everywhere".into());
        }
        let words = names().filter(|n| n.len() > 2).count();
        let type_words = types.keys().filter(|t| t.0.len() > 2).count();
        if words * 2 < names().count() || type_words * 2 < types.len() {
            return Err("most names have one or two letters".into());
        }
        let sizes: BTreeSet<u32> = types.keys().map(|t| t.1).collect();
        let good = types
            .iter()
            .filter(|((_, size), members)| {
                let last = members.values().filter_map(|m| m.place).max();
                members.len() > 1 && (last < Some(*size) || by_size.is_none())
            })
            .count();
        let long = types.values().filter(|m| m.len() > 1).count();
        if good * 5 < long * 3 {
            return Err(format!("only {good} of {long} types hold their members"));
        }
        let all: usize = types.values().map(BTreeMap::len).sum();
        if by_size.is_none() && (good < FEWEST_BARE.0 || all < FEWEST_BARE.1) {
            return Err(format!("no size fits the lists of {good} types"));
        }
        if by_size.is_some() && (good < FEWEST || sizes.len() < 12.min(good / 5)) {
            return Err(format!("{} sizes for {good} types", sizes.len()));
        }

        if let Some(program) = self.program {
            let mut missing: Vec<getters::Missing<'_>> = types
                .iter_mut()
                .flat_map(|(&(_, size), m)| m.iter_mut().map(move |(&record, m)| (record, size, m)))
                .filter(|(_, _, m)| m.place.is_none())
                .collect();
            getters::fill(self.held(), program, &mut missing);
        }

        let records: Vec<u64> = types.values().flat_map(|m| m.keys().copied()).collect();
        let sizes: HashMap<&str, u32> = types.keys().copied().collect();
        let kind = by_size.and_then(|by| self.kind(&records, &sizes, by - by_name));
        if let (Some((at, to_name)), Some(by_size)) = (kind, by_size) {
            let to_size = to_name + by_size - by_name;
            for (record, member) in types.values_mut().flatten() {
                let Some(kind) = self.held().word(plus(*record, at)) else {
                    continue;
                };
                member.kind = self.slots.of_type(plus(kind, to_name)).map(Into::into);
                if member.kind.is_some() {
                    let size = self.held().half(plus(kind, to_size));
                    member.kind_size = size.filter(|&s| s < TOO_FAR).unwrap_or(0);
                }
            }
        }
        let layout = Layout {
            form: format!("{:?}", shape.0),
            name,
            place: shape.1,
            length: format!("{how:?}"),
            type_name: by_name,
            type_size: by_size.unwrap_or(0),
            kind,
        };
        Ok(Found {
            types: types
                .into_iter()
                .map(|((name, size), members)| Type {
                    name: name.into(),
                    size,
                    members: members.into_values().collect(),
                })
                .collect(),
            good,
            layout,
            entries,
        })
    }

    /// Finds every kind of list, the one with the most types first.
    pub(super) fn find(&self, tell: &dyn Fn(String)) -> Vec<Found> {
        let mut by_form: BTreeMap<Form, Vec<List>> = BTreeMap::new();
        for (step, list) in self.rows() {
            by_form.entry(Form::Rows { step }).or_default().push(list);
        }
        for (name, list) in self.pointers() {
            by_form
                .entry(Form::Pointers { name })
                .or_default()
                .push(list);
        }
        let lists: usize = by_form.values().map(Vec::len).sum();
        tell(format!("{lists} lists of names"));

        let mut shapes: Vec<(Shape, f64, usize)> = Vec::new();
        for (&form, lists) in &by_form {
            shapes.extend(self.shapes(form, &lists.iter().collect::<Vec<_>>()));
        }
        shapes.retain(|s| s.2 >= 3);
        shapes.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        shapes.truncate(CANDIDATES);
        let shapes: Vec<Shape> = shapes.into_iter().map(|s| s.0).collect();
        let fitting: Vec<Vec<&List>> = in_parallel(shapes.len(), |s| {
            let of = match shapes[s].0 {
                Form::Pairs { step, .. } => Form::Rows { step },
                form => form,
            };
            let all = by_form[&of].iter();
            all.filter(|l| self.fits(shapes[s], l)).collect()
        });
        tell(format!("{} ways to read them", shapes.len()));

        let ways = self.ways(&shapes, &fitting);
        let owners = self.owners(&shapes, &ways);
        tell("owners of the lists found".into());
        let labels = in_parallel(shapes.len(), |s| {
            let how = ways[s].map_or(Length::End, |w| w.1);
            let least = if how == Length::Empty { CLEAR } else { 2 };
            let long = owners[s].iter().filter(|o| o.len >= least);
            let at: Vec<u64> = long.map(|o| o.at).collect();
            let (by, names) = self.label(&at, near(how));
            (by, names, at.len())
        });
        let empty: &[Owner] = &[];
        let nameless: Vec<&[Owner]> = (labels.iter().zip(&owners))
            .map(|(&(_, names, all), owners)| if names * 2 < all { owners } else { empty })
            .collect();
        let up = self.one_up(&nameless);
        tell("names of the owners found".into());

        let results = in_parallel(shapes.len(), |s| {
            let (by, names, _) = labels[s];
            let read = |by, owners: &[Owner]| {
                self.read(
                    shapes[s],
                    ways[s].ok_or("nobody owns the lists")?,
                    by,
                    owners,
                )
            };
            let mut result = read(by, &owners[s]);
            for (by, more, owners) in &up[s] {
                let other = if *more > names {
                    read(*by, owners)
                } else {
                    continue;
                };
                let good = |r: &Result<Found, String>| r.as_ref().map_or(0, |f| f.good);
                if good(&other) > good(&result) {
                    result = other;
                }
            }
            result
        });
        // What is no list of members is none when only every second row is read, either.
        let refused: Vec<Shape> = (shapes.iter().zip(&results).zip(&ways))
            .filter(|((_, result), way)| result.is_err() && way.is_some())
            .map(|((shape, _), _)| *shape)
            .collect();
        let is_part = |(form, place): Shape| {
            let Form::Rows { step } = form else {
                return false;
            };
            refused.iter().any(|&(of, at)| {
                matches!(of, Form::Rows { step: small } if small < step
                    && step.is_multiple_of(small)
                    && (place - at) % small as i64 == 0)
            })
        };
        let mut found = Vec::new();
        for (&shape, result) in shapes.iter().zip(results) {
            match result {
                Ok(lists) if lists.layout.is_weak() && is_part(shape) => {
                    tell(format!("{shape:?} left out: a part of other lists"));
                }
                Ok(lists) => found.push(lists),
                Err(why) => tell(format!("{shape:?} left out: {why}")),
            }
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.good));
        // The same lists can be read in more than one way, such as every second row.
        let mut read = HashSet::new();
        found.retain(|f| {
            let known = f.entries.iter().filter(|e| read.contains(*e)).count();
            let new = known * 10 <= f.entries.len();
            if new {
                read.extend(f.entries.iter().copied());
            }
            new
        });
        found
    }
}
