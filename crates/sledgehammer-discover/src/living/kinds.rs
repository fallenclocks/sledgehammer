//! The kinds of things a game keeps many of, found by structure alone.
//!
//! - Objects with the same table of virtual functions are of one class.
//! - A long run of pointers is a list of things, and what it points at is of one kind.
//! - What the same field of every member of a kind points at is of one kind, and so is what
//!   the lists of its members hold.
//! - Records that stand side by side at one distance are of one kind.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use super::memory::{in_parallel, Moment, Place, Rows};
use super::types::with_types;

/// Largest object looked at, in bytes.
pub const LARGEST: usize = 0x2000;
/// Fewest members of a kind with a table, and of one without.
const FEWEST: usize = 6;
const FEWEST_LOOSE: usize = 12;
/// Fewest pointers in a row that count as a list.
const LONG: usize = 8;
/// Lists looked at, the longest first.
const LISTS: usize = 4000;
/// Members that the fields are followed from.
const FOLLOWED: usize = 4000;
/// Kinds that are followed, those with the most members first.
const FOLLOW_KINDS: usize = 12_000;
/// Kinds that are followed beyond their size.
const FOLLOW_FAR: usize = 3000;
/// Kinds that are followed at once.
const BATCH: usize = 256;
/// Members of one kind that are kept.
const MOST: usize = 2_000_000;
/// Members with a field that does not fit the kind, at most. Freed memory and members of
/// another kind get in.
pub(super) const FITS: f64 = 0.95;

/// How a kind was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// By its table of virtual functions.
    Table,
    /// In a long list, at this address.
    List(u64),
    /// Through a field of another kind.
    Field(usize, u32),
    /// In lists that members of another kind have, by pointer.
    Members(usize, u32),
    /// The same, with the records themselves in the list.
    Records(usize, u32),
}

/// A kind of thing.
#[derive(Debug, Clone)]
pub struct Kind {
    /// Address of each, in order.
    pub members: Vec<u64>,
    /// Address of their table of virtual functions.
    pub table: Option<u64>,
    /// How it was found.
    pub found: Found,
    /// Bytes of one, worked out from how close they stand to each other and to other things.
    /// It can be too large.
    pub size: usize,
    /// They stand side by side.
    pub side_by_side: bool,
    /// They are inside of the members of another kind.
    pub inside: Option<usize>,
}

/// The kinds, and which kind each address belongs to.
pub struct Kinds {
    /// Every kind. Ones that turned out to be a part of another are empty.
    pub kinds: Vec<Kind>,
    /// From here on are classes with very few objects, such as the player. Many are
    /// chance finds, so only those that others lead to count.
    pub(super) few_from: usize,
    /// Objects with a table, by address.
    classed: Vec<(u64, u32)>,
    others: HashMap<u64, u32>,
    targets: Targets,
    /// Bytes of an object with that table, where the program file tells them.
    told: HashMap<u64, usize>,
    /// The table of the records that say what type an object is, if the game has them.
    pub(super) record: Option<u64>,
}

#[derive(Default)]
struct Piece {
    /// Table and address of each object with one.
    objects: Vec<(u64, u64)>,
    /// Address and length of each run of pointers.
    runs: Vec<(u64, usize)>,
}

/// One bit for each word of the program that is the address of code.
struct Tables(Vec<(u64, Vec<u64>)>);

impl Tables {
    fn new(moment: &Moment<'_>) -> Self {
        let regions: Vec<_> = moment.programs().iter().map(|p| p.0).collect();
        Self(moment.scan(&regions, |start, words| {
            let mut bits = vec![0u64; words.len().div_ceil(64)];
            for (i, &w) in words.iter().enumerate() {
                if moment.place(w) == Place::Code {
                    bits[i / 64] |= 1 << (i % 64);
                }
            }
            (start, bits)
        }))
    }

    fn has(&self, address: u64) -> bool {
        let i = self.0.partition_point(|p| p.0 <= address);
        let Some((start, bits)) = i.checked_sub(1).map(|i| &self.0[i]) else {
            return false;
        };
        let word = ((address - start) / 8) as usize;
        address.is_multiple_of(8)
            && bits
                .get(word / 64)
                .is_some_and(|b| b >> (word % 64) & 1 != 0)
    }
}

/// One bit for each word that some pointer in live memory points at. Nearly every object is
/// pointed at, so these tell where the next one starts.
struct Targets(Vec<(u64, Vec<AtomicU64>)>);

impl Targets {
    fn new(moment: &Moment<'_>) -> Self {
        let bits = |len: u64| (0..len.div_ceil(512)).map(|_| AtomicU64::new(0)).collect();
        Self(
            moment
                .live()
                .iter()
                .map(|r| (r.start, bits(r.len)))
                .collect(),
        )
    }

    fn part(&self, address: u64) -> Option<&(u64, Vec<AtomicU64>)> {
        let i = self.0.partition_point(|p| p.0 <= address);
        i.checked_sub(1).map(|i| &self.0[i])
    }

    fn set(&self, address: u64) {
        if let Some((start, bits)) = self.part(address) {
            let word = ((address - start) / 8) as usize;
            if let Some(b) = bits.get(word / 64) {
                b.fetch_or(1 << (word % 64), Ordering::Relaxed);
            }
        }
    }

    /// How far behind `address` the next targets are, up to `limit`.
    fn behind(&self, address: u64, limit: u64) -> impl Iterator<Item = u64> + '_ {
        let (first, bits): (u64, &[AtomicU64]) = match self.part(address) {
            Some((start, bits)) => ((address - start) / 8, bits),
            None => (0, &[]),
        };
        (1..limit.div_ceil(8)).filter_map(move |i| {
            let word = (first + i) as usize;
            let b = bits.get(word / 64)?.load(Ordering::Relaxed);
            (b >> (word % 64) & 1 != 0).then_some(i * 8)
        })
    }
}

fn look(
    moment: &Moment<'_>,
    tables: &Tables,
    targets: &Targets,
    start: u64,
    words: &[u64],
) -> Piece {
    let mut piece = Piece::default();
    let mut run = 0;
    for (i, &w) in words.iter().enumerate() {
        let place = moment.place(w);
        if place == Place::Heap && w.is_multiple_of(8) {
            targets.set(w);
            run += 1;
            continue;
        }
        if run > 0 {
            // Runs at the start of a piece may go on from the last one.
            if run >= LONG || run == i {
                piece.runs.push((start + (i - run) as u64 * 8, run));
            }
            run = 0;
        }
        if !matches!(place, Place::Nowhere | Place::Heap) && tables.has(w) {
            piece.objects.push((w, start + i as u64 * 8));
        }
    }
    if run > 0 {
        piece
            .runs
            .push((start + (words.len() - run) as u64 * 8, run));
    }
    piece
}

/// Up to `most` of them, evenly spread.
pub(super) fn spread<T: Copy>(all: &[T], most: usize) -> Vec<T> {
    if all.len() <= most {
        return all.to_vec();
    }
    (0..most)
        .map(|i| all[i * (all.len() - 1) / (most - 1)])
        .collect()
}

/// The value below which `part` of them are.
pub(super) fn percentile<T: Copy + Ord>(values: &mut [T], part: f64) -> Option<T> {
    let at = (values.len().checked_sub(1)? as f64 * part) as usize;
    Some(*values.select_nth_unstable(at).1)
}

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// The largest number that nearly all of `lengths` are a multiple of. Strays among many
/// members have something else where the others have a list, and one odd length would spoil
/// a divisor of all.
fn common_step(lengths: &[u64]) -> u64 {
    let strays = lengths.len() / 100;
    if strays == 0 {
        return lengths.iter().fold(0, |g, &l| gcd(g, l));
    }
    let fits = |step: u64| lengths.iter().filter(|l| !l.is_multiple_of(step)).count() <= strays;
    // It divides every length that is no stray.
    let one = |length: u64| {
        let (mut left, mut step, mut prime) = (length, 1, 2);
        while left > 1 {
            if prime * prime > left {
                prime = left;
            }
            let mut power = 1;
            while left.is_multiple_of(prime) {
                left /= prime;
                if fits(power * prime) {
                    power *= prime;
                }
            }
            step *= power;
            prime += 1;
        }
        step
    };
    spread(lengths, 5).into_iter().map(one).max().unwrap_or(0)
}

impl Kinds {
    /// Finds the kinds in one moment. `told` has the size of the objects with a table, where
    /// the program file tells it.
    #[must_use]
    pub fn find(moment: &Moment<'_>, told: HashMap<u64, usize>, say: &dyn Fn(&str)) -> Self {
        let tables = Tables::new(moment);
        let targets = Targets::new(moment);
        let pieces = moment.scan(moment.live(), |start, words| {
            look(moment, &tables, &targets, start, words)
        });
        let mut objects = Vec::new();
        let mut runs: Vec<(u64, usize)> = Vec::new();
        for piece in pieces {
            objects.extend(piece.objects);
            for (at, len) in piece.runs {
                match runs.last_mut() {
                    Some(last) if last.0 + last.1 as u64 * 8 == at => last.1 += len,
                    _ => runs.push((at, len)),
                }
            }
        }
        let mut kinds = Self {
            kinds: Vec::new(),
            few_from: 0,
            classed: Vec::new(),
            others: HashMap::new(),
            targets,
            told,
            record: None,
        };
        objects.sort_unstable();
        let typed = with_types(moment, &objects, &|w| {
            !matches!(moment.place(w), Place::Nowhere | Place::Heap) && tables.has(w)
        });
        kinds.record = typed.record;
        let objects = typed.objects;
        kinds.add_classes(&objects, FEWEST..=MOST);
        say(&format!("{} classes of objects", kinds.kinds.len()));
        kinds.size_all();

        runs.retain(|r| r.1 >= LONG);
        runs.sort_unstable_by_key(|r| (std::cmp::Reverse(r.1), r.0));
        for (at, len) in runs.into_iter().take(LISTS) {
            let places: Vec<u64> = (0..len.min(MOST) as u64).map(|i| at + i * 8).collect();
            let words = moment.words_at(&places);
            let mut things = words.clone();
            things.sort_unstable();
            things.dedup();
            if (things.len() as f64) < 0.98 * places.len() as f64 {
                continue;
            }
            let mut from = 0;
            for to in kinds
                .ends_within(moment, at, &words)
                .into_iter()
                .chain([len])
            {
                let mut part = words[from.min(words.len())..to.min(words.len())].to_vec();
                part.sort_unstable();
                part.dedup();
                kinds.offer(moment, &part, Found::List(at + from as u64 * 8));
                from = to;
            }
        }
        kinds.follow_all(moment);
        kinds.join_parts(moment);
        kinds.size_all();
        kinds.few_from = kinds.kinds.len();
        kinds.add_classes(&objects, 1..=FEWEST - 1);
        kinds
    }

    /// Bytes from `address` to the next thing that something points at, at most `most`. What
    /// the thing itself points at in itself is a part of it.
    pub(super) fn room(&self, moment: &Moment<'_>, address: u64, most: usize) -> usize {
        let places: Vec<u64> = (0..most as u64 / 8).map(|i| address + i * 8).collect();
        let words = moment.words_at(&places);
        let of_its_own = |to: u64| words[..(to / 8) as usize].contains(&(address + to));
        let next = self.targets.behind(address, most as u64);
        next.into_iter()
            .find(|&to| !of_its_own(to))
            .map_or(most, |to| to as usize)
    }

    /// Where the list at `at` ends, when something else follows it. A list keeps room to
    /// grow, and what an older list left there can look like more of it. But the game points at
    /// the end of its list.
    fn ends_within(&self, moment: &Moment<'_>, at: u64, words: &[u64]) -> Vec<usize> {
        let targets: Vec<u64> = self
            .targets
            .behind(at, words.len() as u64 * 8)
            .take(9)
            .collect();
        if targets.len() > 8 {
            return Vec::new(); // a row of objects and no list
        }
        let mut ends: Vec<usize> = Vec::new();
        for end in targets.into_iter().map(|t| t as usize / 8) {
            let from = ends.last().copied().unwrap_or(0);
            let (one, other) = (&words[from..end], &words[end..]);
            if one.len() < FEWEST_LOOSE || other.len() < FEWEST_LOOSE {
                continue;
            }
            let look = |things: &[u64]| {
                Outline::new(moment, &moment.gather(&spread(things, 400), 96), 0.9)
            };
            if look(one).is_unlike(&look(other)) {
                ends.push(end);
            }
        }
        ends
    }

    /// The kind that the thing at `address` belongs to.
    #[must_use]
    pub fn of(&self, address: u64) -> Option<usize> {
        if let Ok(i) = self.classed.binary_search_by_key(&address, |c| c.0) {
            return Some(self.classed[i].1 as usize);
        }
        self.others.get(&address).map(|&k| k as usize)
    }

    /// The object with a table that `address` is in, and its kind.
    pub(super) fn around(&self, address: u64) -> Option<(u64, usize)> {
        let i = self.classed.partition_point(|c| c.0 <= address);
        let (start, k) = self.classed[i.checked_sub(1)?];
        let size = self.kinds[k as usize].size.max(8) as u64;
        (address - start < size).then_some((start, k as usize))
    }

    /// Adds the classes with that many objects. `objects` has the table of each, its
    /// type where that says more, and its address, sorted.
    fn add_classes(&mut self, objects: &[(u64, u64, u64)], many: std::ops::RangeInclusive<usize>) {
        for group in objects.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
            if !many.contains(&group.len()) {
                continue;
            }
            let k = self.kinds.len() as u32;
            self.classed.extend(group.iter().map(|o| (o.2, k)));
            self.kinds.push(Kind {
                members: group.iter().map(|o| o.2).collect(),
                table: Some(group[0].0),
                found: Found::Table,
                size: self.told_size(group[0].0).unwrap_or(0),
                side_by_side: false,
                inside: None,
            });
        }
        self.classed.sort_unstable();
    }

    /// Adds things that something points at, unless most of them are known. `things` is
    /// sorted and holds none twice.
    fn offer(&mut self, moment: &Moment<'_>, things: &[u64], found: Found) {
        let mut owners: BTreeMap<usize, usize> = BTreeMap::new();
        for k in things.iter().filter_map(|&a| self.of(a)) {
            *owners.entry(k).or_default() += 1;
        }
        // Kinds that are a part of this one: a few of its members were reached before.
        let parts: Vec<usize> = (owners.iter())
            .filter(|(&k, &n)| {
                let kind = &self.kinds[k];
                kind.table.is_none()
                    && !kind.side_by_side
                    && kind.members.len() * 2 <= things.len()
                    && n * 10 >= kind.members.len() * 8
            })
            .map(|(&k, _)| k)
            .collect();
        owners.retain(|k, _| !parts.contains(k));
        let known: usize = owners.values().sum();
        if 2 * known > things.len() {
            return;
        }
        let new: Vec<u64> = things
            .iter()
            .copied()
            .filter(|&a| self.of(a).is_none())
            .collect();
        let rows = moment.gather(&new, 64);
        let mut new: Vec<u64> = (new.iter().zip(&rows.read))
            .filter_map(|(&a, &read)| read.then_some(a))
            .collect();
        new.truncate(MOST);
        for &k in &parts {
            new.extend(&self.kinds[k].members);
        }
        new.sort_unstable();
        new.dedup();
        if new.len() < FEWEST_LOOSE {
            return;
        }
        let mut gaps: Vec<u64> = new.windows(2).map(|w| w[1] - w[0]).collect();
        if percentile(&mut gaps, 0.1).is_some_and(|g| g < 16) {
            return; // not things but places in a text or a row of numbers
        }
        for &k in &parts {
            self.kinds[k].members.clear();
        }
        // More members of a kind that was reached before.
        let same = owners
            .iter()
            .filter(|(&k, &n)| n * 5 >= things.len() && self.kinds[k].table.is_none())
            .max_by_key(|(_, &n)| n);
        if let Some((&k, _)) = same {
            self.take_in(k, &new);
            return;
        }
        self.add(new, found);
    }

    fn add(&mut self, members: Vec<u64>, found: Found) -> usize {
        let k = self.kinds.len();
        for &a in &members {
            let owner = self.others.entry(a).or_insert(k as u32);
            if *owner as usize != k && self.kinds[*owner as usize].members.is_empty() {
                *owner = k as u32; // it became a part of this one
            }
        }
        self.kinds.push(Kind {
            members,
            table: None,
            found,
            size: 0,
            side_by_side: false,
            inside: None,
        });
        self.kinds[k].size = self.size(k);
        k
    }

    fn take_in(&mut self, k: usize, more: &[u64]) {
        for &a in more {
            self.others.insert(a, k as u32);
        }
        let members = &mut self.kinds[k].members;
        members.extend(more);
        members.sort_unstable();
        members.dedup();
    }

    /// How large the members are: most stand at least that far apart, and things that are not
    /// a part of them start behind it.
    fn size(&self, k: usize) -> usize {
        if let Some(size) = self.kinds[k].table.and_then(|t| self.told_size(t)) {
            return size;
        }
        // For a class, a size that is too large does less harm than one that hides half of the
        // values. Without one, what stands behind the members would be taken for a part of
        // them and be followed in turn, without end.
        let part = if self.kinds[k].table.is_some() {
            0.4
        } else {
            0.05
        };
        self.size_by(k, part)
    }

    fn told_size(&self, table: u64) -> Option<usize> {
        self.told.get(&table).map(|&size| size.min(LARGEST))
    }

    /// The size that at least `part` of the members have at most, by what starts behind them.
    fn size_by(&self, k: usize, part: f64) -> usize {
        let members = &self.kinds[k].members;
        let mut gaps: Vec<u64> = members.windows(2).map(|w| w[1] - w[0]).collect();
        let apart = percentile(&mut gaps, 0.03)
            .unwrap_or(LARGEST as u64)
            .clamp(16, LARGEST as u64);
        let sample = spread(members, 600);
        let mut behind: Vec<Vec<u64>> = Vec::with_capacity(sample.len());
        let mut often: HashMap<u64, usize> = HashMap::new();
        for &m in &sample {
            let targets: Vec<u64> = self.targets.behind(m, apart).take(64).collect();
            for &t in &targets {
                *often.entry(t).or_default() += 1;
            }
            behind.push(targets);
        }
        // Targets at the same distance from many members are inside of them.
        let inside = (sample.len() / 5).max(2);
        let mut next: Vec<u64> = behind
            .iter()
            .map(|t| {
                t.iter()
                    .copied()
                    .find(|t| often[t] <= inside)
                    .unwrap_or(apart)
            })
            .collect();
        // Some rarely used pointer leads into many a thing, so the nearest target of all is
        // seldom the next thing.
        let near = percentile(&mut next, part)
            .unwrap_or(apart)
            .min(apart)
            .max(16);
        self.next_object(&sample, near).unwrap_or(near) as usize
    }

    /// How far behind the members another object starts, within `size`. An object at the same
    /// place in all of them and of one class is a part of them.
    fn next_object(&self, members: &[u64], size: u64) -> Option<u64> {
        let mut at: BTreeMap<u64, (u32, usize, bool)> = BTreeMap::new();
        for &m in members {
            let from = self.classed.partition_point(|c| c.0 <= m);
            for &(start, k) in self.classed[from..].iter().take_while(|c| c.0 < m + size) {
                let seen = at.entry(start - m).or_insert((k, 0, true));
                seen.1 += 1;
                seen.2 &= seen.0 == k;
            }
        }
        let few = (members.len() / 50).max(1);
        let all = members.len() * 19 / 20;
        (at.into_iter())
            .find(|(at, (_, n, one))| *at >= 16 && *n > few && !(*one && *n >= all))
            .map(|(at, _)| at)
    }

    /// Follows the pointers and lists of every kind, and of the kinds found that way.
    fn follow_all(&mut self, moment: &Moment<'_>) {
        self.follow_from(moment, 0, FOLLOW_KINDS, false);
        // What is only reached from the far end of a kind whose size was taken too small. In
        // a large game there is no end to this, so it stops after a while.
        self.follow_from(moment, 0, FOLLOW_FAR, true);
        // An array of which a few records were known leads much further with all of them.
        let arrays = self.join_parts(moment);
        let first_new = self.kinds.len();
        for k in arrays {
            for (things, how) in self.follow(moment, k, false) {
                self.offer_found(moment, things, how);
            }
        }
        self.follow_from(moment, first_new, FOLLOW_FAR, true);
    }

    /// Follows up to `most` kinds from the one numbered `seen` on, those with the most members
    /// first.
    fn follow_from(&mut self, moment: &Moment<'_>, mut seen: usize, most: usize, far: bool) {
        let (mut next, mut followed) = (Vec::new(), 0);
        loop {
            next.extend(seen..self.kinds.len());
            seen = self.kinds.len();
            next.sort_by_key(|&k: &usize| self.kinds[k].members.len());
            let count = next.len().min(BATCH).min(most - followed);
            if count == 0 {
                return;
            }
            followed += count;
            let mut batch = next.split_off(next.len() - count);
            batch.reverse();
            // Reading takes the time; what is found is then added one after the other.
            let found = in_parallel(count, |i| self.follow(moment, batch[i], far));
            for (things, how) in found.into_iter().flatten() {
                self.offer_found(moment, things, how);
            }
        }
    }

    fn offer_found(&mut self, moment: &Moment<'_>, things: Vec<u64>, how: Found) {
        if let Found::Records(k, at) = how {
            self.offer_records(k, at, things);
        } else {
            self.offer(moment, &things, how);
        }
    }

    /// Records in lists of their own. `things` has one distance between those of one list.
    fn offer_records(&mut self, k: usize, at: u32, things: Vec<u64>) {
        let known = things.iter().filter(|&&a| self.of(a).is_some()).count();
        if 2 * known > things.len() || things.len() < FEWEST_LOOSE {
            return;
        }
        let new = self.add(things, Found::Records(k, at));
        self.kinds[new].side_by_side = true;
    }

    fn follow(&self, moment: &Moment<'_>, k: usize, far: bool) -> Vec<(Vec<u64>, Found)> {
        let kind = &self.kinds[k];
        let members = spread(&kind.members, FOLLOWED);
        let size = if far { self.size_by(k, 0.4) } else { kind.size };
        let size = size.clamp(16, LARGEST) / 8 * 8;
        let rows = moment.gather(&members, size);
        let mut out = Vec::new();
        let mut at = 0;
        while at + 8 <= size {
            if let Some(list) = List::at(moment, &rows, at) {
                let (things, records) = list.things(moment, &rows);
                if things.len() >= FEWEST {
                    let how = if records {
                        Found::Records
                    } else {
                        Found::Members
                    };
                    out.push((things, how(k, at as u32)));
                }
                at += list.width();
                continue;
            }
            let (mut fits, mut things) = (0, Vec::new());
            for i in 0..rows.len() {
                let w = rows.word(i, at);
                let object = moment.is_object(w);
                fits += usize::from(object || w == 0);
                if object {
                    things.push(w);
                }
            }
            if fits as f64 >= FITS * rows.len() as f64 {
                things.sort_unstable();
                things.dedup();
                if things.len() >= FEWEST {
                    out.push((things, Found::Field(k, at as u32)));
                }
            }
            at += 8;
        }
        out
    }

    /// Kinds without a table that were found in several parts, and arrays of which only some
    /// records were found. Gives back the arrays.
    fn join_parts(&mut self, moment: &Moment<'_>) -> Vec<usize> {
        let loose: Vec<usize> = (0..self.kinds.len())
            .filter(|&k| self.kinds[k].table.is_none())
            .collect();
        let arrays = in_parallel(loose.len(), |i| {
            let k = &self.kinds[loose[i]];
            (!k.side_by_side)
                .then(|| array(moment, &k.members))
                .flatten()
        });
        // The array with the most records first, so that others inside of it join it.
        let mut arrays: Vec<(usize, Array)> = loose
            .iter()
            .zip(arrays)
            .filter_map(|(&k, a)| Some((k, a?)))
            .collect();
        arrays.sort_by_key(|(k, a)| (std::cmp::Reverse(a.count), *k));
        let mut taken: Vec<(Array, usize)> = Vec::new();
        for (k, a) in arrays {
            let within = taken.iter().find(|(t, _)| {
                a.first >= t.first
                    && a.last() <= t.last()
                    && (a.first - t.first).is_multiple_of(t.step)
            });
            if let Some(&(_, to)) = within {
                self.move_to(k, to);
                continue;
            }
            let all: Vec<u64> = (0..a.count).map(|i| a.first + i * a.step).collect();
            self.take_in(k, &all);
            self.kinds[k].side_by_side = true;
            self.kinds[k].size = a.step as usize;
            taken.push((a, k));
        }

        let shapes = in_parallel(loose.len(), |i| Shape::new(moment, &self.kinds[loose[i]]));
        let mut whole: Vec<(usize, Shape)> = Vec::new();
        let mut order: Vec<(usize, Shape)> = loose
            .into_iter()
            .zip(shapes)
            .filter(|(k, _)| !self.kinds[*k].members.is_empty())
            .filter_map(|(k, s)| Some((k, s?)))
            .collect();
        order.sort_by_key(|(k, _)| (std::cmp::Reverse(self.kinds[*k].members.len()), *k));
        for (k, shape) in order {
            match whole.iter().find(|(_, other)| other.is_like(&shape)) {
                Some(&(to, _)) => self.move_to(k, to),
                None => whole.push((k, shape)),
            }
        }
        taken.into_iter().map(|t| t.1).collect()
    }

    fn move_to(&mut self, from: usize, to: usize) {
        let members = std::mem::take(&mut self.kinds[from].members);
        self.take_in(to, &members);
    }

    /// Works out how large the members of each kind are, and which are inside of another.
    fn size_all(&mut self) {
        let sizes = in_parallel(self.kinds.len(), |k| self.size(k));
        for (kind, size) in self.kinds.iter_mut().zip(sizes) {
            if !(kind.side_by_side && kind.size > 0) {
                kind.size = size;
            }
        }
        let mut starts: Vec<(u64, u32)> = (self.kinds.iter().enumerate())
            .flat_map(|(k, kind)| kind.members.iter().map(move |&m| (m, k as u32)))
            .collect();
        starts.sort_unstable();
        let inside = in_parallel(self.kinds.len(), |k| self.owner_around(k, &starts));
        let sizes: Vec<usize> = self.kinds.iter().map(|k| k.size).collect();
        for (k, kind) in self.kinds.iter_mut().enumerate() {
            let owner = inside[k].map(|i| i.0).filter(|_| !is_around(&inside, k));
            // Nothing is inside of something smaller.
            kind.inside = owner.filter(|&o| sizes[o] >= kind.size);
        }
    }

    /// The kind whose members have these inside, at a few fixed places. `starts` has every
    /// member of every kind.
    fn owner_around(&self, k: usize, starts: &[(u64, u32)]) -> Option<(usize, u64)> {
        let kind = &self.kinds[k];
        if kind.members.is_empty() || kind.side_by_side {
            return None;
        }
        let sample = spread(&kind.members, 500);
        let mut around: BTreeMap<(u32, u64), usize> = BTreeMap::new();
        for &m in &sample {
            let before = &starts[..starts.partition_point(|s| s.0 < m)];
            for &(start, owner) in before.iter().rev().take(4) {
                if owner as usize != k && m - start < self.kinds[owner as usize].size as u64 {
                    *around.entry((owner, m - start)).or_default() += 1;
                }
            }
        }
        let ((owner, at), n) = around.into_iter().max_by_key(|&(_, n)| n)?;
        (n * 10 >= sample.len() * 9).then_some((owner as usize, at))
    }
}

/// Whether kind `k` is around the kind that it seems to be inside of. Where objects stand in
/// a row, the start of one is at a fixed distance from the parts of the one before it.
/// `inside` has for each kind the one around it and how far in it is.
fn is_around(inside: &[Option<(usize, u64)>], k: usize) -> bool {
    let mut farthest = (0, k);
    let mut at = k;
    for _ in 0..inside.len() {
        let Some((owner, distance)) = inside[at] else {
            return false;
        };
        farthest = farthest.max((distance, at));
        at = owner;
        if at == k {
            return farthest.1 == k;
        }
    }
    false
}

/// How a program keeps a list in an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListForm {
    /// First, one past the last, and one past the room: `std::vector`.
    Ends,
    /// First, number, room: Unreal's `TArray` and others.
    Count,
    /// First, room, number.
    RoomCount,
    /// The first element, and where the next pair of these two is: a chain.
    Chain,
}

/// A list that every member of a kind has at the same place.
#[derive(Debug, Clone, Copy)]
pub struct List {
    pub(super) at: usize,
    /// How it is kept.
    pub form: ListForm,
    /// The elements are pointers.
    pub pointers: bool,
    /// Bytes of an element. A guess for lists that say how many there are, where it is 0 when
    /// not known.
    pub step: usize,
    /// Members whose list is not empty.
    pub filled: usize,
}

/// Elements read of one list, at most.
const ELEMENTS: usize = 4096;

impl List {
    /// Bytes it takes in the object.
    #[must_use]
    pub const fn width(&self) -> usize {
        match self.form {
            ListForm::Ends => 24,
            _ => 16,
        }
    }

    /// Start and number of bytes of the list in row `i`; none when it is empty or not one.
    /// `Err` when the row does not fit.
    fn span(
        moment: &Moment<'_>,
        rows: &Rows,
        i: usize,
        at: usize,
        form: ListForm,
    ) -> Result<Option<(u64, u64)>, ()> {
        let first = rows.word(i, at);
        let good =
            |bytes: u64| moment.place(first).is_live() && moment.is_one_piece(first, first + bytes);
        if form == ListForm::Ends {
            let (end, room) = (rows.word(i, at + 8), rows.word(i, at + 16));
            return match (first, end, room) {
                (0, 0, 0) => Ok(None),
                _ if first <= end
                    && end <= room
                    && room - first < 1 << 28
                    && good(room - first) =>
                {
                    Ok((end > first).then_some((first, end - first)))
                }
                _ => Err(()),
            };
        }
        let (a, b) = (rows.half(i, at + 8), rows.half(i, at + 12));
        let (count, room) = if form == ListForm::Count {
            (a, b)
        } else {
            (b, a)
        };
        match (first, count, room) {
            (0, 0, 0) => Ok(None),
            _ if first.is_multiple_of(8)
                && count <= room
                && (1..1 << 24).contains(&room)
                && good(u64::from(room) * 4) =>
            {
                Ok((count > 0).then_some((first, u64::from(count))))
            }
            _ => Err(()),
        }
    }

    /// The list at `at`, if most rows have one there and some are filled.
    pub(super) fn at(moment: &Moment<'_>, rows: &Rows, at: usize) -> Option<Self> {
        for form in [ListForm::Ends, ListForm::Count, ListForm::RoomCount] {
            let width = if form == ListForm::Ends { 24 } else { 16 };
            if !at.is_multiple_of(8) || at + width > rows.size() {
                continue;
            }
            // Most places are no list, which some rows from all over tell soon. Strays stand
            // together, so the first rows alone would not do.
            let all: Vec<usize> = (0..rows.len()).filter(|&i| rows.read[i]).collect();
            let some = spread(&all, 60);
            let fitting = some
                .iter()
                .filter(|&&i| Self::span(moment, rows, i, at, form).is_ok());
            if fitting.count() * 2 < some.len() {
                continue;
            }
            let (mut fits, mut good, mut spans) = (0, 0, Vec::new());
            for i in all {
                good += 1;
                if let Ok(span) = Self::span(moment, rows, i, at, form) {
                    fits += 1;
                    spans.extend(span);
                }
            }
            if spans.len() < 3 || (fits as f64) < FITS * f64::from(good) {
                continue;
            }
            let mut list = Self {
                at,
                form,
                pointers: false,
                step: 0,
                filled: spans.len(),
            };
            if form == ListForm::Ends {
                let lengths: Vec<u64> = spans.iter().map(|s| s.1).collect();
                list.step = common_step(&lengths) as usize;
            } else if spans.iter().all(|s| s.1 == 1) && fits < 30 {
                continue; // a pointer with two small numbers behind it
            }
            list.pointers = list.holds_pointers(moment, &spans);
            // Numbers beside a pointer look like a count too. Only pointers settle that.
            if form != ListForm::Ends && !list.pointers {
                continue;
            }
            if list.pointers {
                list.step = 8;
            }
            return Some(list);
        }
        Self::chain(moment, rows, at)
    }

    /// A chain at `at`: a pointer to an element, and one to the next such pair.
    fn chain(moment: &Moment<'_>, rows: &Rows, at: usize) -> Option<Self> {
        if !at.is_multiple_of(8) || at + 16 > rows.size() {
            return None;
        }
        let object = |w: u64| w == 0 || moment.is_object(w);
        let fits = |i: usize| {
            let (one, next) = (rows.word(i, at), rows.word(i, at + 8));
            object(one) && object(next) && (one != 0 || next == 0)
        };
        let all: Vec<usize> = (0..rows.len()).filter(|&i| rows.read[i]).collect();
        let part =
            |of: &[usize]| of.iter().filter(|&&i| fits(i)).count() as f64 / of.len().max(1) as f64;
        if part(&spread(&all, 60)) < 0.5 || part(&all) < FITS {
            return None;
        }
        let good = || all.iter().copied().filter(|&i| fits(i));
        let filled = good().filter(|&i| rows.word(i, at) != 0).count();
        let heads: Vec<usize> = good().filter(|&i| rows.word(i, at + 8) != 0).collect();
        // Every chain has pairs of its own.
        let mut next: Vec<u64> = heads.iter().map(|&i| rows.word(i, at + 8)).collect();
        next.sort_unstable();
        next.dedup();
        if heads.len() < 3 || next.len() * 10 < heads.len() * 9 {
            return None;
        }
        let some = spread(&heads, 200);
        let pairs = Pairs::walk(moment, rows, &some, at, 256);
        let long = pairs.found.iter().filter(|p| p.2 > 1).count();
        if long < 3 || pairs.broken * 20 > some.len() {
            return None;
        }
        // The first elements and the later ones are the same sort of thing.
        let first: Vec<u64> = some.iter().map(|&i| rows.word(i, at)).collect();
        let places: Vec<u64> = pairs.found.iter().map(|p| p.1).collect();
        let later = spread(&moment.words_at(&places), 400);
        let tables = |things: &[u64]| -> Vec<u64> {
            let mut tables = moment.words_at(things);
            tables.retain(|&t| matches!(moment.place(t), Place::Fixed | Place::Data));
            tables
        };
        let (one, other) = (tables(&first), tables(&later));
        let known = other.iter().filter(|t| one.contains(t)).count();
        let look = |things: &[u64]| Outline::new(moment, &moment.gather(things, 32), 0.9);
        let alike = known * 2 >= other.len()
            && (one.len() * 2 > first.len()) == (other.len() * 2 > later.len())
            && !look(&first).is_unlike(&look(&later));
        alike.then_some(Self {
            at,
            form: ListForm::Chain,
            pointers: true,
            step: 8,
            filled,
        })
    }

    fn holds_pointers(&self, moment: &Moment<'_>, spans: &[(u64, u64)]) -> bool {
        if self.form == ListForm::Ends && !self.step.is_multiple_of(8) {
            return false;
        }
        let (mut words, mut objects) = (0, 0);
        let mut bytes = Vec::new();
        for &(first, n) in &spread(spans, 200) {
            let count = if self.form == ListForm::Ends {
                n / 8
            } else {
                n
            };
            bytes.resize(count.min(64) as usize * 8, 0);
            if !moment.read(first, &mut bytes) {
                continue;
            }
            for w in bytes.as_chunks::<8>().0 {
                words += 1;
                objects += usize::from(moment.is_object(u64::from_le_bytes(*w)));
            }
        }
        words > 0 && objects as f64 > 0.95 * f64::from(words)
    }

    /// Address of each element, with the row it belongs to. For lists of small numbers, `step`
    /// is that of [`List`].
    pub(super) fn elements(&self, moment: &Moment<'_>, rows: &Rows) -> Vec<(usize, u64)> {
        let mut out = Vec::new();
        if self.step == 0 {
            return out;
        }
        if self.form == ListForm::Chain {
            let filled = |&i: &usize| rows.read[i] && rows.word(i, self.at) != 0;
            let all: Vec<usize> = (0..rows.len()).filter(filled).collect();
            let start = |&i: &usize| (i, rows.starts[i] + self.at as u64);
            out.extend(all.iter().map(start));
            let pairs = Pairs::walk(moment, rows, &all, self.at, ELEMENTS);
            out.extend(pairs.found.into_iter().map(|p| (p.0, p.1)));
            out.sort_by_key(|e| e.0);
            return out;
        }
        for i in (0..rows.len()).filter(|&i| rows.read[i]) {
            if let Ok(Some((first, n))) = Self::span(moment, rows, i, self.at, self.form) {
                let count = if self.form == ListForm::Ends {
                    n as usize / self.step
                } else {
                    n as usize
                };
                out.extend((0..count.min(ELEMENTS)).map(|e| (i, first + (e * self.step) as u64)));
            }
        }
        out
    }

    /// What the lists hold, sorted, and whether that is the records themselves.
    fn things(&self, moment: &Moment<'_>, rows: &Rows) -> (Vec<u64>, bool) {
        let mut at: Vec<u64> = self
            .elements(moment, rows)
            .into_iter()
            .map(|e| e.1)
            .collect();
        if self.pointers {
            at = moment.words_at(&at);
            at.retain(|&w| moment.is_object(w));
        } else if !(16..=LARGEST).contains(&self.step) || !self.step.is_multiple_of(4) {
            return (Vec::new(), true);
        }
        at.sort_unstable();
        at.dedup();
        (at, !self.pointers)
    }
}

/// The pairs of chains, behind the first one of each.
struct Pairs {
    /// Row, address and how far from the first, which counts from 1.
    found: Vec<(usize, u64, usize)>,
    /// Chains with something else in them, or without an end.
    broken: usize,
}

impl Pairs {
    /// Goes along the chains that `chosen` rows have at `at`, up to `most` pairs each.
    fn walk(moment: &Moment<'_>, rows: &Rows, chosen: &[usize], at: usize, most: usize) -> Self {
        let mut pairs = Self {
            found: Vec::new(),
            broken: 0,
        };
        // Row, the pair before, this one.
        let mut now: Vec<(usize, u64, u64)> = chosen
            .iter()
            .map(|&i| (i, rows.starts[i] + at as u64, rows.word(i, at + 8)))
            .filter(|p| moment.is_object(p.2))
            .collect();
        for far in 1..=most {
            if now.is_empty() {
                return pairs;
            }
            let places: Vec<u64> = now.iter().map(|p| p.2).collect();
            let read = moment.gather(&places, 16);
            let mut next = Vec::new();
            for (n, &(row, before, this)) in now.iter().enumerate() {
                let (one, other) = (read.word(n, 0), read.word(n, 8));
                let first = rows.starts[row] + at as u64;
                let good = moment.is_object(one)
                    && one != before
                    && (other == 0 || moment.is_object(other))
                    && ![this, before, first].contains(&other);
                if !good {
                    pairs.broken += 1;
                    continue;
                }
                pairs.found.push((row, this, far));
                if other != 0 {
                    next.push((row, this, other));
                }
            }
            now = next;
        }
        pairs.broken += now.len();
        pairs
    }
}

/// Records side by side.
#[derive(Debug, Clone, Copy)]
struct Array {
    first: u64,
    step: u64,
    count: u64,
}

impl Array {
    const fn last(&self) -> u64 {
        self.first + (self.count - 1) * self.step
    }
}

/// The array that `members` are some records of.
fn array(moment: &Moment<'_>, members: &[u64]) -> Option<Array> {
    if members.len() < FEWEST {
        return None;
    }
    let (low, high) = (members[0], *members.last()?);
    let step = members.windows(2).fold(0, |g, w| gcd(g, w[1] - w[0]));
    let count = (high - low) / step.max(1) + 1;
    if !(16..=LARGEST as u64).contains(&step)
        || !step.is_multiple_of(8)
        || count > 400_000
        || !moment.is_one_piece(low, high + step)
        || (members.len() as u64) * 20 < count
    {
        return None;
    }
    let size = step as usize;
    let rows = moment.gather(&spread(members, 2000), size);
    let shape = Outline::new(moment, &rows, 0.99);
    if !shape.has_pointers() {
        return None;
    }
    let fits = |from: u64, n: u64| -> Vec<bool> {
        let at: Vec<u64> = (0..n).map(|i| from + i * step).collect();
        let rows = moment.gather(&at, size);
        (0..rows.len())
            .map(|i| rows.read[i] && shape.fits(moment, &rows, i))
            .collect()
    };
    let all = fits(low, count);
    if (all.iter().filter(|&&f| f).count() as f64) < 0.98 * count as f64 {
        return None;
    }
    // Records behind the last known one that look the same.
    let mut end = high;
    loop {
        let more = fits(end + step, 256);
        let n = more.iter().take_while(|&&f| f).count() as u64;
        end += n * step;
        if n < 256 {
            break;
        }
    }
    let array = Array {
        first: low,
        step,
        count: (end - low) / step + 1,
    };
    (array.count >= 12).then_some(array)
}

/// Which words of an object are always pointers and which never.
struct Outline {
    pointer: Vec<bool>,
    seen: Vec<bool>,
    number: Vec<bool>,
}

impl Outline {
    fn new(moment: &Moment<'_>, rows: &Rows, sure: f64) -> Self {
        let words = rows.size() / 8;
        let good: Vec<usize> = (0..rows.len()).filter(|&i| rows.read[i]).collect();
        let n = good.len().max(1) as f64;
        let mut outline = Self {
            pointer: Vec::with_capacity(words),
            seen: Vec::with_capacity(words),
            number: Vec::with_capacity(words),
        };
        for at in 0..words {
            let (mut somewhere, mut zero) = (0, 0);
            for &i in &good {
                let w = rows.word(i, at * 8);
                somewhere += usize::from(moment.place(w).is_somewhere());
                zero += usize::from(w == 0);
            }
            let other = good.len() - somewhere - zero;
            outline.pointer.push((somewhere + zero) as f64 >= sure * n);
            outline.seen.push(somewhere as f64 > 0.03 * n);
            outline
                .number
                .push(other as f64 > 0.1 * n && (somewhere as f64) <= (1.0 - sure) * n);
        }
        outline
    }

    fn has_pointers(&self) -> bool {
        self.pointer.iter().zip(&self.seen).any(|(&p, &s)| p && s)
    }

    /// Whether one has a pointer where the other never does.
    fn is_unlike(&self, other: &Self) -> bool {
        let points = |o: &Self, i: usize| o.pointer[i] && o.seen[i];
        (0..self.pointer.len())
            .any(|i| points(self, i) && other.number[i] || points(other, i) && self.number[i])
    }

    fn fits(&self, moment: &Moment<'_>, rows: &Rows, i: usize) -> bool {
        if rows.row(i).iter().all(|&b| b == 0) {
            return false;
        }
        (0..self.pointer.len()).all(|at| {
            let w = rows.word(i, at * 8);
            let somewhere = moment.place(w).is_somewhere();
            (somewhere || w == 0 || !self.pointer[at]) && (!somewhere || !self.number[at])
        })
    }
}

/// What the members of a kind without a table look like.
struct Shape {
    size: usize,
    side_by_side: bool,
    outline: Outline,
}

impl Shape {
    fn new(moment: &Moment<'_>, kind: &Kind) -> Option<Self> {
        if kind.members.len() < 2 || kind.size < 32 {
            return None;
        }
        let rows = moment.gather(&spread(&kind.members, 800), kind.size / 8 * 8);
        Some(Self {
            size: kind.size,
            side_by_side: kind.side_by_side,
            outline: Outline::new(moment, &rows, 0.97),
        })
    }

    fn is_like(&self, other: &Self) -> bool {
        let (a, b) = (&self.outline, &other.outline);
        if self.size != other.size || self.side_by_side != other.side_by_side || a.is_unlike(b) {
            return false;
        }
        let points = |o: &Outline, i: usize| o.pointer[i] && o.seen[i];
        let (mut both, mut mine, mut theirs) = (0, 0, 0);
        for i in 0..a.pointer.len() {
            mine += usize::from(points(a, i));
            theirs += usize::from(points(b, i));
            both += usize::from(points(a, i) && points(b, i));
        }
        both >= 2 && 10 * both >= 6 * mine.min(theirs)
    }
}

#[cfg(test)]
mod tests {
    use super::{common_step, is_around};

    #[test]
    fn an_object_is_not_inside_of_its_own_part() {
        // Kind 0 has 1 inside of it, which has 2; the next object starts 0x80 behind the part.
        let inside = [
            Some((2, 0x80)),
            Some((0, 0x10)),
            Some((1, 0x20)),
            Some((0, 8)),
        ];
        let around: Vec<bool> = (0..4).map(|k| is_around(&inside, k)).collect();
        assert_eq!(around, [true, false, false, false]);
    }

    #[test]
    fn a_few_strays_do_not_change_the_size_of_an_element() {
        let mut lengths: Vec<u64> = (1..=600).map(|i| i % 9 * 0x1a8 + 0x1a8).collect();
        assert_eq!(common_step(&lengths), 0x1a8);
        lengths[0] = 34;
        lengths[300] = 7;
        assert_eq!(common_step(&lengths), 0x1a8);
        assert_eq!(common_step(&[48, 72, 24, 8]), 8);
    }
}
