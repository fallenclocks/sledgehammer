//! Lists of one shape, and which part of their entries says what.
//!
//! An entry is a row of a table or a record that a list of pointers leads to. Nothing is known
//! about it but its name. The other parts are found by how their numbers behave.

use std::collections::{BTreeMap, HashMap, HashSet};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, OpAccess, OpKind, Register,
};

use super::image::Image;

/// Bytes of a record that are looked at.
pub(super) const RECORD: u32 = 112;
/// Largest number that can be a place in an object.
pub(super) const FARTHEST: u32 = 1 << 24;
/// Columns that are tried as the kind of an entry.
const MOST_KINDS: usize = 16;
/// Entries that telling one more kind apart must explain.
const PER_KIND: f64 = 1.0;
/// Share of the entries that may hold a pointer where a number is expected. Other things that
/// a list of pointers can lead to do.
const STRAY: f64 = 0.25;
/// Share of the entries that lists with a number at the place must have.
const FEWEST_HERE: f64 = 0.3;
/// Stands for a pointer among numbers.
const NO_NUMBER: u32 = u32::MAX;
/// A column must be this much better than another one that was found before it.
const BETTER: f64 = 1.02;
/// Smallest share of the entries with a number that a column of places explains, net.
const SHARE: f64 = 0.15;
/// Fewest entries that a column of places explains.
const FEWEST: f64 = 12.0;

/// One list: where it starts, and where its entries are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct List {
    pub at: u32,
    pub entries: Vec<u32>,
}

/// What a word of an entry holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Word {
    Number,
    Data,
    Code,
}

/// The same without the difference between code and data, and with empty words apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Holds {
    Nothing,
    Number,
    Pointer,
}

/// The column that says where in an object a member stands.
#[derive(Debug, Clone)]
pub(super) struct PlaceColumn {
    pub at: u32,
    pub width: u8,
    /// Kinds of entry for which it says that.
    pub kinds: HashSet<u32>,
    /// Entries that it explains, less those that contradict it.
    pub score: f64,
    /// Share of steps from one entry to the next that are exactly one.
    pub by_one: f64,
    /// By entry.
    pub numbers: Vec<u32>,
}

/// The place that a tiny function writes to.
pub(super) type Written = (u32, Option<u8>);

pub(super) struct Group<'i> {
    image: &'i Image,
    /// Length of a row, or `None` for records.
    pub step: Option<u32>,
    /// Where in an entry the pointer to its name is.
    pub name: u32,
    pub lists: Vec<List>,
    /// Bytes of an entry that belong to it.
    length: u32,
    /// Every entry once, sorted.
    entries: Vec<u32>,
    words: Vec<Word>,
    /// Number of the name of each entry; the same text has the same number.
    names: Vec<u32>,
    pub reading: Reading,
}

/// What the parts of an entry were found to say.
#[derive(Debug, Clone, Default)]
pub(super) struct Reading {
    /// `(place, width)` of the number that tells which kind of member an entry is.
    pub kind: Option<(u32, u8)>,
    /// By entry.
    kinds: Vec<u32>,
    pub place: Option<PlaceColumn>,
    /// Entries whose place only a tiny function knows.
    pub written: HashMap<u32, Written>,
}

impl<'i> Group<'i> {
    pub fn new(image: &'i Image, step: Option<u32>, name: u32, lists: Vec<List>) -> Self {
        let mut entries: Vec<u32> = lists.iter().flat_map(|l| &l.entries).copied().collect();
        entries.sort_unstable();
        entries.dedup();
        let length = step.unwrap_or(RECORD);
        let mut words = Vec::with_capacity(entries.len() * (length / 8) as usize);
        for &entry in &entries {
            words.extend((0..length / 8).map(|n| match image.pointer(entry + 8 * n) {
                None => Word::Number,
                Some(to) if image.is_code(to) => Word::Code,
                Some(_) => Word::Data,
            }));
        }
        let mut known = HashMap::new();
        let names = entries.iter().map(|&entry| {
            let text = image.name(entry + name).map(super::image::Text::to_text);
            let next = known.len() as u32;
            *known.entry(text.unwrap_or_default()).or_insert(next)
        });
        let names = names.collect();
        Group {
            image,
            step,
            name,
            lists,
            length,
            entries,
            words,
            names,
            reading: Reading::default(),
        }
    }

    /// Adds lists that are read in the same way.
    pub fn extend(&mut self, lists: Vec<List>) {
        let mut all = std::mem::take(&mut self.lists);
        all.extend(lists);
        let mut new = Group::new(self.image, self.step, self.name, all);
        let mut reading = Reading {
            kind: self.reading.kind,
            ..Reading::default()
        };
        let read = |at: u32, width: u8| -> Vec<u32> {
            let entries = new.entries.iter();
            entries.map(|&e| new.number(e, at, width)).collect()
        };
        reading.kinds = match reading.kind {
            Some((at, width)) => read(at, width),
            None => vec![0; new.entries.len()],
        };
        reading.place = self.reading.place.take().map(|place| PlaceColumn {
            numbers: read(place.at, place.width),
            ..place
        });
        reading.written = new.find_written(&reading);
        new.reading = reading;
        *self = new;
    }

    /// Kinds of entry whose place is known.
    pub fn readable(&self) -> HashSet<u32> {
        let place = self.reading.place.iter().flat_map(|p| &p.kinds);
        let written = self
            .reading
            .written
            .keys()
            .map(|&e| self.reading.kinds[self.index(e)]);
        place.copied().chain(written).collect()
    }

    /// The kind that an entry outside the group would have.
    pub fn kind_at(&self, entry: u32) -> u32 {
        let kind = self.reading.kind;
        kind.map_or(0, |(at, width)| self.number(entry, at, width))
    }

    /// The largest number in the column of places, whatever the kinds of the entries are.
    pub fn farthest(&self, list: &List) -> Option<u32> {
        let place = self.reading.place.as_ref()?;
        let number = |&e: &u32| self.number(e, place.at, place.width);
        list.entries.iter().map(number).max()
    }

    /// What the words of the entries hold, where they agree: a number, a pointer or nothing.
    pub fn shape(&self) -> Vec<Option<Holds>> {
        (0..self.columns())
            .map(|column| {
                let holds = |e: usize| self.holds(self.entries[e], column as u32);
                let mut seen = (0..self.entries.len())
                    .map(holds)
                    .filter(|h| *h != Holds::Nothing);
                match seen.next() {
                    None => Some(Holds::Nothing),
                    Some(first) => seen.all(|h| h == first).then_some(first),
                }
            })
            .collect()
    }

    fn holds(&self, entry: u32, column: u32) -> Holds {
        let at = entry + 8 * column;
        if self.image.pointer(at).is_some() {
            Holds::Pointer
        } else if self.image.number(at, 4) == 0 && self.image.number(at + 4, 4) == 0 {
            Holds::Nothing
        } else {
            Holds::Number
        }
    }

    /// An entry outside the group can be one of it.
    pub fn fits(&self, entry: u32, shape: &[Option<Holds>]) -> bool {
        shape.iter().enumerate().all(|(column, known)| {
            let here = self.holds(entry, column as u32);
            known.is_none_or(|known| here == known || here == Holds::Nothing)
        })
    }

    pub fn index(&self, entry: u32) -> usize {
        self.entries.binary_search(&entry).unwrap_or(0)
    }

    fn columns(&self) -> usize {
        (self.length / 8) as usize
    }

    fn word(&self, entry: usize, column: usize) -> Word {
        self.words[entry * self.columns() + column]
    }

    /// The numbers at `at` in every entry, unless pointers stand there.
    pub fn numbers(&self, at: u32, width: u8) -> Option<Vec<u32>> {
        let numbers = self.entries.iter().map(|&e| self.number(e, at, width));
        let numbers: Vec<u32> = numbers.collect();
        let pointers = numbers.iter().filter(|n| **n == NO_NUMBER).count();
        (pointers as f64 <= STRAY * self.entries.len() as f64).then_some(numbers)
    }

    /// The number at `at` in one entry.
    fn number(&self, entry: u32, at: u32, width: u8) -> u32 {
        if self.image.pointer((entry + at) & !7).is_some() {
            return NO_NUMBER;
        }
        self.image.number(entry + at, width)
    }

    /// Bytes that even the shortest entries have.
    fn shortest(&self) -> u32 {
        let mut gaps: Vec<u32> = self.entries.windows(2).map(|w| w[1] - w[0]).collect();
        let n = gaps.len() / 20;
        if gaps.is_empty() {
            return self.length;
        }
        (*gaps.select_nth_unstable(n).1).min(self.length)
    }

    /// Numbers that can tell what the rest of an entry holds, the best one first.
    fn kind_columns(&self) -> Vec<(u32, u8, Vec<u32>)> {
        let n = self.entries.len();
        let mut shapes = HashMap::new();
        let shape: Vec<usize> = self
            .words
            .chunks_exact(self.columns())
            .map(|words| {
                let next = shapes.len();
                *shapes.entry(words).or_insert(next)
            })
            .collect();
        let whole = spread(&counts(shape.iter().copied()), n);
        let mut found: Vec<(f64, u32, u8, Vec<u32>)> = Vec::new();
        for width in [1u8, 2, 4] {
            for at in (0..self.shortest()).step_by(usize::from(width)) {
                let Some(numbers) = self.numbers(at, width) else {
                    continue;
                };
                let Some(mut by_number) = few(&numbers) else {
                    continue;
                };
                let n = numbers.iter().filter(|n| **n != NO_NUMBER).count();
                by_number.retain(|x| x.0 != NO_NUMBER);
                by_number.sort_unstable_by_key(|x| std::cmp::Reverse(x.1));
                let most: usize = by_number.iter().take(64).map(|x| x.1).sum();
                if by_number.len() < 2
                    || 4 * by_number.len() > n
                    || by_number[0].1 as f64 > 0.97 * n as f64
                    || (most as f64) < 0.97 * n as f64
                {
                    continue;
                }
                let mut inside: HashMap<u32, HashMap<usize, usize>> = HashMap::new();
                for (number, &shape) in numbers.iter().zip(&shape) {
                    *inside.entry(*number).or_default().entry(shape).or_default() += 1;
                }
                let mut told = whole;
                for shapes in inside.values() {
                    let shapes: Vec<usize> = shapes.values().copied().collect();
                    let count: usize = shapes.iter().sum();
                    let n = numbers.len();
                    // The second part takes back what chance alone would tell.
                    told -= count as f64 / n as f64 * spread(&shapes, count)
                        + (shapes.len() - 1) as f64 / (2 * n) as f64 * 1.44;
                }
                // Wider columns that hold nothing more say the same.
                let new = || found.iter().all(|f| f.1 / 4 != at / 4 || f.3 != numbers);
                if told > 0.03 && new() {
                    found.push((told, at, width, numbers));
                }
            }
        }
        found.sort_by(|a, b| b.0.total_cmp(&a.0).then((a.1, a.2).cmp(&(b.1, b.2))));
        found.truncate(MOST_KINDS);
        found.into_iter().map(|(_, at, w, n)| (at, w, n)).collect()
    }

    /// Finds the column of places, together with the kind that lets it explain most entries.
    pub fn settle(&mut self) {
        let mut best = (f64::MIN, Reading::default());
        let none = (None, vec![0; self.entries.len()]);
        let columns = self.kind_columns().into_iter();
        let choices = columns.map(|(at, width, kinds)| (Some((at, width)), kinds));
        for (kind, kinds) in choices.chain([none]) {
            let mut reading = Reading {
                kind,
                kinds,
                ..Reading::default()
            };
            reading.place = self.find_place(&reading);
            reading.written = self.find_written(&reading);
            let kinds: HashSet<u32> = reading.kinds.iter().copied().collect();
            let score = reading.place.as_ref().map_or(0.0, |p| p.score)
                + reading.written.len() as f64
                - PER_KIND * kinds.len() as f64;
            if score > best.0 * 1.003 || best.0 < 0.0 {
                best = (score, reading);
            }
        }
        self.reading = best.1;
    }

    /// The entries of a list without the parts of a neighbour. Neighbours with the same name
    /// are one member and its parts, and the one that stands farthest is the member.
    fn heads(&self, list: &[usize], numbers: &[u32]) -> Vec<usize> {
        let mut heads: Vec<usize> = Vec::new();
        for (n, &entry) in list.iter().enumerate() {
            let same = (1..=2)
                .filter_map(|back| heads.len().checked_sub(back))
                .find(|&h| n - heads[h] < 4 && self.names[list[heads[h]]] == self.names[entry]);
            match same {
                Some(h) if numbers[entry] > numbers[list[heads[h]]] => {
                    heads.remove(h);
                    heads.push(n);
                }
                Some(_) => {}
                None => heads.push(n),
            }
        }
        heads.into_iter().map(|n| list[n]).collect()
    }

    /// The column whose numbers rise inside lists, judged for each kind of entry alone.
    fn find_place(&self, reading: &Reading) -> Option<PlaceColumn> {
        let kinds = &reading.kinds;
        let is_kind = |at: u32, width: u8| {
            reading
                .kind
                .is_some_and(|(k, w)| at < k + u32::from(w) && k < at + u32::from(width))
        };
        let lists: Vec<Vec<usize>> = self
            .lists
            .iter()
            .filter(|l| l.entries.len() >= 3)
            .map(|l| l.entries.iter().map(|&e| self.index(e)).collect())
            .collect();
        let all: usize = lists.iter().map(Vec::len).sum();
        let mut best: Option<PlaceColumn> = None;
        let mut share = 0.0;
        for width in [4u8, 2] {
            for at in (0..self.length).step_by(usize::from(width)) {
                if is_kind(at, width) {
                    continue;
                }
                let numbers = self.entries.iter().map(|&e| self.number(e, at, width));
                let numbers: Vec<u32> = numbers.collect();
                // A list that keeps mostly something else here belongs to another table with its names
                // at the same place. It is looked at again later.
                let far = |list: &[usize]| list.iter().filter(|&&e| numbers[e] > FARTHEST).count();
                let these: Vec<&Vec<usize>> =
                    lists.iter().filter(|l| 2 * far(l) < l.len()).collect();
                let here = these.iter().flat_map(|l| l.iter().map(|&e| numbers[e]));
                let here: Vec<u32> = here.collect();
                let far: usize = these.iter().map(|l| far(l)).sum();
                if (here.len() as f64) < FEWEST_HERE * all as f64
                    || far as f64 > STRAY * here.len() as f64
                    || width == 4 && two_columns(&here)
                    || !varied(&here, 8)
                {
                    continue;
                }
                let mut seen: HashMap<u32, (usize, usize)> = HashMap::new();
                let (mut ones, mut steps, mut told) = (0, 0, 0);
                for list in these {
                    let heads = self.heads(list, &numbers);
                    for &e in &heads {
                        seen.entry(kinds[e]).or_default().1 += 1;
                        told += usize::from(numbers[e] > 0 && numbers[e] <= FARTHEST);
                    }
                    let near = heads.into_iter().filter(|&e| numbers[e] <= FARTHEST);
                    let heads: Vec<usize> = near.collect();
                    let values: Vec<u32> = heads.iter().map(|&e| numbers[e]).collect();
                    let line = rising(&values);
                    for &n in &line {
                        seen.entry(kinds[heads[n]]).or_default().0 += 1;
                    }
                    for pair in line.windows(2) {
                        steps += 1;
                        ones += usize::from(values[pair[1]] - values[pair[0]] == 1);
                    }
                }
                // A kind that breaks the order is left out only when it keeps something else
                // here: nothing, or the same few numbers again and again.
                let other = |kind: u32| {
                    let here = numbers.iter().zip(kinds).filter(|(_, k)| **k == kind);
                    let here: Vec<u32> = here.map(|(n, _)| *n).collect();
                    let odd = here.iter().filter(|n| **n == 0 || **n > FARTHEST).count();
                    let different: HashSet<u32> = here.iter().copied().collect();
                    2 * odd >= here.len() || 4 * different.len() <= here.len()
                };
                let good = seen
                    .iter()
                    .filter(|(k, s)| s.0 as f64 >= 0.6 * s.1 as f64 || !other(**k));
                let good: Vec<(u32, (usize, usize))> = good.map(|(k, s)| (*k, *s)).collect();
                let score: f64 = good
                    .iter()
                    .map(|(_, s)| 2.0 * s.0 as f64 - s.1 as f64)
                    .sum();
                if best.as_ref().is_none_or(|b| score > b.score * BETTER) && score > 0.0 {
                    share = score / told.max(1) as f64;
                    best = Some(PlaceColumn {
                        at,
                        width,
                        kinds: good.iter().map(|g| g.0).collect(),
                        score,
                        by_one: ones as f64 / steps.max(1) as f64,
                        numbers,
                    });
                }
            }
        }
        best.filter(|b| share >= SHARE && b.score >= FEWEST)
    }

    /// Entries whose kind has no place, and that point to a tiny function: where that function
    /// writes behind its first argument is the place.
    fn find_written(&self, reading: &Reading) -> HashMap<u32, Written> {
        let mut by_kind: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
        for (entry, &kind) in reading.kinds.iter().enumerate() {
            if !reading
                .place
                .as_ref()
                .is_some_and(|p| p.kinds.contains(&kind))
            {
                by_kind.entry(kind).or_default().push(entry);
            }
        }
        let mut known: HashMap<u32, Option<Written>> = HashMap::new();
        let mut written = HashMap::new();
        for entries in by_kind.values().filter(|e| e.len() >= 3) {
            for column in 0..self.columns() {
                let code = entries
                    .iter()
                    .filter(|&&e| self.word(e, column) == Word::Code);
                if (code.count() as f64) < 0.9 * entries.len() as f64 {
                    continue;
                }
                let mut told = Vec::new();
                for &entry in entries {
                    let Some(function) =
                        self.image.pointer(self.entries[entry] + 8 * column as u32)
                    else {
                        continue;
                    };
                    let place = known
                        .entry(function)
                        .or_insert_with(|| writes(self.image, function, 0));
                    if let Some(place) = place {
                        told.push((self.entries[entry], *place));
                    }
                }
                let different: HashSet<Written> = told.iter().map(|t| t.1).collect();
                if told.len() as f64 > 0.8 * entries.len() as f64 && different.len() >= 2 {
                    written.extend(told);
                    break;
                }
            }
        }
        written
    }

    /// Where the member of an entry stands, and its bit.
    pub fn entry(&self, entry: u32) -> Option<Written> {
        if let Some(&written) = self.reading.written.get(&entry) {
            return Some(written);
        }
        let place = self.reading.place.as_ref()?;
        let index = self.index(entry);
        let known = place.kinds.contains(&self.reading.kinds[index]);
        let number = place.numbers[index];
        (known && number <= FARTHEST).then_some((number, None))
    }

    /// The kind of an entry, when there are several.
    pub fn kind_of(&self, entry: u32) -> Option<u32> {
        self.reading
            .kind
            .map(|_| self.reading.kinds[self.index(entry)])
    }

    pub fn entries(&self) -> usize {
        self.entries.len()
    }

    /// Number of the name of an entry.
    pub fn name_of(&self, entry: u32) -> u32 {
        self.names[self.index(entry)]
    }

    /// The largest place in a list.
    pub fn last(&self, list: &List) -> u32 {
        let places = list.entries.iter().filter_map(|&e| self.entry(e));
        places.map(|p| p.0).max().unwrap_or(0)
    }

    /// Bytes of an entry that belong to it.
    pub fn length(&self) -> u32 {
        self.length
    }
}

/// The one place that a tiny function writes to behind its first argument.
fn writes(image: &Image, function: u32, jumps: u32) -> Option<Written> {
    let code = image.from(function, 64);
    let decoder = Decoder::with_ip(64, code, u64::from(function), DecoderOptions::NONE);
    let mut info = InstructionInfoFactory::new();
    let mut found: Option<Written> = None;
    for i in decoder.into_iter().take(12) {
        match i.flow_control() {
            FlowControl::Next => {}
            FlowControl::Return => return found,
            FlowControl::UnconditionalBranch if found.is_none() && jumps < 2 => {
                return writes(image, i.near_branch64() as u32, jumps + 1);
            }
            _ => return None,
        }
        for memory in info.info(&i).used_memory() {
            if !matches!(memory.access(), OpAccess::Write | OpAccess::ReadWrite) {
                continue;
            }
            if memory.base() != Register::RCX || memory.index() != Register::None {
                return None;
            }
            // Setting one bit of what is there, against writing a whole value.
            let mask = (memory.access() == OpAccess::ReadWrite && i.op_count() > 1)
                .then(|| match i.op_kind(1) {
                    OpKind::Immediate8 | OpKind::Immediate8to32 | OpKind::Immediate32 => {
                        Some(i.immediate(1))
                    }
                    _ => None,
                })
                .flatten()
                .map(|mask| mask & (u64::MAX >> (64 - 8 * i.memory_size().size().clamp(1, 8))));
            let bit = mask
                .filter(|mask| mask.is_power_of_two())
                .map(|mask| mask.trailing_zeros() as u8);
            let place = (u32::try_from(memory.displacement()).ok()?, bit);
            if found.is_some_and(|known| known != place) {
                return None;
            }
            found = Some(place);
        }
    }
    None
}

/// Positions of a longest line through the numbers that always rises.
pub(super) fn rising(numbers: &[u32]) -> Vec<usize> {
    let mut ends: Vec<usize> = Vec::new();
    let mut before = vec![usize::MAX; numbers.len()];
    for (n, &number) in numbers.iter().enumerate() {
        let at = ends.partition_point(|&e| numbers[e] < number);
        if at > 0 {
            before[n] = ends[at - 1];
        }
        if at == ends.len() {
            ends.push(n);
        } else {
            ends[at] = n;
        }
    }
    let mut line = Vec::with_capacity(ends.len());
    let mut at = ends.last().copied().unwrap_or(usize::MAX);
    while at != usize::MAX {
        line.push(at);
        at = before[at];
    }
    line.reverse();
    line
}

/// The upper half of the numbers is mostly the same: it is a column of its own.
fn two_columns(numbers: &[u32]) -> bool {
    let mut halves: HashMap<u32, usize> = HashMap::new();
    for number in numbers.iter().filter(|n| **n >> 16 != 0) {
        *halves.entry(number >> 16).or_default() += 1;
    }
    let most = halves.into_values().max().unwrap_or(0);
    4 * most >= 3 * numbers.len()
}

fn counts(items: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut counts: HashMap<usize, usize> = HashMap::new();
    for item in items {
        *counts.entry(item).or_default() += 1;
    }
    counts.into_values().collect()
}

/// How often each number comes, unless there are many different ones.
fn few(numbers: &[u32]) -> Option<Vec<(u32, usize)>> {
    let mut counts: HashMap<u32, usize> = HashMap::new();
    for &number in numbers {
        *counts.entry(number).or_default() += 1;
        if counts.len() > 400 {
            return None;
        }
    }
    Some(counts.into_iter().collect())
}

/// At least `n` different numbers.
fn varied(numbers: &[u32], n: usize) -> bool {
    let mut seen = HashSet::new();
    numbers.iter().any(|&number| {
        seen.insert(number);
        seen.len() >= n
    })
}

/// Bits that it takes to tell one of `all` things whose groups have these sizes.
fn spread(counts: &[usize], all: usize) -> f64 {
    let all = all.max(1) as f64;
    counts
        .iter()
        .map(|&c| c as f64 / all)
        .filter(|p| *p > 0.0)
        .map(|p| -p * p.log2())
        .sum()
}
