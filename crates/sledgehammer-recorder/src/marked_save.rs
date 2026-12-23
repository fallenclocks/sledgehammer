//! Finds the numbers of a marked save in the game's memory, and what holds them.
//!
//! One pass over memory looks for every mark at once. A mark alone proves little: a
//! four-digit number stands in hundreds of places. So the second step looks at what is in
//! front of each place. A pointer to a virtual table there means an object, and when many
//! marks sit at the same distance behind the same table, or in one object, that is where the
//! game keeps such things ([`Shape`]).
//!
//! The search runs inside the game and must not find itself. The patterns stay on the
//! stack, which [`Memory::exclude`] leaves out, everything read goes through one buffer
//! that is left out too, and what is kept holds addresses, never the numbers. No block that
//! a search frees may hold them either, or the next search finds them all together, like an
//! object of the game (`tests/marked_search_leaves_no_numbers.rs`). Then every place is read
//! once more: a number that was only passing through a stack or a buffer is gone by then.

use std::collections::{BTreeSet, HashMap};

use sledgehammer_discover::marked_save::{
    plausible_change, Group, Mark, MarkPlaces, MarkedReport, Moved, Place, Shape, MAX_MARKS,
    MAX_PLACES,
};
use sledgehammer_discover::reflection_live::readable_parts;
use sledgehammer_discover::watch_promote::WatchValueType;

use crate::memscan::{Memory, CHUNK};

/// Most patterns: three ways to store each mark.
const MAX_PATTERNS: usize = MAX_MARKS * 3;
/// A mark in more places than this says nothing about where the game keeps it.
const TOO_COMMON: usize = 10_000;
/// How far in front of a number its object may start.
const REACH: u64 = 0x2000;
/// Virtual tables looked at in front of one number, the nearest first.
const NEAREST: usize = 32;
/// Numbers this close together may come from one block of memory.
const WINDOW: u64 = 4096;
/// Most groups reported.
const MAX_GROUPS: usize = 16;
/// Most places one group puts forward for one mark.
const PER_GROUP: usize = 4;
/// Most places listed by [`moved`].
const MAX_MOVED: usize = 200;

/// The game's own module, to tell its virtual tables.
#[derive(Debug, Clone, Default)]
pub struct GameModule {
    /// Where it is loaded.
    pub base: u64,
    /// Its size in memory.
    pub size: u64,
    /// Its code, as address ranges.
    pub code: Vec<(u64, u64)>,
}

impl GameModule {
    fn holds(&self, addr: u64) -> bool {
        addr >= self.base && addr - self.base < self.size
    }

    fn is_code(&self, addr: u64) -> bool {
        self.code.iter().any(|&(lo, hi)| addr >= lo && addr < hi)
    }

    /// Whether `addr` is data of the module that starts with a pointer to its code.
    fn is_table(&self, mem: &dyn Memory, addr: u64) -> bool {
        let mut first = [0u8; 8];
        self.holds(addr)
            && addr.is_multiple_of(8)
            && !self.is_code(addr)
            && mem.read(addr, &mut first)
            && self.is_code(u64::from_le_bytes(first))
    }
}

/// A place found, without the number it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    addr: u64,
    mark: u16,
    ty: Type,
}

/// [`WatchValueType`] with an order, to sort by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Type(u8);

const TYPES: [WatchValueType; 6] = [
    WatchValueType::I32,
    WatchValueType::F32,
    WatchValueType::I64,
    WatchValueType::F64,
    WatchValueType::I16,
    WatchValueType::U8,
];

impl Type {
    fn of(ty: WatchValueType) -> Self {
        Self(TYPES.iter().position(|t| *t == ty).unwrap_or(0) as u8)
    }

    fn get(self) -> WatchValueType {
        TYPES[usize::from(self.0)]
    }
}

/// Places found by [`find`], kept to see later which of them changed.
#[derive(Debug, Default)]
pub struct MarkedSearch {
    marks: Vec<Mark>,
    /// In address order, for each mark that is not too common.
    found: Vec<Found>,
}

/// The patterns of one width.
struct Patterns<T> {
    want: [T; MAX_PATTERNS],
    owner: [(u16, Type); MAX_PATTERNS],
    len: usize,
}

impl<T: Copy + Default + PartialEq> Patterns<T> {
    fn new() -> Self {
        Self {
            want: [T::default(); MAX_PATTERNS],
            owner: [(0, Type(0)); MAX_PATTERNS],
            len: 0,
        }
    }

    fn add(&mut self, want: T, mark: usize, ty: WatchValueType) {
        if self.len < MAX_PATTERNS {
            self.want[self.len] = want;
            self.owner[self.len] = (mark as u16, Type::of(ty));
            self.len += 1;
        }
    }

    /// Calls `hit` for every value of `block` that is one of the patterns. Nearly every
    /// block holds none, so the first loop only asks whether there is one, in a form the
    /// compiler turns into vector instructions.
    fn search<const N: usize>(&self, block: &[T; N], mut hit: impl FnMut(usize, (u16, Type))) {
        let want = &self.want[..self.len];
        let mut any = false;
        for w in want {
            let mut here = false;
            for v in block {
                here |= v == w;
            }
            any |= here;
        }
        if any {
            for (at, v) in block.iter().enumerate() {
                for (w, owner) in want.iter().zip(&self.owner) {
                    if v == w {
                        hit(at, *owner);
                    }
                }
            }
        }
    }
}

/// Searches `mem` once for every mark, and works out what holds them.
///
/// # Errors
/// There are no marks or too many, two have the same name, or one cannot be looked for.
pub fn find(
    mem: &dyn Memory,
    module: &GameModule,
    marks: &[Mark],
) -> Result<(MarkedReport, MarkedSearch), String> {
    if marks.is_empty() || marks.len() > MAX_MARKS {
        return Err(format!(
            "a search takes 1 to {MAX_MARKS} marks (got {})",
            marks.len()
        ));
    }
    let names: BTreeSet<&str> = marks.iter().map(|m| m.name.as_str()).collect();
    if names.len() != marks.len() {
        return Err("two marks have the same name".into());
    }
    let (mut bytes, mut halves) = (Patterns::<u8>::new(), Patterns::<u16>::new());
    let (mut words, mut wides) = (Patterns::<u32>::new(), Patterns::<u64>::new());
    #[allow(clippy::cast_possible_truncation)]
    for (i, mark) in marks.iter().enumerate() {
        for (ty, bits) in mark.patterns()? {
            match ty.size() {
                1 => bytes.add(bits as u8, i, ty),
                2 => halves.add(bits as u16, i, ty),
                4 => words.add(bits as u32, i, ty),
                _ => wides.add(bits, i, ty),
            }
        }
    }

    let mut totals = [0usize; MAX_MARKS];
    let mut found: Vec<Found> = Vec::new();
    let mut read = 0u64;
    let mut buf = vec![0u8; CHUNK];
    let regions = mem.regions();
    let exclude = mem.exclude();
    for &(base, len) in &regions {
        for off in (0..len).step_by(CHUNK) {
            let n = (len - off).min(CHUNK);
            let at = base + off as u64;
            let own = span_of(&buf);
            let overlaps = |&(lo, hi): &(u64, u64)| at < hi && at + n as u64 > lo;
            if exclude.iter().any(overlaps) {
                continue;
            }
            let near_own = overlaps(&own);
            for part in readable_parts(at, &mut buf[..n], |at, out| mem.read(at, out)) {
                let at = at + part.start as u64;
                read += part.len() as u64;
                let mut keep = |addr: u64, (mark, ty): (u16, Type)| {
                    if near_own && addr >= own.0 && addr < own.1 {
                        return;
                    }
                    let total = &mut totals[usize::from(mark)];
                    *total += 1;
                    if *total <= TOO_COMMON {
                        found.push(Found { addr, mark, ty });
                    }
                };
                // Regions start and end on page boundaries, so nothing is left over.
                for (i, block) in buf[part].as_chunks::<64>().0.iter().enumerate() {
                    let at = at + i as u64 * 64;
                    if words.len > 0 {
                        let block: [u32; 16] = std::array::from_fn(|i| {
                            u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap_or([0; 4]))
                        });
                        words.search(&block, |i, owner| keep(at + i as u64 * 4, owner));
                    }
                    if wides.len > 0 {
                        let block: [u64; 8] = std::array::from_fn(|i| {
                            u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]))
                        });
                        wides.search(&block, |i, owner| keep(at + i as u64 * 8, owner));
                    }
                    if halves.len > 0 {
                        let block: [u16; 32] = std::array::from_fn(|i| {
                            u16::from_le_bytes([block[i * 2], block[i * 2 + 1]])
                        });
                        halves.search(&block, |i, owner| keep(at + i as u64 * 2, owner));
                    }
                    if bytes.len > 0 {
                        bytes.search(block, |i, owner| keep(at + i as u64, owner));
                    }
                }
            }
        }
    }
    found.retain(|f| totals[usize::from(f.mark)] <= TOO_COMMON);
    found.sort_unstable();
    drop_passing(mem, marks, &mut found, &mut totals, &mut buf)?;

    let fronts = tables_in_front(mem, module, &regions, &found, &mut buf);
    let groups = group(&found, &fronts);
    let report = report(module, marks, &totals, &found, &fronts, &groups, read);
    let search = MarkedSearch {
        marks: marks.to_vec(),
        found,
    };
    Ok((report, search))
}

/// Leaves out the places that hold their mark no longer, such as a stack that the game used
/// while the search ran.
fn drop_passing(
    mem: &dyn Memory,
    marks: &[Mark],
    found: &mut Vec<Found>,
    totals: &mut [usize; MAX_MARKS],
    buf: &mut [u8],
) -> Result<(), String> {
    const PAGE: u64 = 4096;
    let mut want = [(0u16, Type(0), 0u64); MAX_PATTERNS];
    let mut len = 0;
    for (i, mark) in marks.iter().enumerate() {
        for (ty, bits) in mark.patterns()? {
            if let Some(slot) = want.get_mut(len) {
                *slot = (i as u16, Type::of(ty), bits);
                len += 1;
            }
        }
    }
    let want = &want[..len];
    // One read for all the places of a page.
    let (mut page, mut readable) = (u64::MAX, false);
    found.retain(|f| {
        if f.addr / PAGE != page {
            page = f.addr / PAGE;
            readable = buf
                .get_mut(..PAGE as usize)
                .is_some_and(|b| mem.read(page * PAGE, b));
        }
        let at = (f.addr % PAGE) as usize;
        let mut bits = [0u8; 8];
        let size = usize::from(f.ty.get().size());
        let here = readable
            && buf.get(at..at + size).is_some_and(|b| {
                bits[..size].copy_from_slice(b);
                want.contains(&(f.mark, f.ty, u64::from_le_bytes(bits)))
            });
        if !here {
            totals[usize::from(f.mark)] -= 1;
        }
        here
    });
    Ok(())
}

/// The places of the mark called `name` that hold another number now, one that the game may
/// have made of it ([`plausible_change`]).
///
/// # Errors
/// There was no search, or it had no such mark.
pub fn moved(mem: &dyn Memory, search: &MarkedSearch, name: &str) -> Result<Vec<Moved>, String> {
    let mark = search
        .marks
        .iter()
        .position(|m| m.name == name)
        .ok_or_else(|| format!("no search for a mark called '{name}' yet"))?;
    let was = search.marks[mark].number()?;
    let patterns = search.marks[mark].patterns()?;
    let mut out = Vec::new();
    for f in search.found.iter().filter(|f| usize::from(f.mark) == mark) {
        let ty = f.ty.get();
        let mut bits = [0u8; 8];
        if !mem.read(f.addr, &mut bits[..usize::from(ty.size())]) {
            continue;
        }
        let bits = u64::from_le_bytes(bits);
        let now = ty.decode_bits(bits);
        if patterns.clone().all(|p| p != (ty, bits)) && plausible_change(was, now) {
            out.push(Moved {
                addr: f.addr,
                ty,
                now,
            });
            if out.len() == MAX_MOVED {
                break;
            }
        }
    }
    Ok(out)
}

/// A virtual table pointer in front of a place.
#[derive(Debug, Clone, Copy)]
struct Front {
    /// Which place, by position.
    place: u32,
    /// Where the pointer is, which is where an object may start.
    object: u64,
    /// The table.
    table: u64,
}

/// The objects that may hold each place, nearest first.
fn tables_in_front(
    mem: &dyn Memory,
    module: &GameModule,
    regions: &[(u64, usize)],
    found: &[Found],
    buf: &mut [u8],
) -> Vec<Front> {
    let mut known: HashMap<u64, bool> = HashMap::new();
    let mut out = Vec::new();
    for (i, f) in found.iter().enumerate() {
        let region = regions.partition_point(|r| r.0 <= f.addr);
        let start = regions[..region].last().map_or(f.addr, |r| r.0);
        // The eight bytes that hold the number cannot be a pointer.
        let end = f.addr & !7;
        let from = end.saturating_sub(REACH).max(start);
        let Some(front) = usize::try_from(end - from)
            .ok()
            .and_then(|n| buf.get_mut(..n))
        else {
            continue;
        };
        if !mem.read(from, front) {
            continue;
        }
        let words = front.as_chunks::<8>().0;
        out.extend(
            words
                .iter()
                .enumerate()
                .rev()
                .map(|(n, word)| (from + n as u64 * 8, u64::from_le_bytes(*word)))
                .filter(|(_, to)| {
                    module.holds(*to)
                        && *known
                            .entry(*to)
                            .or_insert_with(|| module.is_table(mem, *to))
                })
                .take(NEAREST)
                .map(|(object, table)| Front {
                    place: i as u32,
                    object,
                    table,
                }),
        );
    }
    out
}

/// Several places with something in common.
#[derive(Debug, Clone)]
struct Common {
    shape: Shape,
    marks: Vec<u16>,
    /// By position in the list of places.
    places: Vec<u32>,
    table: Option<u64>,
    offset: Option<u32>,
    /// Bytes from the first place to the last.
    span: u64,
}

impl Common {
    /// `None` when `places` hold only one mark: that is nothing in common.
    fn of(
        shape: Shape,
        found: &[Found],
        places: impl Iterator<Item = u32> + Clone,
    ) -> Option<Self> {
        let at = |p: u32| &found[p as usize];
        let first = at(places.clone().next()?).mark;
        places.clone().find(|p| at(*p).mark != first)?;
        let marks: BTreeSet<u16> = places.clone().map(|p| at(p).mark).collect();
        let addrs = places.clone().map(|p| at(p).addr);
        Some(Self {
            shape,
            marks: marks.into_iter().collect(),
            span: addrs.clone().max()? - addrs.min()?,
            places: places.collect(),
            table: None,
            offset: None,
        })
    }

    /// How much it says, best first. A copy of the save file in memory holds every mark, and
    /// it may follow some object, so a class of objects with one or two fewer still wins.
    fn rank(&self) -> impl Ord {
        let doubt = match self.shape {
            Shape::SameField => 0,
            Shape::SameObject => 1,
            Shape::Together => 3,
        };
        (
            std::cmp::Reverse(self.marks.len().saturating_sub(doubt)),
            self.shape,
            self.places.len(),
            self.offset,
            self.span,
            self.table,
        )
    }
}

/// What the places have in common, best first, each with at least one place that no better
/// one has.
fn group(found: &[Found], fronts: &[Front]) -> Vec<Common> {
    let mut all: Vec<Common> = Vec::new();
    // The same field of objects of one class.
    let mut fields: Vec<(u64, u64, Type, u32)> = fronts
        .iter()
        .map(|f| {
            let place = &found[f.place as usize];
            (f.table, place.addr - f.object, place.ty, f.place)
        })
        .collect();
    fields.sort_unstable();
    for same in fields.chunk_by(|a, b| (a.0, a.1, a.2) == (b.0, b.1, b.2)) {
        all.extend(
            Common::of(Shape::SameField, found, same.iter().map(|f| f.3)).map(|c| Common {
                table: Some(same[0].0),
                offset: u32::try_from(same[0].1).ok(),
                ..c
            }),
        );
    }
    // Different fields of one object.
    let mut objects: Vec<(u64, u64, u32)> = fronts
        .iter()
        .map(|f| (f.object, f.table, f.place))
        .collect();
    objects.sort_unstable();
    for same in objects.chunk_by(|a, b| a.0 == b.0) {
        all.extend(
            Common::of(Shape::SameObject, found, same.iter().map(|f| f.2)).map(|c| Common {
                table: Some(same[0].1),
                ..c
            }),
        );
    }
    all.extend(close_together(found));
    all.sort_by_cached_key(Common::rank);

    let mut covered = vec![false; found.len()];
    let mut out: Vec<Common> = Vec::new();
    for one in all {
        if one.places.iter().all(|p| covered[*p as usize]) {
            continue;
        }
        for p in &one.places {
            covered[*p as usize] = true;
        }
        out.push(one);
        if out.len() == MAX_GROUPS {
            break;
        }
    }
    out
}

/// The stretches of memory with the most marks in them.
fn close_together(found: &[Found]) -> Vec<Common> {
    let mut inside = [0usize; MAX_MARKS];
    let mut stretches: Vec<(usize, u64, u32, u32)> = Vec::new();
    let mut end = 0;
    for (first, f) in found.iter().enumerate() {
        while end < found.len() && found[end].addr < f.addr + WINDOW {
            inside[usize::from(found[end].mark)] += 1;
            end += 1;
        }
        let marks = inside.iter().filter(|n| **n > 0).count();
        if marks > 1 {
            let span = found[end - 1].addr - f.addr;
            stretches.push((MAX_MARKS - marks, span, first as u32, end as u32));
        }
        inside[usize::from(f.mark)] -= 1;
    }
    stretches.sort_unstable();
    let mut best: Vec<(u32, u32)> = Vec::new();
    for (_, _, first, end) in stretches {
        if best.len() == MAX_GROUPS {
            break;
        }
        if best.iter().all(|b| end <= b.0 || first >= b.1) {
            best.push((first, end));
        }
    }
    best.into_iter()
        .filter_map(|(first, end)| Common::of(Shape::Together, found, first..end))
        .collect()
}

/// Puts the likeliest places of every mark first: those of the best groups, then those
/// inside an object, then the rest.
fn report(
    module: &GameModule,
    marks: &[Mark],
    totals: &[usize; MAX_MARKS],
    found: &[Found],
    fronts: &[Front],
    groups: &[Common],
    bytes_read: u64,
) -> MarkedReport {
    let mut in_object = vec![false; found.len()];
    for f in fronts {
        in_object[f.place as usize] = true;
    }
    let places = |mark: usize| {
        let here = |p: &u32| usize::from(found[*p as usize].mark) == mark;
        let grouped = groups.iter().enumerate().flat_map(|(g, common)| {
            let places = common.places.iter().copied().filter(here).take(PER_GROUP);
            places.map(move |p| (p, Some(g)))
        });
        let alone = [true, false].into_iter().flat_map(|inside| {
            (0..found.len() as u32)
                .filter(here)
                .filter(|p| in_object[*p as usize] == inside)
                .map(|p| (p, None))
                .collect::<Vec<_>>()
        });
        let mut seen = BTreeSet::new();
        grouped
            .chain(alone)
            .filter(|(p, _)| seen.insert(*p))
            .take(MAX_PLACES)
            .map(|(p, group)| Place {
                addr: found[p as usize].addr,
                ty: found[p as usize].ty.get(),
                group,
            })
            .collect()
    };
    MarkedReport {
        bytes_read,
        marks: marks
            .iter()
            .enumerate()
            .map(|(i, m)| MarkPlaces {
                name: m.name.clone(),
                total: totals[i],
                too_common: totals[i] > TOO_COMMON,
                places: places(i),
            })
            .collect(),
        groups: groups
            .iter()
            .map(|c| Group {
                shape: c.shape,
                marks: c
                    .marks
                    .iter()
                    .map(|m| marks[usize::from(*m)].name.clone())
                    .collect(),
                class: None,
                vtable_rva: c.table.and_then(|t| u32::try_from(t - module.base).ok()),
                offset: c.offset,
            })
            .collect(),
    }
}

fn span_of(v: &Vec<u8>) -> (u64, u64) {
    let lo = v.as_ptr() as u64;
    (lo, lo + v.capacity() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memscan::BufferMemory;

    const MODULE: u64 = 0x1_4000_0000;
    const CODE: u64 = MODULE + 0x1000;
    const TABLES: u64 = MODULE + 0x2000;
    const HEAP: u64 = 0x2_0000_0000;
    const MARKS: [(&str, u32); 8] = [
        ("money", 1_217_663),
        ("pistol", 9_829),
        ("rifle", 3_209),
        ("shotgun", 3_733),
        ("sniper", 3_691),
        ("common", 4_049),
        ("uncommon", 4_787),
        ("hack", 6_449),
    ];

    fn marks() -> Vec<Mark> {
        MARKS
            .iter()
            .map(|(name, value)| Mark::parse(&format!("{name}={value}")).unwrap())
            .collect()
    }

    fn game() -> GameModule {
        GameModule {
            base: MODULE,
            size: 0x4000,
            code: vec![(CODE, CODE + 0x1000)],
        }
    }

    /// A game with `heap` bytes of memory and a module whose data is virtual tables.
    struct World {
        heap: Vec<u8>,
    }

    impl World {
        fn new(heap: usize) -> Self {
            Self {
                heap: vec![0; heap],
            }
        }

        fn word(&mut self, at: usize, value: u32) {
            self.heap[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }

        /// Puts an object of the class with table number `class` at `at`.
        fn object(&mut self, at: usize, class: u64) {
            self.heap[at..at + 8].copy_from_slice(&(TABLES + class * 0x40).to_le_bytes());
        }

        /// The marks in ordinary memory, `times` each, where nothing says what they are.
        fn litter(&mut self, from: usize, times: usize) {
            for i in 0..times {
                for (n, (_, value)) in MARKS.iter().enumerate() {
                    self.word(from + (i * MARKS.len() + n) * 0x2400, *value);
                }
            }
        }

        fn memory(&self) -> BufferMemory {
            let module = (0..0x800u64)
                .flat_map(|i| (CODE + i % 64 * 16).to_le_bytes())
                .collect();
            BufferMemory {
                regions: vec![(TABLES, module), (HEAP, self.heap.clone())],
            }
        }

        fn find(&self, marks: &[Mark]) -> MarkedReport {
            find(&self.memory(), &game(), marks).unwrap().0
        }
    }

    fn first(report: &MarkedReport, mark: usize) -> u64 {
        report.marks[mark].places[0].addr - HEAP
    }

    #[test]
    fn items_of_one_class_beat_numbered_nodes_and_everything_loose() {
        let mut world = World::new(0x40_0000);
        // Nodes with running numbers hold every four-digit mark, at one field of one class.
        for i in 0..10_000 {
            world.object(i * 32, 1);
            world.word(i * 32 + 8, i as u32);
        }
        // Items side by side, each with its count: two do not hold a mark.
        let items = 0x6_0000;
        for i in 0..10 {
            let at = items + i * 0x90;
            world.object(at, 2);
            world.word(at + 0x78, MARKS.get(i).map_or(77, |m| m.1));
        }
        world.litter(0x10_0000, 25);
        let report = world.find(&marks());

        let best = &report.groups[0];
        assert_eq!(best.shape, Shape::SameField, "{best:?}");
        assert_eq!(best.offset, Some(0x78), "{best:?}");
        assert_eq!(best.vtable_rva, Some(0x2080));
        assert_eq!(best.marks.len(), 8);
        // The nodes are the other class that could be it.
        assert!(report.groups[1..]
            .iter()
            .any(|g| (g.offset, g.vtable_rva, g.marks.len()) == (Some(8), Some(0x2040), 7)));
        for i in 0..8 {
            assert_eq!(first(&report, i), (items + i * 0x90 + 0x78) as u64);
            assert_eq!(report.marks[i].places[0].group, Some(0));
        }
        assert_eq!(report.marks[0].total, 26);
        assert_eq!(report.marks[1].total, 27);
        assert_eq!(report.bytes_read, 0x40_0000 + 0x4000);
    }

    #[test]
    fn a_copy_of_the_save_file_does_not_hide_the_objects() {
        let mut world = World::new(0x10_0000);
        // The file's bytes, all marks in a row, right behind some object.
        world.object(0x1000, 3);
        for (n, (_, value)) in MARKS.iter().enumerate() {
            world.word(0x1100 + n * 12, *value);
        }
        // The game capped one number when it loaded, so the items hold one mark fewer.
        for (i, (_, value)) in MARKS.iter().enumerate().filter(|(i, _)| *i != 1) {
            world.object(0x8000 + i * 0x3000, 2);
            world.word(0x8000 + i * 0x3000 + 0x20, *value);
        }
        let report = world.find(&marks());
        assert_eq!(report.groups[0].shape, Shape::SameField);
        assert_eq!(report.groups[0].marks.len(), 7);
        assert_eq!(first(&report, 0), 0x8020);
        // The copy is still offered, second.
        assert_eq!(report.marks[0].places[1].group, Some(1));
        assert_eq!(first(&report, 1), 0x110C);
    }

    #[test]
    fn different_fields_of_one_object_are_found_with_their_types() {
        let mut world = World::new(0x40_0000);
        let player = 0x1_0000;
        world.object(player, 5);
        world.word(player + 0x40, 83.5f32.to_bits());
        world.word(player + 0x1C4, 1_217_663);
        world.heap[player + 0x800..player + 0x808].copy_from_slice(&31_337f64.to_le_bytes());
        world.litter(0x10_0000, 20);
        let marks: Vec<Mark> = ["health=83.5", "money=1217663", "xp=31337"]
            .iter()
            .map(|m| Mark::parse(m).unwrap())
            .collect();
        let report = world.find(&marks);
        assert_eq!(report.groups[0].shape, Shape::SameObject, "{report:?}");
        assert_eq!(report.groups[0].marks, ["health", "money", "xp"]);
        assert_eq!(first(&report, 1), player as u64 + 0x1C4);
        let types: Vec<_> = report.marks.iter().map(|m| m.places[0].ty).collect();
        assert_eq!(
            types,
            [
                WatchValueType::F32,
                WatchValueType::I32,
                WatchValueType::F64
            ]
        );
    }

    #[test]
    fn without_objects_the_marks_that_stand_together_come_first() {
        let mut world = World::new(0x80_0000);
        for (n, (_, value)) in MARKS.iter().enumerate() {
            world.word(0x5000 + n * 0x44, *value);
        }
        world.litter(0x10_0000, 30);
        let report = world.find(&marks());
        assert_eq!(report.groups[0].shape, Shape::Together);
        assert_eq!(report.groups[0].marks.len(), 8);
        for i in 0..8 {
            assert_eq!(first(&report, i), 0x5000 + i as u64 * 0x44);
        }
    }

    #[test]
    fn a_number_that_stands_everywhere_is_reported_and_left_out() {
        let mut world = World::new(0x10_0000);
        for i in 0..TOO_COMMON + 1 {
            world.word(i * 4, 100);
        }
        world.object(0x8_0000, 2);
        world.word(0x8_0010, 1_217_663);
        let marks: Vec<Mark> = ["money=1217663", "potions=100"]
            .iter()
            .map(|m| Mark::parse(m).unwrap())
            .collect();
        let report = world.find(&marks);
        assert!(report.marks[1].too_common);
        assert_eq!(report.marks[1].total, TOO_COMMON + 1);
        assert!(report.marks[1].places.is_empty());
        assert_eq!(first(&report, 0), 0x8_0010);
        assert!(report.groups.is_empty());
    }

    #[test]
    fn the_places_that_changed_are_told_from_memory_that_was_reused() {
        let mut world = World::new(0x1_0000);
        for at in [0x100, 0x2000, 0x3000, 0x4000, 0x5000] {
            world.word(at, 1_217_663);
        }
        let marks = marks();
        let (_, search) = find(&world.memory(), &game(), &marks[..1]).unwrap();
        assert!(moved(&world.memory(), &search, "money").unwrap().is_empty());
        // One coin spent, kept in two places; the others were given back or kept as they are.
        world.word(0x2000, 1_217_662);
        world.word(0x4000, 1_217_662);
        world.word(0x3000, 0);
        world.word(0x5000, 0xDDDD_DDDD);
        let moved_to = moved(&world.memory(), &search, "money").unwrap();
        let at: Vec<u64> = moved_to.iter().map(|m| m.addr - HEAP).collect();
        assert_eq!(at, [0x2000, 0x4000]);
        assert!(moved_to.iter().all(|m| m.now == 1_217_662.0));
        assert!(moved(&world.memory(), &search, "ammo").is_err());
    }

    /// Memory whose second half is given another number while the search runs.
    struct Passing {
        before: BufferMemory,
        after: BufferMemory,
        reads: std::cell::Cell<usize>,
    }

    impl Memory for Passing {
        fn regions(&self) -> Vec<(u64, usize)> {
            self.before.regions()
        }

        fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
            self.reads.set(self.reads.get() + 1);
            // The module and the heap are read once each by the search itself.
            if self.reads.get() <= 2 {
                self.before.read(addr, buf)
            } else {
                self.after.read(addr, buf)
            }
        }
    }

    #[test]
    fn a_number_that_was_only_passing_through_is_not_a_place() {
        let mut world = World::new(0x1_0000);
        for at in [0x100, 0x104, 0x2000, 0x3FFC] {
            world.word(at, 1_217_663);
        }
        let before = world.memory();
        world.word(0x104, 0);
        world.word(0x2000, 9_829);
        let mem = Passing {
            before,
            after: world.memory(),
            reads: std::cell::Cell::new(0),
        };
        let (report, _) = find(&mem, &game(), &marks()[..2]).unwrap();
        assert_eq!(report.marks[0].total, 2);
        let at: Vec<u64> = report.marks[0]
            .places
            .iter()
            .map(|p| p.addr - HEAP)
            .collect();
        assert_eq!(at, [0x100, 0x3FFC]);
        // The other mark that stands there now was not found by the search.
        assert_eq!(report.marks[1].total, 0);
    }

    #[test]
    fn a_request_that_makes_no_sense_is_refused() {
        let world = World::new(0x1000);
        let twice = [marks()[0].clone(), marks()[0].clone()];
        assert!(find(&world.memory(), &game(), &twice).is_err());
        assert!(find(&world.memory(), &game(), &[]).is_err());
        let many: Vec<Mark> = (1..=17)
            .map(|i| Mark::parse(&format!("m{i}={i}")).unwrap())
            .collect();
        assert!(find(&world.memory(), &game(), &many).is_err());
    }
}
