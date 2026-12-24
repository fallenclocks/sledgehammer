//! Where a field of an object went on a new build, learnt from the code that uses the object.
//!
//! A `field_offset` anchor is found by one or two instructions. When an update changes those,
//! many other functions still read the same object. This module takes the pairs of functions
//! that the build matcher ([`crate::match_builds`]) found, lines up their instructions, and
//! notes which old offset stands where which new one does. Two kinds of code then speak
//! about one field:
//!
//! * the **reader**: the function that the anchor's signature reads the field in. Its new
//!   version has the new offset in the instruction at the same place.
//! * the **others**: functions that get the same object, because one hands it on to the next
//!   or because they sit in one method table. No names or types are needed for that.
//!
//! Neither is proof alone. A compiler may swap two loads that look the same, and then the
//! reader names the neighbouring field. A constructor sets one member after another with the
//! same instruction; when a member goes and another comes, everything between lines up one
//! member off. Two classes that share a base may be taken for one, and then the others speak
//! about another class. [`FieldEvidence::settled`] therefore asks for a reader and a
//! second function, both with an instruction that cannot be mistaken for a neighbour (called
//! plain below).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{Arc, Mutex};

use iced_x86::{Instruction, OpKind, Register};
use sledgehammer_index::callgraph::CallGraph;
use sledgehammer_index::cfg::{self, FunctionIndex};
use sledgehammer_index::flow::{self, Kind, Limits};
use sledgehammer_index::static_vtables::discover_static_vtables;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use crate::repair::Confidence;

/// Instructions of the longest function that is lined up.
const MAX_INSTRUCTIONS: usize = 3000;
/// Table cells of the largest line-up.
const MAX_CELLS: usize = 9_000_000;
/// Instructions in a row that must match for a line-up to count there.
const MIN_RUN: usize = 3;
/// Instructions before and after one that must be found only once in its function.
const AROUND: usize = 3;
/// Instructions before and after one in which no other may do the same to another field.
const ALONE: usize = 6;
/// Functions that may hand an object to the one asked about, directly or not.
const MAX_SOURCES: usize = 3000;
/// Functions that may work on one object.
const MAX_GROUP: usize = 20_000;

/// What an instruction does, without the numbers and registers that an update changes.
pub(crate) type Shape = (u16, [u8; 3], u16);

/// An object as one function sees it: the function and the argument that holds a pointer.
type Seat = (u32, u32);

/// One use of an object's field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Use {
    arg: u32,
    offset: u32,
    width: u32,
    address: bool,
}

/// One function of one build.
#[derive(Debug, Default)]
struct Code {
    at: Vec<u32>,
    shapes: Vec<Shape>,
    /// The displacement and base register of a memory operand, by instruction.
    operands: HashMap<u32, (u32, Register)>,
    uses: BTreeMap<u32, Use>,
    /// `(own argument, callee, its argument)` where a pointer is handed on unchanged.
    hands_on: Vec<(u32, Seat)>,
}

/// An old function lined up with its new version.
#[derive(Debug)]
struct Pair {
    /// Same for functions that are copies of each other.
    shape: u64,
    /// Every instruction still does the same.
    unchanged: bool,
    /// Old instruction to new instruction.
    lined_up: BTreeMap<u32, u32>,
    /// Old instructions that cannot be mistaken for another: what stands around them is
    /// there only once, and none nearby does the same to another field.
    plain: BTreeSet<u32>,
    /// Per argument: old offset to every new offset seen for it.
    moves: BTreeMap<(u32, u32), BTreeMap<u32, Seen>>,
}

/// Where one function uses a field on the new build.
#[derive(Debug, Default)]
struct Seen {
    sites: BTreeSet<u32>,
    /// At least one of the old instructions is plain ([`Pair::plain`]).
    plain: bool,
}

/// Functions that say the same about a field. Copies of a function count once.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Votes {
    /// All of them.
    pub functions: usize,
    /// Those that say it with an instruction that cannot be mistaken for another.
    pub plain: usize,
}

/// What the code of both builds says about one field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FieldEvidence {
    /// New offset to the readers whose new version uses the field there.
    pub readers: BTreeMap<u32, Votes>,
    /// Readers that were matched, but whose own fields changed order or have two answers.
    pub doubtful_readers: usize,
    /// At least one reader still does the same, instruction by instruction.
    pub unchanged_reader: bool,
    /// New offset to the other functions that use it there.
    pub others: BTreeMap<u32, Votes>,
    /// New offset to `(function, instruction)` of the readers on the new build.
    pub reader_sites: BTreeMap<u32, BTreeSet<(u32, u32)>>,
    /// The same for the others.
    pub other_sites: BTreeMap<u32, BTreeSet<(u32, u32)>>,
}

impl FieldEvidence {
    /// The new offset, when it is safe to use without a person looking.
    ///
    /// All readers name this offset, and at least one more function does, a reader and that
    /// one both with an instruction that cannot be mistaken for another. Other functions may
    /// name another offset, because a group can hold a class that only shares a base with
    /// this one, but fewer of them with such an instruction.
    #[must_use]
    pub fn settled(&self) -> Option<u32> {
        let (&offset, readers) = self.readers.first_key_value()?;
        let plain_votes = |same: bool| -> usize {
            let votes = self.others.iter().filter(|(o, _)| (**o == offset) == same);
            votes.map(|(_, v)| v.plain).sum()
        };
        let agreed = self.readers.len() == 1 && self.doubtful_readers == 0 && readers.plain > 0;
        let for_it = readers.plain - usize::from(agreed) + plain_votes(true);
        (agreed && for_it > plain_votes(false)).then_some(offset)
    }

    /// Why a signature that finds the field at `found` should not be believed: the code
    /// settles on another offset, or it names offsets and this is none of them, or only the
    /// reader names this one, with an instruction that can be mistaken for another, while
    /// other functions cannot be mistaken about theirs.
    #[must_use]
    pub fn objection(&self, found: u32) -> Option<String> {
        let ranked = self.ranked();
        let mistakable = self.readers.get(&found).is_some_and(|v| v.plain == 0)
            && !self.others.contains_key(&found)
            && self.others.values().any(|v| v.plain > 0);
        let best = ranked.iter().map(|r| r.0).find(|offset| *offset != found)?;
        let elsewhere = match self.settled() {
            Some(offset) => offset != found,
            None => mistakable || ranked.iter().all(|(offset, _)| *offset != found),
        };
        elsewhere.then(|| {
            format!("the code that uses this object has the field at +0x{best:X}, not +0x{found:X}")
        })
    }

    /// Every offset that was named, the best supported first, with how far to trust it.
    /// Only a [`Self::settled`] offset has high confidence.
    #[must_use]
    pub fn ranked(&self) -> Vec<(u32, Confidence)> {
        let settled = self.settled();
        let named: BTreeSet<u32> = self
            .readers
            .keys()
            .chain(self.others.keys())
            .copied()
            .collect();
        let undisputed = named.len() == 1 && self.doubtful_readers == 0;
        let mut out: Vec<(u32, Confidence)> = named
            .into_iter()
            .map(|offset| {
                let likely = self.readers.get(&offset).is_some_and(|readers| {
                    readers.plain > 0 || self.unchanged_reader || self.others.contains_key(&offset)
                });
                let confidence = if settled == Some(offset) {
                    Confidence::High
                } else if undisputed && likely {
                    Confidence::Medium
                } else {
                    Confidence::Low
                };
                (offset, confidence)
            })
            .collect();
        let functions =
            |votes: &BTreeMap<u32, Votes>, o: u32| votes.get(&o).map_or(0, |v| v.functions);
        out.sort_by_key(|&(o, _)| {
            std::cmp::Reverse((functions(&self.readers, o), functions(&self.others, o)))
        });
        out
    }
}

/// How the fields of objects moved between two builds. Functions are read when asked for.
#[derive(Debug)]
pub struct FieldMoves<'a> {
    old: &'a PeImage<'a>,
    new: &'a PeImage<'a>,
    old_index: FunctionIndex,
    new_index: FunctionIndex,
    graph: CallGraph,
    /// Function to the method tables that hold it or that it stores in its first argument.
    tables_of: HashMap<u32, Vec<usize>>,
    tables: Vec<Vec<u32>>,
    folded: BTreeSet<u32>,
    new_of: BTreeMap<u32, u32>,
    code: Mutex<HashMap<u32, Option<Arc<Code>>>>,
    pairs: Mutex<HashMap<u32, Option<Arc<Pair>>>>,
}

impl<'a> FieldMoves<'a> {
    /// `pairs` are `(old, new)` function starts from the build matcher.
    #[must_use]
    pub fn new(
        old: &'a PeImage<'a>,
        new: &'a PeImage<'a>,
        pairs: impl IntoIterator<Item = (u32, u32)>,
    ) -> Self {
        let old_index = FunctionIndex::from_image(old);
        let graph = CallGraph::build(old);
        let scan = discover_static_vtables(old, &graph, &old_index, None);
        let mut tables = Vec::with_capacity(scan.vtables.len());
        let mut tables_of: HashMap<u32, Vec<usize>> = HashMap::new();
        for table in &scan.vtables {
            let stores = table.stores.iter().filter(|(_, at)| *at == 0);
            let members: BTreeSet<u32> = table
                .slots
                .iter()
                .copied()
                .chain(stores.map(|(f, _)| *f))
                .filter(|f| !scan.icf_shared_rvas.contains(f))
                .collect();
            for f in &members {
                tables_of.entry(*f).or_default().push(tables.len());
            }
            tables.push(members.into_iter().collect());
        }
        Self {
            old,
            new,
            old_index,
            new_index: FunctionIndex::from_image(new),
            graph,
            tables_of,
            tables,
            folded: scan.icf_shared_rvas,
            new_of: pairs.into_iter().collect(),
            code: Mutex::default(),
            pairs: Mutex::default(),
        }
    }

    /// Whether the old instruction at `site`, which a signature was made for, is the one at
    /// `now`, which the signature finds. `None` when its function was not matched or cannot
    /// be read.
    #[must_use]
    pub fn same_place(&self, site: Rva, now: Rva) -> Option<bool> {
        let pair = self.pair(self.old.function_start(site.0)?.0)?;
        Some(pair.lined_up.get(&site.0) == Some(&now.0))
    }

    /// What is known about the field at `old_offset` that the instructions `sites` of the
    /// old build read.
    #[must_use]
    pub fn ask(&self, sites: &[Rva], old_offset: u32) -> FieldEvidence {
        let mut found = FieldEvidence::default();
        let mut readers: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for site in sites {
            if let Some(start) = self.old.function_start(site.0) {
                readers.entry(start.0).or_default().push(site.0);
            }
        }
        let mut seats = BTreeSet::new();
        let mut copies = HashSet::new();
        let mut tally = Tally::default();
        for (&function, sites) in &readers {
            let Some(code) = self.code(function) else {
                continue;
            };
            for site in sites {
                if let Some(u) = code.uses.get(site).filter(|u| u.offset == old_offset) {
                    seats.insert((function, u.arg));
                }
            }
            let (Some(pair), Some(&new)) = (self.pair(function), self.new_of.get(&function)) else {
                continue;
            };
            copies.insert(pair.shape);
            match self.read_by(&code, &pair, new, sites, old_offset) {
                Reading::At(offset, seen) => {
                    found.unchanged_reader |= pair.unchanged;
                    tally.add(offset, &pair, new, &seen);
                }
                Reading::Doubtful => found.doubtful_readers += 1,
                Reading::Nothing => {}
            }
        }
        (found.readers, found.reader_sites) = tally.finish();
        let mut tally = Tally::default();
        for (function, arg) in self.group(&seats) {
            if readers.contains_key(&function) {
                continue;
            }
            let (Some(pair), Some(&new)) = (self.pair(function), self.new_of.get(&function)) else {
                continue;
            };
            if copies.contains(&pair.shape) {
                continue;
            }
            for (offset, seen) in pair.moves.get(&(arg, old_offset)).into_iter().flatten() {
                tally.add(*offset, &pair, new, seen);
            }
        }
        (found.others, found.other_sites) = tally.finish();
        found
    }

    /// Where the new version of a reader has the field.
    fn read_by(
        &self,
        code: &Code,
        pair: &Pair,
        new_function: u32,
        sites: &[u32],
        old_offset: u32,
    ) -> Reading {
        let Some(new) = read(self.new, &self.new_index, new_function) else {
            return Reading::Nothing;
        };
        let mut answers: BTreeMap<u32, Seen> = BTreeMap::new();
        for site in sites {
            let Some(to) = pair.lined_up.get(site) else {
                continue;
            };
            let (Some(before), Some(after)) = (code.operands.get(site), new.operands.get(to))
            else {
                continue;
            };
            if before.0 != old_offset {
                continue;
            }
            // The other fields that this function reads through the same pointer keep their order
            // unless two look-alike instructions changed places.
            let mut same: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
            if let Some(u) = code.uses.get(site) {
                for ((_, from), to) in pair.moves.range((u.arg, 0)..=(u.arg, u32::MAX)) {
                    same.insert(*from, to.keys().copied().collect());
                }
            } else {
                for (from, to) in &pair.lined_up {
                    if let (Some(a), Some(b)) = (code.operands.get(from), new.operands.get(to)) {
                        if a.1 == before.1 {
                            same.entry(a.0).or_default().insert(b.0);
                        }
                    }
                }
            }
            let ordered = same.iter().all(|(from, to)| match from.cmp(&old_offset) {
                std::cmp::Ordering::Less => to.iter().all(|t| *t < after.0),
                std::cmp::Ordering::Equal => to.iter().all(|t| *t == after.0),
                std::cmp::Ordering::Greater => to.iter().all(|t| *t > after.0),
            });
            if !ordered {
                return Reading::Doubtful;
            }
            let seen = answers.entry(after.0).or_default();
            seen.sites.insert(*to);
            seen.plain |= pair.plain.contains(site);
        }
        match answers.len() {
            0 => Reading::Nothing,
            1 => answers
                .pop_first()
                .map_or(Reading::Nothing, |(o, s)| Reading::At(o, s)),
            _ => Reading::Doubtful,
        }
    }

    /// Every function that gets the object of one of `seats`: those that hand it on to a
    /// seat, and everything they hand it to in turn.
    fn group(&self, seats: &BTreeSet<Seat>) -> BTreeSet<Seat> {
        let mut sources = seats.clone();
        let mut queue: VecDeque<Seat> = seats.iter().copied().collect();
        while let Some((function, arg)) = queue.pop_front() {
            let mut from = Vec::new();
            if !self.folded.contains(&function) {
                for caller in self.graph.adjacent(function, true) {
                    let Some(code) = self.code(caller) else {
                        continue;
                    };
                    let handed = code.hands_on.iter().filter(|h| h.1 == (function, arg));
                    from.extend(handed.map(|h| (caller, h.0)));
                }
            }
            if arg == 0 {
                from.extend(self.in_tables_of(function).map(|f| (f, 0)));
            }
            for seat in from {
                if sources.insert(seat) {
                    queue.push_back(seat);
                }
            }
            if sources.len() > MAX_SOURCES {
                return BTreeSet::new();
            }
        }
        let mut group = sources;
        let mut queue: VecDeque<Seat> = group.iter().copied().collect();
        while let Some((function, arg)) = queue.pop_front() {
            let mut to: Vec<Seat> = Vec::new();
            if let Some(code) = self.code(function) {
                let handed = code.hands_on.iter().filter(|h| h.0 == arg);
                to.extend(handed.map(|h| h.1).filter(|h| !self.folded.contains(&h.0)));
            }
            if arg == 0 {
                to.extend(self.in_tables_of(function).map(|f| (f, 0)));
            }
            for seat in to {
                if group.insert(seat) {
                    queue.push_back(seat);
                }
            }
            if group.len() > MAX_GROUP {
                return BTreeSet::new();
            }
        }
        group
    }

    fn in_tables_of(&self, function: u32) -> impl Iterator<Item = u32> + '_ {
        let tables = self.tables_of.get(&function).into_iter().flatten();
        tables.flat_map(|t| self.tables[*t].iter().copied())
    }

    fn code(&self, function: u32) -> Option<Arc<Code>> {
        if let Some(known) = self.code.lock().ok()?.get(&function) {
            return known.clone();
        }
        let code = read(self.old, &self.old_index, function).map(Arc::new);
        self.code.lock().ok()?.insert(function, code.clone());
        code
    }

    fn pair(&self, function: u32) -> Option<Arc<Pair>> {
        if let Some(known) = self.pairs.lock().ok()?.get(&function) {
            return known.clone();
        }
        let line_up_with = |new: u32| {
            let new = read(self.new, &self.new_index, new)?;
            Some(Arc::new(line_up(&*self.code(function)?, &new)))
        };
        let pair = self
            .new_of
            .get(&function)
            .and_then(|new| line_up_with(*new));
        self.pairs.lock().ok()?.insert(function, pair.clone());
        pair
    }
}

/// Adds up what functions say, with the shapes of those that said it.
#[derive(Default)]
struct Tally {
    all: BTreeMap<u32, BTreeSet<u64>>,
    plain: BTreeMap<u32, BTreeSet<u64>>,
    sites: BTreeMap<u32, BTreeSet<(u32, u32)>>,
}

impl Tally {
    fn add(&mut self, offset: u32, pair: &Pair, new_function: u32, seen: &Seen) {
        self.all.entry(offset).or_default().insert(pair.shape);
        if seen.plain {
            self.plain.entry(offset).or_default().insert(pair.shape);
        }
        let places = self.sites.entry(offset).or_default();
        places.extend(seen.sites.iter().map(|s| (new_function, *s)));
    }

    #[allow(clippy::type_complexity)]
    fn finish(self) -> (BTreeMap<u32, Votes>, BTreeMap<u32, BTreeSet<(u32, u32)>>) {
        let votes = |(offset, shapes): (&u32, &BTreeSet<u64>)| {
            let plain = self.plain.get(offset).map_or(0, BTreeSet::len);
            let functions = shapes.len();
            (*offset, Votes { functions, plain })
        };
        (self.all.iter().map(votes).collect(), self.sites)
    }
}

/// What a reader says about its field.
enum Reading {
    /// It is at this offset now, in these instructions.
    At(u32, Seen),
    /// The function was found but its fields do not line up in one way.
    Doubtful,
    /// The instruction has no counterpart.
    Nothing,
}

pub(crate) fn shape_of(insn: &Instruction) -> Shape {
    let mut kinds = [0; 3];
    for (n, kind) in (0..insn.op_count()).zip(&mut kinds) {
        *kind = match insn.op_kind(n) {
            OpKind::Register => 1,
            OpKind::Memory => 2,
            OpKind::NearBranch64 => 3,
            _ => 4,
        };
    }
    (insn.mnemonic() as u16, kinds, insn.memory_size() as u16)
}

fn read(image: &PeImage<'_>, index: &FunctionIndex, function: u32) -> Option<Code> {
    let graph = cfg::from_image_indexed(image, index, Rva(function))?;
    let mut code = Code::default();
    let mut shapes = BTreeMap::new();
    for insn in graph.blocks.values().flat_map(|b| &b.instructions) {
        let at = insn.ip() as u32;
        shapes.insert(at, shape_of(insn));
        let base = insn.memory_base();
        let is_field = (0..insn.op_count()).any(|n| insn.op_kind(n) == OpKind::Memory)
            && !matches!(base, Register::None | Register::RSP | Register::RIP);
        if let (true, Ok(offset)) = (is_field, u32::try_from(insn.memory_displacement64() as i64)) {
            code.operands.insert(at, (offset, base));
        }
    }
    if shapes.len() > MAX_INSTRUCTIONS {
        return None;
    }
    (code.at, code.shapes) = shapes.into_iter().unzip();
    let args = [Some(0), Some(1), Some(2), Some(3)];
    let mut unclear = HashSet::new();
    for site in flow::analyze(&graph, args, Limits::default()).sites {
        let Some(field) = site.alternatives.first() else {
            continue;
        };
        if site.unknown || site.alternatives.len() != 1 {
            unclear.insert(site.site);
            continue;
        }
        let (true, Ok(offset)) = (field.path.is_empty(), u32::try_from(field.offset)) else {
            continue;
        };
        let new = Use {
            arg: field.owner,
            offset,
            width: site.width,
            address: site.kind == Kind::Address,
        };
        if code
            .uses
            .insert(site.site, new)
            .is_some_and(|was| was != new)
        {
            unclear.insert(site.site);
        }
    }
    code.uses.retain(|at, _| !unclear.contains(at));
    code.hands_on = flow::collect_typed_calls(&graph, args, Limits::default())
        .direct_calls
        .iter()
        .map(|c| (c.owner, (c.callee_rva, c.callee_arg)))
        .collect();
    code.hands_on.sort_unstable();
    code.hands_on.dedup();
    Some(code)
}

fn line_up(old: &Code, new: &Code) -> Pair {
    let mut hasher = DefaultHasher::new();
    old.shapes.hash(&mut hasher);
    let mut lined_up = BTreeMap::new();
    let mut plain = BTreeSet::new();
    let mut moves: BTreeMap<(u32, u32), BTreeMap<u32, Seen>> = BTreeMap::new();
    let (old_places, new_places) = (count_places(&old.shapes), count_places(&new.shapes));
    for (i, j) in common(&old.shapes, &new.shapes) {
        let (from, to) = (old.at[i], new.at[j]);
        lined_up.insert(from, to);
        let place = place_of(&old.shapes, i);
        let is_plain = place == place_of(&new.shapes, j)
            && old_places[&place] == 1
            && new_places[&place] == 1
            && stands_alone(old, i)
            && stands_alone(new, j);
        if is_plain {
            plain.insert(from);
        }
        let (Some(a), Some(b)) = (old.uses.get(&from), new.uses.get(&to)) else {
            continue;
        };
        if (a.arg, a.width, a.address) == (b.arg, b.width, b.address) {
            let to_offsets = moves.entry((a.arg, a.offset)).or_default();
            let seen = to_offsets.entry(b.offset).or_default();
            seen.sites.insert(to);
            seen.plain |= is_plain;
        }
    }
    Pair {
        shape: hasher.finish(),
        unchanged: old.shapes == new.shapes,
        lined_up,
        plain,
        moves,
    }
}

/// An instruction with the ones around it. `None` is past an end of the function.
type Place = [Option<Shape>; 2 * AROUND + 1];

fn place_of(shapes: &[Shape], at: usize) -> Place {
    std::array::from_fn(|k| shapes.get((at + k).checked_sub(AROUND)?).copied())
}

fn count_places(shapes: &[Shape]) -> HashMap<Place, usize> {
    let mut count = HashMap::new();
    for at in 0..shapes.len() {
        *count.entry(place_of(shapes, at)).or_default() += 1;
    }
    count
}

/// No instruction nearby does the same to another field.
fn stands_alone(code: &Code, at: usize) -> bool {
    let offset = |i: usize| code.operands.get(&code.at[i]).map(|o| o.0);
    let near = at.saturating_sub(ALONE)..(at + ALONE + 1).min(code.at.len());
    near.into_iter().all(|i| {
        code.shapes[i] != code.shapes[at] || offset(i).is_none() || offset(i) == offset(at)
    })
}

/// The longest common subsequence of two functions, without the parts where fewer than
/// [`MIN_RUN`] instructions in a row match.
fn common(a: &[Shape], b: &[Shape]) -> Vec<(usize, usize)> {
    let head = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (rest_a, rest_b) = (&a[head..], &b[head..]);
    let tail = rest_a
        .iter()
        .rev()
        .zip(rest_b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (x, y) = (
        &rest_a[..rest_a.len() - tail],
        &rest_b[..rest_b.len() - tail],
    );
    let mut out: Vec<(usize, usize)> = (0..head).map(|i| (i, i)).collect();
    if !x.is_empty() && !y.is_empty() && x.len() * y.len() <= MAX_CELLS {
        let width = y.len() + 1;
        // Longest common length of the two rests that start at `i` and `j`.
        let mut left = vec![0u16; (x.len() + 1) * width];
        for i in (0..x.len()).rev() {
            for j in (0..y.len()).rev() {
                left[i * width + j] = if x[i] == y[j] {
                    left[(i + 1) * width + j + 1] + 1
                } else {
                    left[(i + 1) * width + j].max(left[i * width + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < x.len() && j < y.len() {
            if x[i] == y[j] {
                out.push((head + i, head + j));
                i += 1;
                j += 1;
            } else if left[(i + 1) * width + j] >= left[i * width + j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    out.extend((0..tail).rev().map(|k| (a.len() - 1 - k, b.len() - 1 - k)));
    let mut kept = Vec::with_capacity(out.len());
    let mut start = 0;
    for end in 1..=out.len() {
        let run_goes_on = end < out.len() && out[end] == (out[end - 1].0 + 1, out[end - 1].1 + 1);
        if !run_goes_on {
            if end - start >= MIN_RUN {
                kept.extend_from_slice(&out[start..end]);
            }
            start = end;
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::use_pairs::tests::{body, code, game, Function, Op};

    fn field(offset: u32) -> Vec<Op> {
        vec![Op::Field(offset)]
    }

    /// Asks about the field that `get` reads at `old_offset`, with every function matched.
    fn ask(old: &[Function], new: &[Function], old_offset: u32) -> FieldEvidence {
        let (old, at) = game(old, &[], 0);
        let (new, to) = game(new, &[], 0x100);
        let old = PeImage::from_file_bytes(&old).unwrap();
        let new = PeImage::from_file_bytes(&new).unwrap();
        let moves = FieldMoves::new(&old, &new, at.iter().map(|(name, o)| (*o, to[name])));
        let get = moves.code(at["get"]).unwrap();
        let (site, _) = get
            .uses
            .iter()
            .find(|(_, u)| u.offset == old_offset)
            .unwrap();
        moves.ask(&[Rva(*site)], old_offset)
    }

    /// `get` reads one field; `update` reads the same one and calls `get` for its object.
    fn player(health: u32, seen_by_update: u32) -> Vec<Function> {
        vec![
            ("get", code(&[body(1, 4), field(health), body(2, 4)])),
            (
                "update",
                code(&[
                    body(3, 5),
                    field(seen_by_update),
                    body(4, 3),
                    vec![Op::Call("get")],
                ]),
            ),
        ]
    }

    #[test]
    fn a_field_is_settled_when_its_reader_and_another_function_agree() {
        let found = ask(&player(0x130, 0x130), &player(0x148, 0x148), 0x130);
        assert_eq!(found.settled(), Some(0x148), "{found:?}");
        assert_eq!(found.ranked(), [(0x148, Confidence::High)]);
        assert_eq!(found.objection(0x148), None);
        assert!(found.objection(0x130).is_some());
    }

    #[test]
    fn a_reader_alone_is_a_suggestion() {
        let alone = |offset| player(offset, offset)[..1].to_vec();
        let found = ask(&alone(0x130), &alone(0x148), 0x130);
        assert_eq!(found.settled(), None, "{found:?}");
        assert_eq!(found.ranked(), [(0x148, Confidence::Medium)]);
    }

    #[test]
    fn a_copy_of_the_reader_does_not_second_it() {
        let game = |offset| {
            let get = || code(&[body(1, 4), field(offset), body(2, 4)]);
            let both = vec![Op::Call("get")];
            let first = code(&[get(), both.clone()]);
            let reader = code(&[get(), vec![Op::Call("leaf")]]);
            vec![("copy", first), ("get", reader), ("leaf", body(5, 3))]
        };
        let found = ask(&game(0x130), &game(0x148), 0x130);
        assert_eq!(found.others.len(), 0, "{found:?}");
        assert_eq!(found.settled(), None);
    }

    #[test]
    fn functions_that_disagree_settle_nothing() {
        let found = ask(&player(0x130, 0x130), &player(0x148, 0x150), 0x130);
        assert_eq!(found.settled(), None, "{found:?}");
        assert_eq!(found.ranked().len(), 2);
        assert!(found.ranked().iter().all(|(_, c)| *c == Confidence::Low));
    }

    #[test]
    fn a_reader_whose_two_loads_changed_places_gives_no_answer() {
        let game = |first, second| {
            vec![(
                "get",
                code(&[body(1, 4), field(first), field(second), body(2, 4)]),
            )]
        };
        let found = ask(&game(0x10, 0x18), &game(0x18, 0x10), 0x10);
        assert_eq!(found.doubtful_readers, 1, "{found:?}");
        assert_eq!(found.ranked(), []);
    }

    /// Setting one member after another looks the same when one member went and another
    /// came, so the offsets that line up there are not the same member.
    #[test]
    fn code_that_does_the_same_to_every_member_settles_nothing() {
        let members = || code(&[field(0x10), field(0x18), field(0x20), field(0x28)]);
        let game = || {
            let update = code(&[body(3, 5), members(), body(4, 3), vec![Op::Call("get")]]);
            vec![
                ("get", code(&[body(1, 4), members(), body(2, 4)])),
                ("update", update),
            ]
        };
        let found = ask(&game(), &game(), 0x18);
        assert_eq!(found.readers[&0x18].functions, 1, "{found:?}");
        assert_eq!(found.others[&0x18].functions, 1);
        assert_eq!(found.settled(), None);
    }

    #[test]
    fn a_mistakable_reader_does_not_outweigh_a_function_that_is_sure() {
        let votes = |functions, plain| Votes { functions, plain };
        let mut found = FieldEvidence {
            readers: BTreeMap::from([(0x18, votes(1, 0))]),
            others: BTreeMap::from([(0x20, votes(2, 1))]),
            ..FieldEvidence::default()
        };
        let why = found.objection(0x18).unwrap();
        assert!(why.contains("+0x20, not +0x18"), "{why}");
        found.others.insert(0x18, votes(1, 0));
        assert_eq!(found.objection(0x18), None);
        found.others = BTreeMap::from([(0x20, votes(2, 0))]);
        assert_eq!(found.objection(0x18), None);
    }

    #[test]
    fn a_line_up_survives_added_code() {
        let shape = |n: u16| (n, [1, 0, 0], 0);
        let old: Vec<Shape> = [1, 2, 3, 4, 5, 6, 7, 8].map(shape).to_vec();
        let new: Vec<Shape> = [1, 2, 3, 9, 9, 4, 5, 6, 7, 8].map(shape).to_vec();
        let pairs = common(&old, &new);
        assert_eq!(pairs[..3], [(0, 0), (1, 1), (2, 2)]);
        assert_eq!(pairs[3..], [(3, 5), (4, 6), (5, 7), (6, 8), (7, 9)]);
        // Two in a row are not enough.
        assert_eq!(common(&old[..2], &new[..2]), []);
    }
}
