//! Finds the records of types and fields, and what stands where in them.

use std::collections::{BTreeMap, BTreeSet};

use super::super::world::World;
use super::super::{in_parallel, FastMap, FastSet};
use super::ask::Asker;
use super::memory::{
    class_tables, first_of_best, holds_addresses, is_object, objects, parts, vote, Names, Shape,
};
use super::{Field, Kind, Layout, Type, TypeList};

/// Virtual functions that may tell an object's type.
const TYPE_FUNCTIONS: usize = 6;
/// Virtual functions of a kind that may tell its name or size.
const KIND_FUNCTIONS: usize = 24;
/// Bytes of a type's record that are looked at.
const TYPE_LEN: u64 = 0x100;
/// Bytes of a field's record that are looked at, and of a type's for its name.
const FIELD_LEN: u64 = 0x40;
/// Offsets at or above this belong to no object.
const MAX_OFFSET: u32 = 1 << 20;
/// Objects of each class that are asked for a more exact type.
const ASKED: usize = 4;
/// Fewest types that make a list.
const FEWEST: usize = 3;
/// Most types that one type may extend, one above the other.
const MAX_DEPTH: usize = 40;

/// Lists in many records whose elements all point back to the record.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PointingBack {
    pub elements: usize,
    pub records: usize,
    pub at: u64,
    pub shape: Shape,
    pub back: u64,
}

/// Finds such lists at the offsets `places` of `records`, with pointers back at up to
/// `reach` bytes into an element. The ones with the most elements come first.
pub(super) fn pointing_back(
    world: &World<'_>,
    records: &[u64],
    places: &[u64],
    shapes: &[Shape],
    reach: u64,
    wanted: impl Fn(u64) -> bool + Sync,
) -> Vec<PointingBack> {
    let found = in_parallel(
        records.len(),
        64,
        || (),
        |(), i| {
            let mut out = Vec::new();
            for &at in places {
                for &shape in shapes {
                    let elements = shape.read(world, records[i] + at);
                    if elements.is_empty() || !elements.iter().all(|e| wanted(*e)) {
                        continue;
                    }
                    for back in parts(reach) {
                        let points_back = |e: &u64| world.u64(e + back) == Some(records[i]);
                        if elements.iter().all(points_back) {
                            out.push(((at, shape, back), elements.len()));
                        }
                    }
                }
            }
            out
        },
    );
    let mut votes: BTreeMap<(u64, Shape, u64), (usize, usize)> = BTreeMap::new();
    for (key, elements) in found.into_iter().flatten() {
        let vote = votes.entry(key).or_default();
        vote.0 += elements;
        vote.1 += 1;
    }
    let mut out: Vec<PointingBack> = votes
        .into_iter()
        .map(|((at, shape, back), (elements, records))| PointingBack {
            elements,
            records,
            at,
            shape,
            back,
        })
        .collect();
    out.sort_by_key(|l| (std::cmp::Reverse(l.elements), l.at, l.shape, l.back));
    out
}

/// The virtual functions that tell the name and the size of any kind of value.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct KindFunctions {
    name: Option<usize>,
    size: Option<usize>,
}

impl KindFunctions {
    /// What stands for the names of `kinds`, and the sizes of their values.
    pub(super) fn ask(self, world: &World<'_>, kinds: &[u64]) -> Vec<(Option<u64>, u32)> {
        in_parallel(
            kinds.len(),
            16,
            || Asker::new(world),
            |asker, i| {
                let mut ask = |slot: Option<usize>| asker.object(kinds[i], slot?);
                let size = ask(self.size).map_or(0, |size| size as u32);
                (ask(self.name), if size < MAX_OFFSET { size } else { 0 })
            },
        )
    }
}

/// The virtual function that gives the known answer for nearly all of these objects.
fn function_that_tells(world: &World<'_>, known: &[(u64, u64)], keep: u64) -> Option<usize> {
    const SAMPLE: usize = 300;
    let known: Vec<&(u64, u64)> = known
        .iter()
        .step_by(known.len().div_ceil(SAMPLE).max(1))
        .collect();
    let right = in_parallel(
        KIND_FUNCTIONS,
        1,
        || Asker::new(world),
        |asker, slot| {
            known
                .iter()
                .filter(|(of, answer)| asker.object(*of, slot).map(|a| a & keep) == Some(*answer))
                .count()
        },
    );
    let (slot, right) = vote(0..KIND_FUNCTIONS as u64, |slot| right[slot as usize])?;
    (known.len() >= FEWEST && right * 10 >= known.len() * 9).then_some(slot as usize)
}

/// Sizes of plain values, which mean the same in every engine.
fn plain_size(name: &str) -> Option<u32> {
    Some(match name.to_ascii_lowercase().as_str() {
        "bool" | "int8" | "uint8" | "char" | "byte" => 1,
        "int16" | "uint16" => 2,
        "int32" | "uint32" | "float" | "int" => 4,
        "int64" | "uint64" | "double" => 8,
        _ => return None,
    })
}

/// The records that are known so far.
struct Records<'w> {
    world: &'w World<'w>,
    layout: Layout,
    types: BTreeSet<u64>,
    kinds: BTreeSet<u64>,
    /// In a kind such as a list: the pointer to the kind of what it holds.
    inner: Option<u64>,
    /// What stands for the name of a kind, as its own virtual function tells it.
    kind_names: FastMap<u64, u64>,
}

impl Records<'_> {
    fn elements(&self, of: u64) -> Vec<u64> {
        let mut all = self.layout.list.read(self.world, of + self.layout.fields);
        all.retain(|e| self.world.u64(e + self.layout.field_owner) == Some(of));
        all
    }

    fn parent(&self, of: u64) -> Option<u64> {
        let parent = self.world.u64(of + self.layout.parent?);
        parent.filter(|p| *p != of && self.types.contains(p))
    }

    fn extends(&self, of: u64, base: u64) -> bool {
        let Some(at) = self.layout.parent else {
            return false;
        };
        std::iter::successors(self.world.u64(of + at), |up| self.world.u64(up + at))
            .take(MAX_DEPTH)
            .any(|up| up == base)
    }

    /// The name of a kind or a type.
    fn name<'n>(&self, names: &'n Names, of: u64) -> Option<&'n str> {
        let told = self.kind_names.get(&of).and_then(|name| names.of(*name));
        told.or_else(|| names.at(self.world, of + self.layout.type_name))
    }

    /// Follows parents, kinds of fields and inner kinds to everything new.
    fn spread(&mut self) {
        let mut open: Vec<u64> = self.types.iter().chain(&self.kinds).copied().collect();
        while let Some(at) = open.pop() {
            let mut next = Vec::new();
            if self.types.contains(&at) {
                // What a type extends is a type, whether or not it has fields of its own.
                let parent = self.layout.parent.and_then(|p| self.world.u64(at + p));
                let parent = parent.filter(|p| is_object(self.world, *p));
                if let Some(parent) = parent.filter(|p| self.types.insert(*p)) {
                    self.kinds.remove(&parent);
                    open.push(parent);
                }
                let kinds = self.elements(at).into_iter();
                next.extend(kinds.filter_map(|e| self.world.u64(e + self.layout.field_kind)));
            } else {
                next.extend(self.inner.and_then(|i| self.world.u64(at + i)));
            }
            for to in next {
                let known = self.types.contains(&to) || self.kinds.contains(&to);
                if known || !is_object(self.world, to) {
                    continue;
                }
                if self.elements(to).is_empty() {
                    self.kinds.insert(to);
                } else {
                    self.types.insert(to);
                }
                open.push(to);
            }
        }
    }
}

/// The virtual function that empty objects tell their type by, what they answer by class
/// table, and the list of fields in it.
fn types_of_empty_objects(
    world: &World<'_>,
    tables: &[u64],
) -> Option<(usize, BTreeMap<u64, u64>, Layout)> {
    let places: Vec<u64> = parts(TYPE_LEN).collect();
    let mut best: Option<(usize, usize, BTreeMap<u64, u64>, Layout)> = None;
    for slot in 0..TYPE_FUNCTIONS {
        let answers = in_parallel(
            tables.len(),
            64,
            || Asker::new(world),
            |asker, i| asker.empty(tables[i], slot),
        );
        let types: BTreeMap<u64, u64> = tables
            .iter()
            .zip(answers)
            .filter_map(|(table, record)| Some((*table, record?)))
            .collect();
        let mut records: Vec<u64> = types.values().copied().collect();
        records.sort_unstable();
        records.dedup();
        let lists = pointing_back(world, &records, &places, &Shape::ALL, FIELD_LEN, |_| true);
        let layout = lists
            .iter()
            .filter(|l| l.records > 1)
            .find_map(|l| Some((l.elements, describe_fields(world, &records, l)?)));
        if let Some((elements, layout)) = layout {
            if best.as_ref().is_none_or(|b| elements > b.0) {
                best = Some((elements, slot, types, layout));
            }
        }
    }
    best.map(|(_, slot, types, layout)| (slot, types, layout))
}

/// Finds the kind and the offset in the elements of `list`. None when they are no fields:
/// a type may well list its functions or the types that extend it in the same way.
fn describe_fields(world: &World<'_>, records: &[u64], list: &PointingBack) -> Option<Layout> {
    let lists: Vec<Vec<u64>> = records
        .iter()
        .map(|r| list.shape.read(world, r + list.at))
        .filter(|l| !l.is_empty())
        .collect();
    let all: Vec<u64> = lists.iter().flatten().copied().collect();
    let kinds = |at: u64| {
        all.iter()
            .filter(|e| world.u64(*e + at).is_some_and(|k| is_object(world, k)))
            .count()
    };
    let (field_kind, votes) = vote(parts(FIELD_LEN).filter(|at| *at != list.back), kinds)?;
    if votes * 10 < all.len() * 9 {
        return None;
    }
    let long = || lists.iter().filter(|l| l.len() > 2);
    let differs = |at: u64| {
        long()
            .filter(|list| {
                let values: Vec<u32> = list.iter().filter_map(|e| world.u32(e + at)).collect();
                let different: BTreeSet<u32> = values.iter().copied().collect();
                let (Some(first), Some(last)) = (different.first(), different.last()) else {
                    return false;
                };
                // Numbers that count up one by one are the field's number, not its place.
                let counts = (last - first) as usize + 1 == values.len();
                different.len() * 10 >= values.len() * 9 && *last < MAX_OFFSET && !counts
            })
            .count()
    };
    let taken: Vec<u64> = parts(FIELD_LEN)
        .filter(|at| holds_addresses(world, &all, *at))
        .collect();
    let halves = (0..FIELD_LEN / 4).map(|i| i * 4);
    let (field_offset, votes) = vote(halves.filter(|at| !taken.contains(&(at & !7))), differs)?;
    (votes * 2 >= long().count()).then_some(Layout {
        list: list.shape,
        fields: list.at,
        field_owner: list.back,
        field_kind,
        field_offset,
        ..Layout::default()
    })
}

/// Finds the pointer from a type to the one it extends.
fn find_parent(world: &World<'_>, records: &Records<'_>) -> Option<u64> {
    let mut votes: Vec<(bool, usize, std::cmp::Reverse<u64>)> = Vec::new();
    for at in parts(TYPE_LEN).filter(|at| *at != records.layout.fields) {
        let to: Vec<u64> = records
            .types
            .iter()
            .filter_map(|of| world.u64(of + at).filter(|to| to != of))
            .filter(|to| records.types.contains(to) || !records.elements(*to).is_empty())
            .collect();
        if !to.is_empty() {
            let different: FastSet<u64> = to.iter().copied().collect();
            // A pointer to the next type in some chain never leads to the same one twice.
            votes.push((different.len() < to.len(), to.len(), std::cmp::Reverse(at)));
        }
    }
    votes.into_iter().max().map(|best| best.2 .0)
}

/// Every object in memory with its type, and the virtual function that knew a more exact
/// one than the class table does: a class made by a script has the table of its parent.
fn typed_objects(
    world: &World<'_>,
    records: &Records<'_>,
    tables: &BTreeMap<u64, u64>,
) -> (Vec<(u64, u64)>, Option<usize>) {
    let mut found = objects(world, tables);
    let more_exact = |asker: &mut Asker<'_>, object: u64, table: u64, slot: usize| {
        let native = tables[&table];
        let own = asker.record(object, slot)?;
        let better = own != native && is_object(world, own) && records.extends(own, native);
        better.then_some(own)
    };
    let mut seen: FastMap<u64, usize> = FastMap::default();
    let sample: Vec<(u64, u64)> = found
        .iter()
        .copied()
        .filter(|(_, table)| {
            let seen = seen.entry(*table).or_default();
            *seen += 1;
            *seen <= ASKED
        })
        .collect();
    let knew = in_parallel(
        TYPE_FUNCTIONS,
        1,
        || Asker::new(world),
        |asker, slot| {
            sample
                .iter()
                .filter(|(at, table)| more_exact(asker, *at, *table, slot).is_some())
                .count()
        },
    );
    let slot = vote(0..TYPE_FUNCTIONS as u64, |slot| knew[slot as usize]).map(|v| v.0 as usize);
    let own = in_parallel(
        slot.map_or(0, |_| found.len()),
        256,
        || Asker::passing_through(world),
        |asker, i| more_exact(asker, found[i].0, found[i].1, slot?),
    );
    let mut own = own.into_iter();
    for (_, table) in &mut found {
        *table = own.next().flatten().unwrap_or_else(|| tables[table]);
    }
    (found, slot)
}

/// Finds the types, their fields and the objects.
pub(super) fn find(
    world: &World<'_>,
    names: &mut Names,
    progress: &dyn Fn(&str),
) -> Result<(TypeList, KindFunctions), String> {
    let tables = class_tables(world);
    progress(&format!("{} class tables in use", tables.len()));
    let (slot, mut tables, layout) = types_of_empty_objects(world, &tables)
        .ok_or("no list of types found: no virtual function of the game's objects leads to one")?;
    let mut records = Records {
        world,
        types: tables.values().copied().collect(),
        kinds: BTreeSet::new(),
        inner: None,
        kind_names: FastMap::default(),
        layout,
    };
    records.layout.type_function = slot;
    records.layout.parent = find_parent(world, &records);
    progress(&format!(
        "{} classes tell their type, {} types so far",
        tables.len(),
        records.types.len()
    ));
    let (mut objects, exact) = typed_objects(world, &records, &tables);
    records.layout.exact_type_function = exact;
    records.types.extend(objects.iter().map(|o| o.1));
    progress(&format!("{} objects of these types", objects.len()));

    let mut functions = name_all(&mut records, names, progress)?;
    let named = |at: &u64| names.at(world, at + records.layout.type_name).is_some();
    let before = records.types.len();
    let types: BTreeSet<u64> = records.types.iter().copied().filter(named).collect();
    if types.len() < FEWEST || types.len() * 2 < before {
        return Err("no list of types found: what looks like one holds no names".into());
    }
    records.types = types;
    tables.retain(|_, of| records.types.contains(of));
    objects.retain(|o| records.types.contains(&o.1));
    let list = describe(records, names, &mut functions, tables, objects);
    let fields: usize = list.types.values().map(|t| t.fields.len()).sum();
    progress(&format!("{} types with {fields} fields", list.types.len()));
    Ok((list, functions))
}

/// Reads the names of types, fields and kinds, and finds the kinds that kinds lead to.
fn name_all(
    records: &mut Records<'_>,
    names: &mut Names,
    progress: &dyn Fn(&str),
) -> Result<KindFunctions, String> {
    /// Types lead to kinds, those to others, and each new name may help to find more.
    const ROUNDS: usize = 5;
    let world = records.world;
    let mut functions = KindFunctions::default();
    for _ in 0..ROUNDS {
        records.spread();
        let types: Vec<u64> = records.types.iter().copied().collect();
        let kinds: Vec<u64> = records.kinds.iter().copied().collect();
        let fields: Vec<Vec<u64>> = types.iter().map(|of| records.elements(*of)).collect();
        let places = || parts(FIELD_LEN).skip(1);
        if functions.name.is_some() {
            let unasked: Vec<u64> = kinds
                .iter()
                .copied()
                .filter(|kind| !records.kind_names.contains_key(kind))
                .collect();
            let answers = functions.ask(world, &unasked);
            let answers = unasked.into_iter().zip(answers);
            let told = answers.filter_map(|(kind, (name, _))| Some((kind, name?)));
            records.kind_names.extend(told);
        }
        let of_fields = fields.iter().flatten().map(|field| (field, 0));
        let values = types
            .iter()
            .chain(&kinds)
            .map(|at| (at, 1))
            .chain(of_fields)
            .flat_map(|(at, skip)| {
                let words = parts(FIELD_LEN).skip(skip);
                words.filter_map(move |p| world.u64(at + p))
            });
        if !names.learn(world, values.chain(records.kind_names.values().copied())) {
            break;
        }
        // Names tell things apart. Other texts, such as a group, repeat.
        let different = |of: &[u64], at: u64| {
            let texts = of.iter().filter_map(|e| names.at(world, e + at));
            texts.collect::<BTreeSet<_>>().len()
        };
        let of_types: Vec<(u64, usize)> = places().map(|p| (p, different(&types, p))).collect();
        let taken = [records.layout.field_owner, records.layout.field_kind];
        let of_fields: Vec<(u64, usize)> = parts(FIELD_LEN)
            .filter(|p| !taken.contains(p))
            .map(|p| (p, fields.iter().map(|l| different(l, p)).sum()))
            .collect();
        let layout = &mut records.layout;
        layout.type_name = first_of_best(&of_types).ok_or("no list of types found: no names")?;
        layout.field_name = first_of_best(&of_fields).ok_or("no list of types found: no names")?;
        let most = different(&types, layout.type_name);
        layout.other_name = of_types
            .iter()
            .find(|(p, n)| *p > layout.type_name && n * 10 >= most * 9)
            .map(|v| v.0);
        if functions.name.is_none() {
            // The function that tells the name of a type tells that of every kind.
            let known: Vec<(u64, u64)> = types
                .iter()
                .filter_map(|of| Some((*of, world.u64(of + layout.type_name)?)))
                .filter(|(_, name)| names.of(*name).is_some())
                .collect();
            functions.name = function_that_tells(world, &known, u64::MAX);
        }
        records.inner = find_inner(records, names).or(records.inner);
        progress(&format!(
            "{} types and {} other kinds of value so far",
            types.len(),
            kinds.len()
        ));
    }
    Ok(functions)
}

/// Finds the pointer from a kind called `array:X` to the kind called `X`.
fn find_inner(records: &Records<'_>, names: &Names) -> Option<u64> {
    const KIND_LEN: u64 = 0x80;
    let lists: Vec<(u64, &str)> = records
        .kinds
        .iter()
        .filter_map(|kind| {
            let (_, inner) = records.name(names, *kind)?.split_once(':')?;
            Some((*kind, inner.rsplit(',').next()?))
        })
        .collect();
    let leads = |at: u64| {
        lists
            .iter()
            .filter(|(kind, inner)| {
                records
                    .world
                    .u64(kind + at)
                    .filter(|to| is_object(records.world, *to))
                    .is_some_and(|to| records.name(names, to) == Some(*inner))
            })
            .count()
    };
    vote(parts(KIND_LEN).skip(1), leads).map(|v| v.0)
}

/// Finds the size of a type's objects: the number that reaches past the last field, not
/// far past it, and is no smaller than the parent's.
fn find_size(records: &Records<'_>, last: &BTreeMap<u64, u32>) -> Option<u64> {
    /// Bytes after the last listed field that a type may have.
    const MORE: u32 = 1024;
    let world = records.world;
    let fits = |at: u64| {
        last.iter()
            .filter(|(of, last)| {
                let size = world.u32(*of + at).unwrap_or(0);
                let parent = records.parent(**of).and_then(|p| world.u32(p + at));
                let least = parent.unwrap_or(0).max(**last);
                size > **last && size >= least && size.is_multiple_of(4) && size <= least + MORE
            })
            .count()
    };
    let types: Vec<u64> = records.types.iter().copied().collect();
    let halves = (8 / 4..TYPE_LEN / 4)
        .map(|i| i * 4)
        .filter(|at| !holds_addresses(world, &types, at & !7));
    let (at, votes) = vote(halves, fits)?;
    (votes * 2 >= last.len()).then_some(at)
}

/// Finds the bit that marks a value in a block of its own. Practically all fields that lie
/// past their object have it, and no other bit that they share is as rare.
fn find_apart(world: &World<'_>, layout: &Layout, fields: &[u64], past: &[u64]) -> Option<u64> {
    let known = [layout.field_owner, layout.field_kind, layout.field_name];
    let offset = layout.field_offset * 8..layout.field_offset * 8 + 32;
    let last = known.into_iter().max()?.max(layout.field_offset & !7);
    let count = |of: &[u64], bit: u64| of.iter().filter(|f| has_bit(world, **f, bit)).count();
    let shared = (0..(last + 16) * 8)
        .filter(|bit| !known.contains(&(bit / 64 * 8)) && !offset.contains(bit))
        .filter(|bit| count(past, *bit) * 100 >= past.len() * 99)
        .min_by_key(|bit| (count(fields, *bit), *bit));
    shared.filter(|_| past.len() >= FEWEST)
}

fn has_bit(world: &World<'_>, record: u64, bit: u64) -> bool {
    let word = world.u64(record + bit / 64 * 8);
    word.is_some_and(|word| word >> (bit % 64) & 1 != 0)
}

/// Puts together what is known.
fn describe(
    mut records: Records<'_>,
    names: &Names,
    functions: &mut KindFunctions,
    tables: BTreeMap<u64, u64>,
    objects: Vec<(u64, u64)>,
) -> TypeList {
    let world = records.world;
    let mut fields: BTreeMap<u64, Vec<u64>> = records
        .types
        .iter()
        .map(|of| (*of, records.elements(*of)))
        .collect();
    let offset = |field: u64| world.u32(field + records.layout.field_offset).unwrap_or(0);
    let last = fields
        .iter()
        .filter_map(|(of, list)| Some((*of, list.iter().map(|f| offset(*f)).max()?)))
        .collect();
    let size_at = find_size(&records, &last);
    let size = |of: u64| size_at.and_then(|at| world.u32(of + at)).unwrap_or(0);
    let all: Vec<u64> = fields.values().flatten().copied().collect();
    let past: Vec<u64> = fields
        .iter()
        .flat_map(|(of, list)| list.iter().filter(|f| offset(**f) >= size(*of)))
        .copied()
        .collect();
    let apart = size_at.and_then(|_| find_apart(world, &records.layout, &all, &past));
    records.layout.size = size_at;
    records.layout.field_apart = apart;

    // The function that tells the size of a type tells that of every kind. It also tells
    // types from other records that an object may answer with.
    let known: Vec<(u64, u64)> = fields
        .iter()
        .filter(|(_, list)| !list.is_empty())
        .map(|(of, _)| (*of, u64::from(size(*of))))
        .filter(|(_, size)| *size > 0)
        .collect();
    functions.size = function_that_tells(world, &known, u64::from(u32::MAX));
    let empty: Vec<u64> = fields
        .iter()
        .filter(|(_, list)| list.is_empty())
        .map(|(of, _)| *of)
        .collect();
    let told = functions.ask(world, &empty);
    let others = empty.iter().zip(told);
    let others: Vec<u64> = others
        .filter(|(of, (_, told))| functions.size.is_some() && *told != size(**of))
        .map(|(of, _)| *of)
        .collect();
    for of in others {
        fields.remove(&of);
        records.types.remove(&of);
        records.kinds.insert(of);
    }
    let mut tables = tables;
    tables.retain(|_, of| records.types.contains(of));
    let mut objects = objects;
    objects.retain(|o| records.types.contains(&o.1));
    let kinds: Vec<u64> = records.kinds.iter().copied().collect();
    let sizes = functions.ask(world, &kinds);
    let layout = &records.layout;
    let text = |at: u64| names.at(world, at).unwrap_or_default().to_owned();
    TypeList {
        types: fields
            .iter()
            .map(|(of, list)| {
                let name = text(of + layout.type_name);
                let other_name = layout.other_name.map(|at| text(of + at));
                let of_field = |field: &u64| Field {
                    name: text(field + layout.field_name),
                    offset: offset(*field),
                    kind: world.u64(field + layout.field_kind).unwrap_or(0),
                    apart: apart.is_some_and(|bit| has_bit(world, *field, bit)),
                };
                let found = Type {
                    other_name: other_name.filter(|other| !other.is_empty() && *other != name),
                    name,
                    parent: records.parent(*of),
                    size: size(*of),
                    fields: list.iter().map(of_field).collect(),
                };
                (*of, found)
            })
            .collect(),
        kinds: kinds
            .iter()
            .zip(sizes)
            .map(|(kind, (_, size))| {
                let name = records.name(names, *kind).unwrap_or_default().to_owned();
                let holds = name.contains(':') || name.starts_with('[');
                let inner = records.inner.filter(|_| holds);
                let inner = inner.and_then(|at| world.u64(kind + at));
                let found = Kind {
                    size: if size > 0 {
                        size
                    } else {
                        plain_size(&name).unwrap_or(0)
                    },
                    inner: inner.filter(|to| is_object(world, *to)),
                    name,
                };
                (*kind, found)
            })
            .collect(),
        tables,
        functions: Vec::new(),
        objects,
        layout: records.layout,
    }
}
