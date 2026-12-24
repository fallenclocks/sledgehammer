//! Finds the functions that types list for scripts: their names, what they take and
//! return, and their native code.

use std::collections::{BTreeMap, BTreeSet};

use super::super::world::World;
use super::super::{in_parallel, FastSet};
use super::ask::{Asker, ANSWER};
use super::memory::{holds_addresses, is_object, parts, vote, Names};
use super::records::{pointing_back, KindFunctions};
use super::{Code, Function, Kind, TypeList};

/// Bytes of a type's record that are looked at for lists of functions.
const TYPE_LEN: u64 = 0x200;
/// Bytes of a function's record that are looked at.
const FUNCTION_LEN: u64 = 0x140;
/// Bytes of a function's record that are looked at for its name.
const NAME_END: u64 = 0x40;
/// Functions looked at to learn what stands where.
const SAMPLE: usize = 4_000;
/// Fewest functions that make a list.
const FEWEST: usize = 3;
/// Numbers of native functions stay below this.
const MAX_NUMBER: u32 = 1 << 20;
/// Instructions that a function may take on an empty object.
const SHORT: u64 = 20_000;

/// One function's record.
struct Record {
    at: u64,
    owner: u64,
    /// Which of the lists it stands in.
    list: usize,
}

/// Adds the functions to `list`, if the game's types have any.
pub(super) fn find(
    world: &World<'_>,
    list: &mut TypeList,
    kinds: &KindFunctions,
    names: &mut Names,
    progress: &dyn Fn(&str),
) {
    let records = records(world, list);
    if records.len() < FEWEST {
        progress("the types list no functions");
        return;
    }
    let sample: Vec<u64> = records
        .iter()
        .step_by(records.len().div_ceil(SAMPLE))
        .map(|r| r.at)
        .collect();
    let result = result_place(world, list, &sample);
    let lists = parameter_lists(world, list, &sample);
    list.layout.function_result = result;
    list.layout.function_parameters = lists.first().copied();

    let layout = list.layout.clone();
    let kind_of = |field: u64| world.u64(field + layout.field_kind).unwrap_or(0);
    let mut functions: Vec<Function> = records
        .iter()
        .map(|r| Function {
            owner: r.owner,
            list: r.list,
            result: result
                .and_then(|at| world.u64(r.at + at))
                .filter(|field| is_field(world, layout.field_kind, *field))
                .map(kind_of),
            ..Function::default()
        })
        .collect();
    let parameters: Vec<Vec<u64>> = records
        .iter()
        .map(|r| {
            let at = layout.function_parameters.map(|at| r.at + at);
            at.map_or(Vec::new(), |at| layout.list.read(world, at))
        })
        .collect();
    let used = functions.iter().filter_map(|f| f.result);
    let used = used.chain(parameters.iter().flatten().map(|field| kind_of(*field)));
    let more: BTreeSet<u64> = used
        .filter(|k| !list.types.contains_key(k) && !list.kinds.contains_key(k))
        .collect();
    let more: Vec<u64> = more.into_iter().collect();
    let told = kinds.ask(world, &more);

    let of_functions = records
        .iter()
        .flat_map(|r| parts(NAME_END).filter_map(move |p| world.u64(r.at + p)));
    let of_parameters = parameters
        .iter()
        .flatten()
        .filter_map(|field| world.u64(field + layout.field_name));
    let of_kinds = told.iter().filter_map(|(name, _)| *name);
    names.learn(world, of_functions.chain(of_parameters).chain(of_kinds));
    for (kind, (name, size)) in more.into_iter().zip(told) {
        let name = name.and_then(|name| names.of(name)).unwrap_or_default();
        let found = Kind {
            name: name.to_owned(),
            size,
            inner: None,
        };
        list.kinds.insert(kind, found);
    }
    let Some(name) = name_place(world, &records, names) else {
        progress("the types list functions without names");
        return;
    };
    list.layout.function_name = name;
    for ((function, record), fields) in functions.iter_mut().zip(&records).zip(&parameters) {
        let text = |at: u64| names.at(world, at).unwrap_or_default().to_owned();
        function.name = text(record.at + name);
        function.parameters = fields
            .iter()
            .map(|field| (text(field + layout.field_name), kind_of(*field)))
            .collect();
    }
    // Any list with something in it may be the one of the parameters.
    let takes: Vec<bool> = records
        .iter()
        .map(|r| {
            let some = |at: &u64| !layout.list.read(world, r.at + at).is_empty();
            lists.iter().any(some)
        })
        .collect();
    list.functions = functions;
    find_code(world, list, &records, &takes);
    let native = list.functions.iter().filter(|f| f.code.is_some()).count();
    progress(&format!(
        "{} functions, {native} of them with native code",
        list.functions.len()
    ));
}

/// The functions: elements of other lists than that of the fields which also point back to
/// their type.
fn records(world: &World<'_>, list: &mut TypeList) -> Vec<Record> {
    let layout = &mut list.layout;
    let types: Vec<u64> = list.types.keys().copied().collect();
    let fields: FastSet<u64> = types
        .iter()
        .flat_map(|of| layout.list.read(world, of + layout.fields))
        .collect();
    let places: Vec<u64> = parts(TYPE_LEN).filter(|at| *at != layout.fields).collect();
    let is_new = |e: u64| !fields.contains(&e) && !list.types.contains_key(&e);
    let shape = [layout.list];
    let lists = pointing_back(world, &types, &places, &shape, FUNCTION_LEN, is_new);
    let mut votes: BTreeMap<u64, usize> = BTreeMap::new();
    for list in &lists {
        *votes.entry(list.back).or_default() += list.elements;
    }
    let Some((back, all)) = vote(votes.keys().copied(), |back| votes[&back]) else {
        return Vec::new();
    };
    // Methods and static functions have a list each. Chance finds are rare.
    layout.function_owner = back;
    layout.functions = lists
        .iter()
        .filter(|l| l.back == back && l.elements * 200 > all)
        .map(|l| l.at)
        .collect();
    layout.functions.sort_unstable();
    let mut seen = FastSet::default();
    let mut out = Vec::new();
    for owner in types {
        for (place, at) in layout.functions.iter().enumerate() {
            for at in layout.list.read(world, owner + at) {
                if is_new(at) && world.u64(at + back) == Some(owner) && seen.insert(at) {
                    let list = place;
                    out.push(Record { at, owner, list });
                }
            }
        }
    }
    out
}

/// Whether a record like that of a field stands at `at`: it says what kind of value it is.
fn is_field(world: &World<'_>, kind: u64, at: u64) -> bool {
    at.is_multiple_of(8)
        && world.is_own_data(at)
        && world
            .u64(at + kind)
            .is_some_and(|kind| is_object(world, kind))
}

fn result_place(world: &World<'_>, list: &TypeList, sample: &[u64]) -> Option<u64> {
    let places = parts(FUNCTION_LEN).filter(|at| *at != list.layout.function_owner);
    let fields = |at: u64| {
        let to = sample.iter().filter_map(|f| world.u64(f + at));
        to.filter(|to| is_field(world, list.layout.field_kind, *to))
            .count()
    };
    vote(places, fields)
        .filter(|(_, votes)| votes * 20 > sample.len())
        .map(|v| v.0)
}

/// The lists of fields in a function: what it takes, and what it keeps while it runs. They
/// stand before the pointer to its type.
fn parameter_lists(world: &World<'_>, list: &TypeList, sample: &[u64]) -> Vec<u64> {
    let layout = &list.layout;
    parts(layout.function_owner)
        .filter(|at| {
            let (mut right, mut wrong) = (0, 0);
            for function in sample {
                let elements = layout.list.read(world, function + at);
                if elements.is_empty() {
                    continue;
                }
                let fields = |e: &u64| is_field(world, layout.field_kind, *e);
                if elements.iter().all(fields) {
                    right += 1;
                } else {
                    wrong += 1;
                }
            }
            right * 100 > sample.len() && wrong * 20 < right
        })
        .collect()
}

/// Where the name that scripts use stands. A second, longer one spells out the parameters.
fn name_place(world: &World<'_>, records: &[Record], names: &Names) -> Option<u64> {
    let named: Vec<(u64, usize, usize)> = parts(NAME_END)
        .map(|at| {
            let texts = records.iter().filter_map(|r| names.at(world, r.at + at));
            let texts: Vec<&str> = texts.collect();
            let different: BTreeSet<&str> = texts.iter().copied().collect();
            let len: usize = texts.iter().map(|text| text.len()).sum();
            (at, different.len(), len * 100 / texts.len().max(1))
        })
        .collect();
    let most = named.iter().map(|n| n.1).max().filter(|n| *n > 0)?;
    named
        .iter()
        .filter(|n| n.1 * 10 >= most * 9)
        .min_by_key(|n| (n.2, n.0))
        .map(|n| n.0)
}

/// Finds each function's native code: its address in the record, or a number in it that
/// counts through a long table of addresses.
fn find_code(world: &World<'_>, list: &mut TypeList, records: &[Record], takes: &[bool]) {
    let addresses = |at: u64| {
        let all: BTreeSet<u64> = records
            .iter()
            .filter_map(|r| world.u64(r.at + at))
            .filter(|to| world.in_code(*to))
            .collect();
        all.len()
    };
    if let Some((at, _)) =
        vote(parts(FUNCTION_LEN), addresses).filter(|(_, votes)| votes * 20 > records.len())
    {
        for (function, record) in list.functions.iter_mut().zip(records) {
            let code = world.u64(record.at + at);
            function.code = code.filter(|to| world.in_code(*to));
        }
        list.layout.function_code = Some(Code::Address(at));
        return;
    }
    let Some((at, top)) = number_place(world, records) else {
        return;
    };
    let number = |r: &Record| world.u32(r.at + at).filter(|n| (1..=top).contains(n));
    let mut tables = Vec::new();
    for place in 0..list.layout.functions.len() {
        let of_list: Vec<(usize, u32)> = records
            .iter()
            .enumerate()
            .filter(|(_, r)| r.list == place)
            .filter_map(|(i, r)| Some((i, number(r)?)))
            .collect();
        let start = table_start(world, list, &of_list, takes);
        for &(i, number) in start.iter().flat_map(|_| &of_list) {
            let code = start.and_then(|start| world.u64(start + u64::from(number) * 8));
            list.functions[i].code = code.filter(|to| world.in_code(*to));
        }
        tables.push(start.unwrap_or(0));
    }
    if tables.iter().any(|start| *start != 0) {
        list.layout.function_code = Some(Code::Number(at, tables));
    }
}

/// Where a number stands that differs from function to function, and the largest one.
fn number_place(world: &World<'_>, records: &[Record]) -> Option<(u64, u32)> {
    let all: Vec<u64> = records.iter().map(|r| r.at).collect();
    (0..FUNCTION_LEN / 4)
        .map(|i| i * 4)
        .filter(|at| !holds_addresses(world, &all, at & !7))
        .filter_map(|at| {
            let numbers: Vec<(usize, u32)> = records
                .iter()
                .filter_map(|r| Some((r.list, world.u32(r.at + at)?)))
                .filter(|(_, n)| (1..MAX_NUMBER).contains(n))
                .collect();
            let different: BTreeSet<(usize, u32)> = numbers.iter().copied().collect();
            let top = numbers.iter().map(|n| n.1).max()?;
            let common = different.len() * 20 > records.len();
            let differ = different.len() * 20 >= numbers.len() * 19;
            let dense = (top as usize) < records.len() * 8 + 64;
            (common && differ && dense).then_some((different.len(), std::cmp::Reverse(at), top))
        })
        .max()
        .map(|(_, at, top)| (at.0, top))
}

/// Runs of addresses of code, with gaps of zeros, in the program's writable data: the
/// first one and how many there is room for.
fn code_tables(world: &World<'_>, least: usize) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for &(start, end) in world.globals() {
        let mut run: Option<(u64, u64, usize)> = None;
        for at in (start.next_multiple_of(8)..end.saturating_sub(7)).step_by(8) {
            match world.u64(at) {
                Some(0) => {}
                Some(to) if world.in_code(to) => {
                    let (from, _, count) = run.unwrap_or((at, at, 0));
                    run = Some((from, at, count + 1));
                }
                _ => out.extend(run.take()),
            }
        }
        out.extend(run);
    }
    out.into_iter()
        .filter(|(_, _, count)| *count >= least)
        .map(|(from, last, _)| (from, (last - from) / 8 + 1))
        .collect()
}

/// Finds the table that the numbers of one list count through. With the right start,
/// functions write as many bytes as their result has.
fn table_start(
    world: &World<'_>,
    list: &TypeList,
    numbers: &[(usize, u32)],
    takes: &[bool],
) -> Option<u64> {
    /// Entries by which a table may start earlier or later than its first address.
    const NEAR: u64 = 4;
    const TRIED: usize = 400;
    let used: BTreeSet<u64> = numbers.iter().map(|n| u64::from(n.1)).collect();
    let (first, top) = (*used.first()?, *used.last()?);
    let mut starts = BTreeSet::new();
    for (from, count) in code_tables(world, (used.len() * 9 / 10).max(FEWEST)) {
        for near in 0..=NEAR {
            starts.insert(from.wrapping_sub(near * 8));
            starts.insert(from + near * 8);
            starts.insert((from + (count + near) * 8).wrapping_sub((top + 1) * 8));
        }
        starts.insert(from.wrapping_sub(first * 8));
    }
    let code = |start: u64, number: u64| {
        let to = world.u64(start.wrapping_add(number * 8));
        to.filter(|to| world.in_code(*to))
    };
    let starts: Vec<u64> = starts
        .into_iter()
        .filter(|start| {
            let lead = used.iter().filter(|n| code(*start, **n).is_some()).count();
            lead * 10 >= used.len() * 9
        })
        .collect();
    let simple: Vec<(u64, usize)> = numbers
        .iter()
        .filter(|(i, _)| !takes[*i])
        .filter_map(|(i, number)| Some((u64::from(*number), list.functions[*i].result?)))
        .map(|(number, kind)| (number, list.size(kind) as usize))
        .filter(|(_, size)| (1..=ANSWER).contains(size))
        .collect();
    let simple: Vec<(u64, usize)> = simple
        .iter()
        .step_by(simple.len().div_ceil(TRIED).max(1))
        .copied()
        .collect();
    let answers = in_parallel(
        starts.len(),
        1,
        || Asker::new(world),
        |asker, i| {
            let (mut right, mut wrong) = (0, 0);
            for (number, size) in &simple {
                let Some(code) = code(starts[i], *number) else {
                    continue;
                };
                let blank = asker.blank();
                match asker.native(code, blank, SHORT, None).map(|a| a.wrote) {
                    Some(wrote) if wrote == *size => right += 1,
                    None | Some(0) => {}
                    Some(_) => wrong += 1,
                }
            }
            (
                right,
                std::cmp::Reverse(wrong),
                std::cmp::Reverse(starts[i]),
            )
        },
    );
    let (right, wrong, start) = answers.into_iter().max()?;
    (right >= FEWEST && right > wrong.0 * 2).then_some(start.0)
}
