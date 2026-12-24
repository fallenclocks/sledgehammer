//! Finds the members that functions return, by changing what they read.

use std::collections::BTreeMap;

use super::super::world::World;
use super::super::{in_parallel, FastMap};
use super::ask::{Answer, Asker, ANSWER};
use super::{Member, TypeList};

/// Objects that each function is called on.
const OBJECTS: usize = 6;
/// Instructions that a function may take on a real object.
const BUDGET: u64 = 200_000;
/// Cells that a function may read before it counts as more than a simple one.
const MAX_CELLS: usize = 128;
/// Pointers that may lead from an object to a member.
const MAX_POINTERS: usize = 3;
/// Bytes past a pointer's target at which a member may still stand.
const MAX_MEMBER: u64 = 0x1_0000;

/// A function to call.
struct Call<'l> {
    /// Its place in the list of functions.
    function: usize,
    code: u64,
    /// Bytes of its answer.
    size: usize,
    /// Objects of its type, with their sizes.
    objects: &'l [(u64, u64)],
}

/// Calls every function that takes nothing and returns something on objects of its type,
/// and notes which member the answer is.
pub(super) fn find(world: &World<'_>, list: &mut TypeList, progress: &dyn Fn(&str)) {
    let mut lines: FastMap<u64, Vec<u64>> = FastMap::default();
    let mut objects: FastMap<u64, Vec<(u64, u64)>> = FastMap::default();
    for (at, of) in &list.objects {
        for base in lines.entry(*of).or_insert_with(|| list.line(*of)) {
            let some = objects.entry(*base).or_default();
            if some.len() < OBJECTS {
                some.push((*at, u64::from(list.size(*of))));
            }
        }
    }
    let calls: Vec<Call<'_>> = list
        .functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.parameters.is_empty())
        .filter_map(|(function, f)| {
            Some(Call {
                function,
                code: f.code?,
                size: (list.size(f.result?) as usize).min(ANSWER),
                objects: objects.get(&f.owner)?,
            })
        })
        .filter(|call| call.size > 0)
        .collect();
    let members = in_parallel(
        calls.len(),
        8,
        || Asker::new(world),
        |asker, i| {
            let call = &calls[i];
            let mut votes: BTreeMap<Member, usize> = BTreeMap::new();
            for object in call.objects {
                if let Some(member) = member(world, asker, call.code, *object, call.size) {
                    *votes.entry(member).or_default() += 1;
                }
            }
            votes
                .into_iter()
                .max_by_key(|(member, objects)| (*objects, member.exact))
                .map(|(member, objects)| Member { objects, ..member })
        },
    );
    let called = calls.len();
    let found: Vec<(usize, Member)> = calls
        .iter()
        .zip(members)
        .filter_map(|(call, member)| Some((call.function, member?)))
        .collect();
    progress(&format!(
        "{called} functions called on real objects, {} return a member",
        found.len()
    ));
    for (i, member) in found {
        list.functions[i].member = Some(member);
    }
}

/// The member of the object (address and size) that `code` answers with in `size` bytes.
fn member(
    world: &World<'_>,
    asker: &mut Asker<'_>,
    code: u64,
    object: (u64, u64),
    size: usize,
) -> Option<Member> {
    let (answer, mut cells) = asker.watched(code, object.0, BUDGET)?;
    cells.retain(|cell| world.is_own_data(cell.0));
    if answer.wrote == 0 || cells.len() > MAX_CELLS {
        return None;
    }
    let budget = answer.steps * 4 + 1_000;
    // Bytes of the answer that are copies, by where its first byte would come from.
    let mut copies: BTreeMap<u64, u64> = BTreeMap::new();
    let mut shapers: Vec<(u64, u64)> = Vec::new();
    for &(at, len) in &cells {
        let len = usize::from(len).min(16);
        let mut old = [0; 16];
        if !world.read(at, &mut old[..len]) {
            continue;
        }
        let tries: Vec<(Vec<u8>, Answer)> = changes(&old[..len])
            .into_iter()
            .filter_map(|new| {
                let changed = asker.native(code, object.0, budget, &[(at, &new)])?;
                Some((new, changed))
            })
            .collect();
        let differs = |changed: &Answer| changed.bytes[..size] != answer.bytes[..size];
        if tries.iter().any(|(_, changed)| differs(changed)) {
            shapers.push((at, len as u64));
        }
        if let Some((base, bits)) = copy(&answer, &tries, at, size) {
            *copies.entry(base).or_default() |= bits;
        }
    }
    let whole = size as u32;
    let straight = copies
        .iter()
        .map(|(base, bits)| (bits.trailing_ones().min(whole), *base))
        .max_by_key(|(bytes, base)| (*bytes, std::cmp::Reverse(*base)))
        .filter(|(bytes, _)| *bytes == whole || *bytes >= 8);
    let (from, len, exact) = match straight.or_else(|| handle(world, &answer, &cells, size)) {
        Some((bytes, base)) => (base, bytes, true),
        None => {
            // A function that finds no pointer where one was returns nothing.
            let leads = |cell: &(u64, u64)| {
                let Some(to) = world.u64(cell.0).filter(|_| cell.1 == 8) else {
                    return false;
                };
                let block = to..to.saturating_add(MAX_MEMBER);
                shapers.iter().any(|c| c != cell && block.contains(&c.0))
            };
            let shapers: Vec<&(u64, u64)> = shapers.iter().filter(|c| !leads(c)).collect();
            let from = shapers.iter().map(|c| c.0).min()?;
            let to = shapers.iter().map(|c| c.0 + c.1).max()?;
            if to - from > 8 {
                return None;
            }
            (from, (to - from) as u32, false)
        }
    };
    let (through, offset) = way(world, &cells, object, from)?;
    Some(Member {
        through,
        offset,
        len,
        exact,
        objects: 0,
    })
}

/// Other values for a cell: a neighbouring one, a far one whose bytes differ from each other
/// where the old ones were the same, and nothing.
fn changes(old: &[u8]) -> Vec<Vec<u8>> {
    let near: Vec<u8> = old.iter().map(|b| b ^ 1).collect();
    let far = (0..).zip(old).map(|(i, b)| b ^ (0xFF - i)).collect();
    let none = vec![0; old.len()];
    let mut out = vec![near, far];
    if old.iter().any(|b| *b != 0) && !out.contains(&none) {
        out.push(none);
    }
    out
}

/// Whether the answer took on bytes of the cell at `at` in each of `tries`, which hold the
/// new bytes of the cell and what the function answered then: the address that the
/// answer's first byte comes from, and which bytes of the answer show it.
fn copy(before: &Answer, tries: &[(Vec<u8>, Answer)], at: u64, size: usize) -> Option<(u64, u64)> {
    // A yes or no is often answered as 0 or 1 whatever the byte holds.
    let one = tries.first().is_some_and(|(new, _)| new.len() == 1);
    let tries = if one { &tries[..1] } else { tries };
    let differs = |i: &usize| tries.iter().any(|t| before.bytes[*i] != t.1.bytes[*i]);
    let first = (0..size).find(differs)?;
    let end = (0..size).rfind(differs)? + 1;
    let skipped = (0..tries[0].0.len()).find(|skipped| {
        let taken = *skipped..skipped + end - first;
        let same = |(new, after): &(Vec<u8>, Answer)| {
            new.get(taken.clone()) == Some(&after.bytes[first..end])
        };
        tries.iter().all(same)
    })?;
    let base = (at + skipped as u64).checked_sub(first as u64)?;
    let bits = (first..end).fold(0, |bits, i| bits | 1 << i);
    Some((base, bits))
}

/// An answer that is a pointer cannot be tried with other values, since the function
/// follows it. It is long enough to be recognised as it stands.
fn handle(
    world: &World<'_>,
    answer: &Answer,
    cells: &[(u64, u8)],
    size: usize,
) -> Option<(u32, u64)> {
    let value = u64::from_le_bytes(*answer.bytes.first_chunk()?);
    if size < 8 || !world.is_own_data(value) {
        return None;
    }
    let mut same = cells
        .iter()
        .filter(|(at, len)| *len >= 8 && world.u64(*at) == Some(value))
        .map(|cell| cell.0);
    let at = same.next()?;
    same.next().is_none().then_some((8, at))
}

/// The pointers that lead from the object to `to`, by their offsets, and the offset of `to`
/// itself. Every one of them is among the cells that the function read.
fn way(
    world: &World<'_>,
    cells: &[(u64, u8)],
    object: (u64, u64),
    to: u64,
) -> Option<(Vec<u32>, u32)> {
    let mut at = to;
    let mut offsets = Vec::new();
    loop {
        if (object.0..object.0 + object.1).contains(&at) {
            offsets.reverse();
            let first = (at - object.0) as u32;
            return Some(match offsets.pop() {
                None => (Vec::new(), first),
                Some(last) => {
                    let mut through = vec![first];
                    through.append(&mut offsets);
                    (through, last)
                }
            });
        }
        if offsets.len() == MAX_POINTERS {
            return None;
        }
        let (pointer, target) = cells
            .iter()
            .filter(|(from, len)| *len == 8 && *from != at)
            .filter_map(|(from, _)| Some((*from, world.u64(*from)?)))
            .filter(|(_, target)| *target <= at && at - target < MAX_MEMBER)
            .max_by_key(|(from, target)| (*target, std::cmp::Reverse(*from)))?;
        offsets.push((at - target) as u32);
        at = pointer;
    }
}
