//! Finds the members that functions return, by changing what they read.

use std::collections::BTreeMap;

use super::super::world::World;
use super::super::{in_parallel, FastMap};
use super::ask::{Answer, Asker, Change, ANSWER};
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
    let (copied, shapers) = change_each(world, asker, code, object.0, size, &answer, &cells);
    let (from, len, exact) = if let Some((from, len)) = copied {
        // Two members make this answer when a change of the other one changes it too, and
        // does not only empty it.
        let part = from..from + u64::from(len);
        let other = |s: &Shaper| s.mixes && !s.is_pointer(world) && !part.contains(&s.at);
        (from, len, !shapers.iter().any(other))
    } else if let Some(at) = handle(world, &answer, &cells, size) {
        (at, 8, true)
    } else {
        let (from, len) = worked_out(world, &shapers, size)?;
        (from, len, false)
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

/// A cell of the game's memory whose change changes the answer.
struct Shaper {
    at: u64,
    len: u64,
    /// Another value makes another answer, and not only an empty one.
    mixes: bool,
}

impl Shaper {
    fn is_pointer(&self, world: &World<'_>) -> bool {
        let to = world.u64(self.at).filter(|_| self.len == 8);
        to.is_some_and(|to| world.is_own_data(to))
    }
}

/// Changes one cell after another and calls the function again. Returns the address and
/// length of the member that the answer is a copy of, if it is one, and all cells that the
/// answer depends on.
fn change_each(
    world: &World<'_>,
    asker: &mut Asker<'_>,
    code: u64,
    object: u64,
    size: usize,
    answer: &Answer,
    cells: &[(u64, u8)],
) -> (Option<(u64, u32)>, Vec<Shaper>) {
    let budget = answer.steps * 4 + 1_000;
    // Bytes of the answer that are copies, by where its first byte would come from.
    let mut copies: BTreeMap<u64, u64> = BTreeMap::new();
    let mut shapers = Vec::new();
    for &(at, len) in cells {
        let mut old = vec![0; usize::from(len)];
        if !world.read(at, &mut old) {
            continue;
        }
        let mut counted = false;
        let tries: Vec<(Vec<u8>, Answer)> = changes(&old)
            .into_iter()
            .filter_map(|new| {
                let change = Change { at, bytes: &new };
                let changed = asker.native(code, object, budget, Some(change))?;
                counted |= asker.counted((at, len));
                Some((new, changed))
            })
            .collect();
        // This counts the users of something that nobody uses, so there was no answer.
        if counted {
            continue;
        }
        let changed: Vec<&[u8]> = tries
            .iter()
            .map(|(_, changed)| &changed.bytes[..size])
            .filter(|bytes| *bytes != &answer.bytes[..size])
            .collect();
        if !changed.is_empty() {
            shapers.push(Shaper {
                at,
                len: u64::from(len),
                mixes: changed.iter().any(|bytes| bytes.iter().any(|b| *b != 0)),
            });
        }
        if let Some((base, bits)) = copy(answer, &tries, at, size) {
            *copies.entry(base).or_default() |= bits;
        }
    }
    let whole = size as u32;
    let copied = copies
        .into_iter()
        .map(|(base, bits)| (bits.trailing_ones().min(whole), std::cmp::Reverse(base)))
        .max()
        .filter(|(bytes, _)| *bytes == whole || *bytes >= 8)
        .map(|(bytes, base)| (base.0, bytes));
    (copied, shapers)
}

/// The place that an answer was worked out from, when it is a single one.
fn worked_out(world: &World<'_>, shapers: &[Shaper], size: usize) -> Option<(u64, u32)> {
    // A function that finds no pointer where one was returns nothing.
    let leads = |cell: &Shaper| {
        let Some(to) = world.u64(cell.at).filter(|_| cell.len == 8) else {
            return false;
        };
        let block = to..to.saturating_add(MAX_MEMBER);
        shapers
            .iter()
            .any(|s| s.at != cell.at && block.contains(&s.at))
    };
    let shapers: Vec<&Shaper> = shapers.iter().filter(|s| !leads(s)).collect();
    // A pointer alone makes a yes or no, such as whether there is a target. Any other
    // answer comes from behind it.
    if size > 1 && shapers.iter().all(|s| s.is_pointer(world)) {
        return None;
    }
    let from = shapers.iter().map(|s| s.at).min()?;
    let end = shapers.iter().map(|s| s.at + s.len).max()?;
    (end - from <= 8).then_some((from, (end - from) as u32))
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
    // Emptying a pointer makes a function answer 0 whatever it is after, and 0 is what the
    // pointer holds then.
    if !tries.iter().any(|(new, _)| new.iter().any(|b| *b != 0)) {
        return None;
    }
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
fn handle(world: &World<'_>, answer: &Answer, cells: &[(u64, u8)], size: usize) -> Option<u64> {
    let value = u64::from_le_bytes(*answer.bytes.first_chunk()?);
    if size < 8 || !world.is_own_data(value) {
        return None;
    }
    let mut same = cells
        .iter()
        .filter(|(at, len)| *len >= 8 && world.u64(*at) == Some(value))
        .map(|cell| cell.0);
    let at = same.next()?;
    same.next().is_none().then_some(at)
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
