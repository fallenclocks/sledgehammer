//! Collects what [`super::split`] weighs: the functions in file order, the orders in which
//! the linker laid out what they use, and what ties two functions together.

use std::collections::{BTreeMap, HashMap};

use iced_x86::{FlowControl, Mnemonic, OpKind, Register};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use super::record::Record;
use super::split::{Evidence, Link, Order};
use super::Function;
use crate::callgraph::CallGraph;
use crate::catalog::Catalog;
use crate::cfg::FunctionIndex;

/// A place in data that more functions use than this ties them less.
const FEW_USERS: usize = 4;
/// A class table with more functions is a list of something else.
const LARGEST_TABLE: usize = 400;

/// Weight of a call, for the nearest caller before a function and the nearest after it.
const CALL: f32 = 1.0;
/// Extra weight when nothing else calls the function.
const ONLY_CALLER: f32 = 1.0;
/// Two functions that follow each other among the few users of one place in data.
const SHARED_BY_FEW: f32 = 1.0;
/// The same among many users.
const SHARED_BY_MANY: f32 = 0.5;
/// Two functions of one class table, or a table and the function that installs it.
const SAME_TABLE: f32 = 2.0;

/// What the functions use, by their places in the list of functions.
#[derive(Debug, Default)]
pub(super) struct Use {
    /// `(from, to)`, sorted: calls, jumps and loads of a function's address.
    pub calls: Vec<(u32, u32)>,
    pub tables: Vec<Table>,
}

/// A class table.
#[derive(Debug, Default)]
pub(super) struct Table {
    pub rva: u32,
    /// `None` where a slot holds a function that is not on the list.
    pub slots: Vec<Option<u32>>,
    pub installed_by: Vec<u32>,
}

/// Everything the split needs.
pub(super) struct Gathered {
    pub functions: Vec<Function>,
    pub evidence: Evidence,
    /// Functions at which a new group of code sections starts: borders for certain.
    pub group_starts: Vec<usize>,
    pub uses: Use,
}

/// The function that holds `rva`.
pub(super) fn holder(functions: &[Function], rva: u32) -> Option<usize> {
    let i = functions
        .partition_point(|f| f.start <= rva)
        .checked_sub(1)?;
    (rva < functions[i].end).then_some(i)
}

fn starting_at(functions: &[Function], rva: u32) -> Option<usize> {
    functions.binary_search_by_key(&rva, |f| f.start).ok()
}

pub(super) fn gather(
    image: &PeImage<'_>,
    record: &Record,
    catalog: &Catalog,
    graph: &CallGraph,
) -> Gathered {
    let candidates = crate::address_db::leaf_candidates(image, catalog, graph);
    let leaves = crate::leaf::find(image, candidates);
    let (functions, unwinds) = functions(image, &leaves.functions);
    let references = references(image, &functions);
    let tables = crate::static_vtables::discover_static_vtables(
        image,
        graph,
        &FunctionIndex::from_image(image),
        Some(&leaves),
    );

    let mut orders = vec![order(unwinds.into_iter())];
    for range in data_ranges(image, record) {
        orders.push(order(
            references
                .data
                .iter()
                .filter(|r| range.contains(&r.0))
                .map(|&(place, function)| (function, place)),
        ));
    }
    let mut links = Vec::new();
    calls(&references.calls, &mut links);
    shared(&references.data, &mut links);
    let number = |rva: u32| starting_at(&functions, rva).map(index);
    let tables: Vec<Table> = tables
        .vtables
        .iter()
        .map(|table| Table {
            rva: table.rva,
            slots: table.slots.iter().map(|&rva| number(rva)).collect(),
            installed_by: table.stores.iter().filter_map(|s| number(s.0)).collect(),
        })
        .collect();
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    for table in &tables {
        let slots = table.slots.iter().flatten();
        let mut members: Vec<u32> = slots.chain(&table.installed_by).copied().collect();
        members.sort_unstable();
        members.dedup();
        if members.len() <= LARGEST_TABLE {
            pairs.extend(members.windows(2).map(|w| (w[0], w[1])));
        }
    }
    pairs.sort_unstable();
    pairs.dedup();
    links.extend(pairs.into_iter().map(|(low, high)| Link {
        low,
        high,
        weight: SAME_TABLE,
    }));
    links.sort_by_key(|l| (l.high, l.low));

    let mut group_starts: Vec<usize> = record
        .groups
        .iter()
        .filter(|g| image.is_code(u64::from(g.start)))
        .map(|g| functions.partition_point(|f| f.start < g.start))
        .filter(|&i| i > 0 && i < functions.len())
        .collect();
    group_starts.sort_unstable();
    group_starts.dedup();
    Gathered {
        evidence: Evidence {
            functions: functions.len(),
            orders,
            links,
        },
        functions,
        group_starts,
        uses: Use {
            calls: references.calls,
            tables,
        },
    }
}

/// Function numbers fit in 32 bits: every function has an address of its own.
#[allow(clippy::cast_possible_truncation)]
const fn index(i: usize) -> u32 {
    i as u32
}

/// All functions by address, and `(function, address of its unwind record)`.
fn functions(
    image: &PeImage<'_>,
    leaves: &[crate::leaf::LeafFunction],
) -> (Vec<Function>, Vec<(u32, u32)>) {
    let mut ranges: Vec<_> = (0..image.runtime_function_count())
        .filter_map(|i| image.runtime_function(i))
        .filter(|rf| rf.end > rf.begin && image.is_code(u64::from(rf.begin)))
        .collect();
    ranges.sort_unstable_by_key(|rf| (rf.begin, rf.end));
    let mut out: Vec<(Function, u32)> = Vec::with_capacity(ranges.len() + leaves.len());
    for rf in ranges {
        let part_of = image
            .is_chained_fragment(rf)
            .then(|| image.primary_function_start(rf).map(|p| p.0))
            .flatten()
            .filter(|&p| p != rf.begin);
        if let Some((before, _)) = out.last_mut() {
            // A part right behind the function it belongs to is one with it.
            let own = part_of.is_some_and(|p| p == before.start || Some(p) == before.part_of);
            if own && rf.begin.wrapping_sub(before.end) < 16 {
                before.end = rf.end;
                continue;
            }
            if rf.begin < before.end {
                continue;
            }
        }
        out.push((
            Function {
                start: rf.begin,
                end: rf.end,
                part_of,
            },
            rf.unwind,
        ));
    }
    out.extend(leaves.iter().map(|leaf| {
        let function = Function {
            start: leaf.start,
            end: leaf.end,
            part_of: None,
        };
        (function, 0)
    }));
    out.sort_unstable_by_key(|(f, _)| (f.start, f.end));
    out.dedup_by_key(|(f, _)| f.start);
    let unwinds = out
        .iter()
        .enumerate()
        .filter(|(_, (_, unwind))| *unwind != 0)
        .map(|(i, &(_, unwind))| (index(i), unwind))
        .collect();
    (out.into_iter().map(|(f, _)| f).collect(), unwinds)
}

struct References {
    /// `(from, to)`: calls, jumps and loads of a function's address.
    calls: Vec<(u32, u32)>,
    /// `(address, function that uses it)`.
    data: Vec<(u32, u32)>,
}

fn references(image: &PeImage<'_>, functions: &[Function]) -> References {
    let parts = crate::decode::in_parts(image, |part| {
        let (mut calls, mut data) = (Vec::new(), Vec::new());
        let mut current = 0usize;
        part.walk(|insn, _| {
            let Ok(ip) = u32::try_from(insn.ip()) else {
                return;
            };
            if functions
                .get(current)
                .is_none_or(|f| !(f.start..f.end).contains(&ip))
            {
                match holder(functions, ip) {
                    Some(i) => current = i,
                    None => return,
                }
            }
            let me = &functions[current];
            let (target, is_data) = if insn.op0_kind() == OpKind::NearBranch64 {
                (insn.near_branch_target(), false)
            } else if insn.is_ip_rel_memory_operand() {
                // A call or jump through a pointer: an import, not something of the file's own.
                if matches!(
                    insn.flow_control(),
                    FlowControl::IndirectCall | FlowControl::IndirectBranch
                ) {
                    return;
                }
                let address = insn.mnemonic() == Mnemonic::Lea;
                let target = insn.ip_rel_memory_address();
                (target, !(address && image.is_code(target)))
            } else if insn.memory_base() != Register::None
                && (0x1001..0x4000_0000).contains(&insn.memory_displacement64())
            {
                // `[image base + index + address]`, as switches and tables are read.
                (insn.memory_displacement64(), true)
            } else {
                return;
            };
            let Ok(target) = u32::try_from(target) else {
                return;
            };
            if (me.start..me.end).contains(&target) {
                return;
            }
            if is_data {
                if image.section_for(u64::from(target)).is_some()
                    && holder(functions, target).is_none()
                {
                    data.push((target, index(current)));
                }
            } else if let Some(to) = starting_at(functions, target) {
                calls.push((index(current), index(to)));
            }
        });
        for list in [&mut calls, &mut data] {
            list.sort_unstable();
            list.dedup();
        }
        (calls, data)
    });
    let (mut calls, mut data) = (Vec::new(), Vec::new());
    for (c, d) in parts {
        calls.extend(c);
        data.extend(d);
    }
    for list in [&mut calls, &mut data] {
        list.sort_unstable();
        list.dedup();
    }
    References { calls, data }
}

/// Read-only data, data with a value in the file, and data without: each has its own order.
fn data_ranges(image: &PeImage<'_>, record: &Record) -> Vec<std::ops::Range<u32>> {
    let of_group = |name: &str| {
        let groups = record.groups.iter().filter(|g| g.name == name);
        groups
            .map(|g| g.start..g.start.saturating_add(g.size))
            .reduce(|a, b| a.start.min(b.start)..a.end.max(b.end))
    };
    let recorded: Vec<_> = [".rdata", ".data", ".bss"]
        .into_iter()
        .filter_map(of_group)
        .collect();
    if !recorded.is_empty() {
        return recorded;
    }
    let mut out = Vec::new();
    for s in image.sections() {
        let all = s.virtual_address..s.virtual_address.saturating_add(s.virtual_size);
        match s.name.as_str() {
            ".rdata" => out.push(all),
            ".data" => {
                let filled = all.start.saturating_add(s.raw_size).min(all.end);
                out.push(all.start..filled);
                out.push(filled..all.end);
            }
            _ => {}
        }
    }
    out
}

/// The places first used by each function, one for each: the middle one.
fn order(uses: impl Iterator<Item = (u32, u32)>) -> Order {
    let mut first: BTreeMap<u32, u32> = BTreeMap::new();
    for (function, place) in uses {
        let user = first.entry(place).or_insert(function);
        *user = (*user).min(function);
    }
    let mut places: Vec<(u32, u32)> = first.into_iter().map(|(p, f)| (f, p)).collect();
    places.sort_unstable();
    places
        .chunk_by(|a, b| a.0 == b.0)
        .map(|own| own[own.len() / 2])
        .collect()
}

fn calls(calls: &[(u32, u32)], links: &mut Vec<Link>) {
    let mut callers: HashMap<u32, Vec<u32>> = HashMap::new();
    for &(from, to) in calls {
        callers.entry(to).or_default().push(from);
    }
    for (to, from) in callers {
        let extra = if from.len() == 1 { ONLY_CALLER } else { 0.0 };
        let before = from.iter().copied().filter(|&f| f < to).max();
        let after = from.iter().copied().filter(|&f| f > to).min();
        links.extend([before, after].into_iter().flatten().map(|f| Link {
            low: f.min(to),
            high: f.max(to),
            weight: CALL + extra,
        }));
    }
}

fn shared(data: &[(u32, u32)], links: &mut Vec<Link>) {
    for users in data.chunk_by(|a, b| a.0 == b.0) {
        let weight = if users.len() <= FEW_USERS {
            SHARED_BY_FEW
        } else {
            SHARED_BY_MANY
        };
        links.extend(users.windows(2).map(|w| Link {
            low: w[0].1,
            high: w[1].1,
            weight,
        }));
    }
}

/// The function that `rva` starts, for callers that hold addresses.
pub(super) fn find_start(functions: &[Function], rva: Rva) -> Option<usize> {
    starting_at(functions, rva.0)
}
