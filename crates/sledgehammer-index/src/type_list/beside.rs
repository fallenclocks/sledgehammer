//! Names and sizes for types whose record holds none.
//!
//! Such a record is taken up by a small function that builds the type, and the address of that
//! function stands in a table, in one row with the name. The size is a number that this
//! function, or another one of the row, hands over in a call.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::image::Image;
use super::{Doubt, Grade, ProgramType, Source};
use crate::values::{Facts, Target, FOLLOWED};

/// Bytes from the start of a record to its pointer to the list of members.
const RECORD: u32 = 256;
/// Bytes between the function and the name in a row.
const ROW: i32 = 48;
/// Fewest types that are named in the same way.
const FEWEST: usize = 8;
/// Fewest types whose size is told in the same way.
const FEWEST_SIZES: usize = 20;
const LARGEST: i64 = 1 << 24;

/// How the name stands to the function: its distance, what lies between, and whether it has
/// two bytes for a letter.
type Shape = (i32, Vec<u8>, bool);

/// Fills in what rows beside functions say. Gives the number of names and of sizes.
pub(super) fn read(image: &Image, facts: &[Facts], types: &mut [ProgramType]) -> (usize, usize) {
    // Where the record starts: the nearest place before that something points at.
    let mut records: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (n, t) in types.iter().enumerate() {
        let (Some(at), None, Source::Data(_)) = (t.record, &t.name, t.source) else {
            continue;
        };
        let start = (at.saturating_sub(RECORD)..=at)
            .rev()
            .step_by(8)
            .find(|&s| image.pointed.holds(s));
        if let Some(start) = start {
            records.entry(start).or_default().push(n);
        }
    }
    if records.len() < FEWEST {
        return (0, 0);
    }
    let mut rows = Rows::new();
    for f in facts {
        for &(_, taken) in &f.taken {
            let record = u32::try_from(taken)
                .ok()
                .filter(|r| records.contains_key(r));
            let Some(record) = record else { continue };
            for row in image.pointing(f.start) {
                for (shape, name) in names_near(image, row) {
                    let names = rows.entry(shape).or_default().entry(record).or_default();
                    names.insert(name, row);
                }
            }
        }
    }
    // The shape of row that gives most records exactly one name; then the next one.
    let mut named: BTreeMap<u32, (String, u32)> = BTreeMap::new();
    let mut wide = None;
    while let Some(shape) = best_shape(image, &rows) {
        let found = rows.remove(&shape).unwrap_or_default();
        let several = found.values().filter(|names| names.len() > 1).count();
        let new: Vec<(u32, (String, u32))> = found
            .iter()
            .filter(|(record, names)| names.len() == 1 && !named.contains_key(record))
            .filter_map(|(&record, names)| {
                let (name, &row) = names.first_key_value()?;
                Some((record, (name.clone(), row)))
            })
            .collect();
        let different: HashSet<&String> = new.iter().map(|n| &n.1 .0).collect();
        let good = new.len() >= FEWEST
            && different.len() as f64 >= 0.95 * new.len() as f64
            && several as f64 <= 0.05 * found.len() as f64
            && wide.is_none_or(|w| w == shape.2);
        if good {
            wide = Some(shape.2);
            named.extend(new);
        } else if named.is_empty() {
            return (0, 0);
        }
    }
    let sizes = sizes(image, facts, types, &records, &named);
    for (record, (name, _)) in &named {
        for &n in &records[record] {
            types[n].name = Some(name.clone());
        }
    }
    let mut told = 0;
    for (record, size) in sizes {
        for &n in &records[&record] {
            if types[n].size.is_none() {
                types[n].size = Some(size);
                confirm(&mut types[n], size);
                told += 1;
            }
        }
    }
    (named.len(), told)
}

/// Row shape -> record -> its names there, each with the place of the function.
type Rows = BTreeMap<Shape, BTreeMap<u32, BTreeMap<String, u32>>>;

/// The shape that gives most records one name of their own. The name of the row before or
/// after does that nearly as well, but not at both ends of a table.
fn best_shape(image: &Image, rows: &Rows) -> Option<Shape> {
    let best = rows
        .iter()
        .max_by_key(|(shape, r)| (alone(r), -shape.0.abs()))?;
    let enough = alone(best.1) * 4 / 5;
    let rivals = rows.iter().filter(|(shape, r)| {
        shape.0.signum() != best.0 .0.signum() && shape.2 == best.0 .2 && alone(r) >= enough
    });
    let Some(rival) = rivals.min_by_key(|(shape, _)| shape.0.abs()) else {
        return Some(best.0.clone());
    };
    let stride = best.0 .0.abs_diff(rival.0 .0) as i32;
    let mut table: BTreeSet<u32> = BTreeSet::new();
    for &row in best.1.values().flat_map(|names| names.values()) {
        for step in [-stride, stride] {
            let mut at = row;
            while image.pointer(at).is_some_and(|to| image.is_code(to)) {
                if !table.insert(at) && at != row {
                    break;
                }
                let Some(next) = at.checked_add_signed(step) else {
                    break;
                };
                at = next;
            }
        }
    }
    let named = |shape: &Shape| {
        let name = |at: &&u32| {
            at.checked_add_signed(shape.0)
                .is_some_and(|n| image.leads_to_name(n))
        };
        table.iter().filter(name).count()
    };
    let other = named(rival.0) > named(best.0);
    Some(if other {
        rival.0.clone()
    } else {
        best.0.clone()
    })
}

/// Records with one name, less those with several.
fn alone(records: &BTreeMap<u32, BTreeMap<String, u32>>) -> i64 {
    let one = records.values().filter(|n| n.len() == 1);
    let different: HashSet<&String> = one.filter_map(|n| n.keys().next()).collect();
    let several = records.values().filter(|n| n.len() > 1).count();
    different.len() as i64 - 2 * several as i64
}

fn names_near(image: &Image, row: u32) -> Vec<(Shape, String)> {
    let mut found = Vec::new();
    for distance in (-ROW..=ROW).step_by(8).filter(|d| *d != 0) {
        let Some(at) = row.checked_add_signed(distance) else {
            continue;
        };
        let Some(name) = image.name(at).filter(|n| n.one_word()) else {
            continue;
        };
        let from = row.min(at);
        let between = (from..row.max(at) + 8)
            .step_by(8)
            .map(|at| match image.pointer(at) {
                None => 0,
                Some(to) if image.is_code(to) => 2,
                Some(_) => 1,
            });
        found.push((
            (distance, between.collect(), name.is_wide()),
            name.to_text(),
        ));
    }
    found
}

/// More than a few sizes are told by members too; the number of records; how close the sizes
/// are to the last places.
type Score = (bool, usize, f64);

/// A number that functions of these rows hand over, always in the same call, and that fits as
/// a size: larger than the last place of a member, and equal to the size where it is known.
fn sizes(
    image: &Image,
    facts: &[Facts],
    types: &[ProgramType],
    records: &BTreeMap<u32, Vec<usize>>,
    named: &BTreeMap<u32, (String, u32)>,
) -> BTreeMap<u32, u32> {
    let mut functions: HashMap<u32, Vec<(u32, i32)>> = HashMap::new();
    for (&record, &(_, row)) in named {
        for distance in (-32..=32).step_by(8) {
            let code = row
                .checked_add_signed(distance)
                .and_then(|at| image.pointer(at));
            if let Some(code) = code.filter(|&c| image.is_code(c)) {
                functions.entry(code).or_default().push((record, distance));
            }
        }
    }
    let mut ways: BTreeMap<(i32, Target, usize), BTreeMap<u32, i64>> = BTreeMap::new();
    for f in facts {
        let Some(rows) = functions.get(&f.start) else {
            continue;
        };
        for call in &f.calls {
            for n in 0..FOLLOWED {
                let number = f.constant(f.argument(call, n));
                let Some(number) = number.filter(|v| (1..LARGEST).contains(v)) else {
                    continue;
                };
                if f.taken.iter().any(|t| t.1 == number) {
                    continue;
                }
                for &(record, distance) in rows {
                    let way = ways.entry((distance, call.target, n)).or_default();
                    way.entry(record).or_insert(number);
                }
            }
        }
    }
    let last = |record: &u32| -> i64 {
        let members = records[record].iter().flat_map(|&n| &types[n].members);
        members.filter_map(|m| m.offset).max().map_or(0, i64::from)
    };
    let known = |record: &u32| records[record].iter().find_map(|&n| types[n].size);
    let mut best: Option<(Score, BTreeMap<u32, i64>)> = None;
    for sizes in ways.into_values() {
        let larger = sizes.iter().filter(|(r, s)| **s > last(r)).count();
        let different: BTreeSet<&i64> = sizes.values().collect();
        let told = sizes
            .iter()
            .filter_map(|(r, s)| Some((*s, i64::from(known(r)?))));
        let told: Vec<(i64, i64)> = told.collect();
        let equal = told.iter().filter(|(a, b)| a == b).count();
        let good = sizes.len() >= FEWEST_SIZES
            && different.len() >= 8
            && larger as f64 >= 0.97 * sizes.len() as f64
            && equal as f64 >= 0.9 * told.len() as f64;
        if !good {
            continue;
        }
        let near = |(r, s): (&u32, &i64)| (*s as f64 / (last(r) + 1) as f64).max(1.0).log2();
        let score = (
            told.len() > 4,
            sizes.len(),
            -sizes.iter().map(near).sum::<f64>() / sizes.len() as f64,
        );
        if best.as_ref().is_none_or(|b| score > b.0) {
            best = Some((score, sizes));
        }
    }
    let sizes = best.map(|b| b.1).unwrap_or_default();
    sizes
        .into_iter()
        .filter_map(|(r, s)| Some((r, u32::try_from(s).ok()?)))
        .collect()
}

/// Looks again at the members of a type whose size is known now.
fn confirm(kind: &mut ProgramType, size: u32) {
    let mut highest = 0;
    for m in kind.members.iter_mut().filter(|m| !m.part) {
        let Some(offset) = m.offset else { continue };
        if m.doubt == Some(Doubt::Unconfirmed) {
            m.doubt = if offset >= size {
                Some(Doubt::Outside)
            } else if m.bit.is_none() && offset < highest {
                Some(Doubt::Order)
            } else {
                None
            };
            m.grade = if m.doubt.is_none() {
                Grade::Sure
            } else {
                Grade::Lead
            };
        }
        if m.bit.is_none() {
            highest = highest.max(offset);
        }
    }
}
