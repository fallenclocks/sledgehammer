//! Places that the list leaves out, because the engine asks a small function for the member.
//!
//! The record then holds the address of that function, or a table of functions with it in one
//! slot. Where both stand is found by trying: the right one gives many different places, and
//! nearly all of them lie inside the types. The function is read from the program file as it is
//! on disk. When it is scrambled there, the place stays unknown.

use std::collections::{BTreeSet, HashMap};

use sledgehammer_index::leaf;

use super::held::Held;
use super::{Member, Program};

/// A member without a place: its record, the size of its type, and the member.
pub(super) type Missing<'m> = (u64, u32, &'m mut Member);

/// Bytes of a record that are looked at.
const RECORD: u64 = 128;
const SLOTS: u64 = 8;
/// Fewest different places that say where the function is found.
const FEWEST: usize = 12;

pub(super) fn fill(held: &Held<'_>, program: Program<'_>, missing: &mut [Missing<'_>]) {
    let rva = |address: u64| u32::try_from(address.checked_sub(program.base)?).ok();
    let mut known: HashMap<u32, Option<leaf::Getter>> = HashMap::new();
    let mut read = |address: u64| {
        let at = rva(address)?;
        let getter = known
            .entry(at)
            .or_insert_with(|| leaf::getter(program.image, at));
        getter.map(|g| (at, g))
    };
    let mut places: Vec<BTreeSet<(u32, u32)>> = vec![BTreeSet::new(); missing.len()];
    // No slot: the record holds the function itself. A slot behind the last one belongs to the
    // next table, so the first slot that gives a place is the one.
    for slot in std::iter::once(None).chain((0..SLOTS).map(Some)) {
        let open: Vec<bool> = places.iter().map(BTreeSet::is_empty).collect();
        for at in (0..RECORD).step_by(8) {
            let found: Vec<(usize, u32, u32)> = (missing.iter().enumerate())
                .filter(|(i, _)| open[*i])
                .filter_map(|(i, (record, _, _))| {
                    let word = held.word(record + at)?;
                    let (code, getter) = match slot {
                        None => read(word)?,
                        // Called with the object that holds the table, and then the member's.
                        Some(slot) => {
                            rva(word)?;
                            read(held.word(word + slot * 8)?).filter(|(_, g)| g.argument == 1)?
                        }
                    };
                    Some((i, code, getter.place))
                })
                .collect();
            let different: BTreeSet<u32> = found.iter().map(|f| f.2).collect();
            let inside = found.iter().filter(|f| f.2 < missing[f.0].1).count();
            if different.len() >= FEWEST && inside * 20 >= found.len() * 19 {
                for (i, code, place) in found {
                    places[i].insert((place, code));
                }
            }
        }
    }
    for ((_, size, member), places) in missing.iter_mut().zip(places) {
        let different: BTreeSet<u32> = places.iter().map(|p| p.0).collect();
        if let (1, Some(&(place, code))) = (different.len(), places.first()) {
            if place < *size {
                member.place = Some(place);
                member.getter = Some(code);
            }
        }
    }
}
