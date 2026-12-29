//! Finds a value that has no name by the number that the game's screen shows.
//!
//! This looks only in the things that the program itself leads to, such as the player, and in
//! what those always lead to. A few numbers one after the other leave one place there, where a
//! search of the whole memory leaves many.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ids::Read;
use super::join::Known;
use crate::living::names::ValueType;

/// Places that are kept. With more, the number was too common, such as 0 or 1.
const KEPT: usize = 400;
/// Things that are told for a place.
const FROM: usize = 4;
/// Bytes of a thing that are looked at.
const LARGEST: usize = 0x4000;

/// Places that had each number that the screen showed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Numbers {
    /// The numbers, one after the other.
    pub shown: Vec<String>,
    /// The places that had them all.
    pub places: Vec<Spot>,
}

/// A place in what a thing leads to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Spot {
    /// The kind of the map that has it.
    pub kind: usize,
    /// Single things that lead to it, by their place in the map, the nearest first, and the
    /// pointers to follow from each.
    pub from: Vec<(usize, Vec<u32>)>,
    /// Bytes from the start of the object.
    pub offset: u32,
    /// How the number is kept there.
    #[serde(rename = "type")]
    pub value: ValueType,
}

/// Whether `has` is what a screen shows as `shown`. A screen rounds, and some games round up so
/// that nobody has 0 health and lives.
#[must_use]
pub fn same(has: f64, shown: f64) -> bool {
    [has, has.round(), has.floor(), has.ceil()].contains(&shown)
}

impl Numbers {
    /// Different numbers that were shown.
    #[must_use]
    pub fn different(&self) -> usize {
        let all: std::collections::BTreeSet<&String> = self.shown.iter().collect();
        all.len()
    }

    /// The only place that is left, after two different numbers.
    #[must_use]
    pub fn sure(&self) -> Option<&Spot> {
        match self.places.as_slice() {
            [one] if self.different() >= 2 => Some(one),
            _ => None,
        }
    }

    /// Looks for a number. The first time everywhere in the things at the end of `roots` and in
    /// what they lead to, and after that only at the places that are left. A root is a thing,
    /// its global and the pointers from there.
    ///
    /// # Errors
    /// Says why this number does not help.
    pub fn look(
        &mut self,
        known: &Known,
        roots: &[(usize, u64, Vec<u32>)],
        shown: &str,
        base: u64,
        word: &dyn Fn(u64) -> Option<[u8; 8]>,
    ) -> Result<(), String> {
        let number: f64 = shown.parse().map_err(|_| "this is no number")?;
        let start = |thing: usize, path: &[u32]| {
            let (_, global, steps) = roots.iter().find(|r| r.0 == thing)?;
            let mut at = u64::from_le_bytes(word(base + global)?);
            for &step in steps.iter().chain(path) {
                at = u64::from_le_bytes(word(at.checked_add(step.into())?)?);
            }
            Some(at)
        };
        let has = |at: u64, offset: u32, value: ValueType| {
            let read = Read {
                global: 0,
                steps: Vec::new(),
                offset,
                value,
            };
            read.at(at, word).is_some_and(|has| same(has, number))
        };
        let left: Vec<Spot> = if self.shown.is_empty() {
            let kinds = known.map.as_ref().map_or(&[][..], |m| &m.kinds);
            // Several things can lead to the same object. It counts once.
            // Address, its kind, and for each number the places to look at.
            #[allow(clippy::type_complexity)]
            let mut objects: BTreeMap<u64, (usize, Vec<(usize, Vec<u32>)>)> = BTreeMap::new();
            for (thing, _, _) in roots {
                for (kind, path) in known.reach(*thing) {
                    if let Some(at) = start(*thing, &path) {
                        let object = objects.entry(at).or_insert((kind, Vec::new()));
                        object.1.push((*thing, path));
                    }
                }
            }
            let mut out = Vec::new();
            for (at, (kind, mut from)) in objects {
                from.sort_by_key(|(thing, path)| (path.len(), *thing));
                from.truncate(FROM);
                #[allow(clippy::cast_possible_truncation)]
                let size = kinds[kind].size.min(LARGEST) as u32;
                for value in [ValueType::F32, ValueType::I32] {
                    let places = (0..size / 4).map(|i| i * 4);
                    out.extend(places.filter(|&o| has(at, o, value)).map(|offset| Spot {
                        kind,
                        from: from.clone(),
                        offset,
                        value,
                    }));
                }
            }
            out
        } else {
            let here = |s: &&Spot| {
                let at = s.from.iter().find_map(|(thing, path)| start(*thing, path));
                at.is_some_and(|at| has(at, s.offset, s.value))
            };
            self.places.iter().filter(here).cloned().collect()
        };
        if left.is_empty() {
            *self = Self::default();
            return Err("no place has this number. The next one starts the search again".into());
        }
        if left.len() > KEPT {
            return Err(format!(
                "{} places have this number. Take a rarer one",
                left.len()
            ));
        }
        self.shown.push(shown.into());
        self.places = left;
        Ok(())
    }
}
