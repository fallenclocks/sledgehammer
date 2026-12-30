//! What else is in the same list as a value that was found.
//!
//! The rounds of one gun are often one entry of the list of everything that the player has. The
//! way to them then goes over a row of pointers, and the entries beside it are the other things.
//! So one amount that was found leads to all amounts, and nobody has to use each thing first.

use serde::{Deserialize, Serialize};

use crate::library::ids::number;
use crate::library::numbers::Spot;
use crate::living::memory::{Moment, Place};

/// Entries to each side that are looked at.
const MOST: u32 = 4096;
/// Entries that a list has at least. Fewer are only a few pointers of one object.
const LEAST: usize = 4;
/// The same for entries that begin with no table of functions, as those say less.
const PLAIN: usize = 12;
/// Empty entries in a row that do not end it.
const EMPTY: u32 = 2;

/// A list that a value is one entry of.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct List {
    /// The way to the value.
    pub global: u64,
    /// Its steps, one of which chooses the entry.
    pub steps: Vec<u32>,
    /// Bytes from the last address to the number.
    pub offset: u32,
    /// Which of the steps chooses the entry.
    pub which: usize,
    /// Every entry.
    pub entries: Vec<Entry>,
}

/// An entry of a list.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// The step that chooses it.
    pub step: u32,
    /// Table of virtual functions of what is there, from the start of the program. It tells the
    /// sorts of entries apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<u64>,
    /// The number at the place where the value has its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<f64>,
}

/// Whether a number is one that a screen may show.
fn is_shown(n: f64) -> bool {
    n == 0.0 || (1e-3..1e9).contains(&n.abs())
}

/// The lists on the way to a value.
pub(super) fn lists(spot: &Spot, base: u64, moment: &Moment<'_>) -> Vec<List> {
    let word = |at: u64| moment.words_at(&[at])[0];
    let (Some(global), Some(steps)) = (spot.global, &spot.steps) else {
        return Vec::new();
    };
    let mut at = word(base + global);
    let mut out = Vec::new();
    for (which, step) in steps.iter().enumerate() {
        let entry = |step: u32| -> Option<Option<Entry>> {
            let to = word(at + u64::from(step));
            if to == 0 {
                return Some(None);
            }
            if !moment.is_live(to) || !to.is_multiple_of(8) {
                return None;
            }
            let table = word(to);
            let is_table = moment.is_in(base, table) && moment.place(table) == Place::Fixed;
            let mut rest = steps[which + 1..].iter();
            let end = rest.try_fold(to, |at, s| {
                let next = Some(at + u64::from(*s)).filter(|a| moment.is_live(*a));
                next.map(word)
            });
            let end = end.map(|a| a + u64::from(spot.offset));
            let bytes = end.filter(|a| moment.is_live(*a) && moment.is_live(a + 7));
            let number = bytes
                .map(|a| number(word(a).to_le_bytes(), spot.value) / f64::from(spot.divide.max(1)));
            Some(Some(Entry {
                step,
                table: is_table.then(|| table - base),
                number: number.filter(|n| n.is_finite()),
            }))
        };
        let own = entry(*step).flatten();
        let run = |next: &dyn Fn(u32) -> Option<u32>| {
            let mut some = Vec::new();
            let mut empty = 0;
            for n in 1..=MOST {
                match next(n).and_then(&entry) {
                    // A list has entries of one sort, or all have a table.
                    Some(Some(e)) if e.table.is_some() == own.as_ref()?.table.is_some() => {
                        some.push(e);
                        empty = 0;
                    }
                    Some(None) if empty < EMPTY => empty += 1,
                    _ => break,
                }
            }
            Some(some)
        };
        let before = run(&|n| step.checked_sub(n * 8)).unwrap_or_default();
        let after = run(&|n| step.checked_add(n * 8)).unwrap_or_default();
        let mut entries: Vec<Entry> = before.into_iter().rev().collect();
        entries.extend(own.clone());
        entries.extend(after);
        let least = match own.as_ref().is_some_and(|o| o.table.is_some()) {
            true => LEAST,
            false => PLAIN,
        };
        // Without a table, only the numbers tell a list from the pointers of one object.
        let good = |e: &&Entry| e.table.is_some() || e.number.is_some_and(is_shown);
        if entries.len() >= least && entries.iter().filter(good).count() * 2 > entries.len() {
            out.push(List {
                global,
                steps: steps.clone(),
                offset: spot.offset,
                which,
                entries,
            });
        }
        at = word(at + u64::from(*step));
    }
    out
}
