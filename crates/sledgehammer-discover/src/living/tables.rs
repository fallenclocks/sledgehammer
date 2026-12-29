//! Which table of virtual functions of one version of a program is which in the next.
//!
//! An update can move every table and shuffle their order. But most virtual functions stay
//! what they are, so the tables that hold the same functions are the same.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Least that has to speak for a pair. A function that one table has in either program counts
/// 1, and one that `n` tables share counts `1 / n`.
const ENOUGH: f64 = 0.5;
/// How many times more than for the second best.
const AHEAD: f64 = 2.0;
/// Functions that an update may add to a table or take from it.
const LONGER: usize = 20;
/// Most functions of one table.
const LONGEST: usize = 4096;

/// The tables of a program by address, with the functions in each.
pub type TablesOf = BTreeMap<u64, Vec<u64>>;

/// Adds the tables at `seen`, which objects in memory have and the list of classes may lack.
/// `function` reads the address of a function at a place in the program. No table reaches into
/// the next one, so those of the list end there too. Returns the ones that were cut.
pub fn add_seen(
    tables: &mut TablesOf,
    seen: impl IntoIterator<Item = u64>,
    function: &dyn Fn(u64) -> Option<u64>,
) -> HashSet<u64> {
    let seen: BTreeSet<u64> = seen.into_iter().collect();
    let starts: BTreeSet<u64> = seen.iter().chain(tables.keys()).copied().collect();
    let room = |table: u64| {
        let next = starts.range(table + 1..).next();
        next.map_or(LONGEST, |n| {
            usize::try_from((n - table) / 8).unwrap_or(LONGEST)
        })
        .min(LONGEST)
    };
    let mut cut = HashSet::new();
    for (&table, functions) in tables.iter_mut() {
        if functions.len() > room(table) {
            functions.truncate(room(table));
            cut.insert(table);
        }
    }
    for table in seen {
        tables.entry(table).or_insert_with(|| {
            (0..room(table) as u64)
                .map_while(|slot| function(table + 8 * slot))
                .collect()
        });
    }
    tables.retain(|_, functions| !functions.is_empty());
    cut
}

/// The tables of the old program that are known in the new one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pairs {
    /// Where each is now.
    pub there: HashMap<u64, u64>,
    /// Those of them that rest on a table that was cut, which may have the length of another
    /// one by chance.
    pub unsure: HashSet<u64>,
    /// The table that shares the most with each of the others. Too little to go by, but it
    /// can confirm what was found in another way.
    pub likely: HashMap<u64, u64>,
}

/// Whether two tables can be the same: they are as long, or the update made one a little longer
/// and what they share is where it was.
fn fits(old: &[u64], new: &[u64], functions: &HashMap<u64, u64>) -> bool {
    if old.len() == new.len() {
        return true;
    }
    let there: HashSet<u64> = new.iter().copied().collect();
    let shared: Vec<(usize, u64)> = (old.iter().enumerate())
        .filter_map(|(slot, f)| Some((slot, *functions.get(f)?)))
        .filter(|(_, f)| there.contains(f))
        .collect();
    let once: HashSet<u64> = shared.iter().map(|s| s.1).collect();
    old.len().abs_diff(new.len()) <= LONGER
        && once.len() >= 2
        && shared.iter().all(|&(slot, f)| new.get(slot) == Some(&f))
}

/// Pairs the tables of two versions. `functions` has the functions of the old one that are
/// known in the new one, and `cut` the tables that [`add_seen`] cut, old and new. No table is
/// paired that two are said to be.
#[must_use]
pub fn pair(
    old: &TablesOf,
    new: &TablesOf,
    functions: &HashMap<u64, u64>,
    cut: [&HashSet<u64>; 2],
) -> Pairs {
    let users = |tables: &TablesOf| {
        let mut users: HashMap<u64, Vec<u64>> = HashMap::new();
        for (&table, functions) in tables {
            let once: HashSet<u64> = functions.iter().copied().collect();
            for function in once {
                users.entry(function).or_default().push(table);
            }
        }
        users
    };
    let (ours, theirs) = (users(old), users(new));
    let (mut found, mut likely) = (Vec::new(), Vec::new());
    for (&table, all) in old {
        let mut votes: BTreeMap<u64, f64> = BTreeMap::new();
        let once: HashSet<u64> = all.iter().copied().collect();
        for function in once {
            let Some(there) = functions.get(&function).and_then(|f| theirs.get(f)) else {
                continue;
            };
            let share = 1.0 / ours[&function].len().max(there.len()) as f64;
            for &candidate in there {
                *votes.entry(candidate).or_default() += share;
            }
        }
        let mut votes: Vec<(f64, u64)> = votes.into_iter().map(|(t, v)| (v, t)).collect();
        votes.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let Some(&(most, best)) = votes.first() else {
            continue;
        };
        let second = votes.get(1).map_or(0.0, |v| v.0);
        // Sums of thirds are not exact.
        if most + 1e-9 < AHEAD * second {
            continue;
        }
        if most + 1e-9 >= ENOUGH && fits(all, &new[&best], functions) {
            found.push((table, best));
        } else {
            likely.push((table, best));
        }
    }
    let mut times: HashMap<u64, usize> = HashMap::new();
    for (_, to) in &found {
        *times.entry(*to).or_default() += 1;
    }
    found.retain(|(_, to)| times[to] == 1);
    for (_, to) in &likely {
        *times.entry(*to).or_default() += 1;
    }
    likely.retain(|(_, to)| times[to] == 1);
    let unsure = (found.iter())
        .filter(|(from, to)| cut[0].contains(from) || cut[1].contains(to))
        .map(|p| p.0)
        .collect();
    Pairs {
        there: found.into_iter().collect(),
        unsure,
        likely: likely.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::{add_seen, pair, HashMap, HashSet, TablesOf};

    #[test]
    fn tables_are_paired_by_the_functions_only_they_have() {
        // Function 1 is in all of them, and 9 was not found again.
        let old = TablesOf::from([
            (100, vec![1, 2, 3]),
            (200, vec![1, 4, 9]),
            (300, vec![1, 9, 9]),
            (400, vec![1, 5]),
            (500, vec![1, 6, 7]),
            (600, vec![1, 9, 8, 9]),
        ]);
        let new = TablesOf::from([
            (710, vec![11, 14, 19]),
            (720, vec![11, 12, 13]),
            (730, vec![11, 19, 19]),
            (740, vec![11, 25, 15]),
            (750, vec![11, 16, 17, 25]),
            (760, vec![11, 18, 25]),
        ]);
        let functions: HashMap<u64, u64> = (1..=8).map(|f| (f, f + 10)).collect();
        let cut = [200, 300].into();
        let found = pair(&old, &new, &functions, [&cut, &HashSet::new()]);
        // 300 has nothing of its own. 500 grew at its end. What 400 and 600 share with
        // another is not where it was.
        let there = HashMap::from([(100, 720), (200, 710), (500, 750)]);
        assert_eq!(found.there, there);
        assert_eq!(found.unsure, [200].into());
    }

    #[test]
    fn a_table_that_only_memory_shows_is_read_up_to_the_next_one() {
        // The list lets the table at 0x100 run on into the one at 0x110.
        let mut tables = TablesOf::from([(0x100, vec![1, 2, 3, 4]), (0x130, vec![7])]);
        let function = |at: u64| (at < 0x148).then_some(at);
        let cut = add_seen(&mut tables, [0x110, 0x130, 0x200], &function);
        assert_eq!(cut, [0x100].into());
        let read: Vec<u64> = (0x110..0x130).step_by(8).collect();
        assert_eq!(
            tables,
            TablesOf::from([(0x100, vec![1, 2]), (0x110, read), (0x130, vec![7])])
        );
    }
}
