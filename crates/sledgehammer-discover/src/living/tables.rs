//! Which table of virtual functions of one version of a program is which in the next.
//!
//! An update can move every table and shuffle their order. But most virtual functions stay
//! what they are, so the tables that hold the same functions are the same.

use std::collections::{BTreeMap, HashMap, HashSet};

/// Least that has to speak for a pair. A function that one table has in either program counts
/// 1, and one that `n` tables share counts `1 / n`.
const ENOUGH: f64 = 0.5;
/// How many times more than for the second best.
const AHEAD: f64 = 2.0;

/// The tables of a program by address, with the functions in each.
pub type TablesOf = BTreeMap<u64, Vec<u64>>;

/// Pairs the tables of two versions. `functions` has the functions of the old one that are
/// known in the new one. Only tables with as many functions as before are paired, and none
/// that two are said to be.
#[must_use]
pub fn pair(old: &TablesOf, new: &TablesOf, functions: &HashMap<u64, u64>) -> HashMap<u64, u64> {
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
    let mut found: Vec<(u64, u64)> = Vec::new();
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
        if most + 1e-9 >= ENOUGH && most + 1e-9 >= AHEAD * second && new[&best].len() == all.len() {
            found.push((table, best));
        }
    }
    let mut times: HashMap<u64, usize> = HashMap::new();
    for (_, to) in &found {
        *times.entry(*to).or_default() += 1;
    }
    found.retain(|(_, to)| times[to] == 1);
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::{pair, HashMap, TablesOf};

    #[test]
    fn tables_are_paired_by_the_functions_only_they_have() {
        // Function 1 is in all of them, and 9 was not found again.
        let old = TablesOf::from([
            (100, vec![1, 2, 3]),
            (200, vec![1, 4, 9]),
            (300, vec![1, 9, 9]),
            (400, vec![1, 5]),
        ]);
        let new = TablesOf::from([
            (710, vec![11, 14, 19]),
            (720, vec![11, 12, 13]),
            (730, vec![11, 19, 19]),
            (740, vec![11, 15, 16]),
        ]);
        let functions: HashMap<u64, u64> = (1..=5).map(|f| (f, f + 10)).collect();
        let found = pair(&old, &new, &functions);
        // 300 has nothing of its own, and 400 grew.
        assert_eq!(found, HashMap::from([(100, 720), (200, 710)]));
    }
}
