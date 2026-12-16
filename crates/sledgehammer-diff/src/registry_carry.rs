//! Carry a registry from one build to the next, whether or not its keys survive
//! (E5).
//!
//! A registry pairs keys with functions. When an engine keeps its keys (name hashes,
//! command names), a key pairs the two builds exactly and the function matcher is a
//! second witness for free; a disagreement holds that key back. When an engine
//! rotates its keys every build, the handlers pair the keys instead: if the matcher
//! carried a handler, and that handler has exactly one key in each build, the old key
//! maps to the new one. That is the translation table communities call a crossmap,
//! with no list from anyone. [`carry`] does both and reports the share of keys present
//! in both builds, so the report says which case it saw. It never pairs a key that is
//! repeated inside one build, and it leaves alone keys whose handler is shared (a
//! common "do nothing" stub serves many keys, and nothing can tell them apart).
//!
//! [`carry_registries`] runs it over every registry `catalog::harvest` finds in the
//! two builds, with `match_builds`' result as the function map, and writes
//! `sledgehammer.registry-carry/1`. Text keys appear in the report only as a 64-bit
//! FNV-1a hash of their bytes, so the report holds keys, RVAs and counts, never a
//! game's strings.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::match_builds::MatchReport;
use sledgehammer_index::catalog::{Catalog, EntryName, Registry};

/// Schema of a [`RegistryCarryReport`].
pub const REGISTRY_CARRY_SCHEMA: &str = "sledgehammer.registry-carry/1";
/// Registries with fewer entries are not carried: too few keys to tell the cases apart.
pub const MIN_REGISTRY_ENTRIES: usize = 4;
/// From this share of shared keys up, a pair of registries keeps its keys.
pub const KEYS_SURVIVE_BPS: u32 = 5_000;

/// One registry entry: the key the engine uses and the function it leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The engine's key: a name hash or an opaque number.
    pub key: u64,
    /// RVA of the handler.
    pub func: u32,
}

/// What paired an old entry with a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Via {
    /// The same key exists in both builds.
    Key,
    /// The function matcher carried the handler, and the handler has one key.
    Function,
}

/// One old entry and its partner in the new build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pair {
    /// The old entry.
    pub old: Entry,
    /// The new entry.
    pub new: Entry,
    /// What paired them.
    pub via: Via,
    /// For a key pair: the function matcher independently agrees.
    pub two_witnesses: bool,
}

/// The result of [`carry`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Carried {
    /// Share of keys present in both builds, in basis points of the smaller build.
    pub key_overlap_bps: u32,
    /// Trusted pairs, in old-registry order.
    pub pairs: Vec<Pair>,
    /// Old keys whose key and whose matched handler point at different new functions.
    pub conflicts: Vec<u64>,
    /// Old keys with no trusted partner.
    pub unresolved: Vec<u64>,
}

/// Pairs the entries of one registry across two builds.
///
/// `func_map` is the function matcher's result, old RVA to new RVA. A key that is
/// repeated inside one build is never paired, and a disagreement between the key and
/// the matcher is reported, not settled.
#[must_use]
pub fn carry(old: &[Entry], new: &[Entry], func_map: &HashMap<u32, u32>) -> Carried {
    fn once(entries: &[Entry]) -> HashMap<u64, Option<Entry>> {
        let mut map: HashMap<u64, Option<Entry>> = HashMap::new();
        for e in entries {
            map.entry(e.key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(*e));
        }
        map
    }
    let old_keys = once(old);
    let new_keys = once(new);
    let mut new_by_func: HashMap<u32, Vec<Entry>> = HashMap::new();
    for e in new {
        new_by_func.entry(e.func).or_default().push(*e);
    }
    let mut old_per_func: HashMap<u32, u32> = HashMap::new();
    for e in old {
        *old_per_func.entry(e.func).or_default() += 1;
    }
    let common = old_keys.keys().filter(|k| new_keys.contains_key(k)).count();
    let smaller = old_keys.len().min(new_keys.len());
    let mut out = Carried {
        key_overlap_bps: u32::try_from((common * 10_000).checked_div(smaller).unwrap_or(0))
            .unwrap_or(u32::MAX),
        ..Carried::default()
    };
    let mut done = HashSet::new();
    for e in old {
        if !done.insert(e.key) {
            continue;
        }
        if old_keys[&e.key].is_none() {
            out.unresolved.push(e.key);
            continue;
        }
        let matched = func_map.get(&e.func).copied();
        match new_keys.get(&e.key) {
            Some(Some(n)) => match matched {
                Some(m) if m != n.func => out.conflicts.push(e.key),
                _ => out.pairs.push(Pair {
                    old: *e,
                    new: *n,
                    via: Via::Key,
                    two_witnesses: matched.is_some(),
                }),
            },
            Some(None) => out.unresolved.push(e.key),
            None => {
                let partner = matched
                    .filter(|_| old_per_func[&e.func] == 1)
                    .and_then(|m| new_by_func.get(&m))
                    .and_then(|list| match list.as_slice() {
                        [one] if !old_keys.contains_key(&one.key) => Some(*one),
                        _ => None,
                    });
                match partner {
                    Some(n) => out.pairs.push(Pair {
                        old: *e,
                        new: n,
                        via: Via::Function,
                        two_witnesses: false,
                    }),
                    None => out.unresolved.push(e.key),
                }
            }
        }
    }
    out
}

/// The 64-bit FNV-1a hash of a text key, so a report can name it without its text.
#[must_use]
pub fn text_key(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// What kind of key a registry uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyKind {
    /// Strings in the image (reported as [`text_key`] hashes).
    Text,
    /// Numeric keys, typically hashes of names the image does not contain.
    Hash,
}

/// A registry's entries as [`Entry`] rows, and the kind of key it uses. A registry
/// that mixes text and numeric keys is reported as `None`.
#[must_use]
pub fn entries_of(registry: &Registry) -> Option<(KeyKind, Vec<Entry>)> {
    let mut kind = None;
    let mut out = Vec::with_capacity(registry.entries.len());
    for e in &registry.entries {
        let (k, key) = match &e.name {
            EntryName::Text(t) => (KeyKind::Text, text_key(t)),
            EntryName::Hash(h) => (KeyKind::Hash, *h),
        };
        if *kind.get_or_insert(k) != k {
            return None;
        }
        out.push(Entry {
            key,
            func: e.target.0,
        });
    }
    kind.map(|k| (k, out))
}

/// Which of the two cases a pair of registries is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarryCase {
    /// Most keys are in both builds: keys pair the entries, the matcher witnesses.
    KeysSurvive,
    /// Few keys are in both builds: the handlers pair the keys (a crossmap).
    KeysRotate,
}

/// One old registry and what became of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryCarry {
    /// Index of the registry in the old build's catalog.
    pub old_index: usize,
    /// Index of the registry it was carried to in the new build's catalog, if any.
    pub new_index: Option<usize>,
    /// The kind of key.
    pub keys: KeyKind,
    /// Entries in the old registry.
    pub old_entries: usize,
    /// Entries in the new registry (0 when not carried).
    pub new_entries: usize,
    /// The case, when carried.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case: Option<CarryCase>,
    /// Share of keys present in both, in basis points of the smaller registry.
    pub key_overlap_bps: u32,
    /// Trusted pairs.
    pub pairs: Vec<Pair>,
    /// Old keys whose key and whose matched handler point at different functions.
    pub conflicts: Vec<u64>,
    /// Old keys with no trusted partner.
    pub unresolved: Vec<u64>,
    /// Why the registry was not carried, if it was not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Counts over every registry. Safe to share.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarryCounts {
    /// Old registries considered.
    pub registries: usize,
    /// Old registries carried to a new one.
    pub carried: usize,
    /// Registries in the keys-survive case.
    pub keys_survive: usize,
    /// Registries in the keys-rotate case.
    pub keys_rotate: usize,
    /// Pairs made by key.
    pub pairs_by_key: usize,
    /// Of those, pairs the function matcher also witnessed.
    pub pairs_two_witnesses: usize,
    /// Pairs made through the handler (crossmap rows).
    pub pairs_by_function: usize,
    /// Keys held back because key and matcher disagree.
    pub conflicts: usize,
    /// Keys with no trusted partner.
    pub unresolved: usize,
}

/// `sledgehammer.registry-carry/1`: every registry of the old build and its carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryCarryReport {
    /// [`REGISTRY_CARRY_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the old build.
    pub old_build: String,
    /// SHA-256 of the new build.
    pub new_build: String,
    /// Totals.
    pub counts: CarryCounts,
    /// One row per old registry with at least [`MIN_REGISTRY_ENTRIES`] entries.
    pub registries: Vec<RegistryCarry>,
}

/// Carries every registry of `old` into `new`, with the function matcher's result.
///
/// Each old registry is tried against every new registry with the same kind of key;
/// the one that yields the most pairs wins. A tie for the most pairs, or a new
/// registry that two old ones want, leaves the weaker claim uncarried: nothing is
/// guessed.
#[must_use]
pub fn carry_registries(
    old: &Catalog,
    new: &Catalog,
    matches: &MatchReport,
) -> RegistryCarryReport {
    let func_map: HashMap<u32, u32> = matches
        .matches
        .iter()
        .filter_map(|m| m.new_rva.map(|n| (m.old_rva, n)))
        .collect();
    let rows = |c: &Catalog| -> Vec<(usize, KeyKind, Vec<Entry>)> {
        c.registries
            .iter()
            .enumerate()
            .filter(|(_, r)| r.entries.len() >= MIN_REGISTRY_ENTRIES)
            .filter_map(|(i, r)| entries_of(r).map(|(k, e)| (i, k, e)))
            .collect()
    };
    let old_rows = rows(old);
    let new_rows = rows(new);

    // Best new registry for each old one, by pairs made.
    // (old row, best new row and its carry, why there is none)
    type Choice = (usize, Option<(usize, Carried)>, Option<String>);
    let mut best: Vec<Choice> = Vec::new();
    for (oi, (_, kind, entries)) in old_rows.iter().enumerate() {
        let mut scored: Vec<(usize, Carried)> = new_rows
            .iter()
            .enumerate()
            .filter(|(_, (_, k, _))| k == kind)
            .map(|(ni, (_, _, ne))| (ni, carry(entries, ne, &func_map)))
            .filter(|(_, c)| !c.pairs.is_empty())
            .collect();
        scored.sort_by_key(|(ni, c)| (std::cmp::Reverse(c.pairs.len()), *ni));
        let (choice, reason) = match scored.as_slice() {
            [] => (
                None,
                Some("no registry of the new build shares a key or a carried handler".to_owned()),
            ),
            [a, b, ..] if a.1.pairs.len() == b.1.pairs.len() => (
                None,
                Some("two registries of the new build fit equally well".to_owned()),
            ),
            [..] => (Some(scored.swap_remove(0)), None),
        };
        best.push((oi, choice, reason));
    }
    // A new registry goes to the old one that carries most into it.
    let mut claim: HashMap<usize, (usize, usize)> = HashMap::new();
    for (oi, choice, _) in &best {
        if let Some((ni, c)) = choice {
            let n = c.pairs.len();
            claim
                .entry(*ni)
                .and_modify(|cur| {
                    if n > cur.1 {
                        *cur = (*oi, n);
                    } else if n == cur.1 {
                        *cur = (usize::MAX, n);
                    }
                })
                .or_insert((*oi, n));
        }
    }

    let mut counts = CarryCounts::default();
    let mut registries = Vec::new();
    for (oi, choice, reason) in best {
        let (old_index, kind, entries) = &old_rows[oi];
        counts.registries += 1;
        let won = choice
            .as_ref()
            .is_some_and(|(ni, _)| claim.get(ni).is_some_and(|c| c.0 == oi));
        let mut row = RegistryCarry {
            old_index: *old_index,
            new_index: None,
            keys: *kind,
            old_entries: entries.len(),
            new_entries: 0,
            case: None,
            key_overlap_bps: 0,
            pairs: Vec::new(),
            conflicts: Vec::new(),
            unresolved: Vec::new(),
            reason,
        };
        match choice {
            Some((ni, c)) if won => {
                let (new_index, _, new_entries) = &new_rows[ni];
                counts.carried += 1;
                let case = if c.key_overlap_bps >= KEYS_SURVIVE_BPS {
                    counts.keys_survive += 1;
                    CarryCase::KeysSurvive
                } else {
                    counts.keys_rotate += 1;
                    CarryCase::KeysRotate
                };
                for p in &c.pairs {
                    match p.via {
                        Via::Key => {
                            counts.pairs_by_key += 1;
                            counts.pairs_two_witnesses += usize::from(p.two_witnesses);
                        }
                        Via::Function => counts.pairs_by_function += 1,
                    }
                }
                counts.conflicts += c.conflicts.len();
                counts.unresolved += c.unresolved.len();
                row.new_index = Some(*new_index);
                row.new_entries = new_entries.len();
                row.case = Some(case);
                row.key_overlap_bps = c.key_overlap_bps;
                row.pairs = c.pairs;
                row.conflicts = c.conflicts;
                row.unresolved = c.unresolved;
            }
            Some(_) => {
                row.reason = Some("another registry of the old build fits the same new registry as well or better".into());
                counts.unresolved += entries.len();
            }
            None => counts.unresolved += entries.len(),
        }
        registries.push(row);
    }
    RegistryCarryReport {
        schema: REGISTRY_CARRY_SCHEMA.to_owned(),
        old_build: matches.old_build.clone(),
        new_build: matches.new_build.clone(),
        counts,
        registries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(rows: &[(EntryName, u32)]) -> Registry {
        use sledgehammer_index::catalog::{RegistryEntry, RegistryShape};
        use sledgehammer_scan::Rva;
        Registry {
            shape: RegistryShape::CallSites {
                function: Rva(0x10),
            },
            entries: rows
                .iter()
                .map(|(n, t)| RegistryEntry {
                    name: n.clone(),
                    target: Rva(*t),
                })
                .collect(),
        }
    }

    fn catalog(registries: Vec<Registry>) -> Catalog {
        let mut c: Catalog = serde_json::from_value(serde_json::json!({
            "format": sledgehammer_index::catalog::CATALOG_FORMAT,
            "image": serde_json::to_value(sledgehammer_index::catalog::ImageSummary::default()).unwrap(),
            "classes": [],
            "strings": [],
            "registries": []
        }))
        .unwrap();
        c.registries = registries;
        c
    }

    fn report(map: &[(u32, u32)]) -> MatchReport {
        use crate::match_builds::{MatchCounts, MatchEntry, MatchReason};
        MatchReport {
            schema: crate::match_builds::MATCH_REPORT_SCHEMA.to_owned(),
            old_build: "aa".repeat(32),
            new_build: "bb".repeat(32),
            counts: MatchCounts::default(),
            matches: map
                .iter()
                .map(|&(o, n)| MatchEntry {
                    old_rva: o,
                    new_rva: Some(n),
                    old_id: None,
                    reason: MatchReason::ExactFingerprint,
                    score: 1,
                    confidence_margin: 1,
                    leaf: false,
                })
                .collect(),
        }
    }

    #[test]
    fn a_rotating_hash_table_and_a_stable_text_registry_are_both_carried() {
        let text = |s: &str| EntryName::Text(s.to_owned());
        let old = catalog(vec![
            registry(&[
                (text("a"), 0x100),
                (text("b"), 0x200),
                (text("c"), 0x300),
                (text("d"), 0x400),
            ]),
            registry(&[
                (EntryName::Hash(0xA1), 0x100),
                (EntryName::Hash(0xA2), 0x200),
                (EntryName::Hash(0xA3), 0x300),
                (EntryName::Hash(0xA4), 0x400),
            ]),
        ]);
        // The new build lists them the other way round, and the hash table's keys are
        // new: the salt changed.
        let new = catalog(vec![
            registry(&[
                (EntryName::Hash(0xB1), 0x110),
                (EntryName::Hash(0xB2), 0x220),
                (EntryName::Hash(0xB3), 0x330),
                (EntryName::Hash(0xB4), 0x440),
            ]),
            registry(&[
                (text("a"), 0x110),
                (text("b"), 0x220),
                (text("c"), 0x330),
                (text("d"), 0x440),
            ]),
        ]);
        let m = report(&[(0x100, 0x110), (0x200, 0x220), (0x300, 0x330)]);
        let r = carry_registries(&old, &new, &m);
        assert_eq!(r.counts.carried, 2);
        let text_row = &r.registries[0];
        assert_eq!(
            (text_row.new_index, text_row.case),
            (Some(1), Some(CarryCase::KeysSurvive))
        );
        assert_eq!(text_row.pairs.len(), 4);
        assert_eq!(text_row.pairs.iter().filter(|p| p.two_witnesses).count(), 3);
        assert_eq!(text_row.pairs[0].old.key, text_key("a"));
        let hash_row = &r.registries[1];
        assert_eq!(
            (hash_row.new_index, hash_row.case),
            (Some(0), Some(CarryCase::KeysRotate))
        );
        let keys: Vec<(u64, u64)> = hash_row
            .pairs
            .iter()
            .map(|p| (p.old.key, p.new.key))
            .collect();
        assert_eq!(keys, [(0xA1, 0xB1), (0xA2, 0xB2), (0xA3, 0xB3)]);
        // 0x400 was never matched, so its rotated key stays unresolved.
        assert_eq!(hash_row.unresolved, [0xA4]);
        assert_eq!(r.counts.pairs_by_function, 3);
        // No text reaches the report.
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("\"a\""));
    }

    #[test]
    fn small_and_mixed_registries_are_left_out() {
        let small = registry(&[(EntryName::Hash(1), 0x100)]);
        let mixed = registry(&[
            (EntryName::Hash(1), 0x100),
            (EntryName::Text("x".into()), 0x200),
            (EntryName::Hash(3), 0x300),
            (EntryName::Hash(4), 0x400),
        ]);
        assert!(entries_of(&mixed).is_none());
        let r = carry_registries(&catalog(vec![small, mixed]), &catalog(vec![]), &report(&[]));
        assert!(r.registries.is_empty());
    }

    fn e(key: u64, func: u32) -> Entry {
        Entry { key, func }
    }

    #[test]
    fn stable_keys_pair_by_key_and_the_matcher_is_the_second_witness() {
        let old = [e(1, 0x100), e(2, 0x200), e(3, 0x300), e(4, 0x400)];
        let new = [e(1, 0x110), e(2, 0x220), e(3, 0x330), e(5, 0x550)];
        // The matcher knows 1 and 2, says nothing about 3, and never saw 4.
        let map = HashMap::from([(0x100, 0x110), (0x200, 0x220)]);
        let got = carry(&old, &new, &map);
        assert_eq!(got.key_overlap_bps, 7500);
        assert_eq!(got.pairs.len(), 3);
        assert!(got.pairs.iter().all(|p| p.via == Via::Key));
        assert_eq!(
            got.pairs
                .iter()
                .map(|p| p.two_witnesses)
                .collect::<Vec<_>>(),
            [true, true, false]
        );
        assert_eq!(got.unresolved, [4]);
        assert!(got.conflicts.is_empty());
    }

    #[test]
    fn a_key_and_a_matcher_that_disagree_are_reported_not_settled() {
        let old = [e(1, 0x100), e(2, 0x200)];
        let new = [e(1, 0x110), e(2, 0x220)];
        let map = HashMap::from([(0x100, 0x110), (0x200, 0x999)]);
        let got = carry(&old, &new, &map);
        assert_eq!(got.conflicts, [2]);
        assert_eq!(got.pairs.len(), 1);
    }

    #[test]
    fn rotated_keys_pair_through_the_handlers() {
        let old = [
            e(0xA1, 0x100),
            e(0xA2, 0x200),
            e(0xA3, 0x300),
            e(0xA4, 0x300),
        ];
        let new = [
            e(0xB7, 0x220),
            e(0xB9, 0x110),
            e(0xB3, 0x330),
            e(0xB4, 0x330),
        ];
        let map = HashMap::from([(0x100, 0x110), (0x200, 0x220), (0x300, 0x330)]);
        let got = carry(&old, &new, &map);
        assert_eq!(got.key_overlap_bps, 0);
        let keys: Vec<(u64, u64)> = got.pairs.iter().map(|p| (p.old.key, p.new.key)).collect();
        assert_eq!(keys, [(0xA1, 0xB9), (0xA2, 0xB7)]);
        assert!(got
            .pairs
            .iter()
            .all(|p| p.via == Via::Function && !p.two_witnesses));
        // Two keys share one handler (a common stub): no way to tell them apart.
        assert_eq!(got.unresolved, [0xA3, 0xA4]);
    }

    #[test]
    fn repeated_keys_and_claimed_keys_are_never_paired() {
        // Key 7 is repeated in the old build. Old key 8 has no key partner, and its
        // matched handler belongs to new key 9, which old key 9 already claims.
        let old = [e(7, 0x100), e(7, 0x140), e(8, 0x200), e(9, 0x300)];
        let new = [e(7, 0x110), e(9, 0x220)];
        let map = HashMap::from([(0x200, 0x220)]);
        let got = carry(&old, &new, &map);
        assert_eq!(got.unresolved, [7, 8]);
        assert_eq!(got.pairs.len(), 1);
        assert_eq!(got.pairs[0].old.key, 9);
        assert_eq!(carry(&[], &[], &map), Carried::default());
    }
}
