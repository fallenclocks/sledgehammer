//! Signatures from the names the game registers its functions under.
//!
//! [`crate::catalog`] finds the lists in which an engine pairs names with functions. This
//! module turns an entry of such a list into a [`Signature::RegisteredName`], which finds
//! the function on a later build by its name alone, however much its code changed.
//! Every signature it returns has been resolved again on the image it came from.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use sledgehammer_scan::registered::resolve_names;
use sledgehammer_scan::{PeImage, RegistryKey, RegistryVia, Rva, Signature};

use crate::catalog::{Catalog, EntryName, RegistryEntry, RegistryShape};
use crate::discover::Proposal;

/// Other names a signature lists. The list still counts when three of the seven are gone.
const BESIDE: usize = 7;

/// Entries tried to learn how a list passes its names and functions.
const PROBES: usize = 6;

/// One list of the catalog, reduced to names that lead to one function.
struct List<'a> {
    entries: Vec<&'a RegistryEntry>,
    shape: &'a RegistryShape,
}

/// The lists that name some wanted functions, ready to be turned into signatures.
struct Names<'a> {
    lists: Vec<List<'a>>,
    /// Lists a name occurs in. Rare names identify a list best.
    spread: HashMap<&'a EntryName, usize>,
    /// How each list resolves on the image. Empty when it does not.
    layouts: Vec<Vec<(RegistryKey, RegistryVia)>>,
}

/// How a signature writes `name`.
fn spelled(name: &EntryName) -> String {
    match name {
        EntryName::Text(t) => t.clone(),
        EntryName::Hash(h) => format!("{h:#x}"),
    }
}

/// The keys that could hold `name`: the catalog does not say if a text is UTF-16.
fn keys_of(name: &EntryName) -> &'static [RegistryKey] {
    match name {
        EntryName::Text(_) => &[RegistryKey::Text, RegistryKey::WideText],
        EntryName::Hash(h) if *h > u64::from(u32::MAX) => &[RegistryKey::Hash64],
        EntryName::Hash(_) => &[RegistryKey::Hash32],
    }
}

fn vias_of(shape: &RegistryShape) -> Vec<RegistryVia> {
    match *shape {
        RegistryShape::PointerTable {
            stride,
            name_offset,
            target_offset,
            ..
        } => vec![RegistryVia::Table {
            stride,
            name_at: name_offset,
            target_at: target_offset,
        }],
        RegistryShape::CallSites { .. } => (0..4u8)
            .flat_map(|name_arg| (0..4u8).map(move |target_arg| (name_arg, target_arg)))
            .filter(|(name_arg, target_arg)| name_arg != target_arg)
            .map(|(name_arg, target_arg)| RegistryVia::Call {
                name_arg,
                target_arg,
            })
            .collect(),
    }
}

/// Resolves all candidates at once and says which lead to their function.
fn checked(image: &PeImage<'_>, signatures: &[Signature], targets: &[Rva]) -> Vec<bool> {
    resolve_names(image, signatures)
        .iter()
        .zip(targets)
        .map(|(result, target)| result.as_ref() == Ok(target))
        .collect()
}

/// Signatures for each of `functions`, in the same order, from the lists of `catalog`,
/// which must be of `image`. Empty when no list names the function, or when its name does
/// not lead back to it alone.
#[must_use]
pub fn propose_registered(
    image: &PeImage<'_>,
    catalog: &Catalog,
    functions: &[Rva],
) -> Vec<Vec<Proposal>> {
    let wanted: HashSet<Rva> = functions.iter().copied().collect();
    let names = Names::new(image, catalog, &wanted);
    if names.lists.is_empty() {
        return vec![Vec::new(); functions.len()];
    }
    names.propose(image, functions)
}

/// Functions that some list of `catalog` registers under exactly `name` (a text, or a hash
/// as `0x...`), in address order.
#[must_use]
pub fn functions_named(catalog: &Catalog, name: &str) -> Vec<Rva> {
    let found: BTreeSet<Rva> = catalog
        .registries
        .iter()
        .flat_map(|r| &r.entries)
        .filter(|e| match &e.name {
            EntryName::Text(t) => t == name,
            EntryName::Hash(_) => spelled(&e.name).eq_ignore_ascii_case(name),
        })
        .map(|e| e.target)
        .collect();
    found.into_iter().collect()
}

impl<'a> Names<'a> {
    fn new(image: &PeImage<'_>, catalog: &'a Catalog, wanted: &HashSet<Rva>) -> Self {
        let mut lists = Vec::new();
        let mut spread: HashMap<&EntryName, usize> = HashMap::new();
        for registry in &catalog.registries {
            let mut seen = HashSet::new();
            let entries: Vec<&RegistryEntry> = registry
                .unambiguous_entries()
                .filter(|e| seen.insert(&e.name))
                .collect();
            for entry in &entries {
                *spread.entry(&entry.name).or_default() += 1;
            }
            if entries.iter().any(|e| wanted.contains(&e.target)) {
                lists.push(List {
                    entries,
                    shape: &registry.shape,
                });
            }
        }
        let mut out = Self {
            layouts: vec![Vec::new(); lists.len()],
            lists,
            spread,
        };
        out.learn_layouts(image);
        out
    }

    /// Tries a few entries of each list in every layout its shape allows, and keeps the
    /// layouts that work, the most reliable first.
    fn learn_layouts(&mut self, image: &PeImage<'_>) {
        let mut candidates = Vec::new();
        let mut targets = Vec::new();
        let mut origin = Vec::new();
        for (l, list) in self.lists.iter().enumerate() {
            let step = (list.entries.len() / PROBES).max(1);
            for at in (0..list.entries.len()).step_by(step).take(PROBES) {
                for &key in keys_of(&list.entries[at].name) {
                    for via in vias_of(list.shape) {
                        if let Some(signature) = self.signature(l, at, key, via) {
                            candidates.push(signature);
                            targets.push(list.entries[at].target);
                            origin.push((l, key, via));
                        }
                    }
                }
            }
        }
        let mut works: Vec<BTreeMap<(u8, RegistryVia), (usize, RegistryKey)>> =
            vec![BTreeMap::new(); self.lists.len()];
        for (ok, (l, key, via)) in checked(image, &candidates, &targets)
            .into_iter()
            .zip(origin)
        {
            if ok {
                works[l].entry((key as u8, via)).or_insert((0, key)).0 += 1;
            }
        }
        for (layouts, works) in self.layouts.iter_mut().zip(works) {
            let mut sorted: Vec<_> = works.into_iter().collect();
            sorted.sort_by_key(|(_, (hits, _))| Reverse(*hits));
            *layouts = sorted
                .into_iter()
                .map(|((_, via), (_, key))| (key, via))
                .collect();
        }
    }

    /// The signature of entry `at` of list `l`, before it is checked.
    fn signature(
        &self,
        l: usize,
        at: usize,
        key: RegistryKey,
        via: RegistryVia,
    ) -> Option<Signature> {
        let entries = &self.lists[l].entries;
        let entry = entries[at];
        let usable = |i: usize| {
            i != at && entries[i].target != entry.target && keys_of(&entries[i].name).contains(&key)
        };
        let rarity = |i: usize| self.spread.get(&entries[i].name).copied().unwrap_or(0);
        // Rare names first, taken evenly from the whole list so that one removed feature
        // does not take them all. Only a window is searched, to stay fast on long lists.
        let step = (entries.len() / 64).max(1);
        let offset = at % step;
        let mut pool: Vec<usize> = (offset..entries.len())
            .step_by(step)
            .filter(|&i| usable(i))
            .collect();
        pool.sort_by_key(|&i| rarity(i));
        let rare = pool
            .iter()
            .take_while(|&&i| rarity(i) == rarity(pool[0]))
            .count()
            .max(BESIDE.min(pool.len()));
        pool.truncate(rare);
        let count = pool.len().min(BESIDE);
        let beside: Vec<String> = (0..count)
            .map(|k| spelled(&entries[pool[k * pool.len() / count]].name))
            .collect();
        let signature = Signature::RegisteredName {
            name: spelled(&entry.name),
            key,
            beside,
            via,
        };
        signature.validate().is_ok().then_some(signature)
    }

    fn propose(&self, image: &PeImage<'_>, functions: &[Rva]) -> Vec<Vec<Proposal>> {
        let mut wanted: HashMap<Rva, Vec<usize>> = HashMap::new();
        for (i, &f) in functions.iter().enumerate() {
            wanted.entry(f).or_default().push(i);
        }
        let mut candidates = Vec::new();
        let mut targets = Vec::new();
        let mut origin = Vec::new();
        for (l, list) in self.lists.iter().enumerate() {
            for (at, entry) in list.entries.iter().enumerate() {
                if !wanted.contains_key(&entry.target) {
                    continue;
                }
                for &(key, via) in &self.layouts[l] {
                    if let Some(signature) = self.signature(l, at, key, via) {
                        candidates.push(signature);
                        targets.push(entry.target);
                        origin.push((l, at));
                    }
                }
            }
        }
        let ok = checked(image, &candidates, &targets);
        let mut out: Vec<Vec<Proposal>> = vec![Vec::new(); functions.len()];
        let mut done = HashSet::new();
        for (((ok, signature), target), (l, at)) in
            ok.into_iter().zip(candidates).zip(targets).zip(origin)
        {
            if !ok || !done.insert((l, at)) {
                continue;
            }
            let place = match self.lists[l].shape {
                RegistryShape::PointerTable { start, .. } => format!("table at {start}"),
                RegistryShape::CallSites { function } => format!("calls to {function}"),
            };
            let note = format!(
                "registered as \"{}\" ({place}, {} names)",
                spelled(&self.lists[l].entries[at].name),
                self.lists[l].entries.len()
            );
            for &i in &wanted[&target] {
                out[i].push(Proposal {
                    signature: signature.clone(),
                    note: note.clone(),
                });
            }
        }
        // A list can hold a description beside the name. The name is the better key.
        for proposals in &mut out {
            proposals.sort_by_key(|p| {
                matches!(&p.signature, Signature::RegisteredName { name, .. }
                    if name.contains(char::is_whitespace))
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::harvest;
    use crate::locator_synth::synthesize_function_locators;
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA,
    };

    const NAMES: [&str; 10] = [
        "AddGold",
        "SetHealth",
        "GiveItem",
        "Teleport",
        "SpawnNpc",
        "KillNpc",
        "PlaySound",
        "FadeOut",
        "SaveGame",
        "LoadGame",
    ];

    fn function(build: u32, i: usize) -> u32 {
        section_rva(0) + 0x1000 + 0x40 * i as u32 + 0x20 * build
    }

    /// Two lists: a table of `{name, function}` and calls `f(name, function)`. Each update
    /// (`build`) moves every function and drops one more name from the front.
    fn game(build: u32) -> Vec<u8> {
        let mut code = Blob::code(section_rva(0), 0x2000);
        let mut data = Blob::data(section_rva(1), 0x1000);
        let mut at = 0x100;
        let registrar = section_rva(0) + 0x1F00;
        for (row, i) in (build as usize..NAMES.len()).enumerate() {
            let target = function(build, i);
            for body in [target, target + 0x10] {
                code.put((body - code.rva) as usize, &[0x53, 0x5B, 0xC3]);
            }
            let name = data.put_cstr(0x801 + 0x20 * i, NAMES[i]);
            data.put_u64(0x100 + 16 * row, DEFAULT_IMAGE_BASE + u64::from(name));
            data.put_u64(0x108 + 16 * row, DEFAULT_IMAGE_BASE + u64::from(target));
            let called = data.put_cstr(0xA01 + 0x20 * i, &format!("cmd_{}", NAMES[i]));
            // lea rdx, [function]
            let next = code.rva + at as u32 + 7;
            code.put(at, &[0x48, 0x8D, 0x15]);
            code.put_u32(at + 3, (target + 0x10).wrapping_sub(next));
            code.put_lea_rcx(at + 7, called);
            code.put_call(at + 14, registrar);
            at += 19;
        }
        code.put(at, &[0xC3]);
        // The unwind data makes the calls one function.
        data.put_u32(0x700, code.rva + 0x100);
        data.put_u32(0x704, code.rva + at as u32 + 1);
        PeBuilder::new()
            .section(".text", SCN_CODE, code.bytes)
            .section(".data", SCN_DATA, data.bytes)
            .data_directory(3, section_rva(1) + 0x700, 12)
            .build_mapped()
    }

    fn image(bytes: &[u8]) -> PeImage<'_> {
        PeImage::from_mapped(bytes, DEFAULT_IMAGE_BASE).unwrap()
    }

    #[test]
    fn signatures_from_one_build_find_the_functions_on_the_next() {
        let (old, new) = (game(0), game(2));
        let (old, new) = (image(&old), image(&new));
        let catalog = harvest(&old);
        for (prefix, inside) in [("", 0), ("cmd_", 0x10)] {
            for (i, name) in NAMES.iter().enumerate() {
                let name = format!("{prefix}{name}");
                let target = Rva(function(0, i) + inside);
                assert_eq!(functions_named(&catalog, &name), [target], "{name}");
                let found = propose_registered(&old, &catalog, &[target]);
                let [only] = found[0].as_slice() else {
                    panic!("{name}: {found:?}");
                };
                assert_eq!(only.signature.resolve(&old), Ok(target));
                let later = only.signature.resolve(&new);
                if i < 2 {
                    assert!(later.is_err(), "{name} is gone from the new build");
                } else {
                    assert_eq!(later, Ok(Rva(function(2, i) + inside)), "{name}");
                }
            }
        }
    }

    #[test]
    fn a_function_no_list_names_gets_nothing() {
        let bytes = game(0);
        let image = image(&bytes);
        let catalog = harvest(&image);
        let unnamed = Rva(section_rva(0) + 0x1F00);
        assert_eq!(
            propose_registered(&image, &catalog, &[unnamed]),
            vec![vec![]]
        );
        assert!(functions_named(&catalog, "Nothing").is_empty());
    }

    #[test]
    fn synthesized_locators_include_the_registered_name() {
        let bytes = game(0);
        let image = image(&bytes);
        let catalog = harvest(&image);
        let target = Rva(function(0, 3));
        let synth = synthesize_function_locators(&image, &catalog, target).unwrap();
        assert!(matches!(
            &synth.signatures[0],
            Signature::RegisteredName { name, .. } if name == "Teleport"
        ));
    }
}
