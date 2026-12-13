//! Harvesting an image as it runs.
//!
//! Some games ship an EXE whose code is encrypted or scrambled on disk and restored only
//! once the game runs (anti-tamper protection). A harvest of the file then finds almost
//! nothing. [`harvest_image`] runs the same [`catalog::harvest`] and
//! [`CallGraph::build`] over an image as mapped in memory, and a [`Harvest`] keeps only
//! what they derive: strings, class names, registries and call edges. No code bytes are
//! kept, so the file holds the game's names and strings and stays on the developer's PC,
//! like a catalog.
//!
//! The in-process side lives in `sledgehammer-recorder` (it copies the running module
//! into memory and calls [`harvest_image`]); `sledgehammer-mcp --harvest` loads the file
//! in place of a harvest of the EXE on disk.
//!
//! [`catalog::harvest`]: crate::catalog::harvest

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::rtti::RttiClass;
use sledgehammer_scan::{is_valid_sha256, PeImage};

use crate::callgraph::{CallGraph, GraphEdges};
use crate::catalog::{harvest, Catalog, Registry, RegistryEntry, RegistryShape, CATALOG_FORMAT};

/// [`Harvest::format`] of this version.
pub const HARVEST_FORMAT: u32 = 1;

/// One distinct input catalog in capture order, including repeated rows and
/// their original positions. Identical catalogs share a set of capture labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCatalog {
    /// When and how the inputs were taken.
    pub taken: BTreeSet<String>,
    /// The original catalog before normalization.
    pub catalog: Catalog,
}

/// What a harvest of a running image found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Harvest {
    /// [`HARVEST_FORMAT`].
    pub format: u32,
    /// Lowercase hex SHA-256 of the EXE file the image was loaded from.
    pub exe_sha256: String,
    /// When and how it was taken, in words (for example "in-process, 120 s after the
    /// first frame").
    pub taken: String,
    /// Classes, code-referenced strings and registries.
    pub catalog: Catalog,
    /// The input catalogs for a merge. Empty on individual captures and on
    /// legacy files that did not record provenance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_catalogs: Vec<SourceCatalog>,
    /// Calls and global references.
    pub graph: GraphEdges,
}

impl Harvest {
    /// The call graph.
    #[must_use]
    pub fn call_graph(&self) -> CallGraph {
        CallGraph::from_edges(&self.graph)
    }

    /// Checks the format, graph consistency and that it belongs to the EXE with
    /// `exe_sha256`.
    ///
    /// # Errors
    ///
    /// Says what does not match.
    pub fn check(&self, exe_sha256: &str) -> Result<(), String> {
        if self.format != HARVEST_FORMAT {
            return Err(format!(
                "harvest format {} (this build reads {HARVEST_FORMAT})",
                self.format
            ));
        }
        if self.catalog.format != CATALOG_FORMAT
            || self
                .source_catalogs
                .iter()
                .any(|s| s.catalog.format != CATALOG_FORMAT)
        {
            return Err("unsupported catalog format in harvest".into());
        }
        if !is_valid_sha256(&self.exe_sha256.to_ascii_lowercase()) {
            return Err("harvest has an invalid EXE SHA-256".into());
        }
        if !self.exe_sha256.eq_ignore_ascii_case(exe_sha256) {
            return Err(format!(
                "harvested from EXE {} but this is {exe_sha256}",
                self.exe_sha256
            ));
        }
        if self.graph.global_writes.is_empty() {
            return Ok(());
        }
        let globals: BTreeSet<_> = self.graph.globals.iter().copied().collect();
        if self
            .graph
            .global_writes
            .iter()
            .any(|write| !globals.contains(write))
        {
            return Err("harvest has a global write without a matching reference".into());
        }
        Ok(())
    }
}

/// Harvests `image` (normally a copy of a running module, see
/// [`PeImage::from_mapped`]).
#[must_use]
pub fn harvest_image(image: &PeImage<'_>, exe_sha256: &str, taken: &str) -> Harvest {
    Harvest {
        format: HARVEST_FORMAT,
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        taken: taken.to_owned(),
        catalog: harvest(image),
        source_catalogs: Vec::new(),
        graph: CallGraph::build(image).to_edges(),
    }
}

/// What [`Harvest::merge`] added.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCounts {
    /// Strings not seen before, or new uses of known ones.
    pub strings: usize,
    /// Classes added or changed by new vtables, slots or alternatives.
    pub classes: usize,
    /// Registries added or extended with new name/target pairs.
    pub registries: usize,
    /// Distinct registration site observations, including new evidence for known pairs.
    #[serde(default)]
    pub registration_sites: usize,
    /// Call edges not seen before.
    pub call_edges: usize,
    /// Global references not seen before.
    pub globals: usize,
    /// Global writes not seen before.
    #[serde(default)]
    pub global_writes: usize,
}

impl MergeCounts {
    /// `true` when nothing was added.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.strings == 0
            && self.classes == 0
            && self.registries == 0
            && self.registration_sites == 0
            && self.call_edges == 0
            && self.globals == 0
            && self.global_writes == 0
    }
}

// Vtable slots are dense prefixes. Sort extensions before their prefixes
// so a partial observation can never replace a complete one. Incompatible
// sequences stay side by side, with offsets and slot indices intact.
fn normalize_tables(class: &mut RttiClass) {
    class.vtables.sort_by(|a, b| {
        (a.offset, a.rva)
            .cmp(&(b.offset, b.rva))
            .then_with(|| b.slots.cmp(&a.slots))
    });
    class.vtables.dedup_by(|short, long| {
        short.offset == long.offset && short.rva == long.rva && long.slots.starts_with(&short.slots)
    });
}

fn merge_classes(current: &mut Vec<RttiClass>, later: Vec<RttiClass>) -> usize {
    let mut classes: BTreeMap<_, RttiClass> = BTreeMap::new();
    let mut changed = BTreeSet::new();
    for (incoming, rows) in [(false, std::mem::take(current)), (true, later)] {
        for mut class in rows {
            let key = (class.decorated.clone(), class.type_descriptor);
            normalize_tables(&mut class);
            if let Some(previous) = classes.get(&key) {
                if class == *previous {
                    continue;
                }
                // Choose metadata deterministically, preferring a more complete
                // hierarchy. Source catalogs retain both original base orders.
                if (previous.bases.len(), &previous.bases, &previous.name)
                    > (class.bases.len(), &class.bases, &class.name)
                {
                    class.bases.clone_from(&previous.bases);
                    class.name.clone_from(&previous.name);
                }
                class.vtables.extend_from_slice(&previous.vtables);
                normalize_tables(&mut class);
                if class == *previous {
                    continue;
                }
            }
            if incoming {
                changed.insert(key.clone());
            }
            classes.insert(key, class);
        }
    }
    current.extend(classes.into_values());
    current.sort_by(|a, b| a.name.cmp(&b.name));
    changed.len()
}

fn merge_registries(current: &mut Vec<Registry>, later: Vec<Registry>) -> usize {
    let mut rows: BTreeMap<RegistryShape, BTreeSet<RegistryEntry>> = BTreeMap::new();
    for registry in current.drain(..) {
        rows.entry(registry.shape)
            .or_default()
            .extend(registry.entries);
    }
    let mut changed = BTreeSet::new();
    for registry in later {
        let is_new = !rows.contains_key(&registry.shape);
        let entries = rows.entry(registry.shape.clone()).or_default();
        let before = entries.len();
        entries.extend(registry.entries);
        if is_new || entries.len() > before {
            changed.insert(registry.shape);
        }
    }
    current.extend(rows.into_iter().map(|(shape, entries)| Registry {
        shape,
        entries: entries.into_iter().collect(),
    }));
    current.sort_by_key(|r| std::cmp::Reverse(r.entries.len()));
    changed.len()
}

fn union<T: Ord>(mine: &mut Vec<T>, theirs: Vec<T>) -> usize {
    let mut set: BTreeSet<T> = mine.drain(..).collect();
    let before = set.len();
    set.extend(theirs);
    let n = set.len() - before;
    *mine = set.into_iter().collect();
    n
}

impl Harvest {
    fn keep_sources(&mut self, later: &mut Self) {
        if self.source_catalogs.is_empty() {
            self.source_catalogs.push(SourceCatalog {
                taken: BTreeSet::from([self.taken.clone()]),
                catalog: self.catalog.clone(),
            });
        }
        // Most recorder passes repeat the previous catalog. Compare by
        // reference before cloning what may be a large snapshot.
        if later.source_catalogs.is_empty() {
            if let Some(known) = self
                .source_catalogs
                .iter_mut()
                .find(|s| s.catalog == later.catalog)
            {
                known.taken.insert(later.taken.clone());
            } else {
                self.source_catalogs.push(SourceCatalog {
                    taken: BTreeSet::from([later.taken.clone()]),
                    catalog: later.catalog.clone(),
                });
            }
            return;
        }
        for source in later.source_catalogs.drain(..) {
            if let Some(known) = self
                .source_catalogs
                .iter_mut()
                .find(|s| s.catalog == source.catalog)
            {
                known.taken.extend(source.taken);
            } else {
                self.source_catalogs.push(source);
            }
        }
    }

    /// Adds what a later harvest of the same image found: code decoded only once it is
    /// first used shows up in later passes. Nothing already found is dropped. `taken`
    /// and the image summary come from `later`.
    ///
    /// # Errors
    ///
    /// Rejects unsupported formats, invalid digests, writes without a corresponding
    /// reference and mismatched EXE builds before changing the current harvest.
    pub fn merge(&mut self, mut later: Self) -> Result<MergeCounts, String> {
        self.check(&self.exe_sha256)?;
        later.check(&self.exe_sha256)?;
        self.keep_sources(&mut later);
        let mut added = MergeCounts::default();
        self.taken = later.taken;
        self.catalog.image = later.catalog.image;

        added.classes = merge_classes(&mut self.catalog.classes, later.catalog.classes);
        added.registries = merge_registries(&mut self.catalog.registries, later.catalog.registries);
        // Only legacy inputs lack a site scan. Keep distinct observations even
        // when the same instruction or name/target pair appears more than once.
        if self.catalog.registration_sites.is_some() || later.catalog.registration_sites.is_some() {
            added.registration_sites = union(
                self.catalog.registration_sites.get_or_insert_default(),
                later.catalog.registration_sites.unwrap_or_default(),
            );
        }

        let mut strings: BTreeMap<(u32, String), usize> = self
            .catalog
            .strings
            .iter()
            .enumerate()
            .map(|(i, s)| ((s.rva.0, s.text.clone()), i))
            .collect();
        for s in later.catalog.strings {
            match strings.get(&(s.rva.0, s.text.clone())) {
                Some(&i) => {
                    let known = &mut self.catalog.strings[i].uses;
                    let before = known.len();
                    for u in s.uses {
                        if !known.iter().any(|k| k.insn == u.insn) {
                            known.push(u);
                        }
                    }
                    if known.len() > before {
                        known.sort_by_key(|u| u.insn);
                        added.strings += 1;
                    }
                }
                None => {
                    strings.insert((s.rva.0, s.text.clone()), self.catalog.strings.len());
                    self.catalog.strings.push(s);
                    added.strings += 1;
                }
            }
        }
        self.catalog.strings.sort_by_key(|s| s.rva);

        added.call_edges = union(&mut self.graph.calls, later.graph.calls);
        added.globals = union(&mut self.graph.globals, later.graph.globals);
        added.global_writes = union(&mut self.graph.global_writes, later.graph.global_writes);
        Ok(added)
    }
}
