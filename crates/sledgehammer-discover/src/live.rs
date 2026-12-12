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

use serde::{Deserialize, Serialize};
use sledgehammer_scan::{is_valid_sha256, PeImage};

use crate::callgraph::{CallGraph, GraphEdges};
use crate::catalog::{harvest, Catalog};

/// [`Harvest::format`] of this version.
pub const HARVEST_FORMAT: u32 = 1;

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
        let globals: std::collections::BTreeSet<_> = self.graph.globals.iter().copied().collect();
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
        graph: CallGraph::build(image).to_edges(),
    }
}

/// What [`Harvest::merge`] added.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCounts {
    /// Strings not seen before, or new uses of known ones.
    pub strings: usize,
    /// Classes not seen before, or with more vtables than before.
    pub classes: usize,
    /// Registries not seen before, or with more entries than before.
    pub registries: usize,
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
            && self.call_edges == 0
            && self.globals == 0
            && self.global_writes == 0
    }
}

impl Harvest {
    /// Adds what a later harvest of the same image found: code decoded only once it is
    /// first used shows up in later passes. Nothing already found is dropped. `taken`
    /// and the image summary come from `later`.
    ///
    /// # Errors
    ///
    /// Rejects unsupported formats, invalid digests, writes without a corresponding
    /// reference and mismatched EXE builds before changing the current harvest.
    pub fn merge(&mut self, later: Self) -> Result<MergeCounts, String> {
        use std::collections::{BTreeMap, BTreeSet};
        self.check(&self.exe_sha256)?;
        later.check(&self.exe_sha256)?;
        let mut added = MergeCounts::default();
        self.taken = later.taken;
        self.catalog.image = later.catalog.image;

        let mut classes: BTreeMap<String, usize> = self
            .catalog
            .classes
            .iter()
            .enumerate()
            .map(|(i, c)| (c.decorated.clone(), i))
            .collect();
        for c in later.catalog.classes {
            match classes.get(&c.decorated) {
                Some(&i) => {
                    if c.vtables.len() > self.catalog.classes[i].vtables.len() {
                        self.catalog.classes[i] = c;
                        added.classes += 1;
                    }
                }
                None => {
                    classes.insert(c.decorated.clone(), self.catalog.classes.len());
                    self.catalog.classes.push(c);
                    added.classes += 1;
                }
            }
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

        for r in later.catalog.registries {
            match self
                .catalog
                .registries
                .iter_mut()
                .find(|k| k.shape == r.shape)
            {
                Some(k) => {
                    if r.entries.len() > k.entries.len() {
                        *k = r;
                        added.registries += 1;
                    }
                }
                None => {
                    self.catalog.registries.push(r);
                    added.registries += 1;
                }
            }
        }
        self.catalog
            .registries
            .sort_by_key(|r| std::cmp::Reverse(r.entries.len()));

        let union = |mine: &mut Vec<(u32, u32)>, theirs: Vec<(u32, u32)>| -> usize {
            let mut set: BTreeSet<(u32, u32)> = mine.drain(..).collect();
            let before = set.len();
            set.extend(theirs);
            let n = set.len() - before;
            *mine = set.into_iter().collect();
            n
        };
        added.call_edges = union(&mut self.graph.calls, later.graph.calls);
        added.globals = union(&mut self.graph.globals, later.graph.globals);
        added.global_writes = union(&mut self.graph.global_writes, later.graph.global_writes);
        Ok(added)
    }
}
