//! Private disk index of one module. A function is identified by the file's SHA-256
//! and its RVA. No executable bytes or absolute addresses are retained.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::{PeImage, Rva};

use crate::catalog::{EntryName, RegistryShape};
use crate::live::{harvest_image, Harvest};
use crate::naming::{file_sha256, rule_names};

/// Why an RVA is in the index. A single function can have several sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Function start resolved through the exception directory.
    Unwind,
    /// A range whose primary function could not be established.
    UnresolvedRange,
    /// Owner of a recorded call or tail transfer.
    Caller,
    /// Target of a recorded call or tail transfer.
    DirectTarget,
    /// Function with a reference to writable data.
    GlobalUser,
    /// Recipient of repeated registration calls.
    Registrar,
    /// Function named by a registry entry.
    RegistryTarget,
    /// Target in a primary or secondary vtable.
    VtableSlot,
    /// Owner of a reference to a catalogued string.
    StringOwner,
    /// Owner of a call or load targeting a statically imported API slot.
    ImportCaller,
}

/// Evidence for a candidate start. Its detailed references are in the harvest.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// All sources that identified this candidate.
    pub origins: BTreeSet<Origin>,
}

impl Function {
    /// Whether the start lacks a resolved unwind record.
    #[must_use]
    pub fn uncertain(&self) -> bool {
        !self.origins.contains(&Origin::Unwind)
    }
}

/// A candidate for an exact local name. A hit alone never proves callability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// SHA-256 of the module that contains this function.
    pub module_sha256: String,
    /// Candidate start relative to this module.
    pub rva: Rva,
    /// The matching spelling.
    pub name: String,
    /// Evidence for the start.
    pub origins: BTreeSet<Origin>,
    /// True when this address lacks a resolved unwind record.
    pub uncertain: bool,
}

/// Searchable, serializable facts from one on-disk module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleIndex {
    /// Lowercase SHA-256 of the entire file.
    pub sha256: String,
    /// File-layout catalog and graph, including strings that must stay local.
    pub harvest: Harvest,
    /// All candidate starts, including those with no name or graph edges.
    pub functions: BTreeMap<Rva, Function>,
    pub(crate) names: BTreeMap<String, BTreeSet<Rva>>,
}

impl ModuleIndex {
    /// Index a PE file without loading or executing it.
    ///
    /// # Errors
    /// Returns an error for unsupported or malformed images.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        Self::decode_hashed(bytes, &file_sha256(bytes))
    }

    /// The project reader already hashed these exact bytes for cache lookup.
    pub(crate) fn decode_hashed(bytes: &[u8], sha256: &str) -> Result<Self, String> {
        let image = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
        // Reject impossible sizes before the harvester enumerates the exception
        // directory or adds a byte offset to a section's RVA.
        if image.runtime_function_count() > bytes.len() / 12
            || image.sections().iter().any(|s| {
                s.virtual_address
                    .checked_add(s.virtual_size.max(s.raw_size))
                    .is_none()
            })
        {
            return Err("invalid module section or exception directory size".into());
        }
        let harvest = harvest_image(&image, sha256, "disk");
        let mut functions = BTreeMap::<Rva, Function>::new();
        let mut record = |rva: Rva, origin| {
            if image.is_code(u64::from(rva.0)) && image.read(rva, 1).is_some() {
                functions.entry(rva).or_default().origins.insert(origin);
            }
        };
        for range in (0..image.runtime_function_count()).filter_map(|i| image.runtime_function(i)) {
            // Chained fragments belong to the primary function.
            match image.function_start(range.begin) {
                Some(start) => record(start, Origin::Unwind),
                None => record(Rva(range.begin), Origin::UnresolvedRange),
            }
        }
        for &(caller, target) in &harvest.graph.calls {
            record(Rva(caller), Origin::Caller);
            record(Rva(target), Origin::DirectTarget);
        }
        for &(function, _) in &harvest.graph.globals {
            record(Rva(function), Origin::GlobalUser);
        }
        for string in &harvest.catalog.strings {
            for owner in string.uses.iter().filter_map(|u| u.function) {
                record(owner, Origin::StringOwner);
            }
        }
        for imp in &harvest.catalog.imports {
            for owner in imp.uses.iter().filter_map(|u| u.function) {
                record(owner, Origin::ImportCaller);
            }
        }
        for class in &harvest.catalog.classes {
            for table in &class.vtables {
                for &target in &table.slots {
                    record(target, Origin::VtableSlot);
                }
            }
        }
        // A name book chooses one primary name per RVA. Keep every observed
        // registry spelling too, including keys shared by competing targets.
        let mut names = BTreeMap::<String, BTreeSet<Rva>>::new();
        for registry in &harvest.catalog.registries {
            if let RegistryShape::CallSites { function } = registry.shape {
                record(function, Origin::Registrar);
            }
            for entry in &registry.entries {
                record(entry.target, Origin::RegistryTarget);
                let name = match &entry.name {
                    EntryName::Text(text) => text.clone(),
                    EntryName::Hash(hash) => format!("hash_{hash:016X}"),
                };
                names.entry(name).or_default().insert(entry.target);
            }
        }
        let book = rule_names(&harvest.catalog, sha256)?;
        for item in book.names.into_values() {
            names.entry(item.name).or_default().insert(item.rva);
            if let Some(alias) = item.alias {
                names.entry(alias.name).or_default().insert(item.rva);
            }
        }
        Ok(Self {
            sha256: sha256.to_owned(),
            harvest,
            functions,
            names,
        })
    }

    /// Invert the cached search index without repeating name inference.
    #[must_use]
    pub fn names_by_function(&self) -> BTreeMap<Rva, Vec<&str>> {
        let mut names = BTreeMap::<Rva, Vec<&str>>::new();
        for (name, targets) in &self.names {
            for target in targets {
                names.entry(*target).or_default().push(name);
            }
        }
        names
    }

    /// All exact, case-sensitive matches for a name or alias, in RVA order.
    #[must_use]
    pub fn search(&self, query: &str) -> Vec<SearchHit> {
        self.names
            .get(query)
            .into_iter()
            .flatten()
            .filter_map(|&rva| {
                let function = self.functions.get(&rva)?;
                Some(SearchHit {
                    module_sha256: self.sha256.clone(),
                    rva,
                    name: query.to_owned(),
                    origins: function.origins.clone(),
                    uncertain: function.uncertain(),
                })
            })
            .collect()
    }
}
