//! Names for functions, graded by the evidence behind them.
//!
//! The naming stage turns a [`Catalog`] into a [`NameBook`]: rules name what the image
//! states outright (registry entries, RTTI vtable slots), an AI model proposes names
//! for the rest through the MCP tool server, and the verify stage upgrades names it
//! confirms in the running game. Each name carries an [`Evidence`] grade, and a better
//! grade always wins over a worse one, so a later AI guess never overwrites a registry
//! name or a verified one.
//!
//! The name book holds game names and stays on the developer's machine.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sledgehammer_scan::rva::Rva;

use crate::callgraph::CallGraph;
use crate::catalog::{vtable_slots, Catalog, EntryName};

/// Name book format version.
pub const NAME_BOOK_FORMAT: u32 = 3;

/// Hash an opened file incrementally, with the same encoding as [`file_sha256`].
///
/// # Errors
/// The reader failed or supplied more than `limit` bytes.
pub fn reader_sha256(mut reader: impl std::io::Read, limit: u64) -> std::io::Result<String> {
    let mut hash = Sha256::new();
    let mut remaining = limit;
    let mut buffer = [0_u8; 16384];
    loop {
        let n = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        remaining = remaining.checked_sub(n as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "file exceeds size limit")
        })?;
        hash.update(&buffer[..n]);
    }
    Ok(hex_digest(&hash.finalize()))
}

/// Lowercase SHA-256 of the exact file bytes, including any data after the PE sections.
#[must_use]
pub fn file_sha256(bytes: &[u8]) -> String {
    hex_digest(&Sha256::digest(bytes))
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a name rests on, from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// An AI model's proposal from static context (callers, strings, globals).
    AiProposed,
    /// Legacy model attribution based on activity. Never sufficient for binding.
    LiveTraced,
    /// Position in an RTTI vtable: the class is certain, the method's purpose is not.
    RttiSlot,
    /// The function's own logs or assertions say this name (see [`crate::self_names`]). Now
    /// and then it is that of a smaller function which the compiler built into this one.
    SelfNamed,
    /// The engine's own registry pairs this function with a hashed name.
    RegistryHash,
    /// The engine's own registry pairs this function with this name.
    RegistryName,
    /// The name matches a public archive of the same engine or middleware.
    ArchiveMatched,
    /// Changing its inputs or outputs in the game had the predicted effect.
    MutationVerified,
}

impl Evidence {
    /// An attribution without independent support cannot be bound, even
    /// when callers lower the evidence floor.
    #[must_use]
    pub const fn is_suggestion(self) -> bool {
        matches!(self, Self::AiProposed | Self::LiveTraced)
    }

    /// `true` for grades that come from watching the game run.
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::LiveTraced | Self::MutationVerified)
    }

    /// The grade's name as written in JSON, for example `registry_name`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::AiProposed => "ai_proposed",
            Self::RttiSlot => "rtti_slot",
            Self::SelfNamed => "self_named",
            Self::RegistryHash => "registry_hash",
            Self::RegistryName => "registry_name",
            Self::ArchiveMatched => "archive_matched",
            Self::LiveTraced => "live_traced",
            Self::MutationVerified => "mutation_verified",
        }
    }

    /// Parses [`Evidence::word`].
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        [
            Self::AiProposed,
            Self::RttiSlot,
            Self::SelfNamed,
            Self::RegistryHash,
            Self::RegistryName,
            Self::ArchiveMatched,
            Self::LiveTraced,
            Self::MutationVerified,
        ]
        .into_iter()
        .find(|e| e.word() == word)
    }
}

/// One function's name and why.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameRecord {
    /// The function.
    pub rva: Rva,
    /// The name, for example `game::Ped::vf3` or `SET_ENTITY_HEALTH`.
    pub name: String,
    /// What the name rests on.
    pub evidence: Evidence,
    /// 0.0 to 1.0, how sure the source is.
    pub confidence: f32,
    /// Short notes: which registry, which callers, which experiment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Parameter and return types, `fn(ptr, f32) -> bool` (see
    /// [`crate::bindings::FnSig`]), when known. Typed bindings use it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// What the function does, when the name itself is only a placeholder (see
    /// [`NameRecord::is_placeholder`]) and the meaning rests on weaker evidence than the
    /// placeholder: `hash_1A2B..` from a registry, or `Ped::vf7` from a vtable, with an
    /// AI's `Ped::TakeDamage`. The placeholder keeps its grade; the alias has its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<Alias>,
}

/// A meaning for a placeholder name, with its own evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alias {
    /// The meaningful name.
    pub name: String,
    /// What it rests on.
    pub evidence: Evidence,
    /// 0.0 to 1.0.
    pub confidence: f32,
    /// Short notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl NameRecord {
    /// `true` when the name says where the function is, not what it does: a registry
    /// hash (`hash_…`) or a bare vtable slot (`Class::vfN`).
    #[must_use]
    pub fn is_placeholder(&self) -> bool {
        is_placeholder_name(&self.name)
    }

    /// `true` when the function still needs a meaningful name: a placeholder with no
    /// alias.
    #[must_use]
    pub fn needs_meaning(&self) -> bool {
        self.is_placeholder() && self.alias.is_none()
    }

    /// The alias when there is one, else the name.
    #[must_use]
    pub fn display(&self) -> &str {
        self.alias.as_ref().map_or(&self.name, |a| &a.name)
    }
}

/// See [`NameRecord::is_placeholder`].
#[must_use]
pub fn is_placeholder_name(name: &str) -> bool {
    if let Some(h) = name.strip_prefix("hash_") {
        return !h.is_empty() && h.chars().all(|c| c.is_ascii_hexdigit());
    }
    name.rsplit_once("::vf")
        .is_some_and(|(_, n)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Every named function of one build.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameBook {
    /// [`NAME_BOOK_FORMAT`].
    pub format: u32,
    /// Lowercase SHA-256 of the original module. Absent only on legacy books.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exe_sha256: String,
    /// Names by function RVA.
    pub names: BTreeMap<u32, NameRecord>,
    /// What a model thinks that functions do, where it was not sure enough for a name. By
    /// function RVA. Nothing takes these for names.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub descriptions: BTreeMap<u32, Description>,
}

/// What a function may do, in the words of a model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Description {
    /// The words.
    pub text: String,
    /// Model-supplied confidence, 0.0 to 1.0.
    pub confidence: f32,
}

impl NameBook {
    /// Inspects a book without associating its names with a module. This is the
    /// read-only path for format 1. Use [`Self::check`] before applying names.
    ///
    /// # Errors
    /// Rejects unknown versions, inconsistent records and malformed digests.
    pub fn inspect(bytes: &[u8]) -> Result<Self, String> {
        let book: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid name book: {e}"))?;
        if book.format == 2 {
            book.check_digest(&book.exe_sha256)?;
        } else if book.format != 1 || !book.exe_sha256.is_empty() {
            book.check(&book.exe_sha256)?;
        } else {
            book.check_keys()?;
        }
        Ok(book)
    }

    /// Reads names for an exact EXE build. Legacy books require explicit migration.
    ///
    /// # Errors
    /// The JSON is malformed or the book fails [validation](Self::check).
    pub fn open(bytes: &[u8], exe_sha256: &str) -> Result<Self, String> {
        let mut book: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid name book: {e}"))?;
        book.check(exe_sha256)?;
        book.format = NAME_BOOK_FORMAT;
        Ok(book)
    }

    fn check_keys(&self) -> Result<(), String> {
        if self.names.iter().any(|(&key, record)| key != record.rva.0) {
            return Err("name book key does not match the record RVA".into());
        }
        Ok(())
    }

    /// Checks the book against the SHA-256 of the EXE being used.
    ///
    /// # Errors
    /// Rejects legacy, invalid and wrong-build books before their names can be applied.
    pub fn check(&self, exe_sha256: &str) -> Result<(), String> {
        if self.format == 1 {
            return Err(
                "unbound name book: use inspect-names or migrate-names with the original EXE"
                    .into(),
            );
        }
        if self.format == 2 {
            // Older MCP versions could set types on any record, including a
            // registry name. Preserve the source until explicitly migrated.
            if self.names.values().any(|r| r.signature.is_some()) {
                return Err("format-2 signatures have unknown provenance. Use migrate-names to create an untyped copy".into());
            }
        } else if self.format != NAME_BOOK_FORMAT {
            return Err(format!("unsupported name book format {}", self.format));
        }
        self.check_digest(exe_sha256)
    }

    fn check_digest(&self, exe_sha256: &str) -> Result<(), String> {
        if !sledgehammer_scan::is_valid_sha256(&self.exe_sha256) {
            return Err("name book has an invalid EXE SHA-256".into());
        }
        if !self.exe_sha256.eq_ignore_ascii_case(exe_sha256) {
            return Err("name book belongs to another EXE build".into());
        }
        self.check_keys()
    }

    /// Create an untyped copy, verifying format 2 against its original EXE.
    /// The caller must identify the original build for unbound format 1.
    ///
    /// # Errors
    /// Rejects rebinding, invalid images and names outside executable sections.
    pub fn migrate(mut self, original: &[u8]) -> Result<Self, String> {
        if self.format == 2 {
            self.check_digest(&file_sha256(original))?;
        } else if self.format != 1 || !self.exe_sha256.is_empty() {
            return Err(
                "only unbound format-1 or build-matched format-2 books can be migrated".into(),
            );
        }
        self.check_keys()?;
        let image =
            sledgehammer_scan::PeImage::from_file_bytes(original).map_err(|e| e.to_string())?;
        if self.names.keys().any(|&rva| !image.is_code(u64::from(rva))) {
            return Err("name book contains an RVA outside the original EXE's code".into());
        }
        self.format = NAME_BOOK_FORMAT;
        for record in self.names.values_mut() {
            record.signature = None;
        }
        self.exe_sha256 = file_sha256(original);
        Ok(self)
    }

    /// Publishes a complete, checked book next to its destination. Pass the digest
    /// of the last file read or saved, or `None` to require a new file. Returns the
    /// digest of the new file.
    ///
    /// # Errors
    /// The book belongs to another build, the destination changed or I/O failed.
    pub fn save(
        &self,
        path: &std::path::Path,
        exe_sha256: &str,
        previous: Option<&str>,
    ) -> Result<String, String> {
        self.check(exe_sha256)?;
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
            tmp.write_all(&bytes)?;
            tmp.as_file().sync_all()?;
            match previous {
                Some(digest) => {
                    let previous_bytes = std::fs::read(path)?;
                    if file_sha256(&previous_bytes) != digest {
                        return Err(std::io::Error::other(
                            "name book changed on disk, reopen it first",
                        ));
                    }
                    Self::open(&previous_bytes, exe_sha256).map_err(std::io::Error::other)?;
                    tmp.persist(path)?;
                }
                None => {
                    tmp.persist_noclobber(path)?;
                }
            }
            Ok(())
        };
        write().map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(file_sha256(&bytes))
    }
}

/// What [`NameBook::offer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Offer {
    /// The function had no name; it has this one now.
    Added,
    /// The new name has better evidence (or equal evidence and more confidence).
    Replaced,
    /// The existing name has better evidence and stays.
    Kept,
    /// The existing name is a placeholder with better evidence: it stays, and the new
    /// name became (or replaced) its alias.
    Aliased,
}

impl NameBook {
    /// Offers a name. It is taken only if the function has none, or the new one has a
    /// better [`Evidence`] grade, or the same grade with higher confidence.
    pub fn offer(&mut self, record: NameRecord) -> Offer {
        match self.names.get(&record.rva.0) {
            None => {
                self.names.insert(record.rva.0, record);
                Offer::Added
            }
            Some(old) if (record.evidence, record.confidence) > (old.evidence, old.confidence) => {
                let mut record = record;
                if record.signature.is_none() && !old.evidence.is_suggestion() {
                    record.signature.clone_from(&old.signature);
                }
                // A placeholder replacing a placeholder keeps the meaning found so far.
                if record.alias.is_none() && record.is_placeholder() {
                    record.alias.clone_from(&old.alias);
                }
                self.names.insert(record.rva.0, record);
                Offer::Replaced
            }
            Some(old) if old.is_placeholder() && !record.is_placeholder() => {
                let better = old.alias.as_ref().is_none_or(|a| {
                    (record.evidence, record.confidence) > (a.evidence, a.confidence)
                });
                if !better {
                    return Offer::Kept;
                }
                let alias = Alias {
                    name: record.name,
                    evidence: record.evidence,
                    confidence: record.confidence,
                    notes: record.notes,
                };
                if let Some(old) = self.names.get_mut(&record.rva.0) {
                    old.alias = Some(alias);
                }
                Offer::Aliased
            }
            Some(_) => Offer::Kept,
        }
    }

    /// Records the parameter and return types of a named function. `false` if `rva`
    /// has no name.
    pub fn set_signature(&mut self, rva: Rva, signature: Option<String>) -> bool {
        match self.names.get_mut(&rva.0) {
            Some(r) => {
                r.signature = signature;
                true
            }
            None => false,
        }
    }

    /// The name of `rva`, if any.
    #[must_use]
    pub fn get(&self, rva: Rva) -> Option<&NameRecord> {
        self.names.get(&rva.0)
    }

    /// Count of names per evidence grade.
    #[must_use]
    pub fn counts(&self) -> BTreeMap<Evidence, usize> {
        let mut out = BTreeMap::new();
        for r in self.names.values() {
            *out.entry(r.evidence).or_default() += 1;
        }
        out
    }
}

/// Names everything the catalog states outright. Conflicting registry keys
/// and vtable slots are withheld rather than choosing a target by input order.
///
/// * Registry entries: a string name is [`Evidence::RegistryName`]; a hashed one is
///   named `hash_<16 hex digits>` with [`Evidence::RegistryHash`] until something
///   recovers the text.
/// * RTTI: slot `i` of a class's primary vtable is `Class::vf<i>`. When classes share
///   a slot target, the class with the fewest bases (the one that defined it) names it.
///   A target shared by unrelated slots (a stub such as `_purecall`) is left unnamed.
///
/// # Errors
/// The catalog's module digest is not a SHA-256 in hex.
pub fn rule_names(catalog: &Catalog, exe_sha256: &str) -> Result<NameBook, String> {
    let mut book = NameBook {
        format: NAME_BOOK_FORMAT,
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        names: BTreeMap::new(),
        descriptions: BTreeMap::new(),
    };
    book.check(exe_sha256)?;
    for (index, registry) in catalog.registries.iter().enumerate() {
        for entry in registry.unambiguous_entries() {
            let (name, evidence, confidence) = match &entry.name {
                EntryName::Text(t) => (t.clone(), Evidence::RegistryName, 0.95),
                EntryName::Hash(h) => (format!("hash_{h:016X}"), Evidence::RegistryHash, 0.9),
            };
            book.offer(NameRecord {
                rva: entry.target,
                name,
                evidence,
                confidence,
                notes: vec![format!("registry #{index}")],
                signature: None,
                alias: None,
            });
        }
    }

    // Keep the derivation visible even for a unique hash candidate.
    for d in crate::dehash::dehash(catalog) {
        let Some(registry) = catalog.registries.get(d.registry) else {
            continue;
        };
        for e in registry
            .entries
            .iter()
            .filter(|e| e.name == EntryName::Hash(d.hash))
        {
            book.offer(NameRecord {
                rva: e.target,
                name: d.name.clone(),
                evidence: Evidence::RegistryName,
                confidence: if d.algorithm.is_32() { 0.8 } else { 0.85 },
                notes: vec![format!(
                    "registry #{}, hash {:#x} = {:?}(name), candidate from {}",
                    d.registry,
                    d.hash,
                    d.algorithm,
                    if d.generated {
                        "generated vocabulary"
                    } else {
                        "observed text or identifier tokens"
                    }
                )],
                signature: None,
                alias: None,
            });
        }
    }

    // target -> (bases, class, slot), and the slot indices each target appears at.
    let mut owner: HashMap<u32, (usize, &str, usize)> = HashMap::new();
    let mut slots_of: HashMap<u32, HashSet<usize>> = HashMap::new();
    for class in &catalog.classes {
        let Some(slots) = vtable_slots(class).remove(&0) else {
            continue;
        };
        for (slot, target) in slots.into_iter().enumerate() {
            let Some(target) = target else { continue };
            slots_of.entry(target.0).or_default().insert(slot);
            let cand = (class.bases.len(), class.name.as_str(), slot);
            owner
                .entry(target.0)
                .and_modify(|o| {
                    if (cand.0, cand.1) < (o.0, o.1) {
                        *o = cand;
                    }
                })
                .or_insert(cand);
        }
    }
    for (target, (_, class, slot)) in owner {
        if slots_of.get(&target).is_some_and(|s| s.len() > 1) {
            continue;
        }
        book.offer(NameRecord {
            rva: Rva(target),
            name: format!("{class}::vf{slot}"),
            evidence: Evidence::RttiSlot,
            confidence: 0.8,
            notes: Vec::new(),
            signature: None,
            alias: None,
        });
    }
    Ok(book)
}

/// Override families: `(root class, slot)` -> the functions at that slot of the root's
/// primary vtable and of every class derived from it. The root is the farthest base
/// whose primary vtable already has the slot, i.e. the class that introduced the
/// virtual method. Single inheritance through primary vtables only.
#[must_use]
pub fn override_families(catalog: &Catalog) -> HashMap<(String, usize), BTreeSet<u32>> {
    let slots_of: HashMap<&str, usize> = catalog
        .classes
        .iter()
        .filter_map(|c| {
            vtable_slots(c)
                .remove(&0)
                .map(|v| (c.decorated.as_str(), v.len()))
        })
        .collect();
    let mut out: HashMap<(String, usize), BTreeSet<u32>> = HashMap::new();
    for class in &catalog.classes {
        let Some(slots) = vtable_slots(class).remove(&0) else {
            continue;
        };
        for (slot, target) in slots.into_iter().enumerate() {
            let Some(target) = target else { continue };
            // Bases are nearest first: the last one that has the slot introduced it.
            let root = class
                .bases
                .iter()
                .filter(|b| b.as_str() != class.decorated)
                .rfind(|b| slots_of.get(b.as_str()).is_some_and(|n| *n > slot))
                .map_or(class.decorated.as_str(), String::as_str);
            out.entry((root.to_owned(), slot))
                .or_default()
                .insert(target.0);
        }
    }
    out
}

/// A neighbouring function and its name, if it has one.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Neighbour {
    /// The function.
    pub rva: Rva,
    /// Its name and grade, when named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Its evidence grade, when named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
    /// What it does, when its name is a placeholder with an alias.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

/// Everything known about one function: what the naming stage (and an AI model)
/// reasons from.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FunctionContext {
    /// The function.
    pub rva: Rva,
    /// Its current name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<NameRecord>,
    /// Strings it loads.
    pub strings: Vec<String>,
    /// Names registries give it.
    pub registry_names: Vec<String>,
    /// `Class::slot` for every vtable slot that points at it.
    pub vtable_slots: Vec<String>,
    /// Functions that call it.
    pub callers: Vec<Neighbour>,
    /// Functions it calls.
    pub callees: Vec<Neighbour>,
    /// Overrides of the same virtual method in related classes (and the method it
    /// overrides): one name usually fits them all, with the class changed.
    pub overrides: Vec<Neighbour>,
    /// Data addresses it touches, with the other functions that touch each one.
    pub globals: Vec<GlobalUse>,
}

/// A global and who else uses it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct GlobalUse {
    /// The data address.
    pub rva: Rva,
    /// Other named functions that touch it (at most a few).
    pub named_users: Vec<Neighbour>,
    /// How many functions touch it in all.
    pub users: usize,
    /// `true` when this function writes it (rather than only reading it or taking its
    /// address).
    pub writes: bool,
    /// How many functions write it in all.
    pub writers: usize,
}

/// Lookups the context builder needs, built once per catalog.
#[derive(Debug, Default)]
pub struct ContextIndex {
    strings: HashMap<u32, Vec<String>>,
    registry: HashMap<u32, Vec<String>>,
    slots: HashMap<u32, Vec<String>>,
    /// Function -> the other functions in the same override family: the same vtable
    /// slot of classes that share the base class that introduced the slot.
    overrides: HashMap<u32, BTreeSet<u32>>,
}

/// Most neighbours listed per direction, so contexts stay small for hub functions.
pub const MAX_NEIGHBOURS: usize = 40;

impl ContextIndex {
    /// Indexes `catalog` by function.
    #[must_use]
    pub fn new(catalog: &Catalog) -> Self {
        let mut idx = Self::default();
        for s in &catalog.strings {
            for u in &s.uses {
                if let Some(f) = u.function {
                    let v = idx.strings.entry(f.0).or_default();
                    if !v.contains(&s.text) {
                        v.push(s.text.clone());
                    }
                }
            }
        }
        for r in &catalog.registries {
            for e in r.unambiguous_entries() {
                let name = match &e.name {
                    EntryName::Text(t) => t.clone(),
                    EntryName::Hash(h) => format!("hash_{h:016X}"),
                };
                idx.registry.entry(e.target.0).or_default().push(name);
            }
        }
        for c in &catalog.classes {
            for (offset, slots) in vtable_slots(c) {
                for (slot, t) in slots.into_iter().enumerate() {
                    let Some(t) = t else { continue };
                    let label = if offset == 0 {
                        format!("{}::vf{slot}", c.name)
                    } else {
                        format!("{}@{offset:#x}::vf{slot}", c.name)
                    };
                    idx.slots.entry(t.0).or_default().push(label);
                }
            }
        }
        for members in override_families(catalog).into_values() {
            if members.len() < 2 || members.len() > 4 * MAX_NEIGHBOURS {
                continue;
            }
            for &m in &members {
                let others = idx.overrides.entry(m).or_default();
                others.extend(members.iter().filter(|o| **o != m));
            }
        }
        idx
    }

    /// The class whose primary vtable holds `rva` (the first one, when several do).
    #[must_use]
    pub fn primary_class(&self, rva: Rva) -> Option<String> {
        self.slots.get(&rva.0)?.iter().find_map(|label| {
            let (class, _) = label.rsplit_once("::vf")?;
            (!class.contains('@')).then(|| class.to_owned())
        })
    }

    /// The other functions in `rva`'s override families (see [`override_families`]).
    #[must_use]
    pub fn overrides(&self, rva: Rva) -> Vec<Rva> {
        self.overrides
            .get(&rva.0)
            .map(|s| s.iter().copied().map(Rva).collect())
            .unwrap_or_default()
    }

    /// Builds the context of `rva`.
    #[must_use]
    pub fn context(&self, rva: Rva, graph: &CallGraph, book: &NameBook) -> FunctionContext {
        let neighbour = |r: Rva| {
            let n = book.get(r);
            Neighbour {
                rva: r,
                name: n.map(|n| n.name.clone()),
                evidence: n.map(|n| n.evidence),
                alias: n.and_then(|n| n.alias.as_ref().map(|a| a.name.clone())),
            }
        };
        let list = |rvas: Vec<Rva>| -> Vec<Neighbour> {
            let mut v: Vec<Neighbour> = rvas.into_iter().map(neighbour).collect();
            // Named neighbours first: they carry the information.
            v.sort_by_key(|n| (n.name.is_none(), n.rva));
            v.truncate(MAX_NEIGHBOURS);
            v
        };
        let globals = graph
            .globals(rva)
            .into_iter()
            .take(MAX_NEIGHBOURS)
            .map(|g| {
                let users = graph.users(g);
                let mut named: Vec<Neighbour> = users
                    .iter()
                    .filter(|u| **u != rva)
                    .filter_map(|u| book.get(*u).map(|_| neighbour(*u)))
                    .collect();
                named.truncate(8);
                GlobalUse {
                    rva: g,
                    named_users: named,
                    writes: graph.writes(rva, g),
                    writers: users.iter().filter(|u| graph.writes(**u, g)).count(),
                    users: users.len(),
                }
            })
            .collect();
        FunctionContext {
            rva,
            name: book.get(rva).cloned(),
            strings: self.strings.get(&rva.0).cloned().unwrap_or_default(),
            registry_names: self.registry.get(&rva.0).cloned().unwrap_or_default(),
            vtable_slots: self.slots.get(&rva.0).cloned().unwrap_or_default(),
            callers: list(graph.callers(rva)),
            callees: list(graph.callees(rva)),
            overrides: list(self.overrides(rva)),
            globals,
        }
    }

    /// How much an unnamed function's context says: named neighbours, strings and
    /// shared globals. Higher is easier to name.
    #[must_use]
    pub fn richness(&self, rva: Rva, graph: &CallGraph, book: &NameBook) -> usize {
        let named = |v: Vec<Rva>| v.into_iter().filter(|r| book.get(*r).is_some()).count();
        // An override whose method has a real name (not just Class::vfN) nearly names
        // this one.
        let meaningful = self
            .overrides(rva)
            .into_iter()
            .filter(|r| book.get(*r).is_some_and(|n| !n.needs_meaning()))
            .count();
        3 * self.strings.get(&rva.0).map_or(0, Vec::len)
            + 2 * named(graph.callers(rva))
            + named(graph.callees(rva))
            + self.slots.get(&rva.0).map_or(0, |_| 1)
            + 4 * meaningful
    }
}

/// Functions in the call graph that still need a meaningful name (none, or a placeholder
/// without an alias), richest context first.
#[must_use]
pub fn unnamed_by_richness(
    index: &ContextIndex,
    graph: &CallGraph,
    book: &NameBook,
) -> Vec<(Rva, usize)> {
    let mut v: Vec<(Rva, usize)> = graph
        .functions()
        .into_iter()
        .filter(|f| book.get(*f).is_none_or(NameRecord::needs_meaning))
        .map(|f| (f, index.richness(f, graph, book)))
        .filter(|(_, score)| *score > 0)
        .collect();
    v.sort_by_key(|(f, s)| (std::cmp::Reverse(*s), *f));
    v
}

#[cfg(test)]
mod tests {
    use super::{file_sha256, reader_sha256};

    #[test]
    fn reader_sha256_enforces_the_inclusive_limit() {
        assert_eq!(reader_sha256(&[][..], 0).unwrap(), file_sha256(&[]));
        let bytes = vec![0x5a; 40_001];
        let limit = bytes.len() as u64;
        assert_eq!(
            reader_sha256(&bytes[..], limit).unwrap(),
            file_sha256(&bytes)
        );
        assert_eq!(
            reader_sha256(&bytes[..], limit - 1).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
    }
}
