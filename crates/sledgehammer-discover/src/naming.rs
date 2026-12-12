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

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::rva::Rva;

use crate::callgraph::CallGraph;
use crate::catalog::{Catalog, EntryName};

/// Name book format version.
pub const NAME_BOOK_FORMAT: u32 = 1;

/// What a name rests on, from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// An AI model's proposal from static context (callers, strings, globals).
    AiProposed,
    /// Position in an RTTI vtable: the class is certain, the method's purpose is not.
    RttiSlot,
    /// The engine's own registry pairs this function with a hashed name.
    RegistryHash,
    /// The engine's own registry pairs this function with this name.
    RegistryName,
    /// The name matches a public archive of the same engine or middleware.
    ArchiveMatched,
    /// Seen running in the game when, and only when, the named action happened.
    LiveTraced,
    /// Changing its inputs or outputs in the game had the predicted effect.
    MutationVerified,
}

impl Evidence {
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
}

/// Every named function of one build.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameBook {
    /// [`NAME_BOOK_FORMAT`].
    pub format: u32,
    /// Names by function RVA.
    pub names: BTreeMap<u32, NameRecord>,
}

impl Default for NameBook {
    fn default() -> Self {
        Self {
            format: NAME_BOOK_FORMAT,
            names: BTreeMap::new(),
        }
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
                if record.signature.is_none() {
                    record.signature.clone_from(&old.signature);
                }
                self.names.insert(record.rva.0, record);
                Offer::Replaced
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

/// Names everything the catalog states outright.
///
/// * Registry entries: a string name is [`Evidence::RegistryName`]; a hashed one is
///   named `hash_<16 hex digits>` with [`Evidence::RegistryHash`] until something
///   recovers the text.
/// * RTTI: slot `i` of a class's primary vtable is `Class::vf<i>`. When classes share
///   a slot target, the class with the fewest bases (the one that defined it) names it.
///   A target shared by unrelated slots (a stub such as `_purecall`) is left unnamed.
#[must_use]
pub fn rule_names(catalog: &Catalog) -> NameBook {
    let mut book = NameBook::default();
    for (index, registry) in catalog.registries.iter().enumerate() {
        for entry in &registry.entries {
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
            });
        }
    }

    // target -> (bases, class, slot), and the slot indices each target appears at.
    let mut owner: HashMap<u32, (usize, &str, usize)> = HashMap::new();
    let mut slots_of: HashMap<u32, HashSet<usize>> = HashMap::new();
    for class in &catalog.classes {
        let Some(vt) = class.primary() else { continue };
        for (slot, target) in vt.slots.iter().enumerate() {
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
        });
    }
    book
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
            for e in &r.entries {
                let name = match &e.name {
                    EntryName::Text(t) => t.clone(),
                    EntryName::Hash(h) => format!("hash_{h:016X}"),
                };
                idx.registry.entry(e.target.0).or_default().push(name);
            }
        }
        for c in &catalog.classes {
            for vt in &c.vtables {
                for (slot, t) in vt.slots.iter().enumerate() {
                    let label = if vt.offset == 0 {
                        format!("{}::vf{slot}", c.name)
                    } else {
                        format!("{}@{:#x}::vf{slot}", c.name, vt.offset)
                    };
                    idx.slots.entry(t.0).or_default().push(label);
                }
            }
        }
        idx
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
            globals,
        }
    }

    /// How much an unnamed function's context says: named neighbours, strings and
    /// shared globals. Higher is easier to name.
    #[must_use]
    pub fn richness(&self, rva: Rva, graph: &CallGraph, book: &NameBook) -> usize {
        let named = |v: Vec<Rva>| v.into_iter().filter(|r| book.get(*r).is_some()).count();
        3 * self.strings.get(&rva.0).map_or(0, Vec::len)
            + 2 * named(graph.callers(rva))
            + named(graph.callees(rva))
            + self.slots.get(&rva.0).map_or(0, |_| 1)
    }
}

/// Unnamed functions in the call graph, richest context first.
#[must_use]
pub fn unnamed_by_richness(
    index: &ContextIndex,
    graph: &CallGraph,
    book: &NameBook,
) -> Vec<(Rva, usize)> {
    let mut v: Vec<(Rva, usize)> = graph
        .functions()
        .into_iter()
        .filter(|f| book.get(*f).is_none())
        .map(|f| (f, index.richness(f, graph, book)))
        .filter(|(_, score)| *score > 0)
        .collect();
    v.sort_by_key(|(f, s)| (std::cmp::Reverse(*s), *f));
    v
}
