//! The harvester: everything a game image reveals about itself, in one catalog.
//!
//! [`harvest`] reads an image once and collects what the later stages (naming, AI
//! handoff, verification, bindings) work from:
//!
//! * **Classes**: every MSVC RTTI class with its vtables and bases.
//! * **Referenced strings**: every data-section string that code uses, with the
//!   instructions and functions that use it.
//! * **Registries**: places where the engine pairs names with functions. Engines
//!   register script natives, console commands, reflected methods and event handlers
//!   this way, and a registry names many functions at once. Two shapes are found:
//!   * a **pointer table** in data: entries of a fixed size holding a pointer to a
//!     string and a pointer to code, repeated;
//!   * **call sites**: one function called many times, each time with a name (a string
//!     `lea`, or a 64-bit or hash-like 32-bit immediate `mov`) and a function (`lea` of
//!     code) loaded just before the call.
//!
//! Strings are read as UTF-8/ASCII and as UTF-16LE (`wchar_t`).
//!
//! Everything is found by reading bytes; nothing runs game code. The full catalog holds
//! the game's strings and class names, so it stays on the developer's machine.
//! [`Catalog::counts`] is a summary of numbers only, safe to share.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rtti::{enumerate_classes, RttiClass};
use sledgehammer_scan::rva::Rva;

mod sites;
mod tables;
pub use sites::{RegistrationSite, TransferKind, Uncertainty};

use crate::discover::data_strings;

/// Catalog format version.
pub const CATALOG_FORMAT: u32 = 1;

/// Fewest entries for a run of name/function pairs to count as a registry.
pub const MIN_REGISTRY_ENTRIES: usize = 8;

/// Entry sizes tried for pointer tables, in bytes.
const TABLE_STRIDES: [usize; 5] = [16, 24, 32, 40, 48];

/// Vtable slots read per class.
pub const MAX_SLOTS: u32 = 512;

/// Size and layout of the image.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSummary {
    /// Sections in the image.
    pub sections: usize,
    /// Executable sections.
    pub code_sections: usize,
    /// Functions with unwind data (exception directory entries).
    pub runtime_functions: usize,
    /// `SizeOfImage`.
    pub size_of_image: u32,
}

/// One instruction that uses a string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringUse {
    /// The `lea` instruction.
    pub insn: Rva,
    /// The function it is in, when the exception directory knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<Rva>,
}

/// A data-section string that code references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogString {
    /// RVA of the first character.
    pub rva: Rva,
    /// The text.
    pub text: String,
    /// `true` for a UTF-16LE (`wchar_t`) string, common for paths and keys in Windows
    /// engines.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wide: bool,
    /// Every instruction that loads its address.
    pub uses: Vec<StringUse>,
}

/// How an instruction reaches a statically imported IAT slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImportUseKind {
    /// Direct `call qword ptr [rip + iat]`.
    DirectCall,
    /// Direct tail `jmp qword ptr [rip + iat]`.
    TailJump,
    /// Direct `call`/`jmp` to a `jmp qword ptr [rip + iat]` import thunk.
    ThunkCall,
    /// RIP-relative load of the IAT slot pointer (for example `mov rax, [rip + iat]`).
    AddressLoad,
}

/// One instruction that calls or loads a statically imported API symbol.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ImportUse {
    /// The calling, jumping, or loading instruction RVA.
    pub insn: Rva,
    /// The enclosing primary function start, when the exception directory knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<Rva>,
    /// How the import slot was reached.
    pub kind: ImportUseKind,
}

/// A statically imported API symbol referenced by code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogImport {
    /// RVA of the IAT pointer slot (`FirstThunk + index * 8`).
    pub iat_rva: Rva,
    /// Imported DLL filename as recorded in the PE import directory.
    pub dll: String,
    /// Imported symbol name (or `"#<ordinal>"` for ordinal imports).
    pub symbol: String,
    /// Every instruction referencing this import (direct, tail jump, thunk call, or load).
    pub uses: Vec<ImportUse>,
}

/// How a registry entry names its function.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum EntryName {
    /// A string in the image.
    Text(String),
    /// An immediate (64-bit, or a hash-like 32-bit one), typically a hash of a name the
    /// image does not contain.
    Hash(u64),
}

/// One name/function pair of a registry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RegistryEntry {
    /// The name.
    pub name: EntryName,
    /// The function it names.
    pub target: Rva,
}

/// Where a registry was found.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "shape")]
pub enum RegistryShape {
    /// A table in a data section.
    PointerTable {
        /// RVA of the first entry.
        start: Rva,
        /// Entry size in bytes.
        stride: u32,
        /// Offset of the name pointer inside an entry.
        name_offset: u32,
        /// Offset of the function pointer inside an entry.
        target_offset: u32,
    },
    /// Repeated calls to one registration function.
    CallSites {
        /// The function being called.
        function: Rva,
    },
}

/// A place where the engine pairs names with functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registry {
    /// Where and how.
    #[serde(flatten)]
    pub shape: RegistryShape,
    /// Entries in image order for individual captures. Merged entries are sorted
    /// by typed name and target. The original order survives in each source catalog.
    pub entries: Vec<RegistryEntry>,
}

impl Registry {
    /// Keys with more than one target in this registry. Repeated identical rows
    /// agree, and a text key and a numeric hash are distinct.
    #[must_use]
    pub fn conflicts(&self) -> BTreeSet<&EntryName> {
        let mut first = HashMap::new();
        let mut conflicts = BTreeSet::new();
        for entry in &self.entries {
            let target = first.entry(&entry.name).or_insert(entry.target);
            if *target != entry.target {
                conflicts.insert(&entry.name);
            }
        }
        conflicts
    }

    /// Rows whose key resolves to a single target in this registry.
    pub fn unambiguous_entries(&self) -> impl Iterator<Item = &RegistryEntry> {
        let conflicts = self.conflicts();
        self.entries
            .iter()
            .filter(move |e| !conflicts.contains(&e.name))
    }

    /// `true` when the entries name functions by hash rather than by string.
    #[must_use]
    pub fn hashed(&self) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e.name, EntryName::Hash(_)))
    }
}

/// Slot targets by subobject offset. An absent suffix means no observation. A
/// `None` slot means conflicting targets, all retained in `class.vtables`. A
/// conflict at one position leaves later positions at their original indices.
#[must_use]
pub fn vtable_slots(class: &RttiClass) -> BTreeMap<u32, Vec<Option<Rva>>> {
    let mut by_offset = BTreeMap::<u32, Vec<Option<Rva>>>::new();
    for table in &class.vtables {
        let slots = by_offset.entry(table.offset).or_default();
        for (i, &target) in table.slots.iter().enumerate() {
            if let Some(prev) = slots.get_mut(i) {
                if *prev != Some(target) {
                    *prev = None;
                }
            } else {
                slots.push(Some(target));
            }
        }
    }
    by_offset
}

/// Everything harvested from one image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    /// [`CATALOG_FORMAT`].
    pub format: u32,
    /// Size and layout.
    pub image: ImageSummary,
    /// RTTI classes.
    pub classes: Vec<RttiClass>,
    /// Strings that code references, in RVA order.
    pub strings: Vec<CatalogString>,
    /// Name/function registries, largest first.
    pub registries: Vec<Registry>,
    /// Per-transfer evidence. Absent in catalogs made before site tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_sites: Option<Vec<RegistrationSite>>,
    /// Statically imported API symbols that code calls or loads, in IAT RVA order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imports: Vec<CatalogImport>,
}

/// Numbers only: how much a game gives the tools to work with. Safe to share.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogCounts {
    /// Size and layout.
    pub image: ImageSummary,
    /// RTTI classes.
    pub classes: usize,
    /// RTTI classes with at least one vtable.
    pub classes_with_vtables: usize,
    /// Unambiguous virtual methods across primary vtables.
    pub virtual_methods: usize,
    /// Strings that code references.
    pub referenced_strings: usize,
    /// Distinct functions that reference at least one string.
    pub functions_with_strings: usize,
    /// Registries found.
    pub registries: usize,
    /// Of which name functions by hash.
    pub hashed_registries: usize,
    /// Entries across all registries.
    pub registry_entries: usize,
    /// Distinct functions named by some registry.
    pub functions_named_by_registries: usize,
    /// Imported API symbols referenced by code.
    #[serde(default)]
    pub referenced_imports: usize,
    /// Distinct functions that call or load at least one imported API.
    #[serde(default)]
    pub functions_with_imports: usize,
}

impl Catalog {
    /// A numbers-only summary.
    #[must_use]
    pub fn counts(&self) -> CatalogCounts {
        let functions_with_strings: HashSet<u32> = self
            .strings
            .iter()
            .flat_map(|s| s.uses.iter().filter_map(|u| u.function.map(|f| f.0)))
            .collect();
        let named: HashSet<u32> = self
            .registries
            .iter()
            .flat_map(|r| r.entries.iter().map(|e| e.target.0))
            .collect();
        let functions_with_imports: HashSet<u32> = self
            .imports
            .iter()
            .flat_map(|imp| imp.uses.iter().filter_map(|u| u.function.map(|f| f.0)))
            .collect();
        CatalogCounts {
            image: self.image.clone(),
            classes: self.classes.len(),
            classes_with_vtables: self
                .classes
                .iter()
                .filter(|c| !c.vtables.is_empty())
                .count(),
            virtual_methods: self
                .classes
                .iter()
                .filter_map(|c| vtable_slots(c).remove(&0))
                .map(|slots| slots.iter().flatten().count())
                .sum(),
            referenced_strings: self.strings.len(),
            functions_with_strings: functions_with_strings.len(),
            registries: self.registries.len(),
            hashed_registries: self.registries.iter().filter(|r| r.hashed()).count(),
            registry_entries: self.registries.iter().map(|r| r.entries.len()).sum(),
            functions_named_by_registries: named.len(),
            referenced_imports: self.imports.len(),
            functions_with_imports: functions_with_imports.len(),
        }
    }
}

/// Harvests everything from `image`.
#[must_use]
pub fn harvest(image: &PeImage<'_>) -> Catalog {
    let narrow = data_strings(image);
    let wide = wide_strings(image);
    let mut by_rva: HashMap<u32, &str> = narrow.iter().map(|(r, t)| (r.0, t.as_str())).collect();
    let wide_rvas: HashSet<u32> = wide.iter().map(|(r, _)| r.0).collect();
    for (r, t) in &wide {
        by_rva.entry(r.0).or_insert(t.as_str());
    }

    let import_slots = image.imports().map(|t| t.slots).unwrap_or_default();
    let iat_by_rva: HashMap<u32, usize> = import_slots
        .iter()
        .enumerate()
        .map(|(i, s)| (s.iat_rva, i))
        .collect();

    let mut uses: BTreeMap<u32, Vec<StringUse>> = BTreeMap::new();
    let mut import_uses: BTreeMap<usize, Vec<ImportUse>> = BTreeMap::new();
    let mut consumers = BTreeSet::new();
    let mut bases = BTreeSet::new();
    let (calls, sites) = sites::scan(
        image,
        &by_rva,
        &iat_by_rva,
        &mut uses,
        &mut import_uses,
        &mut consumers,
        &mut bases,
    );

    let catalog_strings = uses
        .into_iter()
        .filter_map(|(rva, u)| {
            by_rva.get(&rva).map(|t| CatalogString {
                rva: Rva(rva),
                text: (*t).to_owned(),
                wide: wide_rvas.contains(&rva),
                uses: u,
            })
        })
        .collect();

    let catalog_imports = import_uses
        .into_iter()
        .filter_map(|(slot_idx, mut u)| {
            let slot = import_slots.get(slot_idx)?;
            u.sort();
            u.dedup();
            Some(CatalogImport {
                iat_rva: Rva(slot.iat_rva),
                dll: slot.dll.clone(),
                symbol: slot.symbol.clone(),
                uses: u,
            })
        })
        .collect();

    let mut registries = tables::confirmed_tables(image, &by_rva, &consumers, &bases);
    registries.extend(pointer_tables(image, &by_rva, &registries));
    registries.extend(calls);
    merge_initializer_registries(
        &mut registries,
        crate::initializers::discover_registries(image, MIN_REGISTRY_ENTRIES),
    );
    add_listed_functions(&mut registries, crate::type_list::read_tables(image));
    registries.sort_by_key(|r| std::cmp::Reverse(r.entries.len()));

    Catalog {
        format: CATALOG_FORMAT,
        image: ImageSummary {
            sections: image.sections().len(),
            code_sections: image.code_sections().count(),
            runtime_functions: image.runtime_function_count(),
            size_of_image: image.size_of_image(),
        },
        classes: enumerate_classes(image, MAX_SLOTS),
        strings: catalog_strings,
        registries,
        registration_sites: Some(sites),
        imports: catalog_imports,
    }
}

/// Adds the functions that lists of a program name and that no registry names yet. These
/// tables can have longer rows than the ones found here. A short one counts only when
/// something in data points to it, such as the record of the type that it belongs to.
fn add_listed_functions(registries: &mut Vec<Registry>, lists: crate::type_list::ProgramTypes) {
    let known: HashSet<Rva> = registries
        .iter()
        .flat_map(|r| r.entries.iter().map(|e| e.target))
        .collect();
    let mut functions = lists.functions.into_iter();
    for table in lists.function_tables {
        let rows = functions.by_ref().take(table.rows);
        let new = rows.filter(|f| !known.contains(&Rva(f.code)));
        let entries: Vec<RegistryEntry> = new
            .map(|f| RegistryEntry {
                name: EntryName::Text(f.name),
                target: Rva(f.code),
            })
            .collect();
        if entries.len() >= MIN_REGISTRY_ENTRIES || table.pointed && !entries.is_empty() {
            registries.push(Registry {
                shape: RegistryShape::PointerTable {
                    start: Rva(table.start),
                    stride: table.step,
                    name_offset: table.name,
                    target_offset: table.target,
                },
                entries,
            });
        }
    }
}

fn merge_initializer_registries(existing: &mut Vec<Registry>, discovered: Vec<Registry>) {
    for incoming in discovered {
        if let Some(target_reg) = existing.iter_mut().find(|r| r.shape == incoming.shape) {
            let mut seen: BTreeSet<(EntryName, Rva)> = target_reg
                .entries
                .iter()
                .map(|e| (e.name.clone(), e.target))
                .collect();
            for entry in incoming.entries {
                if seen.insert((entry.name.clone(), entry.target)) {
                    target_reg.entries.push(entry);
                }
            }
        } else {
            existing.push(incoming);
        }
    }
}

/// `true` when a 32-bit immediate looks like a hash (RAGE's joaat, CRC32, FNV-1a 32,
/// Murmur3): large, with roughly half its bits set. Sizes, counts, flags and masks fail.
fn plausible_hash32(v: u32) -> bool {
    v >= 0x0100_0000 && (8..=24).contains(&v.count_ones()) && v != u32::MAX
}

/// UTF-16LE strings in data sections: 2-aligned runs of printable ASCII-range code
/// units between NUL code units (or starting right after a preceding NUL byte),
/// [`crate::discover::MIN_STRING_LEN`] to [`crate::discover::MAX_STRING_LEN`] characters.
#[must_use]
pub fn wide_strings(image: &PeImage<'_>) -> Vec<(Rva, String)> {
    use crate::discover::{MAX_STRING_LEN, MIN_STRING_LEN};
    let mut out = Vec::new();
    for (section, bytes) in image.data_sections() {
        let mut start = Some(0usize);
        let mut text = String::new();
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if unit == 0 {
                if let Some(st) = start {
                    if (MIN_STRING_LEN..=MAX_STRING_LEN).contains(&text.len()) {
                        out.push((Rva(section.virtual_address + st as u32), text.clone()));
                    }
                }
                start = Some(i + 2);
                text.clear();
            } else if let Some(c) = u8::try_from(unit)
                .ok()
                .filter(|b| b.is_ascii_graphic() || *b == b' ')
            {
                if start.is_none() && (i == 0 || bytes[i - 1] == 0) {
                    start = Some(i);
                }
                if start.is_some() {
                    text.push(char::from(c));
                }
            } else {
                start = None;
                text.clear();
            }
            i += 2;
        }
    }
    out
}

/// What an aligned pointer-sized slot in data points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Text(u32),
    Code(u32),
    Other,
}

/// Finds runs of fixed-size entries pairing a string pointer with a code pointer.
fn pointer_tables(
    image: &PeImage<'_>,
    strings: &HashMap<u32, &str>,
    confirmed: &[Registry],
) -> Vec<Registry> {
    let base = image.image_base();
    let mut out = Vec::new();
    for (section, bytes) in image.data_sections() {
        let slots: Vec<Slot> = bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| {
                let mut v = [0u8; 8];
                v.copy_from_slice(c);
                let ptr = u64::from_le_bytes(v);
                match ptr.checked_sub(base).and_then(|r| u32::try_from(r).ok()) {
                    Some(r) if strings.contains_key(&r) => Slot::Text(r),
                    Some(r) if image.is_code(u64::from(r)) => Slot::Code(r),
                    _ => Slot::Other,
                }
            })
            .collect();
        let mut covered = vec![false; slots.len()];
        // Do not rediscover a larger table that bridges two confirmed scopes.
        for table in confirmed {
            if let RegistryShape::PointerTable { start, stride, .. } = table.shape {
                if let Some(off) = start.0.checked_sub(section.virtual_address) {
                    let first = off as usize / 8;
                    let end = (off as usize + stride as usize * table.entries.len()).div_ceil(8);
                    if let Some(range) = covered.get_mut(first..end) {
                        range.fill(true);
                    }
                }
            }
        }
        for stride_bytes in TABLE_STRIDES {
            let stride = stride_bytes / 8;
            for name_off in 0..stride {
                for target_off in 0..stride {
                    if name_off == target_off {
                        continue;
                    }
                    let mut i = 0usize;
                    while i + stride <= slots.len() {
                        let mut n = 0usize;
                        while i + (n + 1) * stride <= slots.len() {
                            let e = i + n * stride;
                            match (slots[e + name_off], slots[e + target_off]) {
                                (Slot::Text(_), Slot::Code(_))
                                    if !covered[e..e + stride].contains(&true) =>
                                {
                                    n += 1
                                }
                                _ => break,
                            }
                        }
                        if n >= MIN_REGISTRY_ENTRIES {
                            let mut entries = Vec::with_capacity(n);
                            for k in 0..n {
                                let e = i + k * stride;
                                for c in &mut covered[e..e + stride] {
                                    *c = true;
                                }
                                if let (Slot::Text(s), Slot::Code(t)) =
                                    (slots[e + name_off], slots[e + target_off])
                                {
                                    entries.push(RegistryEntry {
                                        name: EntryName::Text(strings[&s].to_owned()),
                                        target: Rva(t),
                                    });
                                }
                            }
                            out.push(Registry {
                                shape: RegistryShape::PointerTable {
                                    start: Rva(section.virtual_address + (i * 8) as u32),
                                    stride: stride_bytes as u32,
                                    name_offset: (name_off * 8) as u32,
                                    target_offset: (target_off * 8) as u32,
                                },
                                entries,
                            });
                            i += n * stride;
                        } else {
                            i += 1;
                        }
                    }
                }
            }
        }
    }
    out
}
