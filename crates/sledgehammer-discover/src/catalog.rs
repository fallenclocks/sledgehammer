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
//!     `lea` or a 64-bit hash `mov`) and a function (`lea` of code) loaded just before
//!     the call.
//!
//! Everything is found by reading bytes; nothing runs game code. The full catalog holds
//! the game's strings and class names, so it stays on the developer's machine.
//! [`Catalog::counts`] is a summary of numbers only, safe to share.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rtti::{enumerate_classes, RttiClass};
use sledgehammer_scan::rva::Rva;

use crate::discover::data_strings;

/// Catalog format version.
pub const CATALOG_FORMAT: u32 = 1;

/// Fewest entries for a run of name/function pairs to count as a registry.
pub const MIN_REGISTRY_ENTRIES: usize = 8;

/// Entry sizes tried for pointer tables, in bytes.
const TABLE_STRIDES: [usize; 5] = [16, 24, 32, 40, 48];

/// How far before a `call` the name and function loads may sit, in bytes.
const CALL_WINDOW: usize = 48;

/// Vtable slots read per class.
const MAX_SLOTS: u32 = 512;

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
    /// Every instruction that loads its address.
    pub uses: Vec<StringUse>,
}

/// How a registry entry names its function.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum EntryName {
    /// A string in the image.
    Text(String),
    /// A 64-bit immediate, typically a hash of a name the image does not contain.
    Hash(u64),
}

/// One name/function pair of a registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntry {
    /// The name.
    pub name: EntryName,
    /// The function it names.
    pub target: Rva,
}

/// Where a registry was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Entries in image order.
    pub entries: Vec<RegistryEntry>,
}

impl Registry {
    /// `true` when the entries name functions by hash rather than by string.
    #[must_use]
    pub fn hashed(&self) -> bool {
        self.entries
            .iter()
            .any(|e| matches!(e.name, EntryName::Hash(_)))
    }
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
    /// Virtual methods across primary vtables.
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
                .filter_map(|c| c.primary().map(|v| v.slots.len()))
                .sum(),
            referenced_strings: self.strings.len(),
            functions_with_strings: functions_with_strings.len(),
            registries: self.registries.len(),
            hashed_registries: self.registries.iter().filter(|r| r.hashed()).count(),
            registry_entries: self.registries.iter().map(|r| r.entries.len()).sum(),
            functions_named_by_registries: named.len(),
        }
    }
}

/// Harvests everything from `image`.
#[must_use]
pub fn harvest(image: &PeImage<'_>) -> Catalog {
    let strings = data_strings(image);
    let by_rva: HashMap<u32, &str> = strings.iter().map(|(r, t)| (r.0, t.as_str())).collect();

    let mut uses: BTreeMap<u32, Vec<StringUse>> = BTreeMap::new();
    let mut calls = Vec::new();
    scan_code(image, &by_rva, &mut uses, &mut calls);

    let catalog_strings = uses
        .into_iter()
        .filter_map(|(rva, u)| {
            by_rva.get(&rva).map(|t| CatalogString {
                rva: Rva(rva),
                text: (*t).to_owned(),
                uses: u,
            })
        })
        .collect();

    let mut registries = pointer_tables(image, &by_rva);
    registries.extend(call_site_registries(calls, &by_rva));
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
    }
}

/// What a recent instruction loaded, for call-site registries.
#[derive(Debug, Clone, Copy)]
enum Load {
    Text(u32),
    Hash(u64),
    Code(u32),
}

/// A `call rel32` with the loads seen in the window before it.
#[derive(Debug)]
struct Call {
    callee: u32,
    loads: Vec<Load>,
}

/// One pass over the code: string uses (`lea` of a string) and calls with the name and
/// function loads in the window before each.
fn scan_code(
    image: &PeImage<'_>,
    strings: &HashMap<u32, &str>,
    uses: &mut BTreeMap<u32, Vec<StringUse>>,
    calls: &mut Vec<Call>,
) {
    for (section, bytes) in image.code_sections() {
        let base = i64::from(section.virtual_address);
        // (offset just past the instruction, what it loaded)
        let mut recent: Vec<(usize, Load)> = Vec::new();
        let mut i = 0usize;
        while i + 5 <= bytes.len() {
            // lea r64, [rip+disp32]
            if i + 7 <= bytes.len()
                && matches!(bytes[i], 0x48 | 0x4C)
                && bytes[i + 1] == 0x8D
                && bytes[i + 2] & 0xC7 == 0x05
            {
                let disp =
                    i32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);
                let insn = base + i as i64;
                if let Ok(t) = u32::try_from(insn + 7 + i64::from(disp)) {
                    if strings.contains_key(&t) {
                        uses.entry(t).or_default().push(StringUse {
                            insn: Rva(insn as u32),
                            function: image.function_start(insn as u32),
                        });
                        recent.push((i + 7, Load::Text(t)));
                    } else if image.is_code(u64::from(t)) {
                        recent.push((i + 7, Load::Code(t)));
                    }
                }
                i += 7;
                continue;
            }
            // mov r64, imm64 (REX.W B8+r)
            if i + 10 <= bytes.len()
                && matches!(bytes[i], 0x48 | 0x49)
                && (0xB8..=0xBF).contains(&bytes[i + 1])
            {
                let mut imm = [0u8; 8];
                imm.copy_from_slice(&bytes[i + 2..i + 10]);
                let value = u64::from_le_bytes(imm);
                // Hashes use the whole width; small values are counters and sizes.
                if value > u64::from(u32::MAX) {
                    recent.push((i + 10, Load::Hash(value)));
                }
                i += 10;
                continue;
            }
            // call rel32
            if bytes[i] == 0xE8 {
                let disp =
                    i32::from_le_bytes([bytes[i + 1], bytes[i + 2], bytes[i + 3], bytes[i + 4]]);
                let insn = base + i as i64;
                if let Ok(t) = u32::try_from(insn + 5 + i64::from(disp)) {
                    if image.is_code(u64::from(t)) {
                        recent.retain(|(end, _)| *end + CALL_WINDOW > i);
                        if !recent.is_empty() {
                            calls.push(Call {
                                callee: t,
                                loads: recent.iter().map(|(_, l)| *l).collect(),
                            });
                        }
                    }
                }
                recent.clear();
                i += 5;
                continue;
            }
            i += 1;
        }
    }
}

/// Groups calls by callee and keeps callees called with a name and a function at least
/// [`MIN_REGISTRY_ENTRIES`] times with distinct names.
fn call_site_registries(calls: Vec<Call>, strings: &HashMap<u32, &str>) -> Vec<Registry> {
    let mut by_callee: BTreeMap<u32, Vec<RegistryEntry>> = BTreeMap::new();
    for call in calls {
        let name = call.loads.iter().rev().find_map(|l| match l {
            Load::Text(t) => strings.get(t).map(|s| EntryName::Text((*s).to_owned())),
            Load::Hash(h) => Some(EntryName::Hash(*h)),
            Load::Code(_) => None,
        });
        let target = call.loads.iter().rev().find_map(|l| match l {
            Load::Code(c) => Some(*c),
            _ => None,
        });
        if let (Some(name), Some(target)) = (name, target) {
            by_callee
                .entry(call.callee)
                .or_default()
                .push(RegistryEntry {
                    name,
                    target: Rva(target),
                });
        }
    }
    by_callee
        .into_iter()
        .filter(|(_, entries)| {
            let names: HashSet<&EntryName> = entries.iter().map(|e| &e.name).collect();
            names.len() >= MIN_REGISTRY_ENTRIES
        })
        .map(|(function, entries)| Registry {
            shape: RegistryShape::CallSites {
                function: Rva(function),
            },
            entries,
        })
        .collect()
}

/// What an aligned pointer-sized slot in data points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot {
    Text(u32),
    Code(u32),
    Other,
}

/// Finds runs of fixed-size entries pairing a string pointer with a code pointer.
fn pointer_tables(image: &PeImage<'_>, strings: &HashMap<u32, &str>) -> Vec<Registry> {
    let base = image.image_base();
    let mut out = Vec::new();
    for (section, bytes) in image.data_sections() {
        let slots: Vec<Slot> = bytes
            .chunks_exact(8)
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
                                (Slot::Text(_), Slot::Code(_)) if !covered[e] => n += 1,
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
