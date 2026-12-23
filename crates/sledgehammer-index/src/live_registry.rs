//! Registries as the game built them (N12 source 1): descriptor objects read from the
//! running process.
//!
//! After start-up an engine's registries of script functions, console commands and
//! reflected fields exist in memory as objects. Each holds a name, and a function
//! pointer or a field offset, behind a vtable of the game module. This module finds
//! those objects in a memory snapshot, groups them by vtable (RTTI, when the build has
//! it, names each group's class) and works out, for each group, which field always
//! points to text and which always holds a code pointer or a small integer. That gives
//! name and function, or name and offset, for the whole group at once, however the
//! entries were registered, and also on builds whose code is protected on disk.
//!
//! Every rule is unanimous: a field is a name only when it points to text in every
//! object of the group, and a group whose fields leave more than one reading is
//! reported as rejected, with the reason, not guessed. What a group yields is graded
//! `registry_name`: the engine's own registry, not a model's guess.
//!
//! Platform-neutral: memory is read through [`GuardedMemory`], which the live link
//! implements in the game process and tests implement over a buffer.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use crate::reflection_live::{readable_parts, GuardedMemory};

/// Section flag: the section is writable once mapped.
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
/// Largest value read as a field offset (the field-offset limit of anchors).
pub const MAX_OFFSET_VALUE: u64 = sledgehammer_scan::MAX_FIELD_OFFSET as u64;
/// Bytes read from memory at a time while looking for objects.
const CHUNK: usize = 1 << 20;

/// What the analysis knows about the game module.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleMap {
    /// Load address.
    pub base: u64,
    /// Size of the mapped image.
    pub size: u64,
    /// Executable sections, `[start, end)` RVAs.
    pub code: Vec<(u32, u32)>,
    /// Read-only data sections (where vtables live), `[start, end)` RVAs.
    pub readonly: Vec<(u32, u32)>,
    /// Class name by vtable RVA, from RTTI.
    pub classes: BTreeMap<u32, String>,
}

impl ModuleMap {
    /// Builds the map from the module as mapped at `base`. With `rtti`, the classes of
    /// the module's RTTI name the groups.
    #[must_use]
    pub fn from_image(base: u64, image: &PeImage<'_>, rtti: bool) -> Self {
        let mut map = Self {
            base,
            ..Self::default()
        };
        for section in image.sections() {
            let start = section.virtual_address;
            let end = start.saturating_add(section.virtual_size.max(section.raw_size));
            map.size = map.size.max(u64::from(end));
            if section.is_executable() {
                map.code.push((start, end));
            } else if section.characteristics & IMAGE_SCN_MEM_WRITE == 0 {
                map.readonly.push((start, end));
            }
        }
        if rtti {
            for class in sledgehammer_scan::enumerate_classes(image, 2) {
                for vtable in &class.vtables {
                    map.classes.insert(vtable.rva.0, class.name.clone());
                }
            }
        }
        map
    }

    /// RVA of `va` when it lies inside the module.
    #[must_use]
    pub fn rva(&self, va: u64) -> Option<u32> {
        let offset = va.checked_sub(self.base)?;
        (offset < self.size).then(|| u32::try_from(offset).ok())?
    }

    fn within(ranges: &[(u32, u32)], rva: u32) -> bool {
        ranges
            .iter()
            .any(|(start, end)| (*start..*end).contains(&rva))
    }

    /// `true` when `va` points into an executable section.
    #[must_use]
    pub fn is_code(&self, va: u64) -> bool {
        self.rva(va)
            .is_some_and(|rva| Self::within(&self.code, rva))
    }

    /// `true` when `va` points into a read-only data section.
    #[must_use]
    pub fn is_readonly(&self, va: u64) -> bool {
        self.rva(va)
            .is_some_and(|rva| Self::within(&self.readonly, rva))
    }
}

/// Limits of one registry scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryOptions {
    /// Words read from each object, the vtable included.
    pub words: usize,
    /// Fewest objects that make a group worth reading.
    pub min_objects: usize,
    /// Most objects collected before the scan stops.
    pub max_objects: usize,
    /// Longest name read, in bytes.
    pub max_text: usize,
}

impl Default for RegistryOptions {
    fn default() -> Self {
        Self {
            words: 8,
            min_objects: 4,
            max_objects: 2_000_000,
            max_text: 128,
        }
    }
}

/// What a group's value field holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// A pointer to a function of the module; values are RVAs.
    Function,
    /// A small integer, read as a field offset.
    Offset,
}

/// One name and value read from a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEntry {
    /// The name, as the engine stores it.
    pub name: String,
    /// RVA of the function, or the offset.
    pub value: u64,
    /// Address of one object that holds the pair.
    pub object: u64,
}

/// A group of descriptor objects that share a vtable, read as name and value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DescriptorGroup {
    /// RVA of the shared vtable.
    pub vtable: u32,
    /// The class, when RTTI names the vtable.
    pub class: Option<String>,
    /// Objects found with this vtable.
    pub objects: usize,
    /// Byte offset of the name pointer in each object.
    pub name_field: usize,
    /// Byte offset of the value in each object.
    pub value_field: usize,
    /// What the value is.
    pub value_kind: ValueKind,
    /// Evidence grade of every entry: `registry_name`.
    pub grade: String,
    /// Distinct pairs, by name.
    pub entries: Vec<RegistryEntry>,
}

/// A group that was found but not read, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedGroup {
    /// RVA of the shared vtable.
    pub vtable: u32,
    /// The class, when RTTI names the vtable.
    pub class: Option<String>,
    /// Objects found with this vtable.
    pub objects: usize,
    /// Why no name/value reading was accepted.
    pub reason: String,
}

/// The result of [`read_registries`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryScan {
    /// Objects whose first word is a vtable of the module.
    pub objects: usize,
    /// Distinct vtables among them.
    pub vtables: usize,
    /// `true` when the scan stopped at [`RegistryOptions::max_objects`].
    pub truncated: bool,
    /// Groups read as name and value.
    pub groups: Vec<DescriptorGroup>,
    /// Groups with enough objects that could not be read unambiguously.
    pub rejected: Vec<RejectedGroup>,
}

/// Schema identifier for build-bound live registry scans saved from a running game.
pub const LIVE_REGISTRIES_SCHEMA: &str = "sledgehammer.live-registries/1";

/// A build-bound live registry scan report written privately on the developer's machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveRegistriesReport {
    /// Always [`LIVE_REGISTRIES_SCHEMA`].
    pub schema: String,
    /// Lowercase SHA-256 of the running executable.
    pub build: String,
    /// Scan results grouped by vtable.
    pub scan: RegistryScan,
}

impl LiveRegistriesReport {
    /// Validates the report schema and checks that it belongs to `exe_sha256`.
    ///
    /// # Errors
    /// Returns an error if the schema is unknown or `build` is invalid or mismatches `exe_sha256`.
    pub fn validate_for(&self, exe_sha256: &str) -> Result<(), String> {
        if self.schema != LIVE_REGISTRIES_SCHEMA {
            return Err(format!(
                "unsupported live registries schema '{}' (expected '{LIVE_REGISTRIES_SCHEMA}')",
                self.schema
            ));
        }
        let build = self.build.to_ascii_lowercase();
        if !sledgehammer_scan::is_valid_sha256(&build) {
            return Err(format!("invalid live registries build '{}'", self.build));
        }
        if !build.eq_ignore_ascii_case(exe_sha256) {
            return Err(format!(
                "live registries report belongs to build {build}, expected {exe_sha256}"
            ));
        }
        Ok(())
    }
}

fn word_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// Decides whether a pointer into read-only data is a vtable: RTTI says so, or its
/// first two slots point into code. Remembers each answer.
struct VtableTest<'a> {
    map: &'a ModuleMap,
    memory: &'a dyn GuardedMemory,
    known: HashMap<u32, bool>,
}

impl VtableTest<'_> {
    fn is_vtable(&mut self, va: u64) -> Option<u32> {
        if va & 7 != 0 || !self.map.is_readonly(va) {
            return None;
        }
        let rva = self.map.rva(va)?;
        if let Some(known) = self.known.get(&rva) {
            return known.then_some(rva);
        }
        let verdict = self.map.classes.contains_key(&rva) || {
            let mut slots = [0u8; 16];
            let va = usize::try_from(va).ok()?;
            self.memory.read(va, &mut slots).is_ok()
                && word_at(&slots, 0).is_some_and(|w| self.map.is_code(w))
                && word_at(&slots, 8).is_some_and(|w| self.map.is_code(w))
        };
        self.known.insert(rva, verdict);
        verdict.then_some(rva)
    }
}

/// Finds every 8-byte-aligned word in `regions` that points to a vtable of the module:
/// the objects, grouped by vtable RVA. The second value is `true` when the scan stopped
/// at `options.max_objects`.
pub fn find_objects(
    memory: &dyn GuardedMemory,
    regions: &[(u64, usize)],
    map: &ModuleMap,
    options: &RegistryOptions,
) -> (BTreeMap<u32, Vec<u64>>, bool) {
    let mut test = VtableTest {
        map,
        memory,
        known: HashMap::new(),
    };
    let mut found: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    let mut count = 0usize;
    let mut buf = vec![0u8; CHUNK];
    for &(base, len) in regions {
        let start = (base + 7) & !7;
        let end = base.saturating_add(len as u64);
        let mut at = start;
        while at + 8 <= end {
            let take = usize::try_from((end - at).min(CHUNK as u64)).unwrap_or(CHUNK) & !7;
            let parts = readable_parts(at, &mut buf[..take], |at, out| {
                usize::try_from(at).is_ok_and(|va| memory.read(va, out).is_ok())
            });
            for part in parts {
                let from = at + part.start as u64;
                for (i, word) in buf[part].as_chunks::<8>().0.iter().enumerate() {
                    let value = u64::from_le_bytes(*word);
                    if let Some(vtable) = test.is_vtable(value) {
                        found.entry(vtable).or_default().push(from + 8 * i as u64);
                        count += 1;
                        if count >= options.max_objects {
                            return (found, true);
                        }
                    }
                }
            }
            at += take as u64;
        }
    }
    (found, false)
}

/// Reads a NUL-terminated name of printable ASCII, 1 to `max` bytes.
fn read_text(memory: &dyn GuardedMemory, va: u64, max: usize) -> Option<String> {
    let va = usize::try_from(va).ok()?;
    let mut text = Vec::new();
    let mut piece = [0u8; 16];
    while text.len() <= max {
        // Read byte by byte where a 16-byte read would cross into an unreadable page.
        let at = va.checked_add(text.len())?;
        let got = if memory.read(at, &mut piece).is_ok() {
            &piece[..]
        } else {
            memory.read(at, &mut piece[..1]).ok()?;
            &piece[..1]
        };
        for &byte in got {
            if byte == 0 {
                return (!text.is_empty()).then(|| String::from_utf8(text).ok())?;
            }
            if !(0x20..0x7F).contains(&byte) || text.len() == max {
                return None;
            }
            text.push(byte);
        }
    }
    None
}

/// What one field holds across every object of a group.
#[derive(Default)]
struct FieldView {
    texts: Option<Vec<String>>,
    all_code: bool,
    all_small: bool,
    distinct: usize,
}

fn identifier_like(name: &str) -> bool {
    !name.contains(' ')
}

/// Reads every group of at least `options.min_objects` objects as name and value.
#[must_use]
pub fn read_groups(
    memory: &dyn GuardedMemory,
    map: &ModuleMap,
    objects: &BTreeMap<u32, Vec<u64>>,
    options: &RegistryOptions,
) -> (Vec<DescriptorGroup>, Vec<RejectedGroup>) {
    let mut groups = Vec::new();
    let mut rejected = Vec::new();
    for (&vtable, addresses) in objects {
        if addresses.len() < options.min_objects {
            continue;
        }
        let class = map.classes.get(&vtable).cloned();
        let reject = |reason: &str| RejectedGroup {
            vtable,
            class: class.clone(),
            objects: addresses.len(),
            reason: reason.to_owned(),
        };
        match read_group(memory, map, addresses, options) {
            Ok((name_field, value_field, value_kind, entries)) => groups.push(DescriptorGroup {
                vtable,
                class: class.clone(),
                objects: addresses.len(),
                name_field,
                value_field,
                value_kind,
                grade: "registry_name".to_owned(),
                entries,
            }),
            Err(reason) => rejected.push(reject(reason)),
        }
    }
    (groups, rejected)
}

type GroupReading = (usize, usize, ValueKind, Vec<RegistryEntry>);

fn read_group(
    memory: &dyn GuardedMemory,
    map: &ModuleMap,
    addresses: &[u64],
    options: &RegistryOptions,
) -> Result<GroupReading, &'static str> {
    // Objects of one class never overlap, so none is longer than the smallest gap
    // between two of them. Words past that belong to the heap or a neighbour (often
    // another object of the group, whose varied fields would leave a second reading).
    let mut sorted = addresses.to_vec();
    sorted.sort_unstable();
    let shortest_gap = sorted
        .windows(2)
        .map(|w| w[1] - w[0])
        .filter(|gap| *gap > 0)
        .min()
        .map_or(usize::MAX, |gap| {
            usize::try_from(gap / 8).unwrap_or(usize::MAX)
        });
    let words = options.words.min(shortest_gap).max(2);
    let mut rows: Vec<(u64, Vec<u8>)> = Vec::with_capacity(addresses.len());
    let mut bytes = vec![0u8; words * 8];
    for &object in addresses {
        let Ok(va) = usize::try_from(object) else {
            continue;
        };
        if memory.read(va, &mut bytes).is_ok() {
            rows.push((object, bytes.clone()));
        }
    }
    if rows.len() < options.min_objects {
        return Err("too few objects could be read");
    }

    let mut views: Vec<FieldView> = Vec::with_capacity(words);
    for field in 1..words {
        let values: Vec<u64> = rows
            .iter()
            .filter_map(|(_, row)| word_at(row, field * 8))
            .collect();
        let distinct = values.iter().collect::<BTreeSet<_>>().len();
        let texts: Option<Vec<String>> = values
            .iter()
            .map(|v| read_text(memory, *v, options.max_text))
            .collect();
        views.push(FieldView {
            texts,
            all_code: values.iter().all(|v| map.is_code(*v)),
            all_small: values.iter().all(|v| *v <= MAX_OFFSET_VALUE),
            distinct,
        });
    }

    // The name: text in every object, and different texts in different objects
    // (a shared pointer is a category or a type name, not the entry's name).
    let text_fields: Vec<usize> = (0..views.len())
        .filter(|i| {
            views[*i]
                .texts
                .as_ref()
                .is_some_and(|t| t.iter().collect::<BTreeSet<_>>().len() > 1)
        })
        .collect();
    let named: Vec<usize> = text_fields
        .iter()
        .copied()
        .filter(|i| {
            views[*i]
                .texts
                .as_ref()
                .is_some_and(|t| t.iter().all(|s| identifier_like(s)))
        })
        .collect();
    let name_index = match (text_fields.len(), named.as_slice()) {
        (0, _) => return Err("no field points to text in every object"),
        (1, _) => text_fields[0],
        (_, [only]) => *only,
        _ => return Err("more than one field could be the name"),
    };

    // The value: a code pointer that differs between objects, else a small integer
    // that does. A field that holds the same value everywhere says nothing.
    let varied = |i: &usize| views[*i].distinct > 1 && *i != name_index;
    let code: Vec<usize> = (0..views.len())
        .filter(varied)
        .filter(|i| views[*i].all_code)
        .collect();
    let (value_index, kind) = match code.as_slice() {
        [only] => (*only, ValueKind::Function),
        [_, _, ..] => return Err("more than one field could be the function"),
        [] => {
            let small: Vec<usize> = (0..views.len())
                .filter(varied)
                .filter(|i| views[*i].all_small)
                .collect();
            match small.as_slice() {
                [only] => (*only, ValueKind::Offset),
                [] => return Err("no field holds a function or an offset in every object"),
                _ => return Err("more than one field could be the offset"),
            }
        }
    };

    let names = views[name_index].texts.clone().unwrap_or_default();
    let mut pairs: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for ((object, row), name) in rows.iter().zip(names) {
        let raw = word_at(row, (value_index + 1) * 8).unwrap_or_default();
        let value = match kind {
            ValueKind::Function => u64::from(map.rva(raw).unwrap_or_default()),
            ValueKind::Offset => raw,
        };
        match pairs.get(&name) {
            Some((seen, _)) if *seen != value => {
                return Err("one name is paired with different values");
            }
            Some(_) => {}
            None => {
                pairs.insert(name, (value, *object));
            }
        }
    }
    let entries = pairs
        .into_iter()
        .map(|(name, (value, object))| RegistryEntry {
            name,
            value,
            object,
        })
        .collect();
    Ok(((name_index + 1) * 8, (value_index + 1) * 8, kind, entries))
}

/// Finds the descriptor objects in `regions` and reads every group: the whole of
/// source 1.
#[must_use]
pub fn read_registries(
    memory: &dyn GuardedMemory,
    regions: &[(u64, usize)],
    map: &ModuleMap,
    options: &RegistryOptions,
) -> RegistryScan {
    let (objects, truncated) = find_objects(memory, regions, map, options);
    let (groups, rejected) = read_groups(memory, map, &objects, options);
    RegistryScan {
        objects: objects.values().map(Vec::len).sum(),
        vtables: objects.len(),
        truncated,
        groups,
        rejected,
    }
}
