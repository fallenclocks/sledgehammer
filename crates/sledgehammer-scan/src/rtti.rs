// Ported from fable-ext: crates/fablex-addrlib/src/rtti.rs @ f52db8f
// Also from fable-ext: crates/fablex-bridge-api/src/explorer.rs (undecorate_type_name).
//! Enumerates every MSVC x64 RTTI class in an image: names, vtables, slot counts and base
//! classes. This is how the explorer browses types in an engine nobody documented.
//!
//! Layout (MSVC x64, all `rva32` relative to the image base):
//!
//! ```text
//! CompleteObjectLocator { signature: u32 = 1, offset: u32, cd_offset: u32,
//!                         type_descriptor: rva32, class_hierarchy: rva32, self: rva32 }
//! TypeDescriptor        { vftable: u64, spare: u64, name: "\.?AVName@@\0" }
//! ClassHierarchy        { signature: u32, attributes: u32, num_bases: u32, bases: rva32 }
//! BaseClassDescriptor   { type_descriptor: rva32, ... }
//! vtable[-1]            = absolute pointer to the CompleteObjectLocator
//! ```
//!
//! A locator is recognised by `signature == 1` and its `self` field pointing at itself,
//! which almost never happens by chance. Only the image is read; nothing is written.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::pe::PeImage;
use crate::rva::Rva;

/// Most base classes read from one class hierarchy.
const MAX_BASES: u32 = 64;
/// Longest decorated type name accepted.
const MAX_NAME: usize = 1024;

/// One vtable of a class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttiVtable {
    /// RVA of slot 0.
    pub rva: Rva,
    /// Offset of the subobject this vtable belongs to (`0` for the primary vtable).
    pub offset: u32,
    /// Slot targets, until the first slot that is not code (at most `max_slots`).
    pub slots: Vec<Rva>,
}

/// One class found through RTTI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RttiClass {
    /// Decorated name, for example `.?AVPlayer@ns@@`.
    pub decorated: String,
    /// Readable name, for example `ns::Player`.
    pub name: String,
    /// RVA of the type descriptor.
    pub type_descriptor: Rva,
    /// Vtables, primary (offset 0) first.
    pub vtables: Vec<RttiVtable>,
    /// Decorated names of the base classes, in RTTI order (nearest first).
    pub bases: Vec<String>,
}

impl RttiClass {
    /// The primary vtable (subobject offset 0), if the class has one.
    #[must_use]
    pub fn primary(&self) -> Option<&RttiVtable> {
        self.vtables.iter().find(|v| v.offset == 0)
    }
}

#[derive(Debug, Clone, Copy)]
struct Locator {
    rva: u32,
    offset: u32,
    type_descriptor: u32,
    hierarchy: u32,
}

fn u32_at(image: &PeImage<'_>, rva: u32) -> Option<u32> {
    let b = image.read(Rva(rva), 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn type_name(image: &PeImage<'_>, type_descriptor: u32) -> Option<String> {
    let start = type_descriptor.checked_add(16)?;
    let section = image.section_for(u64::from(start))?;
    let avail = (u64::from(section.virtual_address)
        + u64::from(section.virtual_size.max(section.raw_size)))
    .saturating_sub(u64::from(start));
    let len = usize::try_from(avail).ok()?.min(MAX_NAME);
    let bytes = image.read(Rva(start), len).or_else(|| {
        // File layouts can back fewer bytes than the mapped size: shrink until readable.
        (4..len).rev().find_map(|l| image.read(Rva(start), l))
    })?;
    let end = bytes.iter().position(|&b| b == 0)?;
    let name = std::str::from_utf8(&bytes[..end]).ok()?;
    (name.starts_with(".?A") && name.len() > 4).then(|| name.to_owned())
}

fn find_locators(image: &PeImage<'_>) -> Vec<Locator> {
    let mut out = Vec::new();
    for (section, bytes) in image.data_sections() {
        let mut i = 0usize;
        while i + 24 <= bytes.len() {
            let word = |o: usize| {
                u32::from_le_bytes([
                    bytes[i + o],
                    bytes[i + o + 1],
                    bytes[i + o + 2],
                    bytes[i + o + 3],
                ])
            };
            let here = section.virtual_address + i as u32;
            if word(0) == 1 && word(20) == here {
                out.push(Locator {
                    rva: here,
                    offset: word(4),
                    type_descriptor: word(12),
                    hierarchy: word(16),
                });
            }
            i += 4;
        }
    }
    out
}

fn bases(image: &PeImage<'_>, hierarchy: u32) -> Vec<String> {
    if hierarchy == 0 {
        return Vec::new();
    }
    let (Some(count), Some(array)) = (u32_at(image, hierarchy + 8), u32_at(image, hierarchy + 12))
    else {
        return Vec::new();
    };
    // Entry 0 is the class itself.
    (1..count.min(MAX_BASES))
        .filter_map(|i| {
            let bcd = u32_at(image, array.checked_add(i * 4)?)?;
            type_name(image, u32_at(image, bcd)?)
        })
        .collect()
}

/// Lists every RTTI class with a vtable, sorted by readable name. `max_slots` caps the
/// slots read per vtable.
#[must_use]
pub fn enumerate_classes(image: &PeImage<'_>, max_slots: u32) -> Vec<RttiClass> {
    let locators = find_locators(image);
    let base = image.image_base();
    let by_va: HashMap<u64, usize> = locators
        .iter()
        .enumerate()
        .map(|(i, l)| (base.wrapping_add(u64::from(l.rva)), i))
        .collect();

    // vtable[-1] points at a locator.
    let mut vtable_of: HashMap<usize, u32> = HashMap::new();
    for (section, bytes) in image.data_sections() {
        let mut i = 0usize;
        while i + 16 <= bytes.len() {
            let mut q = [0u8; 8];
            q.copy_from_slice(&bytes[i..i + 8]);
            if let Some(&idx) = by_va.get(&u64::from_le_bytes(q)) {
                vtable_of
                    .entry(idx)
                    .or_insert(section.virtual_address + i as u32 + 8);
            }
            i += 8;
        }
    }

    let mut classes: BTreeMap<String, RttiClass> = BTreeMap::new();
    for (idx, loc) in locators.iter().enumerate() {
        let Some(vtable) = vtable_of.get(&idx).copied() else {
            continue;
        };
        let Some(decorated) = type_name(image, loc.type_descriptor) else {
            continue;
        };
        let mut slots = Vec::new();
        for s in 0..max_slots {
            let Some(ptr) = image.read_u64(Rva(vtable + s * 8)) else {
                break;
            };
            if by_va.contains_key(&ptr) {
                break; // the next vtable's locator pointer
            }
            let target = ptr.wrapping_sub(base);
            if target > u64::from(u32::MAX) || !image.is_code(target) {
                break;
            }
            slots.push(Rva(target as u32));
        }
        let entry = classes
            .entry(decorated.clone())
            .or_insert_with(|| RttiClass {
                name: undecorate_type_name(&decorated),
                decorated,
                type_descriptor: Rva(loc.type_descriptor),
                vtables: Vec::new(),
                bases: Vec::new(),
            });
        if entry.bases.is_empty() {
            entry.bases = bases(image, loc.hierarchy);
        }
        if !entry.vtables.iter().any(|v| v.offset == loc.offset) {
            entry.vtables.push(RttiVtable {
                rva: Rva(vtable),
                offset: loc.offset,
                slots,
            });
        }
    }
    let mut out: Vec<RttiClass> = classes.into_values().collect();
    for c in &mut out {
        c.vtables.sort_by_key(|v| v.offset);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then(a.decorated.cmp(&b.decorated)));
    out
}

/// Turns a decorated MSVC RTTI name into a readable one: `.?AVPlayer@ns@@` becomes
/// `ns::Player`. Template and other complex names are returned with only the prefix and
/// suffix removed.
#[must_use]
pub fn undecorate_type_name(decorated: &str) -> String {
    let Some(body) = decorated
        .strip_prefix(".?AV")
        .or_else(|| decorated.strip_prefix(".?AU"))
        .and_then(|b| b.strip_suffix("@@"))
    else {
        return decorated.to_owned();
    };
    if body.contains('?') || body.contains('$') {
        return body.to_owned();
    }
    let mut parts: Vec<&str> = body.split('@').collect();
    parts.reverse();
    parts.join("::")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_world::MockWorld;

    #[test]
    fn undecorates_names() {
        assert_eq!(undecorate_type_name(".?AVPlayer@ns@@"), "ns::Player");
        assert_eq!(undecorate_type_name(".?AUPod@@"), "Pod");
        assert_eq!(undecorate_type_name(".?AV?$Vec@H@@"), "?$Vec@H");
        assert_eq!(undecorate_type_name("Plain"), "Plain");
    }

    #[test]
    fn finds_classes_vtables_and_bases() {
        let world = MockWorld::new(0, 0);
        let bytes = world.image_file();
        let image = PeImage::from_file_bytes(&bytes).unwrap();
        let classes = enumerate_classes(&image, 64);
        let names: Vec<&str> = classes.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Inventory",
                "game::Actor",
                "game::Character",
                "game::PlayerCharacter"
            ]
        );
        let player = classes
            .iter()
            .find(|c| c.name.ends_with("PlayerCharacter"))
            .unwrap();
        assert_eq!(player.decorated, ".?AVPlayerCharacter@game@@");
        assert_eq!(
            player.bases,
            [".?AVCharacter@game@@", ".?AVActor@game@@"],
            "nearest base first"
        );
        assert_eq!(player.primary().unwrap().slots.len(), 3);
        let actor = classes.iter().find(|c| c.name == "game::Actor").unwrap();
        assert!(actor.bases.is_empty());
    }

    #[test]
    fn mapped_layout_agrees_with_file_layout() {
        let world = MockWorld::new(0x40, 0);
        let file = world.image_file();
        let mapped = world.image_mapped();
        let a = enumerate_classes(&PeImage::from_file_bytes(&file).unwrap(), 64);
        let b = enumerate_classes(
            &PeImage::from_mapped(&mapped, crate::testing::DEFAULT_IMAGE_BASE).unwrap(),
            64,
        );
        assert_eq!(a, b);
    }
}
