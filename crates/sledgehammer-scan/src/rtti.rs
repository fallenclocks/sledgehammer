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

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::pe::PeImage;
use crate::rva::Rva;
use crate::type_name::MAX_NAME;

/// Schema identifier for serialized RTTI type-name trust reports (Appendix B.11).
pub const RTTI_TRUST_SCHEMA: &str = "sledgehammer.rtti-trust/1";

/// Classification of whether RTTI `TypeDescriptor` names in an image can be trusted as
/// cross-build matching keys (`S-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RttiTrust {
    /// Names demangle as ordinary MSVC `.?A...@@` symbols.
    Trusted,
    /// Names are opaque (do not demangle), but repeat identically across two builds.
    OpaqueStable,
    /// Names are opaque and either unverified against a second build or differ across builds.
    Unstable,
    /// No RTTI descriptors with vtables were found in the image.
    Absent,
}

impl RttiTrust {
    /// Returns `true` when RTTI `(class_name, slot)` keys are sound to use for matching.
    #[must_use]
    pub const fn allows_rtti_slot_road(self) -> bool {
        matches!(self, Self::Trusted | Self::OpaqueStable)
    }

    /// Matching roads enabled under this trust level.
    #[must_use]
    pub fn roads_enabled(self) -> Vec<String> {
        let mut roads = Vec::with_capacity(5);
        if self.allows_rtti_slot_road() {
            roads.push("rtti_slot".to_owned());
        }
        roads.extend([
            "strings".to_owned(),
            "code_shape".to_owned(),
            "call_graph".to_owned(),
            "structure".to_owned(),
        ]);
        roads
    }
}

/// Shareable RTTI type-name trust report (`sledgehammer.rtti-trust/1`, `S-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttiTrustReport {
    /// Schema identifier ([`RTTI_TRUST_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the analysed executable.
    pub exe_sha256: String,
    /// Total RTTI classes enumerated (demanglable + opaque).
    pub descriptors: usize,
    /// Classes whose descriptor name demangles as an ordinary MSVC `.?A...@@` name.
    pub names_demangle: usize,
    /// Classes whose descriptor name is structurally valid but opaque.
    pub names_opaque: usize,
    /// Lowercase hex SHA-256 of the second build compared against, if any.
    pub stable_against: Option<String>,
    /// Derived trust level.
    pub trust: RttiTrust,
    /// Matching roads allowed under `trust`.
    pub roads_enabled: Vec<String>,
}

/// Returns `true` when `decorated` is a standard MSVC decorated RTTI class/struct name
/// (`.?AV...@@` or `.?AU...@@`) rather than an opaque or scrambled descriptor name.
#[must_use]
pub fn is_demanglable_msvc_name(decorated: &str) -> bool {
    (decorated.starts_with(".?AV") || decorated.starts_with(".?AU"))
        && decorated.ends_with("@@")
        && decorated.len() > 6
}

/// Builds a single-build [`RttiTrustReport`] (`sledgehammer.rtti-trust/1`).
///
/// Without a second build to prove stability, opaque names are treated as [`RttiTrust::Unstable`].
#[must_use]
pub fn assess_rtti_trust(exe_sha256: &str, classes: &[RttiClass]) -> RttiTrustReport {
    let descriptors = classes.len();
    let names_demangle = classes
        .iter()
        .filter(|c| is_demanglable_msvc_name(&c.decorated))
        .count();
    let names_opaque = descriptors.saturating_sub(names_demangle);
    let trust = if descriptors == 0 {
        RttiTrust::Absent
    } else if names_demangle > 0 && names_demangle * 2 >= descriptors {
        RttiTrust::Trusted
    } else {
        RttiTrust::Unstable
    };
    RttiTrustReport {
        schema: RTTI_TRUST_SCHEMA.to_owned(),
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        descriptors,
        names_demangle,
        names_opaque,
        stable_against: None,
        trust,
        roads_enabled: trust.roads_enabled(),
    }
}

/// Builds a two-build [`RttiTrustReport`] comparing `old_classes` against `new_classes`.
///
/// Opaque names become [`RttiTrust::OpaqueStable`] only when at least 3 distinct opaque
/// descriptor names (and at least half of the smaller class set) match identically across
/// both builds; scrambled per-build names classify as [`RttiTrust::Unstable`].
#[must_use]
pub fn assess_rtti_trust_pair(
    old_sha256: &str,
    old_classes: &[RttiClass],
    new_sha256: &str,
    new_classes: &[RttiClass],
) -> RttiTrustReport {
    let mut report = assess_rtti_trust(old_sha256, old_classes);
    report.stable_against = Some(new_sha256.to_ascii_lowercase());
    if old_classes.is_empty() || new_classes.is_empty() {
        report.trust = RttiTrust::Absent;
        report.roads_enabled = report.trust.roads_enabled();
        return report;
    }
    let new_demangle = new_classes
        .iter()
        .filter(|c| is_demanglable_msvc_name(&c.decorated))
        .count();
    let old_trusted = report.names_demangle > 0 && report.names_demangle * 2 >= old_classes.len();
    let new_trusted = new_demangle > 0 && new_demangle * 2 >= new_classes.len();
    if old_trusted && new_trusted {
        report.trust = RttiTrust::Trusted;
        report.roads_enabled = report.trust.roads_enabled();
        return report;
    }
    let old_names: HashSet<&str> = old_classes.iter().map(|c| c.decorated.as_str()).collect();
    let new_names: HashSet<&str> = new_classes.iter().map(|c| c.decorated.as_str()).collect();
    let overlap = old_names.intersection(&new_names).count();
    let min_classes = old_names.len().min(new_names.len());
    report.trust = if overlap >= 3 && min_classes > 0 && overlap * 2 >= min_classes {
        RttiTrust::OpaqueStable
    } else {
        RttiTrust::Unstable
    };
    report.roads_enabled = report.trust.roads_enabled();
    report
}

/// Most base classes read from one class hierarchy.
const MAX_BASES: u32 = 64;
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
    if section.is_executable() {
        return None;
    }
    let avail = (u64::from(section.virtual_address)
        + u64::from(section.virtual_size.max(section.raw_size)))
    .saturating_sub(u64::from(start));
    let len = usize::try_from(avail).ok()?.min(MAX_NAME);
    if len < 3 {
        return None;
    }
    let bytes = image.read(Rva(start), len).or_else(|| {
        // File layouts can back fewer bytes than the mapped size: shrink until readable.
        (3..len).rev().find_map(|l| image.read(Rva(start), l))
    })?;
    let end = bytes.iter().position(|&b| b == 0)?;
    if end < 2 {
        return None;
    }
    let raw = &bytes[..end];
    if raw.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        let name = std::str::from_utf8(raw).ok()?;
        // Standard MSVC names still require len > 4 (`.?AV...`); opaque printable names
        // (such as scrambled or hashed descriptors) are kept verbatim as opaque keys (S-01).
        if name.starts_with(".?A") {
            return (name.len() > 4).then(|| name.to_owned());
        }
        return Some(name.to_owned());
    }
    // Non-ASCII opaque byte payload (up to 128 bytes): represent deterministically as hex.
    if end <= 128 {
        let mut hex = String::with_capacity(7 + end * 2);
        hex.push_str("opaque:");
        for &b in raw {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        return Some(hex);
    }
    None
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
    let field = |at: u32| u32_at(image, hierarchy.checked_add(at)?);
    let (Some(count), Some(array)) = (field(8), field(12)) else {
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
            let slot = s.checked_mul(8).and_then(|at| vtable.checked_add(at));
            let Some(ptr) = slot.and_then(|at| image.read_u64(Rva(at))) else {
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

/// The name was replaced by a number, as some games do before release. Such a number tells
/// classes apart in one build and says nothing else.
#[must_use]
pub fn is_removed_name(name: &str) -> bool {
    name.bytes().all(|b| b.is_ascii_digit() || b == b' ')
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
    fn a_number_is_a_removed_name() {
        assert!(is_removed_name("1234      "));
        for name in ["Player", ".?AVPlayer@@", "Player2", "opaque:12"] {
            assert!(!is_removed_name(name), "{name}");
        }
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

    #[test]
    fn scrambled_rtti_names_are_enumerated_and_classified_as_unstable() {
        let world1 = MockWorld::new(0, 0);
        let mut bytes1 = world1.image_file();
        let mut bytes2 = world1.image_file();

        // Overwrite every `.?AV...@@` descriptor name in-place with distinct opaque bytes.
        for (idx, bytes) in [&mut bytes1, &mut bytes2].into_iter().enumerate() {
            let mut pos = 0usize;
            let mut counter = 0u32;
            while pos + 4 < bytes.len() {
                if &bytes[pos..pos + 4] == b".?AV" || &bytes[pos..pos + 4] == b".?AU" {
                    let end = bytes[pos..]
                        .iter()
                        .position(|&b| b == 0)
                        .map(|o| pos + o)
                        .unwrap_or(pos);
                    let len = end.saturating_sub(pos);
                    if len >= 6 {
                        counter += 1;
                        let tag = format!("opq{idx}_{counter:03}_");
                        for (k, slot) in bytes[pos..end].iter_mut().enumerate() {
                            *slot = tag.as_bytes()[k % tag.len()];
                        }
                    }
                    pos = end + 1;
                } else {
                    pos += 1;
                }
            }
        }

        let img1 = PeImage::from_file_bytes(&bytes1).unwrap();
        let img2 = PeImage::from_file_bytes(&bytes2).unwrap();
        let c1 = enumerate_classes(&img1, 64);
        let c2 = enumerate_classes(&img2, 64);
        assert_eq!(c1.len(), 4, "all 4 scrambled classes must still enumerate");
        assert_eq!(c2.len(), 4);

        let sha1 = "11".repeat(32);
        let sha2 = "22".repeat(32);
        let single = assess_rtti_trust(&sha1, &c1);
        assert_eq!(single.schema, RTTI_TRUST_SCHEMA);
        assert_eq!(single.descriptors, 4);
        assert_eq!(single.names_demangle, 0);
        assert_eq!(single.names_opaque, 4);
        assert_eq!(single.trust, RttiTrust::Unstable);
        assert!(!single.trust.allows_rtti_slot_road());

        let pair_unstable = assess_rtti_trust_pair(&sha1, &c1, &sha2, &c2);
        assert_eq!(pair_unstable.trust, RttiTrust::Unstable);
        assert_eq!(pair_unstable.stable_against.as_deref(), Some(sha2.as_str()));

        // Identical opaque names across two builds classify as OpaqueStable.
        let pair_stable = assess_rtti_trust_pair(&sha1, &c1, &sha2, &c1);
        assert_eq!(pair_stable.trust, RttiTrust::OpaqueStable);
        assert!(pair_stable.trust.allows_rtti_slot_road());

        // Normal MSVC names classify as Trusted.
        let orig = enumerate_classes(&PeImage::from_file_bytes(&world1.image_file()).unwrap(), 64);
        let trusted = assess_rtti_trust(&sha1, &orig);
        assert_eq!(trusted.trust, RttiTrust::Trusted);
        assert_eq!(trusted.names_demangle, 4);
        assert_eq!(trusted.names_opaque, 0);
    }
}
