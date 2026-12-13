// Ported from fable-ext: crates/fablex-addrlib/src/table.rs @ f52db8f
//! Named anchors: what a framework wants to find in a game, and where it found it.
//!
//! An [`Anchor`] is one thing a framework needs on every build of a game: a function, a
//! global, a vtable or a struct field, with the [`Signature`]s that locate it. An
//! [`AnchorTable`] holds a framework's anchors under stable names plus the offsets
//! already known for each build, keyed by the SHA-256 of the game EXE.
//!
//! The table is an in-memory model, not a file format. A framework keeps its own file
//! format (fable-ext's `fablex-ids.json`, for example), converts it into an
//! [`AnchorTable`] to resolve, regenerate or repair, and writes the results back.
//! [`TargetKind`], [`Signature`] and [`BuildEntry`] serialize the same way fable-ext's
//! table always has, so a framework can embed them in its format directly.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::pe::PeImage;
use crate::rva::Rva;
use crate::sig::{Signature, MAX_FIELD_OFFSET};

/// What an anchor points at. Drives bounds checks after resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// Start of a function; must land in an executable section.
    Function,
    /// A global variable or other data; must land in any section.
    Data,
    /// A vtable; must land in a data section.
    Vtable,
    /// A field of a type: the value is a byte offset inside the object, not an RVA.
    /// Takes only `field_disp` signatures.
    FieldOffset,
}

impl TargetKind {
    /// Name as written in tables (`function`, `field_offset`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Data => "data",
            Self::Vtable => "vtable",
            Self::FieldOffset => "field_offset",
        }
    }

    /// Checks that `rva` is a plausible location for this kind on `image`.
    pub fn check(self, image: &PeImage<'_>, rva: Rva) -> Result<(), String> {
        let rva64 = u64::from(rva.0);
        let ok = match self {
            Self::Function => image.is_code(rva64),
            Self::Data => image.section_for(rva64).is_some(),
            Self::Vtable => image.section_for(rva64).is_some_and(|s| !s.is_executable()),
            Self::FieldOffset => rva.0 <= MAX_FIELD_OFFSET,
        };
        if ok {
            Ok(())
        } else {
            let expected = match self {
                Self::Function => "an executable section",
                Self::Data => "any section",
                Self::Vtable => "a data section",
                Self::FieldOffset => "the field offset range (0..=0x100000)",
            };
            Err(format!("RVA {rva} is not inside {expected}"))
        }
    }
}

/// One thing to find on every build: its kind and the signatures that locate it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// What the anchor points at.
    pub kind: TargetKind,
    /// Signatures, tried in order on builds whose offsets are not known.
    pub signatures: Vec<Signature>,
}

impl Anchor {
    /// Creates an anchor.
    #[must_use]
    pub fn new(kind: TargetKind, signatures: Vec<Signature>) -> Self {
        Self { kind, signatures }
    }

    /// Validates the signatures against the kind: at least one, each well formed, and
    /// `field_disp` signatures exactly when the kind is `field_offset`.
    pub fn validate(&self) -> Result<(), String> {
        if self.signatures.is_empty() {
            return Err("needs at least one fallback signature".to_owned());
        }
        let is_field = self.kind == TargetKind::FieldOffset;
        for (idx, sig) in self.signatures.iter().enumerate() {
            sig.validate()
                .map_err(|why| format!("signature #{idx}: {why}"))?;
            if sig.is_field() != is_field {
                return Err(format!(
                    "signature #{idx}: {}",
                    if is_field {
                        "a field_offset anchor only takes field_disp signatures"
                    } else {
                        "field_disp signatures belong to field_offset anchors"
                    }
                ));
            }
        }
        Ok(())
    }
}

/// Offsets for one exact game build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildEntry {
    /// Game executable version string.
    #[serde(default)]
    pub exe_version: String,
    /// Steam depot build ID, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_build_id: Option<u64>,
    /// RVA (or field offset) of each anchor on this build. Anchors missing here fall
    /// back to signatures.
    pub offsets: BTreeMap<String, Rva>,
}

/// A framework's anchors and the offsets known for each build.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorTable {
    /// Monotonic revision, bumped by every regeneration that changes the table.
    pub revision: u32,
    /// Anchors keyed by stable name.
    pub anchors: BTreeMap<String, Anchor>,
    /// Known builds keyed by lowercase hex SHA-256 of the game EXE.
    pub builds: BTreeMap<String, BuildEntry>,
}

impl AnchorTable {
    /// Creates an empty table at revision 1.
    #[must_use]
    pub fn new() -> Self {
        Self {
            revision: 1,
            anchors: BTreeMap::new(),
            builds: BTreeMap::new(),
        }
    }

    /// Validates every anchor and build: build keys are SHA-256 digests, builds only
    /// list known anchors, and field offsets stay in range.
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |msg: String| Err(Error::InvalidTable(msg));
        for (name, anchor) in &self.anchors {
            if let Err(why) = anchor.validate() {
                return bad(format!("anchor '{name}' {why}"));
            }
        }
        for (hash, build) in &self.builds {
            if !is_valid_sha256(hash) {
                return bad(format!(
                    "build key '{hash}' is not a lowercase SHA-256 hex digest"
                ));
            }
            for (name, value) in &build.offsets {
                let Some(anchor) = self.anchors.get(name) else {
                    return bad(format!("build {hash} lists unknown anchor '{name}'"));
                };
                if anchor.kind == TargetKind::FieldOffset && value.0 > MAX_FIELD_OFFSET {
                    return bad(format!(
                        "build {hash}: field offset {value} of '{name}' is above {MAX_FIELD_OFFSET:#X}"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Stable fingerprint of the anchor definitions, used to invalidate scan caches
    /// when signatures change. FNV-1a 64 over the canonical JSON of the anchors.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        fnv1a_hex(&serde_json::to_vec(&self.anchors).unwrap_or_default())
    }

    /// The unique latest build other than `exclude`, if one can be identified.
    /// Use [`Self::select_baseline`] to distinguish ambiguity from empty history.
    #[must_use]
    pub fn baseline(&self, exclude: Option<&str>) -> Option<(&str, &BuildEntry)> {
        self.select_baseline(exclude, None).ok().flatten()
    }

    /// Select a verified previous EXE or infer a unique predecessor. Missing Steam
    /// IDs cannot be ordered, and equal IDs say nothing about digest order.
    pub fn select_baseline(
        &self,
        exclude: Option<&str>,
        previous: Option<&str>,
    ) -> Result<Option<(&str, &BuildEntry)>, String> {
        let history = self
            .builds
            .iter()
            .filter(|(k, _)| Some(k.as_str()) != exclude)
            .map(|(k, b)| (k.as_str(), b));
        let latest = history.clone().filter_map(|(_, b)| b.steam_build_id).max();
        if let Some(sha) = previous {
            if Some(sha) == exclude {
                return Err(
                    "previous EXE matches the target. Supply a different previous build".into(),
                );
            }
            let (key, entry) = self
                .builds
                .get_key_value(sha)
                .ok_or_else(|| format!("previous EXE SHA-256 {sha} is absent from the table"))?;
            if entry.steam_build_id.is_some() && entry.steam_build_id != latest {
                return Err(format!(
                    "previous EXE {sha} is older than the latest prior Steam build"
                ));
            }
            return Ok(Some((key, entry)));
        }
        let mut candidates =
            history.filter(|(_, b)| b.steam_build_id.is_none() || b.steam_build_id == latest);
        let first = candidates.next();
        if candidates.next().is_some() {
            return Err(
                "ambiguous baseline: supply the previous EXE or complete the Steam build IDs"
                    .into(),
            );
        }
        Ok(first)
    }
}

/// FNV-1a 64 of `bytes` as 16 lowercase hex digits.
#[must_use]
pub fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    format!("{hash:016x}")
}

/// Returns `true` if `hash` is 64 lowercase hex digits.
#[must_use]
pub fn is_valid_sha256(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
