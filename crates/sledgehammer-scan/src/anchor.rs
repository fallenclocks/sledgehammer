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
use crate::pattern::BytePattern;
use crate::pe::PeImage;
use crate::rva::Rva;
use crate::sig::{Signature, MAX_FIELD_OFFSET};

/// Maximum byte length of a capability domain name.
pub const MAX_DOMAIN_LEN: usize = 64;
/// Minimum byte length of an anchor prologue invariant.
pub const MIN_PROLOGUE_LEN: usize = 4;
/// Maximum byte length of an anchor prologue invariant.
pub const MAX_PROLOGUE_LEN: usize = 32;
/// Minimum number of concrete (non-wildcard) bytes required in a prologue invariant.
pub const MIN_PROLOGUE_CONCRETE_BYTES: usize = 2;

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

/// Preferred hook mechanism for an anchor, used to guard against unsafe
/// hook choices (such as inline prologue detours on `/OPT:ICF`-folded targets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookPreference {
    /// Inline prologue detour at the resolved function entry.
    InlinePrologue,
    /// Call-site patch inside a caller rather than the shared callee prologue.
    IntraFuncCallSite,
    /// Read-only `.rdata` vtable slot replacement.
    RdataVtableSlot,
    /// Per-instance shadow vtable swap.
    InstanceShadowVtable,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
pub(crate) fn is_false(v: &bool) -> bool {
    !*v
}

pub(crate) fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() {
        return Err("domain must not be empty".to_owned());
    }
    if domain.len() > MAX_DOMAIN_LEN {
        return Err(format!(
            "domain '{domain}' exceeds {MAX_DOMAIN_LEN} bytes ({})",
            domain.len()
        ));
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("domain '{domain}' must match ASCII [a-z0-9._-]"));
    }
    Ok(())
}

pub(crate) fn validate_prologue(prologue: &BytePattern, kind: TargetKind) -> Result<(), String> {
    if kind == TargetKind::FieldOffset {
        return Err("prologue invariant is not allowed on field_offset anchors".to_owned());
    }
    let len = prologue.len();
    if !(MIN_PROLOGUE_LEN..=MAX_PROLOGUE_LEN).contains(&len) {
        return Err(format!(
            "prologue length {len} must be within {MIN_PROLOGUE_LEN}..={MAX_PROLOGUE_LEN} bytes"
        ));
    }
    let concrete = prologue.mask().iter().filter(|&&m| m).count();
    if concrete < MIN_PROLOGUE_CONCRETE_BYTES {
        return Err(format!(
            "prologue must contain at least {MIN_PROLOGUE_CONCRETE_BYTES} concrete bytes (found {concrete})"
        ));
    }
    Ok(())
}

pub(crate) fn validate_hook_mechanism(
    kind: TargetKind,
    icf_shared: bool,
    hook_mechanism: Option<HookPreference>,
) -> Result<(), String> {
    if hook_mechanism == Some(HookPreference::InlinePrologue) {
        if kind != TargetKind::Function {
            return Err(format!(
                "inline_prologue hook mechanism is only valid on function anchors (got {})",
                kind.as_str()
            ));
        }
        if icf_shared {
            return Err("icf_shared anchor cannot use inline_prologue hook mechanism".to_owned());
        }
    }
    Ok(())
}

/// Checks in O(1) that the bytes directly at `rva` in `image` match `pattern`.
///
/// Performs a single bounded local read of `pattern.len()` bytes with zero section scanning.
pub fn matches_bytes_at(
    image: &PeImage<'_>,
    rva: Rva,
    pattern: &BytePattern,
) -> Result<(), String> {
    let Some(bytes) = image.read(rva, pattern.len()) else {
        return Err(format!(
            "cannot read {} prologue bytes at RVA {rva}",
            pattern.len()
        ));
    };
    if pattern.matches_at(bytes, 0) {
        Ok(())
    } else {
        let actual = bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        Err(format!(
            "prologue mismatch at RVA {rva}: expected '{pattern}', got '{actual}'"
        ))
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
    /// Optional capability domain name (e.g. `"combat"`, `"world_clock"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Optional 4..=32-byte prologue invariant verified in O(1) directly at the target RVA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prologue: Option<BytePattern>,
    /// Marks `/OPT:ICF`-folded RVAs where inline prologue detours are unsafe.
    #[serde(default, skip_serializing_if = "is_false")]
    pub icf_shared: bool,
    /// Declarative preferred hook mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_mechanism: Option<HookPreference>,
}

impl Anchor {
    /// Creates an anchor.
    #[must_use]
    pub fn new(kind: TargetKind, signatures: Vec<Signature>) -> Self {
        Self {
            kind,
            signatures,
            domain: None,
            prologue: None,
            icf_shared: false,
            hook_mechanism: None,
        }
    }

    /// Assigns a capability domain name to this anchor.
    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }

    /// Assigns an O(1) prologue invariant pattern to this anchor.
    #[must_use]
    pub fn with_prologue(mut self, prologue: BytePattern) -> Self {
        self.prologue = Some(prologue);
        self
    }

    /// Marks whether this anchor's RVA may be `/OPT:ICF`-folded with other functions.
    #[must_use]
    pub fn with_icf_shared(mut self, icf_shared: bool) -> Self {
        self.icf_shared = icf_shared;
        self
    }

    /// Sets the declarative preferred hook mechanism for this anchor.
    #[must_use]
    pub fn with_hook_mechanism(mut self, hook_mechanism: HookPreference) -> Self {
        self.hook_mechanism = Some(hook_mechanism);
        self
    }

    /// Validates the signatures against the kind and checks hardening metadata
    /// (`domain`, `prologue`, and `icf_shared` vs `hook_mechanism`).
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
        if let Some(domain) = &self.domain {
            validate_domain(domain)?;
        }
        if let Some(prologue) = &self.prologue {
            validate_prologue(prologue, self.kind)?;
        }
        validate_hook_mechanism(self.kind, self.icf_shared, self.hook_mechanism)?;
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
