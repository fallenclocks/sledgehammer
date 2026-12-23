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

use crate::detour::{decode_jump, JumpKind, PrologueJump};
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

/// `int3`, the filler between functions.
const INT3: u8 = 0xCC;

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
    ///
    /// For [`TargetKind::Function`], this verifies that `rva` lies in an executable section
    /// and, when the image's exception directory covers `rva`, that `rva` is the primary
    /// function entry (`image.function_start(rva) == Some(rva)`). Leaf functions or images
    /// without unwind data (`function_start == None`) still pass, unless `rva` holds the
    /// `int3` that compilers fill the gaps between functions with.
    pub fn check(self, image: &PeImage<'_>, rva: Rva) -> Result<(), String> {
        let rva64 = u64::from(rva.0);
        match self {
            Self::Function => {
                if !image.is_code(rva64) {
                    return Err(format!("RVA {rva} is not inside an executable section"));
                }
                if let Some(start) = image.function_start(rva.0) {
                    if start != rva {
                        return Err(format!(
                            "RVA {rva} is inside function starting at {start} (not a function start)"
                        ));
                    }
                } else if image.read(rva, 1) == Some(&[INT3]) {
                    return Err(format!(
                        "RVA {rva} is padding between functions (not a function start)"
                    ));
                }
                Ok(())
            }
            Self::Data => {
                if image.section_for(rva64).is_some() {
                    Ok(())
                } else {
                    Err(format!("RVA {rva} is not inside any section"))
                }
            }
            Self::Vtable => {
                if image.section_for(rva64).is_some_and(|s| !s.is_executable()) {
                    Ok(())
                } else {
                    Err(format!("RVA {rva} is not inside a data section"))
                }
            }
            Self::FieldOffset => {
                if rva.0 <= MAX_FIELD_OFFSET {
                    Ok(())
                } else {
                    Err(format!(
                        "RVA {rva} is not inside the field offset range (0..=0x100000)"
                    ))
                }
            }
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

/// What a function's entry bytes look like next to the invariant its table recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    /// The bytes match the invariant.
    Clean,
    /// The entry starts with a jump out of the image that another tool wrote. The
    /// address is still the function's; only its first bytes were replaced.
    ForeignDetour(JumpKind),
}

/// Bytes read at an entry to recognise the longest jump form (`push`/`mov`/`ret`).
const DETOUR_PROBE_LEN: usize = 16;

/// Short hops followed before judging where a detour leads (a hot-patch style
/// `jmp $-5` lands on the real jump).
const MAX_DETOUR_HOPS: usize = 4;

/// Bytes a detour writer may leave between its jump and the next whole instruction.
const fn is_detour_padding(byte: u8) -> bool {
    matches!(byte, 0xCC | 0x90)
}

/// Reads up to [`DETOUR_PROBE_LEN`] bytes at `rva`, or as many as `at_least`.
fn probe<'a>(image: &PeImage<'a>, rva: Rva, at_least: usize) -> Option<&'a [u8]> {
    image
        .read(rva, DETOUR_PROBE_LEN.max(at_least))
        .or_else(|| image.read(rva, at_least))
}

/// Bytes of the absolute form `FF 25 00 00 00 00` plus the eight-byte target behind it.
const ABSOLUTE_INDIRECT_LEN: usize = 14;

/// Compares the bytes at `rva` with `pattern` and tells a detour another tool placed
/// from a real mismatch.
///
/// A jump counts as foreign when both of these hold:
///
/// - It leaves the image: directly, after short hops inside the image, through the
///   eight bytes right behind it (`jmp [rip+0]`), or through a pointer slot outside
///   the image. A jump through a slot elsewhere inside the image is the game's own
///   code (an import thunk looks like that) and is a mismatch.
/// - Behind it, after optional padding, at least one of the expected bytes is still
///   there and none of them differs. A jump with nothing recognisable behind it is a
///   mismatch, because nothing ties it to the function the table means.
///
/// # Errors
/// Returns the mismatch description when the bytes are unreadable or differ for any
/// other reason.
pub fn classify_entry(
    image: &PeImage<'_>,
    rva: Rva,
    pattern: &BytePattern,
) -> Result<EntryState, String> {
    let why = match matches_bytes_at(image, rva, pattern) {
        Ok(()) => return Ok(EntryState::Clean),
        Err(why) => why,
    };
    let Some(actual) = probe(image, rva, pattern.len()) else {
        return Err(why);
    };
    let base = image.image_base();
    let va_of = |rva: Rva| base.wrapping_add(u64::from(rva.0));
    let rva_of = |va: u64| {
        va.checked_sub(base)
            .and_then(|off| u32::try_from(off).ok())
            .filter(|off| *off < image.size_of_image())
            .map(Rva)
    };
    let Some(first) = decode_jump(actual, va_of(rva)) else {
        return Err(why);
    };

    // Where a jump read from `bytes` at `at` leads, and how many bytes it occupies.
    // `None` when that cannot be told.
    let lands = |jump: &PrologueJump, bytes: &[u8], at: Rva| -> Option<(u64, usize)> {
        match (jump.destination, jump.slot) {
            (Some(destination), _) => Some((destination, jump.len)),
            (None, Some(slot)) if slot == va_of(at).wrapping_add(jump.len as u64) => {
                let target = bytes.get(jump.len..ABSOLUTE_INDIRECT_LEN)?;
                Some((
                    u64::from_le_bytes(target.try_into().ok()?),
                    ABSOLUTE_INDIRECT_LEN,
                ))
            }
            // A slot somewhere else: the slot's own address decides. Inside the image
            // it is the game's pointer, outside it is a relay some tool allocated.
            (None, Some(slot)) => Some((slot, jump.len)),
            (None, None) => None,
        }
    };

    let Some((mut destination, first_len)) = lands(&first, actual, rva) else {
        return Err(why);
    };
    let mut kind = first.kind;
    for _ in 0..MAX_DETOUR_HOPS {
        // Only a short jump is followed: the hot-patch form `jmp $-5` lands on the
        // real jump in the padding above the function.
        let (JumpKind::Rel8, Some(hop)) = (kind, rva_of(destination)) else {
            break;
        };
        let Some(bytes) = probe(image, hop, 2) else {
            break;
        };
        let Some(next) = decode_jump(bytes, va_of(hop)) else {
            break;
        };
        let Some((next_destination, _)) = lands(&next, bytes, hop) else {
            return Err(why);
        };
        destination = next_destination;
        kind = next.kind;
    }
    if rva_of(destination).is_some() {
        // Still inside the image: the game's own code, not somebody's detour.
        return Err(why);
    }

    // Behind the first jump: an optional run of padding, then the original bytes.
    let tail = actual
        .iter()
        .zip(pattern.bytes())
        .zip(pattern.mask())
        .skip(first_len)
        .skip_while(|((actual, _), _)| is_detour_padding(**actual));
    let mut recognised = 0_usize;
    for ((actual, expected), concrete) in tail {
        if *concrete {
            if actual != expected {
                return Err(why);
            }
            recognised += 1;
        }
    }
    if recognised == 0 {
        return Err(why);
    }
    Ok(EntryState::ForeignDetour(first.kind))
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
            if matches!(sig, Signature::RegisteredName { .. }) && self.kind != TargetKind::Function
            {
                return Err(format!(
                    "signature #{idx}: a registered_name finds functions, not a {}",
                    self.kind.as_str()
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
    /// back to signatures, unless they are in `held`.
    pub offsets: BTreeMap<String, Rva>,
    /// Anchors withheld on this build: independent roads to them disagreed on patch day
    /// and nobody has settled them yet. A held anchor fails to resolve on this build
    /// under every [`ResolvePolicy`](crate::resolver::ResolvePolicy), without scanning,
    /// so a signature that is one side of the dispute cannot pick the winner. Empty
    /// (and omitted from the file) in a table with nothing held.
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub held: std::collections::BTreeSet<String>,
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
            for name in &build.held {
                if !self.anchors.contains_key(name) {
                    return bad(format!("build {hash} holds unknown anchor '{name}'"));
                }
                if build.offsets.contains_key(name) {
                    return bad(format!(
                        "build {hash} both holds '{name}' and records an offset for it"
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{section_rva, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE};

    /// The first 16 bytes of the function, as a table would have recorded them.
    const ORIGINAL: [u8; 16] = [
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8B, 0xD9, 0x8B, 0xFA,
        0x33,
    ];
    /// Where the function sits in the code section, with room in front of it.
    const FUNC: usize = 0x40;
    /// A displacement that leaves the two-section-sized fixture image by a wide margin.
    const FAR: [u8; 4] = [0x00, 0x00, 0x30, 0x00];
    /// An address in some other module.
    const ELSEWHERE: u64 = 0x7FF8_1234_5678;

    /// Classifies the function after `edit` changed the code section, against the first
    /// `recorded` bytes of [`ORIGINAL`].
    fn classify(recorded: usize, edit: impl FnOnce(&mut [u8])) -> Result<EntryState, String> {
        let mut code = vec![0xCC; 0x200];
        code[FUNC..FUNC + ORIGINAL.len()].copy_from_slice(&ORIGINAL);
        edit(&mut code);
        let mapped = PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .build_mapped();
        let image = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
        let hex: Vec<String> = ORIGINAL[..recorded]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        let pattern = BytePattern::parse(&hex.join(" ")).unwrap();
        classify_entry(&image, Rva(section_rva(0) + FUNC as u32), &pattern)
    }

    fn jmp_rel32(disp: [u8; 4]) -> [u8; 5] {
        [0xE9, disp[0], disp[1], disp[2], disp[3]]
    }

    #[test]
    fn untouched_bytes_are_clean() {
        assert_eq!(classify(12, |_| {}), Ok(EntryState::Clean));
    }

    #[test]
    fn a_jump_out_of_the_image_over_the_first_bytes_is_a_foreign_detour() {
        let state = classify(12, |code| {
            code[FUNC..FUNC + 5].copy_from_slice(&jmp_rel32(FAR))
        });
        assert_eq!(state, Ok(EntryState::ForeignDetour(JumpKind::Rel32)));
    }

    #[test]
    fn padding_behind_the_jump_is_skipped() {
        // The detour writer filled the rest of a cut instruction with `int3` or `nop`.
        for pad in [0xCC, 0x90] {
            let state = classify(12, |code| {
                code[FUNC..FUNC + 5].copy_from_slice(&jmp_rel32(FAR));
                code[FUNC + 5] = pad;
            });
            assert_eq!(state, Ok(EntryState::ForeignDetour(JumpKind::Rel32)));
        }
    }

    #[test]
    fn a_jump_that_stays_inside_the_image_is_not_a_foreign_detour() {
        let state = classify(12, |code| {
            code[FUNC..FUNC + 5].copy_from_slice(&jmp_rel32([0x10, 0x00, 0x00, 0x00]));
        });
        assert!(state.is_err(), "{state:?}");
    }

    #[test]
    fn a_jump_followed_by_other_bytes_is_a_mismatch() {
        let state = classify(12, |code| {
            code[FUNC..FUNC + 5].copy_from_slice(&jmp_rel32(FAR));
            code[FUNC + 7] ^= 0xFF;
        });
        assert!(state.is_err(), "{state:?}");
    }

    #[test]
    fn a_jump_with_nothing_recognisable_behind_it_is_a_mismatch() {
        // Only padding up to the end of what the table recorded: nothing says that this
        // is the function the table means.
        let state = classify(12, |code| {
            code[FUNC..FUNC + 5].copy_from_slice(&jmp_rel32(FAR));
            code[FUNC + 5..FUNC + 12].fill(0xCC);
        });
        assert!(state.is_err(), "{state:?}");
        // Same when the jump is as long as the recorded bytes.
        let state = classify(12, |code| {
            code[FUNC..FUNC + 2].copy_from_slice(&[0x48, 0xB8]);
            code[FUNC + 2..FUNC + 10].copy_from_slice(&ELSEWHERE.to_le_bytes());
            code[FUNC + 10..FUNC + 12].copy_from_slice(&[0xFF, 0xE0]);
        });
        assert!(state.is_err(), "{state:?}");
    }

    #[test]
    fn a_long_absolute_jump_is_recognised_when_recorded_bytes_remain_behind_it() {
        let state = classify(16, |code| {
            code[FUNC..FUNC + 2].copy_from_slice(&[0x48, 0xB8]);
            code[FUNC + 2..FUNC + 10].copy_from_slice(&ELSEWHERE.to_le_bytes());
            code[FUNC + 10..FUNC + 12].copy_from_slice(&[0xFF, 0xE0]);
        });
        assert_eq!(state, Ok(EntryState::ForeignDetour(JumpKind::MovRaxJump)));
    }

    #[test]
    fn an_import_thunk_at_the_address_is_a_mismatch() {
        // `jmp [rip+disp]` through a slot elsewhere in the image is how the game's own
        // import thunks look. A wrong address that lands on one must not pass as a
        // detour, whatever follows it.
        let slot = 0x100_i32 - (FUNC as i32 + 6);
        let state = classify(12, |code| {
            code[FUNC..FUNC + 2].copy_from_slice(&[0xFF, 0x25]);
            code[FUNC + 2..FUNC + 6].copy_from_slice(&slot.to_le_bytes());
            code[0x100..0x108].copy_from_slice(&ELSEWHERE.to_le_bytes());
        });
        assert!(state.is_err(), "{state:?}");
    }

    #[test]
    fn a_jump_through_a_slot_outside_the_image_is_a_foreign_detour() {
        let state = classify(12, |code| {
            code[FUNC..FUNC + 2].copy_from_slice(&[0xFF, 0x25]);
            code[FUNC + 2..FUNC + 6].copy_from_slice(&FAR);
        });
        assert_eq!(state, Ok(EntryState::ForeignDetour(JumpKind::RipIndirect)));
    }

    #[test]
    fn an_absolute_jump_through_the_next_eight_bytes_follows_its_target() {
        let absolute = |target: u64| {
            move |code: &mut [u8]| {
                code[FUNC..FUNC + 6].copy_from_slice(&[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00]);
                code[FUNC + 6..FUNC + 14].copy_from_slice(&target.to_le_bytes());
            }
        };
        assert_eq!(
            classify(16, absolute(ELSEWHERE)),
            Ok(EntryState::ForeignDetour(JumpKind::RipIndirect))
        );
        // The same form with a target inside the image is the game's own code.
        let inside = DEFAULT_IMAGE_BASE + u64::from(section_rva(0)) + 0x180;
        let state = classify(16, absolute(inside));
        assert!(state.is_err(), "{state:?}");
        // With only 12 recorded bytes nothing is left behind the 14 the jump takes.
        let state = classify(12, absolute(ELSEWHERE));
        assert!(state.is_err(), "{state:?}");
    }

    #[test]
    fn a_hot_patch_hop_is_followed_to_the_jump_above_the_function() {
        let state = classify(12, |code| {
            code[FUNC - 5..FUNC].copy_from_slice(&jmp_rel32(FAR));
            code[FUNC..FUNC + 2].copy_from_slice(&[0xEB, 0xF9]);
        });
        assert_eq!(state, Ok(EntryState::ForeignDetour(JumpKind::Rel8)));
        // A short jump to ordinary code inside the image is not a detour.
        let state = classify(12, |code| {
            code[FUNC..FUNC + 2].copy_from_slice(&[0xEB, 0x10])
        });
        assert!(state.is_err(), "{state:?}");
    }
}
