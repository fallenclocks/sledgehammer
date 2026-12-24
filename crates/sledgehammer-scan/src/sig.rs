// Ported from fable-ext: crates/fablex-addrlib/src/sig.rs @ f52db8f
//! Signature kinds that locate an anchor on an unknown build, and their resolution.
//!
//! Every signature must resolve to exactly one location. These kinds locate code and data,
//! or read a field offset:
//!
//! * [`Signature::Pattern`]: an IDA-style byte pattern that must match once across
//!   all executable sections.
//! * [`Signature::StringRef`]: a unique string in a data section, followed to the one
//!   `lea reg, [rip+disp32]` instruction that references it. Strings survive
//!   recompiles far better than instruction bytes.
//! * [`Signature::VtableSlot`]: an MSVC RTTI type name (for example `.?AVPlayer@@`),
//!   followed through its complete object locator to the primary vtable, then to a
//!   slot index. Survives any change that does not reorder virtual methods.
//! * [`Signature::RegisteredName`]: the function that the game registers under a name in one
//!   of its own lists (script functions, console commands). Survives any change to the
//!   function itself.
//!
//! * [`Signature::FieldDisp`]: an instruction that reads a field (for example
//!   `mov eax, [rcx+130h]`), found by a pattern or a string anchor; the field offset is the
//!   instruction's displacement. Used only by `field_offset` anchors.
//! * [`Signature::FieldInsn`]: a displacement-width-resilient variant of `FieldDisp` that
//!   decodes the target x64 instruction (after stepping `insn_index` decoded instructions)
//!   instead of hardcoding `disp_at` and `size`, surviving `disp8` <-> `disp32` shifts.
//!
//! Pattern and string anchors can then move by `offset` bytes and optionally follow a
//! RIP-relative operand (`call rel32`, `mov rax, [rip+disp32]`, and so on) to reach
//! the real target.

use serde::{Deserialize, Serialize};

use crate::batch::BatchScanStats;
use crate::error::SigError;
use crate::pattern::{BytePattern, ScanError};
use crate::pe::PeImage;
use crate::registered::{self, Query, RegistryKey, RegistryVia};
use crate::rva::Rva;
use crate::x64;

pub(crate) const MAX_REPORTED: usize = 8;

/// Highest field offset a `field_offset` anchor may resolve to (1 MiB). Real objects are far
/// smaller; the bound catches a signature that read the wrong bytes.
pub const MAX_FIELD_OFFSET: u32 = 0x10_0000;

/// Highest vtable slot a signature may name. Real vtables are far smaller; the
/// bound catches typos before they reach pointer arithmetic.
pub const MAX_VTABLE_SLOT: u32 = 4096;

/// Highest decoded instruction index a [`Signature::FieldInsn`] may step forward from its anchor.
pub const MAX_FIELD_INSN_INDEX: u16 = 128;

/// Follows a RIP-relative 32-bit displacement found at the anchor.
///
/// `target = anchor + insn_len + i32_at(anchor + disp_at)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RipOperand {
    /// Offset of the `disp32` field from the anchor (for `E8 rel32` this is `1`).
    pub disp_at: u8,
    /// Length of the whole instruction, i.e. where RIP points when it executes.
    pub insn_len: u8,
}

/// One way of finding an anchor's address on a build the table does not list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Signature {
    /// Unique byte pattern in executable sections.
    Pattern {
        /// IDA-style pattern, e.g. `"48 89 5C 24 ?? 57 48 83 EC 20"`.
        pattern: BytePattern,
        /// Bytes to add to the match start to reach the anchor.
        #[serde(default, skip_serializing_if = "is_zero")]
        offset: i32,
        /// Optional RIP-relative operand to follow from the anchor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rip: Option<RipOperand>,
    },
    /// The single `lea reg, [rip+disp32]` that references a unique string.
    StringRef {
        /// Exact string contents (a NUL terminator is implied).
        string: String,
        /// Bytes to add to the `lea` instruction to reach the anchor.
        #[serde(default, skip_serializing_if = "is_zero")]
        offset: i32,
        /// Optional RIP-relative operand to follow from the anchor.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rip: Option<RipOperand>,
    },
    /// Slot `slot` of the primary vtable of an MSVC RTTI type.
    VtableSlot {
        /// Decorated RTTI type name, e.g. `.?AVPlayerCharacter@@`.
        type_name: String,
        /// Zero-based virtual method index.
        slot: u32,
    },
    /// The displacement of one instruction that reads or writes a field, found by a unique
    /// pattern (`pattern`) or the single `lea` of a unique string (`string`), then
    /// `offset` bytes away. Resolves to a field offset, not an address.
    FieldDisp {
        /// IDA-style pattern with the displacement bytes wildcarded.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<BytePattern>,
        /// A unique string whose `lea` is near the instruction (instead of `pattern`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        string: Option<String>,
        /// Bytes to add to the match (or the `lea`) to reach the instruction.
        #[serde(default, skip_serializing_if = "is_zero")]
        offset: i32,
        /// Offset of the displacement inside the instruction (`8B 81 disp32` is `2`).
        disp_at: u8,
        /// Displacement width: `1` (disp8, sign-extended) or `4` (disp32).
        size: u8,
    },
    /// Displacement-width-resilient field offset locator decoded from an x64 instruction.
    /// Survives offsets shifting across `0x00` / `0x7F` (`disp8`) <-> `0x80` (`disp32`)
    /// without hardcoding `disp_at` or `size`.
    FieldInsn {
        /// Unique byte pattern anchoring the instruction (or a preceding anchor instruction).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pattern: Option<BytePattern>,
        /// Unique string whose `lea` anchors the instruction.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        string: Option<String>,
        /// MSVC RTTI decorated type name (paired with `slot`) anchoring a virtual method.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        type_name: Option<String>,
        /// Zero-based virtual method slot index (paired with `type_name`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slot: Option<u32>,
        /// Byte offset from the anchor (pattern, string `lea`, or vtable target) to start decoding.
        #[serde(default, skip_serializing_if = "is_zero")]
        offset: i32,
        /// Zero-based decoded instruction index to step forward from `anchor + offset` before
        /// extracting the memory displacement (survives earlier instruction-length changes!).
        #[serde(default, skip_serializing_if = "is_zero_u16")]
        insn_index: u16,
        /// Optional expected x64 base register (`0..=15`, e.g. `1` = RCX). Fails closed if the
        /// decoded instruction uses a different base register or RIP-relative addressing.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_reg: Option<u8>,
    },
    /// The function that the game itself registers under `name`, read from the game's own
    /// list of names. See [`crate::registered`].
    RegisteredName {
        /// The name, or its hash as `0x...` when `key` is a hash.
        name: String,
        /// What the list uses as its key.
        #[serde(default, skip_serializing_if = "crate::registered::is_text")]
        key: RegistryKey,
        /// Other names in the same list, which identify the list.
        beside: Vec<String>,
        /// How the list pairs names with functions.
        via: RegistryVia,
    },
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(v: &i32) -> bool {
    *v == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

impl Signature {
    /// Short human-readable description used in error messages and reports.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Pattern { pattern, .. } => format!("pattern '{pattern}'"),
            Self::StringRef { string, .. } => format!("string ref \"{string}\""),
            Self::VtableSlot { type_name, slot } => format!("vtable {type_name}[{slot}]"),
            Self::FieldDisp {
                pattern, string, ..
            } => match (pattern, string) {
                (Some(p), _) => format!("field displacement at pattern '{p}'"),
                (None, Some(s)) => format!("field displacement near string \"{s}\""),
                (None, None) => "field displacement (no anchor)".to_owned(),
            },
            Self::FieldInsn {
                pattern,
                string,
                type_name,
                slot,
                ..
            } => match (pattern, string, type_name, slot) {
                (Some(p), None, None, None) => format!("field instruction at pattern '{p}'"),
                (None, Some(s), None, None) => format!("field instruction near string \"{s}\""),
                (None, None, Some(t), Some(sl)) => format!("field instruction in vtable {t}[{sl}]"),
                _ => "field instruction (invalid anchor)".to_owned(),
            },
            Self::RegisteredName { .. } => {
                Query::of(self).map_or_else(String::new, |q| q.describe())
            }
        }
    }

    /// `true` for signatures that resolve to a field offset rather than an RVA.
    #[must_use]
    pub const fn is_field(&self) -> bool {
        matches!(self, Self::FieldDisp { .. } | Self::FieldInsn { .. })
    }

    /// Resolves this signature against `image`, returning the target RVA.
    pub fn resolve(&self, image: &PeImage<'_>) -> Result<Rva, SigError> {
        match self {
            Self::Pattern {
                pattern,
                offset,
                rip,
            } => {
                let hit = scan_code_unique(image, pattern)?;
                apply(image, &self.describe(), hit, *offset, *rip)
            }
            Self::StringRef {
                string,
                offset,
                rip,
            } => {
                let text = find_unique_string(image, string)?;
                let lea = find_unique_lea_ref(image, string, text)?;
                apply(image, &self.describe(), lea, *offset, *rip)
            }
            Self::VtableSlot { type_name, slot } => resolve_vtable_slot(image, type_name, *slot),
            Self::FieldDisp {
                pattern,
                string,
                offset,
                disp_at,
                size,
            } => {
                let what = self.describe();
                let anchor = match (pattern, string) {
                    (Some(p), _) => scan_code_unique(image, p)?,
                    (None, Some(s)) => {
                        let text = find_unique_string(image, s)?;
                        find_unique_lea_ref(image, s, text)?
                    }
                    (None, None) => return Err(SigError::NotFound { what }),
                };
                read_field_disp(image, &what, anchor, *offset, *disp_at, *size)
            }
            Self::FieldInsn {
                offset,
                insn_index,
                base_reg,
                ..
            } => {
                let what = self.describe();
                let anchor = self
                    .code_anchor(image)
                    .ok_or_else(|| SigError::NotFound { what: what.clone() })??;
                read_field_insn(image, &what, anchor, *offset, *insn_index, *base_reg)
            }
            Self::RegisteredName { .. } => {
                let query: Vec<Query<'_>> = Query::of(self).into_iter().collect();
                registered::resolve_all(image, &query, &mut BatchScanStats::default())
                    .pop()
                    .unwrap_or_else(|| {
                        Err(SigError::NotFound {
                            what: self.describe(),
                        })
                    })
            }
        }
    }

    /// Where this signature matches before `offset` and `rip` are applied: the
    /// pattern's match start or the `lea` instruction. `None` for vtable slots and
    /// field signatures, which have no relocated target address. Used by patch repair
    /// to find the same spot on a new build.
    pub fn anchor(&self, image: &PeImage<'_>) -> Option<Result<Rva, SigError>> {
        match self {
            Self::Pattern { pattern, .. } => Some(scan_code_unique(image, pattern)),
            Self::StringRef { string, .. } => Some(
                find_unique_string(image, string)
                    .and_then(|text| find_unique_lea_ref(image, string, text)),
            ),
            // Field offsets are not addresses: patch repair does not move them.
            Self::VtableSlot { .. }
            | Self::FieldDisp { .. }
            | Self::FieldInsn { .. }
            | Self::RegisteredName { .. } => None,
        }
    }

    /// Resolves the underlying code anchor of a signature before `offset`, `rip`, or
    /// instruction stepping are applied.
    ///
    /// Unlike [`Self::anchor`], this also resolves the code anchor of [`Self::FieldDisp`]
    /// and [`Self::FieldInsn`] (pattern match, string `lea`, or vtable slot method RVA),
    /// returning `None` only for [`Self::VtableSlot`], [`Self::RegisteredName`] or malformed
    /// field signatures.
    pub fn code_anchor(&self, image: &PeImage<'_>) -> Option<Result<Rva, SigError>> {
        match self {
            Self::Pattern { .. }
            | Self::StringRef { .. }
            | Self::VtableSlot { .. }
            | Self::RegisteredName { .. } => self.anchor(image),
            Self::FieldDisp {
                pattern, string, ..
            } => match (pattern, string) {
                (Some(p), None) => Some(scan_code_unique(image, p)),
                (None, Some(s)) => Some(
                    find_unique_string(image, s)
                        .and_then(|text| find_unique_lea_ref(image, s, text)),
                ),
                _ => None,
            },
            Self::FieldInsn {
                pattern,
                string,
                type_name,
                slot,
                ..
            } => match (pattern, string, type_name, slot) {
                (Some(p), None, None, None) => Some(scan_code_unique(image, p)),
                (None, Some(s), None, None) => Some(
                    find_unique_string(image, s)
                        .and_then(|text| find_unique_lea_ref(image, s, text)),
                ),
                (None, None, Some(t), Some(sl)) => Some(resolve_vtable_slot(image, t, *sl)),
                _ => None,
            },
        }
    }

    /// The instruction whose displacement a [`Self::FieldDisp`] or [`Self::FieldInsn`]
    /// signature reads. `None` for other signatures and when it is not found on this image.
    #[must_use]
    pub fn field_site(&self, image: &PeImage<'_>) -> Option<Rva> {
        let (offset, steps) = match self {
            Self::FieldDisp { offset, .. } => (*offset, 0),
            Self::FieldInsn {
                offset, insn_index, ..
            } => (*offset, *insn_index),
            _ => return None,
        };
        let anchor = self.code_anchor(image)?.ok()?;
        let mut at = anchor.0.checked_add_signed(offset)?;
        for _ in 0..steps {
            let insn = x64::decode_insn(read_code_window(image, at)?)?;
            at = at.checked_add(u32::from(insn.len))?;
        }
        Some(Rva(at))
    }

    /// The `offset` and `rip` follow-up of a pattern or string signature.
    #[must_use]
    pub const fn follow(&self) -> Option<(i32, Option<RipOperand>)> {
        match self {
            Self::Pattern { offset, rip, .. } | Self::StringRef { offset, rip, .. } => {
                Some((*offset, *rip))
            }
            Self::VtableSlot { .. }
            | Self::FieldDisp { .. }
            | Self::FieldInsn { .. }
            | Self::RegisteredName { .. } => None,
        }
    }

    /// Checks static invariants (non-empty string, sane RIP operand).
    pub fn validate(&self) -> Result<(), String> {
        let check_rip = |rip: &Option<RipOperand>| match rip {
            Some(r) if usize::from(r.disp_at) + 4 > usize::from(r.insn_len) => Err(format!(
                "rip operand disp_at {} + 4 exceeds insn_len {}",
                r.disp_at, r.insn_len
            )),
            _ => Ok(()),
        };
        match self {
            Self::Pattern { pattern, rip, .. } => {
                validate_pattern(pattern)?;
                check_rip(rip)
            }
            Self::StringRef { string, rip, .. } => {
                validate_string(string)?;
                check_rip(rip)
            }
            Self::VtableSlot { type_name, slot } => validate_vtable(type_name, *slot),
            Self::FieldDisp {
                pattern,
                string,
                disp_at,
                size,
                ..
            } => {
                match (pattern, string) {
                    (Some(_), Some(_)) | (None, None) => {
                        return Err(
                            "field_disp needs exactly one of 'pattern' or 'string'".to_owned()
                        )
                    }
                    (Some(p), None) => validate_pattern(p)?,
                    (None, Some(s)) => validate_string(s)?,
                }
                if !matches!(size, 1 | 4) {
                    return Err(format!("field_disp size must be 1 or 4, not {size}"));
                }
                if *disp_at == 0 || *disp_at > 14 {
                    return Err(format!(
                        "field_disp disp_at {disp_at} is not inside an x64 instruction (1..=14)"
                    ));
                }
                Ok(())
            }
            Self::FieldInsn {
                pattern,
                string,
                type_name,
                slot,
                insn_index,
                base_reg,
                ..
            } => {
                match (pattern, string, type_name, slot) {
                    (Some(p), None, None, None) => validate_pattern(p)?,
                    (None, Some(s), None, None) => validate_string(s)?,
                    (None, None, Some(t), Some(sl)) => validate_vtable(t, *sl)?,
                    (None, None, Some(_), None) | (None, None, None, Some(_)) => {
                        return Err(
                            "field_insn vtable anchor requires both 'type_name' and 'slot'"
                                .to_owned(),
                        )
                    }
                    _ => {
                        return Err(
                            "field_insn needs exactly one anchor mode: 'pattern', 'string', or ('type_name' + 'slot')"
                                .to_owned(),
                        )
                    }
                }
                if *insn_index > MAX_FIELD_INSN_INDEX {
                    return Err(format!(
                        "field_insn insn_index {insn_index} exceeds {MAX_FIELD_INSN_INDEX}"
                    ));
                }
                if let Some(reg) = base_reg {
                    if *reg > 15 {
                        return Err(format!("field_insn base_reg {reg} must be 0..=15"));
                    }
                }
                Ok(())
            }
            Self::RegisteredName { .. } => Query::of(self).map_or(Ok(()), |q| q.validate()),
        }
    }
}

fn validate_pattern(pattern: &BytePattern) -> Result<(), String> {
    if pattern.len() < 5 {
        return Err(format!(
            "pattern '{pattern}' is shorter than 5 bytes and will not stay unique"
        ));
    }
    Ok(())
}

fn validate_string(string: &str) -> Result<(), String> {
    if string.len() < 4 {
        return Err(format!("string \"{string}\" is shorter than 4 bytes"));
    }
    if string.contains('\0') {
        return Err("string must not contain NUL".to_owned());
    }
    Ok(())
}

fn validate_vtable(type_name: &str, slot: u32) -> Result<(), String> {
    if !type_name.starts_with(".?A") || !type_name.ends_with("@@") {
        return Err(format!(
            "type_name '{type_name}' is not a decorated MSVC RTTI name (.?AV...@@)"
        ));
    }
    if slot > MAX_VTABLE_SLOT {
        return Err(format!("vtable slot {slot} exceeds {MAX_VTABLE_SLOT}"));
    }
    Ok(())
}

/// Reads up to 15 bytes from an executable section starting at `rva`.
fn read_code_window<'a>(image: &'a PeImage<'_>, rva: u32) -> Option<&'a [u8]> {
    let section = image.section_for(u64::from(rva))?;
    if !section.is_executable() {
        return None;
    }
    let bytes = image.section_bytes(section)?;
    let rel = (rva - section.virtual_address) as usize;
    let tail = bytes.get(rel..)?;
    Some(&tail[..tail.len().min(x64::MAX_INSN_LEN)])
}

/// Decodes `insn_index` instructions forward from `anchor + offset` and extracts the
/// non-RIP base-register displacement of the resulting instruction.
pub(crate) fn read_field_insn(
    image: &PeImage<'_>,
    what: &str,
    anchor: Rva,
    offset: i32,
    insn_index: u16,
    base_reg: Option<u8>,
) -> Result<Rva, SigError> {
    let oob = |rva: i64, expected| SigError::OutOfBounds {
        what: what.to_owned(),
        rva: rva as u64,
        expected,
    };
    if insn_index > MAX_FIELD_INSN_INDEX {
        return Err(oob(i64::from(insn_index), "a bounded insn_index (0..=128)"));
    }
    let start = i64::from(anchor.0) + i64::from(offset);
    let mut cur = u32::try_from(start).map_err(|_| oob(start, "the image"))?;

    for _ in 0..insn_index {
        let window = read_code_window(image, cur)
            .ok_or_else(|| oob(i64::from(cur), "an executable section"))?;
        let insn = x64::decode_insn(window)
            .ok_or_else(|| oob(i64::from(cur), "a valid x64 instruction"))?;
        cur = cur
            .checked_add(u32::from(insn.len))
            .ok_or_else(|| oob(i64::from(cur), "an executable section"))?;
    }

    let window =
        read_code_window(image, cur).ok_or_else(|| oob(i64::from(cur), "an executable section"))?;
    let target =
        x64::decode_insn(window).ok_or_else(|| oob(i64::from(cur), "a valid x64 instruction"))?;
    let mem = target
        .memory
        .ok_or_else(|| oob(i64::from(cur), "an instruction with a memory operand"))?;
    if mem.rip_relative {
        return Err(oob(i64::from(cur), "a non-RIP-relative memory operand"));
    }
    let actual_base = mem
        .base_reg
        .ok_or_else(|| oob(i64::from(cur), "a base-register memory operand"))?;
    if let Some(expected) = base_reg {
        if actual_base != expected {
            return Err(oob(i64::from(cur), "the expected base register"));
        }
    }
    match u32::try_from(mem.disp) {
        Ok(v) if v <= MAX_FIELD_OFFSET => Ok(Rva(v)),
        _ => Err(oob(i64::from(mem.disp), "a field offset (0..=0x100000)")),
    }
}

/// Reads the field displacement of the instruction at `anchor + offset`.
pub(crate) fn read_field_disp(
    image: &PeImage<'_>,
    what: &str,
    anchor: Rva,
    offset: i32,
    disp_at: u8,
    size: u8,
) -> Result<Rva, SigError> {
    let oob = |rva: i64, expected| SigError::OutOfBounds {
        what: what.to_owned(),
        rva: rva as u64,
        expected,
    };
    let at = i64::from(anchor.0) + i64::from(offset) + i64::from(disp_at);
    let at32 = u32::try_from(at).map_err(|_| oob(at, "the image"))?;
    if !image.is_code(u64::from(at32)) {
        return Err(oob(at, "an executable section"));
    }
    let bytes = image
        .read(Rva(at32), usize::from(size))
        .ok_or_else(|| oob(at, "the image"))?;
    let value = match size {
        1 => i64::from(bytes[0] as i8),
        _ => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
    };
    match u32::try_from(value) {
        Ok(v) if v <= MAX_FIELD_OFFSET => Ok(Rva(v)),
        _ => Err(oob(value, "a field offset (0..=0x100000)")),
    }
}

pub(crate) fn ambiguous(what: String, mut rvas: Vec<u32>) -> SigError {
    rvas.truncate(MAX_REPORTED);
    SigError::Ambiguous { what, rvas }
}

/// Scans all executable sections for `pattern`, requiring exactly one match overall.
pub fn scan_code_unique(image: &PeImage<'_>, pattern: &BytePattern) -> Result<Rva, SigError> {
    let what = format!("pattern '{pattern}'");
    let mut hits = Vec::new();
    for (section, bytes) in image.code_sections() {
        match pattern.scan_unique(bytes) {
            Ok(rel) => hits.push(section.virtual_address + rel as u32),
            Err(ScanError::Ambiguous(offsets)) => {
                hits.extend(
                    offsets
                        .iter()
                        .map(|&rel| section.virtual_address + rel as u32),
                );
            }
            Err(_) => {}
        }
        if hits.len() >= MAX_REPORTED {
            break;
        }
    }
    match hits.as_slice() {
        [] => Err(SigError::NotFound { what }),
        [only] => Ok(Rva(*only)),
        _ => Err(ambiguous(what, hits)),
    }
}

/// Most bytes the distance back to a function's start may have changed since the signature
/// was made, for a short distance. A longer one may change by a quarter of itself.
const MAX_ENTRY_DRIFT: u32 = 16;

/// Corrects a signature that goes back from code inside a function to that function's start
/// (`offset` below zero), when an update changed the code in between.
///
/// The stored distance then ends a few bytes away from the real start: inside the function,
/// or in the padding before it. The exception directory of the running build knows the real
/// start, so use it.
fn entry_of_containing_function(image: &PeImage<'_>, anchor: Rva, offset: i32, at: Rva) -> Entry {
    if offset >= 0 || !image.is_code(at.0.into()) || image.function_start(at.0) == Some(at) {
        return Entry::AsStored;
    }
    let Some(start) = image.function_start(anchor.0) else {
        return Entry::AsStored;
    };
    let drift = start.0.abs_diff(at.0);
    if drift <= MAX_ENTRY_DRIFT.max(offset.unsigned_abs() / 4) {
        Entry::Moved(start)
    } else {
        Entry::TooFar
    }
}

/// What [`entry_of_containing_function`] makes of a stored distance.
enum Entry {
    /// The address is a function start in the exception directory, or `anchor` has no
    /// exception data (a leaf function) to check it against.
    AsStored,
    /// The code in between changed a little: the function really starts here.
    Moved(Rva),
    /// The distance changed too much. The anchor may now sit in another function that the
    /// compiler merged the old one into, so neither address can be trusted.
    TooFar,
}

pub(crate) fn apply(
    image: &PeImage<'_>,
    what: &str,
    anchor: Rva,
    offset: i32,
    rip: Option<RipOperand>,
) -> Result<Rva, SigError> {
    let oob = |rva: i64, expected| SigError::OutOfBounds {
        what: what.to_owned(),
        rva: rva as u64,
        expected,
    };
    let at = i64::from(anchor.0) + i64::from(offset);
    let at = u32::try_from(at).map_err(|_| oob(at, "the image"))?;
    let Some(rip) = rip else {
        return match entry_of_containing_function(image, anchor, offset, Rva(at)) {
            Entry::AsStored => Ok(Rva(at)),
            Entry::Moved(start) => Ok(start),
            Entry::TooFar => Err(oob(
                at.into(),
                "the range its function start may have moved in",
            )),
        };
    };
    let disp_rva = at
        .checked_add(u32::from(rip.disp_at))
        .map(Rva)
        .ok_or_else(|| oob(at.into(), "the image"))?;
    let disp = image
        .read_i32(disp_rva)
        .ok_or_else(|| oob(i64::from(disp_rva.0), "the image"))?;
    let target = i64::from(at) + i64::from(rip.insn_len) + i64::from(disp);
    let target_u32 = u32::try_from(target).map_err(|_| oob(target, "the image"))?;
    if image.section_for(u64::from(target_u32)).is_none() {
        return Err(oob(target, "any section"));
    }
    Ok(Rva(target_u32))
}

/// Returns up to `limit` offsets where `needle` occurs and `accept(offset)` holds.
/// The filter runs inside the scan, so rejected matches never use up the limit.
fn find_all(
    haystack: &[u8],
    needle: &[u8],
    limit: usize,
    accept: impl Fn(usize) -> bool,
) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || haystack.len() < needle.len() {
        return out;
    }
    let window = &haystack[..=haystack.len() - needle.len()];
    for start in memchr::memchr_iter(needle[0], window) {
        if &haystack[start..start + needle.len()] == needle && accept(start) {
            out.push(start);
            if out.len() >= limit {
                break;
            }
        }
    }
    out
}

/// Finds the single NUL-terminated occurrence of `text` in data sections.
fn find_unique_string(image: &PeImage<'_>, text: &str) -> Result<Rva, SigError> {
    let what = format!("string \"{text}\"");
    let mut needle = text.as_bytes().to_vec();
    needle.push(0);
    let mut hits = Vec::new();
    let use_memmem = !text.contains('\0');
    let finder = use_memmem.then(|| memchr::memmem::Finder::new(&needle));
    for (section, bytes) in image.data_sections() {
        // Require a string start: previous byte is NUL or the section start. Filtering
        // inside the scan keeps suffix matches ("OnApplyDamage") from hiding the real one.
        if let Some(ref f) = finder {
            for rel in f.find_iter(bytes) {
                if rel == 0 || bytes[rel - 1] == 0 {
                    hits.push(section.virtual_address + rel as u32);
                    if hits.len() >= MAX_REPORTED {
                        break;
                    }
                }
            }
        } else {
            let starts = find_all(bytes, &needle, MAX_REPORTED, |rel| {
                rel == 0 || bytes[rel - 1] == 0
            });
            for rel in starts {
                hits.push(section.virtual_address + rel as u32);
            }
        }
        if hits.len() >= MAX_REPORTED {
            break;
        }
    }
    match hits.as_slice() {
        [] => Err(SigError::NotFound { what }),
        [only] => Ok(Rva(*only)),
        _ => Err(ambiguous(what, hits)),
    }
}

/// Finds the single `lea r64, [rip+disp32]` (REX.W `8D /r`, mod=00 rm=101) that
/// references `target`.
fn find_unique_lea_ref(image: &PeImage<'_>, text: &str, target: Rva) -> Result<Rva, SigError> {
    let what = format!("lea reference to string \"{text}\"");
    let mut hits = Vec::new();
    for (section, bytes) in image.code_sections() {
        if bytes.len() < 7 {
            continue;
        }
        // The `0x8D` opcode sits at `i + 1` where `i` is in `0..=(bytes.len() - 7)`,
        // so `j = i + 1` lies in `1..=(bytes.len() - 6)`.
        let opcode_window = &bytes[1..=bytes.len() - 6];
        for rel in memchr::memchr_iter(0x8D, opcode_window) {
            let i = rel;
            if matches!(bytes[i], 0x48 | 0x4C) && bytes[i + 2] & 0xC7 == 0x05 {
                let disp =
                    i32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);
                let insn = i64::from(section.virtual_address) + i as i64;
                if insn + 7 + i64::from(disp) == i64::from(target.0) {
                    hits.push(insn as u32);
                    if hits.len() >= MAX_REPORTED {
                        break;
                    }
                }
            }
        }
        if hits.len() >= MAX_REPORTED {
            break;
        }
    }
    match hits.as_slice() {
        [] => Err(SigError::NotFound { what }),
        [only] => Ok(Rva(*only)),
        _ => Err(ambiguous(what, hits)),
    }
}

/// Resolves slot `slot` of the primary vtable of RTTI type `type_name` (MSVC x64).
///
/// x64 layout: `TypeDescriptor { pVFTable: u64, spare: u64, name: [u8] }`, and
/// `CompleteObjectLocator { signature: u32 = 1, offset: u32, cdOffset: u32,
/// pTypeDescriptor: rva32, pClassDescriptor: rva32, pSelf: rva32 }`. The vtable is
/// preceded by an absolute pointer to its locator.
fn resolve_vtable_slot(image: &PeImage<'_>, type_name: &str, slot: u32) -> Result<Rva, SigError> {
    let what = format!("vtable {type_name}[{slot}]");
    let vtable = find_vtable(image, type_name)?.0;
    vtable_slot_target(image, &what, vtable, slot)
}

pub(crate) fn find_vtable_from_name(
    image: &PeImage<'_>,
    type_name: &str,
    name: Result<Rva, SigError>,
) -> Result<Rva, SigError> {
    let name = name.map_err(|e| match e {
        SigError::NotFound { .. } => SigError::NotFound {
            what: format!("RTTI type descriptor {type_name}"),
        },
        other => other,
    })?;
    let type_descriptor = name.0.checked_sub(16).ok_or_else(|| SigError::NotFound {
        what: format!("RTTI type descriptor {type_name}"),
    })?;

    // Find the complete object locator for the primary (offset 0) vtable.
    let mut locators = Vec::new();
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
            if word(0) == 1 && word(4) == 0 && word(12) == type_descriptor && word(20) == here {
                locators.push(here);
            }
            i += 4;
        }
    }
    let locator = match locators.as_slice() {
        [] => {
            return Err(SigError::NotFound {
                what: format!("complete object locator for {type_name}"),
            })
        }
        [only] => *only,
        _ => {
            return Err(ambiguous(
                format!("complete object locator for {type_name}"),
                locators,
            ))
        }
    };

    // Find the vtable: the slot right after an absolute pointer to the locator.
    let locator_va = image.image_base().wrapping_add(u64::from(locator));
    let mut vtables = Vec::new();
    for (section, bytes) in image.data_sections() {
        let mut i = 0usize;
        while i + 8 <= bytes.len() {
            let mut q = [0u8; 8];
            q.copy_from_slice(&bytes[i..i + 8]);
            if u64::from_le_bytes(q) == locator_va {
                vtables.push(section.virtual_address + i as u32 + 8);
            }
            i += 8;
        }
    }
    let vtable = match vtables.as_slice() {
        [] => {
            return Err(SigError::NotFound {
                what: format!("vtable for {type_name}"),
            })
        }
        [only] => *only,
        _ => return Err(ambiguous(format!("vtable for {type_name}"), vtables)),
    };
    Ok(Rva(vtable))
}

/// Finds the primary vtable of MSVC RTTI type `type_name` (for example
/// `.?AVPlayer@@`): the unique type descriptor, its unique complete object locator
/// with offset 0, and the unique vtable that follows a pointer to that locator.
pub fn find_vtable(image: &PeImage<'_>, type_name: &str) -> Result<Rva, SigError> {
    let name = find_unique_string(image, type_name);
    find_vtable_from_name(image, type_name, name)
}

/// Reads slot `slot` of the vtable at `vtable` and checks it points into code.
pub fn vtable_slot_target(
    image: &PeImage<'_>,
    what: &str,
    vtable: u32,
    slot: u32,
) -> Result<Rva, SigError> {
    let what = what.to_owned();
    let slot_rva = slot
        .checked_mul(8)
        .and_then(|bytes| vtable.checked_add(bytes))
        .map(Rva)
        .ok_or_else(|| SigError::OutOfBounds {
            what: what.clone(),
            rva: u64::from(vtable) + u64::from(slot) * 8,
            expected: "the vtable's section",
        })?;
    let pointer = image
        .read_u64(slot_rva)
        .ok_or_else(|| SigError::OutOfBounds {
            what: what.clone(),
            rva: u64::from(slot_rva.0),
            expected: "the vtable's section",
        })?;
    let target = pointer.wrapping_sub(image.image_base());
    if target > u64::from(u32::MAX) || !image.is_code(target) {
        return Err(SigError::OutOfBounds {
            what,
            rva: target,
            expected: "an executable section",
        });
    }
    Ok(Rva(target as u32))
}
