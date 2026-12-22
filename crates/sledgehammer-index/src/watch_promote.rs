//! Shared hardware watchpoint protocol data types and watchpoint-to-`FieldInsn` promotion.
//!
//! Platform-neutral and `unsafe`-free so `sledgehammer-recorder`, `sledgehammer-goals`,
//! `sledgehammer-discover`, and `sledgehammer-mcp` share one canonical implementation without
//! circular crate dependencies.
//!
//! A recorded hit proves the locator: this instruction touched the watched bytes through
//! `[object + offset]`. It proves nothing about the semantic label, so every promotion writes
//! the label at [`Evidence::AiProposed`]. Use [`promote_recorded_hit`]: it promotes only what
//! the game reported and checks that the EXE on disk says the same.

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pattern::BytePattern;
use sledgehammer_scan::sig::{scan_code_unique, MAX_FIELD_INSN_INDEX};
use sledgehammer_scan::x64::{self, DecodedInsn};
use sledgehammer_scan::{is_valid_sha256, PeImage, Rva, Signature, MAX_FIELD_OFFSET};

use crate::leaf;
use crate::naming::Evidence;
use crate::watch_observation::{validate_access, validate_domain, validate_id};
pub use crate::watch_observation::{
    WatchpointObservation, WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
    WATCHPOINT_OBSERVATION_SCHEMA_V1,
};

/// Default Windows named-pipe name (without the `\\.\pipe\` prefix) opened by the live recorder.
pub const PIPE_NAME: &str = "sledgehammer-live";

/// Number of hardware debug-register watchpoint slots an x64 CPU provides (`DR0..=DR3`).
pub const WATCH_SLOTS: usize = 4;

/// Maximum instructions decoded linearly within a single `.pdata` entry.
const MAX_FUNCTION_INSNS: usize = 16_384;

/// Maximum trailing instructions after `insn_rva` considered when building a spanning pattern.
const MAX_TRAILING_INSNS: usize = 16;

/// Maximum byte length of a generated pattern window.
const MAX_PATTERN_BYTES: usize = 64;

/// Minimum number of concrete (non-wildcard) bytes required in a generated pattern.
const MIN_CONCRETE_BYTES: usize = 3;

/// Scalar value representation scanned or decoded over the live watchpoint pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchValueType {
    /// Unsigned 8-bit integer.
    U8,
    /// Signed 16-bit integer.
    I16,
    /// Signed 32-bit integer.
    I32,
    /// Signed 64-bit integer.
    I64,
    /// 32-bit IEEE float.
    F32,
    /// 64-bit IEEE float.
    F64,
}

impl WatchValueType {
    /// Stable snake_case identifier matching `memscan::ValueType`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }

    /// Parses a CLI/JSON scalar type string.
    ///
    /// # Errors
    /// Rejects unsupported types.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "u8" => Ok(Self::U8),
            "i16" => Ok(Self::I16),
            "i32" => Ok(Self::I32),
            "i64" => Ok(Self::I64),
            "f32" => Ok(Self::F32),
            "f64" => Ok(Self::F64),
            other => Err(format!(
                "unknown value type '{other}' (expected u8, i16, i32, i64, f32, or f64)"
            )),
        }
    }

    /// Size in bytes (also the required hardware watchpoint alignment).
    #[must_use]
    pub const fn size(self) -> u8 {
        match self {
            Self::U8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }

    /// Decodes a little-endian value from `raw_bits` into `f64` for display.
    #[must_use]
    pub fn decode_bits(self, raw_bits: u64) -> f64 {
        let b = raw_bits.to_le_bytes();
        #[allow(clippy::cast_precision_loss)]
        match self {
            Self::U8 => f64::from(b[0]),
            Self::I16 => f64::from(i16::from_le_bytes([b[0], b[1]])),
            Self::I32 => f64::from(i32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            Self::I64 => i64::from_le_bytes(b) as f64,
            Self::F32 => f64::from(f32::from_le_bytes([b[0], b[1], b[2], b[3]])),
            Self::F64 => f64::from_le_bytes(b),
        }
    }
}

/// What a hardware watchpoint fires on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WatchKind {
    /// Writes only.
    #[default]
    Write,
    /// Reads and writes.
    Access,
}

/// One address to watch with a hardware debug register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchSpec {
    /// Address in the game process, aligned to `len`.
    pub addr: u64,
    /// 1, 2, 4 or 8 bytes.
    pub len: u8,
    /// Writes or any access.
    #[serde(default)]
    pub kind: WatchKind,
}

impl WatchSpec {
    /// Why the CPU cannot watch this, if it cannot.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        if !matches!(self.len, 1 | 2 | 4 | 8) {
            return Some(format!("len {} must be 1, 2, 4 or 8", self.len));
        }
        if self.addr == 0 || !self.addr.is_multiple_of(u64::from(self.len)) {
            return Some(format!(
                "address {:#x} must be non-zero and aligned to {}",
                self.addr, self.len
            ));
        }
        None
    }
}

/// How the accessing instruction addressed the watched value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessForm {
    /// `[reg + offset]`: a field of an object (a class when `class` is set).
    Field,
    /// `[base + index * scale + offset]`: an element of an array.
    Array,
    /// `[rip + d]`: a global in the game module.
    Global,
    /// Anything else (string instructions, absolute addresses).
    Other,
}

/// The instruction that touched a watched value, decoded by the live recorder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// RVA of the instruction.
    pub insn_rva: u32,
    /// The instruction in Intel syntax.
    pub text: String,
    /// The addressing form.
    pub form: AccessForm,
    /// Base register and its value at the first hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<(String, u64)>,
    /// Index register and its value at the first hit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<(String, u64)>,
    /// Index scale (1 when there is no index).
    pub scale: u32,
    /// Displacement: the field offset for [`AccessForm::Field`].
    pub offset: i64,
    /// For [`AccessForm::Global`]: the global's RVA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_rva: Option<u32>,
    /// For [`AccessForm::Field`]: the object's class (decorated RTTI name), when its
    /// first pointer is a vtable of the game module.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// That vtable's RVA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtable_rva: Option<u32>,
}

/// Classifies a memory operand. `base` is `None` for RIP-relative or absolute forms.
#[must_use]
pub fn access_form(rip_relative: bool, has_base: bool, has_index: bool) -> AccessForm {
    match (rip_relative, has_base, has_index) {
        (true, _, _) => AccessForm::Global,
        (false, true, false) => AccessForm::Field,
        (false, _, true) => AccessForm::Array,
        _ => AccessForm::Other,
    }
}

/// One access the game reported at an armed watchpoint, kept by whoever relays the
/// live link so that a promotion can only refer to something that was observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedHit {
    /// The address the watchpoint was armed on (from the game's own watch state).
    pub watched_addr: u64,
    /// Bytes watched (1, 2, 4 or 8).
    pub watched_len: u8,
    /// What the watch was armed for.
    pub kind: WatchKind,
    /// Times this instruction touched the watched bytes.
    pub count: u64,
    /// The instruction as the game decoded it at the hit.
    pub access: Access,
    /// The game session the hit came from (process id and module base), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

/// x64 general-purpose register names by encoding (`0..=15`), as the game reports them.
const GPR_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// The access word an observation records for a watch kind.
#[must_use]
pub const fn watch_kind_word(kind: WatchKind) -> &'static str {
    match kind {
        WatchKind::Write => "write",
        WatchKind::Access => "access",
    }
}

/// Promotes an access the game recorded into a [`WatchpointObservation`].
///
/// Every check must hold, each with its own message: the access is a field of an
/// object (`[base + offset]`, no index register, not RIP-relative); base value plus
/// offset is exactly the watched address, so a wider access that merely overlaps the
/// watch (another field) is refused; the instruction decoded from the EXE on disk has
/// the same base register, displacement and width as what the game ran. On a protected
/// build the file differs from memory, and the promotion is refused with a message that
/// says so.
///
/// The observation's label is written at [`Evidence::AiProposed`]: the hit proves where
/// the field is, not what it is.
///
/// # Errors
/// Returns a message naming the first check that failed. Nothing is written.
pub fn promote_recorded_hit(
    image: &PeImage<'_>,
    exe_sha256: &str,
    id: &str,
    domain: Option<&str>,
    hit: &RecordedHit,
) -> Result<WatchpointObservation, String> {
    let a = &hit.access;
    match a.form {
        AccessForm::Field => {}
        AccessForm::Array => {
            return Err(format!(
                "the recorded access at 0x{:X} indexes an array ([base + index*scale + offset]): \
                 its displacement is not a field offset",
                a.insn_rva
            ))
        }
        AccessForm::Global => {
            return Err(format!(
                "the recorded access at 0x{:X} is a global of the EXE, not a field of an object",
                a.insn_rva
            ))
        }
        AccessForm::Other => {
            return Err(format!(
                "the recorded access at 0x{:X} is not of the form [object + offset]",
                a.insn_rva
            ))
        }
    }
    if a.index.is_some() {
        return Err(format!(
            "the recorded access at 0x{:X} has an index register: its displacement is not a field offset",
            a.insn_rva
        ));
    }
    let (base_name, base_value) = a.base.as_ref().ok_or_else(|| {
        format!(
            "the recorded access at 0x{:X} has no base register",
            a.insn_rva
        )
    })?;
    if !matches!(hit.watched_len, 1 | 2 | 4 | 8) {
        return Err(format!(
            "watched length {} is not 1, 2, 4 or 8",
            hit.watched_len
        ));
    }
    let touched = base_value.wrapping_add_signed(a.offset);
    if touched != hit.watched_addr {
        return Err(format!(
            "the instruction touched {touched:#x}, the watch is on {:#x}: \
             it overlaps the watched bytes but is another field",
            hit.watched_addr
        ));
    }
    let hit_count = u32::try_from(hit.count).unwrap_or(u32::MAX).max(1);
    let mut obs = promote_watchpoint_hit(
        image,
        exe_sha256,
        id,
        domain,
        a.insn_rva,
        watch_kind_word(hit.kind),
        hit_count,
    )?;
    let disk_base = decoded_base_register(image, a.insn_rva)?;
    if i64::from(obs.offset) != a.offset || !disk_base.eq_ignore_ascii_case(base_name) {
        return Err(format!(
            "the instruction in the EXE file at 0x{:X} ([{disk_base} + {:#x}]) does not match what the \
             game ran ([{base_name} + {:#x}]); a protected build keeps different bytes on disk. \
             Nothing was promoted",
            a.insn_rva, obs.offset, a.offset
        ));
    }
    if obs.width != u32::from(hit.watched_len) {
        return Err(format!(
            "the instruction accesses {} bytes and the watch covers {}: \
             it is another field, or a wider value that contains the watched one",
            obs.width, hit.watched_len
        ));
    }
    obs.watched_len = Some(hit.watched_len);
    obs.owner_class = a.class.clone();
    obs.owner_vtable_rva = a.vtable_rva;
    obs.session_ids = hit.session.iter().cloned().collect();
    obs.validate()?;
    Ok(obs)
}

/// The function the instruction at `insn_rva` belongs to, and the code to decode up to it:
/// its `.pdata` entry, or a whole leaf function, which has no entry.
fn code_around(image: &PeImage<'_>, insn_rva: u32) -> Result<(Rva, u32, u32), String> {
    let Some(rf) = image.runtime_function_for(insn_rva) else {
        return leaf::around(image, insn_rva)
            .map(|f| (Rva(f.start), f.start, f.end))
            .ok_or_else(|| {
                format!(
                    "insn_rva 0x{insn_rva:X} is not inside a valid .pdata function, nor in a \
                     leaf function that can be told from the code around it"
                )
            });
    };
    let fn_rva = image
        .function_start(insn_rva)
        .ok_or_else(|| format!("insn_rva 0x{insn_rva:X} is not inside a valid .pdata function"))?;
    if !image.is_code(u64::from(rf.begin)) {
        return Err(format!(
            "the .pdata entry of insn_rva 0x{insn_rva:X} starts outside code, at 0x{:X}",
            rf.begin
        ));
    }
    Ok((fn_rva, rf.begin, rf.end))
}

fn decoded_base_register(image: &PeImage<'_>, insn_rva: u32) -> Result<&'static str, String> {
    let (_, begin, end) = code_around(image, insn_rva)?;
    let (insns, idx) = decode_function_to_site(image, begin, end, insn_rva)?;
    insns[idx]
        .1
        .memory
        .and_then(|m| m.base_reg)
        .and_then(|r| GPR_NAMES.get(usize::from(r)).copied())
        .ok_or_else(|| format!("instruction at 0x{insn_rva:X} has no base register"))
}

/// Builds a [`WatchpointObservation`] for the instruction at `insn_rva` in `image`, with
/// a unique [`Signature::FieldInsn`] locator.
///
/// # Errors
/// Returns a descriptive error string when validation, decoding, or locator synthesis fails.
pub fn promote_watchpoint_hit(
    image: &PeImage<'_>,
    exe_sha256: &str,
    id: &str,
    domain: Option<&str>,
    insn_rva: u32,
    access: &str,
    hit_count: u32,
) -> Result<WatchpointObservation, String> {
    if !is_valid_sha256(exe_sha256) {
        return Err(format!(
            "invalid exe_sha256 '{exe_sha256}': expected 64 lowercase hex digits"
        ));
    }
    validate_id(id)?;
    if let Some(d) = domain {
        validate_domain(d)?;
    }
    validate_access(access)?;
    if hit_count == 0 {
        return Err("hit_count must be at least 1".to_owned());
    }
    if !image.is_code(u64::from(insn_rva)) {
        return Err(format!(
            "insn_rva 0x{insn_rva:X} is not in an executable PE section"
        ));
    }

    let (fn_rva, begin, end) = code_around(image, insn_rva)?;
    let (insns, target_idx) = decode_function_to_site(image, begin, end, insn_rva)?;
    let target = insns[target_idx].1;
    let mem = target
        .memory
        .ok_or_else(|| format!("instruction at 0x{insn_rva:X} does not carry a memory operand"))?;
    if mem.rip_relative {
        return Err(format!(
            "instruction at 0x{insn_rva:X} uses RIP-relative addressing, not a struct field offset"
        ));
    }
    if mem.index_reg.is_some() {
        return Err(format!(
            "instruction at 0x{insn_rva:X} indexes an array ([base + index*scale + disp]); \
             its displacement is not a field offset"
        ));
    }
    let base_reg = mem
        .base_reg
        .ok_or_else(|| format!("instruction at 0x{insn_rva:X} has no base register"))?;
    let offset = u32::try_from(mem.disp)
        .ok()
        .filter(|&v| v <= MAX_FIELD_OFFSET)
        .ok_or_else(|| {
            format!(
                "instruction at 0x{insn_rva:X} has out-of-range displacement {}",
                mem.disp
            )
        })?;

    let insn_bytes = image
        .read(Rva(insn_rva), usize::from(target.len))
        .ok_or_else(|| format!("cannot read instruction bytes at 0x{insn_rva:X}"))?;
    let width = infer_memory_access_width(insn_bytes).ok_or_else(|| {
        format!("cannot determine memory access width for instruction at 0x{insn_rva:X}")
    })?;

    let signature = build_unique_field_insn(image, &insns, target_idx, base_reg, offset)
        .ok_or_else(|| {
            format!(
                "could not synthesize a unique FieldInsn locator for 0x{insn_rva:X} in function 0x{:X}",
                fn_rva.0
            )
        })?;

    let obs = WatchpointObservation {
        id: id.to_owned(),
        domain: domain.map(str::to_owned),
        fn_rva: fn_rva.0,
        insn_rva,
        offset,
        width,
        access: access.to_owned(),
        hit_count,
        signature,
        watched_len: None,
        owner_class: None,
        owner_vtable_rva: None,
        sessions: 1,
        session_ids: Vec::new(),
        label_evidence: Evidence::AiProposed,
        label_reason: None,
    };
    obs.validate()?;
    Ok(obs)
}

fn read_code_window_bounded<'a>(
    image: &'a PeImage<'_>,
    cur: u32,
    limit_end: u32,
) -> Option<&'a [u8]> {
    if cur >= limit_end {
        return None;
    }
    let section = image.section_for(u64::from(cur))?;
    if !section.is_executable() {
        return None;
    }
    let bytes = image.section_bytes(section)?;
    let rel = usize::try_from(cur.checked_sub(section.virtual_address)?).ok()?;
    let tail = bytes.get(rel..)?;
    let max_in_rf = usize::try_from(limit_end - cur).ok()?;
    let take = tail.len().min(max_in_rf).min(x64::MAX_INSN_LEN);
    (take > 0).then_some(&tail[..take])
}

fn decode_function_to_site(
    image: &PeImage<'_>,
    start_rva: u32,
    end_rva: u32,
    target_rva: u32,
) -> Result<(Vec<(u32, DecodedInsn)>, usize), String> {
    let mut cur = start_rva;
    let mut insns = Vec::new();
    let mut target_idx: Option<usize> = None;

    for _ in 0..MAX_FUNCTION_INSNS {
        let Some(window) = read_code_window_bounded(image, cur, end_rva) else {
            break;
        };
        if target_idx.is_some() && window[0] == 0xCC {
            break;
        }
        let decoded = x64::decode_insn(window).ok_or_else(|| {
            format!("invalid x64 instruction at 0x{cur:X} while decoding from 0x{start_rva:X}")
        })?;
        let idx = insns.len();
        insns.push((cur, decoded));
        if cur == target_rva {
            target_idx = Some(idx);
        } else if target_idx.is_none() && cur > target_rva {
            return Err(format!(
                "insn_rva 0x{target_rva:X} does not lie on an instruction boundary (decoded past at 0x{cur:X})"
            ));
        }

        cur = cur
            .checked_add(u32::from(decoded.len))
            .ok_or("instruction address overflow")?;

        if let Some(t_idx) = target_idx {
            let after_count = idx - t_idx;
            let is_stop = matches!(window[0], 0xC2 | 0xC3 | 0xCB | 0xCF);
            if is_stop || after_count >= MAX_TRAILING_INSNS {
                break;
            }
        }
    }

    let Some(idx) = target_idx else {
        return Err(format!(
            "insn_rva 0x{target_rva:X} not reached decoding linearly from 0x{start_rva:X}"
        ));
    };
    Ok((insns, idx))
}

fn build_unique_field_insn(
    image: &PeImage<'_>,
    insns: &[(u32, DecodedInsn)],
    k: usize,
    base_reg: u8,
    expected_offset: u32,
) -> Option<Signature> {
    if k > 0 && k <= usize::from(MAX_FIELD_INSN_INDEX) {
        for b in 0..k {
            if let Some(sig) = try_window_field_insn(
                image,
                insns,
                0,
                b,
                None,
                k as u16,
                base_reg,
                expected_offset,
            ) {
                return Some(sig);
            }
        }
    }

    if k > 1 {
        let min_a = k.saturating_sub(usize::from(MAX_FIELD_INSN_INDEX)).max(1);
        let mut windows: Vec<(usize, usize, u32)> = Vec::new();
        for a in min_a..k {
            for b in a..k {
                let start = insns[a].0;
                let end = insns[b].0 + u32::from(insns[b].1.len);
                let span = end.saturating_sub(start);
                if (5..=MAX_PATTERN_BYTES as u32).contains(&span) {
                    windows.push((a, b, span));
                }
            }
        }
        windows.sort_by_key(|&(a, b, span)| (b - a, span, a));
        for (a, b, _) in windows {
            let Ok(insn_index) = u16::try_from(k - a) else {
                continue;
            };
            if let Some(sig) = try_window_field_insn(
                image,
                insns,
                a,
                b,
                None,
                insn_index,
                base_reg,
                expected_offset,
            ) {
                return Some(sig);
            }
        }
    }

    let min_a = k.saturating_sub(usize::from(MAX_FIELD_INSN_INDEX));
    let mut span_windows: Vec<(usize, usize, u32)> = Vec::new();
    for a in min_a..=k {
        for b in k..insns.len() {
            let start = insns[a].0;
            let end = insns[b].0 + u32::from(insns[b].1.len);
            let span = end.saturating_sub(start);
            if (5..=MAX_PATTERN_BYTES as u32).contains(&span) {
                span_windows.push((a, b, span));
            }
        }
    }
    span_windows.sort_by_key(|&(a, b, span)| (usize::from(a != 0), b - a, span, a));
    for (a, b, _) in span_windows {
        let Ok(insn_index) = u16::try_from(k - a) else {
            continue;
        };
        if let Some(sig) = try_window_field_insn(
            image,
            insns,
            a,
            b,
            Some(k),
            insn_index,
            base_reg,
            expected_offset,
        ) {
            return Some(sig);
        }
    }

    None
}

#[allow(clippy::too_many_arguments)]
fn try_window_field_insn(
    image: &PeImage<'_>,
    insns: &[(u32, DecodedInsn)],
    a: usize,
    b: usize,
    mask_disp_at_idx: Option<usize>,
    insn_index: u16,
    base_reg: u8,
    expected_offset: u32,
) -> Option<Signature> {
    let start_rva = insns[a].0;
    let end_rva = insns[b].0.checked_add(u32::from(insns[b].1.len))?;
    let span = usize::try_from(end_rva.checked_sub(start_rva)?).ok()?;
    if !(5..=MAX_PATTERN_BYTES).contains(&span) {
        return None;
    }

    let mut tokens: Vec<Option<u8>> = Vec::with_capacity(span);
    for (idx, &(insn_rva, decoded)) in insns.iter().enumerate().take(b + 1).skip(a) {
        let len = usize::from(decoded.len);
        let bytes = image.read(Rva(insn_rva), len)?;
        let mut mask = vec![true; len];
        let mask_target_disp = mask_disp_at_idx == Some(idx);
        apply_insn_operand_masks(bytes, &decoded, mask_target_disp, &mut mask);
        for (&byte, keep) in bytes.iter().zip(mask) {
            tokens.push(keep.then_some(byte));
        }
    }

    while tokens.last().is_some_and(Option::is_none) {
        tokens.pop();
    }
    let concrete = tokens.iter().filter(|t| t.is_some()).count();
    if tokens.len() < 5 || concrete < MIN_CONCRETE_BYTES {
        return None;
    }

    let pattern_text = tokens
        .iter()
        .map(|t| match t {
            Some(byte) => format!("{byte:02X}"),
            None => "??".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ");
    let pattern = BytePattern::parse(&pattern_text).ok()?;
    if scan_code_unique(image, &pattern).ok() != Some(Rva(start_rva)) {
        return None;
    }

    let sig = Signature::FieldInsn {
        pattern: Some(pattern),
        string: None,
        type_name: None,
        slot: None,
        offset: 0,
        insn_index,
        base_reg: Some(base_reg),
    };
    if sig.validate().is_ok() && sig.resolve(image) == Ok(Rva(expected_offset)) {
        Some(sig)
    } else {
        None
    }
}

fn apply_insn_operand_masks(
    bytes: &[u8],
    decoded: &DecodedInsn,
    mask_field_disp: bool,
    mask: &mut [bool],
) {
    let len = bytes.len();
    if let Some(mem) = decoded.memory {
        if (mem.rip_relative || mask_field_disp) && mem.disp_size > 0 {
            let start = usize::from(mem.disp_offset);
            let end = start.saturating_add(usize::from(mem.disp_size)).min(len);
            if let Some(span) = mask.get_mut(start..end) {
                span.fill(false);
            }
        }
    }

    let mut pos = 0usize;
    while pos < len && is_legacy_prefix(bytes[pos]) {
        pos += 1;
    }
    if pos >= len {
        return;
    }
    if matches!(bytes[pos], 0x62 | 0xC4 | 0xC5) {
        return;
    }
    let mut rex_w = false;
    if (0x40..=0x4F).contains(&bytes[pos]) {
        rex_w = (bytes[pos] & 0x08) != 0;
        pos += 1;
        if pos >= len {
            return;
        }
    }
    let op = bytes[pos];
    if matches!(op, 0xE8 | 0xE9) && len.saturating_sub(pos) >= 5 {
        let start = pos + 1;
        let end = (start + 4).min(len);
        mask[start..end].fill(false);
    } else if op == 0x0F && pos + 1 < len && (0x80..=0x8F).contains(&bytes[pos + 1]) {
        let start = pos + 2;
        let end = (start + 4).min(len);
        if start < end {
            mask[start..end].fill(false);
        }
    } else if rex_w && (0xB8..=0xBF).contains(&op) && len.saturating_sub(pos) >= 9 {
        let start = pos + 1;
        let end = (start + 8).min(len);
        mask[start..end].fill(false);
    }
}

const fn is_legacy_prefix(b: u8) -> bool {
    matches!(
        b,
        0xF0 | 0xF2 | 0xF3 | 0x2E | 0x36 | 0x3E | 0x26 | 0x64 | 0x65 | 0x66 | 0x67
    )
}

fn infer_memory_access_width(bytes: &[u8]) -> Option<u32> {
    let mut pos = 0usize;
    let mut has_66 = false;
    let mut has_f2 = false;
    let mut has_f3 = false;
    let mut rex_w = false;

    while pos < bytes.len() && is_legacy_prefix(bytes[pos]) {
        match bytes[pos] {
            0x66 => has_66 = true,
            0xF2 => has_f2 = true,
            0xF3 => has_f3 = true,
            _ => {}
        }
        pos += 1;
    }
    let first = *bytes.get(pos)?;

    match first {
        0xC5 => {
            let b1 = *bytes.get(pos + 1)?;
            let l = (b1 & 0x04) != 0;
            let pp = b1 & 0x03;
            let op = *bytes.get(pos + 2)?;
            Some(infer_vex_width(1, op, false, l, pp))
        }
        0xC4 => {
            let b1 = *bytes.get(pos + 1)?;
            let b2 = *bytes.get(pos + 2)?;
            let map = b1 & 0x1F;
            let w = (b2 & 0x80) != 0;
            let l = (b2 & 0x04) != 0;
            let pp = b2 & 0x03;
            let op = *bytes.get(pos + 3)?;
            Some(infer_vex_width(map, op, w, l, pp))
        }
        0x62 => {
            let p0 = *bytes.get(pos + 1)?;
            let p1 = *bytes.get(pos + 2)?;
            let p2 = *bytes.get(pos + 3)?;
            let map = p0 & 0x03;
            let w = (p1 & 0x80) != 0;
            let pp = p1 & 0x03;
            let ll = (p2 >> 5) & 0x03;
            let op = *bytes.get(pos + 4)?;
            Some(infer_evex_width(map, op, w, ll, pp))
        }
        _ => {
            let mut b = first;
            if (0x40..=0x4F).contains(&b) {
                rex_w = (b & 0x08) != 0;
                pos += 1;
                b = *bytes.get(pos)?;
            }
            if b == 0x0F {
                let b2 = *bytes.get(pos + 1)?;
                match b2 {
                    0x38 => {
                        let op = *bytes.get(pos + 2)?;
                        Some(infer_0f38_width(op, rex_w, has_66, has_f2))
                    }
                    0x3A => Some(16),
                    op => Some(infer_0f_width(op, rex_w, has_66, has_f2, has_f3)),
                }
            } else {
                let modrm = bytes.get(pos + 1).copied();
                Some(infer_one_byte_width(b, modrm, rex_w, has_66))
            }
        }
    }
}

const fn gpr_width(rex_w: bool, has_66: bool) -> u32 {
    if rex_w {
        8
    } else if has_66 {
        2
    } else {
        4
    }
}

const fn infer_one_byte_width(op: u8, modrm: Option<u8>, rex_w: bool, has_66: bool) -> u32 {
    match op {
        0x00..=0x3B => {
            if matches!(op & 0x03, 0 | 2) {
                1
            } else {
                gpr_width(rex_w, has_66)
            }
        }
        0x63 => {
            if !rex_w && has_66 {
                2
            } else {
                4
            }
        }
        0x80 | 0x84 | 0x86 | 0x88 | 0x8A | 0xC0 | 0xC6 | 0xD0 | 0xD2 | 0xF6 | 0xFE => 1,
        0x8C | 0x8E => 2,
        0x8F => {
            if has_66 && !rex_w {
                2
            } else {
                8
            }
        }
        0xD8..=0xDB => 4,
        0xDC | 0xDD => 8,
        0xDE => 2,
        0xDF => match modrm {
            Some(m) if matches!((m >> 3) & 0x07, 5 | 7) => 8,
            _ => 2,
        },
        0xFF => {
            let reg = match modrm {
                Some(m) => (m >> 3) & 0x07,
                None => 0,
            };
            if matches!(reg, 2..=6) {
                if has_66 && !rex_w {
                    2
                } else {
                    8
                }
            } else {
                gpr_width(rex_w, has_66)
            }
        }
        _ => gpr_width(rex_w, has_66),
    }
}

const fn infer_0f_width(op: u8, rex_w: bool, has_66: bool, has_f2: bool, has_f3: bool) -> u32 {
    match op {
        0x40..=0x4F
        | 0xAF
        | 0xB8
        | 0xBC
        | 0xBD
        | 0xA3
        | 0xAB
        | 0xB3
        | 0xBB
        | 0xBA
        | 0xB1
        | 0xC1 => gpr_width(rex_w, has_66),
        0xB0 | 0xC0 | 0xB6 | 0xBE => 1,
        0xB7 | 0xBF => 2,
        0xC7 => {
            if rex_w {
                16
            } else {
                8
            }
        }
        0x2E | 0x2F => {
            if has_66 {
                8
            } else {
                4
            }
        }
        0x2A => {
            if rex_w {
                8
            } else {
                4
            }
        }
        0x2C | 0x2D => {
            if has_f3 {
                4
            } else {
                8
            }
        }
        0x6E | 0x7E => {
            if has_f3 || (has_66 && rex_w) {
                8
            } else if has_66 {
                4
            } else {
                8
            }
        }
        0x12 | 0x13 | 0x16 | 0x17 | 0xD6 => 8,
        _ => {
            if has_f3 {
                4
            } else if has_f2 {
                8
            } else {
                16
            }
        }
    }
}

const fn infer_0f38_width(op: u8, rex_w: bool, has_66: bool, has_f2: bool) -> u32 {
    match op {
        0xF0 if has_f2 => 1,
        0xF1 if has_f2 => {
            if rex_w {
                8
            } else {
                4
            }
        }
        0xF0 | 0xF1 => gpr_width(rex_w, has_66),
        _ => 16,
    }
}

const fn infer_vex_width(map: u8, op: u8, w: bool, l: bool, pp: u8) -> u32 {
    if map == 1 {
        if matches!(op, 0x6E | 0x7E) && pp == 1 {
            return if w { 8 } else { 4 };
        }
        if matches!(op, 0x2E | 0x2F) {
            return if pp == 1 { 8 } else { 4 };
        }
        if pp == 2 {
            return 4;
        }
        if pp == 3 {
            return 8;
        }
    }
    if l {
        32
    } else {
        16
    }
}

const fn infer_evex_width(map: u8, op: u8, w: bool, ll: u8, pp: u8) -> u32 {
    if map == 1 && (pp == 2 || pp == 3) {
        return if pp == 2 { 4 } else { 8 };
    }
    if map == 1 && matches!(op, 0x6E | 0x7E) && pp == 1 {
        return if w { 8 } else { 4 };
    }
    match ll {
        0 => 16,
        1 => 32,
        2 => 64,
        _ => 16,
    }
}
