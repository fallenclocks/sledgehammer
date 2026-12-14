//! Watchpoint-to-`FieldInsn` auto-promotion and observation batch persistence.
//!
//! Turns a verified hardware-watchpoint instruction hit (`insn_rva`) on a PE32+
//! image into a [`WatchpointObservation`] carrying a validated, displacement-width-resilient
//! [`Signature::FieldInsn`] locator. Shared schema contract with
//! `sledgehammer-discover::auto_bind`.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pattern::BytePattern;
use sledgehammer_scan::sig::{scan_code_unique, MAX_FIELD_INSN_INDEX};
use sledgehammer_scan::x64::{self, DecodedInsn};
use sledgehammer_scan::{is_valid_sha256, PeImage, Rva, Signature, MAX_FIELD_OFFSET};

/// Schema identifier for serialized watchpoint observation batches.
pub const WATCHPOINT_OBSERVATION_SCHEMA: &str = "sledgehammer.watchpoint-observation/1";

/// Maximum byte length accepted for a capability domain string.
const MAX_DOMAIN_LEN: usize = 64;

/// Maximum byte length accepted for an observation anchor identifier.
const MAX_ID_LEN: usize = 128;

/// Maximum instructions decoded linearly within a single `.pdata` entry.
const MAX_FUNCTION_INSNS: usize = 16_384;

/// Maximum trailing instructions after `insn_rva` considered when building a spanning pattern.
const MAX_TRAILING_INSNS: usize = 16;

/// Maximum byte length of a generated pattern window.
const MAX_PATTERN_BYTES: usize = 64;

/// Minimum number of concrete (non-wildcard) bytes required in a generated pattern.
const MIN_CONCRETE_BYTES: usize = 3;

/// Batch of promoted watchpoint field observations bound to one exact executable build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchpointObservationBatch {
    /// Schema identifier ([`WATCHPOINT_OBSERVATION_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the executable file this batch belongs to.
    pub exe_sha256: String,
    /// Promoted field-access observations deduplicated by `id`.
    pub observations: Vec<WatchpointObservation>,
}

/// One hardware-watchpoint instruction hit promoted into a validated `FieldInsn` locator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchpointObservation {
    /// Target anchor identifier (e.g. `"player.health"`).
    pub id: String,
    /// Optional capability domain name (e.g. `"cap.player"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Containing `.pdata` primary function entry RVA.
    pub fn_rva: u32,
    /// RVA of the decoded memory-access instruction.
    pub insn_rva: u32,
    /// Decoded field byte offset (`>= 0`, `<= MAX_FIELD_OFFSET`).
    pub offset: u32,
    /// Accessed memory width in bytes (e.g. `1`, `2`, `4`, `8`).
    pub width: u32,
    /// Access kind (`"write"`, `"read"`, or `"access"`).
    pub access: String,
    /// Observed watchpoint hit count (`>= 1`).
    pub hit_count: u32,
    /// Validated `Signature::FieldInsn` resolving uniquely back to `offset`.
    pub signature: Signature,
}

impl WatchpointObservationBatch {
    /// Creates an empty batch bound to `exe_sha256`.
    ///
    /// # Errors
    /// Returns an error if `exe_sha256` is not a valid lowercase 64-hex SHA-256 digest.
    pub fn new(exe_sha256: &str) -> Result<Self, String> {
        if !is_valid_sha256(exe_sha256) {
            return Err(format!(
                "invalid exe_sha256 '{exe_sha256}': expected 64 lowercase hex digits"
            ));
        }
        Ok(Self {
            schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
            exe_sha256: exe_sha256.to_owned(),
            observations: Vec::new(),
        })
    }

    /// Loads an existing [`WatchpointObservationBatch`] from `path`, or initializes a new
    /// empty batch bound to `exe_sha256` if `path` does not exist yet.
    ///
    /// Fails closed on schema mismatch, build SHA-256 mismatch, unknown JSON fields, or
    /// invalid observation entries.
    ///
    /// # Errors
    /// Returns an error if `exe_sha256` is invalid, reading `path` fails, JSON parsing fails,
    /// or the existing batch violates schema/build/observation invariants.
    pub fn load_or_new(path: &Path, exe_sha256: &str) -> Result<Self, String> {
        if !is_valid_sha256(exe_sha256) {
            return Err(format!(
                "invalid exe_sha256 '{exe_sha256}': expected 64 lowercase hex digits"
            ));
        }
        match fs::read(path) {
            Ok(bytes) => {
                let batch: Self = serde_json::from_slice(&bytes).map_err(|e| {
                    format!("{}: invalid watchpoint batch JSON: {e}", path.display())
                })?;
                batch.validate_for(exe_sha256)?;
                Ok(batch)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::new(exe_sha256),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// Validates batch metadata and every contained observation against `exe_sha256`.
    ///
    /// # Errors
    /// Returns an error if schema, build digest, or any observation invariant fails.
    pub fn validate_for(&self, exe_sha256: &str) -> Result<(), String> {
        if self.schema != WATCHPOINT_OBSERVATION_SCHEMA {
            return Err(format!(
                "unsupported watchpoint batch schema '{}', expected '{WATCHPOINT_OBSERVATION_SCHEMA}'",
                self.schema
            ));
        }
        if !is_valid_sha256(&self.exe_sha256) {
            return Err(format!(
                "watchpoint batch has invalid exe_sha256 '{}'",
                self.exe_sha256
            ));
        }
        if self.exe_sha256 != exe_sha256 {
            return Err(format!(
                "watchpoint batch belongs to build {} but target build is {exe_sha256}",
                self.exe_sha256
            ));
        }
        for obs in &self.observations {
            validate_observation(obs)?;
        }
        Ok(())
    }

    /// Inserts or updates `obs` deduplicated by `obs.id`, keeping the highest `hit_count`
    /// when updating an existing site (or accumulating when `insn_rva` changes).
    pub fn upsert(&mut self, obs: WatchpointObservation) {
        if let Some(existing) = self.observations.iter_mut().find(|o| o.id == obs.id) {
            let hit_count = if existing.insn_rva == obs.insn_rva {
                existing.hit_count.max(obs.hit_count)
            } else {
                existing
                    .hit_count
                    .saturating_add(obs.hit_count)
                    .max(obs.hit_count)
            };
            let domain = obs.domain.or_else(|| existing.domain.take());
            *existing = WatchpointObservation {
                hit_count,
                domain,
                ..obs
            };
        } else {
            self.observations.push(obs);
        }
        self.observations.sort_by(|a, b| a.id.cmp(&b.id));
    }

    /// Validates and atomically writes this batch as pretty JSON to `path`.
    ///
    /// # Errors
    /// Returns an error if batch validation fails, parent directory creation fails, or
    /// atomic write/rename fails.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        self.validate_for(&self.exe_sha256)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut tmp_name = path
            .file_name()
            .map(std::ffi::OsString::from)
            .ok_or_else(|| format!("{}: missing file name", path.display()))?;
        tmp_name.push(".tmp");
        let tmp = path.with_file_name(tmp_name);
        let write_res = (|| -> Result<(), String> {
            let file = File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
            let mut writer = BufWriter::new(file);
            serde_json::to_writer_pretty(&mut writer, self)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            writer
                .write_all(b"\n")
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            writer
                .flush()
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            let inner = writer
                .into_inner()
                .map_err(|e| format!("{}: {}", tmp.display(), e.error()))?;
            inner
                .sync_all()
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("{}: {e}", path.display())
        })?;
        Ok(())
    }
}

/// Promotes a watchpoint instruction hit at `insn_rva` in `image` into a verified
/// [`WatchpointObservation`] with a unique [`Signature::FieldInsn`] locator.
///
/// Fails closed if `exe_sha256`, `id`, `domain`, `access`, or `hit_count` is invalid,
/// `insn_rva` is not executable code inside a `.pdata` function, `insn_rva` does not land
/// on a decoded instruction boundary, the instruction lacks a non-RIP base-register
/// displacement within `0..=MAX_FIELD_OFFSET`, or no unique `FieldInsn` locator verifies on
/// `image`.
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

    let fn_rva = image
        .function_start(insn_rva)
        .ok_or_else(|| format!("insn_rva 0x{insn_rva:X} is not inside a valid .pdata function"))?;
    let rf = image
        .runtime_function_for(insn_rva)
        .ok_or_else(|| format!("insn_rva 0x{insn_rva:X} has no covering RUNTIME_FUNCTION entry"))?;
    if !image.is_code(u64::from(rf.begin)) || insn_rva < rf.begin || insn_rva >= rf.end {
        return Err(format!(
            "insn_rva 0x{insn_rva:X} lies outside .pdata entry 0x{:X}..0x{:X}",
            rf.begin, rf.end
        ));
    }

    let (insns, target_idx) = decode_function_to_site(image, rf.begin, rf.end, insn_rva)?;
    let target = insns[target_idx].1;
    let mem = target
        .memory
        .ok_or_else(|| format!("instruction at 0x{insn_rva:X} does not carry a memory operand"))?;
    if mem.rip_relative {
        return Err(format!(
            "instruction at 0x{insn_rva:X} uses RIP-relative addressing, not a struct field offset"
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
    };
    validate_observation(&obs)?;
    Ok(obs)
}

fn validate_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_ID_LEN {
        return Err(format!("id must be 1 to {MAX_ID_LEN} bytes"));
    }
    if id.trim() != id || id.chars().any(char::is_control) {
        return Err(
            "id must not have leading/trailing whitespace or control characters".to_owned(),
        );
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(format!("id '{id}' must match ASCII [A-Za-z0-9._-:]"));
    }
    Ok(())
}

fn validate_domain(domain: &str) -> Result<(), String> {
    if domain.is_empty() || domain.len() > MAX_DOMAIN_LEN {
        return Err(format!("domain must be 1 to {MAX_DOMAIN_LEN} bytes"));
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!("domain '{domain}' must match ASCII [a-z0-9._-]"));
    }
    Ok(())
}

fn validate_access(access: &str) -> Result<(), String> {
    if matches!(access, "write" | "read" | "access" | "read_write") {
        Ok(())
    } else {
        Err(format!(
            "access must be 'write', 'read', 'access', or 'read_write', not '{access}'"
        ))
    }
}

fn validate_observation(obs: &WatchpointObservation) -> Result<(), String> {
    validate_id(&obs.id)?;
    if let Some(d) = &obs.domain {
        validate_domain(d)?;
    }
    validate_access(&obs.access)?;
    if obs.hit_count == 0 {
        return Err(format!("observation '{}' hit_count must be >= 1", obs.id));
    }
    if obs.offset > MAX_FIELD_OFFSET {
        return Err(format!(
            "observation '{}' offset 0x{:X} exceeds 0x{MAX_FIELD_OFFSET:X}",
            obs.id, obs.offset
        ));
    }
    if !matches!(obs.width, 1 | 2 | 4 | 8 | 10 | 16 | 32 | 64) {
        return Err(format!(
            "observation '{}' has invalid width {}",
            obs.id, obs.width
        ));
    }
    obs.signature
        .validate()
        .map_err(|e| format!("observation '{}' invalid signature: {e}", obs.id))?;
    if !matches!(obs.signature, Signature::FieldInsn { .. }) {
        return Err(format!(
            "observation '{}' signature must be field_insn",
            obs.id
        ));
    }
    Ok(())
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

/// Decodes linearly from `start_rva` up to `end_rva`, checking that `target_rva` lands on an
/// exact instruction boundary and collecting a short suffix after `target_rva` for fallback
/// spanning patterns.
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
    // Pass 1: unique prefix at the function/entry start strictly before `k`.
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

    // Pass 2: shortest unique interior instruction window strictly before `k`.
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

    // Pass 3: span across `k` (and trailing instructions within the function), wildcarding
    // the target instruction's displacement bytes plus moving RIP/branch/imm64 operands.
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

    // Mask near branch rel32 (`call rel32`, `jmp rel32`, `jcc rel32`) and `mov r64, imm64`.
    let mut pos = 0usize;
    while pos < len && is_legacy_prefix(bytes[pos]) {
        pos += 1;
    }
    if pos >= len {
        return;
    }
    // Skip VEX/EVEX (branches/mov imm64 are legacy/REX encodings only).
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

/// Infers the memory access width (in bytes) of an x86-64 instruction whose bytes are `bytes`.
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
