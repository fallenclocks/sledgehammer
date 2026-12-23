// Ported from fable-ext: crates/fablex-addrlib/src/discover.rs @ f52db8f
//! Discovery helpers for writing new anchors: find candidate functions in a game EXE
//! and propose signatures that resolve back to them.
//!
//! Used on release day, when a framework's anchor table is still empty and
//! someone has to locate the game's save, load and world-loaded functions. Everything
//! here reads the EXE on disk; nothing runs game code.
//!
//! * [`grep_strings`] lists the NUL-terminated ASCII strings in data sections that
//!   contain some text, with every `lea reg, [rip+X]` that references each one and the
//!   function that instruction belongs to (from the exception directory).
//! * [`propose_signatures`] builds signatures for a function start: a `string_ref`
//!   anchored on a unique string used once inside the function, and the shortest
//!   unique byte pattern at the start. Each proposal is resolved against the image
//!   before it is returned, so a proposal never points anywhere else.
//! * [`propose_data_signatures`] does the same for a global, from the instructions that
//!   refer to it, and [`globals_used_by`] lists the globals of one function.
//! * [`self_check`] runs that pipeline on a deterministic sample of the EXE's own
//!   strings, to prove the tools work on a new game before anyone needs them.
//!
//! Output contains RVAs, the game's own strings and short byte patterns, the same
//! things the anchor table holds. It is meant for the local machine and the anchor table
//! pull request, never for CI logs.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use sledgehammer_scan::pattern::BytePattern;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::{find_vtable, vtable_slot_target, Signature};
use sledgehammer_scan::x64::{decode_insn, DecodedInsn, MAX_INSN_LEN};

/// Shortest string considered when listing strings.
pub const MIN_STRING_LEN: usize = 4;
/// Longest string kept (longer runs are usually data, not text).
pub const MAX_STRING_LEN: usize = 256;
/// Pattern lengths tried, shortest first.
const PATTERN_LENGTHS: [usize; 8] = [12, 16, 24, 32, 48, 64, 96, 128];

/// One instruction that references a string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodeRef {
    /// RVA of the `lea` instruction.
    pub insn: Rva,
    /// Start of the function containing it, when the exception directory knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<Rva>,
}

/// A string found in a data section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StringHit {
    /// RVA of the first character.
    pub rva: Rva,
    /// The string.
    pub text: String,
    /// `true` when no other data-section string has exactly this text.
    pub unique: bool,
    /// Every `lea reg, [rip+X]` that points at it.
    pub refs: Vec<CodeRef>,
}

/// A signature proposed for a target, already checked against the image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Proposal {
    /// The signature, ready for the anchor table.
    pub signature: Signature,
    /// What it is anchored on, in words.
    pub note: String,
}

/// Every ASCII string in data sections: `(rva, text)`, in RVA order.
///
/// A string is a run of printable ASCII (plus tab, CR, LF) of
/// [`MIN_STRING_LEN`]..=[`MAX_STRING_LEN`] bytes that starts after a NUL (or at the
/// section start) and ends in a NUL, which is what [`Signature::StringRef`] matches.
#[must_use]
pub fn data_strings(image: &PeImage<'_>) -> Vec<(Rva, String)> {
    let mut out = Vec::new();
    for (section, bytes) in image.data_sections() {
        // Start of the current run, if it began right after a NUL (or the section start)
        // and has been printable text since.
        let mut start = Some(0usize);
        for (i, &b) in bytes.iter().enumerate() {
            if b == 0 {
                if let Some(st) = start {
                    if (MIN_STRING_LEN..=MAX_STRING_LEN).contains(&(i - st)) {
                        if let Ok(text) = std::str::from_utf8(&bytes[st..i]) {
                            out.push((Rva(section.virtual_address + st as u32), text.to_owned()));
                        }
                    }
                }
                start = Some(i + 1);
            } else if !(b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
                start = None;
            }
        }
    }
    out
}

/// Every UTF-16LE (`wchar_t`) string in data sections: `(rva, text)`, in RVA order.
///
/// Matches 2-byte aligned runs of printable ASCII-range UTF-16LE code units (plus tab,
/// CR, LF) of [`MIN_STRING_LEN`]..=[`MAX_STRING_LEN`] characters terminated by a NUL
/// code unit (`0x0000`). Starts at section start, right after a NUL code unit, or right
/// after a trailing NUL byte of a preceding narrow string.
#[must_use]
pub fn wide_data_strings(image: &PeImage<'_>) -> Vec<(Rva, String)> {
    let mut out = Vec::new();
    for (section, bytes) in image.data_sections() {
        let mut start = Some(0usize);
        let mut text = String::new();
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if unit == 0 {
                if let Some(st) = start {
                    if (MIN_STRING_LEN..=MAX_STRING_LEN).contains(&text.len()) {
                        out.push((Rva(section.virtual_address + st as u32), text.clone()));
                    }
                }
                start = Some(i + 2);
                text.clear();
            } else if let Some(c) = u8::try_from(unit)
                .ok()
                .filter(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            {
                if start.is_none() && (i == 0 || bytes[i - 1] == 0) {
                    start = Some(i);
                }
                if start.is_some() {
                    text.push(char::from(c));
                }
            } else {
                start = None;
                text.clear();
            }
            i += 2;
        }
    }
    out
}

/// Every ASCII and UTF-16LE data-section string: `(rva, text, is_wide)` in RVA order.
#[must_use]
pub fn all_data_strings(image: &PeImage<'_>) -> Vec<(Rva, String, bool)> {
    let mut out: Vec<(Rva, String, bool)> = data_strings(image)
        .into_iter()
        .map(|(rva, text)| (rva, text, false))
        .collect();
    let narrow_rvas: HashSet<u32> = out.iter().map(|(r, _, _)| r.0).collect();
    for (rva, text) in wide_data_strings(image) {
        if !narrow_rvas.contains(&rva.0) {
            out.push((rva, text, true));
        }
    }
    out.sort_by_key(|(rva, _, wide)| (rva.0, *wide));
    out
}

/// Finds every `lea r64, [rip+disp32]` whose target is in `targets`, in one pass over
/// the code sections. Returns target RVA -> instruction RVAs.
#[must_use]
pub fn lea_refs_to(image: &PeImage<'_>, targets: &HashSet<u32>) -> HashMap<u32, Vec<u32>> {
    let mut out: HashMap<u32, Vec<u32>> = HashMap::new();
    if targets.is_empty() {
        return out;
    }
    for (section, bytes) in image.code_sections() {
        if bytes.len() < 7 {
            continue;
        }
        for i in 0..=(bytes.len() - 7) {
            if matches!(bytes[i], 0x48 | 0x4C)
                && bytes[i + 1] == 0x8D
                && bytes[i + 2] & 0xC7 == 0x05
            {
                let disp =
                    i32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);
                let insn = i64::from(section.virtual_address) + i as i64;
                let target = insn + 7 + i64::from(disp);
                if let Ok(t) = u32::try_from(target) {
                    if targets.contains(&t) {
                        out.entry(t).or_default().push(insn as u32);
                    }
                }
            }
        }
    }
    out
}

/// Lists data-section strings (ASCII and UTF-16LE) containing `needle` (ASCII
/// case-insensitive), with their code references. At most `limit` strings, in RVA order.
#[must_use]
pub fn grep_strings(image: &PeImage<'_>, needle: &str, limit: usize) -> Vec<StringHit> {
    let all = all_data_strings(image);
    let needle_lower = needle.to_ascii_lowercase();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for (_, text, _) in &all {
        *counts.entry(text.as_str()).or_default() += 1;
    }
    let picked: Vec<&(Rva, String, bool)> = all
        .iter()
        .filter(|(_, t, _)| t.to_ascii_lowercase().contains(&needle_lower))
        .take(limit)
        .collect();
    let targets: HashSet<u32> = picked.iter().map(|(r, _, _)| r.0).collect();
    let refs = lea_refs_to(image, &targets);
    picked
        .into_iter()
        .map(|(rva, text, _)| StringHit {
            rva: *rva,
            text: text.clone(),
            unique: counts.get(text.as_str()) == Some(&1),
            refs: refs
                .get(&rva.0)
                .map(|v| {
                    v.iter()
                        .map(|&insn| CodeRef {
                            insn: Rva(insn),
                            function: image.function_start(insn),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect()
}

/// Finds the string (ASCII or UTF-16LE) with exactly `text` and its references (`None` if absent).
#[must_use]
pub fn find_string(image: &PeImage<'_>, text: &str) -> Option<StringHit> {
    let all = all_data_strings(image);
    let matches: Vec<&(Rva, String, bool)> = all.iter().filter(|(_, t, _)| t == text).collect();
    let first = matches.first()?;
    let targets: HashSet<u32> = std::iter::once(first.0 .0).collect();
    let refs = lea_refs_to(image, &targets);
    Some(StringHit {
        rva: first.0,
        text: text.to_owned(),
        unique: matches.len() == 1,
        refs: refs
            .get(&first.0 .0)
            .map(|v| {
                v.iter()
                    .map(|&insn| CodeRef {
                        insn: Rva(insn),
                        function: image.function_start(insn),
                    })
                    .collect()
            })
            .unwrap_or_default(),
    })
}

/// IDA-style pattern for `code`, with wildcards over operands that change whenever
/// code or data moves: `call`/`jmp`/`jcc rel32` and the `disp32` of every RIP-relative
/// memory operand (`mov`, `lea`, `cmp`, SSE/AVX loads of constants, and so on).
///
/// `code` must start at an instruction. Instructions are decoded one after another, so
/// an instruction cut off by the end of `code` is left out of the pattern: its last
/// bytes could be a moving operand. Where decoding fails (data between instructions),
/// one byte is kept as it is and decoding goes on after it.
#[must_use]
pub fn wildcard_pattern(code: &[u8]) -> String {
    let mut parts: Vec<Option<u8>> = Vec::with_capacity(code.len());
    let mut i = 0;
    while i < code.len() {
        let rest = &code[i..];
        let Some(insn) = decode_insn(rest) else {
            if rest.len() < MAX_INSN_LEN {
                break;
            }
            parts.push(Some(rest[0]));
            i += 1;
            continue;
        };
        let len = usize::from(insn.len);
        let at = parts.len();
        parts.extend(rest[..len].iter().copied().map(Some));
        for moving in moving_operand(&rest[..len], &insn) {
            parts[at + moving] = None;
        }
        i += len;
    }
    while parts.last().is_some_and(Option::is_none) {
        parts.pop();
    }
    let text: Vec<String> = parts
        .iter()
        .map(|p| p.map_or_else(|| "??".to_owned(), |b| format!("{b:02X}")))
        .collect();
    text.join(" ")
}

/// Bytes of one instruction that hold a distance to other code or data.
fn moving_operand(bytes: &[u8], insn: &DecodedInsn) -> std::ops::Range<usize> {
    if let Some(mem) = insn.memory.filter(|m| m.rip_relative) {
        let from = usize::from(mem.disp_offset);
        return from..from + usize::from(mem.disp_size);
    }
    let len = bytes.len();
    // Skip prefixes (`bnd jmp`, `rex call`) to reach the opcode of a relative branch.
    let op = bytes
        .iter()
        .position(|b| !matches!(b, 0xF2 | 0xF3 | 0x2E | 0x3E | 0x40..=0x4F))
        .unwrap_or(0);
    let rel32 = matches!(bytes[op], 0xE8 | 0xE9) && len == op + 5
        || bytes[op] == 0x0F
            && bytes.get(op + 1).is_some_and(|b| matches!(b, 0x80..=0x8F))
            && len == op + 6;
    if rel32 {
        len - 4..len
    } else {
        0..0
    }
}

/// Offsets inside `[start, end)` where an instruction begins, in order.
fn instruction_starts(image: &PeImage<'_>, start: u32, end: u32) -> Vec<u32> {
    let Some(code) = image.read(Rva(start), end.saturating_sub(start) as usize) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < code.len() {
        out.push(i as u32);
        i += decode_insn(&code[i..]).map_or(1, |d| usize::from(d.len));
    }
    out
}

fn pattern_sig(pattern: &str) -> Option<Signature> {
    serde_json::from_value(serde_json::json!({ "kind": "pattern", "pattern": pattern })).ok()
}

/// Note added when a proposed byte pattern is close to another function.
pub const LOOKALIKE_NOTE: &str = "another function is almost identical, so this pattern can slide to it after a game update: add a string anchor, or check it by hand after every update";

/// Fixed bytes that may differ before a second place in the code counts as a look-alike.
const LOOKALIKE_BYTES: usize = 2;

/// Whether `pattern` nearly matches anywhere in the code besides `target`, with at most
/// [`LOOKALIKE_BYTES`] fixed bytes different. Such a pattern is unique today only because
/// of a field offset or a constant, which a game update can change on both sides.
fn has_lookalike(image: &PeImage<'_>, pattern: &BytePattern, target: Rva) -> bool {
    has_lookalike_unless(image, pattern, target, |_| false)
}

/// Like [`has_lookalike`], and ignores the places that `harmless` accepts.
fn has_lookalike_unless(
    image: &PeImage<'_>,
    pattern: &BytePattern,
    target: Rva,
    harmless: impl Fn(Rva) -> bool,
) -> bool {
    let fixed: Vec<(usize, u8)> = pattern
        .bytes()
        .iter()
        .zip(pattern.mask())
        .enumerate()
        .filter(|(_, (_, &m))| m)
        .map(|(i, (&b, _))| (i, b))
        .collect();
    let near = |w: &[u8]| {
        let mut left = LOOKALIKE_BYTES + 1;
        for &(i, b) in &fixed {
            if w[i] != b {
                left -= 1;
                if left == 0 {
                    return false;
                }
            }
        }
        true
    };
    // Two different bytes can touch at most two of three separate pairs, so a look-alike
    // has at least one pair unchanged. Looking for the pairs first skips most positions.
    let pairs = separate_pairs(&fixed);
    image.code_sections().any(|(section, bytes)| {
        bytes.windows(pattern.len()).enumerate().any(|(at, w)| {
            let possible = pairs.is_none_or(|pairs| {
                pairs
                    .iter()
                    .any(|&(i, pair)| u16::from_le_bytes([w[i], w[i + 1]]) == pair)
            });
            let rva = Rva(section.virtual_address + at as u32);
            possible && rva != target && near(w) && !harmless(rva)
        })
    })
}

/// [`LOOKALIKE_BYTES`]` + 1` pairs of neighbouring fixed bytes that share no byte.
fn separate_pairs(fixed: &[(usize, u8)]) -> Option<[(usize, u16); LOOKALIKE_BYTES + 1]> {
    let mut pairs = Vec::new();
    let mut k = 0;
    while k + 1 < fixed.len() {
        let ((i, a), (j, b)) = (fixed[k], fixed[k + 1]);
        // Zero and padding pairs are everywhere, so they would skip nothing.
        if j == i + 1 && !(a == b && matches!(a, 0x00 | 0xCC | 0xFF)) {
            pairs.push((i, u16::from_le_bytes([a, b])));
            k += 2;
        } else {
            k += 1;
        }
    }
    let last = pairs.len().checked_sub(LOOKALIKE_BYTES + 1)?;
    pairs[last..].try_into().ok()
}

/// The shortest unique pattern (12 to 128 bytes) at `target` that resolves back to
/// it, with its length. A longer pattern without a look-alike elsewhere in the code is
/// preferred over a shorter one that has one.
pub fn unique_pattern_at(image: &PeImage<'_>, target: Rva) -> Result<(Signature, usize), String> {
    unique_pattern_graded(image, target).map(|(sig, len, _)| (sig, len))
}

/// Like [`unique_pattern_at`], and says whether the pattern has a look-alike.
fn unique_pattern_graded(
    image: &PeImage<'_>,
    target: Rva,
) -> Result<(Signature, usize, bool), String> {
    if !image.is_code(u64::from(target.0)) {
        return Err(format!("{target} is not in an executable section"));
    }
    let mut last = String::from("no bytes at the target");
    let mut fallback = None;
    for len in PATTERN_LENGTHS {
        let Some(code) = image.read(target, len) else {
            break;
        };
        let pattern = wildcard_pattern(code);
        // Patterns that are mostly wildcards match everywhere; skip them early.
        let concrete = pattern.split(' ').filter(|p| *p != "??").count();
        if concrete < 8 {
            last = format!("{len}-byte pattern has only {concrete} fixed bytes");
            continue;
        }
        let Some(sig) = pattern_sig(&pattern) else {
            last = format!("{len}-byte pattern did not parse");
            continue;
        };
        match sig.resolve(image) {
            Ok(rva) if rva == target => {
                let Signature::Pattern { pattern, .. } = &sig else {
                    continue;
                };
                if !has_lookalike(image, pattern, target) {
                    return Ok((sig, len, false));
                }
                fallback.get_or_insert((sig, len, true));
            }
            Ok(other) => last = format!("{len}-byte pattern resolved to {other}"),
            Err(e) => last = e.to_string(),
        }
    }
    fallback.ok_or_else(|| format!("no unique pattern up to 128 bytes: {last}"))
}

/// Proposes signatures that resolve to the function starting at `function`.
///
/// `anchors` are strings referenced from inside the function (from
/// [`grep_strings`] or [`find_string`]): each one that is unique and referenced by a
/// single `lea` becomes a `string_ref` with the offset back to the function start.
/// String anchors come first because they survive recompiles better; a byte pattern
/// at the start follows as the fallback.
#[must_use]
pub fn propose_signatures(
    image: &PeImage<'_>,
    function: Rva,
    anchors: &[StringHit],
) -> (Vec<Proposal>, Vec<String>) {
    let mut proposals = Vec::new();
    let mut notes = Vec::new();
    for hit in anchors {
        let inside: Vec<&CodeRef> = hit
            .refs
            .iter()
            .filter(|r| r.function == Some(function))
            .collect();
        let [only] = inside.as_slice() else {
            continue;
        };
        if !hit.unique {
            notes.push(format!("\"{}\" is not unique in the EXE", hit.text));
            continue;
        }
        if hit.refs.len() != 1 {
            notes.push(format!(
                "\"{}\" is referenced {} times; a string_ref needs exactly one",
                hit.text,
                hit.refs.len()
            ));
            continue;
        }
        let offset = i64::from(function.0) - i64::from(only.insn.0);
        let Ok(offset) = i32::try_from(offset) else {
            continue;
        };
        let sig = Signature::StringRef {
            string: hit.text.clone(),
            offset,
            rip: None,
        };
        match sig.resolve(image) {
            Ok(rva) if rva == function => proposals.push(Proposal {
                signature: sig,
                note: format!(
                    "lea of \"{}\" at {}, {offset} bytes in",
                    hit.text, only.insn
                ),
            }),
            Ok(other) => notes.push(format!("string_ref \"{}\" resolved to {other}", hit.text)),
            Err(e) => notes.push(e.to_string()),
        }
    }
    match unique_pattern_in_graded(image, function) {
        Ok((sig, len, k, lookalike)) => {
            proposals.push(Proposal {
                signature: sig,
                note: if k == 0 {
                    format!("{len} bytes at the function start")
                } else {
                    format!("{len} bytes at +{k:#X} inside the function (the start is not unique)")
                },
            });
            if lookalike {
                notes.push(LOOKALIKE_NOTE.to_owned());
            }
        }
        Err(e) => notes.push(e),
    }
    (proposals, notes)
}

/// Most interior windows tried by [`unique_pattern_in`] after the start.
const MAX_INTERIOR_WINDOWS: usize = 24;

/// A unique pattern for `function`: at its start if possible, otherwise at a window
/// inside its body (from the exception directory) with a negative `offset` back to
/// the start. Duplicate function bodies (template instances, inlined copies) make the
/// start ambiguous, and a later window often is not.
///
/// Returns the signature, the pattern length and the window's distance from the start.
pub fn unique_pattern_in(
    image: &PeImage<'_>,
    function: Rva,
) -> Result<(Signature, usize, u32), String> {
    unique_pattern_in_graded(image, function).map(|(sig, len, k, _)| (sig, len, k))
}

/// Like [`unique_pattern_in`], and says whether the pattern has a look-alike. Every
/// window is tried before one with a look-alike is accepted.
fn unique_pattern_in_graded(
    image: &PeImage<'_>,
    function: Rva,
) -> Result<(Signature, usize, u32, bool), String> {
    let first = match unique_pattern_graded(image, function) {
        Ok((sig, len, false)) => return Ok((sig, len, 0, false)),
        Ok((sig, len, true)) => Ok((sig, len, 0, true)),
        Err(e) => Err(e),
    };
    let Some(end) = image.runtime_function_for(function.0).map(|f| f.end) else {
        return first;
    };
    let mut fallback = first;
    let body = end.saturating_sub(function.0);
    let step = (body / (MAX_INTERIOR_WINDOWS as u32 + 1)).max(16);
    let starts = instruction_starts(image, function.0, end);
    let mut want = step;
    while let Some(&k) = starts.get(starts.partition_point(|&s| s < want)) {
        if k + 12 > body {
            break;
        }
        want = k + step;
        if let Ok((sig, len, lookalike)) = unique_pattern_graded(image, Rva(function.0 + k)) {
            if lookalike && fallback.is_ok() {
                continue;
            }
            let Signature::Pattern { pattern, .. } = sig else {
                break;
            };
            let Ok(offset) = i32::try_from(k) else { break };
            let sig = Signature::Pattern {
                pattern,
                offset: -offset,
                rip: None,
            };
            if sig.resolve(image) == Ok(function) {
                if !lookalike {
                    return Ok((sig, len, k, false));
                }
                fallback = Ok((sig, len, k, true));
            }
        }
    }
    fallback
}

/// Distances to go back from the instruction at `insn` to another instruction start in the
/// same function: 0, then the nearest one at least 8, 16 and 32 bytes before it.
fn instructions_before(image: &PeImage<'_>, insn: Rva) -> Vec<u32> {
    let mut out = vec![0];
    let Some(chunk) = image.runtime_function_for(insn.0) else {
        return out;
    };
    let starts = instruction_starts(image, chunk.begin, insn.0);
    for want in [8u32, 16, 32] {
        let near = starts
            .iter()
            .rev()
            .map(|s| insn.0 - (chunk.begin + s))
            .find(|&back| back >= want);
        if let Some(back) = near.filter(|b| !out.contains(b)) {
            out.push(back);
        }
    }
    out
}

/// Most instructions that refer to one global that [`propose_data_signatures`] tries.
/// Checking one pattern scans all code, and a common global has thousands of users.
const MAX_GLOBAL_REFS: usize = 24;

/// Longest instruction part before a displacement: prefixes, opcode and `ModRM`.
const MAX_DISP_OFFSET: u32 = 11;

/// An instruction with a RIP-relative operand.
#[derive(Debug, Clone, Copy)]
struct RipInsn {
    insn: Rva,
    len: u8,
    disp_at: u8,
    target: u32,
}

/// The RIP-relative operand of the instruction that starts `code`, which is at `insn`.
fn rip_operand(code: &[u8], insn: Rva) -> Option<RipInsn> {
    let decoded = decode_insn(code)?;
    let mem = decoded.memory.filter(|m| m.rip_relative)?;
    let target = i64::from(insn.0) + i64::from(decoded.len) + i64::from(mem.disp);
    Some(RipInsn {
        insn,
        len: decoded.len,
        disp_at: mem.disp_offset,
        target: u32::try_from(target).ok()?,
    })
}

/// Places in the code whose next four bytes could be a RIP-relative displacement to
/// `global`, allowing for an immediate after it. Not checked against instructions yet.
fn displacements_to(image: &PeImage<'_>, global: Rva) -> Vec<u32> {
    let mut out = Vec::new();
    for (section, bytes) in image.code_sections() {
        for (i, w) in bytes.windows(4).enumerate() {
            let at = i64::from(section.virtual_address) + i as i64;
            let disp = i64::from(i32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            // What is left between the displacement and the next instruction.
            if matches!(i64::from(global.0) - at - 4 - disp, 0 | 1 | 2 | 4) {
                out.push(at as u32);
            }
        }
    }
    out
}

/// The instruction that holds the displacement at `disp`, if it refers to `global`.
///
/// Inside a function with unwind data it must start where decoding from the function start
/// puts an instruction. Without unwind data the longest instruction that fits is taken.
fn instruction_with_disp(image: &PeImage<'_>, disp: u32, global: Rva) -> Option<RipInsn> {
    let starts = image.runtime_function_for(disp).map(|chunk| {
        instruction_starts(image, chunk.begin, disp)
            .into_iter()
            .map(|s| chunk.begin + s)
            .collect::<Vec<u32>>()
    });
    (1..=MAX_DISP_OFFSET.min(disp)).rev().find_map(|before| {
        let insn = disp - before;
        if starts
            .as_ref()
            .is_some_and(|s| s.binary_search(&insn).is_err())
        {
            return None;
        }
        let found = rip_operand(code_at(image, insn)?, Rva(insn))?;
        (u32::from(found.disp_at) == before && found.target == global.0).then_some(found)
    })
}

/// Up to one instruction's worth of bytes at `rva`, fewer at the end of the section.
fn code_at<'a>(image: &PeImage<'a>, rva: u32) -> Option<&'a [u8]> {
    (1..=MAX_INSN_LEN)
        .rev()
        .find_map(|len| image.read(Rva(rva), len))
}

/// Tells apart the functions that hold two instructions. Without unwind data the padding
/// before the code stands in for the function start.
fn function_key(image: &PeImage<'_>, insn: u32) -> u32 {
    if let Some(f) = image.function_start(insn) {
        return f.0;
    }
    (1..=256)
        .take_while(|&back| back <= insn)
        .map(|back| insn - back)
        .find(|&at| image.read(Rva(at), 1).is_none_or(|b| b == [0xCC]))
        .map_or(insn, |at| at + 1)
}

/// A checked pattern for a global.
struct DataPattern {
    signature: Signature,
    note: String,
    function: u32,
    /// First byte of the pattern and the byte after it.
    span: (u32, u32),
    lookalike: bool,
}

/// The shortest unique pattern that covers the instruction `r` and follows its operand. It
/// starts at the instruction or up to about 32 bytes before it. One without a look-alike is
/// preferred, then one that does not run into the next function, which an update can change
/// or move away. A near-copy that refers to the same global is harmless.
fn data_pattern(image: &PeImage<'_>, r: RipInsn) -> Option<DataPattern> {
    let rip = serde_json::json!({ "disp_at": r.disp_at, "insn_len": r.len });
    let end = image.runtime_function_for(r.insn.0).map(|f| f.end);
    let (mut fallback, mut beyond) = (None, None);
    for back in instructions_before(image, r.insn) {
        let start = Rva(r.insn.0 - back);
        for len in PATTERN_LENGTHS {
            // The pattern must reach the operand: a change between the two would otherwise
            // make some other bytes the displacement.
            if len < (back + u32::from(r.len)) as usize {
                continue;
            }
            let Some(code) = image.read(start, len) else {
                break;
            };
            let text = wildcard_pattern(code);
            if text.split(' ').filter(|p| *p != "??").count() < 8 {
                continue;
            }
            let Ok(signature) = serde_json::from_value::<Signature>(serde_json::json!({
                "kind": "pattern", "pattern": text, "offset": back, "rip": rip,
            })) else {
                continue;
            };
            if signature.resolve(image) != Ok(Rva(r.target)) {
                continue;
            }
            let Signature::Pattern { pattern, .. } = &signature else {
                continue;
            };
            let same_global = |at: Rva| {
                let insn = Rva(at.0 + back);
                code_at(image, insn.0)
                    .and_then(|code| rip_operand(code, insn))
                    .is_some_and(|o| o.target == r.target && o.disp_at == r.disp_at)
            };
            let lookalike = has_lookalike_unless(image, pattern, start, same_global);
            let found = DataPattern {
                note: if back == 0 {
                    format!("{len} bytes at {}, which refers to the global", r.insn)
                } else {
                    format!(
                        "{len} bytes that start {back} bytes before {}, which refers to the global",
                        r.insn
                    )
                },
                span: (start.0, start.0 + pattern.len() as u32),
                function: function_key(image, r.insn.0),
                signature,
                lookalike,
            };
            if lookalike {
                fallback.get_or_insert(found);
            } else if end.is_some_and(|end| found.span.1 > end) {
                beyond.get_or_insert(found);
                break;
            } else {
                return Some(found);
            }
        }
    }
    beyond.or(fallback)
}

/// Proposes signatures that resolve to the global (or other data) at `global`, from the
/// instructions that refer to it.
///
/// Returns up to two patterns, from two different functions when possible, each with a `rip`
/// operand to follow. With two, an update that sends one of them to another global makes the
/// anchor refuse instead of returning the wrong address. The strings are notes for the user,
/// as in [`propose_signatures`].
#[must_use]
pub fn propose_data_signatures(image: &PeImage<'_>, global: Rva) -> (Vec<Proposal>, Vec<String>) {
    let refuse = |why: String| (Vec::new(), vec![why]);
    if image.is_code(u64::from(global.0)) {
        return refuse(format!("{global} is in an executable section, not data"));
    }
    if image.section_for(u64::from(global.0)).is_none() {
        return refuse(format!("{global} is not in any section"));
    }
    let places = displacements_to(image, global);
    let mut seen: HashMap<u32, usize> = HashMap::new();
    let mut order: Vec<(usize, u32)> = places
        .iter()
        .map(|&at| {
            let nth = seen.entry(function_key(image, at)).or_default();
            *nth += 1;
            (*nth, at)
        })
        .collect();
    // One instruction from each function first, then the second ones, and so on.
    order.sort_unstable();

    let mut refs = 0;
    let mut clean: Vec<DataPattern> = Vec::new();
    let mut risky: Vec<DataPattern> = Vec::new();
    let two_functions = |found: &[DataPattern]| {
        found
            .first()
            .is_some_and(|a| found.iter().any(|b| b.function != a.function))
    };
    for r in spread(&order, seen.len())
        .filter_map(|at| instruction_with_disp(image, at, global))
        .take(MAX_GLOBAL_REFS)
    {
        refs += 1;
        if let Some(found) = data_pattern(image, r) {
            if found.lookalike {
                risky.push(found);
            } else {
                clean.push(found);
            }
        }
        if two_functions(&clean) {
            break;
        }
    }
    if refs == 0 {
        return refuse(format!("no instruction refers to {global}"));
    }
    let mut notes = Vec::new();
    // A pattern with a look-alike never joins a clean one: when the clean one stops
    // matching, the other could answer alone.
    let mut found = if clean.is_empty() { risky } else { clean };
    if found.is_empty() {
        return refuse(format!(
            "no unique pattern at the {refs} instructions tried that refer to {global}"
        ));
    }
    if found[0].lookalike {
        notes.push(LOOKALIKE_NOTE.to_owned());
    }
    let first = found.remove(0);
    let apart = |b: &DataPattern| b.span.0 >= first.span.1 || b.span.1 <= first.span.0;
    let second = found
        .iter()
        .position(|b| b.function != first.function)
        .or_else(|| found.iter().position(apart))
        .map(|k| found.swap_remove(k));
    if second.is_none() {
        notes.push(
            "only one signature was found, so nothing checks it after a game update".to_owned(),
        );
    }
    let proposals = std::iter::once(first)
        .chain(second)
        .map(|p| Proposal {
            signature: p.signature,
            note: p.note,
        })
        .collect();
    (proposals, notes)
}

/// The places to try, in order. The first `functions` of `order` are one per function; when
/// that is more than can be tried, takes them from all over the code, because near-copies of
/// a function usually sit together.
fn spread(order: &[(usize, u32)], functions: usize) -> impl Iterator<Item = u32> + '_ {
    let step = (functions / MAX_GLOBAL_REFS).max(1);
    let (firsts, rest) = order.split_at(functions);
    (0..step)
        .flat_map(move |from| firsts.iter().skip(from).step_by(step))
        .chain(rest)
        .map(|&(_, at)| at)
}

/// A global that a function uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GlobalUse {
    /// RVA of the instruction.
    pub insn: Rva,
    /// RVA of the global.
    pub global: Rva,
    /// `true` for `mov r64, [rip+X]`, which is how code loads a pointer kept in a global.
    pub loads_pointer: bool,
}

/// Every instruction of the function at (or around) `function` that refers to a writable
/// data section, in address order. Constants, strings and the import table are read-only
/// and are left out. [`propose_data_signatures`] turns a `global` into signatures.
#[must_use]
pub fn globals_used_by(image: &PeImage<'_>, function: Rva) -> Vec<GlobalUse> {
    let mut out = Vec::new();
    let mut look = |rva: u32| -> Option<()> {
        let r = rip_operand(code_at(image, rva)?, Rva(rva))?;
        let section = image.section_for(u64::from(r.target))?;
        if !section.is_executable() && section.characteristics & SCN_MEM_WRITE != 0 {
            let head = image.read(r.insn, 3)?;
            out.push(GlobalUse {
                insn: r.insn,
                global: Rva(r.target),
                loads_pointer: matches!(head, [0x48..=0x4F, 0x8B, modrm] if modrm & 0xC7 == 0x05),
            });
        }
        Some(())
    };
    if let Some(start) = image.function_start(function.0) {
        for range in image.function_ranges(start) {
            for at in instruction_starts(image, range.begin, range.end) {
                look(range.begin + at);
            }
        }
        return out;
    }
    // A leaf function has no unwind data: read on until it first returns or jumps away.
    let mut at = function.0;
    while at - function.0 < MAX_LEAF_LEN && image.runtime_function_for(at).is_none() {
        if !image.is_code(u64::from(at)) {
            break;
        }
        let Some(code) = code_at(image, at) else {
            break;
        };
        let Some(insn) = decode_insn(code) else {
            break;
        };
        look(at);
        if matches!(code[0], 0xC2 | 0xC3 | 0xCC | 0xE9 | 0xEB) {
            break;
        }
        at += u32::from(insn.len);
    }
    out
}

/// Most bytes of a function without unwind data that [`globals_used_by`] reads.
const MAX_LEAF_LEN: u32 = 0x400;

/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// A vtable and its slot targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VtableListing {
    /// Decorated RTTI type name.
    pub type_name: String,
    /// RVA of slot 0.
    pub vtable: Rva,
    /// Slot index -> target function RVA, until the first slot that is not code.
    pub slots: Vec<Rva>,
}

/// Turns `Player` or `ns::Player` into `.?AVPlayer@@` / `.?AVPlayer@ns@@`; leaves
/// decorated names (starting with `.?A`) alone.
#[must_use]
pub fn decorate_type_name(name: &str) -> String {
    if name.starts_with(".?A") {
        return name.to_owned();
    }
    let mut parts: Vec<&str> = name.split("::").collect();
    parts.reverse();
    format!(".?AV{}@@", parts.join("@"))
}

/// Lists up to `max_slots` slots of the primary vtable of `type_name`.
pub fn list_vtable(
    image: &PeImage<'_>,
    type_name: &str,
    max_slots: u32,
) -> Result<VtableListing, String> {
    let decorated = decorate_type_name(type_name);
    let vtable = find_vtable(image, &decorated).map_err(|e| e.to_string())?;
    let mut slots = Vec::new();
    for slot in 0..max_slots {
        match vtable_slot_target(image, &decorated, vtable.0, slot) {
            Ok(rva) => slots.push(rva),
            Err(_) => break,
        }
    }
    Ok(VtableListing {
        type_name: decorated,
        vtable,
        slots,
    })
}

/// Result of [`self_check`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct SelfCheckReport {
    /// `RUNTIME_FUNCTION` entries in the exception directory.
    pub runtime_functions: usize,
    /// Data-section strings found.
    pub strings: usize,
    /// Strings that are unique, referenced by exactly one `lea`, inside a known function.
    pub candidates: usize,
    /// Samples tried.
    pub sampled: usize,
    /// Samples whose `string_ref` proposal resolved back to the function.
    pub string_ref_ok: usize,
    /// Samples whose pattern proposal resolved back to the function.
    pub pattern_ok: usize,
    /// Samples with at least one working signature of either kind.
    pub covered: usize,
    /// The verdict of [`SelfCheckReport::passed`], for JSON readers.
    pub passed: bool,
    /// Pattern lengths that worked, shortest to longest.
    pub pattern_lengths: Vec<usize>,
    /// Why samples failed (no bytes from the EXE).
    pub failures: BTreeMap<String, usize>,
}

impl SelfCheckReport {
    /// `true` when at least one sample was tried, every sample got at least one
    /// working signature, and at least 80% got a pattern. Real EXEs hold some
    /// functions whose bytes repeat elsewhere (identical template instances, thunks),
    /// so a pattern miss on a few is expected: their `string_ref` still finds them.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.sampled > 0 && self.covered == self.sampled && self.pattern_ok * 5 >= self.sampled * 4
    }
}

/// Proves the discovery pipeline on this EXE: picks `samples` strings spread evenly
/// over the image that are unique and referenced once from inside a known function,
/// then checks that both proposals resolve back to that function.
#[must_use]
pub fn self_check(image: &PeImage<'_>, samples: usize) -> SelfCheckReport {
    let mut report = SelfCheckReport {
        runtime_functions: image.runtime_function_count(),
        ..SelfCheckReport::default()
    };
    let all = data_strings(image);
    report.strings = all.len();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for (_, text) in &all {
        *counts.entry(text.as_str()).or_default() += 1;
    }
    // Prefer word-like strings of a sensible length: they make realistic anchors.
    let unique: Vec<&(Rva, String)> = all
        .iter()
        .filter(|(_, t)| counts.get(t.as_str()) == Some(&1))
        .filter(|(_, t)| (8..=64).contains(&t.len()))
        .collect();
    let targets: HashSet<u32> = unique.iter().map(|(r, _)| r.0).collect();
    let refs = lea_refs_to(image, &targets);
    let candidates: Vec<(Rva, &str, u32, Rva)> = unique
        .iter()
        .filter_map(|(rva, text)| {
            let r = refs.get(&rva.0)?;
            let [insn] = r.as_slice() else {
                return None;
            };
            let f = image.function_start(*insn)?;
            Some((*rva, text.as_str(), *insn, f))
        })
        .collect();
    report.candidates = candidates.len();
    if candidates.is_empty() || samples == 0 {
        return report;
    }
    let n = samples.min(candidates.len());
    let step = candidates.len() / n;
    for k in 0..n {
        let (rva, text, insn, function) = candidates[k * step];
        report.sampled += 1;
        let hit = StringHit {
            rva,
            text: text.to_owned(),
            unique: true,
            refs: vec![CodeRef {
                insn: Rva(insn),
                function: Some(function),
            }],
        };
        let (proposals, notes) = propose_signatures(image, function, &[hit]);
        let mut sref = false;
        let mut any = false;
        for p in &proposals {
            match &p.signature {
                Signature::StringRef { .. } => {
                    sref = true;
                    any = true;
                }
                Signature::Pattern { .. } => {
                    any = true;
                    report.pattern_ok += 1;
                    if let Some(len) = p
                        .note
                        .split(' ')
                        .next()
                        .and_then(|n| n.parse::<usize>().ok())
                    {
                        report.pattern_lengths.push(len);
                    }
                }
                Signature::VtableSlot { .. }
                | Signature::FieldDisp { .. }
                | Signature::FieldInsn { .. }
                | Signature::RegisteredName { .. } => {}
            }
        }
        if sref {
            report.string_ref_ok += 1;
        }
        if any {
            report.covered += 1;
        }
        for note in notes {
            // Keep failure reasons free of strings and bytes from the EXE.
            let kind = if note.contains("pattern") {
                "pattern not unique"
            } else if note.contains("is ambiguous") {
                "string_ref ambiguous"
            } else {
                "other"
            };
            *report.failures.entry(kind.to_owned()).or_default() += 1;
        }
    }
    report.pattern_lengths.sort_unstable();
    report.passed = report.passed();
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

    /// Builds an image with two functions covered by `.pdata`: the second one split
    /// into a primary entry and a chained fragment, and three strings.
    fn fixture() -> (Vec<u8>, u32, u32, u32) {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let mut rdata = Blob::data(rdata_rva, 0x200);
        let s_save = rdata.put_cstr(0x10, "SaveGame: writing slot");
        let s_load = rdata.put_cstr(0x40, "LoadGame: reading slot");
        let _dup1 = rdata.put_cstr(0x80, "Duplicate");
        let _dup2 = rdata.put_cstr(0x90, "Duplicate");
        // Unwind infos: a plain one at 0x100, a chained one at 0x110.
        rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
        // version 1 | flags CHAININFO (4) << 3, no codes; then the parent entry.
        rdata.put(0x110, &[0x01 | (0x4 << 3), 0x00, 0x00, 0x00]);

        let mut text = Blob::code(text_rva, 0x400);
        // Function A at 0x40: a distinctive prologue, then the lea of the save string.
        let f_a = text.put(
            0x40,
            &[
                0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xFA,
            ],
        );
        text.put_lea_rcx(0x40 + 0x20, s_save);
        text.put_call(0x40 + 0x27, text_rva + 0x200);
        text.put(0x40 + 0x2C, &[0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3]);
        // Function B at 0x100, with a chained fragment at 0x180 that references the
        // load string.
        let f_b = text.put(
            0x100,
            &[
                0x40, 0x53, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xD9, 0x33, 0xC0, 0x89,
            ],
        );
        text.put(
            0x100 + 0x0C,
            &[0x44, 0x24, 0x28, 0x90, 0x90, 0x90, 0x90, 0x90],
        );
        let lea_b = text.put_lea_rcx(0x188, s_load);

        let mut pdata = Blob::data(pdata_rva, 0x40);
        let entries = [
            (f_a, f_a + 0x40, rdata_rva + 0x100),
            (f_b, f_b + 0x40, rdata_rva + 0x100),
            (text_rva + 0x180, text_rva + 0x1A0, rdata_rva + 0x110),
        ];
        for (i, (b, e, u)) in entries.iter().enumerate() {
            pdata.put_u32(i * 12, *b);
            pdata.put_u32(i * 12 + 4, *e);
            pdata.put_u32(i * 12 + 8, *u);
        }
        // Chained unwind info's parent = function B's entry.
        rdata.put_u32(0x114, f_b);
        rdata.put_u32(0x118, f_b + 0x40);
        rdata.put_u32(0x11C, rdata_rva + 0x100);

        let file = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, 36)
            .build_file();
        (file, f_a, f_b, lea_b)
    }

    #[test]
    fn function_start_uses_pdata_and_follows_chains() {
        let (file, f_a, f_b, lea_b) = fixture();
        let image = PeImage::from_file_bytes(&file).unwrap();
        assert_eq!(image.runtime_function_count(), 3);
        assert_eq!(image.function_start(f_a + 0x21), Some(Rva(f_a)));
        assert_eq!(image.function_start(lea_b), Some(Rva(f_b)));
        assert_eq!(image.function_start(f_a + 0x300), None);
    }

    #[test]
    fn grep_finds_strings_refs_and_functions() {
        let (file, f_a, f_b, _) = fixture();
        let image = PeImage::from_file_bytes(&file).unwrap();
        let hits = grep_strings(&image, "game:", 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].refs[0].function, Some(Rva(f_a)));
        assert_eq!(hits[1].refs[0].function, Some(Rva(f_b)));
        assert!(hits.iter().all(|h| h.unique));
        let dup = grep_strings(&image, "duplicate", 10);
        assert_eq!(dup.len(), 2);
        assert!(dup.iter().all(|h| !h.unique));
    }

    #[test]
    fn proposals_resolve_back_to_the_function() {
        let (file, _, f_b, _) = fixture();
        let image = PeImage::from_file_bytes(&file).unwrap();
        let hit = find_string(&image, "LoadGame: reading slot").unwrap();
        let (proposals, notes) = propose_signatures(&image, Rva(f_b), &[hit]);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(proposals.len(), 2);
        assert!(matches!(
            proposals[0].signature,
            Signature::StringRef { offset, .. } if offset < 0
        ));
        for p in &proposals {
            assert_eq!(p.signature.resolve(&image).unwrap(), Rva(f_b));
        }
    }

    #[test]
    fn self_check_passes_on_the_fixture() {
        let (file, _, _, _) = fixture();
        let image = PeImage::from_file_bytes(&file).unwrap();
        let report = self_check(&image, 5);
        assert_eq!(report.candidates, 2, "{report:?}");
        assert!(report.passed(), "{report:?}");
        let json = serde_json::to_string(&report).unwrap();
        assert!(!json.contains("SaveGame"), "report must not leak strings");
    }

    #[test]
    fn self_check_tolerates_a_few_pattern_misses() {
        let r = |covered, pattern_ok| SelfCheckReport {
            sampled: 20,
            string_ref_ok: covered,
            covered,
            pattern_ok,
            ..SelfCheckReport::default()
        };
        assert!(r(20, 20).passed());
        assert!(
            r(20, 19).passed(),
            "one function with repeated bytes is normal"
        );
        assert!(r(20, 16).passed());
        assert!(
            !r(20, 15).passed(),
            "under 80% patterns means the pattern tool is off"
        );
        assert!(
            !r(19, 20).passed(),
            "every sample needs a working signature"
        );
        assert!(!SelfCheckReport::default().passed());
    }

    #[test]
    fn wildcards_relative_operands() {
        assert_eq!(
            wildcard_pattern(&[0x48, 0x8B, 0x05, 1, 2, 3, 4, 0x0F, 0x84, 1, 2, 3, 4, 0xC3]),
            "48 8B 05 ?? ?? ?? ?? 0F 84 ?? ?? ?? ?? C3"
        );
        assert_eq!(
            wildcard_pattern(&[0xFF, 0x15, 1, 2, 3, 4, 0x90, 0xE8, 1, 2, 3, 4]),
            "FF 15 ?? ?? ?? ?? 90 E8"
        );
    }

    #[test]
    fn wildcards_every_rip_relative_operand() {
        // movsd xmm0,[rip]; movaps xmm1,[rip]; cmp byte [rip],0; mov dword [rip],1;
        // movss xmm8,[rip]; mov eax,[rcx+130h] (a field, not a distance).
        assert_eq!(
            wildcard_pattern(&[
                0xF2, 0x0F, 0x10, 0x05, 1, 2, 3, 4, 0x0F, 0x28, 0x0D, 1, 2, 3, 4, 0x80, 0x3D, 1, 2,
                3, 4, 0x00, 0xC7, 0x05, 1, 2, 3, 4, 1, 0, 0, 0, 0xF3, 0x44, 0x0F, 0x10, 0x05, 1, 2,
                3, 4, 0x8B, 0x81, 0x30, 1, 0, 0,
            ]),
            "F2 0F 10 05 ?? ?? ?? ?? 0F 28 0D ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00 \
             C7 05 ?? ?? ?? ?? 01 00 00 00 F3 44 0F 10 05 ?? ?? ?? ?? 8B 81 30 01 00 00"
        );
        // An operand byte that looks like a `call` opcode stays.
        assert_eq!(
            wildcard_pattern(&[0xB8, 0xE8, 1, 2, 3, 0xC3]),
            "B8 E8 01 02 03 C3"
        );
        // An instruction that the end cuts off is left out.
        assert_eq!(wildcard_pattern(&[0x90, 0xF2, 0x0F, 0x10, 0x05, 1]), "90");
    }

    #[test]
    fn a_pattern_with_a_lookalike_is_a_last_resort() {
        // Two functions that differ in one field offset at the start, and in more later on.
        let text_rva = section_rva(0);
        let head = |field: u8| {
            let mut code = vec![0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20];
            code.extend([0x48, 0x8B, 0x99, field, 0x02, 0x00, 0x00]);
            code.extend([0x48, 0x8B, 0xFA, 0x48, 0x8B, 0xCB, 0x48, 0x85, 0xC9]);
            code
        };
        let tail = [0xB8, 0x11, 0x22, 0x33, 0x44, 0xBA, 0x55, 0x66, 0x77, 0x08];
        let image_of = |first_tail: &[u8]| {
            let mut text = Blob::code(text_rva, 0x400);
            text.put(0x40, &[head(0x40), first_tail.to_vec()].concat());
            text.put(0x100, &[head(0x48), vec![0xC3]].concat());
            PeBuilder::new()
                .section(".text", SCN_CODE, text.bytes)
                .build_file()
        };
        let target = Rva(text_rva + 0x40);

        let file = image_of(&tail);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let (_, len, lookalike) = unique_pattern_graded(&image, target).unwrap();
        assert!(!lookalike);
        assert!(len > 24, "{len} bytes do not reach the part that differs");

        // Without that later part only the field offset tells them apart: say so.
        let file = image_of(&[0xC3]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let (proposals, notes) = propose_signatures(&image, target, &[]);
        assert_eq!(proposals.len(), 1);
        assert_eq!(notes, [LOOKALIKE_NOTE]);
    }

    #[test]
    fn decorates_type_names() {
        assert_eq!(decorate_type_name("Player"), ".?AVPlayer@@");
        assert_eq!(decorate_type_name("game::Player"), ".?AVPlayer@game@@");
        assert_eq!(decorate_type_name(".?AUFoo@@"), ".?AUFoo@@");
    }
}

/// Finds where the displacement `field_offset` sits inside the instruction at `insn`:
/// returns `(disp_at, size)`, preferring a 32-bit displacement.
#[must_use]
pub fn find_field_disp(image: &PeImage<'_>, insn: Rva, field_offset: u32) -> Option<(u8, u8)> {
    let code = image.read(insn, 15).or_else(|| image.read(insn, 8))?;
    let disp32 = (1..code.len().saturating_sub(3)).find(|&k| {
        u32::from_le_bytes([code[k], code[k + 1], code[k + 2], code[k + 3]]) == field_offset
    });
    if let Some(k) = disp32 {
        return Some((k as u8, 4));
    }
    if field_offset < 0x80 {
        // A ModRM byte with mod=01 (disp8) comes right before the displacement.
        return (2..code.len().min(8))
            .find(|&k| u32::from(code[k]) == field_offset && code[k - 1] & 0xC0 == 0x40)
            .map(|k| (k as u8, 1));
    }
    None
}

/// Proposes a `field_disp` signature for the instruction at `insn`, which reads the field
/// at byte offset `field_offset` (seen in a disassembler or in [`grep_strings`] output).
/// The pattern wildcards the displacement and moving operands, starts at the
/// instruction or up to 32 bytes before it, and must resolve back to `field_offset`.
///
/// The offsets of other fields are wildcards too, and an instruction that only they tell
/// apart is refused. Code that does the same to one member after another (a constructor,
/// for example) is like that: when an update inserts a member, the old offsets are found
/// again at the member before, and the signature returns that one.
pub fn propose_field_signature(
    image: &PeImage<'_>,
    insn: Rva,
    field_offset: u32,
) -> Result<Signature, String> {
    field_signature_graded(image, insn, field_offset).map(|(sig, _)| sig)
}

/// Like [`propose_field_signature`], and says whether the pattern has a look-alike. One
/// without is preferred.
fn field_signature_graded(
    image: &PeImage<'_>,
    insn: Rva,
    field_offset: u32,
) -> Result<(Signature, bool), String> {
    if !image.is_code(u64::from(insn.0)) {
        return Err(format!("{insn} is not in an executable section"));
    }
    let (disp_at, size) = find_field_disp(image, insn, field_offset).ok_or_else(|| {
        format!("the instruction at {insn} has no displacement equal to 0x{field_offset:X}")
    })?;
    let mut last = String::from("no bytes at the instruction");
    let mut fallback = None;
    for back in instructions_before(image, insn) {
        let start = insn.0 - back;
        for len in PATTERN_LENGTHS {
            let Some(code) = image.read(Rva(start), len) else {
                break;
            };
            let mut parts: Vec<String> = wildcard_pattern(code)
                .split(' ')
                .map(str::to_owned)
                .collect();
            let first = (back + u32::from(disp_at)) as usize;
            let mut offsets = field_displacements(code);
            offsets.push((first, size));
            for (at, n) in offsets {
                for p in parts.iter_mut().skip(at).take(usize::from(n)) {
                    "??".clone_into(p);
                }
            }
            while parts.last().is_some_and(|p| p == "??") {
                parts.pop();
            }
            let concrete = parts.iter().filter(|p| *p != "??").count();
            if concrete < 8 || parts.len() < first {
                last = format!("{len}-byte pattern has only {concrete} fixed bytes");
                continue;
            }
            let sig: Signature = match serde_json::from_value(serde_json::json!({
                "kind": "field_disp",
                "pattern": parts.join(" "),
                "offset": back,
                "disp_at": disp_at,
                "size": size,
            })) {
                Ok(s) => s,
                Err(e) => {
                    last = e.to_string();
                    continue;
                }
            };
            match sig.resolve(image) {
                Ok(v) if v.0 == field_offset => {
                    let Signature::FieldDisp {
                        pattern: Some(pattern),
                        ..
                    } = &sig
                    else {
                        continue;
                    };
                    if !has_lookalike(image, pattern, Rva(start)) {
                        return Ok((sig, false));
                    }
                    fallback.get_or_insert((sig, true));
                }
                Ok(v) => last = format!("pattern resolved to offset {v}"),
                Err(e) => last = e.to_string(),
            }
        }
    }
    fallback.ok_or_else(|| {
        format!("no unique field signature without the offsets of other fields: {last}")
    })
}

/// Where `code` holds the offset of a field: `(position, size)` of the displacement of every
/// memory operand with a base register other than RSP.
fn field_displacements(code: &[u8]) -> Vec<(usize, u8)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < code.len() {
        let Some(insn) = decode_insn(&code[i..]) else {
            i += 1;
            continue;
        };
        if let Some(m) = insn.memory {
            if m.disp_size > 0 && m.base_reg.is_some_and(|r| r != 4) {
                out.push((i + usize::from(m.disp_offset), m.disp_size));
            }
        }
        i += usize::from(insn.len);
    }
    out
}

/// Proposes two `field_disp` signatures for the field at byte offset `field_offset`, so
/// that an update that sends one of them to another field makes the anchor refuse instead
/// of returning the wrong offset.
///
/// The first is what [`propose_field_signature`] gives for `insn`. The second comes from
/// `also`: other instructions that the caller says read the same field, best from another
/// function. The first one that gives a working signature is used. When `also` is empty,
/// another instruction of the same function with the same displacement and base register is
/// looked for. That is a guess, and a wrong one can only make the anchor refuse.
///
/// The strings are notes for the user. Without a second signature there is one proposal and
/// a note that asks for another instruction.
pub fn propose_field_signatures(
    image: &PeImage<'_>,
    insn: Rva,
    field_offset: u32,
    also: &[Rva],
) -> Result<(Vec<Proposal>, Vec<String>), String> {
    let (first, lookalike) = field_signature_graded(image, insn, field_offset)?;
    let taken = field_pattern_span(image, &first);
    let mut notes = Vec::new();
    if lookalike {
        notes.push(LOOKALIKE_NOTE.to_owned());
    }
    let mut second = None;
    for &other in also {
        if other == insn {
            notes.push(format!("{other} is the instruction that was already used"));
            continue;
        }
        match propose_field_signature(image, other, field_offset) {
            Ok(sig) => {
                second = Some((sig, other));
                break;
            }
            Err(e) => notes.push(format!("{other}: {e}")),
        }
    }
    if also.is_empty() {
        second = same_field_in_function(image, insn, field_offset)
            .into_iter()
            .filter(|at| taken.as_ref().is_none_or(|t| !t.contains(&at.0)))
            .find_map(|at| Some((propose_field_signature(image, at, field_offset).ok()?, at)));
    }
    let proposal = |signature, at: Rva| Proposal {
        signature,
        note: format!("displacement of the instruction at {at}"),
    };
    let mut proposals = vec![proposal(first, insn)];
    match second {
        Some((sig, at)) => proposals.push(proposal(sig, at)),
        None => notes.push(
            "only one signature was found, so nothing checks it after a game update: name another instruction that reads the same field, best in another function"
                .to_owned(),
        ),
    }
    Ok((proposals, notes))
}

/// The code that the pattern of a `field_disp` signature covers.
fn field_pattern_span(image: &PeImage<'_>, sig: &Signature) -> Option<std::ops::Range<u32>> {
    let Signature::FieldDisp {
        pattern: Some(pattern),
        ..
    } = sig
    else {
        return None;
    };
    let at = sig.code_anchor(image)?.ok()?.0;
    Some(at..at + pattern.len() as u32)
}

/// Other instructions of the function around `insn` with its displacement and base register.
fn same_field_in_function(image: &PeImage<'_>, insn: Rva, field_offset: u32) -> Vec<Rva> {
    let operand = |at: u32| decode_insn(code_at(image, at)?)?.memory;
    let Some(base) = operand(insn.0).and_then(|m| m.base_reg) else {
        return Vec::new();
    };
    let Some(start) = image.function_start(insn.0) else {
        return Vec::new();
    };
    image
        .function_ranges(start)
        .into_iter()
        .flat_map(|r| {
            instruction_starts(image, r.begin, r.end)
                .into_iter()
                .map(move |s| r.begin + s)
        })
        .filter(|&at| at != insn.0)
        .filter(|&at| {
            operand(at).is_some_and(|m| m.base_reg == Some(base) && m.disp as u32 == field_offset)
        })
        .map(Rva)
        .collect()
}

#[cfg(test)]
mod field_tests {
    use super::*;
    use sledgehammer_scan::anchor::{Anchor, TargetKind};
    use sledgehammer_scan::mock_world::MockWorld;
    use sledgehammer_scan::resolver::scan_anchor;
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

    #[test]
    fn proposes_signatures_that_survive_a_field_move() {
        let world = MockWorld::new(0, 0);
        let bytes = world.image_file();
        let image = PeImage::from_file_bytes(&bytes).unwrap();
        // `movss xmm0, [rcx+disp32]` of character.health sits at .text + 0x204.
        let insn = Rva(section_rva(0) + 0x204);
        assert_eq!(find_field_disp(&image, insn, 0x130), Some((4, 4)));
        let sig = propose_field_signature(&image, insn, 0x130).unwrap();
        assert!(sig.describe().contains("??"), "{}", sig.describe());

        let moved = MockWorld::new(0x10, 0x40);
        let moved_bytes = moved.image_file();
        let moved_image = PeImage::from_file_bytes(&moved_bytes).unwrap();
        assert_eq!(sig.resolve(&moved_image).unwrap().0, 0x170);

        // disp8 form (`mov eax, [rcx+8]` of inventory.count at .text + 0x386).
        assert_eq!(
            find_field_disp(&image, Rva(section_rva(0) + 0x386), 8),
            Some((2, 1))
        );
        assert!(propose_field_signature(&image, insn, 0x999).is_err());
    }

    /// `.text` with functions at 0x40, 0xC0 and so on, each with unwind data.
    fn image_file(functions: &[Vec<u8>]) -> Vec<u8> {
        let mut text = Blob::code(section_rva(0), 0x1000);
        let mut rdata = Blob::data(section_rva(1), 0x100);
        rdata.put(0, &[1, 0, 0, 0]);
        let mut pdata = Blob::data(section_rva(2), 0x200);
        for (k, code) in functions.iter().enumerate() {
            let start = text.put(0x40 + k * 0x80, code);
            pdata.put_u32(k * 12, start);
            pdata.put_u32(k * 12 + 4, start + code.len() as u32);
            pdata.put_u32(k * 12 + 8, section_rva(1));
        }
        PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, section_rva(2), functions.len() as u32 * 12)
            .build_file()
    }

    fn insn(function: u32, at: u32) -> Rva {
        Rva(section_rva(0) + 0x40 + function * 0x80 + at)
    }

    /// `mov eax, [rcx+field]`, then code that no other test function has.
    fn read(field: u32, mark: u32) -> Vec<u8> {
        let mut code = vec![0x8B, 0x81];
        code.extend(field.to_le_bytes());
        code.push(0xBA);
        code.extend(mark.to_le_bytes());
        code.extend([0x0F, 0xAF, 0xC2, 0x05]);
        code.extend((!mark).to_le_bytes());
        code
    }

    fn anchor(proposals: &[Proposal]) -> Anchor {
        let signatures = proposals.iter().map(|p| p.signature.clone()).collect();
        Anchor::new(TargetKind::FieldOffset, signatures)
    }

    const RET: [u8; 1] = [0xC3];
    const FIRST: u32 = 0x1122_3344;
    const SECOND: u32 = 0x5566_7788;

    #[test]
    fn a_second_reader_checks_the_first() {
        let two = |a: u32, b: u32| {
            image_file(&[
                [read(a, FIRST), RET.to_vec()].concat(),
                [read(b, SECOND), RET.to_vec()].concat(),
            ])
        };
        let file = two(0x130, 0x130);
        let image = PeImage::from_file_bytes(&file).unwrap();
        // The first `also` has no such displacement: it is reported and the next one used.
        let also = [insn(1, 6), insn(1, 0)];
        let (proposals, notes) =
            propose_field_signatures(&image, insn(0, 0), 0x130, &also).unwrap();
        assert_eq!(proposals.len(), 2, "{notes:?}");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert_eq!(
            proposals[0].signature,
            propose_field_signature(&image, insn(0, 0), 0x130).unwrap()
        );

        // Both agree after the field moved.
        let file = two(0x148, 0x148);
        let moved = PeImage::from_file_bytes(&file).unwrap();
        let found = scan_anchor(&moved, &anchor(&proposals)).unwrap();
        assert_eq!(found.rva, Rva(0x148));

        // It moved in only one of the two places: refuse, whichever is right.
        for (a, b) in [(0x148, 0x130), (0x130, 0x148)] {
            let file = two(a, b);
            let split = PeImage::from_file_bytes(&file).unwrap();
            assert!(scan_anchor(&split, &anchor(&proposals)).is_err());
        }
    }

    #[test]
    fn a_second_reader_is_looked_for_in_the_same_function() {
        // The second read is far enough away that the first pattern does not cover it. A
        // read of the same offset through another register is something else.
        let mut other_base = read(0x130, 0x0102_0304);
        other_base[1] = 0x82;
        let body = [
            read(0x130, FIRST),
            other_base,
            read(0x130, SECOND),
            RET.to_vec(),
        ]
        .concat();
        let file = image_file(&[body, [read(0x40, 9), RET.to_vec()].concat()]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let (proposals, notes) = propose_field_signatures(&image, insn(0, 0), 0x130, &[]).unwrap();
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(proposals.len(), 2);
        let at = proposals[1].signature.code_anchor(&image).unwrap().unwrap();
        let Signature::FieldDisp { offset, .. } = &proposals[1].signature else {
            panic!("{proposals:?}")
        };
        assert_eq!(at.0 + *offset as u32, insn(0, 38).0);
    }

    #[test]
    fn asks_for_another_instruction_when_there_is_no_second_reader() {
        let file = image_file(&[[read(0x130, FIRST), RET.to_vec()].concat()]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        for also in [&[][..], &[insn(0, 0)][..]] {
            let (proposals, notes) =
                propose_field_signatures(&image, insn(0, 0), 0x130, also).unwrap();
            assert_eq!(proposals.len(), 1);
            assert!(notes.last().unwrap().contains("name another instruction"));
        }
    }

    #[test]
    fn refuses_a_pattern_that_only_other_field_offsets_make_unique() {
        // A constructor that clears one member after another. With a member inserted in
        // front, the bytes that cleared one member now clear the one after it.
        let clear = |from: u32| {
            let mut code = vec![0x48, 0x8B, 0xD9];
            for k in 0..32 {
                code.extend([0x48, 0x89, 0x83]);
                code.extend((from + k * 8).to_le_bytes());
            }
            code.push(0xC3);
            code
        };
        let file = image_file(&[clear(0x200)]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let err = propose_field_signature(&image, insn(0, 3 + 7 * 7), 0x238).unwrap_err();
        assert!(err.contains("without the offsets of other fields"), "{err}");
    }
}

#[cfg(test)]
mod data_tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

    /// A piece of test code.
    enum Op {
        Raw(&'static [u8]),
        /// Bytes up to a RIP-relative displacement, its target, and the immediate after it.
        Rip(&'static [u8], u32, &'static [u8]),
    }
    use Op::{Raw, Rip};

    /// `.data`, where the test globals live.
    fn global(at: u32) -> u32 {
        section_rva(3) + at
    }

    /// An image with a function every 0x80 bytes. `unwind` gives them unwind data.
    fn image_file(functions: &[Vec<Op>], unwind: bool) -> Vec<u8> {
        let (text_rva, rdata_rva) = (section_rva(0), section_rva(1));
        let mut text = Blob::code(text_rva, 0x1000);
        let mut rdata = Blob::data(rdata_rva, 0x100);
        rdata.put(0, &[1, 0, 0, 0]);
        let mut pdata = Blob::data(section_rva(2), 0x200);
        for (k, ops) in functions.iter().enumerate() {
            let start = 0x40 + k * 0x80;
            let mut at = start;
            for op in ops {
                match op {
                    Raw(bytes) => {
                        text.put(at, bytes);
                        at += bytes.len();
                    }
                    Rip(head, target, tail) => {
                        let end = at + head.len() + 4 + tail.len();
                        let disp = i64::from(*target) - (i64::from(text_rva) + end as i64);
                        text.put(at, head);
                        text.put(at + head.len(), &(disp as i32).to_le_bytes());
                        text.put(at + head.len() + 4, tail);
                        at = end;
                    }
                }
            }
            pdata.put_u32(k * 12, text_rva + start as u32);
            pdata.put_u32(k * 12 + 4, text_rva + at as u32);
            pdata.put_u32(k * 12 + 8, rdata_rva);
        }
        let table = if unwind {
            functions.len() as u32 * 12
        } else {
            0
        };
        PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .section(".data", SCN_DATA, vec![0; 0x200])
            .data_directory(3, section_rva(2), table)
            .build_file()
    }

    const PROLOGUE: Op = Raw(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20]);
    const LOAD: &[u8] = &[0x48, 0x8B, 0x05];

    /// Reads `target` through a pointer load, with `tail` after it.
    fn reader(target: u32, tail: &'static [u8]) -> Vec<Op> {
        vec![PROLOGUE, Rip(LOAD, target, &[]), Raw(tail)]
    }

    const TAIL_A: &[u8] = &[
        0x48, 0x85, 0xC0, 0x74, 0x09, 0xF3, 0x0F, 0x10, 0x80, 0x30, 0x01, 0, 0, 0xC3,
    ];
    const TAIL_B: &[u8] = &[
        0x8B, 0x88, 0x44, 0x02, 0, 0, 0x03, 0xCA, 0x89, 0x88, 0x44, 0x02, 0, 0, 0xC3,
    ];

    fn pattern_parts(p: &Proposal) -> (i32, u8, u8) {
        let Signature::Pattern {
            offset,
            rip: Some(rip),
            ..
        } = &p.signature
        else {
            panic!("{p:?}")
        };
        (*offset, rip.disp_at, rip.insn_len)
    }

    #[test]
    fn a_global_gets_one_signature_from_each_of_two_functions() {
        let g = global(0x40);
        let file = image_file(&[reader(g, TAIL_A), reader(g, TAIL_B)], true);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let (proposals, notes) = propose_data_signatures(&image, Rva(g));
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(proposals.len(), 2);
        let functions: HashSet<u32> = proposals
            .iter()
            .map(|p| {
                assert_eq!(p.signature.resolve(&image), Ok(Rva(g)));
                let at = p.signature.anchor(&image).unwrap().unwrap();
                image.function_start(at.0).unwrap().0
            })
            .collect();
        assert_eq!(functions.len(), 2);

        // An update moves the code and the global: both still find it.
        let g = global(0x90);
        let moved = image_file(
            &[
                reader(global(0x10), &[0x90, 0xC3]),
                reader(g, TAIL_B),
                reader(g, TAIL_A),
            ],
            true,
        );
        let moved = PeImage::from_file_bytes(&moved).unwrap();
        for p in &proposals {
            assert_eq!(p.signature.resolve(&moved), Ok(Rva(g)));
        }
    }

    #[test]
    fn an_immediate_after_the_displacement_counts_as_part_of_the_instruction() {
        let g = global(0x44);
        // cmp dword [rip+X], 7
        let function = vec![PROLOGUE, Rip(&[0x83, 0x3D], g, &[0x07]), Raw(TAIL_A)];
        for unwind in [true, false] {
            let file = image_file(std::slice::from_ref(&function), unwind);
            let image = PeImage::from_file_bytes(&file).unwrap();
            let (proposals, _) = propose_data_signatures(&image, Rva(g));
            assert_eq!(proposals.len(), 1);
            let (_, disp_at, insn_len) = pattern_parts(&proposals[0]);
            assert_eq!((disp_at, insn_len), (2, 7));
            assert_eq!(proposals[0].signature.resolve(&image), Ok(Rva(g)));
        }
    }

    #[test]
    fn a_pattern_can_start_before_the_instruction() {
        // Readers that are the same from the load up to the next function's load, so only
        // what comes before tells the first one apart.
        let (g, other) = (global(0x40), global(0x48));
        let read = |first: &'static [u8], target| {
            vec![PROLOGUE, Raw(first), Rip(LOAD, target, &[]), Raw(&[0xC3])]
        };
        let file = image_file(
            &[
                read(&[0xBA, 0x11, 0x22, 0x33, 0x44], g),
                read(&[0xBA, 0x55, 0x66, 0x77, 0x08], other),
                read(&[0xBA, 0x55, 0x66, 0x77, 0x08], other),
            ],
            true,
        );
        let image = PeImage::from_file_bytes(&file).unwrap();
        let (proposals, notes) = propose_data_signatures(&image, Rva(g));
        assert_eq!(proposals.len(), 1, "{notes:?}");
        let (offset, disp_at, insn_len) = pattern_parts(&proposals[0]);
        assert!((8..=32).contains(&offset), "{offset}");
        assert_eq!((disp_at, insn_len), (3, 7));
        assert_eq!(proposals[0].signature.resolve(&image), Ok(Rva(g)));
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("only one signature"), "{notes:?}");
    }

    #[test]
    fn a_near_copy_is_a_problem_only_when_it_reads_another_global() {
        const ONE: &[u8] = &[0x8B, 0x88, 0x40, 0x02, 0, 0, 0x03, 0xCA, 0xC3];
        const TWO: &[u8] = &[0x8B, 0x88, 0x48, 0x02, 0, 0, 0x03, 0xCA, 0xC3];
        let g = global(0x40);
        for (target, risky) in [(g, false), (global(0x48), true)] {
            let file = image_file(
                &[reader(g, ONE), reader(target, TWO), reader(target, TWO)],
                true,
            );
            let image = PeImage::from_file_bytes(&file).unwrap();
            let (proposals, notes) = propose_data_signatures(&image, Rva(g));
            assert!(!proposals.is_empty(), "{notes:?}");
            assert_eq!(notes.iter().any(|n| n == LOOKALIKE_NOTE), risky);
        }
    }

    #[test]
    fn refuses_what_is_not_a_referenced_global() {
        let file = image_file(&[reader(global(0x40), TAIL_A)], true);
        let image = PeImage::from_file_bytes(&file).unwrap();
        for (rva, why) in [
            (global(0x80), "no instruction refers to"),
            (section_rva(0) + 0x40, "executable section"),
            (section_rva(5), "not in any section"),
        ] {
            let (proposals, notes) = propose_data_signatures(&image, Rva(rva));
            assert!(proposals.is_empty());
            assert_eq!(notes.len(), 1);
            assert!(notes[0].contains(why), "{notes:?}");
        }
    }

    #[test]
    fn lists_the_globals_of_one_function() {
        let (a, b, constant) = (global(0x40), global(0x50), section_rva(1) + 0x40);
        let functions = [
            reader(global(0x60), TAIL_B),
            vec![
                PROLOGUE,
                Rip(LOAD, a, &[]),
                // movss xmm0, [constant]; cmp byte [b], 1
                Rip(&[0xF3, 0x0F, 0x10, 0x05], constant, &[]),
                Rip(&[0x80, 0x3D], b, &[0x01]),
                Raw(TAIL_A),
            ],
        ];
        let start = section_rva(0) + 0xC0;
        for unwind in [true, false] {
            let file = image_file(&functions, unwind);
            let image = PeImage::from_file_bytes(&file).unwrap();
            assert_eq!(
                globals_used_by(&image, Rva(start)),
                [
                    GlobalUse {
                        insn: Rva(start + 10),
                        global: Rva(a),
                        loads_pointer: true
                    },
                    GlobalUse {
                        insn: Rva(start + 25),
                        global: Rva(b),
                        loads_pointer: false
                    },
                ]
            );
        }
    }
}
