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
//! * [`self_check`] runs that pipeline on a deterministic sample of the EXE's own
//!   strings, to prove the tools work on a new game before anyone needs them.
//!
//! Output contains RVAs, the game's own strings and short byte patterns, the same
//! things the anchor table holds. It is meant for the local machine and the anchor table
//! pull request, never for CI logs.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::{find_vtable, vtable_slot_target, Signature};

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
/// code or data moves: `call`/`jmp rel32`, `jcc rel32`, `call`/`jmp [rip+X]`, and the
/// `disp32` of common RIP-relative `mov`/`lea`/arithmetic forms.
///
/// The wildcarding is a heuristic, not a disassembler: it can wildcard a byte that
/// was not really an operand, which only makes the pattern looser. Every pattern is
/// checked for uniqueness before it is proposed.
#[must_use]
pub fn wildcard_pattern(code: &[u8]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(code.len());
    let mut i = 0;
    let push_wild = |parts: &mut Vec<String>, n: usize| {
        parts.extend(std::iter::repeat_n("??".to_owned(), n));
    };
    while i < code.len() {
        let b = code[i];
        let rest = code.len() - i;
        // call/jmp rel32
        if matches!(b, 0xE8 | 0xE9) && rest >= 5 {
            parts.push(format!("{b:02X}"));
            push_wild(&mut parts, 4);
            i += 5;
            continue;
        }
        // jcc rel32
        if b == 0x0F && rest >= 6 && (0x80..=0x8F).contains(&code[i + 1]) {
            parts.push("0F".to_owned());
            parts.push(format!("{:02X}", code[i + 1]));
            push_wild(&mut parts, 4);
            i += 6;
            continue;
        }
        // call/jmp qword [rip+disp32]
        if b == 0xFF && rest >= 6 && matches!(code[i + 1], 0x15 | 0x25) {
            parts.push("FF".to_owned());
            parts.push(format!("{:02X}", code[i + 1]));
            push_wild(&mut parts, 4);
            i += 6;
            continue;
        }
        // [REX] op modrm(rip) disp32 for mov/lea/add/sub/cmp/movsxd/test.
        let (rex, at) = if (0x40..=0x4F).contains(&b) {
            (true, i + 1)
        } else {
            (false, i)
        };
        if at + 6 <= code.len()
            && matches!(
                code[at],
                0x8B | 0x89 | 0x8D | 0x03 | 0x2B | 0x3B | 0x39 | 0x63 | 0x85 | 0x33 | 0x0B | 0x23
            )
            && code[at + 1] & 0xC7 == 0x05
        {
            if rex {
                parts.push(format!("{b:02X}"));
            }
            parts.push(format!("{:02X}", code[at]));
            parts.push(format!("{:02X}", code[at + 1]));
            push_wild(&mut parts, 4);
            i = at + 6;
            continue;
        }
        parts.push(format!("{b:02X}"));
        i += 1;
    }
    while parts.last().is_some_and(|p| p == "??") {
        parts.pop();
    }
    parts.join(" ")
}

fn pattern_sig(pattern: &str) -> Option<Signature> {
    serde_json::from_value(serde_json::json!({ "kind": "pattern", "pattern": pattern })).ok()
}

/// The shortest unique pattern (12 to 128 bytes) at `target` that resolves back to
/// it, with its length.
pub fn unique_pattern_at(image: &PeImage<'_>, target: Rva) -> Result<(Signature, usize), String> {
    if !image.is_code(u64::from(target.0)) {
        return Err(format!("{target} is not in an executable section"));
    }
    let mut last = String::from("no bytes at the target");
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
            Ok(rva) if rva == target => return Ok((sig, len)),
            Ok(other) => last = format!("{len}-byte pattern resolved to {other}"),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("no unique pattern up to 128 bytes: {last}"))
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
    match unique_pattern_in(image, function) {
        Ok((sig, len, 0)) => proposals.push(Proposal {
            signature: sig,
            note: format!("{len} bytes at the function start"),
        }),
        Ok((sig, len, k)) => proposals.push(Proposal {
            signature: sig,
            note: format!("{len} bytes at +{k:#X} inside the function (the start is not unique)"),
        }),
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
    let first = match unique_pattern_at(image, function) {
        Ok((sig, len)) => return Ok((sig, len, 0)),
        Err(e) => e,
    };
    let Some(end) = image.runtime_function_for(function.0).map(|f| f.end) else {
        return Err(first);
    };
    let body = end.saturating_sub(function.0);
    let step = (body / (MAX_INTERIOR_WINDOWS as u32 + 1)).max(16);
    let mut k = step;
    while k + 12 <= body {
        if let Ok((sig, len)) = unique_pattern_at(image, Rva(function.0 + k)) {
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
                return Ok((sig, len, k));
            }
        }
        k += step;
    }
    Err(first)
}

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
                | Signature::FieldInsn { .. } => {}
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
pub fn propose_field_signature(
    image: &PeImage<'_>,
    insn: Rva,
    field_offset: u32,
) -> Result<Signature, String> {
    if !image.is_code(u64::from(insn.0)) {
        return Err(format!("{insn} is not in an executable section"));
    }
    let (disp_at, size) = find_field_disp(image, insn, field_offset).ok_or_else(|| {
        format!("the instruction at {insn} has no displacement equal to 0x{field_offset:X}")
    })?;
    let mut last = String::from("no bytes at the instruction");
    for back in [0u32, 8, 16, 32] {
        let Some(start) = insn.0.checked_sub(back) else {
            break;
        };
        if !image.is_code(u64::from(start)) {
            continue;
        }
        for len in PATTERN_LENGTHS {
            let Some(code) = image.read(Rva(start), len) else {
                break;
            };
            let mut parts: Vec<String> = wildcard_pattern(code)
                .split(' ')
                .map(str::to_owned)
                .collect();
            let first = (back + u32::from(disp_at)) as usize;
            for p in parts.iter_mut().skip(first).take(usize::from(size)) {
                *p = "??".to_owned();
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
                Ok(v) if v.0 == field_offset => return Ok(sig),
                Ok(v) => last = format!("pattern resolved to offset {v}"),
                Err(e) => last = e.to_string(),
            }
        }
    }
    Err(format!("no unique field signature: {last}"))
}

#[cfg(test)]
mod field_tests {
    use super::*;
    use sledgehammer_scan::mock_world::MockWorld;
    use sledgehammer_scan::testing::section_rva;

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
}
