//! Single-pass batched scanning of byte patterns, string references, and vtables.
//!
//! Instead of sweeping the game image once per signature, this module collects every
//! unique byte pattern, string literal, `lea` target, and RTTI type needed by a resolution
//! pass and sweeps each data and code section once, optionally split across caller-capped
//! scoped threads (`std::thread::scope`, no global thread pool).

use std::collections::HashMap;

use crate::error::SigError;
use crate::pattern::{BytePattern, ScanError, MAX_REPORTED_MATCHES};
use crate::pe::PeImage;
use crate::registered::{self, Query};
use crate::rva::Rva;
use crate::sig::{
    ambiguous, apply, read_field_disp, read_field_insn, vtable_slot_target, Signature, MAX_REPORTED,
};

/// Default automatic thread cap when `max_threads == 0`.
pub const DEFAULT_MAX_THREADS: usize = 4;

/// Minimum section bytes per worker when using automatic thread selection (`max_threads == 0`).
const AUTO_MIN_BYTES_PER_THREAD: usize = 64 * 1024;

/// Threshold above which multi-pattern scanning switches from per-pattern `memchr` sweeps
/// to a single-pass L1-resident 2-byte bigram bitset sweep.
const BIGRAM_BATCH_THRESHOLD: usize = 8;

/// Telemetry collected while resolving a batch of signatures.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BatchScanStats {
    /// Number of full executable-section sweeps performed (0 or 1 per code section).
    pub full_code_passes: usize,
    /// Number of full data-section sweeps performed.
    pub full_data_passes: usize,
    /// Number of deduplicated byte patterns scanned.
    pub patterns_scanned: usize,
    /// Number of deduplicated strings scanned.
    pub strings_scanned: usize,
    /// Number of deduplicated string `lea` targets scanned.
    pub lea_targets_scanned: usize,
}

/// Computes the worker chunk count for a slice of length `byte_len`.
///
/// `max_threads == 0` picks automatically up to [`DEFAULT_MAX_THREADS`] (only splitting
/// sections large enough to benefit). Explicit `max_threads >= 1` is honored directly up to
/// `byte_len` so tests and callers can control chunking deterministically.
fn choose_chunks(max_threads: usize, byte_len: usize) -> usize {
    if byte_len == 0 {
        return 1;
    }
    if max_threads == 0 {
        let avail = std::thread::available_parallelism()
            .map(|n| n.get().min(DEFAULT_MAX_THREADS))
            .unwrap_or(1);
        let max_by_size = (byte_len / AUTO_MIN_BYTES_PER_THREAD).max(1);
        avail.clamp(1, max_by_size)
    } else {
        max_threads.clamp(1, byte_len)
    }
}

/// Partitions `0..len` into `chunks` contiguous, non-overlapping start-offset ranges.
fn partition_ranges(len: usize, chunks: usize) -> Vec<(usize, usize)> {
    if len == 0 || chunks <= 1 {
        return vec![(0, len)];
    }
    let n = chunks.min(len);
    let base = len / n;
    let rem = len % n;
    let mut out = Vec::with_capacity(n);
    let mut start = 0usize;
    for i in 0..n {
        let size = base + usize::from(i < rem);
        let end = start + size;
        out.push((start, end));
        start = end;
    }
    out
}

struct BigramNode {
    pat_id: usize,
    anchor_off: usize,
    second_check: Option<(usize, u8)>,
    next: u32,
}

struct BigramIndex {
    /// 8 KiB L1-resident bitset indexed by little-endian `u16` bigram.
    present: Box<[u64; 1024]>,
    /// Linked-list heads indexed by `u16` bigram (`u32::MAX` = empty).
    heads: Vec<u32>,
    nodes: Vec<BigramNode>,
    max_anchor_off: usize,
    sparse_pat_ids: Vec<usize>,
}

impl BigramIndex {
    fn build(patterns: &[&BytePattern]) -> Self {
        let mut present = Box::new([0u64; 1024]);
        let mut heads = vec![u32::MAX; 65_536];
        let mut nodes = Vec::with_capacity(patterns.len());
        let mut max_anchor_off = 0usize;
        let mut sparse_pat_ids = Vec::new();

        for (pat_id, pat) in patterns.iter().enumerate() {
            if let Some((anchor_off, bigram)) = pat.rarest_bigram() {
                let b_usize = usize::from(bigram);
                present[b_usize >> 6] |= 1u64 << (bigram & 63);
                // Pick a 3rd concrete byte outside the bigram if one exists.
                let second_check = pat
                    .bytes()
                    .iter()
                    .zip(pat.mask())
                    .enumerate()
                    .find(|&(i, (_, &m))| m && i != anchor_off && i != anchor_off + 1)
                    .map(|(i, (&b, _))| (i, b));
                let next = heads[b_usize];
                heads[b_usize] = nodes.len() as u32;
                nodes.push(BigramNode {
                    pat_id,
                    anchor_off,
                    second_check,
                    next,
                });
                if anchor_off > max_anchor_off {
                    max_anchor_off = anchor_off;
                }
            } else {
                sparse_pat_ids.push(pat_id);
            }
        }

        Self {
            present,
            heads,
            nodes,
            max_anchor_off,
            sparse_pat_ids,
        }
    }
}

/// Scans `haystack` for one `BytePattern` whose match start must lie in `range_start..range_end`.
fn scan_single_pattern_in_range(
    haystack: &[u8],
    pat: &BytePattern,
    range_start: usize,
    range_end: usize,
    out: &mut Vec<usize>,
) {
    let pat_len = pat.len();
    if pat_len == 0 || haystack.len() < pat_len || range_start >= range_end {
        return;
    }
    let max_possible = haystack.len() - pat_len;
    if range_start > max_possible {
        return;
    }
    let max_start = (range_end - 1).min(max_possible);
    let (anchor_idx, anchor_byte) = pat.anchor();
    let second = pat.second_check();
    let search_window = &haystack[range_start + anchor_idx..=max_start + anchor_idx];

    for rel in memchr::memchr_iter(anchor_byte, search_window) {
        let start = range_start + rel;
        if let Some((idx2, b2)) = second {
            if haystack[start + idx2] != b2 {
                continue;
            }
        }
        if pat.matches_at(haystack, start) {
            out.push(start);
            if out.len() >= MAX_REPORTED_MATCHES {
                break;
            }
        }
    }
}

/// Scans `haystack` for all `patterns` with match starts in `range_start..range_end`.
fn scan_patterns_in_range(
    haystack: &[u8],
    patterns: &[&BytePattern],
    bigram_index: Option<&BigramIndex>,
    range_start: usize,
    range_end: usize,
) -> Vec<Vec<usize>> {
    let mut local_hits = vec![Vec::new(); patterns.len()];
    if patterns.is_empty() || range_start >= range_end || haystack.is_empty() {
        return local_hits;
    }

    if let Some(index) = bigram_index {
        if !index.nodes.is_empty() && haystack.len() >= 2 {
            let pos_start = range_start;
            let pos_end = range_end
                .saturating_add(index.max_anchor_off)
                .min(haystack.len() - 1);
            let present = &*index.present;
            let heads = &index.heads;
            let nodes = &index.nodes;

            for pos in pos_start..pos_end {
                let bigram = u16::from_le_bytes([haystack[pos], haystack[pos + 1]]);
                let word = usize::from(bigram >> 6);
                let bit = 1u64 << (bigram & 63);
                if present[word] & bit == 0 {
                    continue;
                }
                let mut node_idx = heads[usize::from(bigram)];
                while node_idx != u32::MAX {
                    let node = &nodes[node_idx as usize];
                    node_idx = node.next;
                    if let Some(start) = pos.checked_sub(node.anchor_off) {
                        if start >= range_start && start < range_end {
                            let slot = &mut local_hits[node.pat_id];
                            if slot.len() < MAX_REPORTED_MATCHES {
                                let second_ok = match node.second_check {
                                    Some((idx2, b2)) => haystack.get(start + idx2) == Some(&b2),
                                    None => true,
                                };
                                if second_ok && patterns[node.pat_id].matches_at(haystack, start) {
                                    slot.push(start);
                                }
                            }
                        }
                    }
                }
            }
        }

        for &pat_id in &index.sparse_pat_ids {
            scan_single_pattern_in_range(
                haystack,
                patterns[pat_id],
                range_start,
                range_end,
                &mut local_hits[pat_id],
            );
        }
    } else {
        for (pat_id, pat) in patterns.iter().enumerate() {
            scan_single_pattern_in_range(
                haystack,
                pat,
                range_start,
                range_end,
                &mut local_hits[pat_id],
            );
        }
    }

    local_hits
}

/// Scans `haystack` for every pattern in `patterns` in a single chunked sweep, returning
/// the exact same [`Result<usize, ScanError>`] per pattern as [`BytePattern::scan_unique`].
///
/// `max_threads == 0` chooses up to [`DEFAULT_MAX_THREADS`] automatically; `1` runs inline
/// on the caller's thread; larger values split the sweep across up to `max_threads` scoped
/// threads via `std::thread::scope`.
#[must_use]
pub fn batch_scan_unique(
    haystack: &[u8],
    patterns: &[&BytePattern],
    max_threads: usize,
) -> Vec<Result<usize, ScanError>> {
    batch_scan_unique_with_mode(
        haystack,
        patterns,
        max_threads,
        patterns.len() > BIGRAM_BATCH_THRESHOLD,
    )
}

/// Internal variant that lets tests exercise the bigram batch path directly on any count.
pub(crate) fn batch_scan_unique_with_mode(
    haystack: &[u8],
    patterns: &[&BytePattern],
    max_threads: usize,
    use_bigram: bool,
) -> Vec<Result<usize, ScanError>> {
    if patterns.is_empty() {
        return Vec::new();
    }
    let bigram_index = use_bigram.then(|| BigramIndex::build(patterns));
    let chunks = choose_chunks(max_threads, haystack.len());
    let ranges = partition_ranges(haystack.len(), chunks);

    let per_chunk: Vec<Vec<Vec<usize>>> = if ranges.len() <= 1 {
        let (s, e) = ranges[0];
        vec![scan_patterns_in_range(
            haystack,
            patterns,
            bigram_index.as_ref(),
            s,
            e,
        )]
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = ranges
                .iter()
                .map(|&(s, e)| {
                    let idx_ref = bigram_index.as_ref();
                    scope.spawn(move || scan_patterns_in_range(haystack, patterns, idx_ref, s, e))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("pattern scan worker panicked"))
                .collect()
        })
    };

    let mut merged = vec![Vec::new(); patterns.len()];
    for chunk_hits in per_chunk {
        for (pat_id, hits) in chunk_hits.into_iter().enumerate() {
            let dst = &mut merged[pat_id];
            if dst.len() < MAX_REPORTED_MATCHES {
                let remaining = MAX_REPORTED_MATCHES - dst.len();
                dst.extend(hits.into_iter().take(remaining));
            }
        }
    }

    merged
        .into_iter()
        .map(|hits| match hits.as_slice() {
            [] => Err(ScanError::NotFound),
            [only] => Ok(*only),
            _ => Err(ScanError::Ambiguous(hits)),
        })
        .collect()
}

struct LeaTargetSet<'a> {
    targets: &'a HashMap<u32, usize>,
    min_target: i64,
    max_target: i64,
    count: usize,
}

struct CstrLookup<'a> {
    map: &'a HashMap<&'a [u8], usize>,
    min_len: usize,
    max_len: usize,
}

type CodeChunkHits = (Vec<Vec<usize>>, Vec<Vec<u32>>);

/// Scans `sec_bytes` for all `lea r64, [rip+disp32]` instructions starting in
/// `range_start..range_end` that reference any RVA in `lea_set`.
fn scan_leas_in_range(
    sec_va: u32,
    sec_bytes: &[u8],
    lea_set: &LeaTargetSet<'_>,
    range_start: usize,
    range_end: usize,
) -> Vec<Vec<u32>> {
    let mut local_hits = vec![Vec::new(); lea_set.count];
    if lea_set.count == 0 || sec_bytes.len() < 7 || range_start >= range_end {
        return local_hits;
    }
    let max_possible = sec_bytes.len() - 7;
    if range_start > max_possible {
        return local_hits;
    }
    let max_i = (range_end - 1).min(max_possible);
    let opcode_window = &sec_bytes[range_start + 1..=max_i + 1];

    for rel in memchr::memchr_iter(0x8D, opcode_window) {
        let i = range_start + rel;
        if matches!(sec_bytes[i], 0x48 | 0x4C) && (sec_bytes[i + 2] & 0xC7) == 0x05 {
            let disp = i32::from_le_bytes([
                sec_bytes[i + 3],
                sec_bytes[i + 4],
                sec_bytes[i + 5],
                sec_bytes[i + 6],
            ]);
            let insn = i64::from(sec_va) + i as i64;
            let target = insn + 7 + i64::from(disp);
            if target >= lea_set.min_target && target <= lea_set.max_target {
                if let Some(&tid) = lea_set.targets.get(&(target as u32)) {
                    let slot = &mut local_hits[tid];
                    if slot.len() < MAX_REPORTED {
                        slot.push(insn as u32);
                    }
                }
            }
        }
    }

    local_hits
}

/// Scans one data section chunk `range_start..range_end` for all NUL-terminated target strings.
fn scan_strings_in_range(
    sec_va: u32,
    sec_bytes: &[u8],
    strings: &[&str],
    string_map: Option<&CstrLookup<'_>>,
    range_start: usize,
    range_end: usize,
) -> Vec<Vec<u32>> {
    let mut local_hits = vec![Vec::new(); strings.len()];
    if strings.is_empty() || range_start >= range_end || sec_bytes.is_empty() {
        return local_hits;
    }

    if let Some(lookup) = string_map {
        // Single-pass C-string run splitter using SIMD `memchr(0)`.
        // Every non-empty, NUL-free target string matched by `find_unique_string` sits
        // strictly between a boundary (`rel == 0 || sec_bytes[rel - 1] == 0`) and the
        // very next NUL terminator.
        let mut start = if range_start == 0 || sec_bytes[range_start - 1] == 0 {
            range_start
        } else {
            match memchr::memchr(0, &sec_bytes[range_start..]) {
                Some(off) => range_start + off + 1,
                None => return local_hits,
            }
        };

        while start < range_end {
            let Some(rel_nul) = memchr::memchr(0, &sec_bytes[start..]) else {
                break;
            };
            if rel_nul >= lookup.min_len && rel_nul <= lookup.max_len {
                let candidate = &sec_bytes[start..start + rel_nul];
                if let Some(&sid) = lookup.map.get(candidate) {
                    let slot = &mut local_hits[sid];
                    if slot.len() < MAX_REPORTED {
                        slot.push(sec_va + start as u32);
                    }
                }
            }
            start += rel_nul + 1;
        }
    } else {
        for (sid, s) in strings.iter().enumerate() {
            let mut needle = Vec::with_capacity(s.len() + 1);
            needle.extend_from_slice(s.as_bytes());
            needle.push(0);
            if sec_bytes.len() < needle.len() {
                continue;
            }
            let max_possible = sec_bytes.len() - needle.len();
            if range_start > max_possible {
                continue;
            }
            let max_start = (range_end - 1).min(max_possible);
            if !s.contains('\0') {
                // Match can start up to `max_start` and extend to `max_start + needle.len()`.
                let slice = &sec_bytes[range_start..max_start + needle.len()];
                for rel in memchr::memmem::find_iter(slice, &needle) {
                    let pos = range_start + rel;
                    if pos == 0 || sec_bytes[pos - 1] == 0 {
                        local_hits[sid].push(sec_va + pos as u32);
                        if local_hits[sid].len() >= MAX_REPORTED {
                            break;
                        }
                    }
                }
            } else {
                let window = &sec_bytes[range_start..=max_start];
                for rel in memchr::memchr_iter(needle[0], window) {
                    let pos = range_start + rel;
                    if &sec_bytes[pos..pos + needle.len()] == needle.as_slice()
                        && (pos == 0 || sec_bytes[pos - 1] == 0)
                    {
                        local_hits[sid].push(sec_va + pos as u32);
                        if local_hits[sid].len() >= MAX_REPORTED {
                            break;
                        }
                    }
                }
            }
        }
    }

    local_hits
}

/// Resolves a batch of signatures against `image` in a single sweep per section.
pub(crate) fn resolve_signatures_batched(
    image: &PeImage<'_>,
    signatures: &[&Signature],
    max_threads: usize,
) -> (Vec<Result<Rva, SigError>>, BatchScanStats) {
    let mut stats = BatchScanStats::default();
    if signatures.is_empty() {
        return (Vec::new(), stats);
    }

    // 1. Collect deduplicated code patterns, data strings, and RTTI type names.
    let mut patterns: Vec<&BytePattern> = Vec::new();
    let mut pattern_ids: HashMap<&BytePattern, usize> = HashMap::new();
    let mut strings: Vec<&str> = Vec::new();
    let mut string_ids: HashMap<&str, usize> = HashMap::new();
    let mut vtable_types: Vec<&str> = Vec::new();
    let mut vtable_ids: HashMap<&str, usize> = HashMap::new();

    for sig in signatures {
        match sig {
            Signature::Pattern { pattern, .. } => {
                if !pattern_ids.contains_key(pattern) {
                    let id = patterns.len();
                    patterns.push(pattern);
                    pattern_ids.insert(pattern, id);
                }
            }
            Signature::StringRef { string, .. } => {
                let s = string.as_str();
                if !string_ids.contains_key(s) {
                    let id = strings.len();
                    strings.push(s);
                    string_ids.insert(s, id);
                }
            }
            Signature::VtableSlot { type_name, .. } => {
                let t = type_name.as_str();
                if !string_ids.contains_key(t) {
                    let id = strings.len();
                    strings.push(t);
                    string_ids.insert(t, id);
                }
                if !vtable_ids.contains_key(t) {
                    let id = vtable_types.len();
                    vtable_types.push(t);
                    vtable_ids.insert(t, id);
                }
            }
            Signature::FieldDisp {
                pattern, string, ..
            } => {
                if let Some(p) = pattern {
                    if !pattern_ids.contains_key(p) {
                        let id = patterns.len();
                        patterns.push(p);
                        pattern_ids.insert(p, id);
                    }
                } else if let Some(s) = string {
                    let s = s.as_str();
                    if !string_ids.contains_key(s) {
                        let id = strings.len();
                        strings.push(s);
                        string_ids.insert(s, id);
                    }
                }
            }
            Signature::FieldInsn {
                pattern,
                string,
                type_name,
                slot,
                ..
            } => match (pattern, string, type_name, slot) {
                (Some(p), None, None, None) => {
                    if !pattern_ids.contains_key(p) {
                        let id = patterns.len();
                        patterns.push(p);
                        pattern_ids.insert(p, id);
                    }
                }
                (None, Some(s), None, None) => {
                    let s = s.as_str();
                    if !string_ids.contains_key(s) {
                        let id = strings.len();
                        strings.push(s);
                        string_ids.insert(s, id);
                    }
                }
                (None, None, Some(t), Some(_)) => {
                    let t = t.as_str();
                    if !string_ids.contains_key(t) {
                        let id = strings.len();
                        strings.push(t);
                        string_ids.insert(t, id);
                    }
                    if !vtable_ids.contains_key(t) {
                        let id = vtable_types.len();
                        vtable_types.push(t);
                        vtable_ids.insert(t, id);
                    }
                }
                _ => {}
            },
            // Swept on their own below.
            Signature::RegisteredName { .. } => {}
        }
    }

    stats.patterns_scanned = patterns.len();
    stats.strings_scanned = strings.len();

    // 2. Sweep data sections once for all deduplicated strings.
    let mut string_results: Vec<Result<Rva, SigError>> = Vec::with_capacity(strings.len());
    if !strings.is_empty() {
        let mut string_hits: Vec<Vec<u32>> = vec![Vec::new(); strings.len()];
        let all_clean_cstr = strings.len() > BIGRAM_BATCH_THRESHOLD
            && strings.iter().all(|s| !s.is_empty() && !s.contains('\0'));
        let cstr_lookup = all_clean_cstr.then(|| {
            let mut map: HashMap<&[u8], usize> = HashMap::with_capacity(strings.len());
            let mut min_len = usize::MAX;
            let mut max_len = 0usize;
            for (sid, s) in strings.iter().enumerate() {
                let b = s.as_bytes();
                min_len = min_len.min(b.len());
                max_len = max_len.max(b.len());
                map.insert(b, sid);
            }
            (map, min_len, max_len)
        });

        let cstr_lookup_ref = cstr_lookup.as_ref().map(|(m, mn, mx)| CstrLookup {
            map: m,
            min_len: *mn,
            max_len: *mx,
        });

        let mut swept_data = false;
        for (section, sec_bytes) in image.data_sections() {
            swept_data = true;
            let chunks = choose_chunks(max_threads, sec_bytes.len());
            let ranges = partition_ranges(sec_bytes.len(), chunks);
            let sec_va = section.virtual_address;
            let per_chunk: Vec<Vec<Vec<u32>>> = if ranges.len() <= 1 {
                let (s, e) = ranges[0];
                vec![scan_strings_in_range(
                    sec_va,
                    sec_bytes,
                    &strings,
                    cstr_lookup_ref.as_ref(),
                    s,
                    e,
                )]
            } else {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = ranges
                        .iter()
                        .map(|&(s, e)| {
                            let strings_ref = &strings;
                            let lookup_ref = cstr_lookup_ref.as_ref();
                            scope.spawn(move || {
                                scan_strings_in_range(
                                    sec_va,
                                    sec_bytes,
                                    strings_ref,
                                    lookup_ref,
                                    s,
                                    e,
                                )
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("string scan worker panicked"))
                        .collect()
                })
            };

            for chunk_hits in per_chunk {
                for (sid, hits) in chunk_hits.into_iter().enumerate() {
                    let dst = &mut string_hits[sid];
                    if dst.len() < MAX_REPORTED {
                        let rem = MAX_REPORTED - dst.len();
                        dst.extend(hits.into_iter().take(rem));
                    }
                }
            }
        }
        if swept_data {
            stats.full_data_passes += 1;
        }

        for (sid, hits) in string_hits.into_iter().enumerate() {
            let what = format!("string \"{}\"", strings[sid]);
            let res = match hits.as_slice() {
                [] => Err(SigError::NotFound { what }),
                [only] => Ok(Rva(*only)),
                _ => Err(ambiguous(what, hits)),
            };
            string_results.push(res);
        }
    }

    // 3. Collect unique `lea` targets for string-referenced signatures whose string resolved.
    let mut lea_target_strings: Vec<usize> = Vec::new();
    let mut lea_target_map: HashMap<u32, usize> = HashMap::new();
    let mut string_to_lea_slot: HashMap<usize, usize> = HashMap::new();
    let mut min_target = i64::MAX;
    let mut max_target = i64::MIN;

    for sig in signatures {
        let s_opt = match sig {
            Signature::StringRef { string, .. } => Some(string.as_str()),
            Signature::FieldDisp {
                pattern: None,
                string: Some(s),
                ..
            } => Some(s.as_str()),
            Signature::FieldInsn {
                pattern: None,
                string: Some(s),
                type_name: None,
                slot: None,
                ..
            } => Some(s.as_str()),
            _ => None,
        };
        if let Some(s) = s_opt {
            let sid = string_ids[s];
            if let Ok(rva) = string_results[sid] {
                if let std::collections::hash_map::Entry::Vacant(v) = lea_target_map.entry(rva.0) {
                    let tid = lea_target_strings.len();
                    v.insert(tid);
                    lea_target_strings.push(sid);
                    string_to_lea_slot.insert(sid, tid);
                    min_target = min_target.min(i64::from(rva.0));
                    max_target = max_target.max(i64::from(rva.0));
                } else {
                    let tid = lea_target_map[&rva.0];
                    string_to_lea_slot.insert(sid, tid);
                }
            }
        }
    }
    stats.lea_targets_scanned = lea_target_strings.len();

    // 4. Sweep code sections ONCE for BOTH all byte patterns AND all `lea` targets.
    let mut pattern_hits: Vec<Vec<u32>> = vec![Vec::new(); patterns.len()];
    let mut lea_hits: Vec<Vec<u32>> = vec![Vec::new(); lea_target_strings.len()];

    if !patterns.is_empty() || !lea_target_strings.is_empty() {
        let bigram_index =
            (patterns.len() > BIGRAM_BATCH_THRESHOLD).then(|| BigramIndex::build(&patterns));
        let mut swept_code = false;

        let lea_set = LeaTargetSet {
            targets: &lea_target_map,
            min_target,
            max_target,
            count: lea_target_strings.len(),
        };

        for (section, sec_bytes) in image.code_sections() {
            swept_code = true;
            let sec_va = section.virtual_address;
            let chunks = choose_chunks(max_threads, sec_bytes.len());
            let ranges = partition_ranges(sec_bytes.len(), chunks);

            let run_chunk = |s: usize, e: usize| -> CodeChunkHits {
                let p_hits =
                    scan_patterns_in_range(sec_bytes, &patterns, bigram_index.as_ref(), s, e);
                let l_hits = scan_leas_in_range(sec_va, sec_bytes, &lea_set, s, e);
                (p_hits, l_hits)
            };

            let per_chunk: Vec<CodeChunkHits> = if ranges.len() <= 1 {
                let (s, e) = ranges[0];
                vec![run_chunk(s, e)]
            } else {
                std::thread::scope(|scope| {
                    let handles: Vec<_> = ranges
                        .iter()
                        .map(|&(s, e)| {
                            let patterns_ref = &patterns;
                            let idx_ref = bigram_index.as_ref();
                            let lea_set_ref = &lea_set;
                            scope.spawn(move || {
                                let p_hits =
                                    scan_patterns_in_range(sec_bytes, patterns_ref, idx_ref, s, e);
                                let l_hits =
                                    scan_leas_in_range(sec_va, sec_bytes, lea_set_ref, s, e);
                                (p_hits, l_hits)
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("code scan worker panicked"))
                        .collect()
                })
            };

            for (p_chunk, l_chunk) in per_chunk {
                for (pid, offsets) in p_chunk.into_iter().enumerate() {
                    let dst = &mut pattern_hits[pid];
                    if dst.len() < MAX_REPORTED {
                        let rem = MAX_REPORTED - dst.len();
                        dst.extend(offsets.into_iter().take(rem).map(|rel| sec_va + rel as u32));
                    }
                }
                for (tid, rvas) in l_chunk.into_iter().enumerate() {
                    let dst = &mut lea_hits[tid];
                    if dst.len() < MAX_REPORTED {
                        let rem = MAX_REPORTED - dst.len();
                        dst.extend(rvas.into_iter().take(rem));
                    }
                }
            }
        }
        if swept_code {
            stats.full_code_passes += 1;
        }
    }

    let pattern_results: Vec<Result<Rva, SigError>> = pattern_hits
        .into_iter()
        .enumerate()
        .map(|(pid, hits)| {
            let what = format!("pattern '{}'", patterns[pid]);
            match hits.as_slice() {
                [] => Err(SigError::NotFound { what }),
                [only] => Ok(Rva(*only)),
                _ => Err(ambiguous(what, hits)),
            }
        })
        .collect();

    let lea_results: Vec<Result<Rva, SigError>> = lea_hits
        .into_iter()
        .enumerate()
        .map(|(tid, hits)| {
            let text = strings[lea_target_strings[tid]];
            let what = format!("lea reference to string \"{text}\"");
            match hits.as_slice() {
                [] => Err(SigError::NotFound { what }),
                [only] => Ok(Rva(*only)),
                _ => Err(ambiguous(what, hits)),
            }
        })
        .collect();

    // 5. Batch-resolve any RTTI vtable types in a single COL sweep + vtable pointer sweep.
    let vtable_results = resolve_vtables_batched(
        image,
        &vtable_types,
        &string_ids,
        &string_results,
        &mut stats,
    );

    let queries: Vec<Query<'_>> = signatures.iter().filter_map(|s| Query::of(s)).collect();
    let mut registered = registered::resolve_all(image, &queries, &mut stats).into_iter();

    // 6. Apply O(1) follow-ups (`offset`, `rip`, `field_disp`, `field_insn`, `vtable_slot`).
    let results = signatures
        .iter()
        .map(|sig| match sig {
            Signature::Pattern {
                pattern,
                offset,
                rip,
            } => {
                let hit = pattern_results[pattern_ids[pattern]].clone()?;
                apply(image, &sig.describe(), hit, *offset, *rip)
            }
            Signature::StringRef {
                string,
                offset,
                rip,
            } => {
                let sid = string_ids[string.as_str()];
                let _ = string_results[sid].clone()?;
                let lea = lea_results[string_to_lea_slot[&sid]].clone()?;
                apply(image, &sig.describe(), lea, *offset, *rip)
            }
            Signature::VtableSlot { type_name, slot } => {
                let vid = vtable_ids[type_name.as_str()];
                let vtable = vtable_results[vid].clone()?.0;
                vtable_slot_target(image, &sig.describe(), vtable, *slot)
            }
            Signature::FieldDisp {
                pattern,
                string,
                offset,
                disp_at,
                size,
            } => {
                let what = sig.describe();
                let anchor = match (pattern, string) {
                    (Some(p), _) => pattern_results[pattern_ids[p]].clone()?,
                    (None, Some(s)) => {
                        let sid = string_ids[s.as_str()];
                        let _ = string_results[sid].clone()?;
                        lea_results[string_to_lea_slot[&sid]].clone()?
                    }
                    (None, None) => return Err(SigError::NotFound { what }),
                };
                read_field_disp(image, &what, anchor, *offset, *disp_at, *size)
            }
            Signature::FieldInsn {
                pattern,
                string,
                type_name,
                slot,
                offset,
                insn_index,
                base_reg,
            } => {
                let what = sig.describe();
                let anchor = match (pattern, string, type_name, slot) {
                    (Some(p), None, None, None) => pattern_results[pattern_ids[p]].clone()?,
                    (None, Some(s), None, None) => {
                        let sid = string_ids[s.as_str()];
                        let _ = string_results[sid].clone()?;
                        lea_results[string_to_lea_slot[&sid]].clone()?
                    }
                    (None, None, Some(t), Some(sl)) => {
                        let vid = vtable_ids[t.as_str()];
                        let vtable = vtable_results[vid].clone()?.0;
                        vtable_slot_target(image, &format!("vtable {t}[{sl}]"), vtable, *sl)?
                    }
                    _ => return Err(SigError::NotFound { what }),
                };
                read_field_insn(image, &what, anchor, *offset, *insn_index, *base_reg)
            }
            // One answer per query, in the same order.
            Signature::RegisteredName { .. } => registered.next().unwrap_or_else(|| {
                Err(SigError::NotFound {
                    what: sig.describe(),
                })
            }),
        })
        .collect();

    (results, stats)
}

/// Resolves all deduplicated MSVC RTTI primary vtables in at most two data sweeps
/// (one for CompleteObjectLocators, one for vtable locator pointers).
fn resolve_vtables_batched(
    image: &PeImage<'_>,
    vtable_types: &[&str],
    string_ids: &HashMap<&str, usize>,
    string_results: &[Result<Rva, SigError>],
    stats: &mut BatchScanStats,
) -> Vec<Result<Rva, SigError>> {
    if vtable_types.is_empty() {
        return Vec::new();
    }

    let mut out: Vec<Option<Result<Rva, SigError>>> = vec![None; vtable_types.len()];
    let mut td_map: HashMap<u32, Vec<usize>> = HashMap::new();

    for (vid, &type_name) in vtable_types.iter().enumerate() {
        let sid = string_ids[type_name];
        match &string_results[sid] {
            Ok(name_rva) => match name_rva.0.checked_sub(16) {
                Some(td) => td_map.entry(td).or_default().push(vid),
                None => {
                    out[vid] = Some(Err(SigError::NotFound {
                        what: format!("RTTI type descriptor {type_name}"),
                    }));
                }
            },
            Err(SigError::NotFound { .. }) => {
                out[vid] = Some(Err(SigError::NotFound {
                    what: format!("RTTI type descriptor {type_name}"),
                }));
            }
            Err(other) => {
                out[vid] = Some(Err(other.clone()));
            }
        }
    }

    if td_map.is_empty() {
        return out.into_iter().map(Option::unwrap).collect();
    }

    // Pass A: CompleteObjectLocator sweep across all data sections.
    let mut col_hits: Vec<Vec<u32>> = vec![Vec::new(); vtable_types.len()];
    let mut swept = false;
    for (section, bytes) in image.data_sections() {
        swept = true;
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
            if word(0) == 1 && word(4) == 0 {
                let here = section.virtual_address + i as u32;
                if word(20) == here {
                    let td = word(12);
                    if let Some(vids) = td_map.get(&td) {
                        for &vid in vids {
                            col_hits[vid].push(here);
                        }
                    }
                }
            }
            i += 4;
        }
    }
    if swept {
        stats.full_data_passes += 1;
    }

    let mut locator_va_map: HashMap<u64, Vec<usize>> = HashMap::new();
    for (vid, hits) in col_hits.into_iter().enumerate() {
        if out[vid].is_some() {
            continue;
        }
        let type_name = vtable_types[vid];
        match hits.as_slice() {
            [] => {
                out[vid] = Some(Err(SigError::NotFound {
                    what: format!("complete object locator for {type_name}"),
                }));
            }
            [only] => {
                let va = image.image_base().wrapping_add(u64::from(*only));
                locator_va_map.entry(va).or_default().push(vid);
            }
            _ => {
                out[vid] = Some(Err(ambiguous(
                    format!("complete object locator for {type_name}"),
                    hits,
                )));
            }
        }
    }

    if locator_va_map.is_empty() {
        return out.into_iter().map(Option::unwrap).collect();
    }

    // Pass B: vtable pointer sweep across all data sections.
    let mut vt_hits: Vec<Vec<u32>> = vec![Vec::new(); vtable_types.len()];
    let mut swept_vt = false;
    for (section, bytes) in image.data_sections() {
        swept_vt = true;
        let mut i = 0usize;
        while i + 8 <= bytes.len() {
            let mut q = [0u8; 8];
            q.copy_from_slice(&bytes[i..i + 8]);
            let ptr = u64::from_le_bytes(q);
            if let Some(vids) = locator_va_map.get(&ptr) {
                let vt_rva = section.virtual_address + i as u32 + 8;
                for &vid in vids {
                    vt_hits[vid].push(vt_rva);
                }
            }
            i += 8;
        }
    }
    if swept_vt {
        stats.full_data_passes += 1;
    }

    for (vid, hits) in vt_hits.into_iter().enumerate() {
        if out[vid].is_some() {
            continue;
        }
        let type_name = vtable_types[vid];
        out[vid] = Some(match hits.as_slice() {
            [] => Err(SigError::NotFound {
                what: format!("vtable for {type_name}"),
            }),
            [only] => Ok(Rva(*only)),
            _ => Err(ambiguous(format!("vtable for {type_name}"), hits)),
        });
    }

    out.into_iter().map(Option::unwrap).collect()
}
