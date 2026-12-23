//! Bounded, read-only static root pointer-chain finder (Wave 4C + Meet-in-the-Middle).
//!
//! Given a live heap target address (for example an entity, weapon, or stat field found via
//! `live_scan` or `live_hits`), anchors it back to the main game module's writable
//! `.data`/`.bss` static globals up to `1..=3` pointer dereference hops
//! (`[exe+rva] + off0 -> +off1 -> ... == target`).
//!
//! Uses a **meet-in-the-middle reverse scan** so large AAA binaries with tens of thousands
//! of `.data`/`.bss` globals do not exhaust budgets on blind forward BFS fanout:
//! - **Pass 0/1:** Scan main-module `.data`/`.bss` once for direct 0/1-hop hits and collect
//!   a sorted table of `(pointed_heap_addr, root_rva)` static roots.
//! - **Pass 2 (depth 2):** Stream writable heap memory in 1 MiB chunks for pointers landing
//!   in `[target - max_offset, target]`, binary-searching the sorted static-root table in
//!   `O(log N)` for each owner and collecting reverse owners for depth 3.
//! - **Pass 3 (depth 3):** Stream writable heap memory once more using an L1-cache page-bucket
//!   bloom filter over the reverse owners to locate depth-3 static-root chains.
//!
//! Platform-neutral over [`crate::memscan::Memory`] so the entire solver, cycle guard,
//! verification pass, and budget enforcement are unit-tested on both Windows and Linux.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use sledgehammer_discover::reflection_live::readable_parts;

use crate::memscan::Memory;

/// Maximum pointer dereference depth supported by `live_pointer_path`.
pub const MAX_POINTER_DEPTH: u32 = 3;
/// Default pointer dereference depth.
pub const DEFAULT_POINTER_DEPTH: u32 = 2;
/// Minimum positive struct offset window per hop (64 bytes).
pub const MIN_POINTER_MAX_OFFSET: u32 = 64;
/// Default positive struct offset window per hop (4 KiB).
pub const DEFAULT_POINTER_MAX_OFFSET: u32 = 0x1000;
/// Maximum positive struct offset window per hop (16 KiB).
pub const MAX_POINTER_MAX_OFFSET: u32 = 0x4000;
/// Default number of pointer chains returned.
pub const DEFAULT_POINTER_RESULTS: usize = 16;
/// Hard cap on pointer chains returned per call.
pub const MAX_POINTER_RESULTS: usize = 32;
/// Hard safety cap on total process bytes streamed during one search (16 GiB).
pub const MAX_SCAN_BYTES: usize = 16 * 1024 * 1024 * 1024;
/// Hard cap on static `.data`/`.bss` root pointers retained in the sorted lookup table.
pub const MAX_STATIC_ROOTS: usize = 500_000;
/// Hard cap on reverse depth-1 heap owners retained to seed a depth-3 pass.
pub const MAX_REVERSE_OWNERS: usize = 8_192;
/// Chunk size for reading static module `.data`/`.bss` pages.
const STATIC_CHUNK_BYTES: usize = 64 * 1024;
/// Streaming chunk size for reverse heap passes (matches `memscan::CHUNK`).
const REVERSE_CHUNK_BYTES: usize = 1 << 20;
/// Page-bucket shift for the depth-3 L1-cache bloom filter (16 KiB == `MAX_POINTER_MAX_OFFSET`).
const BLOOM_PAGE_SHIFT: u32 = 14;
/// Bit count of the depth-3 L1-cache bloom filter (`1024 * 64 = 65536` bits = 8 KiB).
const BLOOM_WORDS: usize = 1024;
const BLOOM_MASK: usize = (BLOOM_WORDS * 64) - 1;

/// One verified static-root pointer chain reaching a live target address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerChain {
    /// Main-module static RVA in hex (e.g. `"0x4a218f0"`).
    pub root_rva: String,
    /// Numeric static RVA ready for `live_probe_memory` / `probe_field`.
    pub root_rva_u32: u32,
    /// Ordered positive byte offsets applied after each pointer dereference.
    /// Pass directly as `deref_offsets` to `ProbeMemory` / `probe_field`.
    pub offsets: Vec<u32>,
    /// Human-readable hex offsets.
    pub offsets_hex: Vec<String>,
    /// Number of pointer dereferences (`0` when target itself is a static global).
    pub depth: usize,
    /// Compact chain summary (e.g. `"[exe+0x4a218f0] + 0x18 -> +0x2f8"`).
    pub chain_text: String,
}

/// Summary returned by [`find_pointer_paths`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerSearchReport {
    /// Target address searched (hex).
    pub target: String,
    /// Verified static-root pointer chains, shortest depth first.
    pub chains: Vec<PointerChain>,
    /// Unique static roots + reverse owner slots indexed during the search.
    pub nodes_visited: usize,
    /// Total process bytes read during the search.
    pub bytes_read: usize,
    /// `true` when the search stopped early due to the byte, owner, time, or result cap.
    pub truncated: bool,
    /// Elapsed wall-clock time in milliseconds.
    pub elapsed_ms: u64,
}

fn is_valid_heap_ptr(q: u64, module: (u64, u64)) -> bool {
    let (mod_base, mod_size) = module;
    if mod_size > 0 && q >= mod_base && q < mod_base.saturating_add(mod_size) {
        return false;
    }
    // Windows x64 user-mode heap addresses are 8-byte aligned and outside the null guard page.
    (0x1_0000..0x7FFF_FFFF_0000).contains(&q) && (q & 0x7) == 0
}

/// Re-verifies a candidate chain `(root_va, offsets)` end-to-end against `mem`, returning
/// the resolved final address if every dereference succeeds.
#[must_use]
pub fn resolve_chain(mem: &dyn Memory, root_va: u64, offsets: &[u32]) -> Option<u64> {
    let mut addr = root_va;
    let mut buf = [0u8; 8];
    for &off in offsets {
        if !mem.read(addr, &mut buf) {
            return None;
        }
        let ptr = u64::from_le_bytes(buf);
        if !(0x1_0000..0x7FFF_FFFF_0000).contains(&ptr) {
            return None;
        }
        addr = ptr.checked_add(u64::from(off))?;
    }
    Some(addr)
}

/// Re-verifies a candidate chain and rejects cyclic chains that dereference the same
/// base object pointer more than once (for example `obj1 -> obj1` or `obj1 -> obj2 -> obj1`).
fn resolve_chain_acyclic(mem: &dyn Memory, root_va: u64, offsets: &[u32]) -> Option<u64> {
    let mut addr = root_va;
    let mut buf = [0u8; 8];
    let mut seen_bases = [0u64; MAX_POINTER_DEPTH as usize];
    let mut seen_len = 0usize;
    for &off in offsets {
        if !mem.read(addr, &mut buf) {
            return None;
        }
        let ptr = u64::from_le_bytes(buf);
        if !(0x1_0000..0x7FFF_FFFF_0000).contains(&ptr) {
            return None;
        }
        if seen_bases[..seen_len].contains(&ptr) {
            return None;
        }
        if seen_len < seen_bases.len() {
            seen_bases[seen_len] = ptr;
            seen_len += 1;
        }
        addr = ptr.checked_add(u64::from(off))?;
    }
    Some(addr)
}

fn format_chain_text(root_rva: u32, offsets: &[u32]) -> String {
    if offsets.is_empty() {
        return format!("exe+{root_rva:#x}");
    }
    let mut text = format!("[exe+{root_rva:#x}]");
    for (idx, &off) in offsets.iter().enumerate() {
        if idx == 0 {
            text.push_str(&format!(" + {off:#x}"));
        } else {
            text.push_str(&format!(" -> +{off:#x}"));
        }
    }
    text
}

fn make_chain(root_rva: u32, offsets: Vec<u32>) -> PointerChain {
    let depth = offsets.len();
    let offsets_hex = offsets.iter().map(|o| format!("{o:#x}")).collect();
    let chain_text = format_chain_text(root_rva, &offsets);
    PointerChain {
        root_rva: format!("{root_rva:#x}"),
        root_rva_u32: root_rva,
        offsets,
        offsets_hex,
        depth,
        chain_text,
    }
}

fn span_of<T>(v: &[T]) -> (u64, u64) {
    let start = v.as_ptr() as u64;
    let bytes = std::mem::size_of_val(v) as u64;
    (start, start.saturating_add(bytes))
}

fn overlaps_any(lo: u64, hi: u64, spans: &[(u64, u64)]) -> bool {
    spans.iter().any(|&(a, b)| lo < b && hi > a)
}

/// The aligned pointer-sized values of `bytes`, read from `at`, with the address of each.
fn slots(bytes: &[u8], at: u64) -> impl Iterator<Item = (u64, u64)> + '_ {
    let skip = ((8 - (at & 7)) & 7) as usize;
    let words = bytes.get(skip..).unwrap_or_default().as_chunks::<8>().0;
    let first = at.saturating_add(skip as u64);
    words
        .iter()
        .enumerate()
        .map(move |(i, word)| (first + 8 * i as u64, u64::from_le_bytes(*word)))
}

/// Binary-searches sorted `static_roots` (`(pointed_heap_addr, root_rva)`) for every entry
/// whose pointed address satisfies `ptr <= slot_addr <= ptr + max_offset`.
fn static_owners_for(
    static_roots: &[(u64, u32)],
    slot_addr: u64,
    max_offset: u32,
) -> &[(u64, u32)] {
    let min_ptr = slot_addr.saturating_sub(u64::from(max_offset));
    let start = static_roots.partition_point(|&(ptr, _)| ptr < min_ptr);
    let end = static_roots.partition_point(|&(ptr, _)| ptr <= slot_addr);
    if start < end {
        &static_roots[start..end]
    } else {
        &[]
    }
}

#[inline]
fn bloom_bit(page: u64) -> (usize, u64) {
    let h = page.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 48;
    let bit = (h as usize) & BLOOM_MASK;
    (bit >> 6, 1u64 << (bit & 63))
}

fn build_owner_bloom(owners: &[(u64, u32)]) -> [u64; BLOOM_WORDS] {
    let mut bloom = [0u64; BLOOM_WORDS];
    for &(owner_va, _) in owners {
        let page = owner_va >> BLOOM_PAGE_SHIFT;
        // Since `max_offset <= 16 KiB == (1 << BLOOM_PAGE_SHIFT)`, any pointer `q` with
        // `q <= owner_va <= q + max_offset` has `(q >> 14)` equal to either `page` or
        // `page - 1`. Marking both guarantees zero false negatives with one probe per qword.
        for p in [page, page.saturating_sub(1)] {
            let (w, m) = bloom_bit(p);
            bloom[w] |= m;
        }
    }
    bloom
}

#[inline]
fn bloom_may_contain(bloom: &[u64; BLOOM_WORDS], ptr: u64) -> bool {
    let (w, m) = bloom_bit(ptr >> BLOOM_PAGE_SHIFT);
    (bloom[w] & m) != 0
}

fn try_record_chain(
    mem: &dyn Memory,
    mod_base: u64,
    target: u64,
    root_rva: u32,
    offsets: Vec<u32>,
    seen_chains: &mut HashSet<(u32, Vec<u32>)>,
    chains: &mut Vec<PointerChain>,
) -> bool {
    let root_va = mod_base.saturating_add(u64::from(root_rva));
    if resolve_chain_acyclic(mem, root_va, &offsets) == Some(target)
        && seen_chains.insert((root_rva, offsets.clone()))
    {
        chains.push(make_chain(root_rva, offsets));
        true
    } else {
        false
    }
}

/// Finds up to `max_results` verified static-root pointer chains (`0..=max_depth` hops)
/// from `static_regions` (the main module's writable `.data`/`.bss` pages) to `target`.
#[must_use]
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn find_pointer_paths(
    mem: &dyn Memory,
    module: (u64, u64),
    static_regions: &[(u64, usize)],
    target: u64,
    max_depth: u32,
    max_offset: u32,
    max_results: usize,
    max_elapsed: Duration,
) -> PointerSearchReport {
    let started = Instant::now();
    let max_depth = max_depth.clamp(1, MAX_POINTER_DEPTH);
    let max_offset = max_offset.clamp(MIN_POINTER_MAX_OFFSET, MAX_POINTER_MAX_OFFSET);
    let max_results = max_results.clamp(1, MAX_POINTER_RESULTS);
    let (mod_base, mod_size) = module;
    let mod_end = mod_base.saturating_add(mod_size);

    let mut chains = Vec::new();
    let mut seen_chains: HashSet<(u32, Vec<u32>)> = HashSet::new();
    let mut bytes_read = 0usize;
    let mut truncated = false;

    // 0-hop: target itself lies inside the main module's static memory.
    if mod_size > 0 && target >= mod_base && target < mod_end {
        if let Ok(rva) = u32::try_from(target - mod_base) {
            seen_chains.insert((rva, Vec::new()));
            chains.push(make_chain(rva, Vec::new()));
        }
    }

    // Pass 1: scan writable main-module `.data`/`.bss` sections once for direct depth-1
    // hits and build the sorted static-root table `(pointed_heap_addr, root_rva)` for
    // O(log N) meet-in-the-middle lookups at depths 2..=3.
    let mut static_roots: Vec<(u64, u32)> = Vec::new();
    let mut static_buf = vec![0u8; STATIC_CHUNK_BYTES];
    'static_scan: for &(region_base, region_len) in static_regions {
        if mod_size == 0 || region_base < mod_base || region_base >= mod_end {
            continue;
        }
        let mut off = 0usize;
        while off < region_len {
            if chains.len() >= max_results
                || bytes_read >= MAX_SCAN_BYTES
                || started.elapsed() >= max_elapsed
            {
                truncated = true;
                break 'static_scan;
            }
            let chunk = (region_len - off).min(STATIC_CHUNK_BYTES);
            let va = region_base.saturating_add(off as u64);
            for part in readable_parts(va, &mut static_buf[..chunk], |at, out| mem.read(at, out)) {
                bytes_read = bytes_read.saturating_add(part.len());
                let from = va.saturating_add(part.start as u64);
                for (slot_va, q) in slots(&static_buf[part], from) {
                    if let Ok(root_rva) = u32::try_from(slot_va.saturating_sub(mod_base)) {
                        if q > 0 && q <= target && target - q <= u64::from(max_offset) {
                            let hop_off = (target - q) as u32;
                            try_record_chain(
                                mem,
                                mod_base,
                                target,
                                root_rva,
                                vec![hop_off],
                                &mut seen_chains,
                                &mut chains,
                            );
                            if chains.len() >= max_results {
                                truncated = true;
                                break 'static_scan;
                            }
                        } else if max_depth >= 2 && is_valid_heap_ptr(q, module) {
                            if static_roots.len() < MAX_STATIC_ROOTS {
                                static_roots.push((q, root_rva));
                            } else {
                                truncated = true;
                            }
                        }
                    }
                }
            }
            off += chunk;
        }
    }

    static_roots.sort_unstable();
    let mut rev1_owners: Vec<(u64, u32)> = Vec::new();

    // Pass 2 (Depth 2 + reverse-owner harvest): stream writable non-module heap regions
    // in 1 MiB chunks for any aligned pointer landing in `[target - max_offset, target]`.
    if max_depth >= 2
        && chains.len() < max_results
        && !static_roots.is_empty()
        && bytes_read < MAX_SCAN_BYTES
        && started.elapsed() < max_elapsed
    {
        let exclude = mem.exclude();
        let heap_regions: Vec<(u64, usize)> = mem
            .regions()
            .into_iter()
            .filter(|&(base, len)| {
                let end = base.saturating_add(len as u64);
                let in_module = mod_size > 0 && base >= mod_base && end <= mod_end;
                !in_module && !overlaps_any(base, end, &exclude)
            })
            .collect();

        let lo = target.saturating_sub(u64::from(max_offset));
        let hi = target;
        let mut buf = vec![0u8; REVERSE_CHUNK_BYTES];

        'rev1: for &(reg_base, reg_len) in &heap_regions {
            let mut off = 0usize;
            while off < reg_len {
                if chains.len() >= max_results
                    || bytes_read >= MAX_SCAN_BYTES
                    || started.elapsed() >= max_elapsed
                {
                    truncated = true;
                    break 'rev1;
                }
                let n = (reg_len - off).min(REVERSE_CHUNK_BYTES);
                let at = reg_base.saturating_add(off as u64);
                off += n;

                let own = [
                    span_of(&buf),
                    span_of(&static_roots),
                    span_of(&rev1_owners),
                    span_of(&heap_regions),
                ];
                for part in readable_parts(at, &mut buf[..n], |at, out| mem.read(at, out)) {
                    bytes_read = bytes_read.saturating_add(part.len());
                    let at = at.saturating_add(part.start as u64);
                    for (slot_addr, q) in slots(&buf[part], at) {
                        // The search's own buffers hold copies of what it read.
                        if q < lo || q > hi || overlaps_any(slot_addr, slot_addr + 8, &own) {
                            continue;
                        }
                        let last_off = (target - q) as u32;
                        let mut matched_static = false;
                        for &(root_ptr, root_rva) in
                            static_owners_for(&static_roots, slot_addr, max_offset)
                        {
                            let off0 = (slot_addr - root_ptr) as u32;
                            if try_record_chain(
                                mem,
                                mod_base,
                                target,
                                root_rva,
                                vec![off0, last_off],
                                &mut seen_chains,
                                &mut chains,
                            ) {
                                matched_static = true;
                                if chains.len() >= max_results {
                                    truncated = true;
                                    break 'rev1;
                                }
                            }
                        }
                        if max_depth >= 3 && !matched_static {
                            if rev1_owners.len() < MAX_REVERSE_OWNERS {
                                rev1_owners.push((slot_addr, last_off));
                            } else {
                                truncated = true;
                            }
                        }
                    }
                }
            }
        }

        // Pass 3 (Depth 3): stream writable heap regions once more with an L1-cache page
        // bloom filter over `rev1_owners` to match `[static_root] + off0 -> +mid_off -> +last_off`.
        if max_depth >= 3
            && chains.len() < max_results
            && !rev1_owners.is_empty()
            && bytes_read < MAX_SCAN_BYTES
            && started.elapsed() < max_elapsed
        {
            rev1_owners.sort_unstable();
            let bloom = build_owner_bloom(&rev1_owners);
            let min_owner = rev1_owners[0].0.saturating_sub(u64::from(max_offset));
            let max_owner = rev1_owners.last().map_or(0, |&(a, _)| a);
            let max_off_u64 = u64::from(max_offset);

            'rev2: for &(reg_base, reg_len) in &heap_regions {
                let mut off = 0usize;
                while off < reg_len {
                    if chains.len() >= max_results
                        || bytes_read >= MAX_SCAN_BYTES
                        || started.elapsed() >= max_elapsed
                    {
                        truncated = true;
                        break 'rev2;
                    }
                    let n = (reg_len - off).min(REVERSE_CHUNK_BYTES);
                    let at = reg_base.saturating_add(off as u64);
                    off += n;

                    let own = [
                        span_of(&buf),
                        span_of(&static_roots),
                        span_of(&rev1_owners),
                        span_of(&heap_regions),
                    ];
                    for part in readable_parts(at, &mut buf[..n], |at, out| mem.read(at, out)) {
                        bytes_read = bytes_read.saturating_add(part.len());
                        let at = at.saturating_add(part.start as u64);
                        for (slot2_addr, q) in slots(&buf[part], at) {
                            if (q & 7) != 0
                                || q < min_owner
                                || q > max_owner
                                || !bloom_may_contain(&bloom, q)
                                || overlaps_any(slot2_addr, slot2_addr + 8, &own)
                            {
                                continue;
                            }
                            let q_end = q.saturating_add(max_off_u64);
                            let idx = rev1_owners.partition_point(|&(addr, _)| addr < q);
                            if idx < rev1_owners.len() && rev1_owners[idx].0 <= q_end {
                                let roots =
                                    static_owners_for(&static_roots, slot2_addr, max_offset);
                                if !roots.is_empty() {
                                    let mut k = idx;
                                    while k < rev1_owners.len() && rev1_owners[k].0 <= q_end {
                                        let (owner1_addr, last_off) = rev1_owners[k];
                                        let mid_off = (owner1_addr - q) as u32;
                                        for &(root_ptr, root_rva) in roots {
                                            let off0 = (slot2_addr - root_ptr) as u32;
                                            try_record_chain(
                                                mem,
                                                mod_base,
                                                target,
                                                root_rva,
                                                vec![off0, mid_off, last_off],
                                                &mut seen_chains,
                                                &mut chains,
                                            );
                                            if chains.len() >= max_results {
                                                truncated = true;
                                                break 'rev2;
                                            }
                                        }
                                        k += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    PointerSearchReport {
        target: format!("{target:#x}"),
        chains,
        nodes_visited: static_roots.len().saturating_add(rev1_owners.len()),
        bytes_read,
        truncated,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    struct FakeMemory {
        blocks: BTreeMap<u64, Vec<u8>>,
    }

    impl FakeMemory {
        fn new() -> Self {
            Self {
                blocks: BTreeMap::new(),
            }
        }

        fn insert(&mut self, base: u64, bytes: Vec<u8>) {
            self.blocks.insert(base, bytes);
        }

        fn write_u64(&mut self, base: u64, off: usize, val: u64) {
            let block = self.blocks.get_mut(&base).unwrap();
            block[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
    }

    impl Memory for FakeMemory {
        fn regions(&self) -> Vec<(u64, usize)> {
            self.blocks.iter().map(|(&b, v)| (b, v.len())).collect()
        }

        fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
            for (&base, data) in &self.blocks {
                if addr >= base {
                    let off = (addr - base) as usize;
                    if off + buf.len() <= data.len() {
                        buf.copy_from_slice(&data[off..off + buf.len()]);
                        return true;
                    }
                }
            }
            false
        }
    }

    #[test]
    fn finds_zero_one_two_and_three_hop_chains_and_handles_cycles() {
        let mod_base = 0x1_4000_0000u64;
        let mod_size = 0x20_0000u64;
        let data_base = mod_base + 0x10_0000;
        let obj1 = 0x2_0000_1000u64;
        let obj2 = 0x2_0000_2000u64;
        let obj3 = 0x2_0000_3000u64;

        let mut mem = FakeMemory::new();
        mem.insert(data_base, vec![0u8; 0x1000]);
        mem.insert(obj1, vec![0u8; 0x200]);
        mem.insert(obj2, vec![0u8; 0x200]);
        mem.insert(obj3, vec![0u8; 0x200]);

        // Root A at exe+0x100020 -> obj1
        mem.write_u64(data_base, 0x20, obj1);
        // obj1 + 0x18 -> obj2; obj1 + 0x30 -> obj1 (cycle!)
        mem.write_u64(obj1, 0x18, obj2);
        mem.write_u64(obj1, 0x30, obj1);
        // obj2 + 0x28 -> obj3; obj2 + 0x40 -> obj1 (cycle!)
        mem.write_u64(obj2, 0x28, obj3);
        mem.write_u64(obj2, 0x40, obj1);

        let static_regions = vec![(data_base, 0x1000)];

        // 0-hop: static global directly.
        let r0 = find_pointer_paths(
            &mem,
            (mod_base, mod_size),
            &static_regions,
            data_base + 0x80,
            2,
            0x1000,
            8,
            Duration::from_secs(2),
        );
        assert_eq!(r0.chains.len(), 1);
        assert_eq!(r0.chains[0].depth, 0);
        assert_eq!(r0.chains[0].root_rva, "0x100080");

        // 1-hop: [exe+0x100020] + 0x44 (cyclic obj1->obj1 rejected).
        let r1 = find_pointer_paths(
            &mem,
            (mod_base, mod_size),
            &static_regions,
            obj1 + 0x44,
            2,
            0x1000,
            8,
            Duration::from_secs(2),
        );
        assert_eq!(r1.chains.len(), 1, "{r1:?}");
        assert_eq!(r1.chains[0].root_rva, "0x100020");
        assert_eq!(r1.chains[0].offsets, vec![0x44]);

        // 2-hop: [exe+0x100020] + 0x18 -> +0x60
        let r2 = find_pointer_paths(
            &mem,
            (mod_base, mod_size),
            &static_regions,
            obj2 + 0x60,
            2,
            0x1000,
            8,
            Duration::from_secs(2),
        );
        assert_eq!(r2.chains.len(), 1, "{r2:?}");
        assert_eq!(r2.chains[0].offsets, vec![0x18, 0x60]);
        assert_eq!(r2.chains[0].chain_text, "[exe+0x100020] + 0x18 -> +0x60");

        // 3-hop: [exe+0x100020] + 0x18 -> +0x28 -> +0x90 (not found at depth 2, found at depth 3).
        let r3_too_shallow = find_pointer_paths(
            &mem,
            (mod_base, mod_size),
            &static_regions,
            obj3 + 0x90,
            2,
            0x1000,
            8,
            Duration::from_secs(2),
        );
        assert!(r3_too_shallow.chains.is_empty());

        let r3 = find_pointer_paths(
            &mem,
            (mod_base, mod_size),
            &static_regions,
            obj3 + 0x90,
            3,
            0x1000,
            8,
            Duration::from_secs(2),
        );
        assert_eq!(r3.chains.len(), 1, "{r3:?}");
        assert_eq!(r3.chains[0].offsets, vec![0x18, 0x28, 0x90]);
        assert_eq!(r3.chains[0].depth, 3);
    }

    #[test]
    fn meet_in_the_middle_handles_dense_static_roots_without_fanout_truncation() {
        let mod_base = 0x1_4000_0000u64;
        let mod_size = 0x40_0000u64;
        let data_base = mod_base + 0x10_0000;
        let decoy_count = 25_000usize;
        let data_len = (decoy_count + 16) * 8;
        let real_root_off = decoy_count * 8;

        let obj1 = 0x3_0000_0000u64;
        let obj2 = 0x3_0001_0000u64;
        let obj3 = 0x3_0002_0000u64;

        let mut mem = FakeMemory::new();
        let mut data = vec![0u8; data_len];
        // Populate 25,000 decoy static pointers (would starve blind forward BFS).
        for idx in 0..decoy_count {
            let fake_heap = 0x4_0000_0000u64 + (idx as u64) * 0x1000;
            data[idx * 8..idx * 8 + 8].copy_from_slice(&fake_heap.to_le_bytes());
        }
        data[real_root_off..real_root_off + 8].copy_from_slice(&obj1.to_le_bytes());
        mem.insert(data_base, data);
        mem.insert(obj1, vec![0u8; 0x400]);
        mem.insert(obj2, vec![0u8; 0x400]);
        mem.insert(obj3, vec![0u8; 0x400]);

        mem.write_u64(obj1, 0x120, obj2);
        mem.write_u64(obj2, 0x240, obj3);

        let static_regions = vec![(data_base, data_len)];
        let report = find_pointer_paths(
            &mem,
            (mod_base, mod_size),
            &static_regions,
            obj3 + 0x2f8,
            3,
            0x2000,
            8,
            Duration::from_secs(2),
        );
        assert!(
            !report.truncated,
            "should not truncate on dense roots: {report:?}"
        );
        assert_eq!(report.chains.len(), 1, "{report:?}");
        assert_eq!(report.chains[0].depth, 3);
        assert_eq!(report.chains[0].offsets, vec![0x120, 0x240, 0x2f8]);
        assert_eq!(
            report.chains[0].root_rva_u32,
            0x10_0000 + u32::try_from(real_root_off).unwrap()
        );
    }

    /// Eight objects in one region, each reached from its own static global and each with a
    /// field that points to the target.
    struct Heap {
        list: std::cell::RefCell<Vec<(u64, usize)>>,
        base: u64,
        /// A page that went away since the region was listed.
        gone: Option<u64>,
    }

    impl Heap {
        const LEN: u64 = 0x8_0000;
        const DATA: u64 = 0x1_4010_0000;
        const TARGET: u64 = 0x7_0000_0000;

        fn object(&self, i: u64) -> u64 {
            self.base + i * 0x1_0000 + 0x100
        }

        fn find(&self) -> PointerSearchReport {
            find_pointer_paths(
                self,
                (0x1_4000_0000, 0x20_0000),
                &[(Self::DATA, 0x1000)],
                Self::TARGET + 0x60,
                2,
                0x1000,
                16,
                Duration::from_secs(5),
            )
        }
    }

    impl Memory for Heap {
        fn regions(&self) -> Vec<(u64, usize)> {
            self.list.take()
        }

        fn read(&self, addr: u64, buf: &mut [u8]) -> bool {
            let end = addr + buf.len() as u64;
            let within = |lo: u64, len: u64| addr >= lo && end <= lo + len;
            if !within(Self::DATA, 0x1000) && !within(self.base, Self::LEN)
                || self.gone.is_some_and(|g| addr < g + 0x1000 && end > g)
            {
                return false;
            }
            buf.fill(0);
            for i in 0..8 {
                for (at, value) in [
                    (Self::DATA + 0x20 + 8 * i, self.object(i)),
                    (self.object(i) + 0x28, Self::TARGET),
                ] {
                    if at >= addr && at + 8 <= end {
                        let o = usize::try_from(at - addr).unwrap();
                        buf[o..o + 8].copy_from_slice(&value.to_le_bytes());
                    }
                }
            }
            true
        }
    }

    #[test]
    fn a_page_that_went_away_hides_only_itself_from_the_search() {
        let base = 0x6_0000_0000u64;
        let mem = Heap {
            list: vec![(base, 0x8_0000)].into(),
            base,
            gone: Some(base + 0x3_0000),
        };
        let report = mem.find();
        let roots: Vec<u32> = report.chains.iter().map(|c| c.root_rva_u32).collect();
        let want = [0, 1, 2, 4, 5, 6, 7].map(|i| 0x10_0020 + 8 * i);
        assert_eq!(roots, want, "{report:?}");
        assert_eq!(report.chains[0].offsets, vec![0x28, 0x60]);
        assert_eq!(report.bytes_read, 0x1000 + 0x7_F000);
    }

    #[test]
    fn the_search_leaves_out_only_its_own_buffers_not_the_heap_around_them() {
        // The list of regions is one of the search's buffers. Here it sits in the middle of the
        // region it names, as when it comes from the game's own heap. The large read buffer may
        // sit there too, but on one side of the list only.
        let mut list = Vec::with_capacity(4);
        let base = ((list.as_ptr() as u64) & !0xFFFF) - Heap::LEN / 2;
        list.push((base, 0x8_0000));
        let mem = Heap {
            list: list.into(),
            base,
            gone: None,
        };
        let report = mem.find();
        assert!(!report.chains.is_empty(), "{report:?}");
    }
}
