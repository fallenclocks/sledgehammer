//! Bounded, read-only static root pointer-chain finder (Wave 4C).
//!
//! Given a live heap target address (for example an entity, weapon, or stat field found via
//! `live_scan` or `live_hits`), performs a breadth-first walk starting from the main game
//! module's writable `.data`/`.bss` static globals up to `1..=3` pointer dereference hops
//! to locate stable static pointer chains (`[exe+rva] + off0 -> +off1 -> ... == target`).
//!
//! Platform-neutral over [`crate::memscan::Memory`] so the entire solver, cycle guard,
//! verification pass, and budget enforcement are unit-tested on both Windows and Linux.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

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
/// Hard cap on total bytes read during one pointer-path search (64 MiB).
pub const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
/// Hard cap on unique heap addresses queued in the BFS frontier.
pub const MAX_FRONTIER_NODES: usize = 100_000;
/// Chunk size for reading static module `.data`/`.bss` pages.
const STATIC_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum bytes inspected per intermediate heap object during BFS expansion.
const MAX_HEAP_OBJECT_SPAN: usize = 0x800;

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
    /// Unique heap objects inspected across BFS layers.
    pub nodes_visited: usize,
    /// Total process bytes read during the search.
    pub bytes_read: usize,
    /// `true` when the search stopped early due to the byte, node, time, or result cap.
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

/// Reads up to `want` bytes from `addr`, falling back cleanly to smaller aligned spans
/// (`256`, `64`) when an object sits near the end of an allocated memory page.
fn read_heap_object(mem: &dyn Memory, addr: u64, want: usize, scratch: &mut [u8]) -> usize {
    let cap = want.min(scratch.len()) & !7;
    if cap >= 8 && mem.read(addr, &mut scratch[..cap]) {
        return cap;
    }
    for fallback in [256usize, 64] {
        let len = fallback.min(cap);
        if len >= 8 && mem.read(addr, &mut scratch[..len]) {
            return len;
        }
    }
    0
}

/// Finds up to `max_results` verified static-root pointer chains (`0..=max_depth` hops)
/// from `static_regions` (the main module's writable `.data`/`.bss` pages) to `target`.
#[must_use]
#[allow(clippy::too_many_arguments)]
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
    let mut visited_heap: HashSet<u64> = HashSet::new();
    let mut bytes_read = 0usize;
    let mut nodes_visited = 0usize;
    let mut truncated = false;

    // 0-hop: target itself lies inside the main module's static memory.
    if mod_size > 0 && target >= mod_base && target < mod_end {
        if let Ok(rva) = u32::try_from(target - mod_base) {
            seen_chains.insert((rva, Vec::new()));
            chains.push(make_chain(rva, Vec::new()));
        }
    }

    // Layer 1: scan all 8-byte aligned qwords in writable main-module static sections.
    let mut frontier: Vec<(u64, u32, Vec<u32>)> = Vec::new();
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
            if mem.read(va, &mut static_buf[..chunk]) {
                bytes_read = bytes_read.saturating_add(chunk);
                let mut i = 0usize;
                while i + 8 <= chunk {
                    let q = u64::from_le_bytes(static_buf[i..i + 8].try_into().unwrap_or([0; 8]));
                    let slot_va = va.saturating_add(i as u64);
                    if let Ok(root_rva) = u32::try_from(slot_va.saturating_sub(mod_base)) {
                        if q > 0 && q <= target && target - q <= u64::from(max_offset) {
                            let hop_off = (target - q) as u32;
                            let offsets = vec![hop_off];
                            if resolve_chain(mem, slot_va, &offsets) == Some(target)
                                && seen_chains.insert((root_rva, offsets.clone()))
                            {
                                chains.push(make_chain(root_rva, offsets));
                                if chains.len() >= max_results {
                                    truncated = true;
                                    break 'static_scan;
                                }
                            }
                        } else if max_depth >= 2 && is_valid_heap_ptr(q, module) {
                            if visited_heap.len() < MAX_FRONTIER_NODES {
                                if visited_heap.insert(q) {
                                    frontier.push((q, root_rva, Vec::new()));
                                }
                            } else {
                                truncated = true;
                            }
                        }
                    }
                    i += 8;
                }
            }
            off += chunk;
        }
    }

    // Layers 2..=max_depth: bounded breadth-first expansion over heap objects.
    let heap_span = (max_offset as usize).min(MAX_HEAP_OBJECT_SPAN);
    let mut obj_buf = vec![0u8; heap_span.max(64)];
    for depth in 2..=max_depth {
        if chains.len() >= max_results
            || frontier.is_empty()
            || bytes_read >= MAX_SCAN_BYTES
            || started.elapsed() >= max_elapsed
        {
            if !frontier.is_empty() && chains.len() < max_results {
                truncated = true;
            }
            break;
        }
        let mut next_frontier = Vec::new();
        for (obj_addr, root_rva, prefix) in frontier {
            if chains.len() >= max_results
                || bytes_read >= MAX_SCAN_BYTES
                || started.elapsed() >= max_elapsed
            {
                truncated = true;
                break;
            }
            let got = read_heap_object(mem, obj_addr, heap_span, &mut obj_buf);
            if got < 8 {
                continue;
            }
            nodes_visited = nodes_visited.saturating_add(1);
            bytes_read = bytes_read.saturating_add(got);
            let mut off = 0usize;
            while off + 8 <= got {
                let q = u64::from_le_bytes(obj_buf[off..off + 8].try_into().unwrap_or([0; 8]));
                if q > 0 && q <= target && target - q <= u64::from(max_offset) {
                    let mut offsets = prefix.clone();
                    offsets.push(off as u32);
                    offsets.push((target - q) as u32);
                    let root_va = mod_base.saturating_add(u64::from(root_rva));
                    if resolve_chain(mem, root_va, &offsets) == Some(target)
                        && seen_chains.insert((root_rva, offsets.clone()))
                    {
                        chains.push(make_chain(root_rva, offsets));
                        if chains.len() >= max_results {
                            truncated = true;
                            break;
                        }
                    }
                } else if depth < max_depth && is_valid_heap_ptr(q, module) {
                    if visited_heap.len() < MAX_FRONTIER_NODES {
                        if visited_heap.insert(q) {
                            let mut next_prefix = prefix.clone();
                            next_prefix.push(off as u32);
                            next_frontier.push((q, root_rva, next_prefix));
                        }
                    } else {
                        truncated = true;
                    }
                }
                off += 8;
            }
        }
        frontier = next_frontier;
    }

    PointerSearchReport {
        target: format!("{target:#x}"),
        chains,
        nodes_visited,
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

        // 1-hop: [exe+0x100020] + 0x44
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
}
