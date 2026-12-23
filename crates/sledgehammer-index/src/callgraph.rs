//! Who calls whom, and which globals each function touches.
//!
//! Context is what lets the naming stage label functions that reveal nothing on their
//! own: an unnamed function called only from a named one, or one that writes the same
//! global as a named one, is no longer a blank. [`CallGraph::build`] decodes the code
//! once and records every direct call, every tail call, and every RIP-relative
//! reference to writable data, noting which of those write it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Maximum chained direct-jump thunks followed before stopping (`S-03`).
const MAX_THUNK_HOPS: usize = 8;

/// One unresolved indirect/computed control-flow transfer site inside a function (`S-03`, `S-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransferSite {
    /// RVA of the indirect `jmp` or `call` instruction.
    pub site_rva: u32,
    /// Start RVA of the enclosing function.
    pub function_rva: u32,
}

/// A [`CallGraph`] as plain edge lists, for saving it to a file (see
/// [`crate::live::Harvest`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdges {
    /// `(caller, callee)` function starts.
    pub calls: Vec<(u32, u32)>,
    /// `(function, global)`: the function reads, writes or takes the address of the
    /// writable data address.
    pub globals: Vec<(u32, u32)>,
    /// `(function, global)`: the subset of `globals` the function writes. Empty in files
    /// written before it was recorded.
    #[serde(default)]
    pub global_writes: Vec<(u32, u32)>,
}

/// Calls and global references, keyed by function start.
#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    callees: HashMap<u32, BTreeSet<u32>>,
    callers: HashMap<u32, BTreeSet<u32>>,
    globals: HashMap<u32, BTreeSet<u32>>,
    users: HashMap<u32, BTreeSet<u32>>,
    /// The subset of `globals` the function writes.
    writes: HashMap<u32, BTreeSet<u32>>,
    /// Code that functions with unwind data point at without calling it: the target
    /// of a `lea`, or of a jump that leaves the function for code no unwind range
    /// covers. Candidates for [`crate::leaf`]. Not saved by [`CallGraph::to_edges`].
    code_refs: BTreeSet<u32>,
    /// Single-jump direct thunks collapsed to their ultimate target RVA (`S-03`).
    thunk_aliases: BTreeMap<u32, u32>,
    /// Computed / indirect jump sites (`jmp reg`, `jmp [mem]` outside IAT) with no target
    /// assigned (`S-03`, `S-09`).
    computed_transfers: Vec<TransferSite>,
    /// Unresolved indirect call sites (`call reg`, `call [mem]` outside IAT) (`S-09`).
    indirect_calls: Vec<TransferSite>,
    /// Contiguous byte ranges `[start_rva, end_rva)` inside owned functions that failed to
    /// decode (`S-09`).
    undecodable_ranges: Vec<(u32, u32)>,
}

/// Returns the direct target RVA if `rva` is a pure single-jump thunk (`jmp rel8/rel32`
/// to local code, with only optional padding in its unwind range). Never follows computed
/// or indirect jumps (`S-03`).
fn single_direct_jump_target(image: &PeImage<'_>, rva: u32) -> Option<u32> {
    if !image.is_code(u64::from(rva)) {
        return None;
    }
    let bytes = image
        .read(Rva(rva), 16)
        .or_else(|| (2..16).rev().find_map(|l| image.read(Rva(rva), l)))?;
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(rva), DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let insn = decoder.decode();
    if insn.is_invalid()
        || insn.flow_control() != FlowControl::UnconditionalBranch
        || insn.op0_kind() != OpKind::NearBranch64
    {
        return None;
    }
    let target = u32::try_from(insn.near_branch_target()).ok()?;
    if target == rva || !image.is_code(u64::from(target)) {
        return None;
    }
    // If the thunk has an unwind range, verify nothing executable follows the jump inside it
    // (only optional alignment padding: `int3` / `nop`).
    if let Some(rf) = image.runtime_function_for(rva) {
        if rf.begin != rva {
            return None;
        }
        let after = insn.next_ip() as u32;
        if rf.end > after {
            let tail_len = (rf.end - after) as usize;
            if tail_len > 32 {
                return None;
            }
            let tail = image.read(Rva(after), tail_len)?;
            let mut td = Decoder::with_ip(64, tail, u64::from(after), DecoderOptions::NONE);
            while td.can_decode() {
                let pad = td.decode();
                if pad.is_invalid() || !matches!(pad.mnemonic(), Mnemonic::Int3 | Mnemonic::Nop) {
                    return None;
                }
            }
        }
    }
    Some(target)
}

/// Resolves a chain of single-jump direct thunks (up to [`MAX_THUNK_HOPS`]) to the final
/// non-thunk target RVA, caching intermediate results.
fn resolve_direct_thunk(
    image: &PeImage<'_>,
    start: u32,
    cache: &mut HashMap<u32, Option<u32>>,
) -> Option<u32> {
    if let Some(&cached) = cache.get(&start) {
        return cached;
    }
    let first = single_direct_jump_target(image, start);
    let Some(mut cur) = first else {
        cache.insert(start, None);
        return None;
    };
    let mut visited = [0u32; MAX_THUNK_HOPS + 1];
    visited[0] = start;
    let mut hops = 1usize;
    while hops < MAX_THUNK_HOPS {
        if visited[..hops].contains(&cur) {
            cache.insert(start, None);
            return None;
        }
        visited[hops] = cur;
        hops += 1;
        match single_direct_jump_target(image, cur) {
            Some(next) => cur = next,
            None => break,
        }
    }
    cache.insert(start, Some(cur));
    Some(cur)
}

impl CallGraph {
    /// Reads every direct call, tail call (`jmp` to another function's start) and
    /// RIP-relative reference to writable data in `image`, decoding each function from
    /// its start (see [`crate::decode::walk`]).
    ///
    /// Callers and global users are known only for code inside a function with unwind
    /// data; a call from a leaf function without unwind data is skipped.
    #[must_use]
    pub fn build(image: &PeImage<'_>) -> Self {
        let iat_slots: HashSet<u32> = image
            .imports()
            .map(|t| t.slots.into_iter().map(|s| s.iat_rva).collect())
            .unwrap_or_default();
        let is_iat_slot = |insn: &iced_x86::Instruction| -> bool {
            insn.is_ip_rel_memory_operand()
                && u32::try_from(insn.ip_rel_memory_address())
                    .is_ok_and(|rva| iat_slots.contains(&rva))
        };

        let parts = crate::decode::in_parts(image, |part| {
            let mut g = Self::default();
            let mut info = InstructionInfoFactory::new();
            let mut thunk_cache: HashMap<u32, Option<u32>> = HashMap::new();
            part.walk_with_invalid(
                |insn, owner| {
                    let Some(from) = owner else { return };
                    let flow = insn.flow_control();
                    if matches!(flow, FlowControl::Call | FlowControl::UnconditionalBranch)
                        && insn.op0_kind() == OpKind::NearBranch64
                    {
                        let Ok(raw_target) = u32::try_from(insn.near_branch_target()) else {
                            return;
                        };
                        // Collapse single-jump direct thunks into aliases of their real target (S-03).
                        let resolved = resolve_direct_thunk(image, raw_target, &mut thunk_cache);
                        if let Some(canon) = resolved {
                            g.thunk_aliases.insert(raw_target, canon);
                        }
                        let target = resolved.unwrap_or(raw_target);
                        let from_is_thunk =
                            resolve_direct_thunk(image, from.0, &mut thunk_cache).is_some();
                        if let Some(canon) = resolve_direct_thunk(image, from.0, &mut thunk_cache) {
                            g.thunk_aliases.insert(from.0, canon);
                        }
                        let call = flow == FlowControl::Call && image.is_code(u64::from(target));
                        // A jmp is a tail call when it lands on the start of another function (or a
                        // collapsed thunk target outside the current unwind range).
                        let tail = flow == FlowControl::UnconditionalBranch
                            && target != from.0
                            && ((image.function_start(target) == Some(Rva(target))
                                && image.function_start(target)
                                    != image.function_start(insn.ip() as u32))
                                || (resolved.is_some()
                                    && image.runtime_function_for(target).is_none()));
                        if (call || tail) && !from_is_thunk {
                            g.callees.entry(from.0).or_default().insert(target);
                            g.callers.entry(target).or_default().insert(from.0);
                        }
                        // A jump or call-via-thunk to code that no unwind range covers leaves this
                        // function for one without unwind data.
                        if image.is_code(u64::from(target))
                            && image.runtime_function_for(target).is_none()
                            && (flow == FlowControl::UnconditionalBranch || resolved.is_some())
                        {
                            g.code_refs.insert(target);
                        }
                        return;
                    }
                    if flow == FlowControl::IndirectBranch && !is_iat_slot(insn) {
                        g.computed_transfers.push(TransferSite {
                            site_rva: insn.ip() as u32,
                            function_rva: from.0,
                        });
                        return;
                    }
                    if flow == FlowControl::IndirectCall && !is_iat_slot(insn) {
                        g.indirect_calls.push(TransferSite {
                            site_rva: insn.ip() as u32,
                            function_rva: from.0,
                        });
                        return;
                    }
                    if !insn.is_ip_rel_memory_operand() {
                        return;
                    }
                    let Ok(target) = u32::try_from(insn.ip_rel_memory_address()) else {
                        return;
                    };
                    if insn.mnemonic() == Mnemonic::Lea && image.is_code(u64::from(target)) {
                        let canon = resolve_direct_thunk(image, target, &mut thunk_cache);
                        if let Some(real) = canon {
                            g.thunk_aliases.insert(target, real);
                            g.code_refs.insert(real);
                        }
                        g.code_refs.insert(target);
                        return;
                    }
                    // Writable data only: mutable state. Constants and strings in read-only
                    // sections are not "globals".
                    let data = image.section_for(u64::from(target)).is_some_and(|s| {
                        !s.is_executable() && s.characteristics & SCN_MEM_WRITE != 0
                    });
                    if !data {
                        return;
                    }
                    g.globals.entry(from.0).or_default().insert(target);
                    g.users.entry(target).or_default().insert(from.0);
                    if insn.mnemonic() == Mnemonic::Lea {
                        return;
                    }
                    let writes = info.info(insn).used_memory().iter().any(|m| {
                        matches!(
                            m.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        )
                    });
                    if writes {
                        g.writes.entry(from.0).or_default().insert(target);
                    }
                },
                |start, end, owner| {
                    if owner.is_some() {
                        g.undecodable_ranges.push((start, end));
                    }
                },
            );
            g
        });
        let mut parts = parts.into_iter();
        let mut g = parts.next().unwrap_or_default();
        for part in parts {
            g.absorb(part);
        }
        g.computed_transfers.sort_unstable();
        g.computed_transfers.dedup();
        g.indirect_calls.sort_unstable();
        g.indirect_calls.dedup();
        g.undecodable_ranges.sort_unstable();
        g.undecodable_ranges.dedup();
        g
    }

    /// Adds what another part of the same image's code showed.
    fn absorb(&mut self, part: Self) {
        for (into, from) in [
            (&mut self.callees, part.callees),
            (&mut self.callers, part.callers),
            (&mut self.globals, part.globals),
            (&mut self.users, part.users),
            (&mut self.writes, part.writes),
        ] {
            for (key, set) in from {
                into.entry(key).or_default().extend(set);
            }
        }
        self.code_refs.extend(part.code_refs);
        self.thunk_aliases.extend(part.thunk_aliases);
        self.computed_transfers.extend(part.computed_transfers);
        self.indirect_calls.extend(part.indirect_calls);
        self.undecodable_ranges.extend(part.undecodable_ranges);
    }

    /// Direct single-jump thunks collapsed during [`Self::build`] (`thunk_rva -> target_rva`).
    #[must_use]
    pub fn thunk_aliases(&self) -> &BTreeMap<u32, u32> {
        &self.thunk_aliases
    }

    /// Resolves `rva` through collapsed direct-jump thunk aliases, returning `rva` unchanged
    /// when it is not a known thunk.
    #[must_use]
    pub fn resolve_alias(&self, rva: Rva) -> Rva {
        Rva(self.thunk_aliases.get(&rva.0).copied().unwrap_or(rva.0))
    }

    /// Computed / indirect jump sites recorded without assigning a target (`S-03`, `S-09`).
    #[must_use]
    pub fn computed_transfers(&self) -> &[TransferSite] {
        &self.computed_transfers
    }

    /// Unresolved indirect call sites recorded outside the IAT (`S-09`).
    #[must_use]
    pub fn indirect_calls(&self) -> &[TransferSite] {
        &self.indirect_calls
    }

    /// Contiguous undecodable byte runs `[start_rva, end_rva)` inside owned functions (`S-09`).
    #[must_use]
    pub fn undecodable_ranges(&self) -> &[(u32, u32)] {
        &self.undecodable_ranges
    }

    /// Code that functions with unwind data take the address of (`lea`) or jump to
    /// outside any unwind range, sorted. Empty for a graph read back from edges.
    #[must_use]
    pub fn code_references(&self) -> &BTreeSet<u32> {
        &self.code_refs
    }

    /// The graph as edge lists, sorted.
    #[must_use]
    pub fn to_edges(&self) -> GraphEdges {
        let flat = |m: &HashMap<u32, BTreeSet<u32>>| {
            let mut v: Vec<(u32, u32)> = m
                .iter()
                .flat_map(|(k, s)| s.iter().map(move |x| (*k, *x)))
                .collect();
            v.sort_unstable();
            v
        };
        GraphEdges {
            calls: flat(&self.callees),
            globals: flat(&self.globals),
            global_writes: flat(&self.writes),
        }
    }

    /// Rebuilds a graph from [`CallGraph::to_edges`].
    #[must_use]
    pub fn from_edges(edges: &GraphEdges) -> Self {
        let mut g = Self::default();
        g.extend_edges(edges);
        g
    }

    /// Internal cross-crate helper: merge a [`GraphEdges`] set into this call graph.
    #[doc(hidden)]
    pub fn extend_edges(&mut self, edges: &GraphEdges) {
        let g = self;
        for &(from, to) in &edges.calls {
            g.callees.entry(from).or_default().insert(to);
            g.callers.entry(to).or_default().insert(from);
        }
        for &(from, global) in &edges.globals {
            g.globals.entry(from).or_default().insert(global);
            g.users.entry(global).or_default().insert(from);
        }
        for &(from, global) in &edges.global_writes {
            g.writes.entry(from).or_default().insert(global);
        }
    }

    /// Sample direct transfers in both directions without copying an entire hub.
    #[doc(hidden)]
    pub fn adjacent(&self, rva: u32, incoming: bool) -> impl Iterator<Item = u32> + '_ {
        let map = if incoming {
            &self.callers
        } else {
            &self.callees
        };
        map.get(&rva).into_iter().flatten().copied()
    }

    /// Functions `function` calls directly (or the collapsed target when `function` is a
    /// single-jump direct thunk).
    #[must_use]
    pub fn callees(&self, function: Rva) -> Vec<Rva> {
        let mut out = Self::get(&self.callees, function);
        if out.is_empty() {
            if let Some(&target) = self.thunk_aliases.get(&function.0) {
                out.push(Rva(target));
            }
        }
        out
    }

    /// Functions that call `function` directly.
    #[must_use]
    pub fn callers(&self, function: Rva) -> Vec<Rva> {
        Self::get(&self.callers, function)
    }

    /// Writable data addresses `function` reads, writes or takes the address of.
    #[must_use]
    pub fn globals(&self, function: Rva) -> Vec<Rva> {
        Self::get(&self.globals, function)
    }

    /// Functions that touch the data address `global`.
    #[must_use]
    pub fn users(&self, global: Rva) -> Vec<Rva> {
        Self::get(&self.users, global)
    }

    /// `true` when `function` writes `global` (not only reads it or takes its address).
    #[must_use]
    pub fn writes(&self, function: Rva, global: Rva) -> bool {
        self.writes
            .get(&function.0)
            .is_some_and(|s| s.contains(&global.0))
    }

    /// Every function that calls or is called by something, in RVA order.
    #[must_use]
    pub fn functions(&self) -> Vec<Rva> {
        let all: BTreeSet<u32> = self
            .callees
            .keys()
            .chain(self.callers.keys())
            .chain(self.globals.keys())
            .copied()
            .collect();
        all.into_iter().map(Rva).collect()
    }

    /// Number of distinct call edges.
    #[must_use]
    pub fn call_edges(&self) -> usize {
        self.callees.values().map(BTreeSet::len).sum()
    }

    fn get(map: &HashMap<u32, BTreeSet<u32>>, key: Rva) -> Vec<Rva> {
        map.get(&key.0)
            .map(|s| s.iter().copied().map(Rva).collect())
            .unwrap_or_default()
    }
}
