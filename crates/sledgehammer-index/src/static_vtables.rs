//! Static vtable discovery without RTTI, structural class fingerprints, and automatic
//! ICF-folded method detection (`S-02`).
//!
//! When a binary is built with `/GR-` (RTTI disabled) or its type names are scrambled,
//! C++ constructors and destructors still load each vtable's address via `lea reg, [rip + rva]`
//! and store it into an object (`mov [obj + off], reg`). Scanning read-only data from those
//! referenced starts recovers vtables and exact slot lengths (splitting adjacent vtables at
//! every referenced start), infers base/derived relationships from constructor vtable-store
//! pairs, flags functions shared across unrelated tables as `icf_shared`, and computes
//! deterministic structural fingerprints that feed `Evidence::Structure` claims in `roads.rs`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use iced_x86::{FlowControl, Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use crate::address_db::FunctionRecord;
use crate::callgraph::CallGraph;
use crate::cfg::FunctionIndex;
use crate::leaf::LeafScan;

/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Maximum slots scanned for a single statically discovered vtable.
pub const MAX_STATIC_VTABLE_SLOTS: usize = 512;

/// Maximum subobject offset accepted when tracking vtable stores in constructors (`[this + off]`).
const MAX_VTABLE_STORE_OFFSET: u32 = 0x1000;

/// One vtable recovered statically without consulting RTTI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticVtable {
    /// RVA of slot 0 in read-only data.
    pub rva: u32,
    /// Virtual method target RVAs in slot order.
    pub slots: Vec<u32>,
    /// Functions (constructors/destructors) observed storing this vtable into an object,
    /// paired with the subobject byte offset stored at (`0` for primary vtable).
    pub stores: Vec<(u32, u32)>,
    /// Base vtable RVAs inferred from constructor store pairs (base written before derived).
    pub base_vtable_hints: Vec<u32>,
    /// Secondary subobject vtable RVAs written in the same constructor (`(offset, vtable_rva)`).
    pub secondary_vtables: Vec<(u32, u32)>,
}

/// Structural fingerprint of a class (unnamed or RTTI-backed) derived purely from its
/// vtable topology and non-ICF slot function fingerprints (`S-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassStructuralFingerprint {
    /// Primary vtable slot-0 RVA.
    pub primary_vtable_rva: u32,
    /// Number of inferred base vtables.
    pub base_count: usize,
    /// Sorted subobject offsets (`[0, ...]`).
    pub subobject_offsets: Vec<u32>,
    /// Slot counts for each subobject vtable, in `subobject_offsets` order.
    pub table_lengths: Vec<u32>,
    /// Per-slot `(slot_index, mnemonic_hash, cfg_hash, const_hash)` for primary slots whose
    /// targets are not flagged `icf_shared`.
    pub slot_fingerprints: Vec<(u32, u64, u64, u64)>,
    /// 64-bit FNV-1a digest over the full structural shape.
    pub digest: u64,
}

/// Result of scanning an image for vtables without RTTI (`S-02`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticVtableScan {
    /// Recovered vtables sorted ascending by `rva`.
    pub vtables: Vec<StaticVtable>,
    /// Function RVAs appearing in multiple unrelated vtables or repeated in distinct slots
    /// of one vtable (automatic `/OPT:ICF` folded-method suspects).
    pub icf_shared_rvas: BTreeSet<u32>,
}

#[derive(Debug, Clone, Copy)]
struct VtableStoreObs {
    function_rva: u32,
    insn_rva: u32,
    base_reg: Register,
    offset: u32,
    vtable_rva: u32,
}

fn gpr_slot(reg: Register) -> Option<usize> {
    match reg.full_register() {
        Register::RAX => Some(0),
        Register::RCX => Some(1),
        Register::RDX => Some(2),
        Register::RBX => Some(3),
        Register::RSP => Some(4),
        Register::RBP => Some(5),
        Register::RSI => Some(6),
        Register::RDI => Some(7),
        Register::R8 => Some(8),
        Register::R9 => Some(9),
        Register::R10 => Some(10),
        Register::R11 => Some(11),
        Register::R12 => Some(12),
        Register::R13 => Some(13),
        Register::R14 => Some(14),
        Register::R15 => Some(15),
        _ => None,
    }
}

fn is_readonly_data(image: &PeImage<'_>, rva: u32) -> bool {
    image
        .section_for(u64::from(rva))
        .is_some_and(|s| !s.is_executable() && (s.characteristics & SCN_MEM_WRITE) == 0)
}

fn read_code_pointer_at(image: &PeImage<'_>, rva: u32) -> Option<u32> {
    let ptr = image.read_u64(Rva(rva))?;
    let base = image.preferred_image_base();
    let target = ptr
        .checked_sub(base)
        .or_else(|| ptr.checked_sub(image.image_base()))?;
    let target = u32::try_from(target).ok()?;
    (target != 0 && image.is_code(u64::from(target))).then_some(target)
}

fn is_valid_vtable_slot_target(
    image: &PeImage<'_>,
    target: u32,
    known_starts: &HashSet<u32>,
) -> bool {
    if !image.is_code(u64::from(target)) {
        return false;
    }
    if known_starts.contains(&target) {
        return true;
    }
    if let Some(rf) = image.runtime_function_for(target) {
        // Inside an unwind range: must land on the function start (not mid-function).
        return image.function_start(target) == Some(Rva(target)) || rf.begin == target;
    }
    // Outside `.pdata` (potential leaf function): check first instruction decodes cleanly
    // and isn't `int3` padding.
    let Some(bytes) = image.read(Rva(target), 8) else {
        return false;
    };
    let mut dec =
        iced_x86::Decoder::with_ip(64, bytes, u64::from(target), iced_x86::DecoderOptions::NONE);
    if !dec.can_decode() {
        return false;
    }
    let insn = dec.decode();
    !insn.is_invalid() && insn.mnemonic() != Mnemonic::Int3
}

/// Scans `image` for vtables without reading RTTI (`S-02`).
///
/// Finds every 8-byte-aligned read-only data RVA loaded by `lea reg, [rip + rva]` and stored
/// into an object (`mov [base + off], reg`) whose slot 0 points to a valid function start,
/// splits adjacent tables at every referenced start, infers base/derived hints from constructor
/// store pairs, and detects `icf_shared` folded methods across unrelated tables.
#[must_use]
pub fn discover_static_vtables(
    image: &PeImage<'_>,
    call_graph: &CallGraph,
    func_index: &FunctionIndex,
    leaves: Option<&LeafScan>,
) -> StaticVtableScan {
    let mut known_starts: HashSet<u32> = (0..image.runtime_function_count())
        .filter_map(|i| image.runtime_function(i))
        .filter_map(|rf| image.function_start(rf.begin).map(|r| r.0))
        .collect();
    for f in call_graph.functions() {
        known_starts.insert(f.0);
    }
    if let Some(l) = leaves {
        for lf in &l.functions {
            known_starts.insert(lf.start);
        }
    }
    let _ = func_index;

    // Pass 1: find all `lea reg, [rip + rdata_rva]` followed by `mov [obj_reg + off], reg`
    // within the same basic block of a function.
    let boundaries = crate::decode::branch_targets(image);
    let parts = crate::decode::in_parts(image, |part| {
        let mut reg_rdata: [Option<u32>; 16] = [None; 16];
        let mut previous: Option<(u64, Option<Rva>)> = None;
        let mut stores: Vec<VtableStoreObs> = Vec::new();

        part.walk(|insn: &Instruction, owner| {
            if previous != Some((insn.ip(), owner)) || boundaries.contains(&(owner, insn.ip())) {
                reg_rdata = [None; 16];
            }
            previous = Some((insn.next_ip(), owner));

            let Some(from) = owner else {
                return;
            };

            match insn.flow_control() {
                FlowControl::Next => {}
                FlowControl::Call | FlowControl::IndirectCall => {
                    // Volatile registers clobbered across calls.
                    for idx in [0usize, 1, 2, 8, 9, 10, 11] {
                        reg_rdata[idx] = None;
                    }
                    return;
                }
                _ => {
                    reg_rdata = [None; 16];
                    return;
                }
            }

            match insn.mnemonic() {
                Mnemonic::Lea if insn.op0_kind() == OpKind::Register => {
                    if let Some(dst) = gpr_slot(insn.op0_register()) {
                        if insn.is_ip_rel_memory_operand() {
                            let target = u32::try_from(insn.ip_rel_memory_address()).ok();
                            reg_rdata[dst] = target.filter(|&r| {
                                r % 8 == 0
                                    && is_readonly_data(image, r)
                                    && read_code_pointer_at(image, r).is_some_and(|t| {
                                        is_valid_vtable_slot_target(image, t, &known_starts)
                                    })
                            });
                        } else {
                            reg_rdata[dst] = None;
                        }
                    }
                }
                Mnemonic::Mov
                    if insn.op0_kind() == OpKind::Register
                        && insn.op1_kind() == OpKind::Register =>
                {
                    if let (Some(dst), Some(src)) =
                        (gpr_slot(insn.op0_register()), gpr_slot(insn.op1_register()))
                    {
                        reg_rdata[dst] = reg_rdata[src];
                    }
                }
                Mnemonic::Mov
                    if insn.op0_kind() == OpKind::Memory && insn.op1_kind() == OpKind::Register =>
                {
                    if let Some(src) = gpr_slot(insn.op1_register()) {
                        if let Some(vt_rva) = reg_rdata[src] {
                            let base = insn.memory_base().full_register();
                            let index = insn.memory_index();
                            if !insn.is_ip_rel_memory_operand()
                                && base != Register::None
                                && base != Register::RSP
                                && index == Register::None
                            {
                                let disp = insn.memory_displacement64() as i64;
                                if disp >= 0
                                    && disp <= i64::from(MAX_VTABLE_STORE_OFFSET)
                                    && disp % 8 == 0
                                {
                                    stores.push(VtableStoreObs {
                                        function_rva: from.0,
                                        insn_rva: insn.ip() as u32,
                                        base_reg: base,
                                        offset: disp as u32,
                                        vtable_rva: vt_rva,
                                    });
                                }
                            }
                        }
                    }
                }
                _ => {
                    // Any other write to op0 register invalidates its tracked rdata pointer.
                    if insn.op_count() > 0 && insn.op0_kind() == OpKind::Register {
                        if let Some(dst) = gpr_slot(insn.op0_register()) {
                            reg_rdata[dst] = None;
                        }
                    }
                }
            }
        });
        stores
    });
    let stores: Vec<VtableStoreObs> = parts.into_iter().flatten().collect();

    // Candidate vtable starts: every rdata address stored into an object.
    let vtable_starts: BTreeSet<u32> = stores.iter().map(|s| s.vtable_rva).collect();

    // Collect potential RTTI locator VAs so if RTTI *is* present, we also stop before
    // `next_vtable[-1]` (the 8-byte pointer to the next vtable's CompleteObjectLocator).
    let mut locator_ptrs_before_vtables: HashSet<u32> = HashSet::new();
    for &vt in &vtable_starts {
        if let Some(prev) = vt.checked_sub(8) {
            if is_readonly_data(image, prev) {
                locator_ptrs_before_vtables.insert(prev);
            }
        }
    }

    // Pass 2: read slot runs from each vtable start, stopping cleanly at the next vtable start
    // (or its RTTI locator slot, if any) or the first non-function-start pointer.
    let mut vtable_map: BTreeMap<u32, StaticVtable> = BTreeMap::new();
    for &vt_rva in &vtable_starts {
        let mut slots = Vec::new();
        for s in 0..MAX_STATIC_VTABLE_SLOTS {
            let slot_rva = vt_rva.saturating_add((s * 8) as u32);
            if s > 0 && (vtable_starts.contains(&slot_rva) || !is_readonly_data(image, slot_rva)) {
                break;
            }
            let Some(target) = read_code_pointer_at(image, slot_rva) else {
                break;
            };
            if !is_valid_vtable_slot_target(image, target, &known_starts) {
                break;
            }
            slots.push(target);
        }
        if slots.is_empty() {
            continue;
        }
        vtable_map.insert(
            vt_rva,
            StaticVtable {
                rva: vt_rva,
                slots,
                stores: Vec::new(),
                base_vtable_hints: Vec::new(),
                secondary_vtables: Vec::new(),
            },
        );
    }

    // Attach store observations and derive base/derived & secondary vtable hints per constructor.
    let mut stores_by_fn: BTreeMap<u32, Vec<VtableStoreObs>> = BTreeMap::new();
    for obs in stores {
        if let Some(vt) = vtable_map.get_mut(&obs.vtable_rva) {
            vt.stores.push((obs.function_rva, obs.offset));
        }
        stores_by_fn.entry(obs.function_rva).or_default().push(obs);
    }
    for vt in vtable_map.values_mut() {
        vt.stores.sort_unstable();
        vt.stores.dedup();
    }

    // Primary vtable written last by each function at offset 0 (helps cross-ctor base hints).
    let mut final_primary_by_fn: HashMap<u32, u32> = HashMap::new();
    for (&fn_rva, obs_list) in &stores_by_fn {
        let mut sorted = obs_list.clone();
        sorted.sort_by_key(|o| o.insn_rva);
        // Same-function overwrite at identical (base_reg, offset): earlier store is base,
        // later store is derived (inlined base ctor in `/O2`).
        let mut last_at: HashMap<(Register, u32), u32> = HashMap::new();
        let mut primary_here: Option<u32> = None;
        let mut secondary_here: Vec<(u32, u32)> = Vec::new();
        for o in &sorted {
            if !vtable_map.contains_key(&o.vtable_rva) {
                continue;
            }
            if let Some(&prev_vt) = last_at.get(&(o.base_reg, o.offset)) {
                if prev_vt != o.vtable_rva {
                    if let Some(derived) = vtable_map.get_mut(&o.vtable_rva) {
                        derived.base_vtable_hints.push(prev_vt);
                    }
                }
            }
            last_at.insert((o.base_reg, o.offset), o.vtable_rva);
            if o.offset == 0 {
                primary_here = Some(o.vtable_rva);
            } else {
                secondary_here.push((o.offset, o.vtable_rva));
            }
        }
        if let Some(prim) = primary_here {
            final_primary_by_fn.insert(fn_rva, prim);
            if let Some(vt) = vtable_map.get_mut(&prim) {
                for (off, sec) in secondary_here {
                    if sec != prim {
                        vt.secondary_vtables.push((off, sec));
                    }
                }
            }
        }
    }

    // Non-inlined base ctor pattern: if `fn_rva` calls `callee` and `fn_rva` sets primary
    // `derived_vt` while `callee` sets primary `base_vt`, record `base_vt` as a base hint.
    for (&fn_rva, &derived_vt) in &final_primary_by_fn {
        for callee in call_graph.callees(Rva(fn_rva)) {
            if let Some(&base_vt) = final_primary_by_fn.get(&callee.0) {
                if base_vt != derived_vt {
                    if let Some(vt) = vtable_map.get_mut(&derived_vt) {
                        vt.base_vtable_hints.push(base_vt);
                    }
                }
            }
        }
    }

    for vt in vtable_map.values_mut() {
        vt.base_vtable_hints.sort_unstable();
        vt.base_vtable_hints.dedup();
        vt.secondary_vtables.sort_unstable();
        vt.secondary_vtables.dedup();
    }

    // Pass 3: automatic `icf_shared` detection across discovered vtables.
    // Build transitive ancestor sets from `base_vtable_hints`.
    let mut ancestors: HashMap<u32, HashSet<u32>> = HashMap::new();
    for (&rva, vt) in &vtable_map {
        let mut set = HashSet::new();
        let mut stack = vt.base_vtable_hints.clone();
        while let Some(b) = stack.pop() {
            if set.insert(b) {
                if let Some(bvt) = vtable_map.get(&b) {
                    stack.extend(bvt.base_vtable_hints.iter().copied());
                }
            }
        }
        ancestors.insert(rva, set);
    }

    let related = |a: u32, b: u32| -> bool {
        if a == b {
            return true;
        }
        let a_anc = ancestors.get(&a);
        let b_anc = ancestors.get(&b);
        a_anc.is_some_and(|s| s.contains(&b))
            || b_anc.is_some_and(|s| s.contains(&a))
            || a_anc.zip(b_anc).is_some_and(|(sa, sb)| !sa.is_disjoint(sb))
    };

    let mut icf_shared_rvas = BTreeSet::new();
    let mut method_owners: HashMap<u32, Vec<(u32, usize)>> = HashMap::new();
    for (&vt_rva, vt) in &vtable_map {
        let mut seen_in_this_vt: HashMap<u32, usize> = HashMap::new();
        for (slot_idx, &method_rva) in vt.slots.iter().enumerate() {
            if seen_in_this_vt.insert(method_rva, slot_idx).is_some() {
                // Same function appears in two different slots of one vtable -> folded!
                icf_shared_rvas.insert(method_rva);
            }
            method_owners
                .entry(method_rva)
                .or_default()
                .push((vt_rva, slot_idx));
        }
    }

    for (method_rva, occurrences) in method_owners {
        if icf_shared_rvas.contains(&method_rva) || occurrences.len() < 2 {
            continue;
        }
        // Check if any two vtables holding `method_rva` are unrelated (or use different slots
        // with no secondary-vtable relationship).
        'outer: for i in 0..occurrences.len() {
            for j in (i + 1)..occurrences.len() {
                let (vt_a, slot_a) = occurrences[i];
                let (vt_b, slot_b) = occurrences[j];
                if !related(vt_a, vt_b) || slot_a != slot_b {
                    icf_shared_rvas.insert(method_rva);
                    break 'outer;
                }
            }
        }
    }

    StaticVtableScan {
        vtables: vtable_map.into_values().collect(),
        icf_shared_rvas,
    }
}

/// Computes structural fingerprints for every primary vtable in `scan` using the function
/// fingerprints already harvested in `functions` (`S-02`).
#[must_use]
pub fn compute_structural_fingerprints(
    scan: &StaticVtableScan,
    functions: &[FunctionRecord],
) -> Vec<ClassStructuralFingerprint> {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mix = |mut h: u64, bytes: &[u8]| -> u64 {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        h
    };

    let fn_by_rva: HashMap<u32, &FunctionRecord> = functions.iter().map(|f| (f.rva, f)).collect();
    let vt_by_rva: HashMap<u32, &StaticVtable> = scan.vtables.iter().map(|v| (v.rva, v)).collect();

    let secondary_set: HashSet<u32> = scan
        .vtables
        .iter()
        .flat_map(|v| v.secondary_vtables.iter().map(|&(_, sec)| sec))
        .collect();

    let mut out = Vec::new();
    for vt in &scan.vtables {
        if secondary_set.contains(&vt.rva) && !vt.stores.iter().any(|&(_, off)| off == 0) {
            continue;
        }
        let mut subobject_offsets = vec![0u32];
        let mut table_lengths = vec![vt.slots.len() as u32];
        for &(off, sec_rva) in &vt.secondary_vtables {
            if let Some(sec) = vt_by_rva.get(&sec_rva) {
                subobject_offsets.push(off);
                table_lengths.push(sec.slots.len() as u32);
            }
        }
        let mut slot_fingerprints = Vec::new();
        for (idx, &target) in vt.slots.iter().enumerate() {
            if scan.icf_shared_rvas.contains(&target) {
                continue;
            }
            if let Some(rec) = fn_by_rva.get(&target) {
                if !rec.icf_shared {
                    slot_fingerprints.push((
                        idx as u32,
                        rec.fingerprint.mnemonic_hash,
                        rec.fingerprint.cfg_hash,
                        rec.fingerprint.const_hash,
                    ));
                }
            }
        }
        let mut digest = FNV_OFFSET;
        digest = mix(digest, &(vt.base_vtable_hints.len() as u32).to_le_bytes());
        for &off in &subobject_offsets {
            digest = mix(digest, &off.to_le_bytes());
        }
        for &len in &table_lengths {
            digest = mix(digest, &len.to_le_bytes());
        }
        for &(slot, m, cfg, c) in &slot_fingerprints {
            digest = mix(digest, &slot.to_le_bytes());
            digest = mix(digest, &m.to_le_bytes());
            digest = mix(digest, &cfg.to_le_bytes());
            digest = mix(digest, &c.to_le_bytes());
        }
        out.push(ClassStructuralFingerprint {
            primary_vtable_rva: vt.rva,
            base_count: vt.base_vtable_hints.len(),
            subobject_offsets,
            table_lengths,
            slot_fingerprints,
            digest,
        });
    }
    out
}

/// Pair of statically discovered virtual method RVAs matched purely by unique structural
/// class fingerprint across two builds (`S-02` -> `Evidence::Structure` witness in `roads.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StructuralSlotMatch {
    /// Virtual method RVA in the old build.
    pub old_method_rva: u32,
    /// Virtual method RVA in the new build.
    pub new_method_rva: u32,
    /// Primary vtable RVA in the old build.
    pub old_vtable_rva: u32,
    /// Primary vtable RVA in the new build.
    pub new_vtable_rva: u32,
    /// Slot index inside the primary vtable.
    pub slot: u32,
}

/// Pairs non-ICF virtual method slots between `old` and `new` whose enclosing classes share a
/// globally unique [`ClassStructuralFingerprint::digest`] across both builds (fail-closed on
/// any collision). Intended as a single `Evidence::Structure` witness combined with other roads.
#[must_use]
pub fn match_structural_vtable_slots(
    old_scan: &StaticVtableScan,
    old_fps: &[ClassStructuralFingerprint],
    new_scan: &StaticVtableScan,
    new_fps: &[ClassStructuralFingerprint],
) -> Vec<StructuralSlotMatch> {
    let mut old_by_digest: HashMap<u64, Vec<&ClassStructuralFingerprint>> = HashMap::new();
    for fp in old_fps {
        if !fp.slot_fingerprints.is_empty() {
            old_by_digest.entry(fp.digest).or_default().push(fp);
        }
    }
    let mut new_by_digest: HashMap<u64, Vec<&ClassStructuralFingerprint>> = HashMap::new();
    for fp in new_fps {
        if !fp.slot_fingerprints.is_empty() {
            new_by_digest.entry(fp.digest).or_default().push(fp);
        }
    }
    let old_vt: HashMap<u32, &StaticVtable> = old_scan.vtables.iter().map(|v| (v.rva, v)).collect();
    let new_vt: HashMap<u32, &StaticVtable> = new_scan.vtables.iter().map(|v| (v.rva, v)).collect();

    let mut out = Vec::new();
    for (digest, old_list) in old_by_digest {
        if old_list.len() != 1 {
            continue;
        }
        let Some(new_list) = new_by_digest.get(&digest) else {
            continue;
        };
        if new_list.len() != 1 {
            continue;
        }
        let (ofp, nfp) = (old_list[0], new_list[0]);
        if ofp.table_lengths != nfp.table_lengths || ofp.subobject_offsets != nfp.subobject_offsets
        {
            continue;
        }
        let (Some(ovt), Some(nvt)) = (
            old_vt.get(&ofp.primary_vtable_rva),
            new_vt.get(&nfp.primary_vtable_rva),
        ) else {
            continue;
        };
        if ovt.slots.len() != nvt.slots.len() {
            continue;
        }
        for (slot, (&om, &nm)) in ovt.slots.iter().zip(&nvt.slots).enumerate() {
            if old_scan.icf_shared_rvas.contains(&om) || new_scan.icf_shared_rvas.contains(&nm) {
                continue;
            }
            out.push(StructuralSlotMatch {
                old_method_rva: om,
                new_method_rva: nm,
                old_vtable_rva: ovt.rva,
                new_vtable_rva: nvt.rva,
                slot: slot as u32,
            });
        }
    }
    out.sort_unstable_by_key(|m| (m.old_method_rva, m.new_method_rva));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{
        section_rva, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
    };

    #[test]
    fn discovers_adjacent_vtables_without_rtti_derives_base_hint_and_flags_icf_shared() {
        let text = section_rva(0);
        let rdata = section_rva(1);
        let pdata_rva = section_rva(2);
        let base = DEFAULT_IMAGE_BASE;

        // Three virtual methods + one folded method shared by unrelated class B & class C.
        // 0x1000: fn_base_0 (`mov eax, 1; ret`)
        // 0x1010: fn_base_1 (`mov eax, 2; ret`)
        // 0x1020: fn_derived_1 (`mov eax, 3; ret`)
        // 0x1030: fn_folded (`xor eax, eax; ret`)
        // 0x1040: ctor_derived (writes base vt at [rcx], then overwrites with derived vt at [rcx])
        // 0x1070: ctor_unrelated (writes unrelated vt at [rcx])
        let mut code = vec![0xCCu8; 0x100];
        code[0x00..0x06].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        code[0x10..0x16].copy_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
        code[0x20..0x26].copy_from_slice(&[0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3]);
        code[0x30..0x33].copy_from_slice(&[0x31, 0xC0, 0xC3]);

        // Vtables placed BACK-TO-BACK in .rdata with NO RTTI:
        // vt_base      @ rdata + 0x00: [fn_base_0, fn_base_1] (2 slots = 16 bytes)
        // vt_derived   @ rdata + 0x10: [fn_base_0, fn_derived_1, fn_folded] (3 slots = 24 bytes)
        // vt_unrelated @ rdata + 0x28: [fn_folded] (1 slot = 8 bytes)
        let vt_base_rva = rdata;
        let vt_derived_rva = rdata + 0x10;
        let vt_unrelated_rva = rdata + 0x28;

        // ctor_derived at text + 0x40:
        //   48 8D 05 <disp>  lea rax, [rip + vt_base]     (7 bytes @ 0x40..0x47)
        //   48 89 01         mov [rcx], rax               (3 bytes @ 0x47..0x4A)
        //   48 8D 05 <disp>  lea rax, [rip + vt_derived]  (7 bytes @ 0x4A..0x51)
        //   48 89 01         mov [rcx], rax               (3 bytes @ 0x51..0x54)
        //   C3               ret                          (1 byte  @ 0x54)
        let disp_base = (vt_base_rva as i64 - (text + 0x47) as i64) as i32;
        code[0x40..0x43].copy_from_slice(&[0x48, 0x8D, 0x05]);
        code[0x43..0x47].copy_from_slice(&disp_base.to_le_bytes());
        code[0x47..0x4A].copy_from_slice(&[0x48, 0x89, 0x01]);

        let disp_der = (vt_derived_rva as i64 - (text + 0x51) as i64) as i32;
        code[0x4A..0x4D].copy_from_slice(&[0x48, 0x8D, 0x05]);
        code[0x4D..0x51].copy_from_slice(&disp_der.to_le_bytes());
        code[0x51..0x54].copy_from_slice(&[0x48, 0x89, 0x01]);
        code[0x54] = 0xC3;

        // ctor_unrelated at text + 0x70:
        let disp_unrel = (vt_unrelated_rva as i64 - (text + 0x77) as i64) as i32;
        code[0x70..0x73].copy_from_slice(&[0x48, 0x8D, 0x05]);
        code[0x73..0x77].copy_from_slice(&disp_unrel.to_le_bytes());
        code[0x77..0x7A].copy_from_slice(&[0x48, 0x89, 0x01]);
        code[0x7A] = 0xC3;

        let mut rdata_bytes = Vec::new();
        for target in [
            text,
            text + 0x10, // vt_base (2 slots)
            text,
            text + 0x20,
            text + 0x30, // vt_derived (3 slots)
            text + 0x30, // vt_unrelated (1 slot)
        ] {
            rdata_bytes.extend_from_slice(&(base + u64::from(target)).to_le_bytes());
        }
        rdata_bytes.extend_from_slice(&[0u8; 16]);

        let mut pdata = Vec::new();
        let unwind_rva = pdata_rva + 6 * 12;
        for (start, end) in [
            (text, text + 0x06),
            (text + 0x10, text + 0x16),
            (text + 0x20, text + 0x26),
            (text + 0x30, text + 0x33),
            (text + 0x40, text + 0x55),
            (text + 0x70, text + 0x7B),
        ] {
            pdata.extend_from_slice(&start.to_le_bytes());
            pdata.extend_from_slice(&end.to_le_bytes());
            pdata.extend_from_slice(&unwind_rva.to_le_bytes());
        }
        let pdata_len = pdata.len() as u32;
        pdata.extend_from_slice(&[1, 0, 0, 0]);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .section(".rdata", SCN_RDATA, rdata_bytes)
            .section(".pdata", SCN_RDATA, pdata)
            .data_directory(3, pdata_rva, pdata_len)
            .build_file();
        let img = PeImage::from_file_bytes(&bytes).unwrap();
        let cg = CallGraph::build(&img);
        let fi = FunctionIndex::from_image(&img);

        let scan = discover_static_vtables(&img, &cg, &fi, None);
        assert_eq!(
            scan.vtables.len(),
            3,
            "must recover all 3 back-to-back vtables"
        );

        let vb = scan.vtables.iter().find(|v| v.rva == vt_base_rva).unwrap();
        let vd = scan
            .vtables
            .iter()
            .find(|v| v.rva == vt_derived_rva)
            .unwrap();
        let vu = scan
            .vtables
            .iter()
            .find(|v| v.rva == vt_unrelated_rva)
            .unwrap();
        assert_eq!(vb.slots, vec![text, text + 0x10]);
        assert_eq!(vd.slots, vec![text, text + 0x20, text + 0x30]);
        assert_eq!(vu.slots, vec![text + 0x30]);
        assert_eq!(vd.base_vtable_hints, vec![vt_base_rva]);

        // fn_base_0 is inherited (base -> derived, same slot 0): NOT icf_shared!
        assert!(!scan.icf_shared_rvas.contains(&text));
        // fn_folded sits in unrelated vt_derived (slot 2) and vt_unrelated (slot 0): MUST be icf_shared!
        assert!(scan.icf_shared_rvas.contains(&(text + 0x30)));
    }
}
