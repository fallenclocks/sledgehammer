//! Generic custom-reflection registration detector (`sledgehammer.reflection-scan/1`).
//!
//! Many engines (REDengine `CRTTISystem`, ForzaTech, Unreal) register reflected types and
//! member fields via repeated registration helper calls or static descriptor tables even
//! when `/GR` MSVC RTTI is sparse. This module detects both shapes in single-pass
//! `O(IMAGE_SIZE)` scans:
//!
//! * **Shape A (`"call_site"`):** `>= 4` call sites to the same registrar callee RVA where
//!   the immediately preceding basic-block instructions load an ASCII identifier string
//!   pointer and a bounded field offset immediate (`0..=0x10_0000`), plus optional owner
//!   class string and field size (`1..=64`).
//! * **Shape B (`"table"`):** Non-executable data runs of `>= 4` stride-aligned entries
//!   (`16, 24, 32, 40, 48` bytes) pairing an identifier string pointer (`image_base + rva`)
//!   with a bounded field offset (`0..=0x10_0000`, `>= 2` distinct offsets).
//!
//! All detections are static, unverified hypotheses (`verified: false`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use iced_x86::{
    FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::sig::MAX_FIELD_OFFSET;

use crate::reflection::{ReflectionField, MAX_REFLECTION_FIELD_SIZE};

/// Schema identifier for serialized custom-reflection scan reports.
pub const REFLECTION_SCAN_SCHEMA: &str = "sledgehammer.reflection-scan/1";

/// Minimum entries required to emit a call-site or descriptor-table cluster.
pub const MIN_CLUSTER_ENTRIES: usize = 4;

/// Minimum length of an accepted ASCII reflection identifier string.
pub const MIN_IDENT_LEN: usize = 2;

/// Maximum length of an accepted ASCII reflection identifier string.
pub const MAX_IDENT_LEN: usize = 64;

/// Maximum clusters retained in a single [`ReflectionScanReport`].
pub const MAX_CLUSTERS: usize = 4096;

/// Maximum fields retained per [`ReflectedCluster`].
pub const MAX_FIELDS_PER_CLUSTER: usize = 4096;

/// Maximum total fields retained across an entire [`ReflectionScanReport`].
pub const MAX_SCAN_TOTAL_FIELDS: usize = 100_000;

/// Descriptor table entry strides probed in non-executable sections, in bytes.
const TABLE_STRIDES: [usize; 5] = [16, 24, 32, 40, 48];

/// Maximum field width accepted when inferring an optional size operand/column.
const MAX_SMALL_FIELD_SIZE: u32 = 64;

/// One statically detected reflected field entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScannedField {
    /// Optional owning class/struct name when recovered from a second string slot/column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    /// Recovered field or property name.
    pub field_name: String,
    /// Byte offset from object start (`0..=0x10_0000`).
    pub offset: u32,
    /// Optional field width in bytes (`1..=64`) when present in the call/table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    /// Optional reflection type tag when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_tag: Option<String>,
    /// RVA of the call instruction (`"call_site"`) or table entry (`"table"`).
    pub site_rva: u32,
}

/// One cluster of reflected fields sharing a registrar helper or static descriptor table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectedCluster {
    /// Registrar callee RVA (`kind == "call_site"`) or descriptor table start RVA (`kind == "table"`).
    pub registrar_rva: u32,
    /// Detection shape (`"call_site"` or `"table"`).
    pub kind: String,
    /// Deduplicated, deterministically ordered reflected field entries.
    pub entries: Vec<ScannedField>,
}

/// Shareable aggregate counts for a [`ReflectionScanReport`] (zero plaintext game strings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionScanCounts {
    /// Number of `"call_site"` clusters detected.
    pub call_site_clusters: usize,
    /// Number of `"table"` clusters detected.
    pub table_clusters: usize,
    /// Total reflected field entries across all retained clusters.
    pub total_fields: usize,
    /// Number of distinct reflected owner types (explicit or synthetic per-cluster).
    pub distinct_types: usize,
}

/// Complete static custom-reflection scan report (`sledgehammer.reflection-scan/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionScanReport {
    /// Schema identifier ([`REFLECTION_SCAN_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the scanned executable.
    pub build: String,
    /// Always `false`: static reflection recovery is unverified until runtime/human check.
    pub verified: bool,
    /// Pure aggregate shareable counts.
    pub counts: ReflectionScanCounts,
    /// Detected call-site and static-table reflection clusters.
    pub clusters: Vec<ReflectedCluster>,
}

impl ReflectionScanReport {
    /// Converts all detected cluster entries into normalized [`ReflectionField`] records
    /// compatible with [`crate::reflection::read_reflection`].
    ///
    /// Deduplicates `(class_name, field_name)` deterministically so `JsonLinesReflection`
    /// never hits conflicting duplicate declarations. Entries without an explicit owner
    /// type receive a deterministic synthetic cluster/table type name (`Cluster_0x...` or
    /// `Table_0x...`).
    #[must_use]
    pub fn to_reflection_fields(&self) -> Vec<ReflectionField> {
        let mut deduped = BTreeMap::<(String, String), ReflectionField>::new();
        for cluster in &self.clusters {
            let fallback_owner = if cluster.kind == "table" {
                format!("Table_0x{:X}", cluster.registrar_rva)
            } else {
                format!("Cluster_0x{:X}", cluster.registrar_rva)
            };
            for entry in &cluster.entries {
                if entry.offset > MAX_FIELD_OFFSET {
                    continue;
                }
                let class_name = entry
                    .class_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&fallback_owner)
                    .to_owned();
                let field_name = entry.field_name.trim().to_owned();
                if field_name.is_empty() {
                    continue;
                }
                let size = entry
                    .size
                    .filter(|&s| (1..=MAX_REFLECTION_FIELD_SIZE).contains(&s))
                    .unwrap_or(4);
                if entry.offset.checked_add(size).is_none() {
                    continue;
                }
                let type_tag = entry
                    .type_tag
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown")
                    .to_owned();

                deduped
                    .entry((class_name.clone(), field_name.clone()))
                    .or_insert(ReflectionField {
                        class_name,
                        field_name,
                        offset: entry.offset,
                        size,
                        type_tag,
                    });
            }
        }
        let mut out: Vec<ReflectionField> = deduped.into_values().collect();
        out.sort_by(|a, b| {
            a.class_name
                .cmp(&b.class_name)
                .then(a.offset.cmp(&b.offset))
                .then(a.field_name.cmp(&b.field_name))
        });
        out
    }

    /// Formats all detected fields as strict UTF-8 JSON Lines compatible with
    /// `sledgehammer-discover read-reflection --reader reflection-jsonl`.
    #[must_use]
    pub fn to_reflection_jsonl(&self) -> String {
        let fields = self.to_reflection_fields();
        let mut out = String::new();
        for field in fields {
            if let Ok(line) = serde_json::to_string(&field) {
                let _ = writeln!(out, "{line}");
            }
        }
        out
    }
}

/// Scans `image` in single-pass `O(IMAGE_SIZE)` sweeps for Shape A (call-site property
/// registration clusters) and Shape B (static descriptor tables).
#[must_use]
pub fn scan_reflection(image: &PeImage<'_>, exe_sha256: &str) -> ReflectionScanReport {
    let ident_map = collect_identifier_strings(image);

    let mut clusters = Vec::new();
    clusters.extend(scan_call_site_clusters(image, &ident_map));
    clusters.extend(scan_static_table_clusters(image, &ident_map));

    // Deterministic ordering, deduplication, and global capping.
    clusters.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(a.registrar_rva.cmp(&b.registrar_rva))
    });
    clusters.truncate(MAX_CLUSTERS);

    let mut total_fields = 0usize;
    let mut retained = Vec::with_capacity(clusters.len());
    for mut cluster in clusters {
        if total_fields >= MAX_SCAN_TOTAL_FIELDS {
            break;
        }
        let budget = MAX_SCAN_TOTAL_FIELDS - total_fields;
        if cluster.entries.len() > budget {
            cluster.entries.truncate(budget);
        }
        if cluster.entries.len() < MIN_CLUSTER_ENTRIES {
            continue;
        }
        total_fields += cluster.entries.len();
        retained.push(cluster);
    }

    let mut call_site_clusters = 0usize;
    let mut table_clusters = 0usize;
    let mut distinct_type_names = BTreeSet::<String>::new();

    for cluster in &retained {
        if cluster.kind == "table" {
            table_clusters += 1;
        } else {
            call_site_clusters += 1;
        }
        let fallback = if cluster.kind == "table" {
            format!("Table_0x{:X}", cluster.registrar_rva)
        } else {
            format!("Cluster_0x{:X}", cluster.registrar_rva)
        };
        for entry in &cluster.entries {
            let owner = entry
                .class_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&fallback);
            distinct_type_names.insert(owner.to_owned());
        }
    }

    ReflectionScanReport {
        schema: REFLECTION_SCAN_SCHEMA.to_owned(),
        build: exe_sha256.to_ascii_lowercase(),
        verified: false,
        counts: ReflectionScanCounts {
            call_site_clusters,
            table_clusters,
            total_fields,
            distinct_types: distinct_type_names.len(),
        },
        clusters: retained,
    }
}

fn is_valid_ident_bytes(bytes: &[u8]) -> bool {
    if !(MIN_IDENT_LEN..=MAX_IDENT_LEN).contains(&bytes.len()) {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    let mut has_alpha = false;
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            has_alpha = true;
        } else if !(b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':')) {
            return false;
        }
    }
    has_alpha && !bytes.ends_with(b".") && !bytes.ends_with(b":")
}

/// Collects all NUL-terminated ASCII identifier strings (`2..=64` chars matching
/// `[A-Za-z0-9_.:]`) across non-executable data sections in one linear zero-copy pass.
fn collect_identifier_strings<'a>(image: &PeImage<'a>) -> HashMap<u32, &'a str> {
    let mut out = HashMap::new();
    for (section, bytes) in image.data_sections() {
        let mut start = Some(0usize);
        for (i, &b) in bytes.iter().enumerate() {
            if b == 0 {
                if let Some(st) = start {
                    let slice = &bytes[st..i];
                    if is_valid_ident_bytes(slice) {
                        if let Ok(text) = std::str::from_utf8(slice) {
                            let rva = section.virtual_address.saturating_add(st as u32);
                            out.insert(rva, text);
                        }
                    }
                }
                start = Some(i + 1);
            } else if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':')) {
                start = None;
            }
        }
    }
    out
}

fn is_va_in_image(val: u64, image: &PeImage<'_>) -> bool {
    let size = u64::from(image.size_of_image());
    if size == 0 {
        return false;
    }
    let check = |base: u64| {
        val >= base && val < base.saturating_add(size) && image.section_for(val - base).is_some()
    };
    check(image.image_base()) || check(image.preferred_image_base())
}

// ---------------------------------------------------------------------------
// Shape A: Call-site property registration clusters
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ArgVal<'a> {
    IdentStr(&'a str),
    Imm(u32),
}

#[derive(Default)]
struct RegState<'a> {
    regs: [Option<ArgVal<'a>>; 16],
    stack_20: Option<ArgVal<'a>>,
    stack_28: Option<ArgVal<'a>>,
}

impl<'a> RegState<'a> {
    fn is_empty(&self) -> bool {
        self.stack_20.is_none() && self.stack_28.is_none() && self.regs.iter().all(Option::is_none)
    }

    fn clear_all(&mut self) {
        self.regs = [None; 16];
        self.stack_20 = None;
        self.stack_28 = None;
    }

    fn clear_volatile_and_stack(&mut self) {
        // Windows x64 volatile GPRs: RAX(0), RCX(1), RDX(2), R8(8), R9(9), R10(10), R11(11).
        for idx in [0usize, 1, 2, 8, 9, 10, 11] {
            self.regs[idx] = None;
        }
        self.stack_20 = None;
        self.stack_28 = None;
    }

    fn capture_abi_slots(&self) -> [Option<ArgVal<'a>>; 6] {
        [
            self.regs[1],  // RCX
            self.regs[2],  // RDX
            self.regs[8],  // R8
            self.regs[9],  // R9
            self.stack_20, // [rsp+0x20]
            self.stack_28, // [rsp+0x28]
        ]
    }
}

fn gpr_index(reg: Register) -> Option<usize> {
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

fn writes_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn mov_small_imm(insn: &Instruction, image: &PeImage<'_>) -> Option<u32> {
    let raw = match insn.op1_kind() {
        OpKind::Immediate8 => u64::from(insn.immediate8()),
        OpKind::Immediate16 => u64::from(insn.immediate16()),
        OpKind::Immediate32 => u64::from(insn.immediate32()),
        OpKind::Immediate32to64 => u64::try_from(insn.immediate32to64()).ok()?,
        OpKind::Immediate64 => insn.immediate64(),
        _ => return None,
    };
    if raw > u64::from(MAX_FIELD_OFFSET) || is_va_in_image(raw, image) {
        return None;
    }
    u32::try_from(raw).ok()
}

struct CallCandidate<'a> {
    site_rva: u32,
    slots: [Option<ArgVal<'a>>; 6],
}

fn scan_call_site_clusters<'a>(
    image: &PeImage<'_>,
    ident_map: &HashMap<u32, &'a str>,
) -> Vec<ReflectedCluster> {
    let boundaries = crate::decode::branch_targets(image);
    let mut calls_by_callee: BTreeMap<u32, Vec<CallCandidate<'a>>> = BTreeMap::new();
    let mut state = RegState::default();
    let mut factory = InstructionInfoFactory::new();
    let mut previous: Option<(u64, Option<sledgehammer_scan::Rva>)> = None;

    crate::decode::walk(image, |insn, owner| {
        if previous != Some((insn.ip(), owner)) || boundaries.contains(&(owner, insn.ip())) {
            state.clear_all();
        }
        previous = Some((insn.next_ip(), owner));

        match insn.flow_control() {
            FlowControl::Next => {
                let is_tracked_op = matches!(
                    insn.mnemonic(),
                    Mnemonic::Lea | Mnemonic::Mov | Mnemonic::Xor | Mnemonic::Push | Mnemonic::Pop
                );
                if !is_tracked_op && state.is_empty() {
                    return;
                }

                // Compute incoming loaded ArgVal before clearing clobbered destination.
                let new_val = match insn.mnemonic() {
                    Mnemonic::Lea if insn.is_ip_rel_memory_operand() => {
                        u32::try_from(insn.ip_rel_memory_address())
                            .ok()
                            .and_then(|t| ident_map.get(&t).copied())
                            .map(ArgVal::IdentStr)
                    }
                    Mnemonic::Xor
                        if insn.op0_kind() == OpKind::Register
                            && insn.op1_kind() == OpKind::Register
                            && insn.op0_register() == insn.op1_register()
                            && insn.op0_register().size() >= 4 =>
                    {
                        Some(ArgVal::Imm(0))
                    }
                    Mnemonic::Mov => match (insn.op0_kind(), insn.op1_kind()) {
                        (OpKind::Register, OpKind::Register)
                            if insn.op0_register().size() >= 4
                                && insn.op1_register().size() >= 4 =>
                        {
                            gpr_index(insn.op1_register()).and_then(|idx| state.regs[idx])
                        }
                        (OpKind::Register, _) if insn.op0_register().size() >= 4 => {
                            mov_small_imm(insn, image).map(ArgVal::Imm)
                        }
                        (OpKind::Memory, OpKind::Register)
                            if insn.memory_size().size() >= 4
                                && insn.op1_register().size() >= 4 =>
                        {
                            gpr_index(insn.op1_register()).and_then(|idx| state.regs[idx])
                        }
                        (OpKind::Memory, _) if insn.memory_size().size() >= 4 => {
                            mov_small_imm(insn, image).map(ArgVal::Imm)
                        }
                        _ => None,
                    },
                    _ => None,
                };

                let dst_reg = (insn.op0_kind() == OpKind::Register
                    && insn.op0_register().size() >= 4)
                    .then(|| gpr_index(insn.op0_register()))
                    .flatten();
                let rsp_slot = (insn.op0_kind() == OpKind::Memory
                    && insn.memory_base() == Register::RSP
                    && insn.memory_index() == Register::None
                    && insn.memory_size().size() >= 4)
                    .then(|| insn.memory_displacement64());

                // Invalidate any register or stack slot written by this instruction.
                let info = factory.info(insn);
                for reg_info in info
                    .used_registers()
                    .iter()
                    .filter(|r| writes_access(r.access()))
                {
                    if let Some(idx) = gpr_index(reg_info.register()) {
                        state.regs[idx] = None;
                        if idx == 4 {
                            // RSP changed -> invalidate outgoing stack arg slots.
                            state.stack_20 = None;
                            state.stack_28 = None;
                        }
                    }
                }
                if info.used_memory().iter().any(|m| writes_access(m.access()))
                    && insn.memory_base() == Register::RSP
                {
                    match insn.memory_displacement64() {
                        0x20 => state.stack_20 = None,
                        0x28 => state.stack_28 = None,
                        _ => {}
                    }
                }

                // Store newly loaded value if applicable.
                if let Some(val) = new_val {
                    if let Some(idx) = dst_reg {
                        if idx != 4 {
                            state.regs[idx] = Some(val);
                        }
                    } else if let Some(disp) = rsp_slot {
                        match disp {
                            0x20 => state.stack_20 = Some(val),
                            0x28 => state.stack_28 = Some(val),
                            _ => {}
                        }
                    }
                }
            }
            FlowControl::Call if insn.op0_kind() == OpKind::NearBranch64 => {
                if let Ok(callee) = u32::try_from(insn.near_branch_target()) {
                    if image.is_code(u64::from(callee)) {
                        let slots = state.capture_abi_slots();
                        let has_str = slots.iter().any(|s| matches!(s, Some(ArgVal::IdentStr(_))));
                        let has_imm = slots.iter().any(|s| matches!(s, Some(ArgVal::Imm(_))));
                        if has_str && has_imm {
                            calls_by_callee
                                .entry(callee)
                                .or_default()
                                .push(CallCandidate {
                                    site_rva: insn.ip() as u32,
                                    slots,
                                });
                        }
                    }
                }
                state.clear_volatile_and_stack();
            }
            _ => {
                state.clear_all();
            }
        }
    });

    let mut clusters = Vec::new();
    for (registrar_rva, sites) in calls_by_callee {
        if sites.len() < MIN_CLUSTER_ENTRIES {
            continue;
        }
        if let Some(cluster) = classify_call_cluster(registrar_rva, &sites) {
            clusters.push(cluster);
        }
    }
    clusters
}

fn classify_call_cluster(
    registrar_rva: u32,
    sites: &[CallCandidate<'_>],
) -> Option<ReflectedCluster> {
    let mut str_counts = [0usize; 6];
    let mut imm_counts = [0usize; 6];

    for site in sites {
        for slot in 0..6 {
            match site.slots[slot] {
                Some(ArgVal::IdentStr(_)) => str_counts[slot] += 1,
                Some(ArgVal::Imm(_)) => imm_counts[slot] += 1,
                None => {}
            }
        }
    }

    let mut str_slots: Vec<usize> = (0..6)
        .filter(|&s| str_counts[s] >= MIN_CLUSTER_ENTRIES)
        .collect();
    if str_slots.is_empty() {
        return None;
    }
    str_slots.sort_by(|&a, &b| str_counts[b].cmp(&str_counts[a]).then(a.cmp(&b)));

    let (owner_slot, field_slot) = if str_slots.len() >= 2 {
        let s0 = str_slots[0];
        let s1 = str_slots[1];
        let (a, b) = if s0 < s1 { (s0, s1) } else { (s1, s0) };
        let distinct_a: HashSet<&str> = sites
            .iter()
            .filter_map(|c| match c.slots[a] {
                Some(ArgVal::IdentStr(s)) => Some(s),
                _ => None,
            })
            .collect();
        let distinct_b: HashSet<&str> = sites
            .iter()
            .filter_map(|c| match c.slots[b] {
                Some(ArgVal::IdentStr(s)) => Some(s),
                _ => None,
            })
            .collect();
        if distinct_a.len() <= distinct_b.len() {
            (Some(a), b)
        } else {
            (Some(b), a)
        }
    } else {
        (None, str_slots[0])
    };

    let imm_slots: Vec<usize> = (0..6)
        .filter(|&s| {
            s != field_slot && Some(s) != owner_slot && imm_counts[s] >= MIN_CLUSTER_ENTRIES
        })
        .collect();
    if imm_slots.is_empty() {
        return None;
    }

    // Score each candidate integer slot to distinguish `offset` from `size`.
    let mut slot_stats = Vec::new();
    for &s in &imm_slots {
        let mut distinct = HashSet::new();
        let mut max_val = 0u32;
        let mut all_small_size = true;
        let mut count = 0usize;
        for site in sites {
            if let (Some(ArgVal::IdentStr(_)), Some(ArgVal::Imm(v))) =
                (site.slots[field_slot], site.slots[s])
            {
                distinct.insert(v);
                max_val = max_val.max(v);
                if !(1..=MAX_SMALL_FIELD_SIZE).contains(&v) {
                    all_small_size = false;
                }
                count += 1;
            }
        }
        if count >= MIN_CLUSTER_ENTRIES {
            slot_stats.push((s, distinct.len(), max_val, all_small_size, count));
        }
    }

    // `offset_slot` requires at least 2 distinct offsets.
    slot_stats.sort_by(|a, b| {
        let a_valid = a.1 >= 2;
        let b_valid = b.1 >= 2;
        b_valid
            .cmp(&a_valid)
            // Non-size-like (0 included or > 64) preferred over small 1..=64 values.
            .then((!b.3).cmp(&(!a.3)))
            // More distinct values preferred.
            .then(b.1.cmp(&a.1))
            .then(b.2.cmp(&a.2))
            .then(a.0.cmp(&b.0))
    });

    let &(offset_slot, offset_distinct, _, _, _) = slot_stats.first()?;
    if offset_distinct < 2 {
        return None;
    }

    let size_slot = slot_stats
        .iter()
        .skip(1)
        .find(|&&(_, _, _, all_small, _)| all_small)
        .map(|&(s, _, _, _, _)| s);

    let mut seen_keys = BTreeSet::new();
    let mut distinct_offsets = HashSet::new();
    let mut distinct_names = HashSet::new();
    let mut entries = Vec::new();

    for site in sites {
        let Some(ArgVal::IdentStr(field_name)) = site.slots[field_slot] else {
            continue;
        };
        let Some(ArgVal::Imm(offset)) = site.slots[offset_slot] else {
            continue;
        };
        let class_name = owner_slot.and_then(|os| match site.slots[os] {
            Some(ArgVal::IdentStr(cls)) => Some(cls.to_owned()),
            _ => None,
        });
        let size = size_slot.and_then(|ss| match site.slots[ss] {
            Some(ArgVal::Imm(sz)) if (1..=MAX_SMALL_FIELD_SIZE).contains(&sz) => Some(sz),
            _ => None,
        });

        let dedup_key = (class_name.clone(), field_name.to_owned(), offset);
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        distinct_offsets.insert(offset);
        distinct_names.insert(field_name);
        entries.push(ScannedField {
            class_name,
            field_name: field_name.to_owned(),
            offset,
            size,
            type_tag: None,
            site_rva: site.site_rva,
        });
        if entries.len() >= MAX_FIELDS_PER_CLUSTER {
            break;
        }
    }

    if entries.len() < MIN_CLUSTER_ENTRIES || distinct_offsets.len() < 2 || distinct_names.len() < 2
    {
        return None;
    }

    entries.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then(a.offset.cmp(&b.offset))
            .then(a.field_name.cmp(&b.field_name))
    });

    Some(ReflectedCluster {
        registrar_rva,
        kind: "call_site".to_owned(),
        entries,
    })
}

// ---------------------------------------------------------------------------
// Shape B: Static descriptor tables in non-executable data sections
// ---------------------------------------------------------------------------

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Some(u64::from_le_bytes(arr))
}

struct TableCandidate {
    table_start: usize,
    table_end: usize,
    score: u64,
    entries: Vec<ScannedField>,
}

fn scan_static_table_clusters<'a>(
    image: &PeImage<'_>,
    ident_map: &HashMap<u32, &'a str>,
) -> Vec<ReflectedCluster> {
    let base = image.image_base();
    let mut out = Vec::new();

    for (section, bytes) in image.data_sections() {
        let n_qwords = bytes.len() / 8;
        if n_qwords < MIN_CLUSTER_ENTRIES * 2 {
            continue;
        }

        // Single O(section_bytes) pass to index identifier pointers and in-image VAs.
        let mut ident_ptr_at_q = vec![None::<&'a str>; n_qwords];
        let mut is_va_at_q = vec![false; n_qwords];
        let mut ident_q_positions = Vec::new();

        for q in 0..n_qwords {
            let ptr = read_u64_le(bytes, q * 8).unwrap_or(0);
            if let Some(rel) = ptr.checked_sub(base) {
                if let Ok(rva) = u32::try_from(rel) {
                    if image.section_for(u64::from(rva)).is_some() {
                        is_va_at_q[q] = true;
                        if let Some(&text) = ident_map.get(&rva) {
                            ident_ptr_at_q[q] = Some(text);
                            ident_q_positions.push(q);
                        }
                    }
                }
            }
        }

        if ident_q_positions.len() < MIN_CLUSTER_ENTRIES {
            continue;
        }

        let mut covered_q = vec![false; n_qwords];

        for stride_bytes in TABLE_STRIDES {
            let stride_q = stride_bytes / 8;
            for &q0 in &ident_q_positions {
                if covered_q[q0] {
                    continue;
                }
                // Only enter at maximal run starts for this stride so each qword is visited once.
                if q0 >= stride_q
                    && ident_ptr_at_q[q0 - stride_q].is_some()
                    && !covered_q[q0 - stride_q]
                {
                    continue;
                }
                if q0 + 3 * stride_q >= n_qwords {
                    continue;
                }
                if ident_ptr_at_q[q0 + stride_q].is_none()
                    || ident_ptr_at_q[q0 + 2 * stride_q].is_none()
                    || ident_ptr_at_q[q0 + 3 * stride_q].is_none()
                {
                    continue;
                }

                let mut run_len = 4usize;
                while q0 + run_len * stride_q < n_qwords
                    && ident_ptr_at_q[q0 + run_len * stride_q].is_some()
                    && !covered_q[q0 + run_len * stride_q]
                    && run_len < MAX_FIELDS_PER_CLUSTER
                {
                    run_len += 1;
                }

                if let Some(best) = find_best_table_in_run(
                    section.virtual_address,
                    bytes,
                    &ident_ptr_at_q,
                    &is_va_at_q,
                    &covered_q,
                    q0,
                    run_len,
                    stride_bytes,
                ) {
                    let start_q = best.table_start / 8;
                    let end_q = best.table_end.div_ceil(8).min(n_qwords);
                    covered_q[start_q..end_q].fill(true);

                    let registrar_rva = section.virtual_address + best.table_start as u32;
                    out.push(ReflectedCluster {
                        registrar_rva,
                        kind: "table".to_owned(),
                        entries: best.entries,
                    });
                }
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn find_best_table_in_run(
    sec_rva: u32,
    bytes: &[u8],
    ident_ptr_at_q: &[Option<&str>],
    is_va_at_q: &[bool],
    covered_q: &[bool],
    q0: usize,
    run_len: usize,
    stride_bytes: usize,
) -> Option<TableCandidate> {
    let p0 = q0 * 8;
    let stride_q = stride_bytes / 8;
    let mut best: Option<TableCandidate> = None;

    for name_off in (0..stride_bytes).step_by(8) {
        let Some(base_table_start) = p0.checked_sub(name_off) else {
            continue;
        };

        // Check every non-name 4-byte column inside the stride as a candidate field offset column.
        for off_col in (0..stride_bytes).step_by(4) {
            if off_col == name_off || off_col == name_off + 4 {
                continue;
            }

            // Scan linearly for contiguous sub-runs where `off_col` is a bounded non-VA u32.
            let mut idx = 0usize;
            while idx < run_len {
                let mut sub_end = idx;
                while sub_end < run_len {
                    let entry_byte = base_table_start + sub_end * stride_bytes;
                    if entry_byte + stride_bytes > bytes.len() {
                        break;
                    }
                    let start_q = entry_byte / 8;
                    let end_q = start_q + stride_q;
                    if end_q > covered_q.len() || covered_q[start_q..end_q].contains(&true) {
                        break;
                    }
                    let off_byte = entry_byte + off_col;
                    let q_idx = off_byte / 8;
                    if is_va_at_q[q_idx] {
                        break;
                    }
                    let Some(val) = read_u32_le(bytes, off_byte) else {
                        break;
                    };
                    if val > MAX_FIELD_OFFSET {
                        break;
                    }
                    sub_end += 1;
                }

                let sub_len = sub_end - idx;
                if sub_len >= MIN_CLUSTER_ENTRIES {
                    if let Some(cand) = evaluate_table_subrun(
                        sec_rva,
                        bytes,
                        ident_ptr_at_q,
                        is_va_at_q,
                        base_table_start,
                        idx,
                        sub_len,
                        stride_bytes,
                        name_off,
                        off_col,
                    ) {
                        let replace = best.as_ref().is_none_or(|prev| cand.score > prev.score);
                        if replace {
                            best = Some(cand);
                        }
                    }
                }
                idx = if sub_end == idx { idx + 1 } else { sub_end + 1 };
            }
        }
    }

    best
}

#[allow(clippy::too_many_arguments)]
fn evaluate_table_subrun(
    sec_rva: u32,
    bytes: &[u8],
    ident_ptr_at_q: &[Option<&str>],
    is_va_at_q: &[bool],
    base_table_start: usize,
    start_idx: usize,
    sub_len: usize,
    stride_bytes: usize,
    name_off: usize,
    off_col: usize,
) -> Option<TableCandidate> {
    let mut raw_offsets = Vec::with_capacity(sub_len);
    let mut raw_names = Vec::with_capacity(sub_len);

    for k in start_idx..start_idx + sub_len {
        let entry_byte = base_table_start + k * stride_bytes;
        let name = ident_ptr_at_q[(entry_byte + name_off) / 8]?;
        let offset = read_u32_le(bytes, entry_byte + off_col)?;
        raw_names.push(name);
        raw_offsets.push(offset);
    }

    let mut offset_counts: HashMap<u32, usize> = HashMap::new();
    for &off in &raw_offsets {
        *offset_counts.entry(off).or_default() += 1;
    }
    let distinct_names: HashSet<&str> = raw_names.iter().copied().collect();
    if offset_counts.len() < 2 || distinct_names.len() < 2 {
        return None;
    }
    // Reject constant/enum columns with a single boundary outlier (e.g. `[0, 7, 7, 7]` from
    // pre-table zero padding or `[4, 4, 4, 8]` size columns): when only 2 distinct values
    // exist, require each value to appear at least twice.
    if offset_counts.len() == 2 && offset_counts.values().any(|&cnt| cnt < 2) {
        return None;
    }

    let non_decreasing = raw_offsets.windows(2).all(|w| w[0] <= w[1]);
    // Plausible struct offsets if non-decreasing OR at least half the entries have distinct offsets
    // (avoiding low-cardinality flag/enum columns).
    if !non_decreasing && offset_counts.len() * 2 < sub_len {
        return None;
    }

    // Look for an optional second identifier string column (owner class name).
    let mut owner_col = None;
    for col in (0..stride_bytes).step_by(8) {
        if col == name_off {
            continue;
        }
        let mut all_ident = true;
        let mut owner_names = HashSet::new();
        for k in start_idx..start_idx + sub_len {
            let entry_byte = base_table_start + k * stride_bytes;
            if let Some(s) = ident_ptr_at_q[(entry_byte + col) / 8] {
                owner_names.insert(s);
            } else {
                all_ident = false;
                break;
            }
        }
        if all_ident {
            owner_col = Some((col, owner_names.len()));
            break;
        }
    }

    let (actual_owner_col, actual_field_col) = match owner_col {
        Some((other_col, other_distinct)) => {
            if other_distinct <= distinct_names.len() {
                (Some(other_col), name_off)
            } else {
                (Some(name_off), other_col)
            }
        }
        None => (None, name_off),
    };

    // Look for an optional small size column (1..=64, non-VA). Upper zero halves of u64 offsets
    // naturally fail `1..=64`, so `{ offset: u32, size: u32 }` pairs at `(col, col+4)` still match.
    let mut size_col = None;
    for col in (0..stride_bytes).step_by(4) {
        if col == actual_field_col
            || col == actual_field_col + 4
            || actual_owner_col.is_some_and(|oc| col == oc || col == oc + 4)
            || col == off_col
        {
            continue;
        }
        let mut all_small = true;
        for k in start_idx..start_idx + sub_len {
            let entry_byte = base_table_start + k * stride_bytes;
            if is_va_at_q[(entry_byte + col) / 8] {
                all_small = false;
                break;
            }
            let Some(v) = read_u32_le(bytes, entry_byte + col) else {
                all_small = false;
                break;
            };
            if !(1..=MAX_SMALL_FIELD_SIZE).contains(&v) {
                all_small = false;
                break;
            }
        }
        if all_small {
            size_col = Some(col);
            break;
        }
    }

    let mut entries = Vec::with_capacity(sub_len);
    let mut seen_keys = BTreeSet::new();
    for k in start_idx..start_idx + sub_len {
        let entry_byte = base_table_start + k * stride_bytes;
        let field_name = ident_ptr_at_q[(entry_byte + actual_field_col) / 8]?;
        let class_name = actual_owner_col
            .and_then(|oc| ident_ptr_at_q[(entry_byte + oc) / 8])
            .map(str::to_owned);
        let offset = read_u32_le(bytes, entry_byte + off_col)?;
        let size = size_col.and_then(|sc| read_u32_le(bytes, entry_byte + sc));
        let key = (class_name.clone(), field_name.to_owned(), offset);
        if !seen_keys.insert(key) {
            continue;
        }
        entries.push(ScannedField {
            class_name,
            field_name: field_name.to_owned(),
            offset,
            size,
            type_tag: None,
            site_rva: sec_rva + entry_byte as u32,
        });
    }

    if entries.len() < MIN_CLUSTER_ENTRIES {
        return None;
    }

    let strictly_increasing = raw_offsets.windows(2).all(|w| w[0] < w[1]);
    let sequential_0_n = raw_offsets.iter().enumerate().all(|(i, &v)| v == i as u32);
    let aligned4 = raw_offsets.iter().filter(|&&v| v % 4 == 0).count() as u64;
    let first_col_is_ptr = actual_field_col == 0 || actual_owner_col == Some(0);

    let mut score = (entries.len() as u64) * 100;
    if non_decreasing {
        score += 1000;
    }
    if strictly_increasing {
        score += 100;
    }
    if !sequential_0_n {
        score += 150;
    }
    if size_col.is_some() {
        score += 200;
    }
    if actual_owner_col.is_some() {
        score += 150;
    }
    if first_col_is_ptr {
        score += 100;
    }
    score += (offset_counts.len() as u64) * 25 + aligned4 * 5;
    if name_off == 0 {
        score += 10;
    }

    let table_start = base_table_start + start_idx * stride_bytes;
    let table_end = base_table_start + (start_idx + sub_len) * stride_bytes;
    Some(TableCandidate {
        table_start,
        table_end,
        score,
        entries,
    })
}
