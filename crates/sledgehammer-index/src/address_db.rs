//! Universal clean-room address database (`sledgehammer.address-db/1`) and O(1) runtime
//! table export (`sledgehammer.runtime-table/1`).
//!
//! Indexes every primary function (stitching `UNW_FLAG_CHAININFO` cold chunks via
//! [`FunctionIndex`]), every function with no unwind data that a call, a vtable slot or
//! a registry entry points at (see [`crate::leaf`]), and MSVC RTTI vtable in a PE32+ executable using strictly
//! `O(N)` / `O(N log N)` passes and clean-room structural hashes: no plaintext game
//! strings are stored inside [`AddressDb`]. Each function's masked `prologue` invariant
//! does keep 8 to 16 of the executable's own code bytes, so a database or a runtime table
//! exported from it carries that much code per function.

use std::collections::{BTreeSet, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sledgehammer_scan::anchor::{is_valid_sha256, HookPreference, TargetKind};
use sledgehammer_scan::pattern::BytePattern;
use sledgehammer_scan::pe::{PeImage, RuntimeFunction};
use sledgehammer_scan::runtime_table::{RuntimeEntry, RuntimeTable, RUNTIME_TABLE_SCHEMA};
use sledgehammer_scan::rva::Rva;

use crate::callgraph::CallGraph;
use crate::catalog::{self, Catalog, EntryName};
use crate::cfg::{FunctionIndex, MAX_FUNCTION_BYTES};
use crate::leaf::{self, LeafScan};
use crate::locator_synth;
use crate::object_graph::{ClassHierarchy, ClassInfo};

/// Schema identifier for serialized universal address databases.
pub const ADDRESS_DB_SCHEMA: &str = "sledgehammer.address-db/1";

/// Maximum number of deduplicated string hashes stored per function fingerprint.
const MAX_STRING_HASHES: usize = 16;

const MIN_PROLOGUE_BYTES: usize = 8;
const MAX_PROLOGUE_BYTES: usize = 16;
const MIN_PROLOGUE_CONCRETE: usize = 4;

/// A leaf shorter than this is never offered an inline prologue hook: a 14-byte
/// absolute jump plus the instruction it splits would overrun it.
const MIN_LEAF_INLINE_HOOK_BYTES: u32 = 16;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0000_0100_0000_01B3;

/// Clean-room structural fingerprint for one primary function across all stitched `.pdata`
/// chunks. Contains no plaintext strings; `prologue` keeps up to 16 masked code bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionFingerprint {
    /// FNV-1a 64-bit hash of ordered `iced_x86` mnemonics across all stitched chunks,
    /// ignoring RIP-relative and branch target operands (`0` if zero non-padding instructions).
    pub mnemonic_hash: u64,
    /// FNV-1a 64-bit hash of every instruction with its operands (registers, memory base /
    /// index / scale / non-RIP displacement, non-address immediates). RIP-relative
    /// displacements, branch targets and in-image absolute addresses are replaced by a tag,
    /// so the hash survives relinking but not a change of logic (`0` if not computed).
    #[serde(default)]
    pub body_hash: u64,
    /// FNV-1a 64-bit hash of `(chunk_count, insn_count, call_count, branch_count, ret_count, stack_imm_bucket)`.
    pub cfg_hash: u64,
    /// FNV-1a 64-bit hash of sorted deduplicated non-address 32/64-bit immediate constants (`0` if none).
    pub const_hash: u64,
    /// Sorted, deduplicated 64-bit truncated SHA-256 hashes of referenced strings (capped at 16).
    #[serde(default)]
    pub string_hashes: Vec<u64>,
    /// Sorted, deduplicated 64-bit truncated SHA-256 hashes of
    /// `"{owner}#{introducer}#{index}/{length}"` for primary vtable owners: the slot's
    /// position inside the section of the vtable its introducing class adds, so a
    /// virtual added elsewhere in the hierarchy does not shift it.
    #[serde(default)]
    pub rtti_slot_hashes: Vec<u64>,
    /// Sorted, deduplicated 64-bit truncated SHA-256 hashes of registry entry names.
    #[serde(default)]
    pub registry_hashes: Vec<u64>,
    /// Number of direct callee edges in [`CallGraph`].
    pub callee_degree: u32,
    /// Number of direct caller edges in [`CallGraph`].
    pub caller_degree: u32,
    /// Number of non-written writable globals referenced in [`CallGraph`].
    pub global_reads: u32,
    /// Number of writable globals written in [`CallGraph`].
    pub global_writes: u32,
}

/// One indexed primary function entry in an [`AddressDb`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionRecord {
    /// Stable monotonic numeric ID (`>= 1`) preserved across migrations.
    pub id: u64,
    /// Function start RVA on `AddressDb::build`, or `0` when quarantined.
    pub rva: u32,
    /// `true` when this ID failed migration or could not be matched uniquely.
    pub quarantined: bool,
    /// Total byte length across stitched primary + `UNW_FLAG_CHAININFO` cold chunks.
    pub size: u32,
    /// Number of `.pdata` chunks belonging to this primary function.
    pub chunk_count: u16,
    /// `true` when flagged as `/OPT:ICF`-shared by [`locator_synth::detect_icf_shared_rvas`].
    pub icf_shared: bool,
    /// Optional 8..=16-byte masked prologue invariant pattern (`None` if too short or masked out).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prologue: Option<String>,
    /// `true` for a function with no unwind data, recovered from a call, a vtable slot
    /// or a registry entry that points at it ([`crate::leaf`]). Its `size` is the extent
    /// of its decoded control flow, not a recorded range.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leaf: bool,
    /// Clean-room structural and semantic-hash fingerprint.
    pub fingerprint: FunctionFingerprint,
}

/// One indexed MSVC RTTI vtable entry in an [`AddressDb`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VtableRecord {
    /// Stable monotonic numeric ID (`>= 1`) preserved across migrations.
    pub id: u64,
    /// Vtable slot-0 RVA on `AddressDb::build`, or `0` when quarantined.
    pub rva: u32,
    /// `true` when this vtable ID failed migration or collided across builds.
    pub quarantined: bool,
    /// 64-bit truncated SHA-256 hash of the decorated MSVC RTTI class name.
    pub class_hash: u64,
    /// Subobject offset of this vtable (`0` for primary vtable).
    pub offset: u32,
    /// Number of valid code-pointer slots in this vtable.
    pub slot_count: u32,
}

/// Pure aggregate counts for an [`AddressDb`], safe to share without exposing build details.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressDbCounts {
    /// Total function records (active + quarantined).
    pub total_functions: usize,
    /// Active functions split across multiple `.pdata` chunks (`chunk_count > 1`).
    pub split_functions: usize,
    /// Active functions flagged as `/OPT:ICF`-shared.
    pub icf_shared_functions: usize,
    /// Active functions carrying at least one primary RTTI vtable slot hash.
    pub rtti_vtable_methods: usize,
    /// Active functions carrying at least one registry entry hash.
    pub registry_named_functions: usize,
    /// Active functions carrying at least one referenced string hash.
    pub string_backed_functions: usize,
    /// Total vtable records (active + quarantined).
    pub vtables: usize,
    /// Function records currently quarantined (`rva == 0`).
    pub quarantined_functions: usize,
    /// Active functions with no unwind data ([`FunctionRecord::leaf`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub leaf_functions: usize,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Clean-room universal address database for one PE32+ build (`sledgehammer.address-db/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressDb {
    /// Schema identifier ([`ADDRESS_DB_SCHEMA`]).
    pub schema: String,
    /// Monotonic database revision (starts at `1`, increments on migration).
    pub revision: u32,
    /// Lowercase 64-hex SHA-256 of the target PE image.
    pub build: String,
    /// Canonical `preferred_image_base()` of the PE image.
    pub image_base: u64,
    /// Next monotonic ID available for brand-new functions or vtables (starts at `1`).
    pub next_id: u64,
    /// Indexed function records sorted ascending by `id`.
    pub functions: Vec<FunctionRecord>,
    /// Indexed vtable records sorted ascending by `id`.
    pub vtables: Vec<VtableRecord>,
    /// Shareable aggregate counts.
    pub counts: AddressDbCounts,
}

/// Internal cross-crate harvested address DB, call graph, RTTI classes, and static vtables.
#[doc(hidden)]
pub struct HarvestedImage {
    /// Harvested address database.
    pub db: AddressDb,
    /// Harvested call graph.
    pub call_graph: CallGraph,
    /// Enumerated RTTI classes (used for two-build RTTI trust assessment, `S-01`).
    pub rtti_classes: Vec<sledgehammer_scan::rtti::RttiClass>,
    /// Statically discovered vtables and auto-detected ICF methods (`S-02`).
    pub static_vtables: crate::static_vtables::StaticVtableScan,
}

#[inline]
pub(crate) fn sha256_u64(bytes: &[u8]) -> u64 {
    let digest = Sha256::digest(bytes);
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

#[inline]
fn sha256_u64_tagged(tag: &[u8], payload: &[u8]) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(payload);
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

#[inline]
fn fnv1a_mix_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
}

#[inline]
fn fnv1a_mix_u16(hash: u64, v: u16) -> u64 {
    fnv1a_mix_bytes(hash, &v.to_le_bytes())
}

#[inline]
fn fnv1a_mix_u32(hash: u64, v: u32) -> u64 {
    fnv1a_mix_bytes(hash, &v.to_le_bytes())
}

#[inline]
fn fnv1a_mix_u64(hash: u64, v: u64) -> u64 {
    fnv1a_mix_bytes(hash, &v.to_le_bytes())
}

/// Computes shareable [`AddressDbCounts`] from the current function and vtable slices.
#[doc(hidden)]
#[must_use]
pub fn compute_counts(functions: &[FunctionRecord], vtables: &[VtableRecord]) -> AddressDbCounts {
    let mut counts = AddressDbCounts {
        total_functions: functions.len(),
        vtables: vtables.len(),
        ..AddressDbCounts::default()
    };
    for f in functions {
        if f.quarantined {
            counts.quarantined_functions += 1;
        } else {
            if f.chunk_count > 1 {
                counts.split_functions += 1;
            }
            if f.icf_shared {
                counts.icf_shared_functions += 1;
            }
            if f.leaf {
                counts.leaf_functions += 1;
            }
            if !f.fingerprint.rtti_slot_hashes.is_empty() {
                counts.rtti_vtable_methods += 1;
            }
            if !f.fingerprint.registry_hashes.is_empty() {
                counts.registry_named_functions += 1;
            }
            if !f.fingerprint.string_hashes.is_empty() {
                counts.string_backed_functions += 1;
            }
        }
    }
    counts
}

/// Collects all primary `.pdata` function RVAs in sorted ascending order using `func_index`.
fn collect_primary_rvas(image: &PeImage<'_>, func_index: &FunctionIndex) -> Vec<u32> {
    let count = image.runtime_function_count();
    let mut rvas = Vec::with_capacity(count);
    for index in 0..count {
        let Some(rf) = image.runtime_function(index) else {
            continue;
        };
        if rf.begin >= rf.end {
            continue;
        }
        let in_exec = image
            .section_for(u64::from(rf.begin))
            .is_some_and(|sec| sec.is_executable() && sec.contains(u64::from(rf.end - 1)));
        if !in_exec || image.is_chained_fragment(rf) {
            continue;
        }
        if func_index
            .ranges(Rva(rf.begin))
            .iter()
            .any(|r| r.begin == rf.begin)
            && image.primary_function_start(rf) == Some(Rva(rf.begin))
        {
            rvas.push(rf.begin);
        }
    }
    rvas.sort_unstable();
    rvas.dedup();
    rvas
}

/// Resolves primary RTTI slot hashes (`"{decorated_class}#{slot}"`) in strictly
/// `O(C * avg_slots)` time without quadratic ancestor loops on ICF-shared stubs.
fn collect_rtti_slot_hashes(catalog: &Catalog, icf_rvas: &BTreeSet<u32>) -> HashMap<u32, Vec<u64>> {
    let hierarchy = ClassHierarchy::from_rtti_classes(&catalog.classes);
    let mut ancestors_by_class: HashMap<&str, HashSet<&str>> =
        HashMap::with_capacity(hierarchy.classes.len());
    for (name, info) in &hierarchy.classes {
        let mut anc = HashSet::with_capacity(info.bases.len());
        for base in &info.bases {
            anc.insert(base.as_str());
        }
        // Transitive closure bounded by MSVC RTTI MAX_BASES (64) if bases are non-transitive.
        let mut stack: Vec<&str> = info.bases.iter().map(String::as_str).collect();
        while let Some(cur) = stack.pop() {
            if let Some(base_info) = hierarchy.classes.get(cur) {
                for next in &base_info.bases {
                    if anc.insert(next.as_str()) {
                        stack.push(next.as_str());
                    }
                }
            }
        }
        ancestors_by_class.insert(name.as_str(), anc);
    }

    let mut by_method: HashMap<u32, Vec<&str>> = HashMap::new();
    for (name, info) in &hierarchy.classes {
        let mut seen_methods = HashSet::new();
        for &method_rva in info.method_rvas.values() {
            if method_rva != 0 && seen_methods.insert(method_rva) {
                by_method.entry(method_rva).or_default().push(name.as_str());
            }
        }
    }

    let mut result: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut sections_by_owner: HashMap<&str, Option<Vec<Section<'_>>>> = HashMap::new();
    for (method_rva, owners) in by_method {
        if icf_rvas.contains(&method_rva) || owners.is_empty() {
            continue;
        }
        let owner = if owners.len() == 1 {
            owners[0]
        } else {
            // A unique most-base owner must have strictly fewer ancestors than every derived owner.
            let mut min_anc = usize::MAX;
            let mut candidate = None;
            let mut tie = false;
            for &cls_name in &owners {
                let len = ancestors_by_class.get(cls_name).map_or(0, HashSet::len);
                if len < min_anc {
                    min_anc = len;
                    candidate = Some(cls_name);
                    tie = false;
                } else if len == min_anc {
                    tie = true;
                }
            }
            let Some(root) = candidate.filter(|_| !tie) else {
                continue;
            };
            let all_derive = owners.iter().all(|&other| {
                other == root
                    || ancestors_by_class
                        .get(other)
                        .is_some_and(|anc| anc.contains(root))
            });
            if !all_derive {
                continue;
            }
            root
        };

        let Some(info) = hierarchy.classes.get(owner) else {
            continue;
        };
        let mut matching_slots = info
            .method_rvas
            .iter()
            .filter_map(|(&slot, &rva)| (rva == method_rva).then_some(slot));
        let Some(only_slot) = matching_slots.next() else {
            continue;
        };
        if matching_slots.next().is_some() {
            continue;
        }
        let sections = sections_by_owner
            .entry(owner)
            .or_insert_with(|| vtable_sections(&hierarchy, owner));
        let Some(key) = sections.as_deref().and_then(|s| slot_key(s, only_slot)) else {
            continue;
        };
        let preimage = format!("{}#{key}", info.decorated);
        result
            .entry(method_rva)
            .or_default()
            .push(sha256_u64(preimage.as_bytes()));
    }

    for hashes in result.values_mut() {
        hashes.sort_unstable();
        hashes.dedup();
    }
    result
}

/// Primary vtable length of a class: one past its highest known slot.
fn primary_slot_count(info: &ClassInfo) -> Option<u32> {
    info.method_rvas
        .keys()
        .next_back()
        .map(|&s| s.saturating_add(1))
}

/// One section of a primary vtable: the introducing class's decorated name and the
/// slot range `[start, end)` it adds.
type Section<'h> = (&'h str, u32, u32);

/// The sections of `owner`'s primary vtable, root first: for each class in its chain
/// of primary bases that has a vtable in the image, that class's decorated name and
/// the slot range `[start, end)` it adds.
///
/// A primary vtable is its primary base's vtable followed by the slots the class
/// introduces. A virtual added to a base shifts every later slot of every class
/// below it, so a bare slot index pairs the wrong methods across such a change.
/// Keyed by section, a slot keeps its key unless its own section grew or shrank.
///
/// `None` when the chain cannot be trusted: a base longer than a class below it, or
/// a base whose methods sit in other slots of the class below (it is then not the
/// primary base, and its length says nothing about where the slots start).
fn vtable_sections<'h>(
    hierarchy: &'h ClassHierarchy,
    owner: &str,
) -> Option<Vec<(&'h str, u32, u32)>> {
    // Owner first, then its primary bases, nearest first.
    let mut chain: Vec<(&ClassInfo, u32)> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut cur = Some(owner);
    while let Some(name) = cur {
        if !seen.insert(name) || chain.len() > 64 {
            return None;
        }
        let Some(info) = hierarchy.classes.get(name) else {
            break;
        };
        // A base whose vtable is not in the image (stripped, or never emitted) is
        // folded into the section of the nearest class below it that has one.
        if let Some(n) = primary_slot_count(info) {
            if let Some(&(below, below_n)) = chain.last() {
                if n > below_n || !is_vtable_prefix(info, below) {
                    return None;
                }
            }
            chain.push((info, n));
        }
        cur = info.bases.first().map(String::as_str);
    }
    let mut sections = Vec::with_capacity(chain.len());
    let mut start = 0u32;
    for &(info, end) in chain.iter().rev() {
        if end > start {
            sections.push((info.decorated.as_str(), start, end));
            start = end;
        }
    }
    (!sections.is_empty()).then_some(sections)
}

/// `true` when `base`'s primary vtable reads as the first slots of `derived`'s: at
/// least one method in the same slot, and no method that sits in one slot of each
/// (a shared trivial body can fill several) sits in different slots.
fn is_vtable_prefix(base: &ClassInfo, derived: &ClassInfo) -> bool {
    fn single_slots(info: &ClassInfo) -> HashMap<u32, Option<u32>> {
        let mut by_rva: HashMap<u32, Option<u32>> = HashMap::new();
        for (&slot, &rva) in &info.method_rvas {
            by_rva
                .entry(rva)
                .and_modify(|s| *s = None)
                .or_insert(Some(slot));
        }
        by_rva
    }
    let in_base = single_slots(base);
    let in_derived = single_slots(derived);
    let mut agree = 0usize;
    for (&slot, &rva) in &base.method_rvas {
        if derived.method_rvas.get(&slot) == Some(&rva) {
            agree += 1;
        } else if let (Some(Some(_)), Some(Some(_))) = (in_base.get(&rva), in_derived.get(&rva)) {
            return false;
        }
    }
    agree > 0
}

/// `"{introducer}#{index}/{length}"` for `slot` in `sections` (see [`vtable_sections`]).
fn slot_key(sections: &[Section<'_>], slot: u32) -> Option<String> {
    sections
        .iter()
        .find(|&&(_, start, end)| slot >= start && slot < end)
        .map(|&(decorated, start, end)| format!("{decorated}#{}/{}", slot - start, end - start))
}

fn collect_string_hashes(catalog: &Catalog, leaves: &LeafScan) -> HashMap<u32, Vec<u64>> {
    let mut by_fn: HashMap<u32, Vec<u64>> = HashMap::new();
    for cs in &catalog.strings {
        let h = sha256_u64(cs.text.as_bytes());
        for u in &cs.uses {
            // The catalog knows owners only from unwind data; a use inside a recovered
            // leaf belongs to that leaf.
            let owner = u
                .function
                .map(|f| f.0)
                .or_else(|| leaves.containing(u.insn.0).map(|l| l.start));
            if let Some(func) = owner {
                by_fn.entry(func).or_default().push(h);
            }
        }
    }
    for hashes in by_fn.values_mut() {
        hashes.sort_unstable();
        hashes.dedup();
        hashes.truncate(MAX_STRING_HASHES);
    }
    by_fn
}

fn collect_registry_hashes(catalog: &Catalog) -> HashMap<u32, Vec<u64>> {
    let mut by_fn: HashMap<u32, Vec<u64>> = HashMap::new();
    for reg in &catalog.registries {
        for entry in &reg.entries {
            if entry.target.0 == 0 {
                continue;
            }
            let h = match &entry.name {
                EntryName::Text(s) => sha256_u64_tagged(b"reg_text:", s.as_bytes()),
                EntryName::Hash(v) => sha256_u64_tagged(b"reg_hash:", &v.to_le_bytes()),
            };
            by_fn.entry(entry.target.0).or_default().push(h);
        }
    }
    for hashes in by_fn.values_mut() {
        hashes.sort_unstable();
        hashes.dedup();
    }
    by_fn
}

fn is_in_image_address(val: u64, image: &PeImage<'_>) -> bool {
    let size = u64::from(image.size_of_image());
    if size == 0 {
        return false;
    }
    let b1 = image.image_base();
    let b2 = image.preferred_image_base();
    (val >= b1 && val < b1.saturating_add(size)) || (val >= b2 && val < b2.saturating_add(size))
}

fn mask_prologue_insn(
    decoder: &Decoder<'_>,
    insn: &Instruction,
    insn_bytes: &[u8],
    tokens: &mut Vec<Option<u8>>,
) {
    let insn_len = insn_bytes.len();
    let mut mask = [true; 15];
    let offsets = decoder.get_constant_offsets(insn);

    if insn.is_ip_rel_memory_operand() && offsets.has_displacement() {
        let start = offsets.displacement_offset();
        let end = start
            .saturating_add(offsets.displacement_size())
            .min(insn_len);
        if let Some(span) = mask.get_mut(start..end) {
            span.fill(false);
        }
    }

    if matches!(
        insn.op0_kind(),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
    ) {
        let mut masked = false;
        if offsets.has_displacement() {
            let start = offsets.displacement_offset();
            let end = start
                .saturating_add(offsets.displacement_size())
                .min(insn_len);
            if let Some(span) = mask.get_mut(start..end) {
                span.fill(false);
                masked = true;
            }
        }
        if offsets.has_immediate() {
            let start = offsets.immediate_offset();
            let end = start.saturating_add(offsets.immediate_size()).min(insn_len);
            if let Some(span) = mask.get_mut(start..end) {
                span.fill(false);
                masked = true;
            }
        }
        if !masked && insn_len > 1 {
            let op_len = if insn_bytes[0] == 0x0F && insn_len > 2 {
                2
            } else {
                1
            };
            if let Some(span) = mask.get_mut(op_len..insn_len) {
                span.fill(false);
            }
        }
    }

    if offsets.has_immediate() && offsets.immediate_size() == 8 {
        let start = offsets.immediate_offset();
        let end = start.saturating_add(8).min(insn_len);
        if let Some(span) = mask.get_mut(start..end) {
            span.fill(false);
        }
    }
    if offsets.has_immediate2() && offsets.immediate_size2() == 8 {
        let start = offsets.immediate_offset2();
        let end = start.saturating_add(8).min(insn_len);
        if let Some(span) = mask.get_mut(start..end) {
            span.fill(false);
        }
    }

    for (&byte, &keep) in insn_bytes.iter().zip(&mask[..insn_len]) {
        tokens.push(keep.then_some(byte));
    }
}

fn finalize_prologue(tokens: &[Option<u8>]) -> Option<String> {
    if !(MIN_PROLOGUE_BYTES..=MAX_PROLOGUE_BYTES).contains(&tokens.len()) {
        return None;
    }
    let concrete = tokens.iter().filter(|t| t.is_some()).count();
    if concrete < MIN_PROLOGUE_CONCRETE {
        return None;
    }
    let mut text = String::with_capacity(tokens.len() * 3);
    for (idx, tok) in tokens.iter().enumerate() {
        if idx > 0 {
            text.push(' ');
        }
        match tok {
            Some(b) => {
                use std::fmt::Write as _;
                let _ = write!(text, "{b:02X}");
            }
            None => text.push_str("??"),
        }
    }
    BytePattern::parse(&text).ok()?;
    Some(text)
}

struct DecodedFunctionSummary {
    size: u32,
    chunk_count: u16,
    prologue: Option<String>,
    mnemonic_hash: u64,
    body_hash: u64,
    cfg_hash: u64,
    const_hash: u64,
}

/// Decodes all stitched chunks of `primary_rva` in a single linear pass (capped at 64 KiB)
/// to compute `mnemonic_hash`, `cfg_hash`, `const_hash`, and `prologue`.
fn decode_function_summary(
    image: &PeImage<'_>,
    primary_rva: u32,
    ranges: &[RuntimeFunction],
    consts_scratch: &mut Vec<u64>,
) -> DecodedFunctionSummary {
    let chunk_count = u16::try_from(ranges.len()).unwrap_or(u16::MAX);
    let mut total_size: u32 = 0;
    for rf in ranges {
        total_size = total_size.saturating_add(rf.end.saturating_sub(rf.begin));
    }

    // Order primary chunk first (so prologue comes from `primary_rva`), followed by cold chunks
    // in deterministic RVA order.
    let mut ordered_indices: Vec<usize> = Vec::with_capacity(ranges.len());
    if let Some(primary_idx) = ranges.iter().position(|rf| rf.begin == primary_rva) {
        ordered_indices.push(primary_idx);
    }
    for (idx, _) in ranges.iter().enumerate() {
        if ordered_indices.first() != Some(&idx) {
            ordered_indices.push(idx);
        }
    }

    let mut mnemonic_hash = FNV1A_OFFSET_BASIS;
    let mut body_hash = FNV1A_OFFSET_BASIS;
    let mut insn_count: u32 = 0;
    let mut call_count: u32 = 0;
    let mut branch_count: u32 = 0;
    let mut ret_count: u32 = 0;
    let mut max_stack_alloc: u32 = 0;
    consts_scratch.clear();

    let mut prologue_tokens: Vec<Option<u8>> = Vec::with_capacity(MAX_PROLOGUE_BYTES);
    let mut prologue_eligible = false;
    let mut prologue_done = false;
    let mut budget_remaining = MAX_FUNCTION_BYTES;
    let mut insn = Instruction::default();

    for idx in ordered_indices {
        if budget_remaining == 0 {
            break;
        }
        let rf = ranges[idx];
        let raw_len = rf.end.saturating_sub(rf.begin) as usize;
        let read_len = raw_len.min(budget_remaining);
        if read_len == 0 {
            continue;
        }
        let Some(bytes) = image.read(Rva(rf.begin), read_len) else {
            continue;
        };
        budget_remaining -= read_len;

        let is_primary_chunk = rf.begin == primary_rva;
        if is_primary_chunk {
            prologue_eligible = raw_len >= MIN_PROLOGUE_BYTES;
        }

        let mut decoder = Decoder::with_ip(64, bytes, u64::from(rf.begin), DecoderOptions::NONE);
        let mut cursor = 0usize;

        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            let insn_len = insn.len();
            if insn.is_invalid() || insn_len == 0 || cursor + insn_len > bytes.len() {
                if is_primary_chunk {
                    prologue_done = true;
                }
                break;
            }
            let insn_bytes = &bytes[cursor..cursor + insn_len];

            if is_primary_chunk && prologue_eligible && !prologue_done {
                if cursor + insn_len > MAX_PROLOGUE_BYTES || insn_bytes == [0xCC] {
                    prologue_done = true;
                } else {
                    mask_prologue_insn(&decoder, &insn, insn_bytes, &mut prologue_tokens);
                    if matches!(
                        insn.flow_control(),
                        FlowControl::Return | FlowControl::UnconditionalBranch
                    ) {
                        prologue_done = true;
                    }
                }
            }

            cursor += insn_len;

            if insn.mnemonic() == Mnemonic::Int3 {
                continue;
            }

            insn_count = insn_count.saturating_add(1);
            mnemonic_hash = fnv1a_mix_u16(mnemonic_hash, insn.mnemonic() as u16);
            body_hash = mix_insn_body(body_hash, &insn, image);

            match insn.flow_control() {
                FlowControl::Call | FlowControl::IndirectCall => {
                    call_count = call_count.saturating_add(1);
                }
                FlowControl::ConditionalBranch
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch => {
                    branch_count = branch_count.saturating_add(1);
                }
                FlowControl::Return => {
                    ret_count = ret_count.saturating_add(1);
                }
                _ => {}
            }

            let is_rsp_adjust = matches!(insn.mnemonic(), Mnemonic::Sub | Mnemonic::Add)
                && insn.op0_kind() == OpKind::Register
                && insn.op0_register() == Register::RSP;
            if insn.mnemonic() == Mnemonic::Sub && is_rsp_adjust {
                let stack_imm = match insn.op1_kind() {
                    OpKind::Immediate8 => Some(u64::from(insn.immediate8())),
                    OpKind::Immediate8to64 => u64::try_from(insn.immediate8to64()).ok(),
                    OpKind::Immediate32 => Some(u64::from(insn.immediate32())),
                    OpKind::Immediate32to64 => u64::try_from(insn.immediate32to64()).ok(),
                    _ => None,
                };
                if let Some(val) = stack_imm.filter(|&v| v <= 0x10_0000) {
                    max_stack_alloc = max_stack_alloc.max(val as u32);
                }
            }

            if !is_rsp_adjust {
                for op in 0..insn.op_count() {
                    let val = match insn.op_kind(op) {
                        OpKind::Immediate32 => Some(u64::from(insn.immediate32())),
                        OpKind::Immediate32to64 => Some(insn.immediate32to64() as u64),
                        OpKind::Immediate64 => {
                            let imm = insn.immediate64();
                            if is_in_image_address(imm, image) {
                                None
                            } else {
                                Some(imm)
                            }
                        }
                        _ => None,
                    };
                    if let Some(imm) = val {
                        consts_scratch.push(imm);
                    }
                }
            }
        }
    }

    let mnemonic_hash = if insn_count == 0 {
        0
    } else if mnemonic_hash == 0 {
        1
    } else {
        mnemonic_hash
    };

    let body_hash = if insn_count == 0 {
        0
    } else if body_hash == 0 {
        1
    } else {
        body_hash
    };

    let stack_imm_bucket = if max_stack_alloc == 0 {
        0
    } else {
        (max_stack_alloc / 16).max(1)
    };
    let mut cfg_hash = FNV1A_OFFSET_BASIS;
    cfg_hash = fnv1a_mix_u16(cfg_hash, chunk_count);
    cfg_hash = fnv1a_mix_u32(cfg_hash, insn_count);
    cfg_hash = fnv1a_mix_u32(cfg_hash, call_count);
    cfg_hash = fnv1a_mix_u32(cfg_hash, branch_count);
    cfg_hash = fnv1a_mix_u32(cfg_hash, ret_count);
    cfg_hash = fnv1a_mix_u32(cfg_hash, stack_imm_bucket);
    if cfg_hash == 0 {
        cfg_hash = 1;
    }

    let const_hash = if consts_scratch.is_empty() {
        0
    } else {
        consts_scratch.sort_unstable();
        consts_scratch.dedup();
        let mut h = FNV1A_OFFSET_BASIS;
        for &c in consts_scratch.iter() {
            h = fnv1a_mix_u64(h, c);
        }
        if h == 0 {
            1
        } else {
            h
        }
    };

    let prologue = if prologue_eligible {
        finalize_prologue(&prologue_tokens)
    } else {
        None
    };

    DecodedFunctionSummary {
        size: total_size,
        chunk_count,
        prologue,
        mnemonic_hash,
        body_hash,
        cfg_hash,
        const_hash,
    }
}

/// Mixes one instruction, operands included, into `hash`. Everything a relink moves is
/// replaced by a tag: RIP-relative displacements, branch targets, absolute in-image addresses.
fn mix_insn_body(mut hash: u64, insn: &Instruction, image: &PeImage<'_>) -> u64 {
    const TAG_REG: u16 = 1;
    const TAG_MEM: u16 = 2;
    const TAG_MEM_RIP: u16 = 3;
    const TAG_BRANCH: u16 = 4;
    const TAG_IMM: u16 = 5;
    const TAG_IMM_ADDR: u16 = 6;
    const TAG_OTHER: u16 = 7;

    hash = fnv1a_mix_u16(hash, insn.mnemonic() as u16);
    hash = fnv1a_mix_u16(hash, insn.op_count() as u16);
    for op in 0..insn.op_count() {
        match insn.op_kind(op) {
            OpKind::Register => {
                hash = fnv1a_mix_u16(hash, TAG_REG);
                hash = fnv1a_mix_u16(hash, insn.op_register(op) as u16);
            }
            OpKind::Memory => {
                if insn.is_ip_rel_memory_operand() {
                    hash = fnv1a_mix_u16(hash, TAG_MEM_RIP);
                } else {
                    hash = fnv1a_mix_u16(hash, TAG_MEM);
                    hash = fnv1a_mix_u16(hash, insn.memory_base() as u16);
                    hash = fnv1a_mix_u16(hash, insn.memory_index() as u16);
                    hash = fnv1a_mix_u32(hash, insn.memory_index_scale());
                    hash = fnv1a_mix_u16(hash, insn.segment_prefix() as u16);
                    let disp = insn.memory_displacement64();
                    if is_in_image_address(disp, image) {
                        hash = fnv1a_mix_u16(hash, TAG_IMM_ADDR);
                    } else {
                        hash = fnv1a_mix_u64(hash, disp);
                    }
                }
                hash = fnv1a_mix_u16(hash, insn.memory_size() as u16);
            }
            OpKind::NearBranch16
            | OpKind::NearBranch32
            | OpKind::NearBranch64
            | OpKind::FarBranch16
            | OpKind::FarBranch32 => {
                hash = fnv1a_mix_u16(hash, TAG_BRANCH);
            }
            OpKind::Immediate8
            | OpKind::Immediate8_2nd
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64 => {
                let imm = insn.immediate(op);
                if is_in_image_address(imm, image) {
                    hash = fnv1a_mix_u16(hash, TAG_IMM_ADDR);
                } else {
                    hash = fnv1a_mix_u16(hash, TAG_IMM);
                    hash = fnv1a_mix_u64(hash, imm);
                }
            }
            _ => {
                hash = fnv1a_mix_u16(hash, TAG_OTHER);
            }
        }
    }
    hash
}

/// Internal cross-crate helper: harvest an address database and call graph for `image`.
///
/// # Errors
/// Returns an error if `exe_sha256` is not a valid 64-hex SHA-256 digest.
#[doc(hidden)]
pub fn harvest_image_for_db(
    image: &PeImage<'_>,
    exe_sha256: &str,
) -> Result<HarvestedImage, String> {
    let build = exe_sha256.to_ascii_lowercase();
    if !is_valid_sha256(&build) {
        return Err(format!(
            "build '{exe_sha256}' is not a valid 64-hex SHA-256 digest"
        ));
    }

    let func_index = FunctionIndex::from_image(image);
    let call_graph = CallGraph::build(image);
    let catalog = catalog::harvest(image);
    let static_vtables =
        crate::static_vtables::discover_static_vtables(image, &call_graph, &func_index, None);
    let mut icf_rvas = locator_synth::detect_icf_shared_rvas(&catalog);
    icf_rvas.extend(static_vtables.icf_shared_rvas.iter().copied());

    let primary_rvas = collect_primary_rvas(image, &func_index);
    let mut leaf_cands = leaf_candidates(image, &catalog, &call_graph);
    for vt in &static_vtables.vtables {
        leaf_cands.extend(vt.slots.iter().copied());
    }
    let leaves = leaf::find(image, leaf_cands);
    let mut string_hashes = collect_string_hashes(&catalog, &leaves);
    let mut rtti_slot_hashes = collect_rtti_slot_hashes(&catalog, &icf_rvas);
    let mut registry_hashes = collect_registry_hashes(&catalog);

    let mut next_id: u64 = 1;
    let mut functions = Vec::with_capacity(primary_rvas.len());
    let mut consts_scratch = Vec::with_capacity(32);

    // Leaves are numbered after every function with unwind data, so the IDs of those
    // stay what an index built without leaves gave them.
    let starts =
        primary_rvas
            .into_iter()
            .map(|rva| (rva, None))
            .chain(leaves.functions.iter().map(|l| {
                let rf = RuntimeFunction {
                    begin: l.start,
                    end: l.end,
                    unwind: 0,
                };
                (l.start, Some(rf))
            }));

    for (rva, leaf_range) in starts {
        let leaf_slice;
        let ranges = match leaf_range {
            Some(rf) => {
                leaf_slice = [rf];
                &leaf_slice[..]
            }
            None => func_index.ranges(Rva(rva)),
        };
        let decoded = decode_function_summary(image, rva, ranges, &mut consts_scratch);
        let func_rva = Rva(rva);
        let callee_degree = u32::try_from(call_graph.callees(func_rva).len()).unwrap_or(u32::MAX);
        let caller_degree = u32::try_from(call_graph.callers(func_rva).len()).unwrap_or(u32::MAX);
        let globals = call_graph.globals(func_rva);
        let global_writes = u32::try_from(
            globals
                .iter()
                .filter(|&&g| call_graph.writes(func_rva, g))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let global_reads = u32::try_from(globals.len())
            .unwrap_or(u32::MAX)
            .saturating_sub(global_writes);

        let id = next_id;
        next_id = next_id.saturating_add(1);

        functions.push(FunctionRecord {
            id,
            rva,
            quarantined: false,
            size: decoded.size,
            chunk_count: decoded.chunk_count,
            icf_shared: icf_rvas.contains(&rva),
            prologue: decoded.prologue,
            leaf: leaf_range.is_some(),
            fingerprint: FunctionFingerprint {
                mnemonic_hash: decoded.mnemonic_hash,
                body_hash: decoded.body_hash,
                cfg_hash: decoded.cfg_hash,
                const_hash: decoded.const_hash,
                string_hashes: string_hashes.remove(&rva).unwrap_or_default(),
                rtti_slot_hashes: rtti_slot_hashes.remove(&rva).unwrap_or_default(),
                registry_hashes: registry_hashes.remove(&rva).unwrap_or_default(),
                callee_degree,
                caller_degree,
                global_reads,
                global_writes,
            },
        });
    }

    let mut raw_vtables: Vec<(u32, u64, u32, u32)> = Vec::new();
    for cls in &catalog.classes {
        let class_hash = sha256_u64(cls.decorated.as_bytes());
        for vt in &cls.vtables {
            if vt.rva.0 != 0 {
                let slot_count = u32::try_from(vt.slots.len()).unwrap_or(u32::MAX);
                raw_vtables.push((vt.rva.0, class_hash, vt.offset, slot_count));
            }
        }
    }
    raw_vtables.sort_unstable_by_key(|&(rva, class_hash, offset, _)| (rva, class_hash, offset));
    raw_vtables.dedup_by_key(|v| (v.0, v.1, v.2));

    let mut vtables = Vec::with_capacity(raw_vtables.len());
    for (rva, class_hash, offset, slot_count) in raw_vtables {
        let id = next_id;
        next_id = next_id.saturating_add(1);
        vtables.push(VtableRecord {
            id,
            rva,
            quarantined: false,
            class_hash,
            offset,
            slot_count,
        });
    }

    let counts = compute_counts(&functions, &vtables);
    let db = AddressDb {
        schema: ADDRESS_DB_SCHEMA.to_owned(),
        revision: 1,
        build,
        image_base: image.preferred_image_base(),
        next_id,
        functions,
        vtables,
        counts,
    };

    Ok(HarvestedImage {
        db,
        call_graph,
        rtti_classes: catalog.classes,
        static_vtables,
    })
}

/// Starts that a direct call, an RTTI vtable slot or a registry entry points at: the
/// evidence [`leaf::find`] accepts for a function with no unwind data.
pub(crate) fn leaf_candidates(
    image: &PeImage<'_>,
    catalog: &Catalog,
    call_graph: &CallGraph,
) -> Vec<u32> {
    let mut out: Vec<u32> = call_graph
        .to_edges()
        .calls
        .into_iter()
        .map(|(_, to)| to)
        .collect();
    out.extend(call_graph.code_references().iter().copied());
    for cls in &catalog.classes {
        for vt in &cls.vtables {
            out.extend(vt.slots.iter().map(|s| s.0));
        }
    }
    for reg in &catalog.registries {
        out.extend(reg.entries.iter().map(|e| e.target.0));
    }
    out.extend(data_code_pointers(image));
    out
}

/// Every aligned 64-bit value in a non-executable section that, taken as an address
/// at the preferred image base, lands in code: function-pointer tables, callbacks
/// and handlers stored in data. [`leaf::find`] still decodes each one before it
/// counts.
fn data_code_pointers(image: &PeImage<'_>) -> Vec<u32> {
    let base = image.preferred_image_base();
    let mut out = Vec::new();
    for (_, bytes) in image.data_sections() {
        for chunk in bytes.as_chunks::<8>().0 {
            let value = u64::from_le_bytes(*chunk);
            let Some(rva) = value.checked_sub(base) else {
                continue;
            };
            let Ok(rva) = u32::try_from(rva) else {
                continue;
            };
            if rva != 0 && image.is_code(u64::from(rva)) {
                out.push(rva);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Builds a clean-room universal [`AddressDb`] from `image` in a single `O(N log N)` pass.
///
/// Runs [`FunctionIndex::from_image`], [`CallGraph::build`], [`catalog::harvest`], and
/// [`locator_synth::detect_icf_shared_rvas`] once each, then decodes each primary
/// function's stitched `.pdata` chunks once (capped at 64 KiB) to compute structural
/// fingerprints and masked prologues.
///
/// # Errors
/// Returns an error if `exe_sha256` is not a valid 64-hex SHA-256 digest.
pub fn build_address_db(image: &PeImage<'_>, exe_sha256: &str) -> Result<AddressDb, String> {
    harvest_image_for_db(image, exe_sha256).map(|h| h.db)
}

/// Converts an [`AddressDb`] directly into a validated, stripped O(1)
/// [`RuntimeTable`](sledgehammer_scan::runtime_table::RuntimeTable) (`sledgehammer.runtime-table/1`)
/// with `fn.<id>` and `vt.<id>` entries and zero AOB signatures.
///
/// Quarantined entries are emitted with sentinel `value = 0` and `quarantined = true`.
/// Functions flagged `icf_shared`, and leaf functions under 16 bytes, never receive
/// `HookPreference::InlinePrologue`; they are assigned `RdataVtableSlot` (if primary RTTI slot-backed) or `IntraFuncCallSite`.
///
/// # Errors
/// Returns an error if `db` has an unsupported schema, invalid build digest, invalid
/// `domain`, invalid prologue pattern, or fails [`RuntimeTable::validate`].
pub fn export_runtime_table(db: &AddressDb, domain: Option<&str>) -> Result<RuntimeTable, String> {
    if db.schema != ADDRESS_DB_SCHEMA {
        return Err(format!(
            "unsupported address db schema '{}', expected '{ADDRESS_DB_SCHEMA}'",
            db.schema
        ));
    }
    let build = db.build.to_ascii_lowercase();
    if !is_valid_sha256(&build) {
        return Err(format!(
            "address db build '{}' is not a valid 64-hex SHA-256 digest",
            db.build
        ));
    }

    let domain_owned = domain.map(str::to_owned);
    let mut entries = std::collections::BTreeMap::new();

    for f in &db.functions {
        let key = format!("fn.{}", f.id);
        let value = if f.quarantined { 0 } else { f.rva };
        let prologue = match (&f.prologue, f.quarantined) {
            (Some(raw), false) => Some(
                BytePattern::parse(raw)
                    .map_err(|err| format!("entry '{key}': invalid prologue: {err}"))?,
            ),
            _ => None,
        };
        // A patch at the start of a short leaf would run into the next function.
        let short_leaf = f.leaf && f.size < MIN_LEAF_INLINE_HOOK_BYTES;
        let hook_mechanism = if f.icf_shared || short_leaf {
            if !f.fingerprint.rtti_slot_hashes.is_empty() {
                Some(HookPreference::RdataVtableSlot)
            } else {
                Some(HookPreference::IntraFuncCallSite)
            }
        } else {
            Some(HookPreference::InlinePrologue)
        };
        let prev = entries.insert(
            key.clone(),
            RuntimeEntry {
                kind: TargetKind::Function,
                value,
                quarantined: f.quarantined,
                prologue,
                domain: domain_owned.clone(),
                icf_shared: f.icf_shared,
                hook_mechanism,
            },
        );
        if prev.is_some() {
            return Err(format!("duplicate function entry '{key}' in address db"));
        }
    }

    for v in &db.vtables {
        let key = format!("vt.{}", v.id);
        let value = if v.quarantined { 0 } else { v.rva };
        let prev = entries.insert(
            key.clone(),
            RuntimeEntry {
                kind: TargetKind::Vtable,
                value,
                quarantined: v.quarantined,
                prologue: None,
                domain: domain_owned.clone(),
                icf_shared: false,
                hook_mechanism: Some(HookPreference::RdataVtableSlot),
            },
        );
        if prev.is_some() {
            return Err(format!("duplicate vtable entry '{key}' in address db"));
        }
    }

    let table = RuntimeTable {
        schema: RUNTIME_TABLE_SCHEMA.to_owned(),
        build,
        table_version: db.revision,
        entries,
    };
    table.validate()?;
    Ok(table)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{slot_key, vtable_sections, ClassHierarchy, ClassInfo};

    fn class(name: &str, bases: &[&str], methods: &[u32]) -> (String, ClassInfo) {
        (
            name.to_owned(),
            ClassInfo {
                name: name.to_owned(),
                decorated: format!(".?AV{name}@@"),
                bases: bases.iter().map(|b| (*b).to_owned()).collect(),
                vtable_rvas: vec![0x1000],
                method_rvas: methods
                    .iter()
                    .enumerate()
                    .map(|(slot, &rva)| (u32::try_from(slot).unwrap(), rva))
                    .collect(),
                conflicting_slots: Default::default(),
            },
        )
    }

    fn hierarchy(classes: Vec<(String, ClassInfo)>) -> ClassHierarchy {
        ClassHierarchy {
            classes: classes.into_iter().collect::<BTreeMap<_, _>>(),
            decorated_to_name: BTreeMap::new(),
        }
    }

    fn key(h: &ClassHierarchy, owner: &str, slot: u32) -> Option<String> {
        vtable_sections(h, owner).and_then(|s| slot_key(&s, slot))
    }

    #[test]
    fn a_virtual_added_to_a_base_moves_no_key_of_a_class_below() {
        // Old: Base [a, b], Derived [a, b', d]. New: Base gains `x` between a and b.
        let old = hierarchy(vec![
            class("Base", &[], &[0xa, 0xb]),
            class("Derived", &["Base"], &[0xa, 0xbb, 0xd]),
        ]);
        let new = hierarchy(vec![
            class("Base", &[], &[0xa, 0x10, 0xb]),
            class("Derived", &["Base"], &[0xa, 0x10, 0xbb, 0xd]),
        ]);
        // Derived's own slot keeps its key: its section did not change.
        assert_eq!(key(&old, "Derived", 2), key(&new, "Derived", 3));
        assert_eq!(key(&old, "Derived", 2).unwrap(), ".?AVDerived@@#0/1");
        // Base's section grew: no slot in it keeps a key, so `b` cannot pair with `x`.
        let old_keys: Vec<_> = (0..2).map(|s| key(&old, "Base", s)).collect();
        let new_keys: Vec<_> = (0..3).map(|s| key(&new, "Base", s)).collect();
        assert!(old_keys.iter().all(|k| !new_keys.contains(k)));
    }

    #[test]
    fn a_base_that_is_not_the_primary_one_claims_nothing() {
        // `Other`'s method sits in another slot of `Derived`: it is not where
        // Derived's vtable starts.
        let h = hierarchy(vec![
            class("Other", &[], &[0x1, 0x2]),
            class("Derived", &["Other"], &[0x9, 0x1, 0x2]),
        ]);
        assert_eq!(key(&h, "Derived", 0), None);
        // A base longer than its derived class is not its prefix either.
        let h = hierarchy(vec![
            class("Long", &[], &[0x1, 0x2, 0x3]),
            class("Short", &["Long"], &[0x1, 0x2]),
        ]);
        assert_eq!(key(&h, "Short", 0), None);
    }

    #[test]
    fn a_base_with_no_vtable_folds_into_the_class_below() {
        let h = hierarchy(vec![
            class("Root", &[], &[0x1, 0x2]),
            (
                "Middle".to_owned(),
                ClassInfo {
                    method_rvas: BTreeMap::new(),
                    ..class("Middle", &["Root"], &[]).1
                },
            ),
            class("Leaf", &["Middle"], &[0x1, 0x2, 0x3, 0x4]),
        ]);
        assert_eq!(key(&h, "Leaf", 1).unwrap(), ".?AVRoot@@#1/2");
        assert_eq!(key(&h, "Leaf", 3).unwrap(), ".?AVLeaf@@#1/2");
    }
}
