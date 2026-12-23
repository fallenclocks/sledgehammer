//! Phase P4.2 orthogonal multi-locator synthesis.
//!
//! Synthesizes orthogonal, validated signature sets for both functions
//! ([`synthesize_function_locators`]) and struct fields ([`synthesize_field_locators`]),
//! plus draft anchor tables ([`synthesize_table_draft`]).
//!
//! Every synthesized locator set is validated end-to-end through
//! [`crate::locator_review::check_locators`] before it is returned (fail-closed:
//! disagreeing, out-of-kind, or unresolvable sets are rejected). Draft tables are
//! always marked unverified and require explicit review before release.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, OpKind};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::anchor::{MAX_PROLOGUE_LEN, MIN_PROLOGUE_CONCRETE_BYTES, MIN_PROLOGUE_LEN};
use sledgehammer_scan::pattern::BytePattern;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::{scan_code_unique, Signature, MAX_FIELD_INSN_INDEX};
use sledgehammer_scan::x64;
use sledgehammer_scan::{matches_bytes_at, Anchor, AnchorTable, HookPreference, TargetKind};

use crate::catalog::{vtable_slots, Catalog, EntryName};
use crate::cfg::FunctionIndex;
use crate::discover::{self, CodeRef, StringHit};
use crate::locator_review::check_locators;
use crate::object_graph::ClassHierarchy;
use crate::registered::propose_registered;

/// Maximum number of independent accessing-function `FieldInsn` locators emitted
/// for a single field offset anchor.
pub const MAX_FIELD_LOCATORS: usize = 8;

/// An independent memory-access site reaching a struct field (from P2 `StructureBatch`,
/// P3 `ObjectGraphReport`, or static/live trace analysis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldAccessSite {
    /// Entry RVA of the function containing the memory access.
    pub function_rva: u32,
    /// RVA of the x64 instruction accessing the field.
    pub site_rva: u32,
    /// Optional expected x64 base register (`0..=15`, e.g. `1` = RCX).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_reg: Option<u8>,
}

/// Validated orthogonal multi-locator set synthesized for a single target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedLocators {
    /// Target kind (`Function` or `FieldOffset`).
    pub kind: TargetKind,
    /// Expected RVA (for functions) or byte offset (for fields).
    pub expected: Rva,
    /// Orthogonal signatures that all resolve uniquely and agree on `expected`.
    pub signatures: Vec<Signature>,
    /// Number of distinct orthogonal locator mechanisms in `signatures` (`1..=3`).
    pub orthogonal_kinds: usize,
    /// Non-fatal warnings (including when `orthogonal_kinds < 2`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// `true` when the target RVA appears folded by MSVC `/OPT:ICF` across unrelated
    /// RTTI classes or distinct registry entries.
    #[serde(default)]
    pub icf_shared: bool,
    /// Recommended hook mechanism guarding against inline detours on ICF-folded stubs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_hook: Option<HookPreference>,
}

/// Detects function RVAs that appear folded by MSVC `/OPT:ICF`.
///
/// Marks a function RVA as `icf_shared` when:
/// 1. Two or more unrelated RTTI classes (neither is an ancestor of the other via
///    [`ClassHierarchy`]) share that exact virtual method RVA in their primary vtables; OR
/// 2. The same class references that exact RVA in two or more distinct vtable slots; OR
/// 3. Two or more distinct registry entries (different canonical names in the same or
///    different registries) map to that exact function RVA.
#[must_use]
pub fn detect_icf_shared_rvas(catalog: &Catalog) -> BTreeSet<u32> {
    let hierarchy = ClassHierarchy::from_rtti_classes(&catalog.classes);
    detect_icf_shared_rvas_with_hierarchy(catalog, &hierarchy)
}

fn detect_icf_shared_rvas_with_hierarchy(
    catalog: &Catalog,
    hierarchy: &ClassHierarchy,
) -> BTreeSet<u32> {
    let mut icf_rvas = BTreeSet::new();

    let (_, conflicts) = hierarchy.resolve_virtual_method_owners();
    for conflict in conflicts {
        if conflict.method_rva != 0 {
            icf_rvas.insert(conflict.method_rva);
        }
    }

    for cls in &catalog.classes {
        let mut slots_by_rva: HashMap<u32, HashSet<(u32, usize)>> = HashMap::new();
        for vt in &cls.vtables {
            for (slot_idx, &target) in vt.slots.iter().enumerate() {
                if target.0 != 0 {
                    slots_by_rva
                        .entry(target.0)
                        .or_default()
                        .insert((vt.offset, slot_idx));
                }
            }
        }
        for (rva, slots) in slots_by_rva {
            if slots.len() >= 2 {
                icf_rvas.insert(rva);
            }
        }
    }

    let mut registry_names_by_rva: HashMap<u32, HashSet<&EntryName>> = HashMap::new();
    for registry in &catalog.registries {
        for entry in &registry.entries {
            if entry.target.0 != 0 {
                registry_names_by_rva
                    .entry(entry.target.0)
                    .or_default()
                    .insert(&entry.name);
            }
        }
    }
    for (rva, names) in registry_names_by_rva {
        if names.len() >= 2 {
            icf_rvas.insert(rva);
        }
    }

    icf_rvas
}

const MIN_CAPTURED_PROLOGUE_LEN: usize = 8;
const MAX_CAPTURED_PROLOGUE_LEN: usize = 16;
const MIN_CAPTURED_CONCRETE_BYTES: usize = 4;

/// Captures an instruction-boundary `8..=16`-byte masked prologue invariant at
/// `target` using `iced_x86` decoding, wildcarding RIP-relative memory displacements,
/// near branch targets, and 64-bit pointer immediates.
///
/// Returns `None` if complete decoded instructions before hitting invalid/padding
/// bytes or `16` bytes total fewer than `8` bytes, or contain fewer than `4`
/// concrete bytes.
#[must_use]
pub fn capture_prologue_invariant(image: &PeImage<'_>, target: Rva) -> Option<BytePattern> {
    let section = image.section_for(u64::from(target.0))?;
    if !section.is_executable() {
        return None;
    }
    let sec_bytes = image.section_bytes(section)?;
    let rel = usize::try_from(target.0.checked_sub(section.virtual_address)?).ok()?;
    let avail = sec_bytes.len().saturating_sub(rel);
    let pdata_bound = image
        .runtime_function_for(target.0)
        .filter(|rf| rf.begin == target.0)
        .map_or(usize::MAX, |rf| (rf.end - rf.begin) as usize);
    let max_read = avail
        .min(pdata_bound)
        .min(MAX_CAPTURED_PROLOGUE_LEN.min(MAX_PROLOGUE_LEN));
    if max_read < MIN_CAPTURED_PROLOGUE_LEN {
        return None;
    }

    let slice = image.read(target, max_read)?;
    let base_ip = image.image_base().saturating_add(u64::from(target.0));
    let mut decoder = Decoder::with_ip(64, slice, base_ip, DecoderOptions::NONE);
    let mut tokens: Vec<Option<u8>> = Vec::with_capacity(MAX_CAPTURED_PROLOGUE_LEN);
    let mut cursor = 0usize;
    let mut insn = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let insn_len = insn.len();
        if insn_len == 0 || cursor + insn_len > MAX_CAPTURED_PROLOGUE_LEN {
            break;
        }
        let insn_bytes = &slice[cursor..cursor + insn_len];
        // Stop before trailing `int 3` padding between functions.
        if insn_bytes == [0xCC] {
            break;
        }

        let mut mask = vec![true; insn_len];
        let offsets = decoder.get_constant_offsets(&insn);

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
                mask[op_len..].fill(false);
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

        for (&byte, keep) in insn_bytes.iter().zip(mask) {
            tokens.push(keep.then_some(byte));
        }
        cursor += insn_len;

        if matches!(
            insn.flow_control(),
            FlowControl::Return | FlowControl::UnconditionalBranch
        ) {
            break;
        }
    }

    if !(MIN_CAPTURED_PROLOGUE_LEN..=MAX_CAPTURED_PROLOGUE_LEN).contains(&tokens.len())
        || !(MIN_PROLOGUE_LEN..=MAX_PROLOGUE_LEN).contains(&tokens.len())
    {
        return None;
    }
    let concrete = tokens.iter().filter(|t| t.is_some()).count();
    if concrete < MIN_PROLOGUE_CONCRETE_BYTES.max(MIN_CAPTURED_CONCRETE_BYTES) {
        return None;
    }

    let pat_text = tokens
        .iter()
        .map(|t| match t {
            Some(b) => format!("{b:02X}"),
            None => "??".to_owned(),
        })
        .collect::<Vec<_>>()
        .join(" ");
    let pattern = BytePattern::parse(&pat_text).ok()?;
    matches_bytes_at(image, target, &pattern).ok()?;
    Some(pattern)
}

/// Reusable precomputed image and catalog index eliminating repeated `O(C)` /
/// `O(IMAGE_SIZE)` scans across batch locator synthesis and repair.
#[derive(Debug, Clone)]
pub struct SynthesisIndex {
    /// Function RVAs flagged as `/OPT:ICF`-shared.
    pub icf_rvas: BTreeSet<u32>,
    /// Recovered RTTI class hierarchy.
    pub hierarchy: ClassHierarchy,
    /// Single-pass `.pdata` function index.
    pub function_index: FunctionIndex,
    method_to_vtable_hits: HashMap<u32, Vec<(String, String, u32)>>,
    function_string_refs: HashMap<u32, Vec<(String, Rva)>>,
    unowned_string_refs: Vec<(String, Rva)>,
    registered: HashMap<u32, Signature>,
}

impl SynthesisIndex {
    /// Builds a [`SynthesisIndex`] in one pass over `catalog` and `image`.
    #[must_use]
    pub fn build(image: &PeImage<'_>, catalog: &Catalog) -> Self {
        let hierarchy = ClassHierarchy::from_rtti_classes(&catalog.classes);
        let icf_rvas = detect_icf_shared_rvas_with_hierarchy(catalog, &hierarchy);
        let function_index = FunctionIndex::from_image(image);

        let mut method_to_vtable_hits: HashMap<u32, Vec<(String, String, u32)>> = HashMap::new();
        for cls in &catalog.classes {
            let Some(slots) = vtable_slots(cls).remove(&0) else {
                continue;
            };
            let mut per_method_slots: HashMap<u32, Vec<usize>> = HashMap::new();
            for (idx, target) in slots.iter().enumerate() {
                if let Some(rva) = target {
                    per_method_slots.entry(rva.0).or_default().push(idx);
                }
            }
            for (method_rva, slot_hits) in per_method_slots {
                if let [only_slot] = slot_hits.as_slice() {
                    if let Ok(slot_u32) = u32::try_from(*only_slot) {
                        method_to_vtable_hits.entry(method_rva).or_default().push((
                            cls.name.clone(),
                            cls.decorated.clone(),
                            slot_u32,
                        ));
                    }
                }
            }
        }

        let data_strings = discover::data_strings(image);
        let mut text_counts: HashMap<String, usize> = HashMap::new();
        for (_, text) in &data_strings {
            *text_counts.entry(text.clone()).or_default() += 1;
        }

        let mut function_string_refs: HashMap<u32, Vec<(String, Rva)>> = HashMap::new();
        let mut unowned_string_refs: Vec<(String, Rva)> = Vec::new();
        if !catalog.strings.is_empty() {
            for cs in &catalog.strings {
                if cs.wide || text_counts.get(&cs.text).copied().unwrap_or(0) != 1 {
                    continue;
                }
                let [only] = cs.uses.as_slice() else {
                    continue;
                };
                match only.function {
                    Some(owner) => {
                        function_string_refs
                            .entry(owner.0)
                            .or_default()
                            .push((cs.text.clone(), only.insn));
                    }
                    None => unowned_string_refs.push((cs.text.clone(), only.insn)),
                }
            }
        } else {
            let unique_texts: Vec<(Rva, String)> = data_strings
                .into_iter()
                .filter(|(_, text)| text_counts.get(text).copied().unwrap_or(0) == 1)
                .collect();
            let targets: HashSet<u32> = unique_texts.iter().map(|(r, _)| r.0).collect();
            let refs = discover::lea_refs_to(image, &targets);
            for (rva, text) in unique_texts {
                if let Some(insns) = refs.get(&rva.0) {
                    if let [only_insn] = insns.as_slice() {
                        match image.function_start(*only_insn) {
                            Some(owner) => {
                                function_string_refs
                                    .entry(owner.0)
                                    .or_default()
                                    .push((text, Rva(*only_insn)));
                            }
                            None => unowned_string_refs.push((text, Rva(*only_insn))),
                        }
                    }
                }
            }
        }

        let sort_refs = |list: &mut Vec<(String, Rva)>| {
            list.sort_by(|a, b| {
                std::cmp::Reverse(a.0.len())
                    .cmp(&std::cmp::Reverse(b.0.len()))
                    .then_with(|| a.0.cmp(&b.0))
            });
        };
        for refs in function_string_refs.values_mut() {
            sort_refs(refs);
        }
        sort_refs(&mut unowned_string_refs);

        Self {
            icf_rvas,
            hierarchy,
            function_index,
            method_to_vtable_hits,
            function_string_refs,
            unowned_string_refs,
            registered: registered_signatures(image, catalog),
        }
    }

    /// The signature that finds the function by the name the game registers it under.
    #[must_use]
    pub fn registered(&self, function: Rva) -> Option<&Signature> {
        self.registered.get(&function.0)
    }
}

/// One [`Signature::RegisteredName`] for every function that a list of `catalog` names.
fn registered_signatures(image: &PeImage<'_>, catalog: &Catalog) -> HashMap<u32, Signature> {
    let functions: BTreeSet<Rva> = catalog
        .registries
        .iter()
        .flat_map(|r| r.entries.iter().map(|e| e.target))
        .collect();
    let functions: Vec<Rva> = functions.into_iter().collect();
    propose_registered(image, catalog, &functions)
        .into_iter()
        .zip(functions)
        .filter_map(|(found, f)| Some((f.0, found.into_iter().next()?.signature)))
        .collect()
}

/// Request to synthesize multi-locator signatures for one anchor inside a draft table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorSynthesisRequest {
    /// Stable anchor identifier (e.g. `"player.tick"` or `"player.mana"`).
    pub id: String,
    /// Target kind (`Function` or `FieldOffset`).
    pub kind: TargetKind,
    /// Expected target RVA or field offset.
    pub expected: Rva,
    /// Independent accessing sites (required for `TargetKind::FieldOffset`).
    #[serde(default)]
    pub field_sites: Vec<FieldAccessSite>,
}

/// Per-anchor orthogonality summary inside [`TableDraft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorDraftSummary {
    /// Anchor identifier.
    pub id: String,
    /// Target kind.
    pub kind: TargetKind,
    /// Expected target RVA or field offset.
    pub expected: Rva,
    /// Total number of synthesized signatures.
    pub locator_count: usize,
    /// Number of distinct orthogonal locator kinds (`1..=3`).
    pub orthogonal_kinds: usize,
    /// Warnings (including whenever `< 2` orthogonal locators were synthesized).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Unverified draft [`AnchorTable`] produced by [`synthesize_table_draft`].
///
/// Synthesized drafts are always static proposals (`verified: false`, `needs_review: true`)
/// and never carry forward or auto-approve build offsets without review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDraft {
    /// Always `false`: locator synthesis never constitutes independent verification.
    pub verified: bool,
    /// Always `true`: every draft table requires review before release.
    pub needs_review: bool,
    /// Draft table containing synthesized anchors (`builds` is intentionally empty).
    pub table: AnchorTable,
    /// Per-anchor synthesis summaries, sorted by anchor ID.
    pub summaries: Vec<AnchorDraftSummary>,
    /// Anchors that could not be synthesized or failed `check_locators`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub failed: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum AnchorMechanism {
    VtableSlot,
    StringRef,
    Pattern,
    FieldDisp,
    RegisteredName,
}

fn signature_mechanism(sig: &Signature) -> AnchorMechanism {
    match sig {
        Signature::VtableSlot { .. } => AnchorMechanism::VtableSlot,
        Signature::StringRef { .. } => AnchorMechanism::StringRef,
        Signature::Pattern { .. } => AnchorMechanism::Pattern,
        Signature::FieldDisp { .. } => AnchorMechanism::FieldDisp,
        Signature::RegisteredName { .. } => AnchorMechanism::RegisteredName,
        Signature::FieldInsn {
            type_name, string, ..
        } => {
            if type_name.is_some() {
                AnchorMechanism::VtableSlot
            } else if string.is_some() {
                AnchorMechanism::StringRef
            } else {
                AnchorMechanism::Pattern
            }
        }
    }
}

fn count_orthogonal_kinds(signatures: &[Signature]) -> usize {
    signatures
        .iter()
        .map(signature_mechanism)
        .collect::<BTreeSet<_>>()
        .len()
}

/// Reads up to `MAX_INSN_LEN` (15) bytes from an executable section starting at `rva`.
fn read_code_window<'a>(image: &'a PeImage<'_>, rva: u32) -> Option<&'a [u8]> {
    let section = image.section_for(u64::from(rva))?;
    if !section.is_executable() {
        return None;
    }
    let bytes = image.section_bytes(section)?;
    let rel = (rva - section.virtual_address) as usize;
    let tail = bytes.get(rel..)?;
    Some(&tail[..tail.len().min(x64::MAX_INSN_LEN)])
}

/// Checks if `fn_rva` is a unique primary vtable slot of an MSVC RTTI class in `index`
/// and resolves back to `fn_rva` on `image`.
fn find_unique_vtable_slot_indexed(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    fn_rva: Rva,
) -> Result<Option<(String, u32)>, String> {
    let Some(matches) = index.method_to_vtable_hits.get(&fn_rva.0) else {
        return Ok(None);
    };
    if matches.is_empty() {
        return Ok(None);
    }

    let picked = if matches.len() == 1 {
        &matches[0]
    } else {
        let owners: BTreeSet<String> = matches
            .iter()
            .filter_map(|(_, decorated, _)| {
                index
                    .hierarchy
                    .resolve_name(decorated)
                    .map(str::to_owned)
                    .or_else(|| Some(decorated.clone()))
            })
            .collect();
        match index.hierarchy.resolve_most_base_owner(&owners) {
            Ok(base_name) => {
                let found = matches.iter().find(|(name, decorated, _)| {
                    *name == base_name
                        || index.hierarchy.resolve_name(decorated) == Some(base_name.as_str())
                });
                match found {
                    Some(m) => m,
                    None => {
                        return Err(
                            "target RVA maps to multiple RTTI classes without unique owner"
                                .to_owned(),
                        )
                    }
                }
            }
            Err(_) => {
                return Err(
                    "target RVA appears in multiple unrelated RTTI primary vtables; skipped VtableSlot"
                        .to_owned(),
                );
            }
        }
    };

    let sig = Signature::VtableSlot {
        type_name: picked.1.clone(),
        slot: picked.2,
    };
    if sig.validate().is_ok() && sig.resolve(image) == Ok(fn_rva) {
        Ok(Some((picked.1.clone(), picked.2)))
    } else {
        Ok(None)
    }
}

/// Checks whether `insn_rva` belongs to `function_rva`, using `.pdata` when available
/// or bounded linear decoding when `.pdata` is absent.
fn insn_in_function(image: &PeImage<'_>, function_rva: Rva, insn_rva: Rva) -> bool {
    if image.runtime_function_count() > 0 {
        if let Some(owner) = image.function_start(insn_rva.0) {
            return owner == function_rva;
        }
    }
    if insn_rva.0 < function_rva.0 {
        return false;
    }
    let mut cur = function_rva.0;
    for _ in 0..512 {
        let Some(window) = read_code_window(image, cur) else {
            return false;
        };
        if window.first() == Some(&0xCC) {
            return false;
        }
        if cur == insn_rva.0 {
            return true;
        }
        let Some(insn) = x64::decode_insn(window) else {
            return false;
        };
        if cur > insn_rva.0 {
            return false;
        }
        let is_ret = matches!(window.first(), Some(0xC2 | 0xC3));
        let Some(next) = cur.checked_add(u32::from(insn.len)) else {
            return false;
        };
        cur = next;
        if is_ret {
            return false;
        }
    }
    false
}

/// Finds all unique narrow strings referenced once by `lea r64, [rip+disp32]` inside `fn_rva`,
/// ordered longest text first, then lexicographically.
fn find_unique_function_string_refs_indexed(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    fn_rva: Rva,
) -> Vec<(String, Rva)> {
    let mut candidates = index
        .function_string_refs
        .get(&fn_rva.0)
        .cloned()
        .unwrap_or_default();

    if (image.runtime_function_count() == 0 || image.function_start(fn_rva.0).is_none())
        && !index.unowned_string_refs.is_empty()
    {
        for (text, insn) in &index.unowned_string_refs {
            if insn_in_function(image, fn_rva, *insn) {
                candidates.push((text.clone(), *insn));
            }
        }
        candidates.sort_by(|a, b| {
            std::cmp::Reverse(a.0.len())
                .cmp(&std::cmp::Reverse(b.0.len()))
                .then_with(|| a.0.cmp(&b.0))
        });
    }

    candidates
}

fn propose_function_string_ref(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    fn_rva: Rva,
) -> Option<Signature> {
    let hits: Vec<StringHit> = find_unique_function_string_refs_indexed(image, index, fn_rva)
        .into_iter()
        .map(|(text, insn)| StringHit {
            rva: Rva(0),
            text,
            unique: true,
            refs: vec![CodeRef {
                insn,
                function: Some(fn_rva),
            }],
        })
        .collect();
    if hits.is_empty() {
        return None;
    }
    let (proposals, _) = discover::propose_signatures(image, fn_rva, &hits);
    proposals
        .into_iter()
        .map(|p| p.signature)
        .find(|s| matches!(s, Signature::StringRef { .. }) && s.resolve(image) == Ok(fn_rva))
}

fn propose_function_pattern(image: &PeImage<'_>, target_rva: Rva) -> Option<Signature> {
    // If `.pdata` records a tiny function shorter than 12 bytes, try exact body length
    // first so we avoid hardcoding inter-function `0xCC` padding when the body itself is unique.
    if let Some(rf) = image.runtime_function_for(target_rva.0) {
        if rf.begin == target_rva.0 {
            let fn_len = rf.end.saturating_sub(rf.begin) as usize;
            if (5..12).contains(&fn_len) {
                if let Some(code) = image.read(target_rva, fn_len) {
                    let pat_text = discover::wildcard_pattern(code);
                    if let Ok(pattern) = BytePattern::parse(&pat_text) {
                        let concrete = pattern.mask().iter().filter(|&&m| m).count();
                        if pattern.len() >= 5 && concrete >= 5 {
                            let sig = Signature::Pattern {
                                pattern,
                                offset: 0,
                                rip: None,
                            };
                            if sig.validate().is_ok() && sig.resolve(image) == Ok(target_rva) {
                                return Some(sig);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Ok((sig, _, _)) = discover::unique_pattern_in(image, target_rva) {
        if sig.validate().is_ok() && sig.resolve(image) == Ok(target_rva) {
            return Some(sig);
        }
    }
    None
}

/// Synthesizes up to 4 orthogonal signatures (`RegisteredName`, `VtableSlot`, `StringRef`,
/// `Pattern`)
/// for the function at `target_rva`.
///
/// Always validates the returned signature list through
/// [`crate::locator_review::check_locators`] before returning (fail-closed).
///
/// # Errors
/// Returns an error if `target_rva` is invalid/mid-function, no valid unique signature
/// can be synthesized, or `check_locators` rejects the resulting set.
pub fn synthesize_function_locators(
    image: &PeImage<'_>,
    catalog: &Catalog,
    target_rva: Rva,
) -> Result<SynthesizedLocators, String> {
    let index = SynthesisIndex::build(image, catalog);
    synthesize_function_locators_indexed(image, &index, target_rva)
}

/// Indexed variant of [`synthesize_function_locators`] reusing a precomputed [`SynthesisIndex`].
///
/// # Errors
/// Returns an error if `target_rva` is invalid/mid-function, no valid unique signature
/// can be synthesized, or `check_locators` rejects the resulting set.
pub fn synthesize_function_locators_indexed(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    target_rva: Rva,
) -> Result<SynthesizedLocators, String> {
    TargetKind::Function.check(image, target_rva)?;
    if image.runtime_function_count() > 0 {
        if let Some(start) = image.function_start(target_rva.0) {
            if start != target_rva {
                return Err(format!(
                    "{target_rva} is mid-function (function starts at {start})"
                ));
            }
        }
    }

    let mut signatures = Vec::new();
    let mut warnings = Vec::new();

    if let Some(sig) = index.registered(target_rva) {
        let only = std::slice::from_ref(sig);
        if check_locators(image, TargetKind::Function, target_rva, only).is_ok() {
            signatures.push(sig.clone());
        }
    }

    match find_unique_vtable_slot_indexed(image, index, target_rva) {
        Ok(Some((type_name, slot))) => {
            let sig = Signature::VtableSlot { type_name, slot };
            if check_locators(
                image,
                TargetKind::Function,
                target_rva,
                std::slice::from_ref(&sig),
            )
            .is_ok()
            {
                signatures.push(sig);
            }
        }
        Ok(None) => {}
        Err(warn) => warnings.push(warn),
    }

    if let Some(sig) = propose_function_string_ref(image, index, target_rva) {
        if check_locators(
            image,
            TargetKind::Function,
            target_rva,
            std::slice::from_ref(&sig),
        )
        .is_ok()
        {
            signatures.push(sig);
        }
    }

    if let Some(sig) = propose_function_pattern(image, target_rva) {
        if check_locators(
            image,
            TargetKind::Function,
            target_rva,
            std::slice::from_ref(&sig),
        )
        .is_ok()
        {
            signatures.push(sig);
        }
    }

    if signatures.is_empty() {
        return Err(format!(
            "no unique validated signature could be synthesized for function at {target_rva}"
        ));
    }

    check_locators(image, TargetKind::Function, target_rva, &signatures)?;

    let orthogonal_kinds = count_orthogonal_kinds(&signatures);
    if orthogonal_kinds < 2 {
        warnings.push(format!(
            "only {orthogonal_kinds} orthogonal locator kind synthesized for function (recommended >= 2)"
        ));
    }

    let icf_shared = index.icf_rvas.contains(&target_rva.0);
    let recommended_hook = if icf_shared {
        warnings.push("RVA appears ICF-shared; inline prologue detours disabled".to_owned());
        let has_vtable_slot = signatures
            .iter()
            .any(|s| matches!(s, Signature::VtableSlot { .. }));
        Some(if has_vtable_slot {
            HookPreference::RdataVtableSlot
        } else {
            HookPreference::IntraFuncCallSite
        })
    } else {
        Some(HookPreference::InlinePrologue)
    };

    Ok(SynthesizedLocators {
        kind: TargetKind::Function,
        expected: target_rva,
        signatures,
        orthogonal_kinds,
        warnings,
        icf_shared,
        recommended_hook,
    })
}

struct DecodedFieldSite {
    function_rva: u32,
    site_rva: u32,
    insn_index: u16,
    base_reg: u8,
    /// `(start_rva, len_bytes)` for every instruction strictly before `site_rva`.
    prefix_insns: Vec<(u32, u8)>,
    target_mem: x64::MemoryOperand,
    target_len: u8,
}

fn decode_field_site(
    image: &PeImage<'_>,
    site: FieldAccessSite,
    expected_offset: u32,
) -> Result<DecodedFieldSite, String> {
    if !image.is_code(u64::from(site.function_rva)) {
        return Err(format!(
            "function RVA 0x{:X} is not in an executable section",
            site.function_rva
        ));
    }
    if !image.is_code(u64::from(site.site_rva)) {
        return Err(format!(
            "site RVA 0x{:X} is not in an executable section",
            site.site_rva
        ));
    }
    if site.site_rva < site.function_rva {
        return Err(format!(
            "site RVA 0x{:X} precedes function start 0x{:X}",
            site.site_rva, site.function_rva
        ));
    }
    if image.runtime_function_count() > 0 {
        if let Some(owner) = image.function_start(site.site_rva) {
            if owner.0 != site.function_rva {
                return Err(format!(
                    "site 0x{:X} belongs to function {}, not 0x{:X}",
                    site.site_rva, owner, site.function_rva
                ));
            }
        }
    }

    let mut cur = site.function_rva;
    let mut prefix_insns = Vec::new();
    for idx in 0..=MAX_FIELD_INSN_INDEX {
        let window = read_code_window(image, cur).ok_or_else(|| {
            format!(
                "cannot read code at 0x{cur:X} while decoding from 0x{:X}",
                site.function_rva
            )
        })?;
        let decoded = x64::decode_insn(window).ok_or_else(|| {
            format!(
                "invalid x64 instruction at 0x{cur:X} while decoding from 0x{:X}",
                site.function_rva
            )
        })?;
        if cur == site.site_rva {
            let mem = decoded.memory.ok_or_else(|| {
                format!(
                    "site instruction at 0x{:X} has no memory operand",
                    site.site_rva
                )
            })?;
            if mem.rip_relative {
                return Err(format!(
                    "site instruction at 0x{:X} uses RIP-relative addressing",
                    site.site_rva
                ));
            }
            let base_reg = mem.base_reg.ok_or_else(|| {
                format!(
                    "site instruction at 0x{:X} has no base register",
                    site.site_rva
                )
            })?;
            if let Some(expected_reg) = site.base_reg {
                if base_reg != expected_reg {
                    return Err(format!(
                        "site 0x{:X} uses base_reg {base_reg}, expected {expected_reg}",
                        site.site_rva
                    ));
                }
            }
            if u32::try_from(mem.disp) != Ok(expected_offset) {
                return Err(format!(
                    "site 0x{:X} has disp {} (expected 0x{expected_offset:X})",
                    site.site_rva, mem.disp
                ));
            }
            return Ok(DecodedFieldSite {
                function_rva: site.function_rva,
                site_rva: site.site_rva,
                insn_index: idx,
                base_reg,
                prefix_insns,
                target_mem: mem,
                target_len: decoded.len,
            });
        }
        if cur > site.site_rva {
            return Err(format!(
                "linear decode from 0x{:X} stepped past misaligned site 0x{:X} (at 0x{cur:X})",
                site.function_rva, site.site_rva
            ));
        }
        prefix_insns.push((cur, decoded.len));
        cur = cur
            .checked_add(u32::from(decoded.len))
            .ok_or("instruction address overflow")?;
    }

    Err(format!(
        "site 0x{:X} exceeds MAX_FIELD_INSN_INDEX ({MAX_FIELD_INSN_INDEX}) from 0x{:X}",
        site.site_rva, site.function_rva
    ))
}

fn try_field_pattern_span(
    image: &PeImage<'_>,
    expected_offset: u32,
    anchor_start: u32,
    anchor_end: u32,
    insn_index: u16,
    base_reg: u8,
) -> Option<Signature> {
    let byte_len = usize::try_from(anchor_end.checked_sub(anchor_start)?).ok()?;
    if byte_len < 5 {
        return None;
    }
    let code = image.read(Rva(anchor_start), byte_len)?;
    let pat_text = discover::wildcard_pattern(code);
    let pattern = BytePattern::parse(&pat_text).ok()?;
    let concrete = pattern.mask().iter().filter(|&&m| m).count();
    if pattern.len() < 5 || concrete < 5 {
        return None;
    }
    if scan_code_unique(image, &pattern).ok() != Some(Rva(anchor_start)) {
        return None;
    }
    let offset = i32::try_from(byte_len).ok()?;
    let sig = Signature::FieldInsn {
        pattern: Some(pattern),
        string: None,
        type_name: None,
        slot: None,
        offset,
        insn_index,
        base_reg: Some(base_reg),
    };
    check_locators(
        image,
        TargetKind::FieldOffset,
        Rva(expected_offset),
        std::slice::from_ref(&sig),
    )
    .ok()
    .map(|()| sig)
}

fn propose_field_pattern_for_site(
    image: &PeImage<'_>,
    decoded: &DecodedFieldSite,
    expected_offset: u32,
) -> Option<(Signature, Option<String>)> {
    let k = decoded.prefix_insns.len();
    // Pass 1: anchor on unique bytes strictly at the function start [0..=b] before `site_rva`.
    for b in 0..k {
        let anchor_start = decoded.prefix_insns[0].0;
        let anchor_end = decoded.prefix_insns[b].0 + u32::from(decoded.prefix_insns[b].1);
        let Ok(insn_index) = u16::try_from(k - (b + 1)) else {
            continue;
        };
        if let Some(sig) = try_field_pattern_span(
            image,
            expected_offset,
            anchor_start,
            anchor_end,
            insn_index,
            decoded.base_reg,
        ) {
            return Some((sig, None));
        }
    }

    // Pass 2: anchor on shortest unique interior instruction window strictly before `site_rva`.
    let mut windows: Vec<(usize, usize, u32)> = Vec::new();
    for a in 1..k {
        for b in a..k {
            let start = decoded.prefix_insns[a].0;
            let end = decoded.prefix_insns[b].0 + u32::from(decoded.prefix_insns[b].1);
            let span = end.saturating_sub(start);
            if span >= 5 {
                windows.push((a, b, span));
            }
        }
    }
    windows.sort_by_key(|&(a, b, span)| (b - a, span, a));
    for (a, b, _) in windows {
        let anchor_start = decoded.prefix_insns[a].0;
        let anchor_end = decoded.prefix_insns[b].0 + u32::from(decoded.prefix_insns[b].1);
        let Ok(insn_index) = u16::try_from(k - (b + 1)) else {
            continue;
        };
        if let Some(sig) = try_field_pattern_span(
            image,
            expected_offset,
            anchor_start,
            anchor_end,
            insn_index,
            decoded.base_reg,
        ) {
            return Some((sig, None));
        }
    }

    // Pass 3 (last resort when fewer than 5 bytes precede `site_rva`): span across `site_rva`
    // while wildcarding the target instruction's displacement bytes.
    let rel_site = usize::try_from(decoded.site_rva - decoded.function_rva).ok()?;
    for total_len in [8usize, 12, 16, 24, 32] {
        if total_len < rel_site + usize::from(decoded.target_len) {
            continue;
        }
        let Some(code) = image.read(Rva(decoded.function_rva), total_len) else {
            continue;
        };
        let mut parts: Vec<String> = discover::wildcard_pattern(code)
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        parts.resize(total_len, "??".to_owned());
        if decoded.target_mem.disp_size > 0 {
            let d_off = rel_site + usize::from(decoded.target_mem.disp_offset);
            let d_len = usize::from(decoded.target_mem.disp_size);
            for p in parts.iter_mut().skip(d_off).take(d_len) {
                *p = "??".to_owned();
            }
        }
        while parts.last().is_some_and(|p| p == "??") {
            parts.pop();
        }
        let concrete = parts.iter().filter(|p| *p != "??").count();
        if parts.len() < 5 || concrete < 5 {
            continue;
        }
        let Ok(pattern) = BytePattern::parse(&parts.join(" ")) else {
            continue;
        };
        if scan_code_unique(image, &pattern).ok() != Some(Rva(decoded.function_rva)) {
            continue;
        }
        let sig = Signature::FieldInsn {
            pattern: Some(pattern),
            string: None,
            type_name: None,
            slot: None,
            offset: 0,
            insn_index: decoded.insn_index,
            base_reg: Some(decoded.base_reg),
        };
        if check_locators(
            image,
            TargetKind::FieldOffset,
            Rva(expected_offset),
            std::slice::from_ref(&sig),
        )
        .is_ok()
        {
            return Some((
                sig,
                Some(format!(
                    "pattern anchor for function 0x{:X} spans target site 0x{:X} (<5 prefix bytes); may not survive disp8<->disp32 shift",
                    decoded.function_rva, decoded.site_rva
                )),
            ));
        }
    }

    None
}

fn synthesize_single_field_site(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    expected_offset: u32,
    decoded: &DecodedFieldSite,
) -> Option<(Signature, Option<String>)> {
    // 1. Prefer RTTI VtableSlot anchor (resilient to both body rewrites and disp8<->disp32).
    if let Ok(Some((type_name, slot))) =
        find_unique_vtable_slot_indexed(image, index, Rva(decoded.function_rva))
    {
        let sig = Signature::FieldInsn {
            pattern: None,
            string: None,
            type_name: Some(type_name),
            slot: Some(slot),
            offset: 0,
            insn_index: decoded.insn_index,
            base_reg: Some(decoded.base_reg),
        };
        if check_locators(
            image,
            TargetKind::FieldOffset,
            Rva(expected_offset),
            std::slice::from_ref(&sig),
        )
        .is_ok()
        {
            return Some((sig, None));
        }
    }

    // 2. Prefer unique StringRef anchor.
    for (text, lea_rva) in
        find_unique_function_string_refs_indexed(image, index, Rva(decoded.function_rva))
    {
        let candidate = if lea_rva.0 <= decoded.site_rva {
            let mut steps = 0u16;
            let mut cur = lea_rva.0;
            let mut reached = false;
            for idx in 0..=MAX_FIELD_INSN_INDEX {
                if cur == decoded.site_rva {
                    steps = idx;
                    reached = true;
                    break;
                }
                if cur > decoded.site_rva {
                    break;
                }
                let Some(window) = read_code_window(image, cur) else {
                    break;
                };
                let Some(insn) = x64::decode_insn(window) else {
                    break;
                };
                let Some(next) = cur.checked_add(u32::from(insn.len)) else {
                    break;
                };
                cur = next;
            }
            if reached {
                Some((0i32, steps))
            } else {
                i32::try_from(i64::from(decoded.function_rva) - i64::from(lea_rva.0))
                    .ok()
                    .map(|off| (off, decoded.insn_index))
            }
        } else {
            i32::try_from(i64::from(decoded.function_rva) - i64::from(lea_rva.0))
                .ok()
                .map(|off| (off, decoded.insn_index))
        };

        if let Some((offset, insn_index)) = candidate {
            let sig = Signature::FieldInsn {
                pattern: None,
                string: Some(text),
                type_name: None,
                slot: None,
                offset,
                insn_index,
                base_reg: Some(decoded.base_reg),
            };
            if check_locators(
                image,
                TargetKind::FieldOffset,
                Rva(expected_offset),
                std::slice::from_ref(&sig),
            )
            .is_ok()
            {
                return Some((sig, None));
            }
        }
    }

    // 3. Prologue / pre-instruction Pattern anchor (never hardcoding target ModRM/disp bytes).
    propose_field_pattern_for_site(image, decoded, expected_offset)
}

/// Synthesizes orthogonal `FieldInsn` signatures for `expected_offset` across independent
/// accessing sites (`function_rva`, `site_rva`, `base_reg`).
///
/// Deduplicates by `function_rva`, decodes linearly with `sledgehammer_scan::x64::decode_insn`,
/// prefers `VtableSlot` > `StringRef` > pre-site `Pattern` anchors, and validates every
/// signature individually and together via [`crate::locator_review::check_locators`].
///
/// # Errors
/// Returns an error if `expected_offset` exceeds `MAX_FIELD_OFFSET`, no accessing site
/// produces a valid `FieldInsn` locator, or `check_locators` rejects the combined set.
pub fn synthesize_field_locators(
    image: &PeImage<'_>,
    catalog: &Catalog,
    expected_offset: u32,
    sites: &[FieldAccessSite],
) -> Result<SynthesizedLocators, String> {
    let index = SynthesisIndex::build(image, catalog);
    synthesize_field_locators_indexed(image, &index, expected_offset, sites)
}

/// Indexed variant of [`synthesize_field_locators`] reusing a precomputed [`SynthesisIndex`].
///
/// # Errors
/// Returns an error if `expected_offset` exceeds `MAX_FIELD_OFFSET`, no accessing site
/// produces a valid `FieldInsn` locator, or `check_locators` rejects the combined set.
pub fn synthesize_field_locators_indexed(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    expected_offset: u32,
    sites: &[FieldAccessSite],
) -> Result<SynthesizedLocators, String> {
    TargetKind::FieldOffset.check(image, Rva(expected_offset))?;
    if sites.is_empty() {
        return Err("no field access sites provided for synthesis".to_owned());
    }

    let mut seen_functions = BTreeSet::new();
    let mut synthesized: Vec<(AnchorMechanism, Signature)> = Vec::new();
    let mut warnings = Vec::new();

    for &site in sites {
        if seen_functions.contains(&site.function_rva) {
            continue;
        }
        let decoded = match decode_field_site(image, site, expected_offset) {
            Ok(d) => d,
            Err(err) => {
                warnings.push(err);
                continue;
            }
        };
        let Some((sig, maybe_warn)) =
            synthesize_single_field_site(image, index, expected_offset, &decoded)
        else {
            warnings.push(format!(
                "no unique FieldInsn anchor found for site 0x{:X} in function 0x{:X}",
                site.site_rva, site.function_rva
            ));
            continue;
        };
        if let Some(w) = maybe_warn {
            warnings.push(w);
        }
        seen_functions.insert(site.function_rva);
        synthesized.push((signature_mechanism(&sig), sig));
        if synthesized.len() >= MAX_FIELD_LOCATORS {
            break;
        }
    }

    if synthesized.is_empty() {
        return Err(format!(
            "no valid FieldInsn locator synthesized for field offset 0x{expected_offset:X}"
        ));
    }

    // Order most patch-resilient anchor modes first (VtableSlot, StringRef, Pattern).
    synthesized.sort_by_key(|(mech, _)| *mech);
    let signatures: Vec<Signature> = synthesized.into_iter().map(|(_, s)| s).collect();

    check_locators(
        image,
        TargetKind::FieldOffset,
        Rva(expected_offset),
        &signatures,
    )?;

    let orthogonal_kinds = count_orthogonal_kinds(&signatures);
    if signatures.len() < 2 {
        warnings.push(format!(
            "only {} independent accessing function produced a FieldInsn locator (recommended >= 2)",
            signatures.len()
        ));
    }
    if orthogonal_kinds < 2 {
        warnings.push(format!(
            "only {orthogonal_kinds} orthogonal locator kind synthesized for field offset (recommended >= 2)"
        ));
    }

    Ok(SynthesizedLocators {
        kind: TargetKind::FieldOffset,
        expected: Rva(expected_offset),
        signatures,
        orthogonal_kinds,
        warnings,
        icf_shared: false,
        recommended_hook: None,
    })
}

/// Synthesizes an unverified draft [`AnchorTable`] and per-ID orthogonality summary
/// for a batch of [`AnchorSynthesisRequest`] entries.
///
/// Emits a warning whenever an ID has fewer than 2 orthogonal locators, never populates
/// approved build offsets, and never marks entries verified.
///
/// # Errors
/// Returns an error if duplicate anchor IDs are supplied or the resulting draft table
/// fails structural validation.
pub fn synthesize_table_draft(
    image: &PeImage<'_>,
    catalog: &Catalog,
    requests: &[AnchorSynthesisRequest],
) -> Result<TableDraft, String> {
    let mut table = AnchorTable::new();
    let mut summaries = Vec::new();
    let mut failed = BTreeMap::new();
    let mut seen_ids = BTreeSet::new();
    let index = SynthesisIndex::build(image, catalog);

    for req in requests {
        if !seen_ids.insert(req.id.clone()) {
            return Err(format!(
                "duplicate anchor id '{}' in synthesis request",
                req.id
            ));
        }
        let synth_res = match req.kind {
            TargetKind::Function => {
                synthesize_function_locators_indexed(image, &index, req.expected)
            }
            TargetKind::FieldOffset => {
                synthesize_field_locators_indexed(image, &index, req.expected.0, &req.field_sites)
            }
            TargetKind::Data | TargetKind::Vtable => Err(format!(
                "automatic locator synthesis supports Function and FieldOffset, not {:?}",
                req.kind
            )),
        };

        match synth_res {
            Ok(synth) => {
                let mut anchor = Anchor::new(req.kind, synth.signatures.clone());
                anchor.icf_shared = synth.icf_shared;
                anchor.hook_mechanism = synth.recommended_hook;
                if !synth.icf_shared && req.kind == TargetKind::Function {
                    anchor.prologue = capture_prologue_invariant(image, req.expected);
                }
                table.anchors.insert(req.id.clone(), anchor);
                let mut warnings = synth.warnings;
                if synth.orthogonal_kinds < 2 && !warnings.iter().any(|w| w.contains("orthogonal"))
                {
                    warnings.push(format!(
                        "only {} orthogonal locator kind synthesized (recommended >= 2)",
                        synth.orthogonal_kinds
                    ));
                }
                summaries.push(AnchorDraftSummary {
                    id: req.id.clone(),
                    kind: req.kind,
                    expected: req.expected,
                    locator_count: synth.signatures.len(),
                    orthogonal_kinds: synth.orthogonal_kinds,
                    warnings,
                });
            }
            Err(err) => {
                failed.insert(req.id.clone(), err);
            }
        }
    }

    summaries.sort_by(|a, b| a.id.cmp(&b.id));
    table.validate().map_err(|e| e.to_string())?;

    Ok(TableDraft {
        verified: false,
        needs_review: true,
        table,
        summaries,
        failed,
    })
}
