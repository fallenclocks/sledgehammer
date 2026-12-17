//! Phase 3 object-graph recovery: RTTI seeding, struct layout aggregation,
//! bounded cross-function pointer/singleton propagation, ABI draft extraction,
//! and runtime harvest bridging (`sledgehammer.object-graph/1`).
//!
//! Every output in this module is a strictly static, unverified hypothesis
//! (`verified: false`). Results NEVER enter `observations.json` and NEVER
//! authorize bindings without independent runtime or human review.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::rtti::{enumerate_classes, undecorate_type_name, RttiClass};
use sledgehammer_scan::PeImage;

use crate::bindings::{AbiType, MAX_PARAMS};
use crate::callgraph::CallGraph;
use crate::contract::{Contract, Receiver, ReturnTransport, StateEffect};
use crate::ghidra::TargetRequest;
use crate::live::Harvest;
use crate::module_index::ModuleIndex;
use crate::naming::file_sha256;
use crate::structure_v2::{
    AccessKind, FunctionHypothesis, FunctionSignatureHypothesis, FunctionStatus, OwnerKind,
    SiteHypothesis, StructureBatch, ValueKind, MAX_FUNCTIONS,
};

/// Schema identifier for `object-graph` analysis reports.
pub const OBJECT_GRAPH_SCHEMA: &str = "sledgehammer.object-graph/1";

/// Schema identifier for `rtti-targets` target-seeding plans.
pub const RTTI_TARGETS_SCHEMA: &str = "sledgehammer.rtti-targets/1";

/// Default maximum vtable slots read per RTTI class.
pub const DEFAULT_MAX_SLOTS: u32 = 512;

/// Default bounded hop count for cross-function pointer/singleton propagation.
pub const DEFAULT_MAX_HOPS: u32 = 3;

/// Hard upper bound on propagation hops.
pub const MAX_ALLOWED_HOPS: u32 = 4;

/// Default maximum function targets emitted by RTTI seed extraction.
pub const DEFAULT_MAX_TARGET_FUNCTIONS: usize = 1024;

const EVIDENCE_STATIC_UNVERIFIED: &str = "static_hypothesis_unverified";

// ---------------------------------------------------------------------------
// P3.1 + P3.5: RTTI Class Hierarchy & Target Seeding
// ---------------------------------------------------------------------------

/// One RTTI class record extracted from disk PE RTTI or a runtime [`Harvest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassInfo {
    /// Readable (undecorated) class name, e.g. `"game::PlayerCharacter"`.
    pub name: String,
    /// Decorated MSVC RTTI name, e.g. `".?AVPlayerCharacter@game@@"`.
    pub decorated: String,
    /// Base class names in RTTI order (nearest base first).
    #[serde(default)]
    pub bases: Vec<String>,
    /// Vtable RVAs belonging to this class (primary vtable first).
    #[serde(default)]
    pub vtable_rvas: Vec<u32>,
    /// Primary vtable (`offset == 0`) slot index -> virtual method RVA.
    #[serde(default)]
    pub method_rvas: BTreeMap<u32, u32>,
    /// Primary vtable slot indices whose targets conflicted across merged vtables.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub conflicting_slots: BTreeSet<u32>,
}

/// Deterministic RTTI class hierarchy recovered from a PE image or runtime [`Harvest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassHierarchy {
    /// Classes indexed by readable canonical `class_name`.
    #[serde(default)]
    pub classes: BTreeMap<String, ClassInfo>,
    /// Lookup table mapping decorated MSVC RTTI names to canonical `class_name`.
    #[serde(default)]
    pub decorated_to_name: BTreeMap<String, String>,
}

/// Conflict note emitted when a virtual method RVA is shared by unrelated classes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttiSeedConflict {
    /// Virtual method entry RVA shared by incompatible classes.
    pub method_rva: u32,
    /// Classes whose primary vtables contain `method_rva`.
    pub classes: Vec<String>,
    /// Human-readable reason no `type_hint` was attached.
    pub detail: String,
}

/// Options controlling RTTI seed extraction (`rtti-targets`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RttiTargetOptions {
    /// Maximum vtable slots scanned per class (default `512`).
    pub max_slots: u32,
    /// Maximum target requests returned (`1..=50_000`, default `1024`).
    pub max_functions: usize,
    /// Whether to include direct callers of seeded virtual methods within `max_functions`.
    pub include_callers: bool,
}

impl Default for RttiTargetOptions {
    fn default() -> Self {
        Self {
            max_slots: DEFAULT_MAX_SLOTS,
            max_functions: DEFAULT_MAX_TARGET_FUNCTIONS,
            include_callers: true,
        }
    }
}

impl RttiTargetOptions {
    /// Validates option bounds before extraction.
    ///
    /// # Errors
    /// Returns an error if `max_slots == 0` or `max_functions` is outside `1..=50_000`.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_slots == 0 {
            return Err("max_slots must be at least 1".into());
        }
        if !(1..=MAX_FUNCTIONS).contains(&self.max_functions) {
            return Err(format!(
                "max_functions must be in 1..={MAX_FUNCTIONS} (got {})",
                self.max_functions
            ));
        }
        Ok(())
    }
}

/// Counts summary for [`RttiTargetPlan`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttiTargetCounts {
    /// Total RTTI classes in the hierarchy.
    pub classes: usize,
    /// Classes with at least one vtable.
    pub classes_with_vtables: usize,
    /// Virtual methods seeded with an unambiguous `{ 0: class_name }` hint.
    pub seeded_virtual_methods: usize,
    /// Virtual methods left unseeded because unrelated classes share the RVA.
    pub conflicted_virtual_methods: usize,
    /// Additional caller functions added from the call graph within budget.
    pub caller_targets_added: usize,
    /// Total `TargetRequest` entries in `targets`.
    pub total_targets: usize,
}

/// Output of [`rtti_targets_from_image`] or [`rtti_targets_from_harvest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RttiTargetPlan {
    /// Schema identifier (`"sledgehammer.rtti-targets/1"`).
    pub schema: String,
    /// Input provenance (`"pe_image"`, `"runtime_harvest"`, `"module_index"`, or `"image_and_harvest"`).
    pub source: String,
    /// Always `false`; RTTI seeds are static unverified hypotheses.
    pub verified: bool,
    /// Extracted RTTI class hierarchy.
    pub hierarchy: ClassHierarchy,
    /// Deterministic target list ready for `ghidra::run_cached` / `decompile --targets`.
    pub targets: Vec<TargetRequest>,
    /// Virtual methods shared across unrelated classes that were intentionally left unseeded.
    pub conflicts: Vec<RttiSeedConflict>,
    /// Caller RVAs added beyond direct vtable methods.
    pub caller_rvas: Vec<u32>,
    /// Aggregate summary counts.
    pub counts: RttiTargetCounts,
}

impl ClassHierarchy {
    /// Builds a [`ClassHierarchy`] from raw [`RttiClass`] records.
    ///
    /// Handles both decorated MSVC base names (`.?AVBase@@`) and readable names.
    #[must_use]
    pub fn from_rtti_classes(rtti_classes: &[RttiClass]) -> Self {
        let mut decorated_to_name = BTreeMap::<String, String>::new();
        let mut used_names = BTreeSet::<String>::new();
        let mut canonical_per_idx = Vec::with_capacity(rtti_classes.len());

        // Sort deterministically so disambiguation is order-independent.
        let mut sorted: Vec<&RttiClass> = rtti_classes.iter().collect();
        sorted.sort_by(|a, b| a.name.cmp(&b.name).then(a.decorated.cmp(&b.decorated)));

        for cls in &sorted {
            let preferred = if cls.name.trim().is_empty() {
                undecorate_type_name(&cls.decorated)
            } else {
                cls.name.trim().to_owned()
            };
            let canonical = if let Some(existing) = decorated_to_name.get(&cls.decorated) {
                existing.clone()
            } else if used_names.insert(preferred.clone()) {
                preferred
            } else {
                let disambiguated = format!("{preferred} ({})", cls.decorated);
                used_names.insert(disambiguated.clone());
                disambiguated
            };
            decorated_to_name.insert(cls.decorated.clone(), canonical.clone());
            canonical_per_idx.push(canonical);
        }

        let mut classes = BTreeMap::<String, ClassInfo>::new();
        for (cls, canonical) in sorted.into_iter().zip(canonical_per_idx) {
            let bases: Vec<String> = cls
                .bases
                .iter()
                .filter_map(|raw_base| {
                    let trimmed = raw_base.trim();
                    if trimmed.is_empty() {
                        return None;
                    }
                    let resolved = decorated_to_name
                        .get(trimmed)
                        .cloned()
                        .unwrap_or_else(|| undecorate_type_name(trimmed));
                    if resolved == canonical {
                        None
                    } else {
                        Some(resolved)
                    }
                })
                .collect();

            let mut ordered_vtables = cls.vtables.clone();
            ordered_vtables.sort_by_key(|v| (v.offset, v.rva.0));
            let mut vtable_rvas = Vec::new();
            for vt in &ordered_vtables {
                if !vtable_rvas.contains(&vt.rva.0) {
                    vtable_rvas.push(vt.rva.0);
                }
            }

            let mut method_rvas = BTreeMap::new();
            let mut conflicting_slots = BTreeSet::new();
            if let Some(primary_slots) = crate::catalog::vtable_slots(cls).remove(&0) {
                for (slot_idx, maybe_rva) in primary_slots.into_iter().enumerate() {
                    let slot = slot_idx as u32;
                    match maybe_rva {
                        Some(rva) if rva.0 != 0 => {
                            method_rvas.insert(slot, rva.0);
                        }
                        None => {
                            conflicting_slots.insert(slot);
                        }
                        _ => {}
                    }
                }
            }

            let entry = classes
                .entry(canonical.clone())
                .or_insert_with(|| ClassInfo {
                    name: canonical,
                    decorated: cls.decorated.clone(),
                    bases: Vec::new(),
                    vtable_rvas: Vec::new(),
                    method_rvas: BTreeMap::new(),
                    conflicting_slots: BTreeSet::new(),
                });

            if bases.len() > entry.bases.len() {
                entry.bases = bases;
            }
            for rva in vtable_rvas {
                if !entry.vtable_rvas.contains(&rva) {
                    entry.vtable_rvas.push(rva);
                }
            }
            for (slot, rva) in method_rvas {
                if entry.conflicting_slots.contains(&slot) {
                    continue;
                }
                if let Some(&prev) = entry.method_rvas.get(&slot) {
                    if prev != rva {
                        entry.method_rvas.remove(&slot);
                        entry.conflicting_slots.insert(slot);
                    }
                } else {
                    entry.method_rvas.insert(slot, rva);
                }
            }
            entry.conflicting_slots.extend(conflicting_slots);
        }

        Self {
            classes,
            decorated_to_name,
        }
    }

    /// Resolves a class name from canonical name, decorated RTTI name, or unique simple name.
    #[must_use]
    pub fn resolve_name(&self, raw: &str) -> Option<&str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some((canonical, _)) = self.classes.get_key_value(trimmed) {
            return Some(canonical.as_str());
        }
        if let Some(canonical) = self.decorated_to_name.get(trimmed) {
            return Some(canonical.as_str());
        }
        let undec = undecorate_type_name(trimmed);
        if let Some((canonical, _)) = self.classes.get_key_value(&undec) {
            return Some(canonical.as_str());
        }
        let mut simple_matches = self
            .classes
            .keys()
            .filter(|name| name.rsplit("::").next() == Some(trimmed));
        let first = simple_matches.next()?;
        if simple_matches.next().is_some() {
            return None;
        }
        Some(first.as_str())
    }

    /// Returns all transitive ancestor class names of `class_name` in nearest-first BFS order.
    ///
    /// Cycles in malformed RTTI data terminate safely via a visited set.
    #[must_use]
    pub fn ancestors(&self, class_name: &str) -> Vec<String> {
        let start = self
            .resolve_name(class_name)
            .unwrap_or(class_name)
            .to_owned();
        let mut visited = BTreeSet::from([start.clone()]);
        let mut queue = VecDeque::new();
        let mut out = Vec::new();
        if let Some(info) = self.classes.get(&start) {
            for base in &info.bases {
                if visited.insert(base.clone()) {
                    queue.push_back(base.clone());
                }
            }
        }
        while let Some(cur) = queue.pop_front() {
            out.push(cur.clone());
            if let Some(info) = self.classes.get(&cur) {
                for base in &info.bases {
                    if visited.insert(base.clone()) {
                        queue.push_back(base.clone());
                    }
                }
            }
        }
        out
    }

    /// Returns `true` when `derived` strictly derives from `base` in this RTTI hierarchy.
    #[must_use]
    pub fn is_derived_from(&self, derived: &str, base: &str) -> bool {
        let d = self.resolve_name(derived).unwrap_or(derived);
        let b = self.resolve_name(base).unwrap_or(base);
        d != b && self.ancestors(d).iter().any(|anc| anc == b)
    }

    /// Returns `base` plus every known class in this hierarchy that inherits from `base`,
    /// in deterministic canonical name order.
    #[must_use]
    pub fn derived_classes(&self, base: &str) -> Vec<String> {
        let canonical = self.resolve_name(base).unwrap_or(base);
        let mut out = BTreeSet::new();
        if self.classes.contains_key(canonical) {
            out.insert(canonical.to_owned());
        }
        for name in self.classes.keys() {
            if self.is_derived_from(name, canonical) {
                out.insert(name.clone());
            }
        }
        out.into_iter().collect()
    }

    /// Resolves a virtual call on `class_name` at primary-vtable `slot` to the set of
    /// known method RVAs across `class_name` and all of its known derived classes.
    #[must_use]
    pub fn resolve_virtual_slot_targets(&self, class_name: &str, slot: u32) -> BTreeSet<u32> {
        let mut targets = BTreeSet::new();
        for cls_name in self.derived_classes(class_name) {
            if let Some(info) = self.classes.get(&cls_name) {
                if let Some(&rva) = info.method_rvas.get(&slot) {
                    if rva != 0 {
                        targets.insert(rva);
                    }
                }
            }
        }
        targets
    }

    /// Resolves RTTI virtual method owners where a single base class in `owners` is an
    /// ancestor of every other owner in `owners` (unchanged vtable slot inheritance across
    /// one or more derived classes). Returns `Err(sorted_owners)` if unrelated or
    /// sibling-only classes share the RVA without a common owning base in `owners`.
    pub(crate) fn resolve_most_base_owner(
        &self,
        owners: &BTreeSet<String>,
    ) -> Result<String, Vec<String>> {
        if owners.is_empty() {
            return Err(Vec::new());
        }
        let ordered: Vec<String> = owners.iter().cloned().collect();
        if ordered.len() == 1 {
            return Ok(ordered.into_iter().next().unwrap_or_default());
        }
        let roots: Vec<String> = ordered
            .iter()
            .filter(|candidate| {
                ordered
                    .iter()
                    .all(|other| *other == **candidate || self.is_derived_from(other, candidate))
            })
            .cloned()
            .collect();
        if roots.len() == 1 {
            Ok(roots.into_iter().next().unwrap_or_default())
        } else {
            Err(ordered)
        }
    }

    /// Resolves a non-empty type set if and only if all types form a valid single-chain
    /// inheritance relationship with a unique most-base member inside `types`.
    ///
    /// If any pair `(a, b)` in `types` has neither deriving from the other (for example
    /// `Player` and `Horse`, or two unrelated classes), returns `Err(sorted_types)` so
    /// P3.3 propagation fails closed.
    pub(crate) fn resolve_type_set(&self, types: &BTreeSet<String>) -> Result<String, Vec<String>> {
        if types.is_empty() {
            return Err(Vec::new());
        }
        if types.len() == 1 {
            return Ok(types.iter().next().cloned().unwrap_or_default());
        }
        let ordered: Vec<String> = types.iter().cloned().collect();
        for (idx, a) in ordered.iter().enumerate() {
            for b in &ordered[idx + 1..] {
                if !self.is_derived_from(a, b) && !self.is_derived_from(b, a) {
                    return Err(ordered);
                }
            }
        }
        self.resolve_most_base_owner(types)
    }

    /// Computes unambiguous `method_rva -> most_base_class_name` seeds plus conflict notes.
    #[must_use]
    pub fn resolve_virtual_method_owners(&self) -> (BTreeMap<u32, String>, Vec<RttiSeedConflict>) {
        let mut by_method = BTreeMap::<u32, BTreeSet<String>>::new();
        for (class_name, info) in &self.classes {
            for &method_rva in info.method_rvas.values() {
                by_method
                    .entry(method_rva)
                    .or_default()
                    .insert(class_name.clone());
            }
        }

        let mut owners = BTreeMap::new();
        let mut conflicts = Vec::new();
        for (method_rva, class_set) in by_method {
            match self.resolve_most_base_owner(&class_set) {
                Ok(base_owner) => {
                    owners.insert(method_rva, base_owner);
                }
                Err(classes) => {
                    conflicts.push(RttiSeedConflict {
                        method_rva,
                        classes,
                        detail: "virtual method RVA is shared across classes with no single base-to-derived inheritance relation; left unseeded".to_owned(),
                    });
                }
            }
        }
        (owners, conflicts)
    }
}

/// Extracts [`RttiTargetPlan`] from a parsed disk or mapped [`PeImage`].
///
/// Uses [`enumerate_classes`](sledgehammer_scan::enumerate_classes) and [`CallGraph::build`]
/// when `options.include_callers` is enabled.
///
/// # Errors
/// Returns an error if `options` fail validation.
pub fn rtti_targets_from_image(
    image: &PeImage<'_>,
    options: &RttiTargetOptions,
) -> Result<RttiTargetPlan, String> {
    options.validate()?;
    let classes = enumerate_classes(image, options.max_slots);
    let hierarchy = ClassHierarchy::from_rtti_classes(&classes);
    let graph = options.include_callers.then(|| CallGraph::build(image));
    Ok(build_rtti_target_plan(
        hierarchy,
        graph.as_ref(),
        "pe_image",
        options,
    ))
}

/// Extracts [`RttiTargetPlan`] from a runtime [`Harvest`] without touching disk EXE code.
///
/// This enables the P3.5 scrambled-binary workflow (for example RDR2) using only
/// `harvest.catalog.classes` and `harvest.graph`.
///
/// # Errors
/// Returns an error if `options` or `harvest.check` fail validation.
pub fn rtti_targets_from_harvest(
    harvest: &Harvest,
    options: &RttiTargetOptions,
) -> Result<RttiTargetPlan, String> {
    options.validate()?;
    harvest.check(&harvest.exe_sha256)?;
    let hierarchy = ClassHierarchy::from_rtti_classes(&harvest.catalog.classes);
    let graph = options.include_callers.then(|| harvest.call_graph());
    Ok(build_rtti_target_plan(
        hierarchy,
        graph.as_ref(),
        "runtime_harvest",
        options,
    ))
}

/// Extracts [`RttiTargetPlan`] from an indexed [`ModuleIndex`].
///
/// # Errors
/// Returns an error if `options` or the embedded harvest fail validation.
pub fn rtti_targets_from_module_index(
    index: &ModuleIndex,
    options: &RttiTargetOptions,
) -> Result<RttiTargetPlan, String> {
    let mut plan = rtti_targets_from_harvest(&index.harvest, options)?;
    plan.source = "module_index".to_owned();
    Ok(plan)
}

fn build_rtti_target_plan(
    hierarchy: ClassHierarchy,
    graph: Option<&CallGraph>,
    source: &str,
    options: &RttiTargetOptions,
) -> RttiTargetPlan {
    let (owners, conflicts) = hierarchy.resolve_virtual_method_owners();
    let conflict_rvas: BTreeSet<u32> = conflicts.iter().map(|c| c.method_rva).collect();

    let mut targets_map = BTreeMap::<u32, TargetRequest>::new();
    // Prioritize seeded virtual methods first within max_functions.
    for (&method_rva, class_name) in &owners {
        if targets_map.len() >= options.max_functions {
            break;
        }
        let mut type_hints = BTreeMap::new();
        type_hints.insert(0, class_name.clone());
        targets_map.insert(
            method_rva,
            TargetRequest::with_hints(method_rva, type_hints),
        );
    }

    // Add unseeded conflicted virtual methods if budget remains.
    for &method_rva in &conflict_rvas {
        if targets_map.len() >= options.max_functions {
            break;
        }
        targets_map
            .entry(method_rva)
            .or_insert_with(|| TargetRequest::new(method_rva));
    }

    let mut caller_rvas = Vec::new();
    if options.include_callers && targets_map.len() < options.max_functions {
        if let Some(cg) = graph {
            let mut caller_scores = BTreeMap::<u32, usize>::new();
            for &method_rva in owners.keys() {
                for caller in cg.callers(sledgehammer_scan::Rva(method_rva)) {
                    if !targets_map.contains_key(&caller.0) {
                        *caller_scores.entry(caller.0).or_default() += 1;
                    }
                }
            }
            let mut ranked: Vec<(u32, usize)> = caller_scores.into_iter().collect();
            ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            for (caller_rva, _) in ranked {
                if targets_map.len() >= options.max_functions {
                    break;
                }
                targets_map.insert(caller_rva, TargetRequest::new(caller_rva));
                caller_rvas.push(caller_rva);
            }
            caller_rvas.sort_unstable();
        }
    }

    let targets: Vec<TargetRequest> = targets_map.into_values().collect();
    let counts = RttiTargetCounts {
        classes: hierarchy.classes.len(),
        classes_with_vtables: hierarchy
            .classes
            .values()
            .filter(|c| !c.vtable_rvas.is_empty())
            .count(),
        seeded_virtual_methods: owners.len(),
        conflicted_virtual_methods: conflicts.len(),
        caller_targets_added: caller_rvas.len(),
        total_targets: targets.len(),
    };

    RttiTargetPlan {
        schema: RTTI_TARGETS_SCHEMA.to_owned(),
        source: source.to_owned(),
        verified: false,
        hierarchy,
        targets,
        conflicts,
        caller_rvas,
        counts,
    }
}

// ---------------------------------------------------------------------------
// P3.3: Cross-Function Pointer & Singleton Propagation
// ---------------------------------------------------------------------------

/// One call-site piece of static evidence supporting a global or pointer-edge type link.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropagationEvidence {
    /// Function containing the call instruction.
    pub caller_rva: u32,
    /// RVA of the call instruction.
    pub call_site_rva: u32,
    /// Direct callee function RVA.
    pub callee_rva: u32,
    /// Zero-based argument slot passed to `callee_rva`.
    pub arg_index: u32,
    /// Propagation hop distance from the RTTI/anchor seed (`>= 1`).
    pub hop: u32,
    /// Resolved unambiguous type name expected at `(callee_rva, arg_index)`.
    pub target_type: String,
}

/// Static hypothesis identifying a global singleton or static data slot's pointee/instance type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobalCandidate {
    /// Non-code PE data RVA.
    pub global_rva: u32,
    /// Intermediate pointer dereference offsets from `global_rva`.
    #[serde(default)]
    pub deref_path: Vec<i64>,
    /// Final signed byte displacement after dereferences.
    pub offset: i64,
    /// Whether at least one memory dereference occurred from `global_rva`.
    pub is_deref: bool,
    /// All candidate target types observed reaching this global slot.
    pub candidate_types: BTreeSet<String>,
    /// Unambiguous resolved type (or most-base chain root), `None` on conflict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_type: Option<String>,
    /// `true` when incompatible unrelated types collided here (fail-closed).
    pub conflicting: bool,
    /// Earliest propagation hop at which this global slot was typed.
    pub hop: u32,
    /// Supporting call sites.
    pub call_sites: Vec<PropagationEvidence>,
}

/// Static hypothesis identifying a `ClassA + offset -> ClassB*` pointer/embedded field edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointerEdge {
    /// Owning struct/class name.
    pub owner_type: String,
    /// Intermediate pointer dereference offsets from `owner_type`.
    #[serde(default)]
    pub deref_path: Vec<i64>,
    /// Final signed byte offset.
    pub offset: i64,
    /// `true` for a dereferenced pointer field; `false` for an embedded subobject address.
    pub is_deref: bool,
    /// All candidate target types observed through this edge.
    pub target_types: BTreeSet<String>,
    /// Unambiguous resolved target type, `None` on conflict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_target: Option<String>,
    /// `true` when incompatible unrelated target types collided on this edge (fail-closed).
    pub conflicting: bool,
    /// Earliest propagation hop at which this edge was discovered.
    pub hop: u32,
    /// Supporting call sites.
    pub call_sites: Vec<PropagationEvidence>,
}

/// Static parameter-type hypothesis produced by seeding or cross-function propagation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamTypeHypothesis {
    /// Target function entry RVA.
    pub fn_rva: u32,
    /// Zero-based parameter slot.
    pub param_index: u32,
    /// Candidate class names accumulated for `(fn_rva, param_index)`.
    pub candidate_types: BTreeSet<String>,
    /// Unambiguous resolved type, `None` when conflicting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_type: Option<String>,
    /// `true` when incompatible unrelated types collided (blocks further propagation).
    pub conflicting: bool,
    /// Origin tag (`"rtti_vtable"`, `"seed_anchor"`, `"propagated"`, or `"conflict"`).
    pub seed_source: String,
    /// Minimum hop distance from a seed (`0` for seeds).
    pub hop: u32,
}

/// Diagnostic record for any fail-closed type conflict encountered during propagation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropagationConflict {
    /// Conflict target kind (`"param"`, `"global"`, or `"pointer_edge"`).
    pub subject_kind: String,
    /// Canonical key describing the conflicting slot.
    pub subject: String,
    /// Conflicting candidate class names.
    pub candidate_types: Vec<String>,
    /// Hop at which the conflict occurred.
    pub hop: u32,
    /// Explanation of why propagation stopped.
    pub detail: String,
}

/// Bounded cross-function pointer and singleton propagation output (P3.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropagationReport {
    /// Configured maximum propagation hops (`<= 4`).
    pub max_hops: u32,
    /// Number of hops executed.
    pub hops_run: u32,
    /// Per-function parameter type hypotheses.
    pub param_types: Vec<ParamTypeHypothesis>,
    /// Discovered global singleton / static data candidates.
    pub globals: Vec<GlobalCandidate>,
    /// Discovered `Owner + offset -> Target*` class graph edges.
    pub pointer_edges: Vec<PointerEdge>,
    /// Explicit conflict records where propagation stopped fail-closed.
    pub conflicts: Vec<PropagationConflict>,
}

impl PropagationReport {
    /// Returns the unambiguous non-conflicting type for `(fn_rva, param_index)`, if any.
    #[must_use]
    pub fn resolved_param(&self, fn_rva: u32, param_index: u32) -> Option<&str> {
        self.param_types
            .iter()
            .find(|p| p.fn_rva == fn_rva && p.param_index == param_index && !p.conflicting)
            .and_then(|p| p.resolved_type.as_deref())
    }

    /// Returns `true` when propagation marked `(fn_rva, param_index)` as conflicting.
    #[must_use]
    pub fn is_conflicting(&self, fn_rva: u32, param_index: u32) -> bool {
        self.param_types
            .iter()
            .any(|p| p.fn_rva == fn_rva && p.param_index == param_index && p.conflicting)
    }
}

#[derive(Debug, Clone)]
struct ParamState {
    seeded_types: BTreeSet<String>,
    propagated_types: BTreeSet<String>,
    resolved: Option<String>,
    conflicting: bool,
    hop: u32,
    seed_source: String,
}

impl ParamState {
    fn all_candidates(&self) -> BTreeSet<String> {
        self.seeded_types
            .union(&self.propagated_types)
            .cloned()
            .collect()
    }

    fn recompute(&mut self, hierarchy: &ClassHierarchy) {
        if self.conflicting {
            self.resolved = None;
            self.seed_source = "conflict".to_owned();
            return;
        }
        let all = self.all_candidates();
        if all.is_empty() {
            self.resolved = None;
            return;
        }
        // Check pairwise comparability across every candidate (seed + propagated).
        if hierarchy.resolve_type_set(&all).is_err() {
            self.conflicting = true;
            self.resolved = None;
            self.seed_source = "conflict".to_owned();
            return;
        }
        // If explicitly seeded (RTTI or seed_anchor), retain the seed's own specificity
        // when incoming propagated requirements are base classes (e.g. Player calling Base::GetPos).
        if !self.seeded_types.is_empty() {
            match hierarchy.resolve_type_set(&self.seeded_types) {
                Ok(seed_resolved) => {
                    self.resolved = Some(seed_resolved);
                }
                Err(_) => {
                    self.conflicting = true;
                    self.resolved = None;
                    self.seed_source = "conflict".to_owned();
                }
            }
        } else {
            match hierarchy.resolve_type_set(&self.propagated_types) {
                Ok(prop_resolved) => {
                    self.resolved = Some(prop_resolved);
                }
                Err(_) => {
                    self.conflicting = true;
                    self.resolved = None;
                    self.seed_source = "conflict".to_owned();
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct GlobalKey {
    global_rva: u32,
    deref_path: Vec<i64>,
    offset: i64,
    is_deref: bool,
}

#[derive(Debug, Clone)]
struct GlobalAccum {
    candidate_types: BTreeSet<String>,
    resolved_type: Option<String>,
    conflicting: bool,
    hop: u32,
    call_sites: BTreeSet<PropagationEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct EdgeKey {
    owner_type: String,
    deref_path: Vec<i64>,
    offset: i64,
    is_deref: bool,
}

#[derive(Debug, Clone)]
struct EdgeAccum {
    target_types: BTreeSet<String>,
    resolved_target: Option<String>,
    conflicting: bool,
    hop: u32,
    call_sites: BTreeSet<PropagationEvidence>,
}

/// Runs bounded fixed-point pointer and singleton propagation across `batch` (P3.3).
///
/// Seeds `(fn_rva, 0)` from RTTI primary vtable owners (`most_base` where unambiguous)
/// plus explicit `seed_anchors`, then propagates across `source_kind` (`"param"`,
/// `"param_field"`, `"global"`, `"global_deref"`) up to `max_hops` (`<= 4`).
///
/// # Errors
/// Returns an error if `max_hops > 4` or `batch` fails structural validation.
pub fn propagate_pointers(
    hierarchy: &ClassHierarchy,
    batch: &StructureBatch,
    seed_anchors: &[(u32, u32, String)],
    max_hops: u32,
) -> Result<PropagationReport, String> {
    if max_hops > MAX_ALLOWED_HOPS {
        return Err(format!(
            "max_hops must be <= {MAX_ALLOWED_HOPS} (got {max_hops})"
        ));
    }
    batch.validate_structural()?;

    let (rtti_owners, _) = hierarchy.resolve_virtual_method_owners();
    let mut param_states = BTreeMap::<(u32, u32), ParamState>::new();

    for (fn_rva, class_name) in rtti_owners {
        let state = param_states
            .entry((fn_rva, 0))
            .or_insert_with(|| ParamState {
                seeded_types: BTreeSet::new(),
                propagated_types: BTreeSet::new(),
                resolved: None,
                conflicting: false,
                hop: 0,
                seed_source: "rtti_vtable".to_owned(),
            });
        state.seeded_types.insert(class_name);
        state.recompute(hierarchy);
    }

    for (fn_rva, param_idx, raw_type) in seed_anchors {
        let trimmed = raw_type.trim();
        if trimmed.is_empty() {
            continue;
        }
        let canonical = hierarchy
            .resolve_name(trimmed)
            .map_or_else(|| trimmed.to_owned(), str::to_owned);
        let state = param_states
            .entry((*fn_rva, *param_idx))
            .or_insert_with(|| ParamState {
                seeded_types: BTreeSet::new(),
                propagated_types: BTreeSet::new(),
                resolved: None,
                conflicting: false,
                hop: 0,
                seed_source: "seed_anchor".to_owned(),
            });
        if state.seed_source != "rtti_vtable" && !state.conflicting {
            state.seed_source = "seed_anchor".to_owned();
        }
        state.seeded_types.insert(canonical);
        state.recompute(hierarchy);
    }

    let ok_functions: Vec<&FunctionHypothesis> = {
        let mut list: Vec<&FunctionHypothesis> = batch
            .functions
            .iter()
            .filter(|f| f.status == FunctionStatus::Ok)
            .collect();
        list.sort_by_key(|f| f.entry_rva);
        list
    };

    // Snapshot initial hop-0 seeds and sticky conflict states.
    let mut seed_states = param_states;
    let mut ever_conflicted: BTreeMap<(u32, u32), ParamState> = seed_states
        .iter()
        .filter(|(_, s)| s.conflicting)
        .map(|(&k, s)| (k, s.clone()))
        .collect();
    // Outer fixed-point: whenever any node newly enters `ever_conflicted`, reset all
    // non-conflicted nodes back to hop-0 seeds and cleanly re-run hops 1..=max_hops while
    // skipping `ever_conflicted` nodes. This prevents ghost types in cycles (B <-> C) and
    // enforces exact `hop <= max_hops`.
    let (param_states, hops_run) = loop {
        let mut working = BTreeMap::<(u32, u32), ParamState>::new();
        for (&k, s) in &seed_states {
            if !ever_conflicted.contains_key(&k) {
                working.insert(k, s.clone());
            }
        }
        for (&k, s) in &ever_conflicted {
            working.insert(k, s.clone());
        }

        let mut pass_hops = 0u32;
        let mut new_conflict = false;

        for hop in 1..=max_hops {
            pass_hops = hop;
            let snapshot = working.clone();
            let mut changed = false;
            let mut next_propagated = BTreeMap::<(u32, u32), (BTreeSet<String>, u32)>::new();

            for func in &ok_functions {
                for call in &func.calls {
                    let Some(callee_rva) = call.callee_rva else {
                        continue;
                    };
                    for arg in &call.arg_flows {
                        if arg.source_kind != "param"
                            || !arg.deref_path.is_empty()
                            || arg.offset != 0
                            || arg.is_deref
                        {
                            continue;
                        }
                        let Some(caller_param) = arg.param_index else {
                            continue;
                        };
                        let callee_key = (callee_rva, arg.arg_index);
                        let caller_key = (func.entry_rva, caller_param);

                        // Direction 1 (callee -> caller): typed callee parameter informs caller param.
                        if let Some(callee_state) = snapshot.get(&callee_key) {
                            if !callee_state.conflicting
                                && !ever_conflicted.contains_key(&callee_key)
                                && !ever_conflicted.contains_key(&caller_key)
                            {
                                if let Some(ref target_type) = callee_state.resolved {
                                    let candidate_hop = callee_state.hop.saturating_add(1);
                                    if candidate_hop <= max_hops {
                                        let entry = next_propagated
                                            .entry(caller_key)
                                            .or_insert_with(|| (BTreeSet::new(), candidate_hop));
                                        entry.0.insert(target_type.clone());
                                        entry.1 = entry.1.min(candidate_hop);
                                    }
                                }
                            }
                        }

                        // Direction 2 (caller -> callee): typed caller argument informs direct callee param.
                        if let Some(caller_state) = snapshot.get(&caller_key) {
                            if !caller_state.conflicting
                                && !ever_conflicted.contains_key(&caller_key)
                                && !ever_conflicted.contains_key(&callee_key)
                            {
                                if let Some(ref source_type) = caller_state.resolved {
                                    let candidate_hop = caller_state.hop.saturating_add(1);
                                    if candidate_hop <= max_hops {
                                        let entry = next_propagated
                                            .entry(callee_key)
                                            .or_insert_with(|| (BTreeSet::new(), candidate_hop));
                                        entry.0.insert(source_type.clone());
                                        entry.1 = entry.1.min(candidate_hop);
                                    }
                                }
                            }
                        }
                    }
                }
            }

            let mut all_keys: BTreeSet<(u32, u32)> = working.keys().copied().collect();
            all_keys.extend(next_propagated.keys().copied());

            for key in all_keys {
                if ever_conflicted.contains_key(&key) {
                    continue;
                }
                let (new_props, min_hop) = next_propagated
                    .remove(&key)
                    .unwrap_or_else(|| (BTreeSet::new(), hop));
                let state = working.entry(key).or_insert_with(|| ParamState {
                    seeded_types: BTreeSet::new(),
                    propagated_types: BTreeSet::new(),
                    resolved: None,
                    conflicting: false,
                    hop: min_hop,
                    seed_source: "propagated".to_owned(),
                });
                if state.propagated_types != new_props {
                    state.propagated_types = new_props;
                    if state.seeded_types.is_empty() {
                        state.hop = min_hop;
                    }
                    changed = true;
                }
                let prev_resolved = state.resolved.clone();
                state.recompute(hierarchy);
                if state.conflicting {
                    ever_conflicted.insert(key, state.clone());
                    if let Some(seed_state) = seed_states.get_mut(&key) {
                        seed_state.conflicting = true;
                        seed_state.resolved = None;
                        seed_state.seed_source = "conflict".to_owned();
                    }
                    new_conflict = true;
                    changed = true;
                } else if state.resolved != prev_resolved {
                    changed = true;
                }
            }

            if !changed {
                break;
            }
        }

        if !new_conflict {
            working.retain(|_, s| {
                !s.seeded_types.is_empty() || !s.propagated_types.is_empty() || s.conflicting
            });
            break (working, pass_hops);
        }
    };

    // Collect GlobalCandidate and PointerEdge records from converged non-conflicting callees.
    let mut globals_map = BTreeMap::<GlobalKey, GlobalAccum>::new();
    let mut edges_map = BTreeMap::<EdgeKey, EdgeAccum>::new();

    for func in &ok_functions {
        for call in &func.calls {
            let Some(callee_rva) = call.callee_rva else {
                continue;
            };
            for arg in &call.arg_flows {
                let Some(callee_state) = param_states.get(&(callee_rva, arg.arg_index)) else {
                    continue;
                };
                if callee_state.conflicting {
                    continue;
                }
                let Some(ref target_type) = callee_state.resolved else {
                    continue;
                };
                let evidence_hop = callee_state.hop.saturating_add(1);
                if evidence_hop > max_hops {
                    continue;
                }
                let ev = PropagationEvidence {
                    caller_rva: func.entry_rva,
                    call_site_rva: call.site_rva,
                    callee_rva,
                    arg_index: arg.arg_index,
                    hop: evidence_hop,
                    target_type: target_type.clone(),
                };

                match arg.source_kind.as_str() {
                    "global" | "global_deref" => {
                        let Some(global_rva) = arg.global_rva else {
                            continue;
                        };
                        let gkey = GlobalKey {
                            global_rva,
                            deref_path: arg.deref_path.clone(),
                            offset: arg.offset,
                            is_deref: arg.is_deref || arg.source_kind == "global_deref",
                        };
                        let gacc = globals_map.entry(gkey).or_insert_with(|| GlobalAccum {
                            candidate_types: BTreeSet::new(),
                            resolved_type: None,
                            conflicting: false,
                            hop: evidence_hop,
                            call_sites: BTreeSet::new(),
                        });
                        gacc.hop = gacc.hop.min(evidence_hop);
                        gacc.candidate_types.insert(target_type.clone());
                        gacc.call_sites.insert(ev);
                    }
                    "param_field" | "param"
                        if arg.source_kind == "param_field"
                            || !arg.deref_path.is_empty()
                            || arg.offset != 0
                            || arg.is_deref =>
                    {
                        let Some(caller_param_idx) = arg.param_index else {
                            continue;
                        };
                        let Some(owner_state) =
                            param_states.get(&(func.entry_rva, caller_param_idx))
                        else {
                            continue;
                        };
                        if owner_state.conflicting {
                            continue;
                        }
                        let Some(ref owner_type) = owner_state.resolved else {
                            continue;
                        };
                        let edge_hop = evidence_hop.max(owner_state.hop.saturating_add(1));
                        if edge_hop > max_hops {
                            continue;
                        }
                        let ekey = EdgeKey {
                            owner_type: owner_type.clone(),
                            deref_path: arg.deref_path.clone(),
                            offset: arg.offset,
                            is_deref: arg.is_deref,
                        };
                        let eacc = edges_map.entry(ekey).or_insert_with(|| EdgeAccum {
                            target_types: BTreeSet::new(),
                            resolved_target: None,
                            conflicting: false,
                            hop: edge_hop,
                            call_sites: BTreeSet::new(),
                        });
                        eacc.hop = eacc.hop.min(edge_hop);
                        eacc.target_types.insert(target_type.clone());
                        eacc.call_sites.insert(ev);
                    }
                    _ => {}
                }
            }
        }
    }

    // Resolve each GlobalCandidate first (needed for global -> field -> method chains).
    for gacc in globals_map.values_mut() {
        match hierarchy.resolve_type_set(&gacc.candidate_types) {
            Ok(resolved) => {
                gacc.resolved_type = Some(resolved);
                gacc.conflicting = false;
            }
            Err(_) => {
                gacc.resolved_type = None;
                gacc.conflicting = true;
            }
        }
    }

    // Handle global -> field -> method chains:
    // If prefix (global_rva, prefix_path) resolves unambiguously to OwnerA, and a deeper
    // access on the same global_rva resolves to TargetB (or conflicts), synthesize the
    // corresponding PointerEdge on OwnerA.
    let resolved_globals: Vec<(GlobalKey, String, u32)> = globals_map
        .iter()
        .filter_map(|(k, v)| {
            (!v.conflicting)
                .then_some(v.resolved_type.as_ref())
                .flatten()
                .map(|t| (k.clone(), t.clone(), v.hop))
        })
        .collect();

    let all_globals_snapshot: Vec<(GlobalKey, GlobalAccum)> = globals_map
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    for (prefix_key, owner_type, prefix_hop) in &resolved_globals {
        for (child_key, child_acc) in &all_globals_snapshot {
            if prefix_key.global_rva != child_key.global_rva || prefix_key == child_key {
                continue;
            }
            let Some((suffix_path, suffix_offset, suffix_is_deref)) =
                derive_global_field_suffix(prefix_key, child_key)
            else {
                continue;
            };
            let edge_hop = child_acc.hop.max(*prefix_hop);
            let ekey = EdgeKey {
                owner_type: owner_type.clone(),
                deref_path: suffix_path,
                offset: suffix_offset,
                is_deref: suffix_is_deref,
            };
            let eacc = edges_map.entry(ekey).or_insert_with(|| EdgeAccum {
                target_types: BTreeSet::new(),
                resolved_target: None,
                conflicting: false,
                hop: edge_hop,
                call_sites: BTreeSet::new(),
            });
            eacc.hop = eacc.hop.min(edge_hop);
            eacc.target_types
                .extend(child_acc.candidate_types.iter().cloned());
            eacc.call_sites.extend(child_acc.call_sites.iter().cloned());
        }
    }

    // Resolve all PointerEdges fail-closed.
    for eacc in edges_map.values_mut() {
        match hierarchy.resolve_type_set(&eacc.target_types) {
            Ok(resolved) => {
                eacc.resolved_target = Some(resolved);
                eacc.conflicting = false;
            }
            Err(_) => {
                eacc.resolved_target = None;
                eacc.conflicting = true;
            }
        }
    }

    // Build sorted final vectors & conflict diagnostics.
    let mut conflicts = Vec::new();
    let mut param_types = Vec::with_capacity(param_states.len());
    for ((fn_rva, param_index), state) in param_states {
        let candidates = state.all_candidates();
        if state.conflicting {
            conflicts.push(PropagationConflict {
                subject_kind: "param".to_owned(),
                subject: format!("fn+0x{fn_rva:X}:param{param_index}"),
                candidate_types: candidates.iter().cloned().collect(),
                hop: state.hop,
                detail: "incompatible unrelated types accumulated at function parameter; propagation stopped".to_owned(),
            });
        }
        param_types.push(ParamTypeHypothesis {
            fn_rva,
            param_index,
            candidate_types: candidates,
            resolved_type: state.resolved,
            conflicting: state.conflicting,
            seed_source: state.seed_source,
            hop: state.hop,
        });
    }

    let mut globals = Vec::with_capacity(globals_map.len());
    for (k, v) in globals_map {
        if v.conflicting {
            conflicts.push(PropagationConflict {
                subject_kind: "global".to_owned(),
                subject: format!(
                    "global+0x{:X}{}",
                    k.global_rva,
                    format_deref_suffix(&k.deref_path, k.offset)
                ),
                candidate_types: v.candidate_types.iter().cloned().collect(),
                hop: v.hop,
                detail: "incompatible unrelated types collided at global slot; marked conflicting"
                    .to_owned(),
            });
        }
        globals.push(GlobalCandidate {
            global_rva: k.global_rva,
            deref_path: k.deref_path,
            offset: k.offset,
            is_deref: k.is_deref,
            candidate_types: v.candidate_types,
            resolved_type: v.resolved_type,
            conflicting: v.conflicting,
            hop: v.hop,
            call_sites: v.call_sites.into_iter().collect(),
        });
    }

    let mut pointer_edges = Vec::with_capacity(edges_map.len());
    for (k, v) in edges_map {
        if v.conflicting {
            conflicts.push(PropagationConflict {
                subject_kind: "pointer_edge".to_owned(),
                subject: format!(
                    "{}{}",
                    k.owner_type,
                    format_deref_suffix(&k.deref_path, k.offset)
                ),
                candidate_types: v.target_types.iter().cloned().collect(),
                hop: v.hop,
                detail: "incompatible unrelated types collided at field pointer edge; marked conflicting".to_owned(),
            });
        }
        pointer_edges.push(PointerEdge {
            owner_type: k.owner_type,
            deref_path: k.deref_path,
            offset: k.offset,
            is_deref: k.is_deref,
            target_types: v.target_types,
            resolved_target: v.resolved_target,
            conflicting: v.conflicting,
            hop: v.hop,
            call_sites: v.call_sites.into_iter().collect(),
        });
    }

    Ok(PropagationReport {
        max_hops,
        hops_run,
        param_types,
        globals,
        pointer_edges,
        conflicts,
    })
}

fn derive_global_field_suffix(
    prefix: &GlobalKey,
    child: &GlobalKey,
) -> Option<(Vec<i64>, i64, bool)> {
    if prefix.offset == 0 && !prefix.is_deref && prefix.deref_path.is_empty() {
        return Some((child.deref_path.clone(), child.offset, child.is_deref));
    }
    if prefix.offset == 0 && prefix.is_deref && child.deref_path.starts_with(&prefix.deref_path) {
        let suffix_path = child.deref_path[prefix.deref_path.len()..].to_vec();
        if !suffix_path.is_empty() || child.offset != 0 {
            let suffix_is_deref = !suffix_path.is_empty();
            return Some((suffix_path, child.offset, suffix_is_deref));
        }
    }
    if !prefix.is_deref
        && prefix.deref_path.is_empty()
        && prefix.offset != 0
        && child.deref_path.first() == Some(&prefix.offset)
    {
        let suffix_path = child.deref_path[1..].to_vec();
        let suffix_is_deref = !suffix_path.is_empty();
        return Some((suffix_path, child.offset, suffix_is_deref));
    }
    None
}

fn format_deref_suffix(deref_path: &[i64], offset: i64) -> String {
    let mut out = String::new();
    for d in deref_path {
        if *d >= 0 {
            out.push_str(&format!("->+0x{d:X}"));
        } else {
            out.push_str(&format!("->-0x{:X}", d.unsigned_abs()));
        }
    }
    if offset > 0 {
        out.push_str(&format!("+0x{offset:X}"));
    } else if offset < 0 {
        out.push_str(&format!("-0x{:X}", offset.unsigned_abs()));
    }
    out
}

// ---------------------------------------------------------------------------
// P3.1: RTTI-Anchored Struct Layout Recovery
// ---------------------------------------------------------------------------

/// One P-Code memory access site contributing to a [`CandidateField`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSiteRef {
    /// Function entry RVA containing the access.
    pub fn_rva: u32,
    /// Instruction RVA of the access site.
    pub site_rva: u32,
    /// Zero-based parameter slot carrying the owning pointer.
    pub param_index: u32,
    /// Access direction.
    pub access: AccessKind,
    /// Access width in bytes.
    pub width: u32,
    /// Static value category.
    pub value_kind: ValueKind,
}

/// Aggregated candidate field hypothesis on a struct/class at a concrete byte `offset`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateField {
    /// Byte offset from the class `this` pointer.
    pub offset: i64,
    /// Observed access widths in bytes.
    pub widths: BTreeSet<u32>,
    /// Observed P-Code value categories.
    pub value_kinds: BTreeSet<ValueKind>,
    /// Count of read accesses (`Read` + `ReadWrite`).
    pub reads: usize,
    /// Count of write accesses (`Write` + `ReadWrite`).
    pub writes: usize,
    /// Sorted function entry RVAs accessing this field.
    pub methods: BTreeSet<u32>,
    /// Individual contributing sites.
    pub sites: Vec<FieldSiteRef>,
    /// Base class from RTTI when this offset is compatibly shared with an ancestor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
    /// `true` if widths, scalar kinds, byte-range overlaps, or base-class checks disagree.
    pub conflicting: bool,
    /// Diagnostic notes explaining any detected conflict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_reasons: Vec<String>,
}

/// Base-class overlap conflict detected when a derived class disagrees with a base field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseOverlapConflict {
    /// Derived class name.
    pub derived_class: String,
    /// Ancestor base class name.
    pub base_class: String,
    /// Offset in bytes of the conflicting derived access.
    pub offset: i64,
    /// Access width observed in the derived class.
    pub derived_width: u32,
    /// Access width observed in the base class.
    pub base_width: u32,
    /// Description of the width, value-kind, or byte-range overlap mismatch.
    pub detail: String,
}

/// Recovered candidate struct layout for one RTTI / propagated class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateStructLayout {
    /// Canonical readable class name.
    pub class_name: String,
    /// Decorated MSVC RTTI name when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decorated: Option<String>,
    /// RTTI base classes (nearest first).
    #[serde(default)]
    pub bases: Vec<String>,
    /// Virtual method RVAs attributed to this class as most-base owner.
    #[serde(default)]
    pub virtual_methods: Vec<u32>,
    /// Non-virtual / propagated function RVAs whose parameter resolved to this class.
    #[serde(default)]
    pub propagated_methods: Vec<u32>,
    /// Recovered fields ordered by ascending `offset`.
    #[serde(default)]
    pub fields: Vec<CandidateField>,
}

/// Output of [`recover_structs`] / [`recover_structs_with_propagation`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructRecoveryReport {
    /// Per-class candidate struct layouts sorted by `class_name`.
    pub structs: Vec<CandidateStructLayout>,
    /// Base-class overlap conflicts discovered across derived classes.
    pub base_overlap_conflicts: Vec<BaseOverlapConflict>,
}

/// Recovers candidate struct layouts from an RTTI [`ClassHierarchy`] and [`StructureBatch`].
///
/// Aggregates `SiteHypothesis` entries across virtual methods (for `Param`/`RttiThis`
/// index `0`, empty `deref_path`, non-`Address` access), checks width/kind/range conflicts,
/// and validates derived vs base field compatibility.
#[must_use]
pub fn recover_structs(hierarchy: &ClassHierarchy, batch: &StructureBatch) -> StructRecoveryReport {
    recover_structs_with_propagation(hierarchy, batch, None)
}

/// Like [`recover_structs`], also incorporating unambiguous `(fn, param_i) -> class_name`
/// assignments discovered by P3.3 [`propagate_pointers`].
#[must_use]
pub fn recover_structs_with_propagation(
    hierarchy: &ClassHierarchy,
    batch: &StructureBatch,
    propagation: Option<&PropagationReport>,
) -> StructRecoveryReport {
    let (rtti_owners, rtti_conflicts) = hierarchy.resolve_virtual_method_owners();
    let rtti_conflict_rvas: BTreeSet<u32> = rtti_conflicts.iter().map(|c| c.method_rva).collect();

    // Build (fn_rva, param_index) -> canonical class_name map, respecting conflicts.
    let mut param_owner = BTreeMap::<(u32, u32), String>::new();
    let mut conflicted_params = BTreeSet::<(u32, u32)>::new();
    for &rva in &rtti_conflict_rvas {
        conflicted_params.insert((rva, 0));
    }

    if let Some(prop) = propagation {
        for p in &prop.param_types {
            if p.conflicting {
                conflicted_params.insert((p.fn_rva, p.param_index));
            } else if let Some(ref resolved) = p.resolved_type {
                param_owner.insert((p.fn_rva, p.param_index), resolved.clone());
            }
        }
    }

    for (fn_rva, class_name) in &rtti_owners {
        if !conflicted_params.contains(&(*fn_rva, 0)) {
            param_owner
                .entry((*fn_rva, 0))
                .or_insert_with(|| class_name.clone());
        }
    }

    let mut class_virtual_methods = BTreeMap::<String, BTreeSet<u32>>::new();
    for (&fn_rva, class_name) in &rtti_owners {
        class_virtual_methods
            .entry(class_name.clone())
            .or_default()
            .insert(fn_rva);
    }

    let mut class_propagated_methods = BTreeMap::<String, BTreeSet<u32>>::new();
    for ((fn_rva, param_idx), class_name) in &param_owner {
        let is_seeded_virtual =
            *param_idx == 0 && rtti_owners.get(fn_rva).is_some_and(|c| c == class_name);
        if !is_seeded_virtual {
            class_propagated_methods
                .entry(class_name.clone())
                .or_default()
                .insert(*fn_rva);
        }
    }

    // Aggregate sites per (class_name, offset).
    #[derive(Default)]
    struct FieldAccum {
        widths: BTreeSet<u32>,
        value_kinds: BTreeSet<ValueKind>,
        reads: usize,
        writes: usize,
        methods: BTreeSet<u32>,
        sites: BTreeSet<FieldSiteRef>,
    }

    let mut class_fields = BTreeMap::<String, BTreeMap<i64, FieldAccum>>::new();
    for class_name in hierarchy.classes.keys() {
        class_fields.entry(class_name.clone()).or_default();
    }
    for class_name in param_owner.values() {
        class_fields.entry(class_name.clone()).or_default();
    }

    for func in batch
        .functions
        .iter()
        .filter(|f| f.status == FunctionStatus::Ok)
    {
        for site in &func.sites {
            if site.access == AccessKind::Address || !site.deref_path.is_empty() {
                continue;
            }
            if !matches!(site.owner.kind, OwnerKind::Param | OwnerKind::RttiThis) {
                continue;
            }
            let Some(param_idx) = site.owner.index else {
                continue;
            };
            let key = (func.entry_rva, param_idx);
            if conflicted_params.contains(&key) {
                continue;
            }
            let owner_class = if let Some(resolved) = param_owner.get(&key) {
                resolved.clone()
            } else if site.owner.kind == OwnerKind::RttiThis {
                let Some(ref raw_type) = site.owner.type_name else {
                    continue;
                };
                hierarchy
                    .resolve_name(raw_type)
                    .map_or_else(|| raw_type.clone(), str::to_owned)
            } else {
                continue;
            };

            let acc = class_fields
                .entry(owner_class)
                .or_default()
                .entry(site.offset)
                .or_default();
            acc.widths.insert(site.width);
            acc.value_kinds.insert(site.value_kind);
            match site.access {
                AccessKind::Read => acc.reads += 1,
                AccessKind::Write => acc.writes += 1,
                AccessKind::ReadWrite => {
                    acc.reads += 1;
                    acc.writes += 1;
                }
                AccessKind::Address => {}
            }
            acc.methods.insert(func.entry_rva);
            acc.sites.insert(FieldSiteRef {
                fn_rva: func.entry_rva,
                site_rva: site.site_rva,
                param_index: param_idx,
                access: site.access,
                width: site.width,
                value_kind: site.value_kind,
            });
        }
    }

    // Build initial fields per class and check intra-class width/kind/overlap conflicts.
    let mut layouts_map = BTreeMap::<String, CandidateStructLayout>::new();
    for (class_name, offsets_map) in class_fields {
        let info = hierarchy.classes.get(&class_name);
        let mut fields: Vec<CandidateField> = offsets_map
            .into_iter()
            .map(|(offset, acc)| {
                let mut conflict_reasons = Vec::new();
                if acc.widths.contains(&0) {
                    conflict_reasons.push("zero-width non-address access".to_owned());
                }
                if acc.widths.len() > 1 {
                    let widths_str: Vec<String> =
                        acc.widths.iter().map(ToString::to_string).collect();
                    conflict_reasons.push(format!(
                        "conflicting access widths at +0x{offset:X}: [{}]",
                        widths_str.join(", ")
                    ));
                }
                if !value_kinds_compatible(&acc.value_kinds) {
                    let kinds_str: Vec<String> =
                        acc.value_kinds.iter().map(|k| format!("{k:?}")).collect();
                    conflict_reasons.push(format!(
                        "incompatible scalar value kinds at +0x{offset:X}: [{}]",
                        kinds_str.join(", ")
                    ));
                }
                let conflicting = !conflict_reasons.is_empty();
                CandidateField {
                    offset,
                    widths: acc.widths,
                    value_kinds: acc.value_kinds,
                    reads: acc.reads,
                    writes: acc.writes,
                    methods: acc.methods,
                    sites: acc.sites.into_iter().collect(),
                    inherited_from: None,
                    conflicting,
                    conflict_reasons,
                }
            })
            .collect();

        // Check intra-class byte-range overlaps across distinct offsets.
        mark_intra_class_overlaps(&mut fields);

        layouts_map.insert(
            class_name.clone(),
            CandidateStructLayout {
                class_name: class_name.clone(),
                decorated: info.map(|i| i.decorated.clone()),
                bases: info.map(|i| i.bases.clone()).unwrap_or_default(),
                virtual_methods: class_virtual_methods
                    .remove(&class_name)
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default(),
                propagated_methods: class_propagated_methods
                    .remove(&class_name)
                    .map(|s| s.into_iter().collect())
                    .unwrap_or_default(),
                fields,
            },
        );
    }

    // Base-class overlap check across RTTI inheritance chains.
    let mut base_overlap_conflicts = Vec::new();
    let class_names: Vec<String> = layouts_map.keys().cloned().collect();
    // Snapshot base fields for read-only lookup during check.
    let fields_snapshot: BTreeMap<String, Vec<CandidateField>> = layouts_map
        .iter()
        .map(|(k, v)| (k.clone(), v.fields.clone()))
        .collect();

    for derived_name in class_names {
        let ancestors = hierarchy.ancestors(&derived_name);
        if ancestors.is_empty() {
            continue;
        }
        let Some(derived_layout) = layouts_map.get_mut(&derived_name) else {
            continue;
        };

        for field in &mut derived_layout.fields {
            let mut compatible_bases = Vec::new();
            for base_name in &ancestors {
                let Some(base_fields) = fields_snapshot.get(base_name) else {
                    continue;
                };
                for base_field in base_fields {
                    if field.offset == base_field.offset {
                        let same_single_width = field.widths.len() == 1
                            && base_field.widths.len() == 1
                            && field.widths == base_field.widths;
                        let combined_kinds: BTreeSet<ValueKind> = field
                            .value_kinds
                            .union(&base_field.value_kinds)
                            .copied()
                            .collect();
                        let kinds_ok = value_kinds_compatible(&combined_kinds);
                        if same_single_width && kinds_ok && !base_field.conflicting {
                            compatible_bases.push(base_name.clone());
                        } else {
                            let d_w = representative_width(&field.widths, None);
                            let b_w = representative_width(&base_field.widths, Some(d_w));
                            let detail = if !same_single_width {
                                format!(
                                    "derived width {} disagrees with base '{}' width {} at +0x{:X}",
                                    d_w, base_name, b_w, field.offset
                                )
                            } else if !kinds_ok {
                                format!(
                                    "derived value kinds collide with base '{}' at +0x{:X}",
                                    base_name, field.offset
                                )
                            } else {
                                format!(
                                    "base '{}' field at +0x{:X} is already conflicting",
                                    base_name, field.offset
                                )
                            };
                            field.conflicting = true;
                            if !field.conflict_reasons.contains(&detail) {
                                field.conflict_reasons.push(detail.clone());
                            }
                            base_overlap_conflicts.push(BaseOverlapConflict {
                                derived_class: derived_name.clone(),
                                base_class: base_name.clone(),
                                offset: field.offset,
                                derived_width: d_w,
                                base_width: b_w,
                                detail,
                            });
                        }
                    } else if ranges_overlap(
                        field.offset,
                        &field.widths,
                        base_field.offset,
                        &base_field.widths,
                    ) {
                        let d_w = representative_width(&field.widths, None);
                        let b_w = representative_width(&base_field.widths, Some(d_w));
                        let detail = format!(
                            "derived access at +0x{:X} (width {}) overlaps base '{}' field at +0x{:X} (width {})",
                            field.offset, d_w, base_name, base_field.offset, b_w
                        );
                        field.conflicting = true;
                        if !field.conflict_reasons.contains(&detail) {
                            field.conflict_reasons.push(detail.clone());
                        }
                        base_overlap_conflicts.push(BaseOverlapConflict {
                            derived_class: derived_name.clone(),
                            base_class: base_name.clone(),
                            offset: field.offset,
                            derived_width: d_w,
                            base_width: b_w,
                            detail,
                        });
                    }
                }
            }
            if !field.conflicting && !compatible_bases.is_empty() {
                // `ancestors` is nearest-first, so the farthest compatible ancestor is the
                // defining base class in the RTTI chain.
                field.inherited_from = compatible_bases.pop();
            }
        }
    }

    base_overlap_conflicts.sort_by(|a, b| {
        a.derived_class
            .cmp(&b.derived_class)
            .then(a.offset.cmp(&b.offset))
            .then(a.base_class.cmp(&b.base_class))
    });
    base_overlap_conflicts.dedup();

    StructRecoveryReport {
        structs: layouts_map.into_values().collect(),
        base_overlap_conflicts,
    }
}

pub(crate) fn value_kinds_compatible(kinds: &BTreeSet<ValueKind>) -> bool {
    let concrete: BTreeSet<ValueKind> = kinds
        .iter()
        .copied()
        .filter(|k| *k != ValueKind::Unknown)
        .collect();
    if concrete.len() <= 1 {
        return true;
    }
    // P-Code sometimes classifies an 8-byte pointer compared against NULL as Int;
    // Pointer + Int at matching width is compatible, whereas Float/Vector vs Int/Pointer is not.
    concrete.len() == 2
        && concrete.contains(&ValueKind::Int)
        && concrete.contains(&ValueKind::Pointer)
}

fn representative_width(widths: &BTreeSet<u32>, avoid: Option<u32>) -> u32 {
    if let Some(a) = avoid {
        if let Some(&diff) = widths.iter().find(|&&w| w != a) {
            return diff;
        }
    }
    widths.iter().next().copied().unwrap_or(0)
}

fn ranges_overlap(
    off_a: i64,
    widths_a: &BTreeSet<u32>,
    off_b: i64,
    widths_b: &BTreeSet<u32>,
) -> bool {
    for &wa in widths_a {
        if wa == 0 {
            continue;
        }
        let end_a = off_a.saturating_add(i64::from(wa));
        for &wb in widths_b {
            if wb == 0 {
                continue;
            }
            let end_b = off_b.saturating_add(i64::from(wb));
            if off_a < end_b && off_b < end_a {
                return true;
            }
        }
    }
    false
}

fn mark_intra_class_overlaps(fields: &mut [CandidateField]) {
    let len = fields.len();
    for i in 0..len {
        for j in (i + 1)..len {
            let overlaps = ranges_overlap(
                fields[i].offset,
                &fields[i].widths,
                fields[j].offset,
                &fields[j].widths,
            );
            if overlaps {
                let msg_i = format!("overlaps sibling field at +0x{:X}", fields[j].offset);
                let msg_j = format!("overlaps sibling field at +0x{:X}", fields[i].offset);
                fields[i].conflicting = true;
                if !fields[i].conflict_reasons.contains(&msg_i) {
                    fields[i].conflict_reasons.push(msg_i);
                }
                fields[j].conflicting = true;
                if !fields[j].conflict_reasons.contains(&msg_j) {
                    fields[j].conflict_reasons.push(msg_j);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// P3.4: Function ABI & Contract Draft Extraction
// ---------------------------------------------------------------------------

/// Parameter ABI slot summary in an [`AbiDraft`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbiParamDraft {
    /// Zero-based parameter slot.
    pub index: u32,
    /// Storage register or stack descriptor (`"RCX"`, `"RDX"`, `"R8"`, `"R9"`, `"XMM0"`..`"XMM3"`, `"Stack[...]"`).
    pub storage: String,
    /// Parameter size in bytes.
    pub size: u32,
    /// Value category (`"int"`, `"float"`, `"pointer"`, `"vector"`, `"unknown"`).
    pub kind: String,
    /// Optional resolved receiver/parameter class name from RTTI or P3.3 propagation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_type: Option<String>,
    /// `true` when this parameter is written through at offset `0` with no prior read and
    /// the function returns `void` or status.
    pub is_output_pointer: bool,
}

/// Static unverified function ABI and [`Contract`] draft extracted from P-Code hypotheses (P3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbiDraft {
    /// Target function entry RVA.
    pub entry_rva: u32,
    /// Calling convention name (`"__fastcall"`, `"unknown"`, etc.).
    pub calling_convention: String,
    /// Ordered parameter slot hypotheses.
    pub params: Vec<AbiParamDraft>,
    /// Return storage (`"RAX"`, `"EAX"`, `"XMM0"`, `"void"`, `"unknown"`, etc.).
    pub return_storage: String,
    /// Return width in bytes.
    pub return_size: u32,
    /// Return value category.
    pub return_kind: String,
    /// Whether stores or calls occur inside the function body.
    pub mutates_memory: bool,
    /// Behavioral/role hint tags (for example `"pure_getter"`, `"mutator"`, `"out_param_writer"`, `"virtual_method"`).
    pub contract_hints: Vec<String>,
    /// `true` when Windows x64 ABI conventions match the observed P-Code sites and arg flows.
    pub audit_compatible: bool,
    /// Explicit ABI consistency mismatches when `audit_compatible` is `false`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audit_issues: Vec<String>,
    /// Draft [`crate::contract::Contract`] aligned with Sledgehammer's contract vocabulary.
    pub contract_draft: Contract,
    /// Always `true`; static draft only, never an authorized binding contract.
    pub draft_only: bool,
    /// Always `false`; never independently verified.
    pub verified: bool,
}

/// Extracts [`AbiDraft`] entries for every `Ok` function in `batch` (P3.4).
#[must_use]
pub fn extract_abi_drafts(
    hierarchy: &ClassHierarchy,
    batch: &StructureBatch,
    propagation: Option<&PropagationReport>,
) -> Vec<AbiDraft> {
    let (rtti_owners, _) = hierarchy.resolve_virtual_method_owners();

    let mut functions: Vec<&FunctionHypothesis> = batch
        .functions
        .iter()
        .filter(|f| f.status == FunctionStatus::Ok)
        .collect();
    functions.sort_by_key(|f| f.entry_rva);

    functions
        .into_iter()
        .map(|func| build_abi_draft(func, &rtti_owners, propagation))
        .collect()
}

fn build_abi_draft(
    func: &FunctionHypothesis,
    rtti_owners: &BTreeMap<u32, String>,
    propagation: Option<&PropagationReport>,
) -> AbiDraft {
    let is_virtual = rtti_owners.contains_key(&func.entry_rva);
    let param0_conflicting = propagation.is_some_and(|p| p.is_conflicting(func.entry_rva, 0));
    let receiver_name = if param0_conflicting {
        None
    } else {
        propagation
            .and_then(|p| p.resolved_param(func.entry_rva, 0))
            .map(str::to_owned)
            .or_else(|| rtti_owners.get(&func.entry_rva).cloned())
    };

    let Some(sig) = func.signature.as_ref() else {
        let mut contract_hints = Vec::new();
        if is_virtual {
            contract_hints.push("virtual_method".to_owned());
        }
        let mut audit_issues = vec!["missing decompiler prototype signature".to_owned()];
        if param0_conflicting {
            audit_issues.push(
                "param 0 has conflicting pointer/class types from propagation; receiver suppressed"
                    .to_owned(),
            );
        }
        return AbiDraft {
            entry_rva: func.entry_rva,
            calling_convention: "unknown".to_owned(),
            params: Vec::new(),
            return_storage: "unknown".to_owned(),
            return_size: 0,
            return_kind: "unknown".to_owned(),
            mutates_memory: func
                .sites
                .iter()
                .any(|s| matches!(s.access, AccessKind::Write | AccessKind::ReadWrite))
                || !func.calls.is_empty(),
            contract_hints,
            audit_compatible: false,
            audit_issues,
            contract_draft: Contract::default(),
            draft_only: true,
            verified: false,
        };
    };

    let receiver = receiver_name
        .as_ref()
        .map(|name| Receiver::Instance(name.clone()));

    let mut audit_issues = check_win64_abi_consistency(func, sig);

    let void_or_status = is_void_or_status_return(sig);
    let mut out_param_indices = Vec::new();
    let mut params = Vec::with_capacity(sig.params.len());

    for p in &sig.params {
        let param_conflicting =
            propagation.is_some_and(|prop| prop.is_conflicting(func.entry_rva, p.index));
        let resolved_type = if param_conflicting {
            audit_issues.push(format!(
                "param {} has conflicting pointer/class types from propagation; type suppressed",
                p.index
            ));
            None
        } else {
            propagation
                .and_then(|prop| prop.resolved_param(func.entry_rva, p.index))
                .map(str::to_owned)
                .or_else(|| {
                    (p.index == 0)
                        .then(|| rtti_owners.get(&func.entry_rva).cloned())
                        .flatten()
                })
        };

        let receiver_slot = p.index == 0 && (receiver.is_some() || is_virtual || param_conflicting);
        let is_output_pointer = void_or_status
            && !receiver_slot
            && is_pointer_slot_candidate(p.kind.as_str(), p.size)
            && is_pure_output_pointer_param(&func.sites, p.index);

        if is_output_pointer {
            out_param_indices.push(p.index);
        }

        params.push(AbiParamDraft {
            index: p.index,
            storage: p.storage.clone(),
            size: p.size,
            kind: p.kind.clone(),
            resolved_type,
            is_output_pointer,
        });
    }

    let has_write_site = func
        .sites
        .iter()
        .any(|s| matches!(s.access, AccessKind::Write | AccessKind::ReadWrite));
    let mutates_memory = sig.mutates_memory || has_write_site;
    let is_void_return = sig.return_storage.eq_ignore_ascii_case("void");

    let mut contract_hints = Vec::new();
    if is_virtual {
        contract_hints.push("virtual_method".to_owned());
    }
    if !mutates_memory && func.calls.is_empty() && !is_void_return {
        contract_hints.push("pure_getter".to_owned());
    }
    if !mutates_memory {
        contract_hints.push("read_only".to_owned());
    } else {
        contract_hints.push("mutator".to_owned());
    }
    if !out_param_indices.is_empty() {
        contract_hints.push("out_param_writer".to_owned());
    }
    if !func.calls.is_empty() {
        contract_hints.push("calls_functions".to_owned());
    }

    let contract_params = build_contract_params(&params, receiver.is_some());
    let return_transport =
        build_return_transport(sig, &func.sites, &out_param_indices, receiver.is_some());
    let state_effect = if mutates_memory {
        Some(StateEffect::Write)
    } else if func.calls.is_empty() {
        Some(StateEffect::ReadOnly)
    } else {
        None
    };

    let contract_draft = Contract {
        receiver,
        parameters: contract_params,
        return_transport,
        lifetime: None,
        thread: None,
        phase: None,
        error_path: None,
        state_effect,
    };

    if audit_issues.is_empty() && sig.param_count as usize > MAX_PARAMS {
        audit_issues.push(format!(
            "parameter count {} exceeds Sledgehammer MAX_PARAMS ({MAX_PARAMS})",
            sig.param_count
        ));
    }

    AbiDraft {
        entry_rva: func.entry_rva,
        calling_convention: sig.calling_convention.clone(),
        params,
        return_storage: sig.return_storage.clone(),
        return_size: sig.return_size,
        return_kind: sig.return_kind.clone(),
        mutates_memory,
        contract_hints,
        audit_compatible: audit_issues.is_empty(),
        audit_issues,
        contract_draft,
        draft_only: true,
        verified: false,
    }
}

fn is_void_or_status_return(sig: &FunctionSignatureHypothesis) -> bool {
    sig.return_storage.eq_ignore_ascii_case("void")
        || (sig.return_kind == "int" && matches!(sig.return_size, 1 | 4))
}

fn is_pointer_slot_candidate(kind: &str, size: u32) -> bool {
    matches!(kind, "pointer" | "int" | "unknown") && (size == 0 || size == 8)
}

fn is_pure_output_pointer_param(sites: &[SiteHypothesis], param_index: u32) -> bool {
    let mut direct_sites: Vec<&SiteHypothesis> = sites
        .iter()
        .filter(|s| {
            matches!(s.owner.kind, OwnerKind::Param | OwnerKind::RttiThis)
                && s.owner.index == Some(param_index)
                && s.deref_path.is_empty()
                && s.access != AccessKind::Address
        })
        .collect();
    if direct_sites.is_empty() {
        return false;
    }
    direct_sites.sort_by_key(|s| s.site_rva);

    let first_write_zero_rva = direct_sites
        .iter()
        .find(|s| s.access == AccessKind::Write && s.offset == 0)
        .map(|s| s.site_rva);

    let Some(write_rva) = first_write_zero_rva else {
        return false;
    };

    // Must have no Read or ReadWrite of this parameter prior to or at the offset-0 write,
    // and no ReadWrite at offset 0 anywhere.
    !direct_sites.iter().any(|s| {
        matches!(s.access, AccessKind::Read | AccessKind::ReadWrite)
            && (s.site_rva <= write_rva || s.offset == 0)
    })
}

fn build_contract_params(params: &[AbiParamDraft], has_receiver: bool) -> Option<Vec<AbiType>> {
    if params.len() > MAX_PARAMS {
        return None;
    }
    let mut out = Vec::with_capacity(params.len());
    for p in params {
        let ty = if p.index == 0 && has_receiver && is_pointer_slot_candidate(&p.kind, p.size) {
            Some(AbiType::Ptr)
        } else {
            sig_field_to_abi_type(&p.kind, p.size)
        }?;
        if ty == AbiType::Void {
            return None;
        }
        out.push(ty);
    }
    Some(out)
}

fn build_return_transport(
    sig: &FunctionSignatureHypothesis,
    sites: &[SiteHypothesis],
    out_param_indices: &[u32],
    has_receiver: bool,
) -> Option<ReturnTransport> {
    if sig.return_storage.eq_ignore_ascii_case("void") {
        if out_param_indices.len() == 1 {
            let out_idx = out_param_indices[0];
            if !(out_idx == 0 && has_receiver) {
                if let Some(write_site) = sites.iter().find(|s| {
                    matches!(s.owner.kind, OwnerKind::Param | OwnerKind::RttiThis)
                        && s.owner.index == Some(out_idx)
                        && s.deref_path.is_empty()
                        && s.access == AccessKind::Write
                        && s.offset == 0
                }) {
                    if let Some(value) =
                        value_kind_width_to_abi_type(write_site.value_kind, write_site.width)
                    {
                        if value != AbiType::Void {
                            return Some(ReturnTransport::Output {
                                index: out_idx as usize,
                                value,
                            });
                        }
                    }
                }
            }
        }
        return Some(ReturnTransport::Direct(AbiType::Void));
    }

    sig_field_to_abi_type(&sig.return_kind, sig.return_size).map(ReturnTransport::Direct)
}

fn sig_field_to_abi_type(kind: &str, size: u32) -> Option<AbiType> {
    match (kind, size) {
        ("pointer", 8) | ("pointer", 0) => Some(AbiType::Ptr),
        ("float", 4) => Some(AbiType::F32),
        ("float", 8) => Some(AbiType::F64),
        ("int", 1) => Some(AbiType::U8),
        ("int", 2) => Some(AbiType::U16),
        ("int", 4) => Some(AbiType::U32),
        ("int", 8) => Some(AbiType::U64),
        _ => None,
    }
}

fn value_kind_width_to_abi_type(kind: ValueKind, width: u32) -> Option<AbiType> {
    match (kind, width) {
        (ValueKind::Pointer, 8) => Some(AbiType::Ptr),
        (ValueKind::Float, 4) => Some(AbiType::F32),
        (ValueKind::Float, 8) => Some(AbiType::F64),
        (ValueKind::Int, 1) => Some(AbiType::U8),
        (ValueKind::Int, 2) => Some(AbiType::U16),
        (ValueKind::Int, 4) => Some(AbiType::U32),
        (ValueKind::Int, 8) => Some(AbiType::U64),
        _ => None,
    }
}

fn check_win64_abi_consistency(
    func: &FunctionHypothesis,
    sig: &FunctionSignatureHypothesis,
) -> Vec<String> {
    let mut issues = Vec::new();
    if sig.calling_convention.trim().is_empty() {
        issues.push("empty calling_convention".to_owned());
    }
    if sig.params.len() != sig.param_count as usize {
        issues.push(format!(
            "signature param_count ({}) does not match params.len() ({})",
            sig.param_count,
            sig.params.len()
        ));
    }

    let mut by_index = BTreeMap::new();
    for (pos, p) in sig.params.iter().enumerate() {
        if p.index as usize != pos {
            issues.push(format!(
                "non-sequential parameter index {} at position {pos}",
                p.index
            ));
        }
        by_index.insert(p.index, p);
        let st = p.storage.trim().to_ascii_uppercase();
        if st != "UNKNOWN" {
            match p.index {
                0..=3 => {
                    let gpr_ok = matches_win64_gpr_slot(p.index, &st);
                    let xmm_ok = matches_win64_float_slot(p.index, &st);
                    if !gpr_ok && !xmm_ok {
                        issues.push(format!(
                            "param {} storage '{}' does not match Windows x64 register slot",
                            p.index, p.storage
                        ));
                    } else if matches!(p.kind.as_str(), "float" | "vector") && !xmm_ok {
                        issues.push(format!(
                            "param {} has float/vector kind '{}' in non-XMM storage '{}'",
                            p.index, p.kind, p.storage
                        ));
                    } else if matches!(p.kind.as_str(), "pointer" | "int") && !gpr_ok {
                        issues.push(format!(
                            "param {} has integer/pointer kind '{}' in non-GPR storage '{}'",
                            p.index, p.kind, p.storage
                        ));
                    }
                }
                _ => {
                    if is_win64_arg_register(&st) {
                        issues.push(format!(
                            "param {} uses register storage '{}' instead of stack",
                            p.index, p.storage
                        ));
                    }
                }
            }
        }
        if p.kind == "pointer" && p.size != 0 && p.size != 8 {
            issues.push(format!(
                "param {} declared pointer with invalid 64-bit pointer size {}",
                p.index, p.size
            ));
        }
    }

    // Check return storage consistency.
    let ret_st = sig.return_storage.trim().to_ascii_uppercase();
    if ret_st == "VOID" {
        if sig.return_size != 0 {
            issues.push(format!(
                "void return storage has non-zero return_size {}",
                sig.return_size
            ));
        }
    } else if ret_st != "UNKNOWN" {
        if matches!(sig.return_kind.as_str(), "float" | "vector") && !is_xmm0_family(&ret_st) {
            issues.push(format!(
                "float/vector return_kind '{}' mismatches return_storage '{}'",
                sig.return_kind, sig.return_storage
            ));
        } else if matches!(sig.return_kind.as_str(), "int" | "pointer") && !is_rax_family(&ret_st) {
            issues.push(format!(
                "int/pointer return_kind '{}' mismatches return_storage '{}'",
                sig.return_kind, sig.return_storage
            ));
        }
    }
    if sig.return_kind == "pointer" && sig.return_size != 0 && sig.return_size != 8 {
        issues.push(format!(
            "pointer return_kind has non-8 return_size {}",
            sig.return_size
        ));
    }

    // Check P-Code memory access sites against declared parameter slots & kinds.
    for site in &func.sites {
        if !matches!(site.owner.kind, OwnerKind::Param | OwnerKind::RttiThis) {
            continue;
        }
        let Some(idx) = site.owner.index else {
            continue;
        };
        if idx >= sig.param_count {
            issues.push(format!(
                "site 0x{:X} accesses undeclared param index {} (param_count={})",
                site.site_rva, idx, sig.param_count
            ));
            continue;
        }
        if site.access != AccessKind::Address {
            if let Some(p) = by_index.get(&idx) {
                let st = p.storage.trim().to_ascii_uppercase();
                if matches!(p.kind.as_str(), "float" | "vector") || is_xmm_register(&st) {
                    issues.push(format!(
                        "site 0x{:X} dereferences param {} which is declared as {} ({})",
                        site.site_rva, idx, p.kind, p.storage
                    ));
                } else if p.size != 0 && p.size != 8 {
                    issues.push(format!(
                        "site 0x{:X} dereferences param {} with non-pointer size {} ({})",
                        site.site_rva, idx, p.size, p.storage
                    ));
                }
            }
        }
    }

    // Check call arg_flows against declared param_count.
    for call in &func.calls {
        for arg in &call.arg_flows {
            if let Some(idx) = arg.param_index {
                if idx >= sig.param_count {
                    issues.push(format!(
                        "call site 0x{:X} reads undeclared param index {} (param_count={})",
                        call.site_rva, idx, sig.param_count
                    ));
                }
            }
        }
    }

    issues
}

fn matches_win64_gpr_slot(index: u32, storage_upper: &str) -> bool {
    match index {
        0 => matches!(storage_upper, "RCX" | "ECX" | "CX" | "CL"),
        1 => matches!(storage_upper, "RDX" | "EDX" | "DX" | "DL"),
        2 => matches!(storage_upper, "R8" | "R8D" | "R8W" | "R8B"),
        3 => matches!(storage_upper, "R9" | "R9D" | "R9W" | "R9B"),
        _ => false,
    }
}

fn matches_win64_float_slot(index: u32, storage_upper: &str) -> bool {
    match index {
        0 => matches!(storage_upper, "XMM0" | "YMM0" | "ZMM0"),
        1 => matches!(storage_upper, "XMM1" | "YMM1" | "ZMM1"),
        2 => matches!(storage_upper, "XMM2" | "YMM2" | "ZMM2"),
        3 => matches!(storage_upper, "XMM3" | "YMM3" | "ZMM3"),
        _ => false,
    }
}

fn is_win64_arg_register(storage_upper: &str) -> bool {
    (0..=3).any(|i| {
        matches_win64_gpr_slot(i, storage_upper) || matches_win64_float_slot(i, storage_upper)
    })
}

fn is_xmm_register(storage_upper: &str) -> bool {
    storage_upper.starts_with("XMM")
        || storage_upper.starts_with("YMM")
        || storage_upper.starts_with("ZMM")
}

fn is_xmm0_family(storage_upper: &str) -> bool {
    matches!(storage_upper, "XMM0" | "YMM0" | "ZMM0")
}

fn is_rax_family(storage_upper: &str) -> bool {
    matches!(storage_upper, "RAX" | "EAX" | "AX" | "AL")
}

// ---------------------------------------------------------------------------
// Top-level Orchestration (`analyze`)
// ---------------------------------------------------------------------------

/// Options controlling end-to-end Phase 3 object-graph analysis ([`analyze`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectGraphOptions {
    /// Maximum vtable slots read per RTTI class from `image` (default `512`).
    pub max_rtti_slots: u32,
    /// Maximum propagation hops (`0..=4`, default `3`).
    pub max_hops: u32,
    /// Explicit `(fn_rva, param_index, class_name)` anchor seeds in addition to RTTI.
    pub seed_anchors: Vec<(u32, u32, String)>,
}

impl Default for ObjectGraphOptions {
    fn default() -> Self {
        Self {
            max_rtti_slots: DEFAULT_MAX_SLOTS,
            max_hops: DEFAULT_MAX_HOPS,
            seed_anchors: Vec::new(),
        }
    }
}

/// Pure numeric counts for [`ObjectGraphReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectGraphCounts {
    /// Total RTTI classes in `hierarchy`.
    pub classes: usize,
    /// Total candidate struct layouts emitted.
    pub struct_layouts: usize,
    /// Total candidate fields across all struct layouts.
    pub candidate_fields: usize,
    /// Fields with internal or base-class conflicts.
    pub conflicting_fields: usize,
    /// Base-class overlap conflict records.
    pub base_overlap_conflicts: usize,
    /// RTTI virtual method seeding conflicts.
    pub rtti_seed_conflicts: usize,
    /// Resolved/propagated parameter type hypotheses.
    pub propagated_params: usize,
    /// Discovered global singleton / static data candidates.
    pub global_candidates: usize,
    /// Discovered `Owner + offset -> Target` pointer edges.
    pub pointer_edges: usize,
    /// Propagation conflicts where propagation stopped fail-closed.
    pub propagation_conflicts: usize,
    /// Extracted ABI drafts.
    pub abi_drafts: usize,
    /// ABI drafts flagged `audit_compatible: false`.
    pub abi_incompatible: usize,
}

/// Complete static unverified Phase 3 object-graph report (`sledgehammer.object-graph/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectGraphReport {
    /// Schema identifier (`"sledgehammer.object-graph/1"`).
    pub schema: String,
    /// Lowercase 64-hex SHA-256 of the analyzed PE executable build.
    pub build: String,
    /// Explicit epistemic classification (`"static_hypothesis_unverified"`).
    pub evidence_class: String,
    /// Always `false`. Never enters `observations.json` or authorizes bindings.
    pub verified: bool,
    /// Input sources used (`"pe_image"`, `"runtime_harvest"`, `"image_and_harvest"`, or `"structure_only"`).
    pub source_mode: String,
    /// Extracted RTTI class hierarchy.
    pub hierarchy: ClassHierarchy,
    /// Virtual methods shared across unrelated classes that were not seeded.
    pub rtti_seed_conflicts: Vec<RttiSeedConflict>,
    /// Recovered per-class struct layout hypotheses.
    pub structs: Vec<CandidateStructLayout>,
    /// Derived vs base field overlap conflicts.
    pub base_overlap_conflicts: Vec<BaseOverlapConflict>,
    /// Bounded cross-function pointer and singleton propagation results.
    pub propagation: PropagationReport,
    /// Per-function ABI and [`Contract`] drafts.
    pub abi_drafts: Vec<AbiDraft>,
    /// Optional reflection reconciliation report attached when `--reflection` is supplied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<crate::reflection::ReconciliationReport>,
    /// Pure numeric counts summary.
    pub counts: ObjectGraphCounts,
}

/// Runs end-to-end Phase 3 object-graph recovery over `batch` using optional disk `image`
/// and/or runtime `harvest` (P3.1 + P3.3 + P3.4 + P3.5).
///
/// # Errors
/// Returns an error if options are invalid, `batch` fails structural/image validation,
/// or `harvest` fails format or build-digest verification.
pub fn analyze(
    image: Option<&PeImage<'_>>,
    harvest: Option<&Harvest>,
    batch: &StructureBatch,
    options: &ObjectGraphOptions,
) -> Result<ObjectGraphReport, String> {
    if options.max_rtti_slots == 0 {
        return Err("max_rtti_slots must be at least 1".into());
    }
    if options.max_hops > MAX_ALLOWED_HOPS {
        return Err(format!(
            "max_hops must be <= {MAX_ALLOWED_HOPS} (got {})",
            options.max_hops
        ));
    }

    batch.validate_structural()?;

    if let Some(img) = image {
        if let Some(exe_bytes) = img.file_bytes() {
            batch.validate_against_image(exe_bytes, img)?;
        } else {
            if batch.image_base != img.image_base() {
                return Err(format!(
                    "structure/2 batch image_base 0x{:X} does not match mapped PE image_base 0x{:X}",
                    batch.image_base,
                    img.image_base()
                ));
            }
            validate_batch_mapped_sections(batch, img)?;
        }
    }

    if let Some(h) = harvest {
        h.check(&batch.build)?;
    }

    let (merged_classes, source_mode) = match (image, harvest) {
        (Some(img), Some(h)) => {
            let mut classes = enumerate_classes(img, options.max_rtti_slots);
            classes.extend(h.catalog.classes.iter().cloned());
            (classes, "image_and_harvest".to_owned())
        }
        (Some(img), None) => (
            enumerate_classes(img, options.max_rtti_slots),
            "pe_image".to_owned(),
        ),
        (None, Some(h)) => (h.catalog.classes.clone(), "runtime_harvest".to_owned()),
        (None, None) => (Vec::new(), "structure_only".to_owned()),
    };

    let hierarchy = ClassHierarchy::from_rtti_classes(&merged_classes);
    let (_, rtti_seed_conflicts) = hierarchy.resolve_virtual_method_owners();

    let propagation =
        propagate_pointers(&hierarchy, batch, &options.seed_anchors, options.max_hops)?;
    let recovery = recover_structs_with_propagation(&hierarchy, batch, Some(&propagation));
    let abi_drafts = extract_abi_drafts(&hierarchy, batch, Some(&propagation));

    let candidate_fields: usize = recovery.structs.iter().map(|s| s.fields.len()).sum();
    let conflicting_fields: usize = recovery
        .structs
        .iter()
        .flat_map(|s| &s.fields)
        .filter(|f| f.conflicting)
        .count();
    let abi_incompatible = abi_drafts.iter().filter(|a| !a.audit_compatible).count();

    let counts = ObjectGraphCounts {
        classes: hierarchy.classes.len(),
        struct_layouts: recovery.structs.len(),
        candidate_fields,
        conflicting_fields,
        base_overlap_conflicts: recovery.base_overlap_conflicts.len(),
        rtti_seed_conflicts: rtti_seed_conflicts.len(),
        propagated_params: propagation.param_types.len(),
        global_candidates: propagation.globals.len(),
        pointer_edges: propagation.pointer_edges.len(),
        propagation_conflicts: propagation.conflicts.len(),
        abi_drafts: abi_drafts.len(),
        abi_incompatible,
    };

    Ok(ObjectGraphReport {
        schema: OBJECT_GRAPH_SCHEMA.to_owned(),
        build: batch.build.clone(),
        evidence_class: EVIDENCE_STATIC_UNVERIFIED.to_owned(),
        verified: false,
        source_mode,
        hierarchy,
        rtti_seed_conflicts,
        structs: recovery.structs,
        base_overlap_conflicts: recovery.base_overlap_conflicts,
        propagation,
        abi_drafts,
        reconciliation: None,
        counts,
    })
}

fn validate_mapped_global(
    global_rva: u32,
    image: &PeImage<'_>,
    entry_rva: u32,
    site_rva: u32,
    label: &str,
) -> Result<(), String> {
    let rva64 = u64::from(global_rva);
    if image.section_for(rva64).is_none() || image.is_code(rva64) {
        return Err(format!(
            "{label} global_rva 0x{global_rva:X} at site 0x{site_rva:X} in function 0x{entry_rva:X} is not in a non-executable PE section"
        ));
    }
    Ok(())
}

fn validate_batch_mapped_sections(
    batch: &StructureBatch,
    image: &PeImage<'_>,
) -> Result<(), String> {
    if let Some(bytes) = image.file_bytes() {
        let actual = file_sha256(bytes);
        if actual != batch.build {
            return Err(format!(
                "structure/2 batch build '{}' does not match EXE SHA-256 '{actual}'",
                batch.build
            ));
        }
    }
    for func in &batch.functions {
        if func.status == FunctionStatus::Ok && !image.is_code(u64::from(func.entry_rva)) {
            return Err(format!(
                "function 0x{:X} marked ok is not in an executable PE section",
                func.entry_rva
            ));
        }
        for site in &func.sites {
            if !image.is_code(u64::from(site.site_rva)) {
                return Err(format!(
                    "site 0x{:X} in function 0x{:X} is not in an executable PE section",
                    site.site_rva, func.entry_rva
                ));
            }
            if site.owner.kind == OwnerKind::Global {
                let global_rva = site.owner.global_rva.ok_or_else(|| {
                    format!(
                        "site 0x{:X} in function 0x{:X} missing global_rva",
                        site.site_rva, func.entry_rva
                    )
                })?;
                validate_mapped_global(global_rva, image, func.entry_rva, site.site_rva, "owner")?;
            }
            for alt in &site.alternatives {
                if alt.owner.kind == OwnerKind::Global {
                    let global_rva = alt.owner.global_rva.ok_or_else(|| {
                        format!(
                            "site 0x{:X} alternative in function 0x{:X} missing global_rva",
                            site.site_rva, func.entry_rva
                        )
                    })?;
                    validate_mapped_global(
                        global_rva,
                        image,
                        func.entry_rva,
                        site.site_rva,
                        "alternative",
                    )?;
                }
            }
        }
        for call in &func.calls {
            if !image.is_code(u64::from(call.site_rva)) {
                return Err(format!(
                    "call site 0x{:X} in function 0x{:X} is not in an executable PE section",
                    call.site_rva, func.entry_rva
                ));
            }
            if let Some(callee) = call.callee_rva {
                if !image.is_code(u64::from(callee)) {
                    return Err(format!(
                        "call callee 0x{:X} at site 0x{:X} in function 0x{:X} is not in an executable PE section",
                        callee, call.site_rva, func.entry_rva
                    ));
                }
            }
            for arg in &call.arg_flows {
                if let Some(global_rva) = arg.global_rva {
                    validate_mapped_global(
                        global_rva,
                        image,
                        func.entry_rva,
                        call.site_rva,
                        "arg_flow",
                    )?;
                }
            }
        }
    }
    Ok(())
}
