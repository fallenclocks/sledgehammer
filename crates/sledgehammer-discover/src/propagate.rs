//! Seed-and-propagate static type discovery (`S-07`).
//!
//! Collects typed seeds from the project's [`GoalCatalog`] (`Approved` and `ObservedLive`
//! goals with a typed contract or field owner), an optional address package / anchor table,
//! and RTTI / RTTI-less static vtables, then runs bidirectional pointer type propagation:
//!
//! 1. Callee-to-caller and caller-to-callee argument typing via
//!    [`crate::object_graph::propagate_pointers`], fed from native x64 CFG analysis
//!    ([`crate::flow::collect_typed_calls`] and [`crate::access::calls::collect`]), collapsing
//!    single-jump thunks through [`crate::callgraph::CallGraph::resolve_alias`].
//! 2. Typed virtual dispatch resolution: an indirect call `[this + vtable_off]->slots[slot]`
//!    on a typed receiver resolves to the set of methods at `slot` across that class and its
//!    known derived classes (from RTTI [`ClassHierarchy`] and RTTI-less
//!    [`crate::static_vtables::StaticVtableScan`]).
//!
//! Every propagated result is written into the [`GoalCatalog`] strictly as
//! [`GoalStatus::Lead`] with [`EvidenceKind::StaticAnchor`] citing the originating seed and
//! hop distance. Propagation NEVER promotes a goal to `ObservedLive` or `Approved`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sledgehammer_goals::attest::{tool_names, Attestation};
use sledgehammer_goals::goals::{
    EvidenceItem, EvidenceKind, EvidenceStance, Goal, GoalCandidate, GoalCatalog, GoalSource,
    GoalStatus, Playbook,
};
use sledgehammer_index::access::calls::{self as access_calls, Metadata as CallMetadata};
use sledgehammer_index::callgraph::CallGraph;
use sledgehammer_index::cfg::{self, FunctionIndex};
use sledgehammer_index::flow::{self, VirtualCallSite};
use sledgehammer_index::live::Harvest;
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::object_graph::{
    propagate_pointers, ClassHierarchy, DEFAULT_MAX_HOPS, DEFAULT_MAX_SLOTS, MAX_ALLOWED_HOPS,
};
use sledgehammer_index::static_vtables::{discover_static_vtables, StaticVtableScan};
use sledgehammer_index::structure_v2::{
    ArgFlowHypothesis, BatchSettings, CallHypothesis, FunctionHypothesis, FunctionStatus,
    StructureBatch, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_scan::package::{Manifest as PackageManifest, Status as PackageStatus};
use sledgehammer_scan::rtti::enumerate_classes;
use sledgehammer_scan::shrt::ShrtTable;
use sledgehammer_scan::{AnchorTable, PeImage, Rva, TargetKind};

/// Schema identifier for serialized propagation reports (`sledgehammer.propagate/1`).
pub const PROPAGATE_SCHEMA: &str = "sledgehammer.propagate/1";

/// Maximum neighborhood functions analyzed around seeds in a single propagation pass.
const MAX_NEIGHBORHOOD_FUNCTIONS: usize = 4_096;

/// One typed seed extracted from a goal, address package, or named vtable.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PropagationSeed {
    /// Stable identifier of the originating seed (goal ID, package symbol key, or class slot).
    pub seed_id: String,
    /// Seed provenance (`"goal"`, `"package"`, or `"vtable"`).
    pub source: String,
    /// Function entry RVA.
    pub fn_rva: u32,
    /// Zero-based Windows x64 parameter slot (`0=RCX, 1=RDX, 2=R8, 3=R9`).
    pub param_index: u32,
    /// Canonical class or struct type name.
    pub type_name: String,
}

/// How a propagated lead was reached from its predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PropagationDirection {
    /// Typed parameter flowed from a caller into a direct callee.
    CallerToCallee,
    /// Typed parameter flowed from a callee back to its caller.
    CalleeToCaller,
    /// Typed receiver resolved a virtual call slot across class and derived classes.
    VirtualDispatch,
}

impl PropagationDirection {
    /// Stable snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CallerToCallee => "caller_to_callee",
            Self::CalleeToCaller => "callee_to_caller",
            Self::VirtualDispatch => "virtual_dispatch",
        }
    }
}

/// One typed function lead discovered by static propagation (`hop >= 1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PropagatedLead {
    /// Discovered function entry RVA.
    pub fn_rva: u32,
    /// Zero-based parameter slot receiving the propagated type.
    pub param_index: u32,
    /// Propagated class/struct type name.
    pub type_name: String,
    /// Originating seed identifier (`Goal::id`, package symbol key, or class slot).
    pub seed_id: String,
    /// Originating seed function RVA.
    pub seed_rva: u32,
    /// Minimum hop distance from `seed_rva` (`1..=max_hops`).
    pub hop: u32,
    /// Propagation step that produced this lead.
    pub direction: PropagationDirection,
    /// Call or virtual dispatch site RVA linking the previous function to this one.
    pub via_site_rva: u32,
}

/// Per-hop lead summary (and optional oracle precision when scored against a ground-truth map).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HopStats {
    /// Total leads discovered at this hop distance.
    pub leads: usize,
    /// Leads whose `(fn_rva, type_name)` matched an oracle truth map, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correct: Option<usize>,
    /// Leads whose `(fn_rva, type_name)` disagreed with an oracle truth map, if provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrong: Option<usize>,
    /// Precision (`correct / (correct + wrong)`) when an oracle truth map is provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub precision: Option<f64>,
}

/// Full result of [`run_propagation`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropagationCliReport {
    /// Schema identifier ([`PROPAGATE_SCHEMA`]).
    pub schema: String,
    /// Lowercase SHA-256 of the analyzed PE executable.
    pub exe_sha256: String,
    /// Always `false`: propagated leads are unverified static hypotheses.
    pub verified: bool,
    /// Maximum hop bound used.
    pub max_hops: u32,
    /// Number of input seeds collected from goals, package, and named vtables.
    pub seeds_count: usize,
    /// Number of newly discovered propagated leads (`hop >= 1`).
    pub leads_count: usize,
    /// Number of indirect virtual dispatch targets resolved via typed receivers.
    pub virtual_targets_resolved: usize,
    /// Number of goals newly added or updated as [`GoalStatus::Lead`] in the catalog.
    pub catalog_leads_written: usize,
    /// Lead counts (and optional precision) grouped by hop count (`1..=max_hops`).
    pub by_hop: BTreeMap<u32, HopStats>,
    /// Seeds used to initialize propagation.
    pub seeds: Vec<PropagationSeed>,
    /// Propagated leads discovered at `hop >= 1`.
    pub leads: Vec<PropagatedLead>,
}

/// Extracts typed `(param_index, type_name)` hints from a goal/anchor contract string.
///
/// Recognizes forms such as:
/// * `"fn(this: PlayerCharacter, i32)"` -> `(0, "PlayerCharacter")`
/// * `"fn(arg0: Hero, arg1: Inventory*)"` -> `(0, "Hero")`, `(1, "Inventory")`
/// * `"fn(PlayerCharacter*, f32)"` -> `(0, "PlayerCharacter")`
/// * `"PlayerCharacter::take_damage"` -> `(0, "PlayerCharacter")`
#[must_use]
pub fn parse_contract_param_types(contract: &str) -> Vec<(u32, String)> {
    let trimmed = contract.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let (Some(open), Some(close)) = (trimmed.find('('), trimmed.rfind(')')) {
        if open < close {
            let inside = &trimmed[open + 1..close];
            for (idx, raw_param) in inside.split(',').enumerate() {
                if idx >= 4 {
                    break;
                }
                let part = raw_param.trim();
                if part.is_empty() {
                    continue;
                }
                let ty_part = part
                    .split_once(':')
                    .map_or(part, |(_, rhs)| rhs)
                    .trim()
                    .trim_start_matches("const ")
                    .trim_end_matches('*')
                    .trim_end_matches('&')
                    .trim();
                if is_plausible_class_type(ty_part) {
                    out.push((idx as u32, ty_part.to_owned()));
                }
            }
            return out;
        }
    }
    // `Owner::method` shorthand -> param 0 is `Owner`.
    if let Some((owner, _)) = trimmed.rsplit_once("::") {
        let owner = owner.trim();
        if is_plausible_class_type(owner) {
            out.push((0, owner.to_owned()));
        }
    }
    out
}

fn is_plausible_class_type(raw: &str) -> bool {
    let s = raw.trim();
    if s.len() < 2 || s.len() > 128 {
        return false;
    }
    if matches!(
        s.to_ascii_lowercase().as_str(),
        "void"
            | "bool"
            | "i8"
            | "u8"
            | "i16"
            | "u16"
            | "i32"
            | "u32"
            | "i64"
            | "u64"
            | "f32"
            | "f64"
            | "int"
            | "float"
            | "double"
            | "char"
            | "short"
            | "long"
            | "size_t"
            | "usize"
            | "isize"
            | "ptr"
            | "this"
            | "unknown"
            | "any"
    ) {
        return false;
    }
    let first = s.as_bytes()[0];
    (first.is_ascii_alphabetic() || first == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.'))
}

/// Loads optional typed seeds from either an address-package manifest (`sledgehammer.address-package/1`,
/// resolving RVAs from an adjacent `.shrt` payload if present) or an [`AnchorTable`] JSON file.
///
/// # Errors
/// Returns an error if `package_path` cannot be read or is neither a valid package manifest
/// nor an [`AnchorTable`].
pub fn load_package_seeds(
    package_path: &Path,
    image: &PeImage<'_>,
) -> Result<Vec<PropagationSeed>, String> {
    let bytes = std::fs::read(package_path)
        .map_err(|e| format!("read package {}: {e}", package_path.display()))?;
    let mut seeds = Vec::new();

    if let Ok(manifest) = serde_json::from_slice::<PackageManifest>(&bytes) {
        // Locate sibling `.shrt` payload next to the manifest (same stem or `payload.shrt`).
        let mut shrt_candidates = vec![package_path.with_extension("shrt")];
        if let Some(dir) = package_path.parent() {
            shrt_candidates.push(dir.join("payload.shrt"));
            shrt_candidates.push(dir.join(format!("{}.shrt", manifest.library)));
        }
        let shrt = shrt_candidates.into_iter().find_map(|p| {
            std::fs::read(&p)
                .ok()
                .and_then(|b| ShrtTable::parse(Arc::from(b)).ok())
        });

        if let Some(table) = shrt {
            for sym in &manifest.symbols {
                if sym.status != PackageStatus::Available {
                    continue;
                }
                let Some(owner) = sym.owner.as_deref().filter(|o| is_plausible_class_type(o))
                else {
                    continue;
                };
                if sym.kind != TargetKind::Function {
                    continue;
                }
                if let Some(entry) = table.get(sym.id).filter(|e| !e.quarantined && e.value != 0) {
                    if image.is_code(u64::from(entry.value)) {
                        seeds.push(PropagationSeed {
                            seed_id: format!("pkg:{}", sym.key),
                            source: "package".to_owned(),
                            fn_rva: entry.value,
                            param_index: 0,
                            type_name: owner.to_owned(),
                        });
                    }
                }
            }
        }
        return Ok(seeds);
    }

    if let Ok(table) = serde_json::from_slice::<AnchorTable>(&bytes) {
        for (key, anchor) in &table.anchors {
            if anchor.kind != TargetKind::Function {
                continue;
            }
            let rva = anchor
                .signatures
                .iter()
                .find_map(|sig| sig.resolve(image).ok().map(|r| r.0));
            let Some(fn_rva) = rva.filter(|&r| image.is_code(u64::from(r))) else {
                continue;
            };
            for (param_index, type_name) in parse_contract_param_types(key) {
                seeds.push(PropagationSeed {
                    seed_id: format!("pkg:{key}"),
                    source: "package".to_owned(),
                    fn_rva,
                    param_index,
                    type_name,
                });
            }
            for sig in &anchor.signatures {
                if let sledgehammer_scan::sig::Signature::VtableSlot { type_name, .. } = sig {
                    let readable = sledgehammer_scan::rtti::undecorate_type_name(type_name);
                    if is_plausible_class_type(&readable) {
                        seeds.push(PropagationSeed {
                            seed_id: format!("pkg:{key}"),
                            source: "package".to_owned(),
                            fn_rva,
                            param_index: 0,
                            type_name: readable,
                        });
                    }
                }
            }
        }
        return Ok(seeds);
    }

    Err(format!(
        "{}: unrecognized package or anchor-table JSON",
        package_path.display()
    ))
}

/// Collects seeds from [`GoalCatalog`] (`Approved` and `ObservedLive` goals only),
/// optional package seeds, and unambiguous RTTI virtual methods.
#[must_use]
pub fn collect_seeds(
    catalog: &GoalCatalog,
    extra_seeds: &[PropagationSeed],
    hierarchy: &ClassHierarchy,
    image: &PeImage<'_>,
) -> Vec<PropagationSeed> {
    let mut out = BTreeSet::<PropagationSeed>::new();

    // 1. Approved and ObservedLive goals are the primary seeds (rule 1: seeds are goals).
    for goal in &catalog.goals {
        if !matches!(goal.status, GoalStatus::Approved | GoalStatus::ObservedLive) {
            continue;
        }
        let Some(cand) = &goal.candidate else {
            continue;
        };
        if let Some(spec) = &cand.field_spec {
            if is_plausible_class_type(&spec.owner) {
                if let Some(fn_rva) = cand.fn_rva.filter(|&r| image.is_code(u64::from(r))) {
                    out.insert(PropagationSeed {
                        seed_id: goal.id.clone(),
                        source: "goal".to_owned(),
                        fn_rva,
                        param_index: 0,
                        type_name: spec.owner.clone(),
                    });
                }
            }
        }
        if cand.kind == TargetKind::Function {
            if let Some(fn_rva) = cand.rva.filter(|&r| image.is_code(u64::from(r))) {
                if let Some(contract) = cand.contract.as_deref() {
                    for (param_index, type_name) in parse_contract_param_types(contract) {
                        out.insert(PropagationSeed {
                            seed_id: goal.id.clone(),
                            source: "goal".to_owned(),
                            fn_rva,
                            param_index,
                            type_name,
                        });
                    }
                }
            }
        }
    }

    // 2. Typed package symbols.
    for seed in extra_seeds {
        if image.is_code(u64::from(seed.fn_rva)) && is_plausible_class_type(&seed.type_name) {
            out.insert(seed.clone());
        }
    }

    // 3. Every unambiguous slot of a named RTTI class.
    let (rtti_owners, _) = hierarchy.resolve_virtual_method_owners();
    for (fn_rva, class_name) in rtti_owners {
        if image.is_code(u64::from(fn_rva)) {
            out.insert(PropagationSeed {
                seed_id: format!("vtable:{class_name}@0x{fn_rva:08X}"),
                source: "vtable".to_owned(),
                fn_rva,
                param_index: 0,
                type_name: class_name,
            });
        }
    }

    out.into_iter().collect()
}

/// Resolves a virtual slot call on `class_name` across both RTTI [`ClassHierarchy`] and
/// RTTI-less [`StaticVtableScan`] (linking any static vtable that shares a known method
/// or RTTI vtable RVA with `class_name`, plus its derived static vtables via `base_vtable_hints`).
fn resolve_virtual_targets(
    class_name: &str,
    slot: u32,
    hierarchy: &ClassHierarchy,
    static_vtables: &StaticVtableScan,
    class_to_static_vtables: &BTreeMap<String, BTreeSet<u32>>,
    derived_static_vtables: &BTreeMap<u32, BTreeSet<u32>>,
) -> BTreeSet<u32> {
    let mut targets = hierarchy.resolve_virtual_slot_targets(class_name, slot);

    // Traverse static vtables linked to `class_name` and their derived static vtables.
    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    if let Some(vt_rvas) = class_to_static_vtables.get(class_name) {
        for &vt_rva in vt_rvas {
            if visited.insert(vt_rva) {
                queue.push_back(vt_rva);
            }
        }
    }
    while let Some(vt_rva) = queue.pop_front() {
        if let Some(vt) = static_vtables.vtables.iter().find(|v| v.rva == vt_rva) {
            if let Some(&slot_rva) = vt.slots.get(slot as usize) {
                if slot_rva != 0 {
                    targets.insert(slot_rva);
                }
            }
        }
        if let Some(children) = derived_static_vtables.get(&vt_rva) {
            for &child in children {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    }

    targets
}

/// Runs seed-and-propagate on `image` starting from `catalog` + `extra_seeds`, updates
/// `catalog` in place with newly discovered leads (strictly as [`GoalStatus::Lead`] with
/// [`EvidenceKind::StaticAnchor`]), and returns a structured [`PropagationCliReport`].
///
/// # Errors
/// Returns an error if `max_hops == 0`, `max_hops > MAX_ALLOWED_HOPS`, or propagation fails
/// structural validation.
pub fn run_propagation(
    image: &PeImage<'_>,
    exe_sha256: &str,
    catalog: &mut GoalCatalog,
    extra_seeds: &[PropagationSeed],
    max_hops: u32,
) -> Result<PropagationCliReport, String> {
    let rtti_classes = enumerate_classes(image, DEFAULT_MAX_SLOTS);
    let hierarchy = ClassHierarchy::from_rtti_classes(&rtti_classes);
    let call_graph = CallGraph::build(image);
    let func_index = FunctionIndex::from_image(image);
    let static_vtables = discover_static_vtables(image, &call_graph, &func_index, None);
    let seeds = collect_seeds(catalog, extra_seeds, &hierarchy, image);
    run_propagation_core(
        image,
        exe_sha256,
        catalog,
        seeds,
        max_hops,
        &hierarchy,
        &call_graph,
        &func_index,
        &static_vtables,
        true,
    )
}

/// Options for [`run_propagation_indexed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexedPropagationOptions {
    /// Maximum hop distance (`1..=MAX_ALLOWED_HOPS`; `0` uses [`DEFAULT_MAX_HOPS`]).
    pub max_hops: u32,
    /// When `true`, propagate solely from `extra_seeds` rather than all catalog + RTTI seeds.
    pub only_extra_seeds: bool,
    /// When `true`, write discovered leads into `catalog` strictly as [`GoalStatus::Lead`].
    pub persist_leads: bool,
}

impl Default for IndexedPropagationOptions {
    fn default() -> Self {
        Self {
            max_hops: DEFAULT_MAX_HOPS,
            only_extra_seeds: false,
            persist_leads: false,
        }
    }
}

/// Fast interactive seed-and-propagate reusing an already-built project [`Harvest`]
/// (skipping full-image `.text` disassembly and static vtable scans).
///
/// # Errors
/// Returns an error if `options.max_hops > MAX_ALLOWED_HOPS` or pointer propagation fails
/// structural validation.
pub fn run_propagation_indexed(
    image: &PeImage<'_>,
    exe_sha256: &str,
    harvest: &Harvest,
    catalog: &mut GoalCatalog,
    extra_seeds: &[PropagationSeed],
    options: IndexedPropagationOptions,
) -> Result<PropagationCliReport, String> {
    let hierarchy = ClassHierarchy::from_rtti_classes(&harvest.catalog.classes);
    let call_graph = harvest.call_graph();
    let func_index = FunctionIndex::from_image(image);
    let static_vtables = StaticVtableScan::default();
    let seeds = if options.only_extra_seeds {
        let mut dedup: BTreeMap<(u32, u32), PropagationSeed> = BTreeMap::new();
        for seed in extra_seeds {
            if seed.param_index < 4 && image.is_code(u64::from(seed.fn_rva)) {
                let canonical = hierarchy
                    .resolve_name(&seed.type_name)
                    .map_or_else(|| seed.type_name.clone(), str::to_owned);
                let mut normalized = seed.clone();
                normalized.type_name = canonical;
                dedup
                    .entry((normalized.fn_rva, normalized.param_index))
                    .or_insert(normalized);
            }
        }
        dedup.into_values().collect()
    } else {
        collect_seeds(catalog, extra_seeds, &hierarchy, image)
    };
    run_propagation_core(
        image,
        exe_sha256,
        catalog,
        seeds,
        options.max_hops,
        &hierarchy,
        &call_graph,
        &func_index,
        &static_vtables,
        options.persist_leads,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_propagation_core(
    image: &PeImage<'_>,
    exe_sha256: &str,
    catalog: &mut GoalCatalog,
    seeds: Vec<PropagationSeed>,
    max_hops: u32,
    hierarchy: &ClassHierarchy,
    call_graph: &CallGraph,
    func_index: &FunctionIndex,
    static_vtables: &StaticVtableScan,
    persist_leads: bool,
) -> Result<PropagationCliReport, String> {
    let max_hops = if max_hops == 0 {
        DEFAULT_MAX_HOPS
    } else {
        max_hops
    };
    if max_hops > MAX_ALLOWED_HOPS {
        return Err(format!(
            "max_hops must be in 1..={MAX_ALLOWED_HOPS} (got {max_hops})"
        ));
    }

    // Map known classes to static vtables (by RTTI vtable RVA or shared non-ICF seeded method)
    // and build parent -> derived static vtable adjacency from constructor base hints.
    let mut class_to_static_vtables: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    for (cls_name, info) in &hierarchy.classes {
        for &vt_rva in &info.vtable_rvas {
            class_to_static_vtables
                .entry(cls_name.clone())
                .or_default()
                .insert(vt_rva);
        }
    }
    let icf_set: BTreeSet<u32> = static_vtables.icf_shared_rvas.iter().copied().collect();
    for seed in &seeds {
        if seed.param_index == 0 && !icf_set.contains(&seed.fn_rva) {
            for vt in &static_vtables.vtables {
                if vt.slots.contains(&seed.fn_rva) {
                    class_to_static_vtables
                        .entry(seed.type_name.clone())
                        .or_default()
                        .insert(vt.rva);
                }
            }
        }
    }
    let mut derived_static_vtables: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for vt in &static_vtables.vtables {
        for &base_vt in &vt.base_vtable_hints {
            derived_static_vtables
                .entry(base_vt)
                .or_default()
                .insert(vt.rva);
        }
    }

    // Build reverse caller index from CallGraph for bidirectional neighborhood discovery.
    let mut callers_of: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    let mut callees_of: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
    for (caller, callee) in call_graph.to_edges().calls {
        let caller_canonical = call_graph.resolve_alias(Rva(caller)).0;
        let callee_canonical = call_graph.resolve_alias(Rva(callee)).0;
        callees_of
            .entry(caller_canonical)
            .or_default()
            .insert(callee_canonical);
        callers_of
            .entry(callee_canonical)
            .or_default()
            .insert(caller_canonical);
    }

    // Bounded neighborhood BFS around all seed RVAs (and linked static vtable methods).
    let mut neighborhood: BTreeSet<u32> = BTreeSet::new();
    let mut bfs = VecDeque::<(u32, u32)>::new();
    for seed in &seeds {
        let rva = call_graph.resolve_alias(Rva(seed.fn_rva)).0;
        if neighborhood.insert(rva) {
            bfs.push_back((rva, 0));
        }
    }
    for vt_rvas in class_to_static_vtables.values() {
        for &vt_rva in vt_rvas {
            if let Some(vt) = static_vtables.vtables.iter().find(|v| v.rva == vt_rva) {
                for &slot_rva in &vt.slots {
                    let rva = call_graph.resolve_alias(Rva(slot_rva)).0;
                    if neighborhood.insert(rva) {
                        bfs.push_back((rva, 0));
                    }
                }
            }
        }
    }
    while let Some((cur, dist)) = bfs.pop_front() {
        if dist >= max_hops || neighborhood.len() >= MAX_NEIGHBORHOOD_FUNCTIONS {
            continue;
        }
        for next in callees_of
            .get(&cur)
            .into_iter()
            .flatten()
            .chain(callers_of.get(&cur).into_iter().flatten())
        {
            if neighborhood.len() >= MAX_NEIGHBORHOOD_FUNCTIONS {
                break;
            }
            if neighborhood.insert(*next) {
                bfs.push_back((*next, dist + 1));
            }
        }
    }

    // Build native StructureBatch via `cfg` + `flow::collect_typed_calls` + `access::calls::collect`,
    // collapsing single-jump thunks via `call_graph.resolve_alias`.
    let exe_lower = exe_sha256.to_ascii_lowercase();
    let mut call_meta = CallMetadata::default();
    let mut virtual_calls_by_fn: BTreeMap<u32, Vec<VirtualCallSite>> = BTreeMap::new();
    let mut fn_records: Vec<FunctionHypothesis> = Vec::new();
    // Direct argument flow edges: (caller, caller_param, callee, callee_arg, site_rva)
    let mut direct_edges: Vec<(u32, u32, u32, u32, u32)> = Vec::new();

    for &fn_rva in &neighborhood {
        let Some(graph) = cfg::from_image_indexed(image, func_index, Rva(fn_rva)) else {
            continue;
        };
        let _sites = access_calls::collect(&graph, &exe_lower, &call_meta).ok();
        let typed = flow::collect_typed_calls(
            &graph,
            [Some(0), Some(1), Some(2), Some(3)],
            flow::Limits::default(),
        );

        let mut calls_by_site: BTreeMap<(u32, u32), Vec<ArgFlowHypothesis>> = BTreeMap::new();
        for dc in &typed.direct_calls {
            let resolved_callee = call_graph.resolve_alias(Rva(dc.callee_rva)).0;
            direct_edges.push((
                fn_rva,
                dc.owner,
                resolved_callee,
                dc.callee_arg,
                dc.site_rva,
            ));
            calls_by_site
                .entry((dc.site_rva, resolved_callee))
                .or_default()
                .push(ArgFlowHypothesis {
                    arg_index: dc.callee_arg,
                    source_kind: "param".to_owned(),
                    param_index: Some(dc.owner),
                    global_rva: None,
                    deref_path: Vec::new(),
                    offset: 0,
                    is_deref: false,
                });
        }
        let mut calls: Vec<CallHypothesis> = calls_by_site
            .into_iter()
            .map(|((site_rva, callee_rva), arg_flows)| CallHypothesis {
                site_rva,
                callee_rva: Some(callee_rva),
                indirect: false,
                arg_flows,
            })
            .collect();
        for vc in &typed.virtual_calls {
            calls.push(CallHypothesis {
                site_rva: vc.site_rva,
                callee_rva: None,
                indirect: true,
                arg_flows: Vec::new(),
            });
        }
        if !typed.virtual_calls.is_empty() {
            virtual_calls_by_fn.insert(fn_rva, typed.virtual_calls);
        }
        fn_records.push(FunctionHypothesis {
            entry_rva: fn_rva,
            status: FunctionStatus::Ok,
            reason: None,
            decompile_ms: None,
            sites: Vec::new(),
            calls,
            signature: None,
            limitations: Vec::new(),
        });
    }

    let batch = StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: exe_lower.clone(),
        image_base: image.image_base(),
        provider: "sledgehammer.flow".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        jdk_version: "none".to_owned(),
        exporter_sha256: file_sha256(b"sledgehammer.flow"),
        settings: BatchSettings {
            decompile_timeout_secs: 1,
            max_functions: MAX_NEIGHBORHOOD_FUNCTIONS,
            analysis_mode: "targeted".to_owned(),
            simplify_style: "decompile".to_owned(),
            c_output: false,
        },
        functions: fn_records,
    };

    let seed_anchors: Vec<(u32, u32, String)> = seeds
        .iter()
        .map(|s| {
            (
                call_graph.resolve_alias(Rva(s.fn_rva)).0,
                s.param_index,
                s.type_name.clone(),
            )
        })
        .collect();

    // Run bidirectional `object_graph::propagate_pointers` as the conflict-checking core.
    let obj_prop = propagate_pointers(hierarchy, &batch, &seed_anchors, max_hops)?;

    // Track exact `(seed_id, seed_rva, hop, direction, via_site)` provenance across both
    // bidirectional direct flows and typed virtual dispatch sites (never overriding conflicts).
    #[derive(Clone)]
    struct Provenance {
        type_name: String,
        seed_id: String,
        seed_rva: u32,
        hop: u32,
        direction: Option<PropagationDirection>,
        via_site_rva: u32,
    }

    let mut state: BTreeMap<(u32, u32), Provenance> = BTreeMap::new();
    let mut conflicted: BTreeSet<(u32, u32)> = BTreeSet::new();
    for param in &obj_prop.param_types {
        if param.conflicting {
            conflicted.insert((param.fn_rva, param.param_index));
        }
    }
    for seed in &seeds {
        let rva = call_graph.resolve_alias(Rva(seed.fn_rva)).0;
        let key = (rva, seed.param_index);
        if conflicted.contains(&key) {
            continue;
        }
        let canonical = hierarchy
            .resolve_name(&seed.type_name)
            .map_or_else(|| seed.type_name.clone(), str::to_owned);
        state.entry(key).or_insert_with(|| Provenance {
            type_name: canonical,
            seed_id: seed.seed_id.clone(),
            seed_rva: rva,
            hop: 0,
            direction: None,
            via_site_rva: rva,
        });
    }

    let mut virtual_targets_resolved = 0usize;
    let mut seen_virtual_edges: BTreeSet<(u32, u32)> = BTreeSet::new();

    for _hop_round in 1..=max_hops {
        let snapshot = state.clone();
        let mut proposals: BTreeMap<(u32, u32), Vec<Provenance>> = BTreeMap::new();

        // 1. Bidirectional direct call-argument propagation.
        for &(caller, caller_param, callee, callee_arg, site_rva) in &direct_edges {
            let caller_key = (caller, caller_param);
            let callee_key = (callee, callee_arg);

            if let Some(prev) = snapshot.get(&caller_key) {
                if prev.hop < max_hops && !conflicted.contains(&callee_key) {
                    proposals.entry(callee_key).or_default().push(Provenance {
                        type_name: prev.type_name.clone(),
                        seed_id: prev.seed_id.clone(),
                        seed_rva: prev.seed_rva,
                        hop: prev.hop + 1,
                        direction: Some(PropagationDirection::CallerToCallee),
                        via_site_rva: site_rva,
                    });
                }
            }
            if let Some(prev) = snapshot.get(&callee_key) {
                if prev.hop < max_hops && !conflicted.contains(&caller_key) {
                    proposals.entry(caller_key).or_default().push(Provenance {
                        type_name: prev.type_name.clone(),
                        seed_id: prev.seed_id.clone(),
                        seed_rva: prev.seed_rva,
                        hop: prev.hop + 1,
                        direction: Some(PropagationDirection::CalleeToCaller),
                        via_site_rva: site_rva,
                    });
                }
            }
        }

        // 2. Typed virtual call resolution across class + derived classes (as a set).
        for (&caller_rva, vcalls) in &virtual_calls_by_fn {
            for vc in vcalls {
                if vc.vtable_offset != 0 {
                    continue;
                }
                let Some(prev) = snapshot.get(&(caller_rva, vc.owner)) else {
                    continue;
                };
                if prev.hop >= max_hops {
                    continue;
                }
                let targets = resolve_virtual_targets(
                    &prev.type_name,
                    vc.slot,
                    hierarchy,
                    static_vtables,
                    &class_to_static_vtables,
                    &derived_static_vtables,
                );
                for raw_target in targets {
                    let target_rva = call_graph.resolve_alias(Rva(raw_target)).0;
                    if seen_virtual_edges.insert((vc.site_rva, target_rva)) {
                        let _ = call_meta.indirect(&exe_lower, vc.site_rva, &exe_lower, target_rva);
                        virtual_targets_resolved += 1;
                    }
                    let target_key = (target_rva, 0);
                    if !conflicted.contains(&target_key) {
                        proposals.entry(target_key).or_default().push(Provenance {
                            type_name: prev.type_name.clone(),
                            seed_id: prev.seed_id.clone(),
                            seed_rva: prev.seed_rva,
                            hop: prev.hop + 1,
                            direction: Some(PropagationDirection::VirtualDispatch),
                            via_site_rva: vc.site_rva,
                        });
                    }
                }
            }
        }

        let mut changed = false;
        for (key, cands) in proposals {
            if conflicted.contains(&key) || state.contains_key(&key) {
                continue;
            }
            // Check compatibility among proposed types for `key`.
            let distinct_types: BTreeSet<&str> =
                cands.iter().map(|c| c.type_name.as_str()).collect();
            let chosen_type = if distinct_types.len() == 1 {
                (*distinct_types.iter().next().expect("non-empty")).to_owned()
            } else {
                // Allow compatible base/derived hierarchy collapse to the common base.
                let base_match = distinct_types.iter().find(|&&cand_base| {
                    distinct_types.iter().all(|&other| {
                        other == cand_base || hierarchy.is_derived_from(other, cand_base)
                    })
                });
                match base_match {
                    Some(&base) => base.to_owned(),
                    None => {
                        conflicted.insert(key);
                        continue;
                    }
                }
            };
            // Deterministic minimal-hop representative.
            let mut best = cands
                .into_iter()
                .min_by(|a, b| {
                    a.hop
                        .cmp(&b.hop)
                        .then(a.seed_id.cmp(&b.seed_id))
                        .then(a.via_site_rva.cmp(&b.via_site_rva))
                })
                .expect("non-empty");
            best.type_name = chosen_type;
            state.insert(key, best);
            changed = true;
        }
        if !changed {
            break;
        }
    }

    // Collect propagated leads (`hop >= 1`) and sort deterministically.
    let mut leads = Vec::new();
    for ((fn_rva, param_index), prov) in &state {
        if prov.hop == 0 {
            continue;
        }
        let Some(direction) = prov.direction else {
            continue;
        };
        leads.push(PropagatedLead {
            fn_rva: *fn_rva,
            param_index: *param_index,
            type_name: prov.type_name.clone(),
            seed_id: prov.seed_id.clone(),
            seed_rva: prov.seed_rva,
            hop: prov.hop,
            direction,
            via_site_rva: prov.via_site_rva,
        });
    }
    leads.sort();

    // Write leads into `GoalCatalog` strictly as `GoalStatus::Lead` with `EvidenceKind::StaticAnchor`.
    // This code path propagated the types, so it attests the anchors it writes.
    let catalog_leads_written = if persist_leads {
        let attested_by = Attestation::tool(tool_names::PROPAGATE, env!("CARGO_PKG_VERSION"))?;
        apply_leads_to_catalog(catalog, &exe_lower, &leads, &attested_by)
    } else {
        0
    };

    let mut by_hop: BTreeMap<u32, HopStats> = BTreeMap::new();
    for lead in &leads {
        by_hop.entry(lead.hop).or_default().leads += 1;
    }

    Ok(PropagationCliReport {
        schema: PROPAGATE_SCHEMA.to_owned(),
        exe_sha256: exe_lower,
        verified: false,
        max_hops,
        seeds_count: seeds.len(),
        leads_count: leads.len(),
        virtual_targets_resolved,
        catalog_leads_written,
        by_hop,
        seeds,
        leads,
    })
}

/// Scores a [`PropagationCliReport`] by hop count against an oracle map of
/// `fn_rva -> expected_type_name` (updates `by_hop` `correct`, `wrong`, and `precision`).
pub fn score_propagation_against_map(
    report: &mut PropagationCliReport,
    oracle_types: &BTreeMap<u32, String>,
) {
    let mut counts: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for lead in &report.leads {
        let entry = counts.entry(lead.hop).or_default();
        if let Some(expected) = oracle_types.get(&lead.fn_rva) {
            if expected == &lead.type_name {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
    }
    for (&hop, stats) in &mut report.by_hop {
        let (correct, wrong) = counts.get(&hop).copied().unwrap_or((0, 0));
        let total = correct + wrong;
        stats.correct = Some(correct);
        stats.wrong = Some(wrong);
        stats.precision = (total > 0).then(|| correct as f64 / total as f64);
    }
}

fn apply_leads_to_catalog(
    catalog: &mut GoalCatalog,
    exe_sha256: &str,
    leads: &[PropagatedLead],
    attested_by: &Attestation,
) -> usize {
    // Group leads by function RVA (keeping the earliest hop per function).
    let mut best_by_fn: BTreeMap<u32, Vec<&PropagatedLead>> = BTreeMap::new();
    for lead in leads {
        best_by_fn.entry(lead.fn_rva).or_default().push(lead);
    }

    let mut written = 0usize;
    for (fn_rva, fn_leads) in best_by_fn {
        let primary = fn_leads
            .iter()
            .copied()
            .min_by_key(|l| (l.hop, l.param_index))
            .expect("non-empty");
        let contract = format!("fn(arg{}: {})", primary.param_index, primary.type_name);
        let ev_id = format!(
            "prop:h{}:0x{:08X}:p{}",
            primary.hop, fn_rva, primary.param_index
        );
        let evidence = EvidenceItem {
            id: ev_id.clone(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: format!(
                "Propagated type `{}` on param {} from seed `{}` in {} hop(s) via {} (site 0x{:08X}).",
                primary.type_name,
                primary.param_index,
                primary.seed_id,
                primary.hop,
                primary.direction.as_str(),
                primary.via_site_rva
            ),
            source_ref: format!("fn:0x{fn_rva:08X}"),
            build: exe_sha256.to_owned(),
            project_revision: catalog.project_revision.clone(),
            target_value: Some(fn_rva),
            stale: false,
            attested_by: Some(attested_by.clone()),
        };

        // Never alter an already-Approved, ObservedLive, or Held goal.
        if let Some(existing) = catalog
            .goals
            .iter_mut()
            .find(|g| g.candidate.as_ref().and_then(|c| c.rva) == Some(fn_rva))
        {
            if matches!(
                existing.status,
                GoalStatus::Approved | GoalStatus::ObservedLive | GoalStatus::Held
            ) {
                continue;
            }
            existing.status = GoalStatus::Lead;
            if let Some(cand) = existing.candidate.as_mut() {
                if cand.contract.is_none() {
                    cand.contract = Some(contract);
                }
            }
            if !existing.evidence.iter().any(|e| e.id == ev_id) {
                existing.evidence.push(evidence);
            }
            written += 1;
            continue;
        }

        let goal_id = format!("propagate.fn_0x{fn_rva:08X}");
        if let Some(existing) = catalog.goals.iter_mut().find(|g| g.id == goal_id) {
            if matches!(
                existing.status,
                GoalStatus::Approved | GoalStatus::ObservedLive | GoalStatus::Held
            ) {
                continue;
            }
            existing.status = GoalStatus::Lead;
            if !existing.evidence.iter().any(|e| e.id == ev_id) {
                existing.evidence.push(evidence);
            }
            written += 1;
            continue;
        }

        if catalog.goals.len() >= sledgehammer_goals::goals::MAX_GOALS {
            break;
        }
        catalog.goals.push(Goal {
            id: goal_id,
            title: format!("{} helper at 0x{fn_rva:08X}", primary.type_name),
            description: format!(
                "Static type-propagation lead ({} hop(s) from seed `{}` via {}).",
                primary.hop,
                primary.seed_id,
                primary.direction.as_str()
            ),
            domain: "cap.propagate".to_owned(),
            kind: TargetKind::Function,
            source: GoalSource::Custom,
            playbook: Playbook::StaticApi,
            status: GoalStatus::Lead,
            depends_on: Vec::new(),
            candidate: Some(GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: Vec::new(),
                contract: Some(contract),
                field_spec: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: None,
            }),
            evidence: vec![evidence],
            hold_reason: None,
            held_from_build: None,
            held_approval: None,
            approval: None,
        });
        written += 1;
    }

    written
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};

    fn emit_call_rel32(code: &mut Vec<u8>, text_rva: u32, target_rva: u32) {
        let insn_rva = text_rva + code.len() as u32;
        let disp = (target_rva as i64 - (insn_rva + 5) as i64) as i32;
        code.push(0xE8);
        code.extend_from_slice(&disp.to_le_bytes());
    }

    fn emit_jmp_rel32(code: &mut Vec<u8>, text_rva: u32, target_rva: u32) {
        let insn_rva = text_rva + code.len() as u32;
        let disp = (target_rva as i64 - (insn_rva + 5) as i64) as i32;
        code.push(0xE9);
        code.extend_from_slice(&disp.to_le_bytes());
    }

    fn emit_lea_rip(code: &mut Vec<u8>, text_rva: u32, reg_code: u8, target_rva: u32) {
        let insn_rva = text_rva + code.len() as u32;
        let rex = if reg_code >= 8 { 0x4C } else { 0x48 };
        let modrm = 0x05 | ((reg_code & 7) << 3);
        let disp = (target_rva as i64 - (insn_rva + 7) as i64) as i32;
        code.push(rex);
        code.push(0x8D);
        code.push(modrm);
        code.extend_from_slice(&disp.to_le_bytes());
    }

    #[test]
    fn s07_propagates_12_seeds_bidirectionally_and_via_virtual_dispatch_as_leads_only() {
        // Build a synthetic PE with 12 distinct seeded functions across 12 classes:
        //   For each class `i` in 0..12:
        //     - `seed_fn[i]` (Approved goal, param 0 = `Class{i}`):
        //         calls `hop1_callee[i]` (passing rcx) -> caller->callee hop 1
        //     - `hop1_callee[i]`:
        //         calls `hop2_callee[i]` via single-jump thunk `thunk[i]` -> hop 2 (tests S-03 thunk collapse!)
        //     - `hop1_caller[i]`:
        //         calls `seed_fn[i]` (passing rcx) -> callee->caller hop 1
        //   Additionally for Class0, plant a static Base + Derived vtable (no RTTI) and a virtual
        //   dispatch inside `hop1_callee[0]`: `mov rax, [rcx]; call [rax + 8]; ret` resolving to
        //   BOTH `vbase_slot1` AND `vderived_slot1`!
        let text = section_rva(0);
        let rdata = section_rva(1);
        let pdata_rva = section_rva(2);
        let base = 0x1_4000_0000u64;

        // Lay out deterministic fixed RVAs in `.text` (0x20 stride per function).
        let slot_rva = |idx: u32| text + idx * 0x20;
        let seed_rva = |i: u32| slot_rva(i); // 0..12
        let hop1_callee_rva = |i: u32| slot_rva(12 + i); // 12..24
        let thunk_rva = |i: u32| slot_rva(24 + i); // 24..36
        let hop2_callee_rva = |i: u32| slot_rva(36 + i); // 36..48
        let hop1_caller_rva = |i: u32| slot_rva(48 + i); // 48..60
        let vbase_slot1_rva = slot_rva(60);
        let vderived_slot1_rva = slot_rva(61);
        let ctor_base_rva = slot_rva(62);
        let ctor_derived_rva = slot_rva(63);

        // Two adjacent static vtables in `.rdata` (no RTTI):
        //   vt_base    @ rdata + 0x00: [seed_rva(0), vbase_slot1_rva]
        //   vt_derived @ rdata + 0x10: [seed_rva(0), vderived_slot1_rva]
        let vt_base_rva = rdata;
        let vt_derived_rva = rdata + 0x10;
        let mut rdata_bytes = Vec::new();
        for target in [
            seed_rva(0),
            vbase_slot1_rva,
            seed_rva(0),
            vderived_slot1_rva,
        ] {
            rdata_bytes.extend_from_slice(&(base + u64::from(target)).to_le_bytes());
        }
        rdata_bytes.extend_from_slice(&[0u8; 16]);

        let mut code = vec![0xCCu8; 64 * 0x20];
        let mut pdata_entries: Vec<(u32, u32)> = Vec::new();

        let mut write_fn = |start_rva: u32, body: &[u8]| {
            let off = (start_rva - text) as usize;
            code[off..off + body.len()].copy_from_slice(body);
            pdata_entries.push((start_rva, start_rva + body.len() as u32));
        };

        // 1. `seed_fn[i]`: call hop1_callee[i]; ret
        for i in 0..12u32 {
            let start = seed_rva(i);
            let mut body = Vec::new();
            let disp = (hop1_callee_rva(i) as i64 - (start + 5) as i64) as i32;
            body.push(0xE8);
            body.extend_from_slice(&disp.to_le_bytes());
            body.push(0xC3);
            write_fn(start, &body);
        }

        // 2. `hop1_callee[i]`: call thunk[i]; (for i==0 also virtual dispatch `[rcx]->slot 1`); ret
        for i in 0..12u32 {
            let start = hop1_callee_rva(i);
            let mut body = Vec::new();
            // Save rcx in rbx for i==0 so we can make both a direct call and virtual call.
            if i == 0 {
                // push rbx (53); mov rbx, rcx (48 89 CB)
                body.extend_from_slice(&[0x53, 0x48, 0x89, 0xCB]);
                let insn_rva = start + body.len() as u32;
                let disp = (thunk_rva(i) as i64 - (insn_rva + 5) as i64) as i32;
                body.push(0xE8);
                body.extend_from_slice(&disp.to_le_bytes());
                // mov rcx, rbx (48 89 D9); mov rax, [rcx] (48 8B 01); call [rax + 8] (FF 50 08); pop rbx (5B); ret (C3)
                body.extend_from_slice(&[
                    0x48, 0x89, 0xD9, 0x48, 0x8B, 0x01, 0xFF, 0x50, 0x08, 0x5B, 0xC3,
                ]);
            } else {
                let disp = (thunk_rva(i) as i64 - (start + 5) as i64) as i32;
                body.push(0xE8);
                body.extend_from_slice(&disp.to_le_bytes());
                body.push(0xC3);
            }
            write_fn(start, &body);
        }

        // 3. `thunk[i]`: jmp hop2_callee[i]
        for i in 0..12u32 {
            let start = thunk_rva(i);
            let mut body = Vec::new();
            let disp = (hop2_callee_rva(i) as i64 - (start + 5) as i64) as i32;
            body.push(0xE9);
            body.extend_from_slice(&disp.to_le_bytes());
            write_fn(start, &body);
        }

        // 4. `hop2_callee[i]`: mov eax, [rcx + 0x10]; ret
        for i in 0..12u32 {
            write_fn(hop2_callee_rva(i), &[0x8B, 0x41, 0x10, 0xC3]);
        }

        // 5. `hop1_caller[i]`: call seed_fn[i]; ret
        for i in 0..12u32 {
            let start = hop1_caller_rva(i);
            let mut body = Vec::new();
            let disp = (seed_rva(i) as i64 - (start + 5) as i64) as i32;
            body.push(0xE8);
            body.extend_from_slice(&disp.to_le_bytes());
            body.push(0xC3);
            write_fn(start, &body);
        }

        // 6. Virtual slot targets (vbase_slot1 and vderived_slot1) + constructors for static vtables.
        write_fn(vbase_slot1_rva, &[0x8B, 0x41, 0x14, 0xC3]);
        write_fn(vderived_slot1_rva, &[0x8B, 0x41, 0x18, 0xC3]);

        // ctor_base: lea rax, [rip + vt_base]; mov [rcx], rax; ret
        {
            let mut body = Vec::new();
            emit_lea_rip(&mut body, ctor_base_rva, 0, vt_base_rva);
            body.extend_from_slice(&[0x48, 0x89, 0x01, 0xC3]);
            write_fn(ctor_base_rva, &body);
        }
        // ctor_derived: lea rax, [rip + vt_base]; mov [rcx], rax; lea rax, [rip + vt_derived]; mov [rcx], rax; ret
        {
            let mut body = Vec::new();
            emit_lea_rip(&mut body, ctor_derived_rva, 0, vt_base_rva);
            body.extend_from_slice(&[0x48, 0x89, 0x01]);
            emit_lea_rip(&mut body, ctor_derived_rva, 0, vt_derived_rva);
            body.extend_from_slice(&[0x48, 0x89, 0x01, 0xC3]);
            write_fn(ctor_derived_rva, &body);
        }

        // Keep helper references live so clippy sees them used.
        let _ = (emit_call_rel32, emit_jmp_rel32);

        pdata_entries.sort_by_key(|&(s, _)| s);
        let mut pdata = Vec::new();
        let unwind_rva = pdata_rva + (pdata_entries.len() as u32) * 12;
        for (s, e) in &pdata_entries {
            pdata.extend_from_slice(&s.to_le_bytes());
            pdata.extend_from_slice(&e.to_le_bytes());
            pdata.extend_from_slice(&unwind_rva.to_le_bytes());
        }
        let pdata_len = pdata.len() as u32;
        pdata.extend_from_slice(&[1, 0, 0, 0]);

        let pe_bytes = PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .section(".rdata", SCN_RDATA, rdata_bytes)
            .section(".pdata", SCN_RDATA, pdata)
            .data_directory(3, pdata_rva, pdata_len)
            .build_file();
        let img = PeImage::from_file_bytes(&pe_bytes).unwrap();
        let sha = file_sha256(&pe_bytes);

        // Build a GoalCatalog with 12 Approved seed goals and oracle truth map.
        let mut catalog = GoalCatalog::new_empty(&sha, None).unwrap();
        let mut oracle: BTreeMap<u32, String> = BTreeMap::new();
        for i in 0..12u32 {
            let cls = format!("EntityType{i:02}");
            catalog.goals.push(Goal {
                id: format!("seed.entity_{i:02}"),
                title: format!("{cls} root"),
                description: "Approved seed".to_owned(),
                domain: "cap.entity".to_owned(),
                kind: TargetKind::Function,
                source: GoalSource::Custom,
                playbook: Playbook::StaticApi,
                status: GoalStatus::Approved,
                depends_on: Vec::new(),
                candidate: Some(GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(seed_rva(i)),
                    fn_rva: None,
                    signatures: Vec::new(),
                    contract: Some(format!("fn(this: {cls})")),
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: Some(sha.clone()),
                    verification_errors: Vec::new(),
                    counterevidence: None,
                }),
                evidence: Vec::new(),
                hold_reason: None,
                held_from_build: None,
                held_approval: None,
                approval: None,
            });
            oracle.insert(hop1_callee_rva(i), cls.clone());
            oracle.insert(hop2_callee_rva(i), cls.clone());
            oracle.insert(hop1_caller_rva(i), cls.clone());
        }
        oracle.insert(vbase_slot1_rva, "EntityType00".to_owned());
        oracle.insert(vderived_slot1_rva, "EntityType00".to_owned());

        let mut report = run_propagation(&img, &sha, &mut catalog, &[], 3).unwrap();
        score_propagation_against_map(&mut report, &oracle);

        assert_eq!(report.seeds_count, 12);
        // Hop 1: 12 caller->callee + 12 callee->caller = 24 leads.
        let h1 = report.by_hop.get(&1).expect("hop 1 stats");
        assert_eq!(h1.leads, 24);
        assert_eq!(h1.precision, Some(1.0));
        // Hop 2: 12 thunk-collapsed hop2_callees + 2 virtual targets (base + derived) = 14 leads.
        let h2 = report.by_hop.get(&2).expect("hop 2 stats");
        assert_eq!(h2.leads, 14);
        assert_eq!(h2.precision, Some(1.0));
        assert!(report.virtual_targets_resolved >= 2);
        assert!(report
            .leads
            .iter()
            .any(|l| l.fn_rva == vbase_slot1_rva
                && l.direction == PropagationDirection::VirtualDispatch));
        assert!(report.leads.iter().any(|l| l.fn_rva == vderived_slot1_rva
            && l.direction == PropagationDirection::VirtualDispatch));

        // Hard invariant: NO propagated lead in GoalCatalog is ever marked better than GoalStatus::Lead!
        let lead_goals: Vec<&Goal> = catalog
            .goals
            .iter()
            .filter(|g| g.id.starts_with("propagate."))
            .collect();
        assert_eq!(lead_goals.len(), 38);
        for g in lead_goals {
            assert_eq!(
                g.status,
                GoalStatus::Lead,
                "lead {} promoted above Lead!",
                g.id
            );
            assert!(g
                .evidence
                .iter()
                .all(|e| e.kind == EvidenceKind::StaticAnchor));
        }
    }
}
