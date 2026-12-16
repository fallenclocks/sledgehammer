//! Harvesting an image as it runs.
//!
//! Some games ship an EXE whose code is encrypted or scrambled on disk and restored only
//! once the game runs (anti-tamper protection). A harvest of the file then finds almost
//! nothing. [`harvest_image`] runs the same [`catalog::harvest`] and
//! [`CallGraph::build`] over an image as mapped in memory, and a [`Harvest`] keeps only
//! what they derive: strings, class names, registries and call edges. No code bytes are
//! kept, so the file holds the game's names and strings and stays on the developer's PC,
//! like a catalog.
//!
//! The in-process side lives in `sledgehammer-recorder` (it copies the running module
//! into memory and calls [`harvest_image`]); `sledgehammer-mcp --harvest` loads the file
//! in place of a harvest of the EXE on disk.
//!
//! [`catalog::harvest`]: crate::catalog::harvest

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::rtti::{enumerate_classes, RttiClass};
use sledgehammer_scan::{is_valid_sha256, PeImage, Rva};

use crate::callgraph::{CallGraph, GraphEdges};
use crate::catalog::{
    harvest, vtable_slots, Catalog, Registry, RegistryEntry, RegistryShape, CATALOG_FORMAT,
};
use crate::cfg::{self, Exit};
use crate::flow;
use crate::naming::file_sha256;
use crate::object_graph::ClassHierarchy;
use crate::structure_v2::{
    AccessKind, AlternativeHypothesis, BatchSettings, CallHypothesis, FunctionHypothesis,
    FunctionStatus, OwnerHypothesis, OwnerKind, SiteHypothesis, StructureBatch, ValueKind,
    MAX_FUNCTIONS, STRUCTURE_V2_SCHEMA,
};

/// [`Harvest::format`] of this version.
pub const HARVEST_FORMAT: u32 = 1;

/// One distinct input catalog in capture order, including repeated rows and
/// their original positions. Identical catalogs share a set of capture labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCatalog {
    /// When and how the inputs were taken.
    pub taken: BTreeSet<String>,
    /// The original catalog before normalization.
    pub catalog: Catalog,
}

/// What a harvest of a running image found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Harvest {
    /// [`HARVEST_FORMAT`].
    pub format: u32,
    /// Lowercase hex SHA-256 of the EXE file the image was loaded from.
    pub exe_sha256: String,
    /// When and how it was taken, in words (for example "in-process, 120 s after the
    /// first frame").
    pub taken: String,
    /// Classes, code-referenced strings and registries.
    pub catalog: Catalog,
    /// The input catalogs for a merge. Empty on individual captures and on
    /// legacy files that did not record provenance.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_catalogs: Vec<SourceCatalog>,
    /// Calls and global references.
    pub graph: GraphEdges,
}

impl Harvest {
    /// The call graph.
    #[must_use]
    pub fn call_graph(&self) -> CallGraph {
        CallGraph::from_edges(&self.graph)
    }

    /// Checks the format, graph consistency and that it belongs to the EXE with
    /// `exe_sha256`.
    ///
    /// # Errors
    ///
    /// Says what does not match.
    pub fn check(&self, exe_sha256: &str) -> Result<(), String> {
        if self.format != HARVEST_FORMAT {
            return Err(format!(
                "harvest format {} (this build reads {HARVEST_FORMAT})",
                self.format
            ));
        }
        if self.catalog.format != CATALOG_FORMAT
            || self
                .source_catalogs
                .iter()
                .any(|s| s.catalog.format != CATALOG_FORMAT)
        {
            return Err("unsupported catalog format in harvest".into());
        }
        if !is_valid_sha256(&self.exe_sha256.to_ascii_lowercase()) {
            return Err("harvest has an invalid EXE SHA-256".into());
        }
        if !self.exe_sha256.eq_ignore_ascii_case(exe_sha256) {
            return Err(format!(
                "harvested from EXE {} but this is {exe_sha256}",
                self.exe_sha256
            ));
        }
        if self.graph.global_writes.is_empty() {
            return Ok(());
        }
        let globals: BTreeSet<_> = self.graph.globals.iter().copied().collect();
        if self
            .graph
            .global_writes
            .iter()
            .any(|write| !globals.contains(write))
        {
            return Err("harvest has a global write without a matching reference".into());
        }
        Ok(())
    }
}

/// Harvests `image` (normally a copy of a running module, see
/// [`PeImage::from_mapped`]).
#[must_use]
pub fn harvest_image(image: &PeImage<'_>, exe_sha256: &str, taken: &str) -> Harvest {
    Harvest {
        format: HARVEST_FORMAT,
        exe_sha256: exe_sha256.to_ascii_lowercase(),
        taken: taken.to_owned(),
        catalog: harvest(image),
        source_catalogs: Vec::new(),
        graph: CallGraph::build(image).to_edges(),
    }
}

const LIVE_FLOW_PROVIDER: &str = "sledgehammer.live_flow";
const LIVE_FLOW_EXPORTER_ID: &[u8] = b"sledgehammer.live_flow/1";
const LIVE_FLOW_RTTI_SLOTS: u32 = 512;
const LIVE_FLOW_MAX_HELPERS: usize = 4;

/// Runs in-memory native CFG + bounded flow analysis over `image` (including a
/// loader-mapped memory copy via [`PeImage::from_mapped`]) and emits a metadata-only
/// `sledgehammer.structure/2` [`StructureBatch`].
///
/// Produces canonical ASLR-independent RVAs, param-relative offsets, widths,
/// access kinds, and direct call edges with zero code bytes, disassembly, or
/// pseudocode. When `targets` is empty, targets are derived automatically from
/// RTTI vtable slots (prioritized) and registry targets up to `max_functions`.
#[must_use]
pub fn harvest_structure(
    image: &PeImage<'_>,
    exe_sha256: &str,
    targets: &[u32],
    max_functions: usize,
) -> StructureBatch {
    let limit = max_functions.min(MAX_FUNCTIONS);
    if limit > 0 && targets.is_empty() {
        let catalog = harvest(image);
        return harvest_structure_with_catalog(image, exe_sha256, &catalog, targets, max_functions);
    }
    let classes = if limit > 0 {
        enumerate_classes(image, LIVE_FLOW_RTTI_SLOTS)
    } else {
        Vec::new()
    };
    let target_rvas: Vec<u32> = if limit == 0 {
        Vec::new()
    } else {
        targets
            .iter()
            .copied()
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .take(limit)
            .collect()
    };
    harvest_structure_inner(image, exe_sha256, &classes, target_rvas, limit)
}

/// Runs [`harvest_structure`] reusing a previously harvested [`Catalog`] so the
/// caller avoids scanning strings, RTTI, and registries a second time.
///
/// When `targets` is empty, RTTI virtual method targets are prioritized before
/// registry targets before truncating at `max_functions`.
#[must_use]
pub fn harvest_structure_with_catalog(
    image: &PeImage<'_>,
    exe_sha256: &str,
    catalog: &Catalog,
    targets: &[u32],
    max_functions: usize,
) -> StructureBatch {
    let limit = max_functions.min(MAX_FUNCTIONS);
    let target_rvas = if limit == 0 {
        Vec::new()
    } else if targets.is_empty() {
        let mut rtti_targets = BTreeSet::new();
        for cls in &catalog.classes {
            for slots in vtable_slots(cls).into_values() {
                for slot in slots.into_iter().flatten() {
                    if slot.0 != 0 && image.is_code(u64::from(slot.0)) {
                        rtti_targets.insert(slot.0);
                    }
                }
            }
        }
        let mut ordered: Vec<u32> = rtti_targets.iter().copied().collect();
        if ordered.len() < limit {
            let mut reg_targets = BTreeSet::new();
            for registry in &catalog.registries {
                for entry in &registry.entries {
                    if entry.target.0 != 0
                        && !rtti_targets.contains(&entry.target.0)
                        && image.is_code(u64::from(entry.target.0))
                    {
                        reg_targets.insert(entry.target.0);
                    }
                }
            }
            ordered.extend(reg_targets);
        }
        ordered.truncate(limit);
        ordered
    } else {
        targets
            .iter()
            .copied()
            .collect::<BTreeSet<u32>>()
            .into_iter()
            .take(limit)
            .collect()
    };

    harvest_structure_inner(image, exe_sha256, &catalog.classes, target_rvas, limit)
}

fn harvest_structure_inner(
    image: &PeImage<'_>,
    exe_sha256: &str,
    classes: &[RttiClass],
    target_rvas: Vec<u32>,
    limit: usize,
) -> StructureBatch {
    let hierarchy = if limit == 0 {
        ClassHierarchy::default()
    } else {
        ClassHierarchy::from_rtti_classes(classes)
    };
    let (rtti_owners, _) = hierarchy.resolve_virtual_method_owners();
    let fn_index = cfg::FunctionIndex::from_image(image);
    let mut helper_cache: BTreeMap<u32, Option<cfg::Graph>> = BTreeMap::new();
    let functions = target_rvas
        .into_iter()
        .map(|entry_rva| {
            analyze_function_structure(
                image,
                &fn_index,
                entry_rva,
                rtti_owners.get(&entry_rva).map(String::as_str),
                &mut helper_cache,
            )
        })
        .collect();

    StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: exe_sha256.to_ascii_lowercase(),
        image_base: image.preferred_image_base(),
        provider: LIVE_FLOW_PROVIDER.to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        jdk_version: "none".to_owned(),
        exporter_sha256: file_sha256(LIVE_FLOW_EXPORTER_ID),
        settings: BatchSettings {
            decompile_timeout_secs: 1,
            max_functions: limit.max(1),
            analysis_mode: "in_memory_flow".to_owned(),
            simplify_style: "live_flow".to_owned(),
            c_output: false,
        },
        functions,
    }
}

fn analyze_function_structure(
    image: &PeImage<'_>,
    fn_index: &cfg::FunctionIndex,
    entry_rva: u32,
    rtti_this_class: Option<&str>,
    helper_cache: &mut BTreeMap<u32, Option<cfg::Graph>>,
) -> FunctionHypothesis {
    if !image.is_code(u64::from(entry_rva)) {
        return FunctionHypothesis {
            entry_rva,
            status: FunctionStatus::Unmapped,
            reason: Some("target RVA is not in an executable PE section".to_owned()),
            decompile_ms: None,
            sites: Vec::new(),
            calls: Vec::new(),
            signature: None,
            limitations: Vec::new(),
        };
    }

    let Some(graph) = cfg::from_image_indexed(image, fn_index, Rva(entry_rva)) else {
        return FunctionHypothesis {
            entry_rva,
            status: FunctionStatus::Unsupported,
            reason: Some(
                "missing, invalid, or oversized (> 64 KiB) primary .pdata function entry"
                    .to_owned(),
            ),
            decompile_ms: None,
            sites: Vec::new(),
            calls: Vec::new(),
            signature: None,
            limitations: Vec::new(),
        };
    };

    let mut helper_targets = BTreeSet::new();
    for block in graph.blocks.values() {
        match block.exit {
            Exit::Call(Some(target)) | Exit::Tail(target)
                if target != entry_rva && image.is_code(u64::from(target)) =>
            {
                helper_targets.insert(target);
            }
            _ => {}
        }
    }

    let mut helpers = BTreeMap::new();
    for target in helper_targets {
        if helpers.len() >= LIVE_FLOW_MAX_HELPERS {
            break;
        }
        let cached = helper_cache
            .entry(target)
            .or_insert_with(|| cfg::from_image_indexed(image, fn_index, Rva(target)));
        if let Some(helper_graph) = cached {
            helpers.insert(target, helper_graph.clone());
        }
    }

    let report = flow::analyze_with_helpers(
        &graph,
        [Some(0), Some(1), Some(2), Some(3)],
        &helpers,
        flow::Limits::default(),
    );

    let mut calls = Vec::new();
    for block in graph.blocks.values() {
        let Some(last) = block.instructions.last() else {
            continue;
        };
        let site_rva = last.ip() as u32;
        match block.exit {
            Exit::Call(Some(target)) => {
                let callee_rva = image.is_code(u64::from(target)).then_some(target);
                calls.push(CallHypothesis {
                    site_rva,
                    callee_rva,
                    indirect: false,
                    arg_flows: Vec::new(),
                });
            }
            Exit::Call(None) => {
                calls.push(CallHypothesis {
                    site_rva,
                    callee_rva: None,
                    indirect: true,
                    arg_flows: Vec::new(),
                });
            }
            Exit::Tail(target) if image.is_code(u64::from(target)) => {
                calls.push(CallHypothesis {
                    site_rva,
                    callee_rva: Some(target),
                    indirect: false,
                    arg_flows: Vec::new(),
                });
            }
            _ => {}
        }
    }
    calls.sort();
    calls.dedup();

    let mut sites: Vec<SiteHypothesis> = report
        .sites
        .iter()
        .filter(|site| site.via.is_none())
        .map(|site| translate_flow_site(site, rtti_this_class, !report.issues.is_empty()))
        .collect();
    sites.sort();

    let limitations = report
        .issues
        .iter()
        .map(|issue| format!("flow_issue:{}", flow_issue_tag(*issue)))
        .collect();

    FunctionHypothesis {
        entry_rva,
        status: FunctionStatus::Ok,
        reason: None,
        decompile_ms: None,
        sites,
        calls,
        signature: None,
        limitations,
    }
}

fn flow_owner_hypothesis(owner_idx: u32, rtti_this_class: Option<&str>) -> OwnerHypothesis {
    if owner_idx == 0 {
        if let Some(cls) = rtti_this_class {
            return OwnerHypothesis {
                kind: OwnerKind::RttiThis,
                index: Some(0),
                global_rva: None,
                type_name: Some(cls.to_owned()),
                evidence: "rtti_this".to_owned(),
            };
        }
    }
    OwnerHypothesis {
        kind: OwnerKind::Param,
        index: Some(owner_idx),
        global_rva: None,
        type_name: None,
        evidence: "decompiler_param".to_owned(),
    }
}

fn translate_flow_site(
    site: &flow::Site,
    rtti_this_class: Option<&str>,
    has_flow_issues: bool,
) -> SiteHypothesis {
    let access = match site.kind {
        flow::Kind::Read => AccessKind::Read,
        flow::Kind::Write => AccessKind::Write,
        flow::Kind::ReadWrite => AccessKind::ReadWrite,
        flow::Kind::Address => AccessKind::Address,
    };
    let width = site.width.min(64);
    let mut limitations = Vec::new();
    let (owner, deref_path, offset, alternatives) = if let Some(field) = &site.field {
        (
            flow_owner_hypothesis(field.owner, rtti_this_class),
            field.path.clone(),
            field.offset,
            Vec::new(),
        )
    } else if !site.unknown {
        if let Some(first) = site.alternatives.iter().next() {
            let alts = site
                .alternatives
                .iter()
                .skip(1)
                .map(|alt| AlternativeHypothesis {
                    owner: flow_owner_hypothesis(alt.owner, rtti_this_class),
                    deref_path: alt.path.clone(),
                    offset: alt.offset,
                    indexed: false,
                })
                .collect::<Vec<_>>();
            if !alts.is_empty() {
                limitations.push("phi_alternatives".to_owned());
            }
            if has_flow_issues {
                limitations.push("incomplete_flow".to_owned());
            }
            (
                flow_owner_hypothesis(first.owner, rtti_this_class),
                first.path.clone(),
                first.offset,
                alts,
            )
        } else {
            limitations.push("untraced_base".to_owned());
            (unknown_owner(), Vec::new(), 0, Vec::new())
        }
    } else {
        limitations.push("untraced_base".to_owned());
        let alts = site
            .alternatives
            .iter()
            .map(|alt| AlternativeHypothesis {
                owner: flow_owner_hypothesis(alt.owner, rtti_this_class),
                deref_path: alt.path.clone(),
                offset: alt.offset,
                indexed: false,
            })
            .collect::<Vec<_>>();
        if !alts.is_empty() {
            limitations.push("phi_alternatives".to_owned());
        }
        (unknown_owner(), Vec::new(), 0, alts)
    };

    SiteHypothesis {
        site_rva: site.site,
        access,
        width,
        value_kind: ValueKind::Unknown,
        owner,
        deref_path,
        offset,
        indexed: false,
        alternatives,
        limitations,
    }
}

fn unknown_owner() -> OwnerHypothesis {
    OwnerHypothesis {
        kind: OwnerKind::Unknown,
        index: None,
        global_rva: None,
        type_name: None,
        evidence: "unknown".to_owned(),
    }
}

const fn flow_issue_tag(issue: flow::Issue) -> &'static str {
    match issue {
        flow::Issue::Unresolved => "unresolved",
        flow::Issue::Gap => "gap",
        flow::Issue::BlockLimit => "block_limit",
        flow::Issue::InstructionLimit => "instruction_limit",
        flow::Issue::ContextLimit => "context_limit",
        flow::Issue::Recursion => "recursion",
        flow::Issue::Unfollowed => "unfollowed",
    }
}

/// What [`Harvest::merge`] added.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeCounts {
    /// Strings not seen before, or new uses of known ones.
    pub strings: usize,
    /// Classes added or changed by new vtables, slots or alternatives.
    pub classes: usize,
    /// Registries added or extended with new name/target pairs.
    pub registries: usize,
    /// Distinct registration site observations, including new evidence for known pairs.
    #[serde(default)]
    pub registration_sites: usize,
    /// Call edges not seen before.
    pub call_edges: usize,
    /// Global references not seen before.
    pub globals: usize,
    /// Global writes not seen before.
    #[serde(default)]
    pub global_writes: usize,
    /// Imported API symbols added or extended with new call sites.
    #[serde(default)]
    pub imports: usize,
}

impl MergeCounts {
    /// `true` when nothing was added.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.strings == 0
            && self.classes == 0
            && self.registries == 0
            && self.registration_sites == 0
            && self.call_edges == 0
            && self.globals == 0
            && self.global_writes == 0
            && self.imports == 0
    }
}

// Vtable slots are dense prefixes. Sort extensions before their prefixes
// so a partial observation can never replace a complete one. Incompatible
// sequences stay side by side, with offsets and slot indices intact.
fn normalize_tables(class: &mut RttiClass) {
    class.vtables.sort_by(|a, b| {
        (a.offset, a.rva)
            .cmp(&(b.offset, b.rva))
            .then_with(|| b.slots.cmp(&a.slots))
    });
    class.vtables.dedup_by(|short, long| {
        short.offset == long.offset && short.rva == long.rva && long.slots.starts_with(&short.slots)
    });
}

fn merge_classes(current: &mut Vec<RttiClass>, later: Vec<RttiClass>) -> usize {
    let mut classes: BTreeMap<_, RttiClass> = BTreeMap::new();
    let mut changed = BTreeSet::new();
    for (incoming, rows) in [(false, std::mem::take(current)), (true, later)] {
        for mut class in rows {
            let key = (class.decorated.clone(), class.type_descriptor);
            normalize_tables(&mut class);
            if let Some(previous) = classes.get(&key) {
                if class == *previous {
                    continue;
                }
                // Choose metadata deterministically, preferring a more complete
                // hierarchy. Source catalogs retain both original base orders.
                if (previous.bases.len(), &previous.bases, &previous.name)
                    > (class.bases.len(), &class.bases, &class.name)
                {
                    class.bases.clone_from(&previous.bases);
                    class.name.clone_from(&previous.name);
                }
                class.vtables.extend_from_slice(&previous.vtables);
                normalize_tables(&mut class);
                if class == *previous {
                    continue;
                }
            }
            if incoming {
                changed.insert(key.clone());
            }
            classes.insert(key, class);
        }
    }
    current.extend(classes.into_values());
    current.sort_by(|a, b| a.name.cmp(&b.name));
    changed.len()
}

fn merge_registries(current: &mut Vec<Registry>, later: Vec<Registry>) -> usize {
    let mut rows: BTreeMap<RegistryShape, BTreeSet<RegistryEntry>> = BTreeMap::new();
    for registry in current.drain(..) {
        rows.entry(registry.shape)
            .or_default()
            .extend(registry.entries);
    }
    let mut changed = BTreeSet::new();
    for registry in later {
        let is_new = !rows.contains_key(&registry.shape);
        let entries = rows.entry(registry.shape.clone()).or_default();
        let before = entries.len();
        entries.extend(registry.entries);
        if is_new || entries.len() > before {
            changed.insert(registry.shape);
        }
    }
    current.extend(rows.into_iter().map(|(shape, entries)| Registry {
        shape,
        entries: entries.into_iter().collect(),
    }));
    current.sort_by_key(|r| std::cmp::Reverse(r.entries.len()));
    changed.len()
}

fn union<T: Ord>(mine: &mut Vec<T>, theirs: Vec<T>) -> usize {
    let mut set: BTreeSet<T> = mine.drain(..).collect();
    let before = set.len();
    set.extend(theirs);
    let n = set.len() - before;
    *mine = set.into_iter().collect();
    n
}

impl Harvest {
    fn keep_sources(&mut self, later: &mut Self) {
        if self.source_catalogs.is_empty() {
            self.source_catalogs.push(SourceCatalog {
                taken: BTreeSet::from([self.taken.clone()]),
                catalog: self.catalog.clone(),
            });
        }
        // Most recorder passes repeat the previous catalog. Compare by
        // reference before cloning what may be a large snapshot.
        if later.source_catalogs.is_empty() {
            if let Some(known) = self
                .source_catalogs
                .iter_mut()
                .find(|s| s.catalog == later.catalog)
            {
                known.taken.insert(later.taken.clone());
            } else {
                self.source_catalogs.push(SourceCatalog {
                    taken: BTreeSet::from([later.taken.clone()]),
                    catalog: later.catalog.clone(),
                });
            }
            return;
        }
        for source in later.source_catalogs.drain(..) {
            if let Some(known) = self
                .source_catalogs
                .iter_mut()
                .find(|s| s.catalog == source.catalog)
            {
                known.taken.extend(source.taken);
            } else {
                self.source_catalogs.push(source);
            }
        }
    }

    /// Adds what a later harvest of the same image found: code decoded only once it is
    /// first used shows up in later passes. Nothing already found is dropped. `taken`
    /// and the image summary come from `later`.
    ///
    /// # Errors
    ///
    /// Rejects unsupported formats, invalid digests, writes without a corresponding
    /// reference and mismatched EXE builds before changing the current harvest.
    pub fn merge(&mut self, mut later: Self) -> Result<MergeCounts, String> {
        self.check(&self.exe_sha256)?;
        later.check(&self.exe_sha256)?;
        self.keep_sources(&mut later);
        let mut added = MergeCounts::default();
        self.taken = later.taken;
        self.catalog.image = later.catalog.image;

        added.classes = merge_classes(&mut self.catalog.classes, later.catalog.classes);
        added.registries = merge_registries(&mut self.catalog.registries, later.catalog.registries);
        // Only legacy inputs lack a site scan. Keep distinct observations even
        // when the same instruction or name/target pair appears more than once.
        if self.catalog.registration_sites.is_some() || later.catalog.registration_sites.is_some() {
            added.registration_sites = union(
                self.catalog.registration_sites.get_or_insert_default(),
                later.catalog.registration_sites.unwrap_or_default(),
            );
        }

        let mut strings: BTreeMap<(u32, String), usize> = self
            .catalog
            .strings
            .iter()
            .enumerate()
            .map(|(i, s)| ((s.rva.0, s.text.clone()), i))
            .collect();
        for s in later.catalog.strings {
            match strings.get(&(s.rva.0, s.text.clone())) {
                Some(&i) => {
                    let known = &mut self.catalog.strings[i].uses;
                    let before = known.len();
                    for u in s.uses {
                        if !known.iter().any(|k| k.insn == u.insn) {
                            known.push(u);
                        }
                    }
                    if known.len() > before {
                        known.sort_by_key(|u| u.insn);
                        added.strings += 1;
                    }
                }
                None => {
                    strings.insert((s.rva.0, s.text.clone()), self.catalog.strings.len());
                    self.catalog.strings.push(s);
                    added.strings += 1;
                }
            }
        }
        self.catalog.strings.sort_by_key(|s| s.rva);

        let mut imports: BTreeMap<(u32, String, String), usize> = self
            .catalog
            .imports
            .iter()
            .enumerate()
            .map(|(i, imp)| ((imp.iat_rva.0, imp.dll.clone(), imp.symbol.clone()), i))
            .collect();
        for imp in later.catalog.imports {
            let key = (imp.iat_rva.0, imp.dll.clone(), imp.symbol.clone());
            match imports.get(&key) {
                Some(&i) => {
                    let known = &mut self.catalog.imports[i].uses;
                    let before = known.len();
                    for u in imp.uses {
                        if !known.iter().any(|k| k.insn == u.insn && k.kind == u.kind) {
                            known.push(u);
                        }
                    }
                    if known.len() > before {
                        known.sort();
                        known.dedup();
                        added.imports += 1;
                    }
                }
                None => {
                    imports.insert(key, self.catalog.imports.len());
                    self.catalog.imports.push(imp);
                    added.imports += 1;
                }
            }
        }
        self.catalog.imports.sort_by_key(|imp| imp.iat_rva);

        added.call_edges = union(&mut self.graph.calls, later.graph.calls);
        added.globals = union(&mut self.graph.globals, later.graph.globals);
        added.global_writes = union(&mut self.graph.global_writes, later.graph.global_writes);
        Ok(added)
    }
}
