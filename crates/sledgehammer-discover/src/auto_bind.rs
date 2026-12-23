//! Zero-human deterministic `auto-bind` (`AnchorTable`, stripped O(1) `RuntimeTable`,
//! and standalone zero-dependency `sdk.rs` code generation).
//!
//! Runs [`catalog::harvest`] and [`SynthesisIndex::build`] once per image, then
//! automatically binds:
//! 1. **Engine / script registries** (`EntryName::Text` -> `registry.<sanitized_name>`,
//!    domain `"cap.registry"`), with `StringRef` / `Pattern` locators, `iced_x86`
//!    masked prologues, and `/OPT:ICF` hook guardrails.
//! 2. **MSVC RTTI primary vtable methods** (non-conflicting single-owner virtual
//!    methods -> `rtti.<sanitized_class>.slot_<N>`, domain `"cap.rtti"`), with
//!    `Signature::VtableSlot` (+ optional `Pattern`), `/OPT:ICF` tagging +
//!    [`HookPreference::RdataVtableSlot`] when folded, and masked prologues.
//! 3. **Watchpoint field observations** (`sledgehammer.watchpoint-observation/2`, `/1`
//!    read as `ai_proposed`), verifying exact build SHA-256 and
//!    `obs.signature.resolve(image) == Ok(Rva(obs.offset))` fail-closed before emitting
//!    `TargetKind::FieldOffset` anchors (`FieldInsn`). A watchpoint proves the locator,
//!    not the label: an observation whose label evidence is below
//!    [`AutoBindOptions::min_label_evidence`] is left out of every output and listed in
//!    [`AutoBindOutput::left_out`]. Suggestion grades ([`Evidence::is_suggestion`]) are
//!    never bound.
//! 4. **Static/imported reflection layouts** (`ReflectionSnapshot`). Nothing has checked
//!    them against the running game, so they are left out of `sdk.rs` unless
//!    [`AutoBindOptions::include_unverified_reflection`] is set; then they are emitted as
//!    `Unverified<u32>`, whose value only comes out through `assume_verified()`. A field
//!    that reconciliation marks as a conflict is never emitted.
//!
//! Per-build `_RVA` constants are left out of `sdk.rs` unless
//! [`AutoBindOptions::emit_build_rvas`] is set: a binding should resolve by ID through
//! the runtime session.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::anchor::{is_valid_sha256, HookPreference, TargetKind};
use sledgehammer_scan::pattern::BytePattern;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::runtime_table::RuntimeTable;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::{vtable_slot_target, Signature, MAX_FIELD_OFFSET};
use sledgehammer_scan::{Anchor, AnchorTable, BuildEntry};

use crate::bindings::rust_ident;
use crate::catalog::{self, Catalog, EntryName};
use crate::discover::{data_strings, lea_refs_to, wildcard_pattern};
use crate::locator_review::check_locators;
use crate::locator_synth::{capture_prologue_invariant, SynthesisIndex};
use crate::naming::Evidence;
use crate::reflection::{
    ReconciliationReport, ReconciliationStatus, ReflectionField, ReflectionSchema,
    MAX_REFLECTION_FIELD_SIZE, REFLECTION_SCHEMA,
};
use crate::reflection_scan::{ReflectionScanReport, REFLECTION_SCAN_SCHEMA};

/// Default cap for automatically bound RTTI virtual methods.
pub const DEFAULT_MAX_RTTI_METHODS: usize = 5000;

/// Default cap for automatically bound text-named registry entries.
pub const DEFAULT_MAX_REGISTRY_ENTRIES: usize = 5000;

/// Default prologue invariant capture byte length when compiling a [`RuntimeTable`].
pub const DEFAULT_PROLOGUE_LEN: usize = 12;

const PATTERN_LENGTHS: [usize; 8] = [12, 16, 24, 32, 48, 64, 96, 128];

pub use crate::watch_observation::{
    WatchpointObservation, WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
    WATCHPOINT_OBSERVATION_SCHEMA_V1,
};

/// Normalized reflection field snapshot consumed by [`auto_bind`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflectionSnapshot {
    /// Optional 64-hex build SHA-256 (empty if provenance was omitted).
    #[serde(default)]
    pub build: String,
    /// Normalized reflected struct/class field declarations.
    pub fields: Vec<ReflectionField>,
}

impl ReflectionSnapshot {
    /// Builds a [`ReflectionSnapshot`] from a validated [`ReflectionSchema`].
    #[must_use]
    pub fn from_schema(schema: &ReflectionSchema) -> Self {
        Self {
            build: schema.build.clone(),
            fields: schema.fields.clone(),
        }
    }

    /// Builds a [`ReflectionSnapshot`] from a static [`ReflectionScanReport`].
    #[must_use]
    pub fn from_scan_report(report: &ReflectionScanReport) -> Self {
        Self {
            build: report.build.clone(),
            fields: report.to_reflection_fields(),
        }
    }

    /// Parses either `sledgehammer.reflection/1`, `sledgehammer.reflection-scan/1`, or a
    /// raw [`ReflectionSnapshot`] JSON document.
    ///
    /// # Errors
    /// Returns an error if JSON decoding fails or the document schema is unrecognized/invalid.
    pub fn parse_json(bytes: &[u8]) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid reflection JSON: {e}"))?;
        match value.get("schema").and_then(serde_json::Value::as_str) {
            Some(REFLECTION_SCHEMA) => {
                let schema = ReflectionSchema::parse(bytes)?;
                Ok(Self::from_schema(&schema))
            }
            Some(REFLECTION_SCAN_SCHEMA) => {
                let mut report: ReflectionScanReport = serde_json::from_slice(bytes)
                    .map_err(|e| format!("invalid reflection-scan JSON: {e}"))?;
                if report.verified {
                    return Err("reflection-scan report must have verified == false".to_owned());
                }
                let rbuild = report.build.trim().to_ascii_lowercase();
                if !is_valid_sha256(&rbuild) {
                    return Err(
                        "reflection-scan report requires a valid 64-hex 'build' SHA-256".to_owned(),
                    );
                }
                report.build = rbuild;
                Ok(Self::from_scan_report(&report))
            }
            Some(other) => Err(format!("unsupported reflection schema '{other}'")),
            None => serde_json::from_slice::<Self>(bytes)
                .map_err(|e| format!("invalid reflection snapshot JSON: {e}")),
        }
    }
}

/// Configuration options for [`auto_bind`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoBindOptions {
    /// Maximum RTTI virtual method anchors emitted (`default = 5000`).
    pub max_rtti_methods: usize,
    /// Maximum text-named registry anchors emitted (`default = 5000`).
    pub max_registry_entries: usize,
    /// Optional reflection declarations emitted as typed Rust struct layout constants.
    pub reflection: Option<ReflectionSnapshot>,
    /// Optional watchpoint observations emitted as `FieldOffset` anchors when their label
    /// evidence reaches [`AutoBindOptions::min_label_evidence`].
    pub watchpoint_observations: Option<WatchpointObservationBatch>,
    /// Lowest label grade a watchpoint observation needs to be bound. Default: the
    /// lowest grade that is not a suggestion ([`Evidence::RttiSlot`]). A suggestion
    /// grade is refused: it cannot be bound however low the floor is set.
    pub min_label_evidence: Evidence,
    /// Emit reflection offsets into `sdk.rs` as `Unverified<u32>` (default `false`:
    /// left out and listed in [`AutoBindOutput::left_out`]).
    pub include_unverified_reflection: bool,
    /// Reconciliation of the reflection snapshot against the object graph, when one was
    /// made: conflicting fields are never emitted, and the status of the others goes
    /// into their doc comment.
    pub reflection_reconciliation: Option<ReconciliationReport>,
    /// Emit per-build `_RVA` constants into `sdk.rs` (default `false`).
    pub emit_build_rvas: bool,
    /// Prologue length captured into compiled runtime tables (`0` or `8..=16`, default `12`).
    pub prologue_len: usize,
    /// Whether to compile a stripped O(1) [`RuntimeTable`] (`sledgehammer.runtime-table/1`).
    pub compile_runtime: bool,
}

impl Default for AutoBindOptions {
    fn default() -> Self {
        Self {
            max_rtti_methods: DEFAULT_MAX_RTTI_METHODS,
            max_registry_entries: DEFAULT_MAX_REGISTRY_ENTRIES,
            reflection: None,
            watchpoint_observations: None,
            min_label_evidence: Evidence::RttiSlot,
            include_unverified_reflection: false,
            reflection_reconciliation: None,
            emit_build_rvas: false,
            prologue_len: DEFAULT_PROLOGUE_LEN,
            compile_runtime: false,
        }
    }
}

/// Shareable aggregate binding counts returned inside [`AutoBindOutput`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoBindCounts {
    /// Registry function anchors bound under `registry.*`.
    pub registry_bound: usize,
    /// RTTI vtable slot anchors bound under `rtti.*`.
    pub rtti_bound: usize,
    /// Watchpoint field offset anchors bound (label evidence at or above the floor).
    pub watchpoint_fields_bound: usize,
    /// Watchpoint observations left out because their label evidence is below the floor.
    #[serde(default)]
    pub watchpoint_fields_left_out: usize,
    /// Reflected struct field constants emitted into `sdk.rs` (as `Unverified<u32>`).
    pub reflection_fields_emitted: usize,
    /// Reflected fields left out of `sdk.rs` (unverified, or in conflict).
    #[serde(default)]
    pub reflection_fields_left_out: usize,
    /// Bound anchors tagged `icf_shared = true`.
    pub icf_tagged: usize,
    /// Candidate entries skipped because no unique signature could be verified.
    pub skipped: usize,
    /// Non-quarantined entries when `compile_runtime == true` (`0` otherwise).
    pub runtime_resolved: usize,
    /// Quarantined entries when `compile_runtime == true` (`0` otherwise).
    pub runtime_quarantined: usize,
}

/// Complete output of [`auto_bind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoBindOutput {
    /// Validated [`AnchorTable`] populated with this build's verified offsets.
    pub table: AnchorTable,
    /// Optional stripped O(1) [`RuntimeTable`] when `compile_runtime == true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_table: Option<RuntimeTable>,
    /// Generated standalone zero-dependency Rust SDK source (`sdk.rs`).
    pub sdk_rs: String,
    /// Shareable aggregate counts.
    pub counts: AutoBindCounts,
    /// What was left out on purpose, and why. Holds game names: keep it private.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
}

/// One input `auto-bind` read and chose not to emit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    /// `"watchpoint_field"` or `"reflection_field"`.
    pub kind: String,
    /// The observation's ID, or `Class.field` for a reflected field.
    pub id: String,
    /// Why it was left out.
    pub reason: String,
}

#[derive(Clone)]
struct PendingRegistry {
    anchor_id: String,
    raw_name: String,
    rva: Rva,
    icf_shared: bool,
}

#[derive(Clone)]
struct PendingRtti {
    anchor_id: String,
    class_name: String,
    decorated: String,
    slot: u32,
    rva: Rva,
    icf_shared: bool,
}

/// Deterministically binds registry functions, single-owner RTTI virtual methods,
/// verified watchpoint field observations, and optional reflection field layouts without
/// human naming or manual confirmation.
///
/// # Errors
/// Returns an error if `exe_sha256` is invalid, `prologue_len` is out of range,
/// supplied watchpoint observations or reflection metadata fail build/signature verification
/// (fail-closed), or resulting table/runtime validation fails.
pub fn auto_bind(
    image: &PeImage<'_>,
    exe_sha256: &str,
    opts: &AutoBindOptions,
) -> Result<AutoBindOutput, String> {
    let build = exe_sha256.to_ascii_lowercase();
    if !is_valid_sha256(&build) {
        return Err(format!(
            "build '{exe_sha256}' is not a valid 64-hex SHA-256 digest"
        ));
    }
    if opts.prologue_len != 0 && !(8..=16).contains(&opts.prologue_len) {
        return Err(format!(
            "invalid prologue_len {} (expected 0 or 8..=16)",
            opts.prologue_len
        ));
    }

    let catalog = catalog::harvest(image);
    let index = SynthesisIndex::build(image, &catalog);

    let mut counts = AutoBindCounts::default();
    let mut table = AnchorTable::new();
    let mut build_offsets = BTreeMap::<String, Rva>::new();
    let mut used_ids = BTreeSet::<String>::new();

    // 1. Collect candidate registry entries (EntryName::Text only).
    let pending_registries = collect_registry_candidates(
        image,
        &catalog,
        &index,
        opts.max_registry_entries,
        &mut used_ids,
        &mut counts.skipped,
    );

    // 2. Collect candidate single-owner RTTI vtable slots (verified O(1) across image).
    let pending_rtti = collect_rtti_candidates(
        image,
        &index,
        opts.max_rtti_methods,
        &mut used_ids,
        &mut counts.skipped,
    );

    // Precompute O(1) StringRef anchors for all candidate RVAs in one pass over data/code.
    let mut candidate_rvas: Vec<u32> = pending_registries
        .iter()
        .map(|r| r.rva.0)
        .chain(pending_rtti.iter().map(|r| r.rva.0))
        .collect();
    candidate_rvas.sort_unstable();
    candidate_rvas.dedup();

    let mut string_sigs_by_rva = batch_unique_string_refs(image, &catalog, &candidate_rvas);

    // Precompute O(CODE_SIZE) batched unique BytePatterns for all candidate RVAs.
    let mut pattern_sigs_by_rva = batch_unique_patterns(image, &candidate_rvas);

    let small_batch_verify = candidate_rvas.len() <= 32;

    // Emit registry anchors (`registry.<sanitized_name>`).
    let mut bound_registries = Vec::new();
    for item in pending_registries {
        let mut signatures = Vec::new();
        if let Some(named) = index.registered(item.rva) {
            signatures.push(named.clone());
        }
        if let Some(sref) = string_sigs_by_rva.get(&item.rva.0) {
            signatures.push(sref.clone());
        }
        if let Some(pat) = pattern_sigs_by_rva.get(&item.rva.0) {
            signatures.push(pat.clone());
        }
        if signatures.is_empty() {
            counts.skipped += 1;
            continue;
        }
        if small_batch_verify
            && check_locators(image, TargetKind::Function, item.rva, &signatures).is_err()
        {
            counts.skipped += 1;
            continue;
        }

        let hook = if item.icf_shared {
            HookPreference::IntraFuncCallSite
        } else {
            HookPreference::InlinePrologue
        };
        let mut anchor = Anchor::new(TargetKind::Function, signatures)
            .with_domain("cap.registry")
            .with_icf_shared(item.icf_shared)
            .with_hook_mechanism(hook);
        if let Some(prologue) = capture_prologue_invariant(image, item.rva) {
            anchor = anchor.with_prologue(prologue);
        }
        anchor.validate()?;

        table.anchors.insert(item.anchor_id.clone(), anchor);
        build_offsets.insert(item.anchor_id.clone(), item.rva);
        counts.registry_bound += 1;
        bound_registries.push(item);
    }

    // Emit RTTI anchors (`rtti.<sanitized_class>.slot_<N>`).
    let mut bound_rtti = Vec::new();
    for item in pending_rtti {
        let mut signatures = vec![Signature::VtableSlot {
            type_name: item.decorated.clone(),
            slot: item.slot,
        }];
        if let Some(sref) = string_sigs_by_rva.remove(&item.rva.0) {
            signatures.push(sref);
        }
        if let Some(pat) = pattern_sigs_by_rva.remove(&item.rva.0) {
            signatures.push(pat);
        }
        if small_batch_verify
            && check_locators(image, TargetKind::Function, item.rva, &signatures).is_err()
        {
            counts.skipped += 1;
            continue;
        }

        let hook = if item.icf_shared {
            HookPreference::RdataVtableSlot
        } else {
            HookPreference::InlinePrologue
        };
        let mut anchor = Anchor::new(TargetKind::Function, signatures)
            .with_domain("cap.rtti")
            .with_icf_shared(item.icf_shared)
            .with_hook_mechanism(hook);
        if let Some(prologue) = capture_prologue_invariant(image, item.rva) {
            anchor = anchor.with_prologue(prologue);
        }
        anchor.validate()?;

        table.anchors.insert(item.anchor_id.clone(), anchor);
        build_offsets.insert(item.anchor_id.clone(), item.rva);
        counts.rtti_bound += 1;
        bound_rtti.push(item);
    }

    // 3. Verify and bind watchpoint field observations (strict fail-closed).
    let mut bound_fields: Vec<(&WatchpointObservation, String)> = Vec::new();
    let mut left_out: Vec<LeftOut> = Vec::new();
    if opts.min_label_evidence.is_suggestion() {
        return Err(format!(
            "min_label_evidence {} is a suggestion grade, and a suggestion cannot be bound: \
             raise the label in the observation file with a label_reason instead",
            opts.min_label_evidence.word()
        ));
    }
    if let Some(batch) = &opts.watchpoint_observations {
        if batch.schema != WATCHPOINT_OBSERVATION_SCHEMA
            && batch.schema != WATCHPOINT_OBSERVATION_SCHEMA_V1
        {
            return Err(format!(
                "unsupported watchpoint observation schema '{}' (expected '{WATCHPOINT_OBSERVATION_SCHEMA}')",
                batch.schema
            ));
        }
        let batch_sha = batch.exe_sha256.to_ascii_lowercase();
        if !is_valid_sha256(&batch_sha) || batch_sha != build {
            return Err(format!(
                "watchpoint observation build '{}' does not match target build '{build}'",
                batch.exe_sha256
            ));
        }

        for obs in &batch.observations {
            let id = obs.id.trim();
            if id.is_empty() || id != obs.id {
                return Err(
                    "watchpoint observation id must be non-empty without leading/trailing whitespace"
                        .to_owned(),
                );
            }
            if let Some(ref dom) = obs.domain {
                if dom.trim().is_empty() || dom.trim() != dom {
                    return Err(format!(
                        "watchpoint observation '{id}' domain must be non-empty without surrounding whitespace"
                    ));
                }
            }
            if obs.hit_count == 0 {
                return Err(format!(
                    "watchpoint observation '{id}' must have hit_count >= 1"
                ));
            }
            obs.validate()
                .map_err(|e| format!("watchpoint observation '{id}': {e}"))?;
            if !matches!(
                obs.access.as_str(),
                "read" | "write" | "read_write" | "access"
            ) {
                return Err(format!(
                    "watchpoint observation '{id}' has invalid access '{}' (expected read, write, read_write, or access)",
                    obs.access
                ));
            }
            if !matches!(obs.width, 1 | 2 | 4 | 8 | 16 | 32 | 64) {
                return Err(format!(
                    "watchpoint observation '{id}' has invalid width {} (expected 1, 2, 4, 8, 16, 32, or 64)",
                    obs.width
                ));
            }
            if !image.is_code(u64::from(obs.fn_rva)) {
                return Err(format!(
                    "watchpoint observation '{id}' fn_rva 0x{:X} is outside executable code",
                    obs.fn_rva
                ));
            }
            if !image.is_code(u64::from(obs.insn_rva)) {
                return Err(format!(
                    "watchpoint observation '{id}' insn_rva 0x{:X} is outside executable code",
                    obs.insn_rva
                ));
            }
            if table.anchors.contains_key(id) {
                return Err(format!("duplicate anchor id '{id}' in watchpoint batch"));
            }
            if !matches!(obs.signature, Signature::FieldInsn { .. }) {
                return Err(format!(
                    "watchpoint observation '{id}' must carry a FieldInsn signature"
                ));
            }
            obs.signature
                .validate()
                .map_err(|e| format!("watchpoint observation '{id}': {e}"))?;
            TargetKind::FieldOffset
                .check(image, Rva(obs.offset))
                .map_err(|e| format!("watchpoint observation '{id}': {e}"))?;

            let resolved = obs.signature.resolve(image).map_err(|e| {
                format!("watchpoint observation '{id}' signature failed resolution: {e}")
            })?;
            if resolved != Rva(obs.offset) {
                return Err(format!(
                    "watchpoint observation '{id}' signature resolved to {resolved}, expected offset 0x{:X}",
                    obs.offset
                ));
            }

            // The locator checked out. Whether the label may be bound is a separate
            // question: a watchpoint hit says where, never what.
            if obs.label_evidence < opts.min_label_evidence {
                left_out.push(LeftOut {
                    kind: "watchpoint_field".to_owned(),
                    id: obs.id.clone(),
                    reason: format!(
                        "label evidence {} is below {}: the locator was observed, the label is a proposal",
                        obs.label_evidence.word(),
                        opts.min_label_evidence.word()
                    ),
                });
                counts.watchpoint_fields_left_out += 1;
                continue;
            }

            let domain = obs
                .domain
                .as_deref()
                .unwrap_or("cap.verified_fields")
                .to_owned();
            let anchor = Anchor::new(TargetKind::FieldOffset, vec![obs.signature.clone()])
                .with_domain(domain.clone());
            anchor
                .validate()
                .map_err(|e| format!("watchpoint observation '{id}': {e}"))?;

            table.anchors.insert(obs.id.clone(), anchor);
            build_offsets.insert(obs.id.clone(), Rva(obs.offset));
            counts.watchpoint_fields_bound += 1;
            bound_fields.push((obs, domain));
        }
    }

    // 4. Validate optional reflection snapshot before emitting sdk.rs layout constants.
    let reflection_fields = if let Some(refl) = &opts.reflection {
        if !refl.build.is_empty() {
            let rbuild = refl.build.to_ascii_lowercase();
            if !is_valid_sha256(&rbuild) || rbuild != build {
                return Err(format!(
                    "reflection build '{}' does not match target build '{build}'",
                    refl.build
                ));
            }
        }
        let mut deduped = BTreeMap::<(String, String), ReflectionField>::new();
        for f in &refl.fields {
            let cls = f.class_name.trim();
            let fld = f.field_name.trim();
            let tag = f.type_tag.trim();
            if cls.is_empty() || fld.is_empty() || tag.is_empty() {
                return Err(
                    "reflection field class_name, field_name, and type_tag must be non-empty"
                        .to_owned(),
                );
            }
            if f.offset > MAX_FIELD_OFFSET {
                return Err(format!(
                    "reflection field '{cls}.{fld}' offset 0x{:X} exceeds MAX_FIELD_OFFSET",
                    f.offset
                ));
            }
            if !(1..=MAX_REFLECTION_FIELD_SIZE).contains(&f.size) {
                return Err(format!(
                    "reflection field '{cls}.{fld}' size {} outside 1..={MAX_REFLECTION_FIELD_SIZE}",
                    f.size
                ));
            }
            let norm = ReflectionField {
                class_name: cls.to_owned(),
                field_name: fld.to_owned(),
                offset: f.offset,
                size: f.size,
                type_tag: tag.to_owned(),
            };
            let key = (norm.class_name.clone(), norm.field_name.clone());
            if let Some(prev) = deduped.get(&key) {
                if prev != &norm {
                    return Err(format!(
                        "conflicting duplicate reflection field '{cls}.{fld}'"
                    ));
                }
            } else {
                deduped.insert(key, norm);
            }
        }
        deduped.into_values().collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let reflection_fields =
        select_reflection_fields(reflection_fields, opts, &build, &mut left_out, &mut counts)?;
    counts.reflection_fields_emitted = reflection_fields.len();

    table.builds.insert(
        build.clone(),
        BuildEntry {
            exe_version: String::new(),
            steam_build_id: None,
            offsets: build_offsets,
            held: std::collections::BTreeSet::new(),
        },
    );
    table.validate().map_err(|e| e.to_string())?;

    counts.icf_tagged = table.anchors.values().filter(|a| a.icf_shared).count();

    let runtime_table = if opts.compile_runtime {
        let rt = RuntimeTable::compile(&table, &build, image, opts.prologue_len)?;
        rt.validate()?;
        counts.runtime_resolved = rt.entries.values().filter(|e| !e.quarantined).count();
        counts.runtime_quarantined = rt.entries.values().filter(|e| e.quarantined).count();
        Some(rt)
    } else {
        None
    };

    let sdk_rs = render_sdk_rs(
        &build,
        &bound_registries,
        &bound_rtti,
        &bound_fields,
        &reflection_fields,
        opts.emit_build_rvas,
    );

    Ok(AutoBindOutput {
        table,
        runtime_table,
        sdk_rs,
        counts,
        left_out,
    })
}

/// One reflected field chosen for `sdk.rs`, with what reconciliation said about it.
struct EmittedReflection {
    field: ReflectionField,
    status: Option<ReconciliationStatus>,
}

/// Applies the reflection rules: nothing unless asked for, never a conflict.
fn select_reflection_fields(
    fields: Vec<ReflectionField>,
    opts: &AutoBindOptions,
    build: &str,
    left_out: &mut Vec<LeftOut>,
    counts: &mut AutoBindCounts,
) -> Result<Vec<EmittedReflection>, String> {
    let mut statuses = HashMap::<(String, String, u32), ReconciliationStatus>::new();
    if let Some(rec) = &opts.reflection_reconciliation {
        if rec.verified || rec.promotes_to_mutation_verified {
            return Err("a reflection reconciliation report must have verified == false".into());
        }
        let rbuild = rec.build.to_ascii_lowercase();
        if !rbuild.is_empty() && rbuild != build {
            return Err(format!(
                "reflection reconciliation build '{}' does not match target build '{build}'",
                rec.build
            ));
        }
        for e in &rec.entries {
            let (Some(field), Ok(offset)) = (&e.field_name, u32::try_from(e.offset)) else {
                continue;
            };
            let class = e.reflection_class_name.as_ref().unwrap_or(&e.class_name);
            let key = (class.clone(), field.clone(), offset);
            // Any conflict for the same declared field wins over agreement elsewhere.
            let worst = match statuses.get(&key) {
                Some(ReconciliationStatus::Conflict) => ReconciliationStatus::Conflict,
                _ => e.status,
            };
            statuses.insert(key, worst);
        }
    }
    let mut out = Vec::new();
    for f in fields {
        let id = format!("{}.{}", f.class_name, f.field_name);
        let status = statuses
            .get(&(f.class_name.clone(), f.field_name.clone(), f.offset))
            .copied();
        let reason = if status == Some(ReconciliationStatus::Conflict) {
            Some("reconciliation found a conflicting access in code: never emitted")
        } else if !opts.include_unverified_reflection {
            Some("declared by static reflection and not observed in the game (pass --include-unverified-reflection to emit it as Unverified<u32>)")
        } else {
            None
        };
        if let Some(reason) = reason {
            left_out.push(LeftOut {
                kind: "reflection_field".to_owned(),
                id,
                reason: reason.to_owned(),
            });
            counts.reflection_fields_left_out += 1;
        } else {
            out.push(EmittedReflection { field: f, status });
        }
    }
    Ok(out)
}

const fn reconciliation_word(status: Option<ReconciliationStatus>) -> &'static str {
    match status {
        Some(ReconciliationStatus::Matched) => "matched by code that uses it",
        Some(ReconciliationStatus::Unexercised) => "not exercised by analyzed code",
        Some(ReconciliationStatus::Conflict) => "conflict",
        Some(ReconciliationStatus::DiscoveredOnly) => "discovered only",
        None => "not reconciled",
    }
}

fn is_valid_fn_start(image: &PeImage<'_>, rva: Rva) -> bool {
    if TargetKind::Function.check(image, rva).is_err() {
        return false;
    }
    if image.runtime_function_count() > 0 {
        if let Some(start) = image.function_start(rva.0) {
            if start != rva {
                return false;
            }
        }
    }
    true
}

fn sanitize_anchor_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(96));
    let mut prev_underscore = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
        if out.len() >= 96 {
            break;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "unnamed".to_owned()
    } else {
        out
    }
}

fn allocate_unique_id(used_ids: &mut BTreeSet<String>, base_id: &str, rva: u32) -> String {
    if used_ids.insert(base_id.to_owned()) {
        return base_id.to_owned();
    }
    let with_rva = format!("{base_id}_0x{rva:X}");
    if used_ids.insert(with_rva.clone()) {
        return with_rva;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{with_rva}_{n}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn collect_registry_candidates(
    image: &PeImage<'_>,
    catalog: &Catalog,
    index: &SynthesisIndex,
    max_entries: usize,
    used_ids: &mut BTreeSet<String>,
    skipped: &mut usize,
) -> Vec<PendingRegistry> {
    if max_entries == 0 {
        return Vec::new();
    }

    let mut raw_pairs: BTreeSet<(String, u32)> = BTreeSet::new();
    for reg in &catalog.registries {
        for entry in reg.unambiguous_entries() {
            if let EntryName::Text(name) = &entry.name {
                let trimmed = name.trim();
                if !trimmed.is_empty() && entry.target.0 != 0 {
                    raw_pairs.insert((trimmed.to_owned(), entry.target.0));
                }
            }
        }
    }

    let mut targets_per_name: HashMap<&str, usize> = HashMap::new();
    for (name, _) in &raw_pairs {
        *targets_per_name.entry(name.as_str()).or_default() += 1;
    }

    let mut out = Vec::new();
    for &(ref name, target_u32) in &raw_pairs {
        if out.len() >= max_entries {
            break;
        }
        let rva = Rva(target_u32);
        if !is_valid_fn_start(image, rva) {
            *skipped += 1;
            continue;
        }
        let seg = sanitize_anchor_segment(name);
        let base_id = if targets_per_name.get(name.as_str()).copied().unwrap_or(0) > 1 {
            format!("registry.{seg}_0x{target_u32:X}")
        } else {
            format!("registry.{seg}")
        };
        let anchor_id = allocate_unique_id(used_ids, &base_id, target_u32);
        out.push(PendingRegistry {
            anchor_id,
            raw_name: name.clone(),
            rva,
            icf_shared: index.icf_rvas.contains(&target_u32),
        });
    }
    out
}

/// Pre-verifies `Signature::VtableSlot` uniqueness across the entire PE image in
/// `O(DATA_SIZE)` passes rather than scanning `.rdata` per method.
fn verify_unique_rtti_vtables(image: &PeImage<'_>, index: &SynthesisIndex) -> HashMap<String, u32> {
    let mut wanted_names: HashMap<&str, usize> = HashMap::new();
    for info in index.hierarchy.classes.values() {
        wanted_names.insert(info.decorated.as_str(), 0);
    }
    if wanted_names.is_empty() {
        return HashMap::new();
    }

    // Pass 1: exact NUL-terminated RTTI type_name strings (`rel == 0 || bytes[rel-1] == 0`),
    // matching `sledgehammer_scan::sig::find_unique_string`.
    let mut name_rva_by_str: HashMap<String, u32> = HashMap::new();
    for (section, bytes) in image.data_sections() {
        let mut start = Some(0usize);
        for (i, &b) in bytes.iter().enumerate() {
            if b == 0 {
                if let Some(st) = start {
                    if i >= st + 4 && &bytes[st..st + 3] == b".?A" {
                        if let Ok(s) = std::str::from_utf8(&bytes[st..i]) {
                            if let Some(cnt) = wanted_names.get_mut(s) {
                                *cnt += 1;
                                if *cnt == 1 {
                                    name_rva_by_str
                                        .insert(s.to_owned(), section.virtual_address + st as u32);
                                }
                            }
                        }
                    }
                }
                start = Some(i + 1);
            }
        }
    }

    let mut td_to_decorated: HashMap<u32, String> = HashMap::new();
    for (decorated, cnt) in &wanted_names {
        if *cnt == 1 {
            if let Some(&name_rva) = name_rva_by_str.get(*decorated) {
                if let Some(td) = name_rva.checked_sub(16) {
                    td_to_decorated.insert(td, (*decorated).to_owned());
                }
            }
        }
    }
    if td_to_decorated.is_empty() {
        return HashMap::new();
    }

    // Pass 2: offset-0 CompleteObjectLocators pointing at those TypeDescriptors.
    let mut col_by_td: HashMap<u32, Option<u32>> = HashMap::new();
    for (section, bytes) in image.data_sections() {
        let mut i = 0usize;
        while i + 24 <= bytes.len() {
            let word = |o: usize| {
                u32::from_le_bytes([
                    bytes[i + o],
                    bytes[i + o + 1],
                    bytes[i + o + 2],
                    bytes[i + o + 3],
                ])
            };
            let here = section.virtual_address + i as u32;
            let td = word(12);
            if word(0) == 1 && word(4) == 0 && word(20) == here && td_to_decorated.contains_key(&td)
            {
                col_by_td
                    .entry(td)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(here));
            }
            i += 4;
        }
    }

    let base = image.image_base();
    let mut col_va_to_decorated: HashMap<u64, String> = HashMap::new();
    for (td, maybe_col) in col_by_td {
        if let Some(col) = maybe_col {
            if let Some(decorated) = td_to_decorated.remove(&td) {
                col_va_to_decorated.insert(base.wrapping_add(u64::from(col)), decorated);
            }
        }
    }
    if col_va_to_decorated.is_empty() {
        return HashMap::new();
    }

    // Pass 3: unique vtable meta-pointers pointing at each CompleteObjectLocator.
    let mut vt_by_col_va: HashMap<u64, Option<u32>> = HashMap::new();
    for (section, bytes) in image.data_sections() {
        let mut i = 0usize;
        while i + 8 <= bytes.len() {
            let mut q = [0u8; 8];
            q.copy_from_slice(&bytes[i..i + 8]);
            let va = u64::from_le_bytes(q);
            if col_va_to_decorated.contains_key(&va) {
                let vt_rva = section.virtual_address + i as u32 + 8;
                vt_by_col_va
                    .entry(va)
                    .and_modify(|slot| *slot = None)
                    .or_insert(Some(vt_rva));
            }
            i += 8;
        }
    }

    let mut verified = HashMap::new();
    for (col_va, maybe_vt) in vt_by_col_va {
        if let Some(vt_rva) = maybe_vt {
            if let Some(decorated) = col_va_to_decorated.remove(&col_va) {
                verified.insert(decorated, vt_rva);
            }
        }
    }
    verified
}

fn collect_rtti_candidates(
    image: &PeImage<'_>,
    index: &SynthesisIndex,
    max_methods: usize,
    used_ids: &mut BTreeSet<String>,
    skipped: &mut usize,
) -> Vec<PendingRtti> {
    if max_methods == 0 || index.hierarchy.classes.is_empty() {
        return Vec::new();
    }

    let (owners, _) = index.hierarchy.resolve_virtual_method_owners();
    let verified_vtables = verify_unique_rtti_vtables(image, index);

    let mut out = Vec::new();
    for (cls_name, info) in &index.hierarchy.classes {
        if out.len() >= max_methods {
            break;
        }
        let Some(&vt_rva) = verified_vtables.get(&info.decorated) else {
            continue;
        };
        if !info.decorated.starts_with(".?A") || !info.decorated.ends_with("@@") {
            continue;
        }

        let cls_seg = sanitize_anchor_segment(cls_name);
        for (&slot, &method_rva) in &info.method_rvas {
            if out.len() >= max_methods {
                break;
            }
            if owners.get(&method_rva) != Some(cls_name) {
                continue;
            }
            let rva = Rva(method_rva);
            if !is_valid_fn_start(image, rva) {
                *skipped += 1;
                continue;
            }
            if vtable_slot_target(image, &info.decorated, vt_rva, slot) != Ok(rva) {
                *skipped += 1;
                continue;
            }
            let base_id = format!("rtti.{cls_seg}.slot_{slot}");
            let anchor_id = allocate_unique_id(used_ids, &base_id, method_rva);
            out.push(PendingRtti {
                anchor_id,
                class_name: cls_name.clone(),
                decorated: info.decorated.clone(),
                slot,
                rva,
                icf_shared: index.icf_rvas.contains(&method_rva),
            });
        }
    }
    out
}

/// Computes validated `Signature::StringRef` signatures for `target_rvas` in a single
/// `data_strings` + `lea_refs_to` sweep.
fn batch_unique_string_refs(
    image: &PeImage<'_>,
    catalog: &Catalog,
    target_rvas: &[u32],
) -> HashMap<u32, Signature> {
    if target_rvas.is_empty() || catalog.strings.is_empty() {
        return HashMap::new();
    }
    let target_set: HashSet<u32> = target_rvas.iter().copied().collect();

    let all_strings = data_strings(image);
    let mut text_counts: HashMap<String, usize> = HashMap::new();
    for (_, text) in &all_strings {
        *text_counts.entry(text.clone()).or_default() += 1;
    }

    // Group candidate unique strings by owning function.
    let mut per_fn: HashMap<u32, Vec<(u32, &str)>> = HashMap::new();
    let mut str_rvas = HashSet::new();
    for cs in &catalog.strings {
        if cs.wide || cs.text.len() < 4 || cs.text.contains('\0') {
            continue;
        }
        if text_counts.get(&cs.text).copied().unwrap_or(0) != 1 {
            continue;
        }
        let [only] = cs.uses.as_slice() else {
            continue;
        };
        let Some(owner) = only.function else {
            continue;
        };
        if target_set.contains(&owner.0) {
            per_fn
                .entry(owner.0)
                .or_default()
                .push((cs.rva.0, cs.text.as_str()));
            str_rvas.insert(cs.rva.0);
        }
    }
    if str_rvas.is_empty() {
        return HashMap::new();
    }

    let lea_refs = lea_refs_to(image, &str_rvas);

    let mut out = HashMap::new();
    for (fn_rva, mut cands) in per_fn {
        // Longest string first, then lexicographically for determinism.
        cands.sort_by(|a, b| {
            std::cmp::Reverse(a.1.len())
                .cmp(&std::cmp::Reverse(b.1.len()))
                .then_with(|| a.1.cmp(b.1))
        });
        for (str_rva, text) in cands {
            let Some(insns) = lea_refs.get(&str_rva) else {
                continue;
            };
            let [only_insn] = insns.as_slice() else {
                continue;
            };
            let Ok(offset) = i32::try_from(i64::from(fn_rva) - i64::from(*only_insn)) else {
                continue;
            };
            let sig = Signature::StringRef {
                string: text.to_owned(),
                offset,
                rip: None,
            };
            if sig.validate().is_ok() {
                out.insert(fn_rva, sig);
                break;
            }
        }
    }
    out
}

fn max_fn_len(image: &PeImage<'_>, rva: u32) -> usize {
    image
        .runtime_function_for(rva)
        .filter(|rf| (rf.begin..rf.end).contains(&rva))
        .map_or(usize::MAX, |rf| rf.end.saturating_sub(rva) as usize)
}

/// Computes unique `Signature::Pattern` signatures for `target_rvas` using batched
/// `O(CODE_SIZE)` 4-byte-hashed / 2-byte-bucketed multi-pattern sweeps across executable
/// sections, clamped strictly to `.pdata` runtime function bounds.
fn batch_unique_patterns(image: &PeImage<'_>, target_rvas: &[u32]) -> HashMap<u32, Signature> {
    if target_rvas.is_empty() {
        return HashMap::new();
    }

    let mut out = HashMap::<u32, Signature>::new();

    // First handle tiny `.pdata` functions (5..12 bytes) in batch without reading past padding.
    let mut tiny_cands = Vec::new();
    let mut remaining: Vec<(u32, usize)> = Vec::with_capacity(target_rvas.len());
    for &rva in target_rvas {
        let cap = max_fn_len(image, rva);
        if cap < 12 {
            if cap >= 5 {
                if let Some(code) = image.read(Rva(rva), cap) {
                    let pat_text = wildcard_pattern(code);
                    if let Ok(pat) = BytePattern::parse(&pat_text) {
                        let concrete = pat.mask().iter().filter(|&&m| m).count();
                        if pat.len() >= 5 && concrete >= 5 {
                            tiny_cands.push((rva, pat));
                        }
                    }
                }
            }
            continue;
        }
        remaining.push((rva, cap));
    }
    if !tiny_cands.is_empty() {
        for (rva, pat) in scan_patterns_unique_batch(image, tiny_cands) {
            out.insert(
                rva,
                Signature::Pattern {
                    pattern: pat,
                    offset: 0,
                    rip: None,
                },
            );
        }
    }

    // Multi-pass batched sweeps for standard pattern lengths [12..=128], bounded by `.pdata`.
    let mut prev_len = 0usize;
    for len in PATTERN_LENGTHS {
        if remaining.is_empty() {
            break;
        }
        let mut cands = Vec::with_capacity(remaining.len());
        let mut eligible = Vec::with_capacity(remaining.len());

        for (rva, cap) in remaining {
            if cap <= prev_len {
                continue;
            }
            let slice_len = len.min(cap);
            let Some(code) = image.read(Rva(rva), slice_len) else {
                continue;
            };
            if let Ok(pat) = BytePattern::parse(&wildcard_pattern(code)) {
                let concrete = pat.mask().iter().filter(|&&m| m).count();
                if pat.len() >= 5 && concrete >= 8 {
                    cands.push((rva, pat));
                }
            }
            if cap > len {
                eligible.push((rva, cap));
            }
        }

        let matched = scan_patterns_unique_batch(image, cands);
        let mut resolved_now = HashSet::with_capacity(matched.len());
        for (rva, pat) in matched {
            resolved_now.insert(rva);
            out.insert(
                rva,
                Signature::Pattern {
                    pattern: pat,
                    offset: 0,
                    rip: None,
                },
            );
        }

        remaining = eligible
            .into_iter()
            .filter(|(rva, _)| !resolved_now.contains(rva))
            .collect();
        prev_len = len;
    }

    out
}

#[inline]
fn hash4_bucket(w: u32) -> usize {
    ((w.wrapping_mul(0x9E37_79B1)) >> 16) as usize
}

fn pack_u32_filter(pat: &BytePattern, offset: usize) -> (usize, u32, u32) {
    let bytes = pat.bytes();
    let mask = pat.mask();
    let mut m_bytes = [0u8; 4];
    let mut v_bytes = [0u8; 4];
    for slot in 0..4 {
        if let (Some(&b), Some(&m)) = (bytes.get(offset + slot), mask.get(offset + slot)) {
            if m {
                m_bytes[slot] = 0xFF;
                v_bytes[slot] = b;
            }
        }
    }
    (
        offset,
        u32::from_le_bytes(m_bytes),
        u32::from_le_bytes(v_bytes),
    )
}

struct PatCand4 {
    rva: u32,
    pat: BytePattern,
    anchor_off: usize,
    anchor_val4: u32,
    pref_off: usize,
    pref_mask: u32,
    pref_val: u32,
}

struct PatCand2 {
    rva: u32,
    pat: BytePattern,
    anchor_off: usize,
    pref_off: usize,
    pref_mask: u32,
    pref_val: u32,
}

/// Checks `candidates` (`(target_rva, pattern)`) for uniqueness across all executable
/// sections in ONE linear sweep.
///
/// Prefers the highest-offset 4-byte concrete run hashed into 65536 buckets (avoiding
/// prologue collisions on `48 89` / `48 83`), falling back to the highest-offset 2-byte
/// concrete pair, with a pre-packed `u32` mask/value check before calling [`BytePattern::matches_at`].
fn scan_patterns_unique_batch(
    image: &PeImage<'_>,
    candidates: Vec<(u32, BytePattern)>,
) -> Vec<(u32, BytePattern)> {
    if candidates.is_empty() {
        return Vec::new();
    }

    let mut indexed4: Vec<(PatCand4, usize)> = Vec::new();
    let mut indexed2: Vec<(PatCand2, usize)> = Vec::new();
    let mut fallback = Vec::new();

    for (rva, pat) in candidates {
        let mask = pat.mask();
        let bytes = pat.bytes();
        let len = pat.len();
        let run4_off = (0..=len.saturating_sub(4))
            .rev()
            .find(|&k| mask[k] && mask[k + 1] && mask[k + 2] && mask[k + 3]);

        if let Some(off) = run4_off {
            let anchor_val4 =
                u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]);
            let bucket = hash4_bucket(anchor_val4);
            let check_off = if off >= 4 { 0 } else { len.saturating_sub(4) };
            let (pref_off, pref_mask, pref_val) = pack_u32_filter(&pat, check_off);
            indexed4.push((
                PatCand4 {
                    rva,
                    pat,
                    anchor_off: off,
                    anchor_val4,
                    pref_off,
                    pref_mask,
                    pref_val,
                },
                bucket,
            ));
        } else if let Some(off) = (0..len.saturating_sub(1))
            .rev()
            .find(|&k| mask[k] && mask[k + 1])
        {
            let key = usize::from(bytes[off]) | (usize::from(bytes[off + 1]) << 8);
            let check_off = off.min(len.saturating_sub(4));
            let (pref_off, pref_mask, pref_val) = pack_u32_filter(&pat, check_off);
            indexed2.push((
                PatCand2 {
                    rva,
                    pat,
                    anchor_off: off,
                    pref_off,
                    pref_mask,
                    pref_val,
                },
                key,
            ));
        } else {
            fallback.push((rva, pat));
        }
    }

    let mut winners = Vec::new();

    let has4 = !indexed4.is_empty();
    let has2 = !indexed2.is_empty();

    if has4 || has2 {
        let n4 = indexed4.len();
        let mut head4 = if has4 {
            vec![u32::MAX; 65536]
        } else {
            Vec::new()
        };
        let mut next4 = vec![u32::MAX; n4];
        for (idx, (_, bucket)) in indexed4.iter().enumerate() {
            next4[idx] = head4[*bucket];
            head4[*bucket] = idx as u32;
        }
        let mut counts4 = vec![0u8; n4];
        let mut first4 = vec![0u32; n4];

        let n2 = indexed2.len();
        let mut head2 = if has2 {
            vec![u32::MAX; 65536]
        } else {
            Vec::new()
        };
        let mut next2 = vec![u32::MAX; n2];
        for (idx, (_, key)) in indexed2.iter().enumerate() {
            next2[idx] = head2[*key];
            head2[*key] = idx as u32;
        }
        let mut counts2 = vec![0u8; n2];
        let mut first2 = vec![0u32; n2];

        for (section, bytes) in image.code_sections() {
            let min_sec = if has2 { 2 } else { 4 };
            if bytes.len() < min_sec {
                continue;
            }
            for j in 0..=(bytes.len() - 2) {
                if has4 && j + 4 <= bytes.len() {
                    let w4 =
                        u32::from_le_bytes([bytes[j], bytes[j + 1], bytes[j + 2], bytes[j + 3]]);
                    let bucket = hash4_bucket(w4);
                    let mut prev = u32::MAX;
                    let mut cur = head4[bucket];
                    while cur != u32::MAX {
                        let idx = cur as usize;
                        let next = next4[idx];
                        let cand = &indexed4[idx].0;
                        let mut matched = false;
                        if cand.anchor_val4 == w4 {
                            if let Some(start) = j.checked_sub(cand.anchor_off) {
                                let pref_ok = if cand.pref_mask == 0
                                    || start + cand.pref_off + 4 > bytes.len()
                                {
                                    true
                                } else {
                                    let p = start + cand.pref_off;
                                    let pw = u32::from_le_bytes([
                                        bytes[p],
                                        bytes[p + 1],
                                        bytes[p + 2],
                                        bytes[p + 3],
                                    ]);
                                    (pw & cand.pref_mask) == cand.pref_val
                                };
                                matched = pref_ok && cand.pat.matches_at(bytes, start);
                                if matched {
                                    let match_rva = section.virtual_address + start as u32;
                                    if counts4[idx] == 0 {
                                        counts4[idx] = 1;
                                        first4[idx] = match_rva;
                                    } else {
                                        counts4[idx] = 2;
                                        if prev == u32::MAX {
                                            head4[bucket] = next;
                                        } else {
                                            next4[prev as usize] = next;
                                        }
                                        cur = next;
                                        continue;
                                    }
                                }
                            }
                        }
                        let _ = matched;
                        prev = cur;
                        cur = next;
                    }
                }

                if has2 {
                    let key = usize::from(bytes[j]) | (usize::from(bytes[j + 1]) << 8);
                    let mut prev = u32::MAX;
                    let mut cur = head2[key];
                    while cur != u32::MAX {
                        let idx = cur as usize;
                        let next = next2[idx];
                        let cand = &indexed2[idx].0;
                        if let Some(start) = j.checked_sub(cand.anchor_off) {
                            let pref_ok =
                                if cand.pref_mask == 0 || start + cand.pref_off + 4 > bytes.len() {
                                    true
                                } else {
                                    let p = start + cand.pref_off;
                                    let pw = u32::from_le_bytes([
                                        bytes[p],
                                        bytes[p + 1],
                                        bytes[p + 2],
                                        bytes[p + 3],
                                    ]);
                                    (pw & cand.pref_mask) == cand.pref_val
                                };
                            if pref_ok && cand.pat.matches_at(bytes, start) {
                                let match_rva = section.virtual_address + start as u32;
                                if counts2[idx] == 0 {
                                    counts2[idx] = 1;
                                    first2[idx] = match_rva;
                                } else {
                                    counts2[idx] = 2;
                                    if prev == u32::MAX {
                                        head2[key] = next;
                                    } else {
                                        next2[prev as usize] = next;
                                    }
                                    cur = next;
                                    continue;
                                }
                            }
                        }
                        prev = cur;
                        cur = next;
                    }
                }
            }
        }

        for (idx, (cand, _)) in indexed4.into_iter().enumerate() {
            if counts4[idx] == 1 && first4[idx] == cand.rva {
                winners.push((cand.rva, cand.pat));
            }
        }
        for (idx, (cand, _)) in indexed2.into_iter().enumerate() {
            if counts2[idx] == 1 && first2[idx] == cand.rva {
                winners.push((cand.rva, cand.pat));
            }
        }
    }

    for (rva, pat) in fallback {
        let sig = Signature::Pattern {
            pattern: pat.clone(),
            offset: 0,
            rip: None,
        };
        if sig.resolve(image) == Ok(Rva(rva)) {
            winners.push((rva, pat));
        }
    }

    winners
}

// ---------------------------------------------------------------------------
// Standalone zero-dependency `sdk.rs` generator
// ---------------------------------------------------------------------------

fn doc_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn hook_label(pref: HookPreference) -> &'static str {
    match pref {
        HookPreference::InlinePrologue => "inline_prologue",
        HookPreference::IntraFuncCallSite => "intra_func_call_site",
        HookPreference::RdataVtableSlot => "rdata_vtable_slot",
        HookPreference::InstanceShadowVtable => "instance_shadow_vtable",
    }
}

fn sanitize_mod_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_us = false;
        } else if !prev_us {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty()
        || out.starts_with(|c: char| c.is_ascii_digit())
        || matches!(
            out.as_str(),
            "as" | "break"
                | "const"
                | "continue"
                | "crate"
                | "else"
                | "enum"
                | "extern"
                | "false"
                | "fn"
                | "for"
                | "if"
                | "impl"
                | "in"
                | "let"
                | "loop"
                | "match"
                | "mod"
                | "move"
                | "mut"
                | "pub"
                | "ref"
                | "return"
                | "self"
                | "static"
                | "struct"
                | "super"
                | "trait"
                | "true"
                | "type"
                | "unsafe"
                | "use"
                | "where"
                | "while"
                | "async"
                | "await"
                | "dyn"
                | "abstract"
                | "become"
                | "box"
                | "do"
                | "final"
                | "macro"
                | "override"
                | "priv"
                | "try"
                | "typeof"
                | "unsized"
                | "virtual"
                | "yield"
                | "gen"
        )
    {
        format!("cls_{out}")
    } else {
        out
    }
}

fn unique_const_ident(
    used: &mut HashSet<String>,
    raw: &str,
    suffix: u32,
    companion_suffix: Option<&str>,
) -> String {
    let base = rust_ident(raw);
    let mut attempt = 0usize;
    loop {
        let candidate = if attempt == 0 {
            base.clone()
        } else if attempt == 1 {
            format!("{base}_{suffix:X}")
        } else {
            format!("{base}_{suffix:X}_{attempt}")
        };
        let companion = companion_suffix.map(|cs| format!("{candidate}{cs}"));
        let main_free = !used.contains(&candidate);
        let comp_free = companion
            .as_ref()
            .is_none_or(|c| c != &candidate && !used.contains(c));
        if main_free && comp_free {
            used.insert(candidate.clone());
            if let Some(c) = companion {
                used.insert(c);
            }
            return candidate;
        }
        attempt += 1;
    }
}

fn render_sdk_rs(
    build: &str,
    registries: &[PendingRegistry],
    rtti: &[PendingRtti],
    fields: &[(&WatchpointObservation, String)],
    reflection_fields: &[EmittedReflection],
    emit_build_rvas: bool,
) -> String {
    let mut src = String::new();
    let _ = writeln!(
        src,
        "// Generated by `sledgehammer-discover auto-bind`. Do not edit: rerun auto-bind.\n\
         // Holds game-specific symbols/RVAs: keep out of public repositories.\n\
         //\n\
         // Target build (SHA-256): {build}\n\
         // Registry anchors: {}, RTTI anchors: {}, Observed fields: {}, Unverified reflection fields: {}\n\
         // Resolve anchors by ID through the runtime session; per-build RVAs are {}.\n\n\
         #![allow(dead_code, clippy::all)]\n",
        registries.len(),
        rtti.len(),
        fields.len(),
        reflection_fields.len(),
        if emit_build_rvas {
            "included (--emit-build-rvas)"
        } else {
            "left out"
        }
    );

    src.push_str(
        "/// Metadata for one automatically bound function anchor.\n\
         #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
         pub struct FunctionAnchor {\n\
         \x20   /// Key in `anchors.json` / `runtime.json`.\n\
         \x20   pub anchor: &'static str,\n\
         \x20   /// Capability domain name.\n\
         \x20   pub domain: &'static str,\n\
         \x20   /// True if `/OPT:ICF`-folded (inline prologue detours disallowed).\n\
         \x20   pub icf_shared: bool,\n\
         \x20   /// Preferred safe hook mechanism.\n\
         \x20   pub hook_mechanism: &'static str,\n\
         }\n\n\
         /// Metadata for one watchpoint field offset anchor whose label evidence passed\n\
         /// the `auto-bind` floor.\n\
         #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
         pub struct FieldAnchor {\n\
         \x20   /// Key in `anchors.json` / `runtime.json`.\n\
         \x20   pub anchor: &'static str,\n\
         \x20   /// Byte offset from object base, observed by a watchpoint.\n\
         \x20   pub offset: u32,\n\
         \x20   /// Observed access width in bytes.\n\
         \x20   pub width: u32,\n\
         \x20   /// Capability domain name.\n\
         \x20   pub domain: &'static str,\n\
         \x20   /// Grade of the evidence behind the label (`naming::Evidence`).\n\
         \x20   pub label_evidence: &'static str,\n\
         }\n\n",
    );
    if !reflection_fields.is_empty() {
        src.push_str(
            "/// A value nothing has checked against the running game.\n\
             #[derive(Debug, Clone, Copy, PartialEq, Eq)]\n\
             pub struct Unverified<T>(T);\n\n\
             impl<T: Copy> Unverified<T> {\n\
             \x20   /// Wraps a value that has not been checked.\n\
             \x20   #[must_use]\n\
             \x20   pub const fn new(value: T) -> Self {\n\
             \x20       Self(value)\n\
             \x20   }\n\n\
             \x20   /// Hands out the value. Call this only after checking it some other way.\n\
             \x20   #[must_use]\n\
             \x20   pub const fn assume_verified(self) -> T {\n\
             \x20       self.0\n\
             \x20   }\n\
             }\n\n",
        );
    }

    // `pub mod registry`
    src.push_str("/// Bound engine and script registry functions (`cap.registry`).\npub mod registry {\n    use super::FunctionAnchor;\n\n");
    let mut reg_idents = HashSet::new();
    for item in registries {
        let ident = unique_const_ident(&mut reg_idents, &item.raw_name, item.rva.0, Some("_RVA"));
        let hook = if item.icf_shared {
            hook_label(HookPreference::IntraFuncCallSite)
        } else {
            hook_label(HookPreference::InlinePrologue)
        };
        let _ = writeln!(
            src,
            "    /// `{}` (anchor `{}`)",
            doc_safe(&item.raw_name),
            doc_safe(&item.anchor_id)
        );
        if emit_build_rvas {
            let _ = writeln!(src, "    pub const {ident}_RVA: u32 = {:#X};", item.rva.0);
        }
        let _ = writeln!(
            src,
            "    pub const {ident}: FunctionAnchor = FunctionAnchor {{ anchor: {:?}, domain: \"cap.registry\", icf_shared: {}, hook_mechanism: {:?} }};",
            item.anchor_id, item.icf_shared, hook
        );
    }
    src.push_str("}\n\n");

    // `pub mod rtti`
    src.push_str("/// Bound MSVC RTTI primary vtable methods (`cap.rtti`).\npub mod rtti {\n    use super::FunctionAnchor;\n\n");
    let mut rtti_idents = HashSet::new();
    for item in rtti {
        let raw = format!("{}_SLOT_{}", item.class_name, item.slot);
        let ident = unique_const_ident(&mut rtti_idents, &raw, item.rva.0, Some("_RVA"));
        let hook = if item.icf_shared {
            hook_label(HookPreference::RdataVtableSlot)
        } else {
            hook_label(HookPreference::InlinePrologue)
        };
        let _ = writeln!(
            src,
            "    /// `{}::slot_{}` (`{}`)",
            doc_safe(&item.class_name),
            item.slot,
            doc_safe(&item.decorated)
        );
        if emit_build_rvas {
            let _ = writeln!(src, "    pub const {ident}_RVA: u32 = {:#X};", item.rva.0);
        }
        let _ = writeln!(
            src,
            "    pub const {ident}: FunctionAnchor = FunctionAnchor {{ anchor: {:?}, domain: \"cap.rtti\", icf_shared: {}, hook_mechanism: {:?} }};",
            item.anchor_id, item.icf_shared, hook
        );
    }
    src.push_str("}\n\n");

    // `pub mod fields`
    src.push_str(
        "/// Watchpoint field offsets whose label evidence passed the `auto-bind` floor.\npub mod fields {\n    use super::FieldAnchor;\n\n",
    );
    let mut field_idents = HashSet::new();
    for (obs, domain) in fields {
        let ident = unique_const_ident(&mut field_idents, &obs.id, obs.offset, Some("_META"));
        let _ = writeln!(
            src,
            "    /// `{}` ({}, {}B, hits: {}, sessions: {}, label: {})",
            doc_safe(&obs.id),
            doc_safe(&obs.access),
            obs.width,
            obs.hit_count,
            obs.sessions,
            obs.label_evidence.word()
        );
        let _ = writeln!(src, "    pub const {ident}: u32 = {:#X};", obs.offset);
        let _ = writeln!(
            src,
            "    pub const {ident}_META: FieldAnchor = FieldAnchor {{ anchor: {:?}, offset: {:#X}, width: {}, domain: {:?}, label_evidence: {:?} }};",
            obs.id, obs.offset, obs.width, domain, obs.label_evidence.word()
        );
    }
    src.push_str("}\n\n");

    // `pub mod reflection`
    src.push_str("/// Reflected struct layouts: static declarations nothing has checked in the game.\npub mod reflection {\n");
    let mut by_class: BTreeMap<String, Vec<&EmittedReflection>> = BTreeMap::new();
    for f in reflection_fields {
        by_class
            .entry(f.field.class_name.clone())
            .or_default()
            .push(f);
    }
    let mut used_mods = HashSet::new();
    for (class_name, mut class_fields) in by_class {
        class_fields.sort_by(|a, b| {
            a.field
                .offset
                .cmp(&b.field.offset)
                .then(a.field.field_name.cmp(&b.field.field_name))
        });
        let base_mod = sanitize_mod_ident(&class_name);
        let mut mod_name = base_mod.clone();
        let mut suffix = 2usize;
        while !used_mods.insert(mod_name.clone()) {
            mod_name = format!("{base_mod}_{suffix}");
            suffix += 1;
        }
        let _ = writeln!(
            src,
            "    /// Reflected layout for `{}`.",
            doc_safe(&class_name)
        );
        let _ = writeln!(src, "    pub mod {mod_name} {{");
        src.push_str("        use super::super::Unverified;\n\n");
        let mut used_fields = HashSet::new();
        for ef in class_fields {
            let f = &ef.field;
            let ident =
                unique_const_ident(&mut used_fields, &f.field_name, f.offset, Some("_SIZE"));
            let _ = writeln!(
                src,
                "        /// `{}` (`{}`, {}B). Declared, not observed; reconciliation: {}.",
                doc_safe(&f.field_name),
                doc_safe(&f.type_tag),
                f.size,
                reconciliation_word(ef.status)
            );
            let _ = writeln!(
                src,
                "        pub const {ident}: Unverified<u32> = Unverified::new({:#X});",
                f.offset
            );
            let _ = writeln!(src, "        pub const {ident}_SIZE: u32 = {};", f.size);
        }
        src.push_str("    }\n");
    }
    src.push_str("}\n");
    src
}
