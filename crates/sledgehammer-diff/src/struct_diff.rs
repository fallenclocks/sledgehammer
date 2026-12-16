//! Two-build structural correspondence and epistemic diff report (`sledgehammer.struct-diff/1`).
//!
//! Compares a baseline build and a current build cleanly without mutating either
//! single-build [`Project`]. Every function and field comparison lands in one of
//! five strictly separated [`DiffBucket`] classifications:
//!
//! * [`DiffBucket::IndependentlyReviewed`] — verified independently on the
//!   current build via `export-review`.
//! * [`DiffBucket::CorroboratedStaticUnverified`] — clean cross-build static
//!   match with corroborating evidence and zero conflicts (`verified: false`).
//! * [`DiffBucket::Changed`] — clean cross-build match with an observed offset,
//!   width, value-kind, or site-layout shift (including `disp8 <-> disp32`
//!   crossings).
//! * [`DiffBucket::AmbiguousConflicting`] — competing function matches, phi
//!   alternatives, conflicting site shapes/widths, or same-offset decoy
//!   collisions across distinct owners.
//! * [`DiffBucket::UnknownUnavailable`] — missing function/site, timeout,
//!   unsupported/incomplete/unmapped decompilation, or unavailable batch.
//!
//! Static agreement (across builds or between native CFG/flow and decompiler
//! P-Code) is NEVER treated as independent verification, and prior baseline
//! reviews NEVER carry forward approval automatically to a new build.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;

use iced_x86::{Decoder, DecoderOptions, FlowControl};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_scan::{enumerate_classes, is_valid_sha256, PeImage, Rva};

use sledgehammer_index::discover::{self, MAX_STRING_LEN, MIN_STRING_LEN};
use sledgehammer_index::evidence::parse_field;
use sledgehammer_index::module_index::ModuleIndex;
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::project::{self, Project};
use sledgehammer_index::structure_v2::{
    AccessKind, FunctionHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind, SiteHypothesis,
    StructureBatch, ValueKind, MAX_BATCH_BYTES,
};
use sledgehammer_index::{cfg, flow};

/// Schema identifier for two-build structural diff reports.
pub const STRUCT_DIFF_SCHEMA: &str = "sledgehammer.struct-diff/1";

const MAX_BODY_BYTES: u32 = 4096;
const FALLBACK_BODY_BYTES: u32 = 64;
const MAX_EXPORTS: usize = 65_536;
const MAX_VTABLES_SLOTS: u32 = 512;
const MIN_MATCH_SCORE: u8 = 60;
const AMBIGUITY_MARGIN: u8 = 10;
const MAX_REPORT_FUNCTIONS: usize = 50_000;
const MAX_REPORT_FIELDS: usize = 100_000;

/// Strict five-way epistemic classification for every function and field comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffBucket {
    /// Verified independently on the current build (`export-review`).
    IndependentlyReviewed,
    /// Matched cleanly across builds with corroborating static evidence and zero conflicts (`verified: false`).
    CorroboratedStaticUnverified,
    /// Matched cleanly across builds with a concrete shift in offset, width, value kind, or site layout.
    Changed,
    /// Competing correspondences, phi alternatives, site conflicts, or same-offset decoy collisions.
    AmbiguousConflicting,
    /// Missing function/site, timeout, unsupported, incomplete, unmapped, or decompiler batch unavailable.
    UnknownUnavailable,
}

impl DiffBucket {
    /// Short snake_case tag used in reports and explorer status filters.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IndependentlyReviewed => "independently_reviewed",
            Self::CorroboratedStaticUnverified => "corroborated_static_unverified",
            Self::Changed => "changed",
            Self::AmbiguousConflicting => "ambiguous_conflicting",
            Self::UnknownUnavailable => "unknown_unavailable",
        }
    }
}

/// How a baseline function was paired with a current function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrespondenceMethod {
    /// Explicit `baseline_rva -> current_rva` correspondence hint supplied by caller.
    ExplicitHint,
    /// Matched uniquely by PE export symbol name.
    ExportSymbol,
    /// Matched via RTTI class/vtable slot correspondence.
    RttiVtable,
    /// Matched via both wildcarded 4-gram body similarity and structural site shape.
    BodyAndShape,
    /// Matched via structural P-Code site/signature shape similarity only.
    ShapeOnly,
    /// Matched via wildcarded 4-gram body / PE / string similarity without structure/2 shape.
    BodyOnly,
    /// Multiple competing correspondences tied or fell within the ambiguity margin.
    CompeteConflict,
    /// No correspondence above the acceptance threshold was found.
    Unmatched,
}

/// Read-only inputs describing one build in a structural comparison.
#[derive(Debug, Clone)]
pub struct BuildInputs<'a> {
    /// Lowercase 64-hex SHA-256 of the main PE executable for this build.
    pub build: &'a str,
    /// Optional validated `sledgehammer.structure/2` decompiler P-Code batch.
    pub structure: Option<&'a StructureBatch>,
    /// Optional raw PE executable bytes for body/export/RTTI/native checks.
    pub exe: Option<&'a [u8]>,
    /// Optional indexed disk module facts (from a read-only [`Project`]).
    pub module_index: Option<&'a ModuleIndex>,
    /// Optional `sledgehammer.review-candidates/1` bundle produced by `export-review`.
    pub reviewed: Option<&'a Value>,
}

impl<'a> BuildInputs<'a> {
    /// Constructs build inputs from a build SHA-256 digest with all optional providers unset.
    #[must_use]
    pub const fn new(build: &'a str) -> Self {
        Self {
            build,
            structure: None,
            exe: None,
            module_index: None,
            reviewed: None,
        }
    }
}

/// Options controlling two-build correspondence and diff generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffOptions {
    /// Optional explicit `baseline_entry_rva -> current_entry_rva` correspondence hints.
    pub hints: BTreeMap<u32, u32>,
    /// Maximum function diff rows retained in [`StructDiffReport`].
    pub max_functions: usize,
    /// Maximum field diff rows retained in [`StructDiffReport`].
    pub max_fields: usize,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            hints: BTreeMap::new(),
            max_functions: MAX_REPORT_FUNCTIONS,
            max_fields: MAX_REPORT_FIELDS,
        }
    }
}

/// Read-only snapshot loaded from an existing [`Project`] directory.
#[derive(Debug, Clone)]
pub struct LoadedProjectBuild {
    /// Main executable SHA-256 digest of the project.
    pub build: String,
    /// Indexed module metadata for the main executable.
    pub module_index: ModuleIndex,
    /// Cached `sledgehammer.structure/2` batch if present and valid for `build`.
    pub structure: Option<StructureBatch>,
}

impl LoadedProjectBuild {
    /// Borrows this snapshot as [`BuildInputs`], with optional overrides.
    #[must_use]
    pub fn as_inputs<'a>(
        &'a self,
        structure_override: Option<&'a StructureBatch>,
        exe: Option<&'a [u8]>,
        reviewed: Option<&'a Value>,
    ) -> BuildInputs<'a> {
        BuildInputs {
            build: &self.build,
            structure: structure_override.or(self.structure.as_ref()),
            exe,
            module_index: Some(&self.module_index),
            reviewed,
        }
    }
}

/// Counts of entries classified into each of the five [`DiffBucket`] values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketCounts {
    /// Count in [`DiffBucket::IndependentlyReviewed`].
    pub independently_reviewed: usize,
    /// Count in [`DiffBucket::CorroboratedStaticUnverified`].
    pub corroborated_static_unverified: usize,
    /// Count in [`DiffBucket::Changed`].
    pub changed: usize,
    /// Count in [`DiffBucket::AmbiguousConflicting`].
    pub ambiguous_conflicting: usize,
    /// Count in [`DiffBucket::UnknownUnavailable`].
    pub unknown_unavailable: usize,
}

impl BucketCounts {
    fn increment(&mut self, bucket: DiffBucket) {
        match bucket {
            DiffBucket::IndependentlyReviewed => self.independently_reviewed += 1,
            DiffBucket::CorroboratedStaticUnverified => self.corroborated_static_unverified += 1,
            DiffBucket::Changed => self.changed += 1,
            DiffBucket::AmbiguousConflicting => self.ambiguous_conflicting += 1,
            DiffBucket::UnknownUnavailable => self.unknown_unavailable += 1,
        }
    }
}

/// Aggregate integer-only counts for [`StructDiffReport`] (safe for `counts.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffCounts {
    /// Per-bucket breakdown for function entries.
    pub functions: BucketCounts,
    /// Per-bucket breakdown for field entries.
    pub fields: BucketCounts,
    /// Combined per-bucket totals across functions and fields.
    pub by_bucket: BucketCounts,
    /// Distinct baseline functions considered.
    pub total_baseline_functions: usize,
    /// Distinct current functions considered.
    pub total_current_functions: usize,
    /// Unambiguously paired functions across builds.
    pub matched_functions: usize,
    /// Functions placed in [`DiffBucket::AmbiguousConflicting`].
    pub ambiguous_functions: usize,
    /// Functions placed in [`DiffBucket::UnknownUnavailable`].
    pub unavailable_functions: usize,
    /// Total field comparison rows emitted.
    pub total_fields: usize,
    /// Fields classified as [`DiffBucket::Changed`] with shifted offset, width, or kind.
    pub shifted_fields: usize,
    /// Shifted fields that crossed the x64 `disp8` (`<= 0x7F`) to `disp32` (`>= 0x80`) boundary (or vice versa).
    pub disp8_to_disp32_crossings: usize,
    /// Approved baseline review records not re-verified independently on the current build.
    pub prior_reviews_not_carried_forward: usize,
}

/// Provenance recorded for one side of the diff.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuildSideProvenance {
    /// Lowercase 64-hex build SHA-256.
    pub build: String,
    /// `structure/2` provider tag if a decompiler batch was supplied.
    pub structure_provider: Option<String>,
    /// Decompiler tool version if a decompiler batch was supplied.
    pub tool_version: Option<String>,
    /// Java runtime version if a decompiler batch was supplied.
    pub jdk_version: Option<String>,
    /// Lowercase 64-hex SHA-256 of the exporter script if a batch was supplied.
    pub exporter_sha256: Option<String>,
    /// Whether raw PE executable bytes were provided for this build.
    pub has_exe: bool,
    /// Whether a disk `ModuleIndex` was provided for this build.
    pub has_module_index: bool,
    /// Whether an `export-review` bundle was provided for this build.
    pub has_reviewed_bundle: bool,
}

/// Combined provider, tool-version, and exporter provenance for a diff report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffProvenance {
    /// Provenance of the baseline build inputs.
    pub baseline: BuildSideProvenance,
    /// Provenance of the current build inputs.
    pub current: BuildSideProvenance,
    /// Summary of active correspondence signals.
    pub matching_mode: String,
    /// Whether native CFG/flow corroboration ran on at least one build's EXE.
    pub native_corroboration_enabled: bool,
}

/// Proposed or conflicting correspondence between baseline and current functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionCorrespondence {
    /// Baseline function entry RVA, if present.
    pub baseline_rva: Option<u32>,
    /// Current function entry RVA, if paired cleanly.
    pub current_rva: Option<u32>,
    /// Method or failure mode producing this record.
    pub method: CorrespondenceMethod,
    /// Overall match confidence (`0..=100`).
    pub confidence: u8,
    /// Wildcarded 4-gram Jaccard body similarity (`0..=100`), when both EXEs were available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_similarity: Option<u8>,
    /// Structural P-Code site/signature shape similarity (`0..=100`), when both batches were available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape_similarity: Option<u8>,
    /// Competing candidate RVAs when correspondence failed closed as ambiguous.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub competing_candidates: Vec<u32>,
    /// Sanitized counts, percentages, and signal summaries (no raw game bytes/code).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Per-function epistemic diff record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionDiff {
    /// Baseline function entry RVA, if present.
    pub baseline_rva: Option<u32>,
    /// Current function entry RVA, if present or uniquely matched.
    pub current_rva: Option<u32>,
    /// Epistemic bucket classification.
    pub bucket: DiffBucket,
    /// `true` ONLY when [`Self::bucket`] is [`DiffBucket::IndependentlyReviewed`].
    pub verified: bool,
    /// Always `false`: baseline approvals are never carried forward automatically.
    pub approval_carried_forward: bool,
    /// Decompiler status on the baseline build (`"ok"`, `"timeout"`, `"missing"`, `"unavailable"`, etc.).
    pub baseline_status: Option<String>,
    /// Decompiler status on the current build.
    pub current_status: Option<String>,
    /// Correspondence method used to align this entry.
    pub correspondence: CorrespondenceMethod,
    /// Correspondence confidence (`0..=100`).
    pub confidence: u8,
    /// Competing RVAs when correspondence is ambiguous.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub competing_candidates: Vec<u32>,
    /// Number of baseline P-Code memory access sites.
    pub baseline_site_count: usize,
    /// Number of current P-Code memory access sites.
    pub current_site_count: usize,
    /// Number of shifted/changed field sites inside this function.
    pub shifted_field_count: usize,
    /// Number of conflicting/ambiguous sites inside this function.
    pub conflicting_site_count: usize,
    /// Number of static sites corroborated between native flow and decompiler P-Code.
    pub native_agreed_sites: usize,
    /// Preserved review history from `baseline_reviewed` when absent from `current_reviewed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_review_note: Option<String>,
    /// Approved durable review ID on the current build, when [`DiffBucket::IndependentlyReviewed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_review_id: Option<String>,
    /// Sanitized explanation for this classification.
    pub reason: String,
    /// Supporting sanitized correspondence evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
}

/// Per-field/site epistemic diff record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDiff {
    /// Baseline containing function RVA, if any.
    pub baseline_function_rva: Option<u32>,
    /// Current containing function RVA, if any.
    pub current_function_rva: Option<u32>,
    /// Baseline memory access instruction RVA, if any.
    pub baseline_site_rva: Option<u32>,
    /// Current memory access instruction RVA, if any.
    pub current_site_rva: Option<u32>,
    /// Owner kind (`"param"`, `"rtti_this"`, `"global"`, `"unknown"`, or `"reviewed_field"`).
    pub owner_kind: String,
    /// Zero-based parameter index when `owner_kind` is `"param"` or `"rtti_this"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_index: Option<u32>,
    /// Optional RTTI or caller-supplied owner type label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_type: Option<String>,
    /// Intermediate pointer dereference offsets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deref_path: Vec<i64>,
    /// Memory access direction when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessKind>,
    /// Static value category when known and unchanged (or current kind).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_kind: Option<ValueKind>,
    /// Baseline field offset in bytes.
    pub old_offset: Option<i64>,
    /// Current field offset in bytes.
    pub new_offset: Option<i64>,
    /// Signed offset shift (`new_offset - old_offset`) when both offsets are known.
    pub delta: Option<i64>,
    /// Baseline access width in bytes.
    pub old_width: Option<u32>,
    /// Current access width in bytes.
    pub new_width: Option<u32>,
    /// Baseline value category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value_kind: Option<ValueKind>,
    /// Current value category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_value_kind: Option<ValueKind>,
    /// `true` when one offset fits in x64 signed `disp8` (`-0x80..=0x7F`, i.e., `<= 0x7F` for non-negative) and the other requires `disp32` (`>= 0x80`).
    pub disp8_to_disp32_crossing: bool,
    /// Epistemic bucket classification.
    pub bucket: DiffBucket,
    /// `true` ONLY when [`Self::bucket`] is [`DiffBucket::IndependentlyReviewed`].
    pub verified: bool,
    /// Always `false`: baseline approvals are never carried forward automatically.
    pub approval_carried_forward: bool,
    /// Whether native CFG/flow agreed on this site shape on at least one build.
    pub native_corroborated: bool,
    /// Preserved review history from `baseline_reviewed` when absent from `current_reviewed`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_review_note: Option<String>,
    /// Approved durable review ID on the current build, when [`DiffBucket::IndependentlyReviewed`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_review_id: Option<String>,
    /// Sanitized explanation for this field classification.
    pub reason: String,
}

/// Complete, bounded two-build structural diff report (`sledgehammer.struct-diff/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructDiffReport {
    /// Schema identifier, `"sledgehammer.struct-diff/1"`.
    pub schema: String,
    /// Lowercase 64-hex SHA-256 of the baseline build.
    pub baseline_build: String,
    /// Lowercase 64-hex SHA-256 of the current build.
    pub current_build: String,
    /// Aggregate integer-only counts per bucket and shift category.
    pub counts: DiffCounts,
    /// Provider, tool version, and exporter provenance for both builds.
    pub provenance: DiffProvenance,
    /// Function-level correspondence and epistemic diff records.
    pub functions: Vec<FunctionDiff>,
    /// Field/site-level correspondence and epistemic diff records.
    pub fields: Vec<FieldDiff>,
    /// Explicit epistemic limits carried by every report.
    pub limits: Vec<String>,
    /// `true` if `functions` or `fields` were bounded by [`DiffOptions`].
    pub truncated: bool,
}

/// Opens a [`Project`] read-only and loads its main module index plus any valid cached
/// `sledgehammer.structure/2` batch matching the project's `main_sha256`.
///
/// Never acquires a writer lock and never mutates the project directory.
///
/// # Errors
/// Returns an error if the project cannot be opened or its main module index is damaged.
pub fn load_project_snapshot(project_dir: &Path) -> Result<LoadedProjectBuild, String> {
    let project = Project::open(project_dir)?;
    let module_index = project.main_index(project_dir)?;
    let structure = load_best_cached_structure(project_dir, &project.main_sha256)?;
    Ok(LoadedProjectBuild {
        build: project.main_sha256,
        module_index,
        structure,
    })
}

fn load_best_cached_structure(
    project_dir: &Path,
    expected_build: &str,
) -> Result<Option<StructureBatch>, String> {
    let dir = project_dir.join("structure").join("v2");
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", dir.display())),
    };
    let mut names = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".json") && !name.ends_with(".meta.json") {
            names.push(name.to_owned());
        }
    }
    names.sort();
    let mut best: Option<(usize, String, StructureBatch)> = None;
    for name in names {
        let rel = Path::new("structure").join("v2").join(&name);
        let Ok(bytes) = project::read_private(project_dir, &rel, MAX_BATCH_BYTES as u64) else {
            continue;
        };
        let Ok(batch) = StructureBatch::parse(&bytes) else {
            continue;
        };
        if batch.validate_build(expected_build).is_err() {
            continue;
        }
        let len = batch.functions.len();
        let replace = best
            .as_ref()
            .is_none_or(|(best_len, best_name, _)| (len, &name) > (*best_len, best_name));
        if replace {
            best = Some((len, name, batch));
        }
    }
    Ok(best.map(|(_, _, b)| b))
}

#[derive(Clone)]
struct ReviewEntry {
    id: String,
    kind: String,
    expected: u32,
    owner: Option<String>,
    scalar_width: Option<u32>,
    basis: String,
    contract_revision: u64,
    proposal_fields: Vec<(String, i64, u32)>,
    receiver_owner: Option<String>,
}

impl ReviewEntry {
    fn prior_note(&self) -> String {
        format!(
            "Prior baseline review '{}' (kind={}, basis={}, contract_rev={}); approval NOT carried forward",
            self.id, self.kind, self.basis, self.contract_revision
        )
    }
}

#[derive(Default)]
struct ReviewedBundle {
    functions_by_rva: BTreeMap<u32, ReviewEntry>,
    fields: Vec<ReviewEntry>,
    all_entries: Vec<ReviewEntry>,
}

fn scalar_width_bytes(scalar: &str) -> Option<u32> {
    match scalar.trim().to_ascii_lowercase().as_str() {
        "bool" | "u8" | "i8" => Some(1),
        "u16" | "i16" => Some(2),
        "u32" | "i32" | "f32" => Some(4),
        "u64" | "i64" | "f64" | "ptr" | "pointer" => Some(8),
        "u128" | "i128" | "v128" | "vec4" | "xmm" => Some(16),
        other => other
            .strip_prefix('u')
            .or_else(|| other.strip_prefix('i'))
            .or_else(|| other.strip_prefix('f'))
            .and_then(|bits| bits.parse::<u32>().ok())
            .filter(|bits| *bits > 0 && bits % 8 == 0)
            .map(|bits| bits / 8),
    }
}

fn parse_reviewed_bundle(expected_build: &str, bundle: &Value) -> Result<ReviewedBundle, String> {
    if bundle.get("schema").and_then(Value::as_str) != Some("sledgehammer.review-candidates/1") {
        return Err("reviewed bundle must have schema 'sledgehammer.review-candidates/1'".into());
    }
    let build = bundle
        .get("build")
        .and_then(Value::as_str)
        .ok_or("reviewed bundle missing build digest")?;
    if build != expected_build {
        return Err(format!(
            "reviewed bundle build '{build}' does not match expected '{expected_build}'"
        ));
    }
    if bundle.get("review_only").and_then(Value::as_bool) != Some(true) {
        return Err("reviewed bundle must declare review_only: true".into());
    }
    let candidates = bundle
        .get("candidates")
        .and_then(Value::as_array)
        .ok_or("reviewed bundle missing candidates array")?;
    let approved = bundle
        .get("approved")
        .and_then(Value::as_array)
        .ok_or("reviewed bundle missing approved array")?;
    if candidates.len() != approved.len() {
        return Err(
            "reviewed bundle candidates and approved arrays have mismatched lengths".into(),
        );
    }

    let mut out = ReviewedBundle::default();
    for (cand, dec) in candidates.iter().zip(approved.iter()) {
        let id = cand
            .get("id")
            .and_then(Value::as_str)
            .ok_or("reviewed candidate missing id")?
            .to_owned();
        if dec.get("id").and_then(Value::as_str) != Some(id.as_str()) {
            return Err(format!("reviewed decision mismatch for candidate '{id}'"));
        }
        if dec.get("decision").and_then(Value::as_str) != Some("approve") {
            return Err(format!(
                "reviewed bundle approved entry '{id}' does not have decision 'approve'"
            ));
        }
        let basis = dec
            .get("basis")
            .and_then(Value::as_str)
            .filter(|b| matches!(*b, "independent_fixture" | "independent_review"))
            .ok_or_else(|| format!("reviewed entry '{id}' lacks independent review basis"))?
            .to_owned();
        let contract_revision = dec
            .get("contract_revision")
            .and_then(Value::as_u64)
            .filter(|&r| r >= 1)
            .ok_or_else(|| format!("reviewed entry '{id}' has invalid contract_revision"))?;
        let kind = cand
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("reviewed entry '{id}' missing kind"))?
            .to_owned();
        let expected = cand
            .get("expected")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| format!("reviewed entry '{id}' missing u32 expected"))?;
        let owner = cand.get("owner").and_then(Value::as_str).map(str::to_owned);
        let scalar_width = cand
            .get("scalar")
            .and_then(Value::as_str)
            .and_then(scalar_width_bytes);
        let mut proposal_fields = Vec::new();
        if let Some(fields) = cand
            .get("proposal")
            .and_then(|p| p.get("fields"))
            .and_then(Value::as_array)
        {
            for item in fields {
                if let Some(spec) = item.as_str() {
                    if let Some((f_owner, f_off, f_w)) = parse_field(spec) {
                        if let (Ok(off_i64), Ok(w_u32)) = (i64::try_from(f_off), u32::try_from(f_w))
                        {
                            proposal_fields.push((f_owner.to_owned(), off_i64, w_u32));
                        }
                    }
                }
            }
        }
        let receiver_owner = dec
            .get("reviewed")
            .and_then(|r| r.get("receiver"))
            .and_then(|rcv| rcv.get("instance"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| {
                cand.get("proposed")
                    .and_then(|p| p.get("receiver"))
                    .and_then(|rcv| rcv.get("instance"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });

        let entry = ReviewEntry {
            id,
            kind: kind.clone(),
            expected,
            owner,
            scalar_width,
            basis,
            contract_revision,
            proposal_fields,
            receiver_owner,
        };
        if kind == "function" {
            out.functions_by_rva.insert(expected, entry.clone());
        } else if kind == "field_offset" {
            out.fields.push(entry.clone());
        }
        out.all_entries.push(entry);
    }
    Ok(out)
}

struct ValidatedBuild<'a> {
    build: &'a str,
    structure: Option<&'a StructureBatch>,
    structure_by_rva: BTreeMap<u32, &'a FunctionHypothesis>,
    exe: Option<&'a [u8]>,
    image: Option<PeImage<'a>>,
    module_index: Option<&'a ModuleIndex>,
    reviewed: Option<ReviewedBundle>,
    exports: BTreeMap<u32, BTreeSet<String>>,
    vtable_slots: BTreeMap<u32, BTreeSet<(String, usize, usize)>>,
    strings_by_fn: BTreeMap<u32, BTreeSet<String>>,
}

fn validate_build<'a>(inputs: &BuildInputs<'a>, label: &str) -> Result<ValidatedBuild<'a>, String> {
    if !is_valid_sha256(inputs.build) {
        return Err(format!(
            "{label} build '{}' is not a valid lowercase 64-hex SHA-256",
            inputs.build
        ));
    }
    let image = if let Some(exe) = inputs.exe {
        let actual = file_sha256(exe);
        if actual != inputs.build {
            return Err(format!(
                "{label} EXE SHA-256 '{actual}' does not match declared build '{}'",
                inputs.build
            ));
        }
        Some(PeImage::from_file_bytes(exe).map_err(|e| format!("{label} EXE: {e}"))?)
    } else {
        None
    };

    let mut structure_by_rva = BTreeMap::new();
    if let Some(batch) = inputs.structure {
        batch.validate_build(inputs.build)?;
        if let (Some(exe), Some(img)) = (inputs.exe, image.as_ref()) {
            batch.validate_against_image(exe, img)?;
        }
        for func in &batch.functions {
            structure_by_rva.insert(func.entry_rva, func);
        }
    }

    if let Some(idx) = inputs.module_index {
        if idx.sha256 != inputs.build {
            return Err(format!(
                "{label} module_index SHA-256 '{}' does not match build '{}'",
                idx.sha256, inputs.build
            ));
        }
    }

    let reviewed = inputs
        .reviewed
        .map(|val| parse_reviewed_bundle(inputs.build, val))
        .transpose()?;

    let exports = match (inputs.exe, image.as_ref()) {
        (Some(exe), Some(img)) => parse_pe_exports(exe, img),
        _ => BTreeMap::new(),
    };
    let mut vtable_slots: BTreeMap<u32, BTreeSet<(String, usize, usize)>> = BTreeMap::new();
    let mut strings_by_fn: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();

    if let Some(img) = image.as_ref() {
        for class in enumerate_classes(img, MAX_VTABLES_SLOTS) {
            for (vt_idx, vt) in class.vtables.iter().enumerate() {
                for (slot_idx, slot) in vt.slots.iter().enumerate() {
                    vtable_slots.entry(slot.0).or_default().insert((
                        class.name.clone(),
                        vt_idx,
                        slot_idx,
                    ));
                }
            }
        }
    } else if let Some(idx) = inputs.module_index {
        for class in &idx.harvest.catalog.classes {
            for (vt_idx, vt) in class.vtables.iter().enumerate() {
                for (slot_idx, slot) in vt.slots.iter().enumerate() {
                    vtable_slots.entry(slot.0).or_default().insert((
                        class.name.clone(),
                        vt_idx,
                        slot_idx,
                    ));
                }
            }
        }
    }

    if let Some(idx) = inputs.module_index {
        for s in &idx.harvest.catalog.strings {
            for u in &s.uses {
                if let Some(fn_rva) = u.function {
                    strings_by_fn
                        .entry(fn_rva.0)
                        .or_default()
                        .insert(s.text.clone());
                }
            }
        }
    }

    Ok(ValidatedBuild {
        build: inputs.build,
        structure: inputs.structure,
        structure_by_rva,
        exe: inputs.exe,
        image,
        module_index: inputs.module_index,
        reviewed,
        exports,
        vtable_slots,
        strings_by_fn,
    })
}

fn read_le_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn parse_pe_exports(exe: &[u8], image: &PeImage<'_>) -> BTreeMap<u32, BTreeSet<String>> {
    let mut out: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    let Some(lfanew) = read_le_u32(exe, 0x3C).map(|v| v as usize) else {
        return out;
    };
    let Some(file_header) = lfanew.checked_add(4) else {
        return out;
    };
    let Some(opt_size) = file_header
        .checked_add(16)
        .and_then(|o| read_le_u16(exe, o))
        .map(usize::from)
    else {
        return out;
    };
    let Some(optional) = file_header.checked_add(20) else {
        return out;
    };
    let dir_count = optional
        .checked_add(108)
        .and_then(|o| read_le_u32(exe, o))
        .unwrap_or(0);
    if dir_count == 0 || opt_size < 120 {
        return out;
    }
    let Some(exp_rva) = optional.checked_add(112).and_then(|o| read_le_u32(exe, o)) else {
        return out;
    };
    let Some(exp_size) = optional.checked_add(116).and_then(|o| read_le_u32(exe, o)) else {
        return out;
    };
    if exp_rva == 0 || exp_size < 40 {
        return out;
    }
    let Some(dir) = image.read(Rva(exp_rva), 40) else {
        return out;
    };
    let num_funcs = read_le_u32(dir, 20).unwrap_or(0).min(MAX_EXPORTS as u32);
    let num_names = read_le_u32(dir, 24).unwrap_or(0).min(MAX_EXPORTS as u32);
    let addr_funcs = read_le_u32(dir, 28).unwrap_or(0);
    let addr_names = read_le_u32(dir, 32).unwrap_or(0);
    let addr_ords = read_le_u32(dir, 36).unwrap_or(0);

    for i in 0..num_names {
        let Some(name_ptr_rva) = i.checked_mul(4).and_then(|o| addr_names.checked_add(o)) else {
            continue;
        };
        let Some(name_rva) = image
            .read(Rva(name_ptr_rva), 4)
            .and_then(|b| read_le_u32(b, 0))
        else {
            continue;
        };
        let Some(ord_ptr_rva) = i.checked_mul(2).and_then(|o| addr_ords.checked_add(o)) else {
            continue;
        };
        let Some(ord_idx) = image
            .read(Rva(ord_ptr_rva), 2)
            .and_then(|b| read_le_u16(b, 0))
        else {
            continue;
        };
        if u32::from(ord_idx) >= num_funcs {
            continue;
        }
        let Some(fn_ptr_rva) = u32::from(ord_idx)
            .checked_mul(4)
            .and_then(|o| addr_funcs.checked_add(o))
        else {
            continue;
        };
        let Some(fn_rva) = image
            .read(Rva(fn_ptr_rva), 4)
            .and_then(|b| read_le_u32(b, 0))
        else {
            continue;
        };
        if fn_rva >= exp_rva && fn_rva < exp_rva.saturating_add(exp_size) {
            continue;
        }
        if !image.is_code(u64::from(fn_rva)) {
            continue;
        }
        let Some(name) = read_ascii_cstr(image, name_rva, 256) else {
            continue;
        };
        let canonical = image.function_start(fn_rva).map_or(fn_rva, |r| r.0);
        out.entry(canonical).or_default().insert(name.clone());
        out.entry(fn_rva).or_default().insert(name);
    }
    out
}

fn read_ascii_cstr(image: &PeImage<'_>, rva: u32, max_len: usize) -> Option<String> {
    let mut buf = Vec::new();
    for i in 0..max_len {
        let b = image.read(Rva(rva.checked_add(i as u32)?), 1)?[0];
        if b == 0 {
            break;
        }
        if !b.is_ascii_graphic() && b != b' ' {
            return None;
        }
        buf.push(b);
    }
    (!buf.is_empty())
        .then(|| String::from_utf8(buf).ok())
        .flatten()
}

fn function_bounds(image: &PeImage<'_>, rva: u32) -> Option<(u32, u32)> {
    if !image.is_code(u64::from(rva)) {
        return None;
    }
    if let Some(rf) = image.runtime_function_for(rva) {
        if rf.begin == rva || image.function_start(rva) == Some(Rva(rva)) {
            return Some((
                rf.begin,
                rf.end.min(rf.begin.saturating_add(MAX_BODY_BYTES)),
            ));
        }
    }
    let section = image.section_for(u64::from(rva))?;
    let sec_end = section
        .virtual_address
        .saturating_add(section.virtual_size.max(section.raw_size));
    let max_end = sec_end.min(rva.saturating_add(256));
    let bytes = image.read(Rva(rva), max_end.saturating_sub(rva) as usize)?;
    if bytes.is_empty() {
        return None;
    }
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(rva), DecoderOptions::NONE);
    let mut max_branch_target = rva;
    let mut end = rva;
    while decoder.can_decode() {
        let insn = decoder.decode();
        if insn.is_invalid() {
            break;
        }
        let next_ip = u32::try_from(insn.next_ip()).unwrap_or(max_end);
        end = next_ip;
        match insn.flow_control() {
            FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                if let Ok(target) = u32::try_from(insn.near_branch_target()) {
                    if target >= rva && target < max_end {
                        max_branch_target = max_branch_target.max(target);
                    }
                }
                if insn.flow_control() == FlowControl::UnconditionalBranch
                    && next_ip > max_branch_target
                {
                    break;
                }
            }
            FlowControl::Return if next_ip > max_branch_target => break,
            _ => {}
        }
    }
    if end <= rva {
        end = max_end.min(rva.saturating_add(FALLBACK_BODY_BYTES));
    }
    Some((rva, end))
}

const WILD_TOKEN: u16 = 0x100;

fn wildcard_tokens(code: &[u8]) -> Vec<u16> {
    let text = discover::wildcard_pattern(code);
    let mut tokens: Vec<u16> = text
        .split(' ')
        .filter(|t| !t.is_empty())
        .map(|t| u16::from_str_radix(t, 16).unwrap_or(WILD_TOKEN))
        .collect();
    tokens.resize(code.len(), WILD_TOKEN);
    tokens
}

fn grams_of(tokens: &[u16]) -> HashSet<u64> {
    if tokens.len() < 4 {
        return tokens
            .iter()
            .enumerate()
            .map(|(i, &t)| ((i as u64) << 16) | u64::from(t))
            .collect();
    }
    tokens
        .windows(4)
        .map(|w| {
            (u64::from(w[0]) << 48)
                | (u64::from(w[1]) << 32)
                | (u64::from(w[2]) << 16)
                | u64::from(w[3])
        })
        .collect()
}

fn strings_in_range(image: &PeImage<'_>, start: u32, end: u32) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(code) = image.read(Rva(start), end.saturating_sub(start) as usize) else {
        return out;
    };
    if code.len() < 7 {
        return out;
    }
    for i in 0..=(code.len() - 7) {
        if matches!(code[i], 0x48 | 0x4C) && code[i + 1] == 0x8D && code[i + 2] & 0xC7 == 0x05 {
            let disp = i32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
            let Some(insn) = u32::try_from(i).ok().and_then(|o| start.checked_add(o)) else {
                continue;
            };
            let Ok(target) = u32::try_from(i64::from(insn) + 7 + i64::from(disp)) else {
                continue;
            };
            if let Some(text) = ascii_data_string_at(image, target) {
                out.insert(text);
            }
        }
    }
    out
}

fn ascii_data_string_at(image: &PeImage<'_>, rva: u32) -> Option<String> {
    let section = image.section_for(u64::from(rva))?;
    if section.is_executable() {
        return None;
    }
    if rva > section.virtual_address && image.read(Rva(rva.checked_sub(1)?), 1)?[0] != 0 {
        return None;
    }
    let mut text = Vec::new();
    for i in 0..=MAX_STRING_LEN as u32 {
        let b = image.read(Rva(rva.checked_add(i)?), 1)?[0];
        if b == 0 {
            break;
        }
        if !(b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
            return None;
        }
        text.push(b);
    }
    if !(MIN_STRING_LEN..=MAX_STRING_LEN).contains(&text.len()) {
        return None;
    }
    String::from_utf8(text).ok()
}

struct FunctionFeatures<'a> {
    hyp: Option<&'a FunctionHypothesis>,
    exports: BTreeSet<String>,
    vtable_slots: BTreeSet<(String, usize, usize)>,
    grams: HashSet<u64>,
    strings: BTreeSet<String>,
}

fn collect_function_universe(build: &ValidatedBuild<'_>) -> BTreeSet<u32> {
    let mut rvas = BTreeSet::new();
    if let Some(batch) = build.structure {
        for f in &batch.functions {
            rvas.insert(f.entry_rva);
        }
    } else if let Some(idx) = build.module_index {
        for r in idx.functions.keys() {
            rvas.insert(r.0);
        }
    } else if let Some(img) = build.image.as_ref() {
        for i in 0..img.runtime_function_count() {
            if let Some(rf) = img.runtime_function(i) {
                if let Some(start) = img.function_start(rf.begin) {
                    rvas.insert(start.0);
                }
            }
        }
    }
    if let Some(rev) = build.reviewed.as_ref() {
        rvas.extend(rev.functions_by_rva.keys().copied());
    }
    rvas
}

fn build_features<'a>(
    build: &'a ValidatedBuild<'a>,
    rvas: &BTreeSet<u32>,
) -> BTreeMap<u32, FunctionFeatures<'a>> {
    let mut map = BTreeMap::new();
    for &rva in rvas {
        let hyp = build.structure_by_rva.get(&rva).copied();
        let exports = build.exports.get(&rva).cloned().unwrap_or_default();
        let vtable_slots = build.vtable_slots.get(&rva).cloned().unwrap_or_default();
        let mut grams = HashSet::new();
        let mut strings = build.strings_by_fn.get(&rva).cloned().unwrap_or_default();
        if let Some(img) = build.image.as_ref() {
            if let Some((start, end)) = function_bounds(img, rva) {
                if let Some(code) = img.read(Rva(start), end.saturating_sub(start) as usize) {
                    grams = grams_of(&wildcard_tokens(code));
                }
                strings.extend(strings_in_range(img, start, end));
            }
        }
        map.insert(
            rva,
            FunctionFeatures {
                hyp,
                exports,
                vtable_slots,
                grams,
                strings,
            },
        );
    }
    map
}

fn jaccard_set<T: Eq + std::hash::Hash>(a: &HashSet<T>, b: &HashSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn jaccard_btree<T: Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

fn site_shape_similarity(a: &SiteHypothesis, b: &SiteHypothesis) -> f64 {
    let mut score = 0.0;
    let kind_compat = a.owner.kind == b.owner.kind
        || matches!(
            (a.owner.kind, b.owner.kind),
            (OwnerKind::Param, OwnerKind::RttiThis) | (OwnerKind::RttiThis, OwnerKind::Param)
        );
    if kind_compat {
        score += 0.25;
        if matches!(a.owner.kind, OwnerKind::Param | OwnerKind::RttiThis) {
            if a.owner.index == b.owner.index {
                score += 0.15;
            }
        } else if a.owner.kind == OwnerKind::Global && b.owner.kind == OwnerKind::Global {
            score += 0.15;
        } else if a.owner.kind == OwnerKind::Unknown && b.owner.kind == OwnerKind::Unknown {
            score += 0.05;
        }
    }
    if a.deref_path.len() == b.deref_path.len() {
        score += 0.15;
    }
    if a.access == b.access {
        score += 0.20;
    }
    if a.width == b.width {
        score += 0.15;
    }
    if a.value_kind == b.value_kind {
        score += 0.10;
    }
    score
}

fn structural_shape_similarity(a: &FunctionHypothesis, b: &FunctionHypothesis) -> Option<f64> {
    if a.status != FunctionStatus::Ok || b.status != FunctionStatus::Ok {
        return None;
    }
    if a.sites.is_empty() && b.sites.is_empty() && a.signature.is_none() && b.signature.is_none() {
        return None;
    }

    let sites_sim = if a.sites.is_empty() && b.sites.is_empty() {
        None
    } else if a.sites.is_empty() || b.sites.is_empty() {
        Some(0.0)
    } else {
        let mut pairs = Vec::with_capacity(a.sites.len() * b.sites.len());
        for (i, sa) in a.sites.iter().enumerate() {
            for (j, sb) in b.sites.iter().enumerate() {
                pairs.push((site_shape_similarity(sa, sb), i, j));
            }
        }
        pairs.sort_by(|x, y| {
            y.0.total_cmp(&x.0)
                .then_with(|| x.1.cmp(&y.1))
                .then_with(|| x.2.cmp(&y.2))
        });
        let mut used_a = vec![false; a.sites.len()];
        let mut used_b = vec![false; b.sites.len()];
        let mut total = 0.0;
        for (s, i, j) in pairs {
            if !used_a[i] && !used_b[j] {
                used_a[i] = true;
                used_b[j] = true;
                total += s;
            }
        }
        Some(total / a.sites.len().max(b.sites.len()) as f64)
    };

    let sig_sim = match (&a.signature, &b.signature) {
        (Some(sa), Some(sb)) => {
            let mut s = 0.0;
            if sa.param_count == sb.param_count {
                s += 0.40;
            } else if sa.param_count.max(sb.param_count) > 0 {
                s += 0.40
                    * (f64::from(sa.param_count.min(sb.param_count))
                        / f64::from(sa.param_count.max(sb.param_count)));
            }
            if sa.return_kind == sb.return_kind {
                s += 0.35;
            }
            if sa.calling_convention == sb.calling_convention {
                s += 0.10;
            }
            if sa.params.is_empty() && sb.params.is_empty() {
                s += 0.15;
            } else if !sa.params.is_empty() && !sb.params.is_empty() {
                let matched = sa
                    .params
                    .iter()
                    .zip(sb.params.iter())
                    .filter(|(pa, pb)| pa.size == pb.size && pa.kind == pb.kind)
                    .count();
                s += 0.15 * (matched as f64 / sa.params.len().max(sb.params.len()) as f64);
            }
            Some(s)
        }
        _ => None,
    };

    match (sites_sim, sig_sim) {
        (Some(sites), Some(sig)) => Some(0.70 * sites + 0.30 * sig),
        (Some(sites), None) => Some(sites),
        (None, Some(sig)) => Some(sig),
        (None, None) => None,
    }
}

#[derive(Clone)]
struct PairEval {
    score: u8,
    method: CorrespondenceMethod,
    body_similarity: Option<u8>,
    shape_similarity: Option<u8>,
    evidence: Vec<String>,
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn to_pct(v: f64) -> u8 {
    (v.clamp(0.0, 1.0) * 100.0).round() as u8
}

fn evaluate_pair(
    b: &FunctionFeatures<'_>,
    c: &FunctionFeatures<'_>,
    both_exes: bool,
) -> Option<PairEval> {
    let mut weighted_sum = 0.0;
    let mut total_weight = 0.0;
    let mut evidence = Vec::new();
    let mut export_hit = false;
    let mut rtti_hit = false;
    let mut body_pct = None;
    let mut shape_pct = None;

    if !b.exports.is_empty() && !c.exports.is_empty() {
        let sim = jaccard_btree(&b.exports, &c.exports);
        weighted_sum += 0.50 * sim;
        total_weight += 0.50;
        if sim > 0.0 {
            export_hit = true;
            evidence.push(format!("PE export similarity {}%", to_pct(sim)));
        }
    }

    if !b.vtable_slots.is_empty() && !c.vtable_slots.is_empty() {
        let slot_sim = jaccard_btree(&b.vtable_slots, &c.vtable_slots);
        let b_classes: BTreeSet<&str> = b
            .vtable_slots
            .iter()
            .map(|(cls, _, _)| cls.as_str())
            .collect();
        let c_classes: BTreeSet<&str> = c
            .vtable_slots
            .iter()
            .map(|(cls, _, _)| cls.as_str())
            .collect();
        let cls_sim = jaccard_btree(&b_classes, &c_classes);
        let sim = 0.70 * slot_sim + 0.30 * cls_sim;
        weighted_sum += 0.30 * sim;
        total_weight += 0.30;
        if sim > 0.0 {
            rtti_hit = true;
            evidence.push(format!("RTTI vtable similarity {}%", to_pct(sim)));
        }
    }

    if both_exes && !b.grams.is_empty() && !c.grams.is_empty() {
        let sim = jaccard_set(&b.grams, &c.grams);
        weighted_sum += 0.35 * sim;
        total_weight += 0.35;
        let pct = to_pct(sim);
        body_pct = Some(pct);
        evidence.push(format!("wildcarded 4-gram body {pct}% similar"));
    }

    if !b.strings.is_empty() && !c.strings.is_empty() {
        let sim = jaccard_btree(&b.strings, &c.strings);
        weighted_sum += 0.20 * sim;
        total_weight += 0.20;
        if sim > 0.0 {
            evidence.push(format!("referenced string overlap {}%", to_pct(sim)));
        }
    }

    if let (Some(hb), Some(hc)) = (b.hyp, c.hyp) {
        if let Some(sim) = structural_shape_similarity(hb, hc) {
            weighted_sum += 0.55 * sim;
            total_weight += 0.55;
            let pct = to_pct(sim);
            shape_pct = Some(pct);
            evidence.push(format!("structure/2 site-shape {pct}% similar"));
        }
    }

    if total_weight == 0.0 {
        return None;
    }

    let score = to_pct(weighted_sum / total_weight);
    let method = if export_hit {
        CorrespondenceMethod::ExportSymbol
    } else if rtti_hit {
        CorrespondenceMethod::RttiVtable
    } else if body_pct.is_some() && shape_pct.is_some() {
        CorrespondenceMethod::BodyAndShape
    } else if shape_pct.is_some() {
        CorrespondenceMethod::ShapeOnly
    } else {
        CorrespondenceMethod::BodyOnly
    };

    Some(PairEval {
        score,
        method,
        body_similarity: body_pct,
        shape_similarity: shape_pct,
        evidence,
    })
}

/// Automatically (or via explicit `hints`) proposes correspondences between baseline
/// and current functions without mutating either build.
///
/// Uses PE exports, RTTI vtable slots, `repair.rs`-style wildcarded 4-gram body similarity
/// (when both EXEs are supplied), referenced strings, and `structure/2` site-shape
/// similarity. Any tie or near-tie within the ambiguity margin fails closed as
/// [`CorrespondenceMethod::CompeteConflict`].
///
/// # Errors
/// Returns an error if either build's digest, EXE, structure batch, module index, or
/// reviewed bundle fails validation.
pub fn match_functions(
    baseline: &BuildInputs<'_>,
    current: &BuildInputs<'_>,
    hints: &BTreeMap<u32, u32>,
) -> Result<Vec<FunctionCorrespondence>, String> {
    let base = validate_build(baseline, "baseline")?;
    let cur = validate_build(current, "current")?;
    match_functions_validated(&base, &cur, hints)
}

fn match_functions_validated(
    base: &ValidatedBuild<'_>,
    cur: &ValidatedBuild<'_>,
    hints: &BTreeMap<u32, u32>,
) -> Result<Vec<FunctionCorrespondence>, String> {
    let mut base_rvas = collect_function_universe(base);
    let mut cur_rvas = collect_function_universe(cur);
    for (&b, &c) in hints {
        base_rvas.insert(b);
        cur_rvas.insert(c);
    }

    let base_feats = build_features(base, &base_rvas);
    let cur_feats = build_features(cur, &cur_rvas);

    let mut out = Vec::new();
    let mut assigned_base = BTreeSet::new();
    let mut assigned_cur = BTreeSet::new();

    // Validate explicit correspondence hints first; duplicate targets fail closed.
    let mut reverse_hints: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for (&b, &c) in hints {
        reverse_hints.entry(c).or_default().push(b);
    }
    for (&b, &c) in hints {
        let competing = &reverse_hints[&c];
        if competing.len() > 1 {
            assigned_base.insert(b);
            assigned_cur.insert(c);
            out.push(FunctionCorrespondence {
                baseline_rva: Some(b),
                current_rva: None,
                method: CorrespondenceMethod::CompeteConflict,
                confidence: 0,
                body_similarity: None,
                shape_similarity: None,
                competing_candidates: vec![c],
                evidence: vec![format!(
                    "conflicting explicit hints map {} baseline functions to 0x{c:X}",
                    competing.len()
                )],
            });
        } else {
            assigned_base.insert(b);
            assigned_cur.insert(c);
            let eval = match (base_feats.get(&b), cur_feats.get(&c)) {
                (Some(bf), Some(cf)) => {
                    evaluate_pair(bf, cf, base.image.is_some() && cur.image.is_some())
                }
                _ => None,
            };
            let mut evidence = vec!["matched via explicit baseline->current hint".to_owned()];
            if let Some(ref ev) = eval {
                evidence.extend(ev.evidence.iter().cloned());
            }
            out.push(FunctionCorrespondence {
                baseline_rva: Some(b),
                current_rva: Some(c),
                method: CorrespondenceMethod::ExplicitHint,
                confidence: 100,
                body_similarity: eval.as_ref().and_then(|e| e.body_similarity),
                shape_similarity: eval.as_ref().and_then(|e| e.shape_similarity),
                competing_candidates: Vec::new(),
                evidence,
            });
        }
    }

    let rem_base: Vec<u32> = base_rvas
        .iter()
        .copied()
        .filter(|r| !assigned_base.contains(r))
        .collect();
    let rem_cur: Vec<u32> = cur_rvas
        .iter()
        .copied()
        .filter(|r| !assigned_cur.contains(r))
        .collect();
    let both_exes = base.image.is_some() && cur.image.is_some();

    let mut forward: BTreeMap<u32, Vec<(u32, PairEval)>> = BTreeMap::new();
    let mut reverse: BTreeMap<u32, Vec<(u32, PairEval)>> = BTreeMap::new();
    for &b in &rem_base {
        let bf = &base_feats[&b];
        for &c in &rem_cur {
            let cf = &cur_feats[&c];
            if let Some(ev) = evaluate_pair(bf, cf, both_exes) {
                forward.entry(b).or_default().push((c, ev.clone()));
                reverse.entry(c).or_default().push((b, ev));
            }
        }
    }

    for list in forward.values_mut() {
        list.sort_by(|x, y| y.1.score.cmp(&x.1.score).then_with(|| x.0.cmp(&y.0)));
    }
    for list in reverse.values_mut() {
        list.sort_by(|x, y| y.1.score.cmp(&x.1.score).then_with(|| x.0.cmp(&y.0)));
    }

    fn clear_winner<'a>(
        list: &'a [(u32, PairEval)],
        blocked: &BTreeSet<u32>,
    ) -> Result<(u32, &'a PairEval), Vec<u32>> {
        let mut active = list.iter().filter(|(rva, _)| !blocked.contains(rva));
        let Some((best_rva, best_ev)) = active.next() else {
            return Err(Vec::new());
        };
        if best_ev.score < MIN_MATCH_SCORE {
            return Err(Vec::new());
        }
        let mut competing = vec![*best_rva];
        for (rva, ev) in active {
            if best_ev.score.saturating_sub(ev.score) < AMBIGUITY_MARGIN {
                competing.push(*rva);
            }
        }
        if competing.len() > 1 {
            Err(competing)
        } else {
            Ok((*best_rva, best_ev))
        }
    }

    // Iteratively peel clear mutual winners so a 100%-matched neighbor does not
    // artificially crowd out a remaining legitimate match (e.g., disp8->disp32 shift).
    loop {
        let mut round_matches = Vec::new();
        for &b in &rem_base {
            if assigned_base.contains(&b) {
                continue;
            }
            let Some(list) = forward.get(&b) else {
                continue;
            };
            if let Ok((best_c, best_ev)) = clear_winner(list, &assigned_cur) {
                if let Some(rlist) = reverse.get(&best_c) {
                    if let Ok((best_b, _)) = clear_winner(rlist, &assigned_base) {
                        if best_b == b {
                            round_matches.push((b, best_c, best_ev.clone()));
                        }
                    }
                }
            }
        }
        if round_matches.is_empty() {
            break;
        }
        for (b, c, ev) in round_matches {
            assigned_base.insert(b);
            assigned_cur.insert(c);
            out.push(FunctionCorrespondence {
                baseline_rva: Some(b),
                current_rva: Some(c),
                method: ev.method,
                confidence: ev.score,
                body_similarity: ev.body_similarity,
                shape_similarity: ev.shape_similarity,
                competing_candidates: Vec::new(),
                evidence: ev.evidence,
            });
        }
    }

    let mut conflict_base = BTreeSet::new();
    let mut conflict_cur = BTreeSet::new();
    for &b in &rem_base {
        if assigned_base.contains(&b) {
            continue;
        }
        let Some(list) = forward.get(&b) else {
            continue;
        };
        match clear_winner(list, &assigned_cur) {
            Ok((best_c, _)) => {
                // Reverse failed (either another baseline tied or preferred a different target).
                let rev_comp = reverse
                    .get(&best_c)
                    .and_then(|rlist| clear_winner(rlist, &assigned_base).err())
                    .unwrap_or_default();
                if !rev_comp.is_empty()
                    || reverse.get(&best_c).is_some_and(|rl| {
                        rl.iter().any(|(r, ev)| {
                            !assigned_base.contains(r) && *r != b && ev.score >= MIN_MATCH_SCORE
                        })
                    })
                {
                    conflict_base.insert(b);
                    conflict_cur.insert(best_c);
                }
            }
            Err(competing) if !competing.is_empty() => {
                conflict_base.insert(b);
                for c in competing {
                    conflict_cur.insert(c);
                }
            }
            Err(_) => {}
        }
    }

    for &b in &rem_base {
        if assigned_base.contains(&b) {
            continue;
        }
        if conflict_base.contains(&b) {
            let candidates: Vec<u32> = forward
                .get(&b)
                .map(|list| {
                    let top = list
                        .iter()
                        .find(|(r, _)| !assigned_cur.contains(r))
                        .map_or(0, |x| x.1.score);
                    list.iter()
                        .filter(|(r, ev)| {
                            !assigned_cur.contains(r)
                                && (ev.score >= MIN_MATCH_SCORE
                                    || top.saturating_sub(ev.score) < AMBIGUITY_MARGIN)
                        })
                        .take(8)
                        .map(|(r, _)| *r)
                        .collect()
                })
                .unwrap_or_default();
            let top_conf = forward
                .get(&b)
                .and_then(|l| l.iter().find(|(r, _)| !assigned_cur.contains(r)))
                .map_or(0, |x| x.1.score);
            out.push(FunctionCorrespondence {
                baseline_rva: Some(b),
                current_rva: None,
                method: CorrespondenceMethod::CompeteConflict,
                confidence: top_conf,
                body_similarity: None,
                shape_similarity: None,
                competing_candidates: candidates,
                evidence: vec![
                    "competing correspondence candidates tied or within ambiguity margin"
                        .to_owned(),
                ],
            });
        } else {
            out.push(FunctionCorrespondence {
                baseline_rva: Some(b),
                current_rva: None,
                method: CorrespondenceMethod::Unmatched,
                confidence: 0,
                body_similarity: None,
                shape_similarity: None,
                competing_candidates: Vec::new(),
                evidence: vec!["no current-build candidate above confidence threshold".to_owned()],
            });
        }
    }

    for &c in &rem_cur {
        if assigned_cur.contains(&c) {
            continue;
        }
        if conflict_cur.contains(&c) {
            let candidates: Vec<u32> = reverse
                .get(&c)
                .map(|list| {
                    let top = list
                        .iter()
                        .find(|(r, _)| !assigned_base.contains(r))
                        .map_or(0, |x| x.1.score);
                    list.iter()
                        .filter(|(r, ev)| {
                            !assigned_base.contains(r)
                                && (ev.score >= MIN_MATCH_SCORE
                                    || top.saturating_sub(ev.score) < AMBIGUITY_MARGIN)
                        })
                        .take(8)
                        .map(|(r, _)| *r)
                        .collect()
                })
                .unwrap_or_default();
            let top_conf = reverse
                .get(&c)
                .and_then(|l| l.iter().find(|(r, _)| !assigned_base.contains(r)))
                .map_or(0, |x| x.1.score);
            out.push(FunctionCorrespondence {
                baseline_rva: None,
                current_rva: Some(c),
                method: CorrespondenceMethod::CompeteConflict,
                confidence: top_conf,
                body_similarity: None,
                shape_similarity: None,
                competing_candidates: candidates,
                evidence: vec![
                    "current function contested by competing baseline correspondences".to_owned(),
                ],
            });
        } else {
            out.push(FunctionCorrespondence {
                baseline_rva: None,
                current_rva: Some(c),
                method: CorrespondenceMethod::Unmatched,
                confidence: 0,
                body_similarity: None,
                shape_similarity: None,
                competing_candidates: Vec::new(),
                evidence: vec!["no baseline-build candidate above confidence threshold".to_owned()],
            });
        }
    }

    out.sort_by(|a, b| {
        a.baseline_rva
            .unwrap_or(u32::MAX)
            .cmp(&b.baseline_rva.unwrap_or(u32::MAX))
            .then_with(|| {
                a.current_rva
                    .unwrap_or(u32::MAX)
                    .cmp(&b.current_rva.unwrap_or(u32::MAX))
            })
            .then_with(|| a.method.cmp(&b.method))
    });
    Ok(out)
}

type NativeShape = (u32, Vec<i64>, i64, u32);

#[derive(Default)]
struct NativeFunctionFacts {
    by_site_rva: BTreeMap<u32, Vec<NativeShape>>,
    shapes: BTreeSet<NativeShape>,
    conflicting_sites: BTreeSet<u32>,
}

fn analyze_native_function(image: Option<&PeImage<'_>>, entry_rva: u32) -> NativeFunctionFacts {
    let mut facts = NativeFunctionFacts::default();
    let Some(img) = image else {
        return facts;
    };
    let Ok(graph) = cfg::from_image(img, Rva(entry_rva)) else {
        return facts;
    };
    let helpers: BTreeMap<u32, cfg::Graph> = graph
        .blocks
        .values()
        .filter_map(|b| match b.exit {
            cfg::Exit::Call(Some(t)) if t != entry_rva => Some(t),
            _ => None,
        })
        .take(4)
        .filter_map(|t| cfg::from_image(img, Rva(t)).ok().map(|g| (t, g)))
        .collect();
    let report = flow::analyze_with_helpers(
        &graph,
        [Some(0), Some(1), Some(2), Some(3)],
        &helpers,
        flow::Limits::default(),
    );
    for site in &report.sites {
        if site.via.is_some() {
            continue;
        }
        if site.alternatives.len() > 1 {
            facts.conflicting_sites.insert(site.site);
        }
        if let Some(field) = &site.field {
            facts.by_site_rva.entry(site.site).or_default().push((
                field.owner,
                field.path.clone(),
                field.offset,
                site.width,
            ));
            facts
                .shapes
                .insert((field.owner, field.path.clone(), field.offset, site.width));
        }
    }
    facts
}

fn owner_kind_label(kind: OwnerKind) -> &'static str {
    match kind {
        OwnerKind::Param => "param",
        OwnerKind::RttiThis => "rtti_this",
        OwnerKind::Global => "global",
        OwnerKind::Unknown => "unknown",
    }
}

fn disp8_boundary_crossed(old_offset: i64, new_offset: i64) -> bool {
    let in_disp8 = |v: i64| (-0x80..=0x7F).contains(&v);
    in_disp8(old_offset) != in_disp8(new_offset)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonicalOwner {
    ParamSlot(u32, Option<String>),
    Global(Option<String>, u32),
    Unknown,
}

fn canonical_owner(owner: &OwnerHypothesis) -> CanonicalOwner {
    match owner.kind {
        OwnerKind::Param | OwnerKind::RttiThis => {
            CanonicalOwner::ParamSlot(owner.index.unwrap_or(0), owner.type_name.clone())
        }
        OwnerKind::Global => {
            CanonicalOwner::Global(owner.type_name.clone(), owner.global_rva.unwrap_or(0))
        }
        OwnerKind::Unknown => CanonicalOwner::Unknown,
    }
}

fn owners_compatible(a: &OwnerHypothesis, b: &OwnerHypothesis) -> bool {
    if let (Some(ta), Some(tb)) = (&a.type_name, &b.type_name) {
        if ta != tb {
            return false;
        }
    }
    match (a.kind, b.kind) {
        (OwnerKind::Param | OwnerKind::RttiThis, OwnerKind::Param | OwnerKind::RttiThis) => {
            a.index.is_some() && a.index == b.index
        }
        (OwnerKind::Global, OwnerKind::Global) => true,
        _ => false,
    }
}

fn owners_distinct(a: &OwnerHypothesis, b: &OwnerHypothesis) -> bool {
    if let (Some(ta), Some(tb)) = (&a.type_name, &b.type_name) {
        if ta != tb {
            return true;
        }
    }
    match (a.kind, b.kind) {
        (OwnerKind::Param | OwnerKind::RttiThis, OwnerKind::Param | OwnerKind::RttiThis) => {
            a.index != b.index
        }
        (OwnerKind::Global, OwnerKind::Global) => {
            a.type_name.is_some() && b.type_name.is_some() && a.type_name != b.type_name
        }
        (OwnerKind::Unknown, _) | (_, OwnerKind::Unknown) => false,
        _ => true,
    }
}

fn check_site_intrinsic_status(
    site: &SiteHypothesis,
    all_sites: &[SiteHypothesis],
    native: &NativeFunctionFacts,
) -> (Option<DiffBucket>, bool, String) {
    if !site.alternatives.is_empty()
        || site.limitations.iter().any(|l| l == "phi_alternatives")
        || native.conflicting_sites.contains(&site.site_rva)
    {
        return (
            Some(DiffBucket::AmbiguousConflicting),
            false,
            format!(
                "competing phi/path alternatives ({} alternative(s)) at site 0x{:X}",
                site.alternatives.len(),
                site.site_rva
            ),
        );
    }

    let own_key = canonical_owner(&site.owner);
    if all_sites.iter().any(|other| {
        other.site_rva == site.site_rva
            && canonical_owner(&other.owner) == own_key
            && (other.offset != site.offset
                || other.width != site.width
                || other.deref_path != site.deref_path)
    }) {
        return (
            Some(DiffBucket::AmbiguousConflicting),
            false,
            format!(
                "conflicting offsets/widths for same owner at site 0x{:X}",
                site.site_rva
            ),
        );
    }

    let mut native_corroborated = false;
    if matches!(site.owner.kind, OwnerKind::Param | OwnerKind::RttiThis) {
        if let Some(param_idx) = site.owner.index {
            if let Some(nat_list) = native.by_site_rva.get(&site.site_rva) {
                for (n_owner, n_path, n_off, n_width) in nat_list {
                    if *n_owner != param_idx {
                        return (
                            Some(DiffBucket::AmbiguousConflicting),
                            false,
                            format!(
                                "native CFG/flow vs P-Code parameter conflict at site 0x{:X} (native param {} +0x{:X}:{}B vs P-Code param {} +0x{:X}:{}B)",
                                site.site_rva, n_owner, n_off, n_width, param_idx, site.offset, site.width
                            ),
                        );
                    }
                    if *n_path != site.deref_path
                        || *n_off != site.offset
                        || (*n_width != 0 && site.width != 0 && *n_width != site.width)
                    {
                        return (
                            Some(DiffBucket::AmbiguousConflicting),
                            false,
                            format!(
                                "native CFG/flow vs P-Code conflict at site 0x{:X} (native +0x{:X}:{}B vs P-Code +0x{:X}:{}B)",
                                site.site_rva, n_off, n_width, site.offset, site.width
                            ),
                        );
                    }
                    native_corroborated = true;
                }
            }
            if !native_corroborated
                && native.shapes.contains(&(
                    param_idx,
                    site.deref_path.clone(),
                    site.offset,
                    site.width,
                ))
            {
                native_corroborated = true;
            }
        }
    }

    if site.owner.kind == OwnerKind::Unknown
        || site.limitations.iter().any(|l| l == "untraced_base")
        || (site.width == 0 && site.access != AccessKind::Address)
    {
        return (
            Some(DiffBucket::UnknownUnavailable),
            native_corroborated,
            format!(
                "untraced or unknown base owner at site 0x{:X}",
                site.site_rva
            ),
        );
    }

    (None, native_corroborated, String::new())
}

fn site_pair_score(a: &SiteHypothesis, b: &SiteHypothesis) -> u8 {
    if !owners_compatible(&a.owner, &b.owner) || a.deref_path.len() != b.deref_path.len() {
        return 0;
    }
    let same_path = a.deref_path == b.deref_path;
    let same_off = a.offset == b.offset;
    let same_w = a.width == b.width;
    let same_acc = a.access == b.access;
    let same_kind = a.value_kind == b.value_kind;
    if same_path && same_off && same_w && same_acc && same_kind {
        100
    } else if same_path && same_acc && same_w && same_kind {
        85
    } else if same_path && same_acc {
        70 + u8::from(same_off) * 5
    } else if a.deref_path.len() == b.deref_path.len() {
        55 + u8::from(same_acc) * 10
    } else {
        0
    }
}

fn site_identity_key(s: &SiteHypothesis) -> (Vec<i64>, i64, u32, AccessKind, ValueKind) {
    (
        s.deref_path.clone(),
        s.offset,
        s.width,
        s.access,
        s.value_kind,
    )
}

struct ReviewLookup<'a> {
    bundle: Option<&'a ReviewedBundle>,
}

impl<'a> ReviewLookup<'a> {
    fn function_review(&self, rva: Option<u32>) -> Option<&'a ReviewEntry> {
        let rev = self.bundle?;
        let rva = rva?;
        rev.functions_by_rva.get(&rva)
    }

    #[allow(clippy::too_many_arguments)]
    fn field_review(
        &self,
        fn_rva: Option<u32>,
        owner_kind: Option<OwnerKind>,
        owner_index: Option<u32>,
        owner_type: Option<&str>,
        deref_path: &[i64],
        access: Option<AccessKind>,
        offset: Option<i64>,
        width: Option<u32>,
        strict_owner: bool,
    ) -> Option<&'a ReviewEntry> {
        let rev = self.bundle?;
        let offset = offset?;
        if !deref_path.is_empty()
            || access == Some(AccessKind::Address)
            || !matches!(owner_kind, Some(OwnerKind::Param | OwnerKind::RttiThis))
        {
            return None;
        }
        if let Some(entry) = rev.fields.iter().find(|e| {
            i64::from(e.expected) == offset
                && e.scalar_width
                    .is_none_or(|w| width.is_none_or(|cw| w == cw))
                && match (owner_type, e.owner.as_deref()) {
                    (Some(ot), Some(eo)) => ot == eo,
                    (None, Some(eo)) => {
                        if !strict_owner {
                            owner_index == Some(0)
                        } else {
                            owner_index == Some(0)
                                && fn_rva
                                    .and_then(|r| rev.functions_by_rva.get(&r))
                                    .is_some_and(|f| {
                                        f.receiver_owner.as_deref() == Some(eo)
                                            || f.proposal_fields
                                                .iter()
                                                .any(|(po, poff, _)| po == eo && *poff == offset)
                                    })
                        }
                    }
                    _ => !strict_owner && owner_index == Some(0),
                }
        }) {
            return Some(entry);
        }
        if let Some(rva) = fn_rva {
            if let Some(f_entry) = rev.functions_by_rva.get(&rva) {
                if owner_index == Some(0)
                    && f_entry.proposal_fields.iter().any(|(po, poff, pw)| {
                        *poff == offset
                            && width.is_none_or(|cw| *pw == cw)
                            && owner_type.is_none_or(|ot| ot == po)
                    })
                {
                    return Some(f_entry);
                }
                if !strict_owner && owner_index == Some(0) && f_entry.proposal_fields.is_empty() {
                    return Some(f_entry);
                }
            }
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn make_field_diff(
    b_fn: Option<u32>,
    c_fn: Option<u32>,
    b_site: Option<&SiteHypothesis>,
    c_site: Option<&SiteHypothesis>,
    bucket: DiffBucket,
    native_corroborated: bool,
    base_rev: &ReviewLookup<'_>,
    cur_rev: &ReviewLookup<'_>,
    reason: String,
    matched_review_ids: &mut BTreeSet<String>,
    superseded_baseline_ids: &mut BTreeSet<String>,
) -> FieldDiff {
    let ref_site = c_site.or(b_site);
    let owner_kind = ref_site
        .map(|s| owner_kind_label(s.owner.kind).to_owned())
        .unwrap_or_else(|| "unknown".to_owned());
    let owner_index = ref_site.and_then(|s| s.owner.index);
    let owner_type = c_site
        .and_then(|s| s.owner.type_name.clone())
        .or_else(|| b_site.and_then(|s| s.owner.type_name.clone()));
    let deref_path = ref_site.map(|s| s.deref_path.clone()).unwrap_or_default();
    let access = ref_site.map(|s| s.access);
    let old_offset = b_site.map(|s| s.offset);
    let new_offset = c_site.map(|s| s.offset);
    let delta = match (old_offset, new_offset) {
        (Some(o), Some(n)) => Some(n - o),
        _ => None,
    };
    let old_width = b_site.map(|s| s.width);
    let new_width = c_site.map(|s| s.width);
    let old_value_kind = b_site.map(|s| s.value_kind);
    let new_value_kind = c_site.map(|s| s.value_kind);
    let value_kind = new_value_kind.or(old_value_kind);
    let disp8_to_disp32_crossing = match (old_offset, new_offset) {
        (Some(o), Some(n)) if o != n => disp8_boundary_crossed(o, n),
        _ => false,
    };

    let cur_review = cur_rev.field_review(
        c_fn,
        c_site.map(|s| s.owner.kind),
        c_site.and_then(|s| s.owner.index),
        owner_type.as_deref(),
        c_site.map_or(&[][..], |s| s.deref_path.as_slice()),
        c_site.map(|s| s.access),
        new_offset,
        new_width,
        true,
    );
    let base_review = base_rev.field_review(
        b_fn,
        b_site.map(|s| s.owner.kind),
        b_site.and_then(|s| s.owner.index),
        b_site
            .and_then(|s| s.owner.type_name.as_deref())
            .or(owner_type.as_deref()),
        b_site.map_or(&[][..], |s| s.deref_path.as_slice()),
        b_site.map(|s| s.access),
        old_offset,
        old_width,
        false,
    );

    let (final_bucket, current_review_id, prior_review_note, final_reason) =
        if let Some(cr) = cur_review {
            matched_review_ids.insert(cr.id.clone());
            if let Some(br) = base_review {
                superseded_baseline_ids.insert(br.id.clone());
            }
            if matches!(
                bucket,
                DiffBucket::CorroboratedStaticUnverified | DiffBucket::Changed
            ) {
                (
                    DiffBucket::IndependentlyReviewed,
                    Some(cr.id.clone()),
                    None,
                    format!(
                        "{reason}; independently reviewed on current build as '{}' ({})",
                        cr.id, cr.basis
                    ),
                )
            } else {
                (
                    bucket,
                    Some(cr.id.clone()),
                    None,
                    format!("{reason} (current review '{}' present)", cr.id),
                )
            }
        } else {
            let note = base_review.map(ReviewEntry::prior_note);
            (bucket, None, note, reason)
        };

    FieldDiff {
        baseline_function_rva: b_fn,
        current_function_rva: c_fn,
        baseline_site_rva: b_site.map(|s| s.site_rva),
        current_site_rva: c_site.map(|s| s.site_rva),
        owner_kind,
        owner_index,
        owner_type,
        deref_path,
        access,
        value_kind,
        old_offset,
        new_offset,
        delta,
        old_width,
        new_width,
        old_value_kind,
        new_value_kind,
        disp8_to_disp32_crossing,
        bucket: final_bucket,
        verified: final_bucket == DiffBucket::IndependentlyReviewed,
        approval_carried_forward: false,
        native_corroborated,
        prior_review_note,
        current_review_id,
        reason: final_reason,
    }
}

fn status_label(hyp: Option<&FunctionHypothesis>, has_batch: bool) -> String {
    if !has_batch {
        return "batch_unavailable".to_owned();
    }
    match hyp.map(|h| h.status) {
        None => "missing".to_owned(),
        Some(FunctionStatus::Ok) => "ok".to_owned(),
        Some(FunctionStatus::Timeout) => "timeout".to_owned(),
        Some(FunctionStatus::Unsupported) => "unsupported".to_owned(),
        Some(FunctionStatus::Incomplete) => "incomplete".to_owned(),
        Some(FunctionStatus::Unmapped) => "unmapped".to_owned(),
    }
}

/// Generates a bounded, deterministic two-build structural diff report (`sledgehammer.struct-diff/1`).
///
/// Never mutates either build's project, never presents static agreement as
/// independent verification, and never carries forward baseline review approvals.
///
/// # Errors
/// Returns an error if build digests, EXEs, `structure/2` batches, module indices,
/// or `export-review` bundles fail validation.
pub fn diff_builds(
    baseline: &BuildInputs<'_>,
    current: &BuildInputs<'_>,
    options: &DiffOptions,
) -> Result<StructDiffReport, String> {
    let base = validate_build(baseline, "baseline")?;
    let cur = validate_build(current, "current")?;
    let correspondences = match_functions_validated(&base, &cur, &options.hints)?;

    let base_rev = ReviewLookup {
        bundle: base.reviewed.as_ref(),
    };
    let cur_rev = ReviewLookup {
        bundle: cur.reviewed.as_ref(),
    };
    let mut matched_review_ids = BTreeSet::new();
    let mut superseded_baseline_ids = BTreeSet::new();

    let mut functions = Vec::new();
    let mut fields = Vec::new();
    let mut matched_functions = 0usize;
    let mut distinct_base_fns = BTreeSet::new();
    let mut distinct_cur_fns = BTreeSet::new();

    for corr in correspondences {
        if let Some(b_rva) = corr.baseline_rva {
            distinct_base_fns.insert(b_rva);
        }
        if let Some(c_rva) = corr.current_rva {
            distinct_cur_fns.insert(c_rva);
        }

        let b_hyp = corr
            .baseline_rva
            .and_then(|r| base.structure_by_rva.get(&r).copied());
        let c_hyp = corr
            .current_rva
            .and_then(|r| cur.structure_by_rva.get(&r).copied());
        let b_status = status_label(b_hyp, base.structure.is_some());
        let c_status = status_label(c_hyp, cur.structure.is_some());

        let cur_fn_rev = cur_rev.function_review(corr.current_rva);
        let base_fn_rev = base_rev.function_review(corr.baseline_rva);

        let b_native = corr
            .baseline_rva
            .map(|r| analyze_native_function(base.image.as_ref(), r))
            .unwrap_or_default();
        let c_native = corr
            .current_rva
            .map(|r| analyze_native_function(cur.image.as_ref(), r))
            .unwrap_or_default();

        let mut fn_fields = Vec::new();
        let mut fn_native_agreed = 0usize;

        if corr.method == CorrespondenceMethod::CompeteConflict {
            let reason = if let Some(b_rva) = corr.baseline_rva {
                format!(
                    "ambiguous function correspondence for baseline 0x{b_rva:X} (competing candidates: {})",
                    corr.competing_candidates
                        .iter()
                        .map(|r| format!("0x{r:X}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                format!(
                    "ambiguous function correspondence for current 0x{:X}",
                    corr.current_rva.unwrap_or(0)
                )
            };
            functions.push(FunctionDiff {
                baseline_rva: corr.baseline_rva,
                current_rva: corr.current_rva,
                bucket: DiffBucket::AmbiguousConflicting,
                verified: false,
                approval_carried_forward: false,
                baseline_status: corr.baseline_rva.map(|_| b_status),
                current_status: corr.current_rva.map(|_| c_status),
                correspondence: corr.method,
                confidence: corr.confidence,
                competing_candidates: corr.competing_candidates,
                baseline_site_count: b_hyp.map_or(0, |h| h.sites.len()),
                current_site_count: c_hyp.map_or(0, |h| h.sites.len()),
                shifted_field_count: 0,
                conflicting_site_count: 0,
                native_agreed_sites: 0,
                prior_review_note: base_fn_rev
                    .filter(|_| cur_fn_rev.is_none())
                    .map(ReviewEntry::prior_note),
                current_review_id: cur_fn_rev.map(|r| r.id.clone()),
                reason,
                evidence: corr.evidence,
            });
            continue;
        }

        let paired = corr.baseline_rva.is_some() && corr.current_rva.is_some();
        if paired {
            matched_functions += 1;
        }

        let both_ok = b_hyp.is_some_and(|h| h.status == FunctionStatus::Ok)
            && c_hyp.is_some_and(|h| h.status == FunctionStatus::Ok)
            && base.structure.is_some()
            && cur.structure.is_some();

        if paired && both_ok {
            let bf = b_hyp.expect("checked");
            let cf = c_hyp.expect("checked");
            compare_function_sites(
                bf,
                cf,
                &b_native,
                &c_native,
                &base_rev,
                &cur_rev,
                &mut fn_fields,
                &mut fn_native_agreed,
                &mut matched_review_ids,
                &mut superseded_baseline_ids,
            );
        } else {
            // Emit unavailable site summaries when one side failed or is missing.
            if let Some(bf) = b_hyp {
                for s in &bf.sites {
                    let reason = format!(
                        "site unavailable for full diff (baseline={}, current={})",
                        b_status,
                        corr.current_rva
                            .map_or_else(|| "unmatched".to_owned(), |_| c_status.clone())
                    );
                    fn_fields.push(make_field_diff(
                        Some(bf.entry_rva),
                        corr.current_rva,
                        Some(s),
                        None,
                        DiffBucket::UnknownUnavailable,
                        false,
                        &base_rev,
                        &cur_rev,
                        reason,
                        &mut matched_review_ids,
                        &mut superseded_baseline_ids,
                    ));
                }
            }
            if let Some(cf) = c_hyp {
                if !paired || b_hyp.is_none() {
                    for s in &cf.sites {
                        let reason = format!(
                            "site unavailable for full diff (baseline={}, current={})",
                            corr.baseline_rva
                                .map_or_else(|| "unmatched".to_owned(), |_| b_status.clone()),
                            c_status
                        );
                        fn_fields.push(make_field_diff(
                            corr.baseline_rva,
                            Some(cf.entry_rva),
                            None,
                            Some(s),
                            DiffBucket::UnknownUnavailable,
                            false,
                            &base_rev,
                            &cur_rev,
                            reason,
                            &mut matched_review_ids,
                            &mut superseded_baseline_ids,
                        ));
                    }
                }
            }
        }

        let shifted_count = fn_fields
            .iter()
            .filter(|f| f.bucket == DiffBucket::Changed)
            .count();
        let conflict_count = fn_fields
            .iter()
            .filter(|f| f.bucket == DiffBucket::AmbiguousConflicting)
            .count();
        let unavail_count = fn_fields
            .iter()
            .filter(|f| f.bucket == DiffBucket::UnknownUnavailable)
            .count();

        let sig_changed = match (
            b_hyp.and_then(|h| h.signature.as_ref()),
            c_hyp.and_then(|h| h.signature.as_ref()),
        ) {
            (Some(sa), Some(sb)) => {
                sa.param_count != sb.param_count || sa.return_kind != sb.return_kind
            }
            _ => false,
        };

        let (fn_bucket, fn_reason) = if conflict_count > 0 {
            (
                DiffBucket::AmbiguousConflicting,
                format!("function has {conflict_count} ambiguous or conflicting site(s)"),
            )
        } else if let Some(cr) = cur_fn_rev {
            (
                DiffBucket::IndependentlyReviewed,
                format!(
                    "independently reviewed on current build as '{}' ({})",
                    cr.id, cr.basis
                ),
            )
        } else if !paired || !both_ok {
            let reason = if base.structure.is_none() || cur.structure.is_none() {
                format!(
                    "decompiler structure/2 batch unavailable (baseline={b_status}, current={c_status})"
                )
            } else if !paired {
                format!("unmatched function (baseline={b_status}, current={c_status})")
            } else {
                format!("decompilation unavailable (baseline={b_status}, current={c_status})")
            };
            (DiffBucket::UnknownUnavailable, reason)
        } else if shifted_count > 0 || sig_changed {
            let reason = if shifted_count > 0 {
                format!("matched across builds with {shifted_count} shifted/changed field site(s)")
            } else {
                "matched across builds with changed signature hypothesis".to_owned()
            };
            (DiffBucket::Changed, reason)
        } else if unavail_count > 0 && fn_fields.len() == unavail_count {
            (
                DiffBucket::UnknownUnavailable,
                format!("all {unavail_count} site(s) have unknown or untraced owners"),
            )
        } else {
            (
                DiffBucket::CorroboratedStaticUnverified,
                "clean static cross-build correspondence with matching site layout (unverified)"
                    .to_owned(),
            )
        };

        if fn_bucket == DiffBucket::IndependentlyReviewed {
            if let Some(cr) = cur_fn_rev {
                matched_review_ids.insert(cr.id.clone());
                if let Some(br) = base_fn_rev {
                    superseded_baseline_ids.insert(br.id.clone());
                }
            }
        }

        let prior_note = if fn_bucket != DiffBucket::IndependentlyReviewed {
            base_fn_rev.map(ReviewEntry::prior_note)
        } else {
            None
        };

        functions.push(FunctionDiff {
            baseline_rva: corr.baseline_rva,
            current_rva: corr.current_rva,
            bucket: fn_bucket,
            verified: fn_bucket == DiffBucket::IndependentlyReviewed,
            approval_carried_forward: false,
            baseline_status: corr.baseline_rva.map(|_| b_status),
            current_status: corr.current_rva.map(|_| c_status),
            correspondence: corr.method,
            confidence: corr.confidence,
            competing_candidates: corr.competing_candidates,
            baseline_site_count: b_hyp.map_or(0, |h| h.sites.len()),
            current_site_count: c_hyp.map_or(0, |h| h.sites.len()),
            shifted_field_count: shifted_count,
            conflicting_site_count: conflict_count,
            native_agreed_sites: fn_native_agreed,
            prior_review_note: prior_note,
            current_review_id: cur_fn_rev.map(|r| r.id.clone()),
            reason: fn_reason,
            evidence: corr.evidence,
        });

        fields.extend(fn_fields);
    }

    append_standalone_reviewed_fields(
        &base,
        &cur,
        &mut fields,
        &mut matched_review_ids,
        &mut superseded_baseline_ids,
    );

    functions.sort_by(|a, b| {
        a.baseline_rva
            .unwrap_or(u32::MAX)
            .cmp(&b.baseline_rva.unwrap_or(u32::MAX))
            .then_with(|| {
                a.current_rva
                    .unwrap_or(u32::MAX)
                    .cmp(&b.current_rva.unwrap_or(u32::MAX))
            })
            .then_with(|| a.bucket.cmp(&b.bucket))
    });
    fields.sort_by(|a, b| {
        a.baseline_function_rva
            .unwrap_or(u32::MAX)
            .cmp(&b.baseline_function_rva.unwrap_or(u32::MAX))
            .then_with(|| {
                a.current_function_rva
                    .unwrap_or(u32::MAX)
                    .cmp(&b.current_function_rva.unwrap_or(u32::MAX))
            })
            .then_with(|| {
                a.old_offset
                    .unwrap_or(i64::MAX)
                    .cmp(&b.old_offset.unwrap_or(i64::MAX))
            })
            .then_with(|| {
                a.new_offset
                    .unwrap_or(i64::MAX)
                    .cmp(&b.new_offset.unwrap_or(i64::MAX))
            })
            .then_with(|| a.bucket.cmp(&b.bucket))
    });

    let mut truncated = false;
    if functions.len() > options.max_functions {
        functions.truncate(options.max_functions);
        truncated = true;
    }
    if fields.len() > options.max_fields {
        fields.truncate(options.max_fields);
        truncated = true;
    }

    let mut counts = DiffCounts {
        total_baseline_functions: distinct_base_fns.len(),
        total_current_functions: distinct_cur_fns.len(),
        matched_functions,
        total_fields: fields.len(),
        ..DiffCounts::default()
    };

    for func in &functions {
        counts.functions.increment(func.bucket);
        counts.by_bucket.increment(func.bucket);
        match func.bucket {
            DiffBucket::AmbiguousConflicting => counts.ambiguous_functions += 1,
            DiffBucket::UnknownUnavailable => counts.unavailable_functions += 1,
            _ => {}
        }
    }
    for field in &fields {
        counts.fields.increment(field.bucket);
        counts.by_bucket.increment(field.bucket);
        if field.bucket == DiffBucket::Changed {
            counts.shifted_fields += 1;
            if field.disp8_to_disp32_crossing {
                counts.disp8_to_disp32_crossings += 1;
            }
        }
    }

    if let Some(rev) = base.reviewed.as_ref() {
        counts.prior_reviews_not_carried_forward = rev
            .all_entries
            .iter()
            .filter(|e| {
                !matched_review_ids.contains(&e.id) && !superseded_baseline_ids.contains(&e.id)
            })
            .count();
    }

    let provenance = build_provenance(&base, &cur, options);

    Ok(StructDiffReport {
        schema: STRUCT_DIFF_SCHEMA.to_owned(),
        baseline_build: base.build.to_owned(),
        current_build: cur.build.to_owned(),
        counts,
        provenance,
        functions,
        fields,
        limits: vec![
            "Static agreement across builds or between native CFG/flow and decompiler P-Code is NOT independent verification.".to_owned(),
            "Prior baseline review history is informational only and NEVER carries forward approval to a new build.".to_owned(),
            "Decompiler structure/2 P-Code records are unverified static hypotheses and never enter observations.json or authorize bindings.".to_owned(),
            "Ambiguous correspondences, competing phi alternatives, and same-offset decoy collisions fail closed into AmbiguousConflicting.".to_owned(),
        ],
        truncated,
    })
}

#[allow(clippy::too_many_arguments)]
fn compare_function_sites(
    bf: &FunctionHypothesis,
    cf: &FunctionHypothesis,
    b_native: &NativeFunctionFacts,
    c_native: &NativeFunctionFacts,
    base_rev: &ReviewLookup<'_>,
    cur_rev: &ReviewLookup<'_>,
    out_fields: &mut Vec<FieldDiff>,
    fn_native_agreed: &mut usize,
    matched_review_ids: &mut BTreeSet<String>,
    superseded_baseline_ids: &mut BTreeSet<String>,
) {
    let mut b_clean_indices = Vec::new();
    let mut c_clean_indices = Vec::new();
    let mut b_native_flags = vec![false; bf.sites.len()];
    let mut c_native_flags = vec![false; cf.sites.len()];

    for (i, s) in bf.sites.iter().enumerate() {
        let (intrinsic, nat_ok, reason) = check_site_intrinsic_status(s, &bf.sites, b_native);
        b_native_flags[i] = nat_ok;
        if let Some(bucket) = intrinsic {
            out_fields.push(make_field_diff(
                Some(bf.entry_rva),
                Some(cf.entry_rva),
                Some(s),
                None,
                bucket,
                nat_ok,
                base_rev,
                cur_rev,
                format!("baseline {reason}"),
                matched_review_ids,
                superseded_baseline_ids,
            ));
        } else {
            b_clean_indices.push(i);
        }
    }

    for (j, s) in cf.sites.iter().enumerate() {
        let (intrinsic, nat_ok, reason) = check_site_intrinsic_status(s, &cf.sites, c_native);
        c_native_flags[j] = nat_ok;
        if let Some(bucket) = intrinsic {
            out_fields.push(make_field_diff(
                Some(bf.entry_rva),
                Some(cf.entry_rva),
                None,
                Some(s),
                bucket,
                nat_ok,
                base_rev,
                cur_rev,
                format!("current {reason}"),
                matched_review_ids,
                superseded_baseline_ids,
            ));
        } else {
            c_clean_indices.push(j);
        }
    }

    let mut b_best: BTreeMap<usize, Vec<(usize, u8)>> = BTreeMap::new();
    let mut c_best: BTreeMap<usize, Vec<(usize, u8)>> = BTreeMap::new();

    for &i in &b_clean_indices {
        for &j in &c_clean_indices {
            let score = site_pair_score(&bf.sites[i], &cf.sites[j]);
            if score >= 55 {
                b_best.entry(i).or_default().push((j, score));
                c_best.entry(j).or_default().push((i, score));
            }
        }
    }

    for list in b_best.values_mut() {
        list.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
    }
    for list in c_best.values_mut() {
        list.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
    }

    let mut used_b = BTreeSet::new();
    let mut used_c = BTreeSet::new();
    let mut conflict_b = BTreeSet::new();
    let mut conflict_c = BTreeSet::new();

    // First check ambiguity per side: multiple distinct shapes/offsets tying within 10 points.
    for &i in &b_clean_indices {
        let Some(list) = b_best.get(&i) else {
            continue;
        };
        let top = list[0].1;
        let near_keys: BTreeSet<_> = list
            .iter()
            .filter(|(_, s)| top.saturating_sub(*s) < AMBIGUITY_MARGIN)
            .map(|(j, _)| site_identity_key(&cf.sites[*j]))
            .collect();
        if near_keys.len() > 1 {
            conflict_b.insert(i);
            for (j, s) in list {
                if top.saturating_sub(*s) < AMBIGUITY_MARGIN {
                    conflict_c.insert(*j);
                }
            }
        }
    }
    for &j in &c_clean_indices {
        let Some(list) = c_best.get(&j) else {
            continue;
        };
        let top = list[0].1;
        let near_keys: BTreeSet<_> = list
            .iter()
            .filter(|(_, s)| top.saturating_sub(*s) < AMBIGUITY_MARGIN)
            .map(|(i, _)| site_identity_key(&bf.sites[*i]))
            .collect();
        if near_keys.len() > 1 {
            conflict_c.insert(j);
            for (i, s) in list {
                if top.saturating_sub(*s) < AMBIGUITY_MARGIN {
                    conflict_b.insert(*i);
                }
            }
        }
    }

    // Greedily pair highest-scoring non-conflicting compatible sites.
    let mut all_pairs = Vec::new();
    for &i in &b_clean_indices {
        if conflict_b.contains(&i) {
            continue;
        }
        if let Some(list) = b_best.get(&i) {
            for &(j, score) in list {
                if !conflict_c.contains(&j) {
                    all_pairs.push((score, i, j));
                }
            }
        }
    }
    all_pairs.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    for (_, i, j) in all_pairs {
        if used_b.contains(&i) || used_c.contains(&j) {
            continue;
        }
        used_b.insert(i);
        used_c.insert(j);
        let bs = &bf.sites[i];
        let cs = &cf.sites[j];
        let nat_ok = b_native_flags[i] || c_native_flags[j];
        if nat_ok {
            *fn_native_agreed += 1;
        }
        let changed = bs.offset != cs.offset
            || bs.width != cs.width
            || bs.value_kind != cs.value_kind
            || bs.deref_path != cs.deref_path
            || bs.access != cs.access;
        let (bucket, reason) = if changed {
            let mut parts = Vec::new();
            if bs.offset != cs.offset {
                let delta = cs.offset - bs.offset;
                let sign = if delta >= 0 { "+" } else { "" };
                parts.push(format!(
                    "offset shifted 0x{:X} -> 0x{:X} ({sign}{delta})",
                    bs.offset, cs.offset
                ));
            }
            if bs.width != cs.width {
                parts.push(format!("width {} -> {} bytes", bs.width, cs.width));
            }
            if bs.value_kind != cs.value_kind {
                parts.push(format!(
                    "value kind {:?} -> {:?}",
                    bs.value_kind, cs.value_kind
                ));
            }
            if bs.deref_path != cs.deref_path {
                parts.push("deref path changed".to_owned());
            }
            if bs.access != cs.access {
                parts.push(format!("access {:?} -> {:?}", bs.access, cs.access));
            }
            (DiffBucket::Changed, parts.join("; "))
        } else {
            let mut reason = "unchanged static site match across builds".to_owned();
            if nat_ok {
                reason.push_str(" with native CFG/flow agreement (unverified)");
            } else {
                reason.push_str(" (unverified)");
            }
            (DiffBucket::CorroboratedStaticUnverified, reason)
        };
        out_fields.push(make_field_diff(
            Some(bf.entry_rva),
            Some(cf.entry_rva),
            Some(bs),
            Some(cs),
            bucket,
            nat_ok,
            base_rev,
            cur_rev,
            reason,
            matched_review_ids,
            superseded_baseline_ids,
        ));
    }

    for &i in &b_clean_indices {
        if used_b.contains(&i) {
            continue;
        }
        let bs = &bf.sites[i];
        let decoy_collision = cf
            .sites
            .iter()
            .any(|cs| cs.offset == bs.offset && owners_distinct(&bs.owner, &cs.owner));
        if conflict_b.contains(&i) || decoy_collision {
            let reason = if decoy_collision {
                format!(
                    "same-offset decoy collision at +0x{:X} across distinct owners",
                    bs.offset
                )
            } else {
                format!(
                    "competing current-build site candidates for baseline +0x{:X}",
                    bs.offset
                )
            };
            out_fields.push(make_field_diff(
                Some(bf.entry_rva),
                Some(cf.entry_rva),
                Some(bs),
                None,
                DiffBucket::AmbiguousConflicting,
                b_native_flags[i],
                base_rev,
                cur_rev,
                reason,
                matched_review_ids,
                superseded_baseline_ids,
            ));
        } else {
            out_fields.push(make_field_diff(
                Some(bf.entry_rva),
                Some(cf.entry_rva),
                Some(bs),
                None,
                DiffBucket::UnknownUnavailable,
                b_native_flags[i],
                base_rev,
                cur_rev,
                format!(
                    "baseline site +0x{:X} missing in current function",
                    bs.offset
                ),
                matched_review_ids,
                superseded_baseline_ids,
            ));
        }
    }

    for &j in &c_clean_indices {
        if used_c.contains(&j) {
            continue;
        }
        let cs = &cf.sites[j];
        let decoy_collision = bf
            .sites
            .iter()
            .any(|bs| bs.offset == cs.offset && owners_distinct(&bs.owner, &cs.owner));
        if conflict_c.contains(&j) || decoy_collision {
            let reason = if decoy_collision {
                format!(
                    "same-offset decoy collision at +0x{:X} across distinct owners",
                    cs.offset
                )
            } else {
                format!(
                    "competing baseline-build site candidates for current +0x{:X}",
                    cs.offset
                )
            };
            out_fields.push(make_field_diff(
                Some(bf.entry_rva),
                Some(cf.entry_rva),
                None,
                Some(cs),
                DiffBucket::AmbiguousConflicting,
                c_native_flags[j],
                base_rev,
                cur_rev,
                reason,
                matched_review_ids,
                superseded_baseline_ids,
            ));
        } else {
            out_fields.push(make_field_diff(
                Some(bf.entry_rva),
                Some(cf.entry_rva),
                None,
                Some(cs),
                DiffBucket::UnknownUnavailable,
                c_native_flags[j],
                base_rev,
                cur_rev,
                format!(
                    "current site +0x{:X} missing in baseline function",
                    cs.offset
                ),
                matched_review_ids,
                superseded_baseline_ids,
            ));
        }
    }
}

fn append_standalone_reviewed_fields(
    base: &ValidatedBuild<'_>,
    cur: &ValidatedBuild<'_>,
    fields: &mut Vec<FieldDiff>,
    matched_review_ids: &mut BTreeSet<String>,
    superseded_baseline_ids: &mut BTreeSet<String>,
) {
    if let Some(cur_rev) = cur.reviewed.as_ref() {
        let mut claimed_base_ids: BTreeSet<String> = matched_review_ids
            .iter()
            .chain(superseded_baseline_ids.iter())
            .cloned()
            .collect();
        let mut exact_matches: BTreeMap<String, usize> = BTreeMap::new();
        if let Some(br) = base.reviewed.as_ref() {
            for entry in &cur_rev.fields {
                if matched_review_ids.contains(&entry.id) {
                    continue;
                }
                if let Some((idx, bm)) = br
                    .fields
                    .iter()
                    .enumerate()
                    .find(|(_, be)| be.id == entry.id && !claimed_base_ids.contains(&be.id))
                {
                    claimed_base_ids.insert(bm.id.clone());
                    exact_matches.insert(entry.id.clone(), idx);
                }
            }
        }

        let mut cur_owner_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for entry in &cur_rev.fields {
            if let Some(owner) = entry.owner.as_deref() {
                *cur_owner_counts.entry(owner).or_default() += 1;
            }
        }

        let mut base_owner_counts: BTreeMap<&str, usize> = BTreeMap::new();
        if let Some(br) = base.reviewed.as_ref() {
            for be in &br.fields {
                if let Some(owner) = be.owner.as_deref() {
                    *base_owner_counts.entry(owner).or_default() += 1;
                }
            }
        }

        for entry in &cur_rev.fields {
            if matched_review_ids.contains(&entry.id) {
                continue;
            }
            matched_review_ids.insert(entry.id.clone());
            let base_match = base.reviewed.as_ref().and_then(|br| {
                if let Some(&idx) = exact_matches.get(&entry.id) {
                    return br.fields.get(idx);
                }
                let owner = entry.owner.as_deref()?;
                if cur_owner_counts.get(owner).copied() == Some(1)
                    && base_owner_counts.get(owner).copied() == Some(1)
                {
                    br.fields.iter().find(|be| {
                        !claimed_base_ids.contains(&be.id) && be.owner.as_deref() == Some(owner)
                    })
                } else {
                    None
                }
            });
            if let Some(bm) = base_match {
                claimed_base_ids.insert(bm.id.clone());
                superseded_baseline_ids.insert(bm.id.clone());
            }
            let old_offset = base_match.map(|be| i64::from(be.expected));
            let new_offset = Some(i64::from(entry.expected));
            let delta = old_offset.map(|o| i64::from(entry.expected) - o);
            let crossing = old_offset.is_some_and(|o| {
                o != i64::from(entry.expected)
                    && disp8_boundary_crossed(o, i64::from(entry.expected))
            });
            fields.push(FieldDiff {
                baseline_function_rva: None,
                current_function_rva: None,
                baseline_site_rva: None,
                current_site_rva: None,
                owner_kind: "reviewed_field".to_owned(),
                owner_index: None,
                owner_type: entry.owner.clone(),
                deref_path: Vec::new(),
                access: None,
                value_kind: None,
                old_offset,
                new_offset,
                delta,
                old_width: base_match.and_then(|be| be.scalar_width),
                new_width: entry.scalar_width,
                old_value_kind: None,
                new_value_kind: None,
                disp8_to_disp32_crossing: crossing,
                bucket: DiffBucket::IndependentlyReviewed,
                verified: true,
                approval_carried_forward: false,
                native_corroborated: false,
                prior_review_note: None,
                current_review_id: Some(entry.id.clone()),
                reason: format!(
                    "independently reviewed field_offset '{}' ({})",
                    entry.id, entry.basis
                ),
            });
        }
    }

    if let Some(base_rev) = base.reviewed.as_ref() {
        for entry in &base_rev.fields {
            if matched_review_ids.contains(&entry.id) || superseded_baseline_ids.contains(&entry.id)
            {
                continue;
            }
            let already_covered = fields.iter().any(|f| {
                f.old_offset == Some(i64::from(entry.expected))
                    && f.prior_review_note
                        .as_deref()
                        .is_some_and(|n| n.contains(&entry.id))
            });
            if already_covered {
                continue;
            }
            fields.push(FieldDiff {
                baseline_function_rva: None,
                current_function_rva: None,
                baseline_site_rva: None,
                current_site_rva: None,
                owner_kind: "reviewed_field".to_owned(),
                owner_index: None,
                owner_type: entry.owner.clone(),
                deref_path: Vec::new(),
                access: None,
                value_kind: None,
                old_offset: Some(i64::from(entry.expected)),
                new_offset: None,
                delta: None,
                old_width: entry.scalar_width,
                new_width: None,
                old_value_kind: None,
                new_value_kind: None,
                disp8_to_disp32_crossing: false,
                bucket: DiffBucket::UnknownUnavailable,
                verified: false,
                approval_carried_forward: false,
                native_corroborated: false,
                prior_review_note: Some(entry.prior_note()),
                current_review_id: None,
                reason: format!(
                    "baseline reviewed field_offset '{}' has no current matching site or current review",
                    entry.id
                ),
            });
        }
    }
}

fn side_provenance(b: &ValidatedBuild<'_>) -> BuildSideProvenance {
    BuildSideProvenance {
        build: b.build.to_owned(),
        structure_provider: b.structure.map(|s| s.provider.clone()),
        tool_version: b.structure.map(|s| s.tool_version.clone()),
        jdk_version: b.structure.map(|s| s.jdk_version.clone()),
        exporter_sha256: b.structure.map(|s| s.exporter_sha256.clone()),
        has_exe: b.exe.is_some(),
        has_module_index: b.module_index.is_some(),
        has_reviewed_bundle: b.reviewed.is_some(),
    }
}

fn build_provenance(
    base: &ValidatedBuild<'_>,
    cur: &ValidatedBuild<'_>,
    options: &DiffOptions,
) -> DiffProvenance {
    let mut signals = Vec::new();
    if !options.hints.is_empty() {
        signals.push("explicit_hints");
    }
    if base.image.is_some() && cur.image.is_some() {
        signals.push("pe_exports_rtti_4gram_body");
    } else if base.module_index.is_some() && cur.module_index.is_some() {
        signals.push("module_index_rtti_strings");
    }
    if base.structure.is_some() && cur.structure.is_some() {
        signals.push("structure_v2_site_shape");
    }
    if signals.is_empty() {
        signals.push("partial_unavailable");
    }
    DiffProvenance {
        baseline: side_provenance(base),
        current: side_provenance(cur),
        matching_mode: signals.join("+"),
        native_corroboration_enabled: base.image.is_some() || cur.image.is_some(),
    }
}
