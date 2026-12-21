//! Typed `sledgehammer.structure/2` decompiler P-Code hypothesis schema and
//! bounded indexed batch provider.
//!
//! Batches under `sledgehammer.structure/2` hold static decompiler P-Code
//! hypotheses only. They are strictly bounded, validated against the target PE
//! image before use, and NEVER imported into `observations.json` or treated as
//! verified runtime evidence or bindings.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::{is_valid_sha256, PeImage};

use crate::naming::file_sha256;
use crate::structure::Provider;

/// Schema identifier for version-2 static P-Code structure batches.
pub const STRUCTURE_V2_SCHEMA: &str = "sledgehammer.structure/2";

/// Maximum accepted raw JSON size for a `sledgehammer.structure/2` batch (64 MiB).
pub const MAX_BATCH_BYTES: usize = 64 << 20;

/// Maximum number of functions permitted in one `sledgehammer.structure/2` batch.
pub const MAX_FUNCTIONS: usize = 50_000;

/// Maximum number of site/call/comparison entries returned in a single bounded summary packet.
const CAP: usize = 32;

/// Outcome status of decompiling and extracting P-Code for one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionStatus {
    /// Decompilation and P-Code extraction succeeded.
    Ok,
    /// Per-function or batch decompilation timeout elapsed.
    Timeout,
    /// Instructions or function formation were unsupported by the decompiler.
    Unsupported,
    /// Decompilation did not finish cleanly.
    Incomplete,
    /// Target RVA did not map to executable image memory.
    Unmapped,
}

/// Direction of a P-Code memory access site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    /// Load from memory.
    Read,
    /// Store to memory.
    Write,
    /// Combined read and write at the same site.
    ReadWrite,
    /// Address calculation only.
    Address,
}

/// Static value category inferred for an accessed value or signature slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    /// Integer scalar value.
    Int,
    /// Scalar floating-point value.
    Float,
    /// Pointer-sized address or dereferenced pointer value.
    Pointer,
    /// SIMD/vector value (`>= 16` bytes).
    Vector,
    /// Unclassified value kind.
    Unknown,
}

/// Root provenance category for an accessed memory base pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerKind {
    /// Pointer traced back to a function parameter slot (`0`-based).
    Param,
    /// Pointer traced back to a static non-executable image data RVA.
    Global,
    /// Parameter slot annotated via an RTTI `this` pointer hint (`0`-based).
    RttiThis,
    /// Root owner could not be resolved statically.
    Unknown,
}

/// Static hypothesis identifying the base owner of a pointer expression.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerHypothesis {
    /// Owner root category.
    pub kind: OwnerKind,
    /// Zero-based parameter slot when `kind` is `Param` or `RttiThis`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<u32>,
    /// Non-code PE data RVA when `kind` is `Global`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_rva: Option<u32>,
    /// Optional RTTI or caller-supplied type hint label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    /// Evidence tag explaining how the owner hypothesis was formed
    /// (`"decompiler_param"`, `"rtti_this"`, `"rtti_seed"`, `"type_hint"`, `"global_ref"`, or `"unknown"`).
    pub evidence: String,
}

/// Alternative pointer provenance path at a `MULTIEQUAL` (phi) merge site.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlternativeHypothesis {
    /// Candidate base owner along this branch.
    pub owner: OwnerHypothesis,
    /// Intermediate pointer dereference offsets from the owner base.
    #[serde(default)]
    pub deref_path: Vec<i64>,
    /// Final signed byte offset after dereferences.
    pub offset: i64,
    /// Whether non-constant array/index arithmetic contributed to this path.
    #[serde(default)]
    pub indexed: bool,
}

/// Static memory access hypothesis extracted from SSA P-Code.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteHypothesis {
    /// Instruction RVA inside an executable section.
    pub site_rva: u32,
    /// Memory access direction.
    pub access: AccessKind,
    /// Access width in bytes (`0..=64`; `0` when unknown/address).
    pub width: u32,
    /// Static value category.
    pub value_kind: ValueKind,
    /// Primary owner hypothesis.
    pub owner: OwnerHypothesis,
    /// Intermediate pointer dereference offsets from the owner base.
    #[serde(default)]
    pub deref_path: Vec<i64>,
    /// Final signed byte displacement.
    pub offset: i64,
    /// Whether indexed addressing contributed to the pointer expression.
    #[serde(default)]
    pub indexed: bool,
    /// Alternative pointer paths when multiple phi branches exist.
    #[serde(default)]
    pub alternatives: Vec<AlternativeHypothesis>,
    /// Explicit extraction limitations (for example `"untraced_base"`, `"phi_alternatives"`).
    #[serde(default)]
    pub limitations: Vec<String>,
}

/// Static argument-flow hypothesis for one call argument slot.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgFlowHypothesis {
    /// Zero-based call argument index.
    pub arg_index: u32,
    /// Source category (`"param"`, `"param_field"`, `"global"`, `"global_deref"`, or `"unknown"`).
    pub source_kind: String,
    /// Zero-based caller parameter slot when sourced from a parameter.
    #[serde(default)]
    pub param_index: Option<u32>,
    /// Non-code PE data RVA when sourced from a global.
    #[serde(default)]
    pub global_rva: Option<u32>,
    /// Intermediate dereference offsets.
    #[serde(default)]
    pub deref_path: Vec<i64>,
    /// Final signed byte offset.
    pub offset: i64,
    /// Whether at least one dereference occurred before passing the argument.
    #[serde(default)]
    pub is_deref: bool,
}

/// Static call site hypothesis extracted from `CALL` / `CALLIND` P-Code ops.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallHypothesis {
    /// Call instruction RVA inside an executable section.
    pub site_rva: u32,
    /// Direct callee RVA inside an executable section, if resolved.
    #[serde(default)]
    pub callee_rva: Option<u32>,
    /// `true` for indirect calls (`CALLIND`).
    pub indirect: bool,
    /// Bounded static argument-flow entries.
    #[serde(default)]
    pub arg_flows: Vec<ArgFlowHypothesis>,
}

/// Static parameter signature slot inferred by the decompiler prototype.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamSignature {
    /// Zero-based parameter slot.
    pub index: u32,
    /// Storage register or location description (for example `"RCX"`).
    pub storage: String,
    /// Parameter width in bytes.
    pub size: u32,
    /// Value category (`"int"`, `"float"`, `"pointer"`, `"vector"`, `"unknown"`).
    pub kind: String,
}

/// Static function prototype hypothesis inferred by the decompiler.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSignatureHypothesis {
    /// Calling convention name (for example `"__fastcall"` or `"unknown"`).
    pub calling_convention: String,
    /// Number of parameters.
    pub param_count: u32,
    /// Parameter storage and kind entries.
    #[serde(default)]
    pub params: Vec<ParamSignature>,
    /// Return storage location (for example `"RAX"`, `"void"`, `"unknown"`).
    pub return_storage: String,
    /// Return size in bytes.
    pub return_size: u32,
    /// Return value category.
    pub return_kind: String,
    /// Whether stores or calls were observed inside the function body.
    pub mutates_memory: bool,
}

/// Static P-Code extraction record for one requested function entry RVA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionHypothesis {
    /// Function entry RVA relative to the PE image base.
    pub entry_rva: u32,
    /// Extraction status.
    pub status: FunctionStatus,
    /// Optional sanitized failure or status explanation.
    #[serde(default)]
    pub reason: Option<String>,
    /// Optional per-function decompilation time in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decompile_ms: Option<u64>,
    /// Static memory access site hypotheses.
    #[serde(default)]
    pub sites: Vec<SiteHypothesis>,
    /// Static call site hypotheses.
    #[serde(default)]
    pub calls: Vec<CallHypothesis>,
    /// Optional function prototype hypothesis.
    #[serde(default)]
    pub signature: Option<FunctionSignatureHypothesis>,
    /// Function-level extraction limitations, if any.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// Exporter settings recorded inside a `sledgehammer.structure/2` batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSettings {
    /// Per-function decompile timeout in seconds.
    pub decompile_timeout_secs: u32,
    /// Maximum functions requested/processed in the batch.
    pub max_functions: usize,
    /// Analysis mode (`"targeted"` or `"auto"`).
    pub analysis_mode: String,
    /// Decompiler simplification style (`"decompile"`).
    pub simplify_style: String,
    /// Must always be `false`; decompiler C output is prohibited.
    pub c_output: bool,
}

/// Top-level `sledgehammer.structure/2` batch emitted by `ExportSledgehammerPcode.java`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructureBatch {
    /// Schema identifier, `"sledgehammer.structure/2"`.
    pub schema: String,
    /// Lowercase 64-hex SHA-256 of the analyzed PE executable.
    pub build: String,
    /// PE image base recorded during export.
    pub image_base: u64,
    /// Provider identifier (for example `"ghidra.pcode"`).
    pub provider: String,
    /// Decompiler application version (for example `"12.2"`).
    pub tool_version: String,
    /// Java runtime version used during export.
    pub jdk_version: String,
    /// Lowercase 64-hex SHA-256 of the exporter script bytes.
    pub exporter_sha256: String,
    /// Recorded exporter settings.
    pub settings: BatchSettings,
    /// Extracted function records, uniquely keyed by `entry_rva`.
    pub functions: Vec<FunctionHypothesis>,
}

impl StructureBatch {
    /// Parses raw JSON bytes into a structurally validated [`StructureBatch`].
    ///
    /// Enforces [`MAX_BATCH_BYTES`], [`MAX_FUNCTIONS`], `deny_unknown_fields`,
    /// `c_output == false`, valid header metadata, and unique `entry_rva`s.
    ///
    /// # Errors
    /// Returns an error if the bytes exceed size limits, fail JSON parsing, or
    /// violate any structural invariant.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BATCH_BYTES {
            return Err(format!(
                "structure/2 batch exceeds {} byte limit (got {} bytes)",
                MAX_BATCH_BYTES,
                bytes.len()
            ));
        }
        let batch: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid structure/2 batch JSON: {e}"))?;
        batch.validate_structural()?;
        Ok(batch)
    }

    /// Validates all image-independent structural invariants of the batch.
    ///
    /// # Errors
    /// Returns an error if schema, digests, header tokens, settings, function count,
    /// `entry_rva` uniqueness, or site/owner fields are invalid.
    pub fn validate_structural(&self) -> Result<(), String> {
        if self.schema != STRUCTURE_V2_SCHEMA {
            return Err(format!(
                "invalid structure/2 schema '{}' (expected '{STRUCTURE_V2_SCHEMA}')",
                self.schema
            ));
        }
        if !is_valid_sha256(&self.build) {
            return Err(format!("invalid structure/2 build sha256 '{}'", self.build));
        }
        if !is_valid_sha256(&self.exporter_sha256) {
            return Err(format!(
                "invalid structure/2 exporter_sha256 '{}'",
                self.exporter_sha256
            ));
        }
        if self.settings.c_output {
            return Err("structure/2 batch rejected: settings.c_output must be false".into());
        }
        if self.settings.decompile_timeout_secs == 0 {
            return Err("structure/2 batch rejected: decompile_timeout_secs must be > 0".into());
        }
        if self.settings.max_functions == 0 {
            return Err("structure/2 batch rejected: max_functions must be > 0".into());
        }
        if !is_valid_setting_token(&self.settings.analysis_mode) {
            return Err(format!(
                "invalid structure/2 analysis_mode '{}'",
                self.settings.analysis_mode
            ));
        }
        if !is_valid_setting_token(&self.settings.simplify_style) {
            return Err(format!(
                "invalid structure/2 simplify_style '{}'",
                self.settings.simplify_style
            ));
        }
        if !is_valid_header_token(&self.provider) {
            return Err(format!("invalid structure/2 provider '{}'", self.provider));
        }
        if !is_valid_header_token(&self.tool_version) {
            return Err(format!(
                "invalid structure/2 tool_version '{}'",
                self.tool_version
            ));
        }
        if !is_valid_header_token(&self.jdk_version) {
            return Err(format!(
                "invalid structure/2 jdk_version '{}'",
                self.jdk_version
            ));
        }
        if self.functions.len() > MAX_FUNCTIONS {
            return Err(format!(
                "structure/2 batch has {} functions, exceeding limit {MAX_FUNCTIONS}",
                self.functions.len()
            ));
        }

        let mut seen = BTreeSet::new();
        for func in &self.functions {
            if !seen.insert(func.entry_rva) {
                return Err(format!(
                    "duplicate entry_rva 0x{:X} in structure/2 batch",
                    func.entry_rva
                ));
            }
            for site in &func.sites {
                if site.width > 64 {
                    return Err(format!(
                        "site 0x{:X} in function 0x{:X} has invalid width {} (max 64)",
                        site.site_rva, func.entry_rva, site.width
                    ));
                }
                validate_owner_structural(&site.owner, func.entry_rva, site.site_rva)?;
                for alt in &site.alternatives {
                    validate_owner_structural(&alt.owner, func.entry_rva, site.site_rva)?;
                }
            }
        }
        Ok(())
    }

    /// Validates structural invariants and checks that `self.build` matches `build`.
    ///
    /// # Errors
    /// Returns an error if structural checks fail or `self.build != build`.
    pub fn validate_build(&self, build: &str) -> Result<(), String> {
        self.validate_structural()?;
        if self.build != build {
            return Err(format!(
                "structure/2 batch build '{}' does not match expected '{build}'",
                self.build
            ));
        }
        Ok(())
    }

    /// Validates the batch against raw EXE bytes and a parsed [`PeImage`].
    ///
    /// Verifies build SHA-256, `image_base`, executable section membership for `Ok`
    /// function entries, site RVAs, call site/callee RVAs, and non-code section
    /// membership for global owner RVAs.
    ///
    /// # Errors
    /// Returns an error if any structural check or image bounds check fails.
    pub fn validate_against_image(
        &self,
        exe_bytes: &[u8],
        image: &PeImage<'_>,
    ) -> Result<(), String> {
        self.validate_structural()?;
        let actual_build = file_sha256(exe_bytes);
        if self.build != actual_build {
            return Err(format!(
                "structure/2 batch build '{}' does not match EXE SHA-256 '{actual_build}'",
                self.build
            ));
        }
        if self.image_base != image.image_base() {
            return Err(format!(
                "structure/2 batch image_base 0x{:X} does not match PE image_base 0x{:X}",
                self.image_base,
                image.image_base()
            ));
        }

        let imports = image.imports();
        for func in &self.functions {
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
                validate_owner_image(&site.owner, image, func.entry_rva, site.site_rva)?;
                for alt in &site.alternatives {
                    validate_owner_image(&alt.owner, image, func.entry_rva, site.site_rva)?;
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
                    let is_iat_slot = imports
                        .as_ref()
                        .is_some_and(|table| table.slot_at(callee).is_some());
                    if !image.is_code(u64::from(callee)) && !is_iat_slot {
                        return Err(format!(
                            "call callee 0x{:X} at site 0x{:X} in function 0x{:X} is not in an executable PE section or PE import table",
                            callee, call.site_rva, func.entry_rva
                        ));
                    }
                }
                for arg in &call.arg_flows {
                    if let Some(global_rva) = arg.global_rva {
                        validate_global_rva(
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
}

fn is_valid_header_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b':'))
}

fn is_valid_setting_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_valid_owner_evidence(evidence: &str) -> bool {
    matches!(
        evidence,
        "decompiler_param" | "rtti_this" | "rtti_seed" | "type_hint" | "global_ref" | "unknown"
    )
}

fn validate_owner_structural(
    owner: &OwnerHypothesis,
    entry_rva: u32,
    site_rva: u32,
) -> Result<(), String> {
    if !is_valid_owner_evidence(&owner.evidence) {
        return Err(format!(
            "site 0x{site_rva:X} in function 0x{entry_rva:X} has invalid owner evidence '{}'",
            owner.evidence
        ));
    }
    match owner.kind {
        OwnerKind::Param | OwnerKind::RttiThis => {
            if owner.index.is_none() {
                return Err(format!(
                    "site 0x{site_rva:X} in function 0x{entry_rva:X} param/rtti_this owner missing index"
                ));
            }
            if owner.global_rva.is_some() {
                return Err(format!(
                    "site 0x{site_rva:X} in function 0x{entry_rva:X} param/rtti_this owner must not carry global_rva"
                ));
            }
        }
        OwnerKind::Global => {
            if owner.global_rva.is_none() {
                return Err(format!(
                    "site 0x{site_rva:X} in function 0x{entry_rva:X} global owner missing global_rva"
                ));
            }
            if owner.index.is_some() {
                return Err(format!(
                    "site 0x{site_rva:X} in function 0x{entry_rva:X} global owner must not carry index"
                ));
            }
        }
        OwnerKind::Unknown => {
            if owner.index.is_some() || owner.global_rva.is_some() {
                return Err(format!(
                    "site 0x{site_rva:X} in function 0x{entry_rva:X} unknown owner must not carry index or global_rva"
                ));
            }
        }
    }
    Ok(())
}

fn validate_owner_image(
    owner: &OwnerHypothesis,
    image: &PeImage<'_>,
    entry_rva: u32,
    site_rva: u32,
) -> Result<(), String> {
    validate_owner_structural(owner, entry_rva, site_rva)?;
    if owner.kind == OwnerKind::Global {
        let global_rva = owner.global_rva.ok_or_else(|| {
            format!("site 0x{site_rva:X} in function 0x{entry_rva:X} missing global_rva")
        })?;
        validate_global_rva(global_rva, image, entry_rva, site_rva, "owner")?;
    }
    Ok(())
}

fn validate_global_rva(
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

/// Indexed read-only view over a validated [`StructureBatch`].
#[derive(Debug, Clone)]
pub struct IndexedBatchProvider {
    batch: StructureBatch,
    by_rva: BTreeMap<u32, usize>,
}

impl IndexedBatchProvider {
    /// Builds an indexed provider from a structurally validated [`StructureBatch`].
    ///
    /// # Errors
    /// Returns an error if [`StructureBatch::validate_structural`] fails.
    pub fn new(batch: StructureBatch) -> Result<Self, String> {
        batch.validate_structural()?;
        let mut by_rva = BTreeMap::new();
        for (idx, func) in batch.functions.iter().enumerate() {
            by_rva.insert(func.entry_rva, idx);
        }
        Ok(Self { batch, by_rva })
    }

    /// Parses raw JSON bytes and indexes the resulting [`StructureBatch`].
    ///
    /// # Errors
    /// Returns an error if parsing or structural validation fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        Self::new(StructureBatch::parse(bytes)?)
    }

    /// Parses, validates against an executable image, and indexes a [`StructureBatch`].
    ///
    /// # Errors
    /// Returns an error if parsing, structural checks, or image validation fails.
    pub fn from_validated_bytes(
        bytes: &[u8],
        exe_bytes: &[u8],
        image: &PeImage<'_>,
    ) -> Result<Self, String> {
        let batch = StructureBatch::parse(bytes)?;
        batch.validate_against_image(exe_bytes, image)?;
        Self::new(batch)
    }

    /// Returns the underlying validated batch.
    #[must_use]
    pub const fn batch(&self) -> &StructureBatch {
        &self.batch
    }

    /// Looks up one function hypothesis by `entry_rva`.
    #[must_use]
    pub fn get(&self, entry_rva: u32) -> Option<&FunctionHypothesis> {
        self.by_rva
            .get(&entry_rva)
            .and_then(|&idx| self.batch.functions.get(idx))
    }

    /// Number of indexed functions in the batch.
    #[must_use]
    pub fn len(&self) -> usize {
        self.batch.functions.len()
    }

    /// Returns `true` when the batch contains no functions.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.batch.functions.is_empty()
    }

    /// Compares a [`Native`](crate::structure::Native) packet against this batch's
    /// hypothesis for `entry_rva`.
    ///
    /// Static agreement between native CFG/flow and decompiler P-Code is explicitly
    /// tagged `"evidence_class": "correlated_static_unverified"` and
    /// `"verified": false`. It never proves runtime truth or authorizes bindings.
    #[must_use]
    pub fn compare_with_native(&self, native_packet: &Value, entry_rva: u32) -> Value {
        let native_fields = native_packet.get("fields").and_then(Value::as_array);
        let native_available = native_fields.is_some();
        let native_field_total = native_packet
            .get("field_count")
            .and_then(Value::as_u64)
            .map_or(native_fields.map_or(0, Vec::len), |n| n as usize);

        let mut native_map: BTreeMap<(u32, Vec<i64>, i64, u32), BTreeSet<u32>> = BTreeMap::new();
        let mut native_unmapped = 0usize;
        if let Some(fields) = native_fields {
            for field in fields {
                let arg_1based = field
                    .get("argument")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok());
                let param_index = arg_1based.and_then(|a| a.checked_sub(1));
                let Some(param_index) = param_index else {
                    native_unmapped += 1;
                    continue;
                };
                let path: Vec<i64> = field
                    .get("path")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_i64).collect())
                    .unwrap_or_default();
                let Some(offset) = field.get("offset").and_then(Value::as_i64) else {
                    native_unmapped += 1;
                    continue;
                };
                let Some(width) = field
                    .get("width")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                else {
                    native_unmapped += 1;
                    continue;
                };

                let entry = native_map
                    .entry((param_index, path, offset, width))
                    .or_default();
                if let Some(uses) = field.get("uses").and_then(Value::as_array) {
                    for u in uses {
                        if let Some(site) = u
                            .get("site")
                            .and_then(Value::as_u64)
                            .and_then(|v| u32::try_from(v).ok())
                        {
                            entry.insert(site);
                        }
                    }
                }
            }
        }

        let fn_hyp = self.get(entry_rva);
        let decompiler_status = fn_hyp.map_or_else(
            || json!("missing"),
            |f| serde_json::to_value(f.status).unwrap_or_else(|_| json!("unknown")),
        );
        let decompiler_site_count = fn_hyp.map_or(0, |f| f.sites.len());

        let mut decomp_param_map: BTreeMap<(u32, Vec<i64>, i64, u32), BTreeSet<u32>> =
            BTreeMap::new();
        let mut decomp_non_param: Vec<&SiteHypothesis> = Vec::new();
        if let Some(func) = fn_hyp {
            for site in &func.sites {
                if matches!(site.owner.kind, OwnerKind::Param | OwnerKind::RttiThis) {
                    if let Some(idx) = site.owner.index {
                        decomp_param_map
                            .entry((idx, site.deref_path.clone(), site.offset, site.width))
                            .or_default()
                            .insert(site.site_rva);
                        continue;
                    }
                }
                decomp_non_param.push(site);
            }
        }

        let mut agreements = Vec::new();
        let mut native_only = Vec::new();
        let mut decompiler_only = Vec::new();
        let mut agreed_count = 0usize;
        let mut native_only_count = 0usize;
        let mut decompiler_only_count = 0usize;

        for (key, native_sites) in &native_map {
            if let Some(decomp_sites) = decomp_param_map.get(key) {
                agreed_count += 1;
                if agreements.len() < CAP {
                    agreements.push(json!({
                        "param_index": key.0,
                        "deref_path": key.1,
                        "offset": key.2,
                        "width": key.3,
                        "native_sites": native_sites.iter().take(8).copied().collect::<Vec<_>>(),
                        "decompiler_sites": decomp_sites.iter().take(8).copied().collect::<Vec<_>>(),
                    }));
                }
            } else {
                native_only_count += 1;
                if native_only.len() < CAP {
                    native_only.push(json!({
                        "param_index": key.0,
                        "deref_path": key.1,
                        "offset": key.2,
                        "width": key.3,
                        "native_sites": native_sites.iter().take(8).copied().collect::<Vec<_>>(),
                    }));
                }
            }
        }

        for (key, decomp_sites) in &decomp_param_map {
            if !native_map.contains_key(key) {
                decompiler_only_count += 1;
                if decompiler_only.len() < CAP {
                    decompiler_only.push(json!({
                        "owner_kind": "param",
                        "param_index": key.0,
                        "deref_path": key.1,
                        "offset": key.2,
                        "width": key.3,
                        "decompiler_sites": decomp_sites.iter().take(8).copied().collect::<Vec<_>>(),
                    }));
                }
            }
        }

        for site in &decomp_non_param {
            decompiler_only_count += 1;
            if decompiler_only.len() < CAP {
                decompiler_only.push(json!({
                    "owner": site.owner,
                    "deref_path": site.deref_path,
                    "offset": site.offset,
                    "width": site.width,
                    "decompiler_sites": [site.site_rva],
                }));
            }
        }

        let truncated = agreed_count > agreements.len()
            || native_only_count > native_only.len()
            || decompiler_only_count > decompiler_only.len()
            || native_field_total > native_fields.map_or(0, Vec::len);

        json!({
            "entry_rva": entry_rva,
            "evidence_class": "correlated_static_unverified",
            "verified": false,
            "native_available": native_available,
            "decompiler_status": decompiler_status,
            "native_field_count": native_field_total,
            "native_unmapped_count": native_unmapped,
            "decompiler_site_count": decompiler_site_count,
            "agreed_count": agreed_count,
            "native_only_count": native_only_count,
            "decompiler_only_count": decompiler_only_count,
            "agreements": agreements,
            "native_only": native_only,
            "decompiler_only": decompiler_only,
            "truncated": truncated,
            "scope": "Correlated static hypotheses only (native CFG/flow vs decompiler P-Code). Static agreement is never independent verification."
        })
    }
}

impl Provider for IndexedBatchProvider {
    fn summarize(&self, build: &str, entry: u32) -> Result<Value, String> {
        self.batch.validate_build(build)?;
        let Some(func) = self.get(entry) else {
            return Ok(json!({
                "schema": STRUCTURE_V2_SCHEMA,
                "provider": self.batch.provider,
                "tool_version": self.batch.tool_version,
                "jdk_version": self.batch.jdk_version,
                "exporter_sha256": self.batch.exporter_sha256,
                "entry_rva": entry,
                "status": "missing",
                "evidence_class": "static_decompiler_hypothesis",
                "verified": false,
                "sites": [],
                "site_count": 0,
                "calls": [],
                "call_count": 0,
                "signature": Value::Null,
                "limitations": [],
                "truncated": false,
                "scope": "Untrusted static decompiler P-Code hypotheses only. Never a verified name, type, signature, or runtime observation."
            }));
        };

        let sites: Vec<_> = func.sites.iter().take(CAP).collect();
        let calls: Vec<_> = func.calls.iter().take(CAP).collect();
        let truncated = func.sites.len() > CAP || func.calls.len() > CAP;

        Ok(json!({
            "schema": STRUCTURE_V2_SCHEMA,
            "provider": self.batch.provider,
            "tool_version": self.batch.tool_version,
            "jdk_version": self.batch.jdk_version,
            "exporter_sha256": self.batch.exporter_sha256,
            "entry_rva": func.entry_rva,
            "status": func.status,
            "reason": func.reason,
            "decompile_ms": func.decompile_ms,
            "evidence_class": "static_decompiler_hypothesis",
            "verified": false,
            "signature": func.signature,
            "sites": sites,
            "site_count": func.sites.len(),
            "calls": calls,
            "call_count": func.calls.len(),
            "limitations": func.limitations,
            "truncated": truncated,
            "scope": "Untrusted static decompiler P-Code hypotheses only. Never a verified name, type, signature, or runtime observation."
        }))
    }
}
