//! Opt-in developer-only reflection metadata reader and object-graph reconciliation
//! (`sledgehammer.reflection/1` and `sledgehammer.reflection-reconcile/1`).
//!
//! Mirrors [`crate::readers`]'s strict clean-room, bytes-only security model:
//! readers receive bounded bytes only (never filesystem paths), the host enforces
//! installation-relative path safety, project SHA-256 provenance, size/entry limits,
//! duplicate-conflict rejection, and never promotes reflection + P-Code agreement
//! to `MutationVerified`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::is_valid_sha256;
use sledgehammer_scan::rtti::undecorate_type_name;
use sledgehammer_scan::sig::MAX_FIELD_OFFSET;

use crate::inventory::Kind;
use crate::naming::file_sha256;
use crate::object_graph::{CandidateField, CandidateStructLayout, ObjectGraphReport};
use crate::project::{self, Project, Status};
use crate::structure_v2::ValueKind;

/// Schema identifier for validated reflection metadata snapshots.
pub const REFLECTION_SCHEMA: &str = "sledgehammer.reflection/1";

/// Schema identifier for reflection vs P-Code object-graph reconciliation reports.
pub const RECONCILIATION_SCHEMA: &str = "sledgehammer.reflection-reconcile/1";

/// Maximum input bytes accepted by [`read_reflection`] and [`ReflectionSchema::parse`] (16 MiB).
pub const MAX_REFLECTION_BYTES: usize = 16 * 1024 * 1024;

/// Maximum reflection declarations accepted in one snapshot (`100_000`).
pub const MAX_REFLECTION_ENTRIES: usize = 100_000;

/// Maximum decoded text field length in bytes.
pub const MAX_REFLECTION_FIELD_BYTES: usize = 4096;

/// Maximum relative locator component count.
pub const MAX_REFLECTION_PATH_DEPTH: usize = 32;

/// Maximum declared field size in bytes (`1..=4096`).
pub const MAX_REFLECTION_FIELD_SIZE: u32 = 4096;

const REFLECTION_EVIDENCE_CLASS: &str = "reflection_metadata_unverified";
const RECONCILE_EVIDENCE_CLASS: &str = "static_reconciliation_unverified";

/// One declarative class-field entry emitted by a [`ReflectionReader`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionField {
    /// Owning class or struct name (demangled or decorated RTTI spelling).
    pub class_name: String,
    /// Declared member field name.
    pub field_name: String,
    /// Byte offset from object start (`<= MAX_FIELD_OFFSET`).
    pub offset: u32,
    /// Field width in bytes (`1..=4096`).
    pub size: u32,
    /// Engine reflection type tag (for example `"f32"`, `"u32"`, `"Inventory*"`).
    pub type_tag: String,
}

/// Trusted Rust metadata decoder for engine reflection files.
///
/// Implementations receive raw bytes only and must never open paths or network resources.
pub trait ReflectionReader {
    /// Stable reader name and version for provenance tracking.
    fn identity(&self) -> (&'static str, &'static str);
    /// Accepted metadata file extension without leading period.
    fn extension(&self) -> &'static str;
    /// Decodes a complete bounded byte buffer into [`ReflectionField`] declarations.
    ///
    /// # Errors
    /// Must fail on malformed, non-UTF-8, duplicate-key, or unsupported inputs.
    fn decode(
        &self,
        bytes: &[u8],
        emit: &mut dyn FnMut(ReflectionField) -> Result<(), String>,
    ) -> Result<(), String>;
}

/// Strict UTF-8 JSON Lines reference reader (`identity = ("reflection-jsonl", "1")`).
pub struct JsonLinesReflection;

impl ReflectionReader for JsonLinesReflection {
    fn identity(&self) -> (&'static str, &'static str) {
        ("reflection-jsonl", "1")
    }

    fn extension(&self) -> &'static str {
        "jsonl"
    }

    fn decode(
        &self,
        bytes: &[u8],
        emit: &mut dyn FnMut(ReflectionField) -> Result<(), String>,
    ) -> Result<(), String> {
        if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err("UTF-8 BOM is not permitted in reflection JSON Lines".into());
        }
        let input = std::str::from_utf8(bytes).map_err(|_| "expected UTF-8 reflection metadata")?;
        for (i, line) in input.lines().enumerate() {
            let invalid = || {
                format!(
                    "invalid JSON Lines reflection declaration on line {}",
                    i + 1
                )
            };
            // Serde can deserialize positional arrays into structs unless we require '{'.
            if !line.trim_start().starts_with('{') {
                return Err(invalid());
            }
            let row: ReflectionField = serde_json::from_str(line).map_err(|_| invalid())?;
            emit(row)?;
        }
        Ok(())
    }
}

/// Provenance header for an indexed reflection file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionSource {
    /// Installation-relative path using forward slashes.
    pub locator: String,
    /// Lowercase 64-hex SHA-256 of the raw reflection file bytes.
    pub sha256: String,
    /// Reader identity name.
    pub reader: String,
    /// Reader version string.
    pub version: String,
    /// Reflection domain label supplied by the operator.
    pub domain: String,
}

/// Validated reflection schema snapshot (`sledgehammer.reflection/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionSchema {
    /// Schema identifier (`"sledgehammer.reflection/1"`).
    pub schema: String,
    /// Lowercase 64-hex SHA-256 of the indexed main executable build.
    pub build: String,
    /// Explicit epistemic classification (`"reflection_metadata_unverified"`).
    pub evidence_class: String,
    /// Always `false`; declarative metadata is not runtime mutation verification.
    pub verified: bool,
    /// Verified installation file provenance.
    pub source: ReflectionSource,
    /// Validated, deduplicated, sorted reflection field declarations.
    pub fields: Vec<ReflectionField>,
}

impl ReflectionSchema {
    /// Parses and validates a serialized `sledgehammer.reflection/1` JSON document.
    ///
    /// # Errors
    /// Returns an error if size, JSON syntax, schema header, provenance digests,
    /// field bounds, or duplicate conflict checks fail.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_REFLECTION_BYTES {
            return Err(format!(
                "reflection schema exceeds {MAX_REFLECTION_BYTES} byte limit"
            ));
        }
        let doc: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid reflection schema JSON: {e}"))?;
        doc.validate()?;
        Ok(doc)
    }

    /// Validates all structural, bound, and duplicate-consistency invariants.
    ///
    /// # Errors
    /// Returns an error if any invariant fails.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != REFLECTION_SCHEMA {
            return Err(format!(
                "invalid reflection schema '{}' (expected '{REFLECTION_SCHEMA}')",
                self.schema
            ));
        }
        if !is_valid_sha256(&self.build) {
            return Err(format!("invalid reflection build sha256 '{}'", self.build));
        }
        if self.evidence_class != REFLECTION_EVIDENCE_CLASS {
            return Err(format!(
                "invalid reflection evidence_class '{}' (expected '{REFLECTION_EVIDENCE_CLASS}')",
                self.evidence_class
            ));
        }
        if self.verified {
            return Err("reflection schema verified flag must be false".into());
        }
        validate_locator(&self.source.locator)?;
        if !is_valid_sha256(&self.source.sha256) {
            return Err("invalid reflection source sha256".into());
        }
        validate_text_field("domain", &self.source.domain)?;
        validate_text_field("reader", &self.source.reader)?;
        validate_text_field("version", &self.source.version)?;
        if self.fields.is_empty() {
            return Err("reflection schema has no declarations".into());
        }
        if self.fields.len() > MAX_REFLECTION_ENTRIES {
            return Err(format!(
                "reflection schema exceeds {MAX_REFLECTION_ENTRIES} entries"
            ));
        }
        let mut seen = BTreeMap::<(&str, &str), (u32, u32, &str)>::new();
        for field in &self.fields {
            validate_reflection_field(field)?;
            let trimmed_class = field.class_name.trim();
            let trimmed_field = field.field_name.trim();
            let trimmed_tag = field.type_tag.trim();
            let key = (trimmed_class, trimmed_field);
            let spec = (field.offset, field.size, trimmed_tag);
            if let Some(&prev) = seen.get(&key) {
                if prev != spec {
                    return Err(format!(
                        "conflicting duplicate reflection field '{trimmed_class}.{trimmed_field}'"
                    ));
                }
            } else {
                seen.insert(key, spec);
            }
        }
        Ok(())
    }
}

/// Reads and validates one fingerprinted reflection metadata file from an indexed [`Project`].
///
/// Mirrors [`crate::readers::read`]: validates the relative locator, extension, indexed
/// project metadata SHA-256 (failing closed if changed since indexing), byte and entry
/// limits, field offset/size/text bounds, and conflicting duplicate `(class_name, field_name)`
/// declarations.
///
/// # Errors
/// Rejects path traversal, missing/unindexed/modified files, oversized or empty inputs,
/// malformed rows, out-of-range offsets/sizes, and conflicting duplicate fields.
pub fn read_reflection(
    root: &Path,
    project: &Project,
    locator: &str,
    domain: &str,
    reader: &dyn ReflectionReader,
) -> Result<ReflectionSchema, String> {
    validate_locator(locator)?;
    validate_text_field("domain", domain)?;
    let path = Path::new(locator);
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case(reader.extension()))
    {
        return Err("unsupported reflection metadata extension".into());
    }

    let digest = project
        .sources
        .iter()
        .find(|s| s.locator == locator && s.kind == Kind::Metadata && s.status == Status::Metadata)
        .and_then(|s| s.sha256.as_deref())
        .ok_or("expected an indexed metadata file")?;

    let bytes = project::read_private(root, path, MAX_REFLECTION_BYTES as u64)
        .map_err(|_| "unreadable or oversized reflection metadata file")?;
    if file_sha256(&bytes) != digest {
        return Err("reflection metadata changed since indexing".into());
    }

    let (reader_name, reader_version) = reader.identity();
    validate_text_field("reader", reader_name)?;
    validate_text_field("version", reader_version)?;

    let mut total_emitted = 0usize;
    let mut remaining_bytes = MAX_REFLECTION_BYTES;
    let mut exceeded = false;
    let mut first_error: Option<String> = None;
    let mut deduped = BTreeMap::<(String, String), ReflectionField>::new();

    let decode_res = reader.decode(&bytes, &mut |mut field| {
        let mut fail = |msg: String| -> Result<(), String> {
            if first_error.is_none() {
                first_error = Some(msg.clone());
            }
            Err(msg)
        };
        if exceeded {
            return fail("reflection metadata expansion limit exceeded".into());
        }
        total_emitted += 1;
        if total_emitted > MAX_REFLECTION_ENTRIES {
            exceeded = true;
            return fail(format!(
                "reflection entry count exceeds {MAX_REFLECTION_ENTRIES} limit"
            ));
        }

        field.class_name = match sanitize_non_empty("class_name", &field.class_name) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        field.field_name = match sanitize_non_empty("field_name", &field.field_name) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        field.type_tag = match sanitize_non_empty("type_tag", &field.type_tag) {
            Ok(v) => v,
            Err(e) => return fail(e),
        };
        if let Err(e) = validate_reflection_field(&field) {
            return fail(e);
        }

        let row_bytes = field.class_name.len() + field.field_name.len() + field.type_tag.len();
        if row_bytes > remaining_bytes {
            exceeded = true;
            return fail("reflection metadata expansion limit exceeded".into());
        }
        remaining_bytes -= row_bytes;

        let key = (field.class_name.clone(), field.field_name.clone());
        match deduped.get(&key) {
            Some(existing) if existing != &field => {
                return fail(format!(
                    "conflicting duplicate reflection field '{}.{}'",
                    field.class_name, field.field_name
                ));
            }
            Some(_) => {}
            None => {
                deduped.insert(key, field);
            }
        }
        Ok(())
    });
    if let Some(err) = first_error {
        return Err(err);
    }
    decode_res?;

    if exceeded {
        return Err("reflection metadata expansion limit exceeded".into());
    }
    if deduped.is_empty() {
        return Err("no reflection declarations".into());
    }

    let mut fields: Vec<ReflectionField> = deduped.into_values().collect();
    fields.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then(a.offset.cmp(&b.offset))
            .then(a.field_name.cmp(&b.field_name))
    });

    let schema = ReflectionSchema {
        schema: REFLECTION_SCHEMA.to_owned(),
        build: project.main_sha256.clone(),
        evidence_class: REFLECTION_EVIDENCE_CLASS.to_owned(),
        verified: false,
        source: ReflectionSource {
            locator: locator.to_owned(),
            sha256: digest.to_owned(),
            reader: reader_name.to_owned(),
            version: reader_version.to_owned(),
            domain: domain.trim().to_owned(),
        },
        fields,
    };
    schema.validate()?;
    Ok(schema)
}

fn validate_locator(locator: &str) -> Result<(), String> {
    if locator.is_empty()
        || locator.len() > MAX_REFLECTION_FIELD_BYTES
        || locator.contains(['\\', ':'])
        || locator.split('/').count() > MAX_REFLECTION_PATH_DEPTH
        || locator.split('/').any(|p| matches!(p, "" | "." | ".."))
        || locator.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err("unsupported reflection metadata path".into());
    }
    Ok(())
}

fn validate_text_field(label: &str, value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || value.len() > MAX_REFLECTION_FIELD_BYTES
        || value.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(format!("invalid or empty reflection {label}"));
    }
    Ok(())
}

fn sanitize_non_empty(label: &str, value: &str) -> Result<String, String> {
    if value.len() > MAX_REFLECTION_FIELD_BYTES || value.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!("invalid control characters or length in {label}"));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("reflection {label} must be non-empty"));
    }
    Ok(trimmed.to_owned())
}

fn validate_reflection_field(field: &ReflectionField) -> Result<(), String> {
    validate_text_field("class_name", &field.class_name)?;
    validate_text_field("field_name", &field.field_name)?;
    validate_text_field("type_tag", &field.type_tag)?;
    if field.offset > MAX_FIELD_OFFSET {
        return Err(format!(
            "reflection field '{}.{}' offset 0x{:X} exceeds MAX_FIELD_OFFSET (0x{:X})",
            field.class_name, field.field_name, field.offset, MAX_FIELD_OFFSET
        ));
    }
    if !(1..=MAX_REFLECTION_FIELD_SIZE).contains(&field.size) {
        return Err(format!(
            "reflection field '{}.{}' size {} is outside 1..={MAX_REFLECTION_FIELD_SIZE}",
            field.class_name, field.field_name, field.size
        ));
    }
    if field.offset.checked_add(field.size).is_none() {
        return Err(format!(
            "reflection field '{}.{}' offset+size overflows u32",
            field.class_name, field.field_name
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Reconciliation against Phase 3 Object Graph
// ---------------------------------------------------------------------------

/// Epistemic reconciliation status for one field comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationStatus {
    /// Reflection offset and size match a non-conflicting P-Code candidate field.
    /// Remains static unverified evidence (`verified: false`).
    Matched,
    /// Declared in reflection metadata, not yet observed in analyzed P-Code functions.
    Unexercised,
    /// Reflection declaration overlaps a P-Code candidate with incompatible width/overlap
    /// or a conflicting P-Code site (fails closed).
    Conflict,
    /// Observed in P-Code candidate struct layouts, absent from reflection metadata.
    DiscoveredOnly,
}

/// One reconciled field entry with explicit provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationEntry {
    /// Canonical matched class name (or reflection class name if unmatched in object graph).
    pub class_name: String,
    /// Original reflection `class_name`, when a reflection entry contributed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection_class_name: Option<String>,
    /// Declared reflection field name, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    /// Field byte offset.
    pub offset: i64,
    /// Declared reflection size in bytes, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reflection_size: Option<u32>,
    /// Observed P-Code access widths at or overlapping this offset.
    #[serde(default)]
    pub pcode_widths: BTreeSet<u32>,
    /// Declared reflection type tag, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_tag: Option<String>,
    /// Observed P-Code scalar value kinds.
    #[serde(default)]
    pub pcode_value_kinds: BTreeSet<ValueKind>,
    /// Four-way reconciliation bucket.
    pub status: ReconciliationStatus,
    /// Explicit provenance marker (never `"mutation_verified"`).
    pub provenance: String,
    /// Always `false`; static reflection + P-Code correlation never certifies runtime behavior.
    pub verified: bool,
    /// Human-readable reconciliation explanation.
    pub detail: String,
}

/// Aggregate counts across [`ReconciliationStatus`] buckets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationCounts {
    /// Fields in [`ReconciliationStatus::Matched`].
    pub matched: usize,
    /// Fields in [`ReconciliationStatus::Unexercised`].
    pub unexercised: usize,
    /// Fields in [`ReconciliationStatus::Conflict`].
    pub conflict: usize,
    /// Fields in [`ReconciliationStatus::DiscoveredOnly`].
    pub discovered_only: usize,
    /// Total distinct class names across reflection and object-graph inputs.
    pub total_classes: usize,
}

/// Complete reconciliation report comparing a [`ReflectionSchema`] and [`ObjectGraphReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationReport {
    /// Schema identifier (`"sledgehammer.reflection-reconcile/1"`).
    pub schema: String,
    /// Executable build digest from the object-graph report.
    pub build: String,
    /// Explicit epistemic classification (`"static_reconciliation_unverified"`).
    pub evidence_class: String,
    /// Always `false`.
    pub verified: bool,
    /// Always `false`; reflection + P-Code agreement never promotes to `MutationVerified`.
    pub promotes_to_mutation_verified: bool,
    /// Reflection file provenance.
    pub reflection_source: ReflectionSource,
    /// Sorted per-field reconciliation rows.
    pub entries: Vec<ReconciliationEntry>,
    /// Summary counts per bucket.
    pub counts: ReconciliationCounts,
    /// Explicit cross-check limitations (for example build mismatches or ambiguous names).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub limitations: Vec<String>,
}

/// Cross-checks a [`ReflectionSchema`] against P3.1 [`CandidateStructLayout`]s in `graph`.
///
/// Matches class names cleanly across demangled readable names, decorated MSVC RTTI names,
/// and unique simple tail names. Agreement produces [`ReconciliationStatus::Matched`] with
/// explicit static-unverified provenance (`verified: false`, `promotes_to_mutation_verified: false`),
/// and any width/overlap disagreement fails closed as [`ReconciliationStatus::Conflict`].
#[must_use]
pub fn reconcile_with_object_graph(
    schema: &ReflectionSchema,
    graph: &ObjectGraphReport,
) -> ReconciliationReport {
    let mut limitations = Vec::new();
    if schema.build != graph.build {
        limitations.push(format!(
            "reflection build '{}' differs from object-graph build '{}'",
            schema.build, graph.build
        ));
    }

    let layout_by_name: BTreeMap<&str, &CandidateStructLayout> = graph
        .structs
        .iter()
        .map(|s| (s.class_name.as_str(), s))
        .collect();

    // Group reflection fields by canonical graph class name (or raw class name if unmatched).
    let mut refl_by_class = BTreeMap::<String, Vec<&ReflectionField>>::new();
    let mut ambiguous_notes = BTreeSet::<String>::new();
    for field in &schema.fields {
        let resolved = resolve_graph_class_name(&field.class_name, graph, &mut ambiguous_notes);
        refl_by_class.entry(resolved).or_default().push(field);
    }
    limitations.extend(ambiguous_notes);

    let mut all_classes = BTreeSet::<String>::new();
    all_classes.extend(refl_by_class.keys().cloned());
    all_classes.extend(layout_by_name.keys().map(|s| (*s).to_owned()));

    let mut entries = Vec::new();
    let mut counts = ReconciliationCounts {
        total_classes: all_classes.len(),
        ..ReconciliationCounts::default()
    };

    for class_name in all_classes {
        let refl_fields = refl_by_class
            .get(&class_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let pcode_fields = layout_by_name
            .get(class_name.as_str())
            .map(|l| l.fields.as_slice())
            .unwrap_or(&[]);

        let mut matched_or_overlapped_pcode = vec![false; pcode_fields.len()];

        for r in refl_fields {
            let r_start = i64::from(r.offset);
            let r_end = r_start.saturating_add(i64::from(r.size));

            let overlapping_indices: Vec<usize> = pcode_fields
                .iter()
                .enumerate()
                .filter_map(|(idx, p)| field_overlaps_range(p, r_start, r_end).then_some(idx))
                .collect();

            if overlapping_indices.is_empty() {
                counts.unexercised += 1;
                entries.push(ReconciliationEntry {
                    class_name: class_name.clone(),
                    reflection_class_name: Some(r.class_name.clone()),
                    field_name: Some(r.field_name.clone()),
                    offset: r_start,
                    reflection_size: Some(r.size),
                    pcode_widths: BTreeSet::new(),
                    type_tag: Some(r.type_tag.clone()),
                    pcode_value_kinds: BTreeSet::new(),
                    status: ReconciliationStatus::Unexercised,
                    provenance: format!(
                        "reflection_only:{}:{}",
                        schema.source.reader, schema.source.locator
                    ),
                    verified: false,
                    detail: format!(
                        "declared in reflection ({} +0x{:X}, {}B) but not observed in analyzed P-Code functions",
                        r.field_name, r.offset, r.size
                    ),
                });
                continue;
            }

            let mut union_widths = BTreeSet::new();
            let mut union_kinds = BTreeSet::new();
            for &idx in &overlapping_indices {
                matched_or_overlapped_pcode[idx] = true;
                union_widths.extend(pcode_fields[idx].widths.iter().copied());
                union_kinds.extend(pcode_fields[idx].value_kinds.iter().copied());
            }

            let single_clean_match = overlapping_indices.len() == 1 && {
                let p = &pcode_fields[overlapping_indices[0]];
                !p.conflicting
                    && p.offset == r_start
                    && p.widths.len() == 1
                    && p.widths.contains(&r.size)
            };

            if single_clean_match {
                counts.matched += 1;
                entries.push(ReconciliationEntry {
                    class_name: class_name.clone(),
                    reflection_class_name: Some(r.class_name.clone()),
                    field_name: Some(r.field_name.clone()),
                    offset: r_start,
                    reflection_size: Some(r.size),
                    pcode_widths: union_widths,
                    type_tag: Some(r.type_tag.clone()),
                    pcode_value_kinds: union_kinds,
                    status: ReconciliationStatus::Matched,
                    provenance: format!(
                        "reflection+pcode_static_unverified:{}:{}",
                        schema.source.reader, schema.source.locator
                    ),
                    verified: false,
                    detail: format!(
                        "reflection '{}.{}' (+0x{:X}, {}B) matches static P-Code candidate (unverified; requires live/review check)",
                        class_name, r.field_name, r.offset, r.size
                    ),
                });
            } else {
                counts.conflict += 1;
                let detail = if overlapping_indices.len() > 1 {
                    format!(
                        "reflection '{}.{}' (+0x{:X}, {}B) overlaps {} distinct P-Code candidate fields",
                        class_name,
                        r.field_name,
                        r.offset,
                        r.size,
                        overlapping_indices.len()
                    )
                } else {
                    let p = &pcode_fields[overlapping_indices[0]];
                    if p.conflicting {
                        format!(
                            "reflection '{}.{}' (+0x{:X}, {}B) hits internally conflicting P-Code candidate ({})",
                            class_name,
                            r.field_name,
                            r.offset,
                            r.size,
                            p.conflict_reasons.join("; ")
                        )
                    } else if p.offset != r_start {
                        format!(
                            "reflection '{}.{}' (+0x{:X}, {}B) partially overlaps P-Code field at +0x{:X}",
                            class_name, r.field_name, r.offset, r.size, p.offset
                        )
                    } else {
                        format!(
                            "reflection '{}.{}' width {}B disagrees with P-Code widths {:?}",
                            class_name, r.field_name, r.size, p.widths
                        )
                    }
                };
                entries.push(ReconciliationEntry {
                    class_name: class_name.clone(),
                    reflection_class_name: Some(r.class_name.clone()),
                    field_name: Some(r.field_name.clone()),
                    offset: r_start,
                    reflection_size: Some(r.size),
                    pcode_widths: union_widths,
                    type_tag: Some(r.type_tag.clone()),
                    pcode_value_kinds: union_kinds,
                    status: ReconciliationStatus::Conflict,
                    provenance: format!(
                        "pcode_vs_reflection_conflict:{}:{}",
                        schema.source.reader, schema.source.locator
                    ),
                    verified: false,
                    detail,
                });
            }
        }

        for (idx, p) in pcode_fields.iter().enumerate() {
            if matched_or_overlapped_pcode[idx] {
                continue;
            }
            counts.discovered_only += 1;
            entries.push(ReconciliationEntry {
                class_name: class_name.clone(),
                reflection_class_name: None,
                field_name: None,
                offset: p.offset,
                reflection_size: None,
                pcode_widths: p.widths.clone(),
                type_tag: None,
                pcode_value_kinds: p.value_kinds.clone(),
                status: ReconciliationStatus::DiscoveredOnly,
                provenance: "pcode_static_only".to_owned(),
                verified: false,
                detail: format!(
                    "P-Code access at '{}+0x{:X}' (widths {:?}) has no matching reflection declaration",
                    class_name, p.offset, p.widths
                ),
            });
        }
    }

    entries.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then(a.offset.cmp(&b.offset))
            .then(a.status.cmp(&b.status))
            .then(a.field_name.cmp(&b.field_name))
    });

    ReconciliationReport {
        schema: RECONCILIATION_SCHEMA.to_owned(),
        build: graph.build.clone(),
        evidence_class: RECONCILE_EVIDENCE_CLASS.to_owned(),
        verified: false,
        promotes_to_mutation_verified: false,
        reflection_source: schema.source.clone(),
        entries,
        counts,
        limitations,
    }
}

fn resolve_graph_class_name(
    raw: &str,
    graph: &ObjectGraphReport,
    ambiguous_notes: &mut BTreeSet<String>,
) -> String {
    let trimmed = raw.trim();
    if let Some(exact) = graph
        .structs
        .iter()
        .find(|s| s.class_name == trimmed || s.decorated.as_deref() == Some(trimmed))
    {
        return exact.class_name.clone();
    }
    if let Some(from_hier) = graph.hierarchy.resolve_name(trimmed) {
        return from_hier.to_owned();
    }
    let undec = undecorate_type_name(trimmed);
    if let Some(exact_undec) = graph.structs.iter().find(|s| s.class_name == undec) {
        return exact_undec.class_name.clone();
    }

    // Simple unqualified name match across struct layouts (only if unique).
    let simple_matches: Vec<&str> = graph
        .structs
        .iter()
        .filter(|s| s.class_name.rsplit("::").next() == Some(trimmed))
        .map(|s| s.class_name.as_str())
        .collect();
    if simple_matches.len() == 1 {
        return simple_matches[0].to_owned();
    }
    if simple_matches.len() > 1 {
        ambiguous_notes.insert(format!(
            "ambiguous unqualified reflection class '{trimmed}' matches {:?}",
            simple_matches
        ));
    }
    if undec != trimmed {
        undec
    } else {
        trimmed.to_owned()
    }
}

fn field_overlaps_range(field: &CandidateField, range_start: i64, range_end: i64) -> bool {
    if field.offset == range_start {
        return true;
    }
    for &w in &field.widths {
        if w == 0 {
            continue;
        }
        let f_end = field.offset.saturating_add(i64::from(w));
        if field.offset < range_end && range_start < f_end {
            return true;
        }
    }
    false
}
