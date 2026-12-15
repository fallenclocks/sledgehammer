//! Read-only access to a published investigation and operator-supplied analysis
//! artifacts. This server has no game image, name book, live connection or
//! user-selectable filesystem tools.
use serde_json::{json, Value};
use sledgehammer_discover::{
    contract::Receiver,
    explorer::investigation,
    inventory,
    next_session::{recommend, Known, Policy, Stage},
    object_graph::{
        AbiDraft, CandidateStructLayout, GlobalCandidate, ObjectGraphReport, PointerEdge,
        OBJECT_GRAPH_SCHEMA,
    },
    patch::{triage_packets, PatchReport, TriagePacket, PATCH_REPORT_SCHEMA},
    struct_diff::{DiffBucket, FieldDiff, FunctionDiff, StructDiffReport, STRUCT_DIFF_SCHEMA},
};
use sledgehammer_scan::is_valid_sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::{Path, PathBuf},
};

const MAX_ARTIFACT_BYTES: usize = 16 << 20;
const DEFAULT_PAGE_LIMIT: usize = 10;
const MAX_PAGE_LIMIT: usize = 20;
const MAX_BOUND_LIST: usize = 16;
const MAX_BOUND_DEREF: usize = 8;
const MAX_BOUND_STR_CHARS: usize = 256;
const MAX_GRAPH_STRUCT_FIELDS: usize = 128;
const MAX_GRAPH_FIELD_SITES: usize = 16;
const MAX_GRAPH_STRUCT_METHODS: usize = 64;
const MAX_GRAPH_CALL_SITES: usize = 16;
const MAX_GRAPH_ABI_LIST: usize = 32;

const USAGE: &str = "expected --project <dir> [--recordings <dir> (--differential|--comparison) <plan.json>] [--patch-report <report.json>] [--struct-diff <diff.json>] [--object-graph <graph.json>]";

/// Only the operator can supply a comparison plan, recording root, and read-only reports.
pub struct Research {
    project: PathBuf,
    build: String,
    identity: Value,
    comparison: Option<(PathBuf, Vec<u8>)>,
    discovery: bool,
    patch_report: Option<PatchReport>,
    struct_diff: Option<StructDiffReport>,
    object_graph: Option<ObjectGraphReport>,
}

fn identity(v: &Value) -> Value {
    json!({"build":v["build"],"revision":v["revision"],"import_sha256":v["import_sha256"],"report_sha256":v["report_sha256"]})
}

pub(crate) fn read_bounded(path: &Path, label: &str) -> Result<Vec<u8>, String> {
    let absolute = std::path::absolute(path).map_err(|e| format!("{label}: {e}"))?;
    let root = absolute
        .ancestors()
        .last()
        .ok_or_else(|| format!("{label}: invalid input path"))?;
    let relative = absolute
        .strip_prefix(root)
        .map_err(|e| format!("{label}: {e}"))?;
    let file = inventory::open_file(root, relative).map_err(|e| format!("{label}: {e}"))?;
    let mut bytes = Vec::new();
    file.take((MAX_ARTIFACT_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{label}: {e}"))?;
    if bytes.len() > MAX_ARTIFACT_BYTES {
        return Err(format!("{label} exceeds 16 MiB"));
    }
    Ok(bytes)
}

fn check_allowed_args<'a>(
    args: &'a Value,
    allowed: &[&str],
) -> Result<Option<&'a serde_json::Map<String, Value>>, String> {
    if args.is_null() {
        return Ok(None);
    }
    let obj = args.as_object().ok_or("arguments must be a JSON object")?;
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument '{key}'"));
        }
    }
    Ok(Some(obj))
}

fn optional_string_arg<'a>(
    obj: Option<&'a serde_json::Map<String, Value>>,
    key: &str,
) -> Result<Option<&'a str>, String> {
    match obj.and_then(|m| m.get(key)) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(Some)
            .ok_or_else(|| format!("{key} must be a string")),
    }
}

fn parse_limit(obj: Option<&serde_json::Map<String, Value>>) -> Result<usize, String> {
    match obj.and_then(|m| m.get("limit")) {
        None => Ok(DEFAULT_PAGE_LIMIT),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or("limit must be an integer between 1 and 20")?;
            usize::try_from(n)
                .ok()
                .filter(|&n| (1..=MAX_PAGE_LIMIT).contains(&n))
                .ok_or_else(|| format!("limit must be between 1 and {MAX_PAGE_LIMIT}"))
        }
    }
}

fn parse_cursor(obj: Option<&serde_json::Map<String, Value>>) -> Result<usize, String> {
    let Some(raw) = optional_string_arg(obj, "cursor")? else {
        return Ok(0);
    };
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err("invalid cursor".into());
    }
    raw.parse::<usize>().map_err(|_| "invalid cursor".into())
}

fn paginate_bounds(
    total: usize,
    offset: usize,
    limit: usize,
) -> Result<(usize, Option<String>), String> {
    if offset > 0 && offset >= total {
        return Err("cursor out of range".into());
    }
    let end = total.min(offset.saturating_add(limit));
    let next_cursor = (end < total).then(|| end.to_string());
    Ok((end, next_cursor))
}

fn matches_class(haystack: &str, needle: &str) -> bool {
    let needle = needle.trim();
    if needle.is_empty() {
        return true;
    }
    haystack == needle
        || haystack
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
}

fn bound_string(s: &mut String, max_chars: usize) -> bool {
    if let Some((byte_idx, _)) = s.char_indices().nth(max_chars) {
        s.truncate(byte_idx);
        true
    } else {
        false
    }
}

fn bound_opt_string(opt: &mut Option<String>, max_chars: usize) -> bool {
    opt.as_mut().is_some_and(|s| bound_string(s, max_chars))
}

fn bound_vec_len<T>(vec: &mut Vec<T>, max_items: usize) -> bool {
    if vec.len() > max_items {
        vec.truncate(max_items);
        true
    } else {
        false
    }
}

fn bound_string_vec(list: &mut Vec<String>, max_items: usize, max_chars: usize) -> bool {
    let mut truncated = bound_vec_len(list, max_items);
    for s in list {
        truncated |= bound_string(s, max_chars);
    }
    truncated
}

fn bound_string_btree(set: &mut BTreeSet<String>, max_items: usize, max_chars: usize) -> bool {
    let mut truncated = set.len() > max_items;
    let mut bounded = BTreeSet::new();
    for item in set.iter().take(max_items) {
        let mut s = item.clone();
        truncated |= bound_string(&mut s, max_chars);
        bounded.insert(s);
    }
    *set = bounded;
    truncated
}

fn bound_copy_btree<T: Ord + Copy>(set: &mut BTreeSet<T>, max_items: usize) -> bool {
    if set.len() > max_items {
        *set = set.iter().copied().take(max_items).collect();
        true
    } else {
        false
    }
}

fn bound_triage_packet(packet: &TriagePacket) -> (TriagePacket, bool) {
    let mut out = packet.clone();
    let mut truncated = bound_string(&mut out.id, MAX_BOUND_STR_CHARS);
    truncated |= bound_string_vec(&mut out.checks, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    truncated |= bound_string_vec(&mut out.attempts, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    truncated |= bound_string_vec(&mut out.notes, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    truncated |= bound_vec_len(&mut out.candidates, MAX_BOUND_LIST);
    for cand in &mut out.candidates {
        truncated |= bound_string_vec(
            &mut cand.signature_kinds,
            MAX_BOUND_LIST,
            MAX_BOUND_STR_CHARS,
        );
        truncated |= bound_string_vec(&mut cand.evidence, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
        truncated |= bound_string_vec(&mut cand.notes, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    }
    (out, truncated)
}

fn bound_function_diff(f: &FunctionDiff) -> (FunctionDiff, bool) {
    let mut out = f.clone();
    let mut truncated = bound_vec_len(&mut out.competing_candidates, MAX_BOUND_LIST);
    truncated |= bound_string_vec(&mut out.evidence, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    truncated |= bound_string(&mut out.reason, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.baseline_status, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.current_status, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.prior_review_note, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.current_review_id, MAX_BOUND_STR_CHARS);
    (out, truncated)
}

fn bound_field_diff(f: &FieldDiff) -> (FieldDiff, bool) {
    let mut out = f.clone();
    let mut truncated = bound_vec_len(&mut out.deref_path, MAX_BOUND_DEREF);
    truncated |= bound_string(&mut out.owner_kind, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.owner_type, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.prior_review_note, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.current_review_id, MAX_BOUND_STR_CHARS);
    truncated |= bound_string(&mut out.reason, MAX_BOUND_STR_CHARS);
    (out, truncated)
}

fn bound_struct_layout(layout: &CandidateStructLayout) -> (CandidateStructLayout, bool) {
    let mut out = layout.clone();
    let mut truncated = bound_string(&mut out.class_name, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.decorated, MAX_BOUND_STR_CHARS);
    truncated |= bound_string_vec(&mut out.bases, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    truncated |= bound_vec_len(&mut out.virtual_methods, MAX_GRAPH_STRUCT_METHODS);
    truncated |= bound_vec_len(&mut out.propagated_methods, MAX_GRAPH_STRUCT_METHODS);
    truncated |= bound_vec_len(&mut out.fields, MAX_GRAPH_STRUCT_FIELDS);
    for field in &mut out.fields {
        truncated |= bound_copy_btree(&mut field.widths, MAX_BOUND_DEREF);
        truncated |= bound_vec_len(&mut field.sites, MAX_GRAPH_FIELD_SITES);
        truncated |= bound_copy_btree(&mut field.methods, MAX_GRAPH_STRUCT_METHODS);
        truncated |= bound_opt_string(&mut field.inherited_from, MAX_BOUND_STR_CHARS);
        truncated |= bound_string_vec(
            &mut field.conflict_reasons,
            MAX_GRAPH_FIELD_SITES,
            MAX_BOUND_STR_CHARS,
        );
    }
    (out, truncated)
}

fn bound_global(g: &GlobalCandidate) -> (GlobalCandidate, bool) {
    let mut out = g.clone();
    let mut truncated = bound_vec_len(&mut out.deref_path, MAX_BOUND_DEREF);
    truncated |= bound_string_btree(
        &mut out.candidate_types,
        MAX_BOUND_LIST,
        MAX_BOUND_STR_CHARS,
    );
    truncated |= bound_opt_string(&mut out.resolved_type, MAX_BOUND_STR_CHARS);
    truncated |= bound_vec_len(&mut out.call_sites, MAX_GRAPH_CALL_SITES);
    for cs in &mut out.call_sites {
        truncated |= bound_string(&mut cs.target_type, MAX_BOUND_STR_CHARS);
    }
    (out, truncated)
}

fn bound_pointer_edge(e: &PointerEdge) -> (PointerEdge, bool) {
    let mut out = e.clone();
    let mut truncated = bound_string(&mut out.owner_type, MAX_BOUND_STR_CHARS);
    truncated |= bound_vec_len(&mut out.deref_path, MAX_BOUND_DEREF);
    truncated |= bound_string_btree(&mut out.target_types, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
    truncated |= bound_opt_string(&mut out.resolved_target, MAX_BOUND_STR_CHARS);
    truncated |= bound_vec_len(&mut out.call_sites, MAX_GRAPH_CALL_SITES);
    for cs in &mut out.call_sites {
        truncated |= bound_string(&mut cs.target_type, MAX_BOUND_STR_CHARS);
    }
    (out, truncated)
}

fn bound_abi_draft(a: &AbiDraft) -> (AbiDraft, bool) {
    let mut out = a.clone();
    let mut truncated = bound_string(&mut out.calling_convention, MAX_BOUND_STR_CHARS);
    truncated |= bound_vec_len(&mut out.params, MAX_BOUND_LIST);
    for p in &mut out.params {
        truncated |= bound_string(&mut p.storage, MAX_BOUND_STR_CHARS);
        truncated |= bound_string(&mut p.kind, MAX_BOUND_STR_CHARS);
        truncated |= bound_opt_string(&mut p.resolved_type, MAX_BOUND_STR_CHARS);
    }
    truncated |= bound_string(&mut out.return_storage, MAX_BOUND_STR_CHARS);
    truncated |= bound_string(&mut out.return_kind, MAX_BOUND_STR_CHARS);
    truncated |= bound_string_vec(
        &mut out.audit_issues,
        MAX_GRAPH_ABI_LIST,
        MAX_BOUND_STR_CHARS,
    );
    truncated |= bound_string_vec(
        &mut out.contract_hints,
        MAX_GRAPH_ABI_LIST,
        MAX_BOUND_STR_CHARS,
    );
    if let Some(params) = &mut out.contract_draft.parameters {
        truncated |= bound_vec_len(params, MAX_BOUND_LIST);
    }
    if let Some(Receiver::Instance(name)) = &mut out.contract_draft.receiver {
        truncated |= bound_string(name, MAX_BOUND_STR_CHARS);
    }
    (out, truncated)
}

fn validate_patch_report(report: &PatchReport, project_build: &str) -> Result<(), String> {
    if report.schema != PATCH_REPORT_SCHEMA {
        return Err(format!(
            "invalid patch report schema '{}', expected '{PATCH_REPORT_SCHEMA}'",
            report.schema
        ));
    }
    if report.new_build.exe_sha256 != project_build {
        return Err(format!(
            "patch report build '{}' does not match project build '{project_build}'",
            report.new_build.exe_sha256
        ));
    }
    if report
        .baseline
        .as_ref()
        .is_some_and(|b| !is_valid_sha256(&b.exe_sha256))
    {
        return Err("patch report baseline exe_sha256 is not a valid lowercase SHA-256".into());
    }
    let actual_attention = report
        .ids
        .iter()
        .filter(|e| e.status.needs_attention())
        .count();
    if report.needs_attention != actual_attention {
        return Err(format!(
            "patch report needs_attention ({}) does not match entries requiring attention ({actual_attention})",
            report.needs_attention
        ));
    }
    Ok(())
}

fn validate_struct_diff(diff: &StructDiffReport, project_build: &str) -> Result<(), String> {
    if diff.schema != STRUCT_DIFF_SCHEMA {
        return Err(format!(
            "invalid struct diff schema '{}', expected '{STRUCT_DIFF_SCHEMA}'",
            diff.schema
        ));
    }
    if diff.current_build != project_build {
        return Err(format!(
            "struct diff current_build '{}' does not match project build '{project_build}'",
            diff.current_build
        ));
    }
    if !is_valid_sha256(&diff.baseline_build) {
        return Err("struct diff baseline_build is not a valid lowercase SHA-256".into());
    }
    if diff.provenance.current.build != project_build {
        return Err(format!(
            "struct diff provenance.current.build '{}' does not match project build '{project_build}'",
            diff.provenance.current.build
        ));
    }
    if diff.provenance.baseline.build != diff.baseline_build {
        return Err(format!(
            "struct diff provenance.baseline.build '{}' does not match baseline_build '{}'",
            diff.provenance.baseline.build, diff.baseline_build
        ));
    }
    for func in &diff.functions {
        if func.verified != (func.bucket == DiffBucket::IndependentlyReviewed)
            || func.approval_carried_forward
        {
            return Err("struct diff function violates epistemic verification invariants".into());
        }
    }
    for field in &diff.fields {
        if field.verified != (field.bucket == DiffBucket::IndependentlyReviewed)
            || field.approval_carried_forward
        {
            return Err("struct diff field violates epistemic verification invariants".into());
        }
    }
    Ok(())
}

fn validate_object_graph(graph: &ObjectGraphReport, project_build: &str) -> Result<(), String> {
    if graph.schema != OBJECT_GRAPH_SCHEMA {
        return Err(format!(
            "invalid object graph schema '{}', expected '{OBJECT_GRAPH_SCHEMA}'",
            graph.schema
        ));
    }
    if graph.build != project_build {
        return Err(format!(
            "object graph build '{}' does not match project build '{project_build}'",
            graph.build
        ));
    }
    if graph.verified {
        return Err("object graph verified flag must be false".into());
    }
    if graph.evidence_class != "static_hypothesis_unverified" {
        return Err(format!(
            "invalid object graph evidence_class '{}'",
            graph.evidence_class
        ));
    }
    for draft in &graph.abi_drafts {
        if !draft.draft_only || draft.verified {
            return Err(
                "object graph ABI draft must have draft_only=true and verified=false".into(),
            );
        }
    }
    if let Some(rec) = &graph.reconciliation {
        if rec.build != project_build || rec.verified || rec.promotes_to_mutation_verified {
            return Err("object graph reconciliation violates build/epistemic invariants".into());
        }
    }
    Ok(())
}

impl Research {
    /// Start from the current report and optional operator-supplied read-only artifacts.
    /// No EXE or live inputs are accepted.
    ///
    /// # Errors
    /// Returns an error for stale inputs, missing options, incompatible modes,
    /// malformed/oversized/wrong-schema reports, epistemic invariant violations,
    /// or build-digest mismatches.
    pub fn open(args: &[String]) -> Result<Self, String> {
        let mut opts = BTreeMap::new();
        for pair in args.chunks(2) {
            if pair.len() != 2
                || !matches!(
                    pair[0].as_str(),
                    "--project"
                        | "--comparison"
                        | "--recordings"
                        | "--differential"
                        | "--patch-report"
                        | "--struct-diff"
                        | "--object-graph"
                )
                || pair[1].starts_with("--")
                || pair[1].is_empty()
                || opts
                    .insert(pair[0].as_str(), PathBuf::from(&pair[1]))
                    .is_some()
            {
                return Err(USAGE.into());
            }
        }
        let project = opts.remove("--project").ok_or("missing --project")?;
        let discovery = opts.contains_key("--differential");
        if let Some(plan) = opts.remove("--differential") {
            if opts.insert("--comparison", plan).is_some() {
                return Err(
                    "select either discovery or held-out comparison per research session".into(),
                );
            }
        }
        let comparison = match (opts.remove("--recordings"), opts.remove("--comparison")) {
            (None, None) => None,
            (Some(folder), Some(plan)) => Some((folder, read_bounded(&plan, "research plan")?)),
            _ => return Err("supply --recordings with --comparison or --differential".into()),
        };

        let initial = investigation::query(&project, None, None, 1)?;
        let project_build = initial["build"]
            .as_str()
            .filter(|s| is_valid_sha256(s))
            .ok_or("project investigation missing valid build digest")?
            .to_owned();
        let identity = identity(&initial);

        let patch_report = opts
            .remove("--patch-report")
            .map(|path| -> Result<PatchReport, String> {
                let bytes = read_bounded(&path, "patch report")?;
                let report: PatchReport = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid patch report JSON: {e}"))?;
                validate_patch_report(&report, &project_build)?;
                Ok(report)
            })
            .transpose()?;

        let struct_diff = opts
            .remove("--struct-diff")
            .map(|path| -> Result<StructDiffReport, String> {
                let bytes = read_bounded(&path, "struct diff")?;
                let diff: StructDiffReport = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid struct diff JSON: {e}"))?;
                validate_struct_diff(&diff, &project_build)?;
                Ok(diff)
            })
            .transpose()?;

        let object_graph = opts
            .remove("--object-graph")
            .map(|path| -> Result<ObjectGraphReport, String> {
                let bytes = read_bounded(&path, "object graph")?;
                let graph: ObjectGraphReport = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("invalid object graph JSON: {e}"))?;
                validate_object_graph(&graph, &project_build)?;
                Ok(graph)
            })
            .transpose()?;

        Ok(Self {
            project,
            build: project_build,
            identity,
            comparison,
            discovery,
            patch_report,
            struct_diff,
            object_graph,
        })
    }

    /// Scope includes the precise report entry used to bind the session.
    pub fn activity_scope(&self) -> Option<sledgehammer_discover::activity::Scope> {
        sledgehammer_discover::activity::Scope::new(
            &self.project,
            &self.build,
            self.identity["revision"].as_str()?,
            self.identity["report_sha256"].as_str(),
        )
    }

    /// Only tools advertised by this operator configuration are eligible.
    pub fn advertises(&self, name: &str) -> bool {
        self.tools().iter().any(|tool| tool["name"] == name)
    }

    fn tools(&self) -> Vec<Value> {
        let mut tools = super::evidence::tools()
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["name"] == "investigate")
            .cloned()
            .collect::<Vec<_>>();
        tools.push(json!({"name":"plan_test","description":"Suggest a matched comparison between two proposed explanations. No recording or approval.",
            "inputSchema":{"type":"object","additionalProperties":false,"required":["function","hypothesis","alternative"],
            "properties":{"function":{"type":"string"},"hypothesis":{"type":"string","maxLength":200},
            "alternative":{"type":"string","maxLength":200}}}}));
        if self.discovery {
            tools.push(json!({"name":"diff_traces","description":"Rank leaf locations on the operator-selected training plan only. No function identity or approval.",
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false}}))
        } else if self.comparison.is_some() {
            tools.push(json!({"name":"compare_recordings","description":"Score the fixed operator-supplied comparison against the matching recording import. Association only.",
                "inputSchema":{"type":"object","properties":{},"additionalProperties":false}}))
        }
        if self.patch_report.is_some() {
            tools.push(json!({
                "name": "triage_conflicts",
                "description": "Read-only paged triage packets for patch-day anchors needing review. Proposal only; cannot apply repairs or authorize IDs.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "id": { "type": "string", "description": "Optional exact anchor ID filter" },
                        "cursor": { "type": "string", "description": "Opaque integer offset cursor from previous page" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_LIMIT }
                    }
                }
            }));
        }
        if self.struct_diff.is_some() {
            tools.push(json!({
                "name": "inspect_struct_diff",
                "description": "Read-only paged inspection of two-build structural diff records across epistemic buckets. Static agreement is not verification.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "kind": { "type": "string", "enum": ["function", "field"], "description": "Record kind (default: field)" },
                        "bucket": {
                            "type": "string",
                            "enum": [
                                "independently_reviewed",
                                "corroborated_static_unverified",
                                "changed",
                                "ambiguous_conflicting",
                                "unknown_unavailable"
                            ]
                        },
                        "cursor": { "type": "string", "description": "Opaque integer offset cursor from previous page" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_LIMIT }
                    }
                }
            }));
        }
        if self.object_graph.is_some() {
            tools.push(json!({
                "name": "inspect_object_graph",
                "description": "Read-only paged inspection of unverified static object-graph hypotheses (structs, globals, pointer edges, ABI drafts). Draft-only; never verified.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "section": {
                            "type": "string",
                            "enum": ["structs", "globals", "pointer_edges", "abi_drafts"],
                            "description": "Section to inspect (default: structs)"
                        },
                        "class": { "type": "string", "description": "Optional substring/exact class filter for structs or pointer_edges" },
                        "cursor": { "type": "string", "description": "Opaque integer offset cursor from previous page" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": MAX_PAGE_LIMIT }
                    }
                }
            }));
        }
        tools
    }

    fn query(
        &self,
        subject: Option<&str>,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<Value, String> {
        let packet = investigation::query(&self.project, subject, cursor, limit)?;
        if identity(&packet) != self.identity {
            return Err("project inputs changed, restart research".into());
        }
        Ok(packet)
    }

    fn triage_conflicts(&self, args: &Value) -> Result<Value, String> {
        let report = self
            .patch_report
            .as_ref()
            .ok_or("tool or arguments unavailable in read-only research mode")?;
        let obj = check_allowed_args(args, &["id", "cursor", "limit"])?;
        let id_filter = optional_string_arg(obj, "id")?;
        let limit = parse_limit(obj)?;
        let offset = parse_cursor(obj)?;
        self.query(None, None, 1)?;

        let packets = triage_packets(report);
        let list_truncated = report.needs_attention > packets.len();
        let filtered: Vec<_> = packets
            .into_iter()
            .filter(|p| id_filter.is_none_or(|want| p.id == want))
            .collect();
        let total_matching = filtered.len();
        let (end, next_cursor) = paginate_bounds(total_matching, offset, limit)?;
        let mut items_truncated = false;
        let mut items = Vec::with_capacity(end - offset);
        for packet in &filtered[offset..end] {
            let (bounded, did_trunc) = bound_triage_packet(packet);
            items_truncated |= did_trunc;
            items.push(bounded);
        }

        Ok(json!({
            "schema": "sledgehammer.mcp-triage/1",
            "build": self.build,
            "total_needs_attention": report.needs_attention,
            "total_matching": total_matching,
            "returned": items.len(),
            "next_cursor": next_cursor,
            "items": items,
            "truncated": list_truncated || items_truncated,
            "policy": "read_only_proposal_only",
            "notice": "Triage packets guide deterministic audit and human review; MCP cannot apply repairs or authorize IDs."
        }))
    }

    fn inspect_struct_diff(&self, args: &Value) -> Result<Value, String> {
        let diff = self
            .struct_diff
            .as_ref()
            .ok_or("tool or arguments unavailable in read-only research mode")?;
        let obj = check_allowed_args(args, &["kind", "bucket", "cursor", "limit"])?;
        let kind = match optional_string_arg(obj, "kind")? {
            None | Some("field") => "field",
            Some("function") => "function",
            Some(_) => return Err("kind must be 'function' or 'field'".into()),
        };
        let bucket = match optional_string_arg(obj, "bucket")? {
            None => None,
            Some("independently_reviewed") => Some(DiffBucket::IndependentlyReviewed),
            Some("corroborated_static_unverified") => {
                Some(DiffBucket::CorroboratedStaticUnverified)
            }
            Some("changed") => Some(DiffBucket::Changed),
            Some("ambiguous_conflicting") => Some(DiffBucket::AmbiguousConflicting),
            Some("unknown_unavailable") => Some(DiffBucket::UnknownUnavailable),
            Some(_) => return Err("invalid struct diff bucket".into()),
        };
        let limit = parse_limit(obj)?;
        let offset = parse_cursor(obj)?;
        self.query(None, None, 1)?;

        let mut items_truncated = false;
        let (total_matching, next_cursor, items) = if kind == "function" {
            let filtered: Vec<_> = diff
                .functions
                .iter()
                .filter(|f| bucket.is_none_or(|b| f.bucket == b))
                .collect();
            let total = filtered.len();
            let (end, next) = paginate_bounds(total, offset, limit)?;
            let mut bounded = Vec::with_capacity(end - offset);
            for f in &filtered[offset..end] {
                let (item, did_trunc) = bound_function_diff(f);
                items_truncated |= did_trunc;
                bounded.push(item);
            }
            let items = serde_json::to_value(bounded).map_err(|e| e.to_string())?;
            (total, next, items)
        } else {
            let filtered: Vec<_> = diff
                .fields
                .iter()
                .filter(|f| bucket.is_none_or(|b| f.bucket == b))
                .collect();
            let total = filtered.len();
            let (end, next) = paginate_bounds(total, offset, limit)?;
            let mut bounded = Vec::with_capacity(end - offset);
            for f in &filtered[offset..end] {
                let (item, did_trunc) = bound_field_diff(f);
                items_truncated |= did_trunc;
                bounded.push(item);
            }
            let items = serde_json::to_value(bounded).map_err(|e| e.to_string())?;
            (total, next, items)
        };

        let mut limits = diff.limits.clone();
        let limits_truncated = bound_string_vec(&mut limits, MAX_BOUND_LIST, MAX_BOUND_STR_CHARS);
        let truncated = diff.truncated || items_truncated || limits_truncated;

        Ok(json!({
            "schema": "sledgehammer.mcp-struct-diff/1",
            "build": self.build,
            "baseline_build": diff.baseline_build,
            "kind": kind,
            "bucket": bucket,
            "counts": diff.counts,
            "provenance": diff.provenance,
            "returned": items.as_array().map_or(0, Vec::len),
            "total_matching": total_matching,
            "next_cursor": next_cursor,
            "items": items,
            "truncated": truncated,
            "limits": limits,
            "static_agreement_is_not_verification": true,
            "policy": "read_only_proposal_only",
        }))
    }

    fn inspect_object_graph(&self, args: &Value) -> Result<Value, String> {
        let graph = self
            .object_graph
            .as_ref()
            .ok_or("tool or arguments unavailable in read-only research mode")?;
        let obj = check_allowed_args(args, &["section", "class", "cursor", "limit"])?;
        let section = match optional_string_arg(obj, "section")? {
            None | Some("structs") => "structs",
            Some("globals") => "globals",
            Some("pointer_edges") => "pointer_edges",
            Some("abi_drafts") => "abi_drafts",
            Some(_) => {
                return Err(
                    "section must be 'structs', 'globals', 'pointer_edges', or 'abi_drafts'".into(),
                )
            }
        };
        let class_filter = optional_string_arg(obj, "class")?;
        if class_filter.is_some() && !matches!(section, "structs" | "pointer_edges") {
            return Err(
                "class filter is only supported for section 'structs' or 'pointer_edges'".into(),
            );
        }
        let limit = parse_limit(obj)?;
        let offset = parse_cursor(obj)?;
        self.query(None, None, 1)?;

        let mut truncated = false;
        let (total_matching, next_cursor, items) = match section {
            "structs" => {
                let filtered: Vec<_> = graph
                    .structs
                    .iter()
                    .filter(|s| class_filter.is_none_or(|c| matches_class(&s.class_name, c)))
                    .collect();
                let total = filtered.len();
                let (end, next) = paginate_bounds(total, offset, limit)?;
                let mut bounded = Vec::with_capacity(end - offset);
                for s in &filtered[offset..end] {
                    let (item, did_trunc) = bound_struct_layout(s);
                    truncated |= did_trunc;
                    bounded.push(item);
                }
                let items = serde_json::to_value(bounded).map_err(|e| e.to_string())?;
                (total, next, items)
            }
            "globals" => {
                let total = graph.propagation.globals.len();
                let (end, next) = paginate_bounds(total, offset, limit)?;
                let mut bounded = Vec::with_capacity(end - offset);
                for g in &graph.propagation.globals[offset..end] {
                    let (item, did_trunc) = bound_global(g);
                    truncated |= did_trunc;
                    bounded.push(item);
                }
                let items = serde_json::to_value(bounded).map_err(|e| e.to_string())?;
                (total, next, items)
            }
            "pointer_edges" => {
                let filtered: Vec<_> = graph
                    .propagation
                    .pointer_edges
                    .iter()
                    .filter(|e| class_filter.is_none_or(|c| matches_class(&e.owner_type, c)))
                    .collect();
                let total = filtered.len();
                let (end, next) = paginate_bounds(total, offset, limit)?;
                let mut bounded = Vec::with_capacity(end - offset);
                for e in &filtered[offset..end] {
                    let (item, did_trunc) = bound_pointer_edge(e);
                    truncated |= did_trunc;
                    bounded.push(item);
                }
                let items = serde_json::to_value(bounded).map_err(|e| e.to_string())?;
                (total, next, items)
            }
            _ => {
                let total = graph.abi_drafts.len();
                let (end, next) = paginate_bounds(total, offset, limit)?;
                let mut bounded = Vec::with_capacity(end - offset);
                for a in &graph.abi_drafts[offset..end] {
                    let (item, did_trunc) = bound_abi_draft(a);
                    truncated |= did_trunc;
                    bounded.push(item);
                }
                let items = serde_json::to_value(bounded).map_err(|e| e.to_string())?;
                (total, next, items)
            }
        };

        Ok(json!({
            "schema": "sledgehammer.mcp-object-graph/1",
            "build": self.build,
            "section": section,
            "counts": graph.counts,
            "returned": items.as_array().map_or(0, Vec::len),
            "total_matching": total_matching,
            "next_cursor": next_cursor,
            "items": items,
            "truncated": truncated,
            "verified": false,
            "draft_only": true,
            "policy": "read_only_proposal_only",
        }))
    }

    fn call(&self, params: &Value) -> Result<Value, String> {
        let args = &params["arguments"];
        let text = |key| {
            args.get(key)
                .map(|v| v.as_str().ok_or("expected text"))
                .transpose()
        };
        match params["name"].as_str() {
            Some("investigate") => {
                let limit = args
                    .get("limit")
                    .map_or(Ok(5), |v| v.as_u64().ok_or("invalid limit"))?;
                self.query(text("function")?, text("cursor")?, limit as usize)
            }
            Some("plan_test") => {
                let subject = text("function")?.ok_or("expected function")?;
                let packet = self.query(Some(subject), None, 1)?;
                let role = |key| {
                    text(key)?
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && s.chars().count() <= 200)
                        .map(str::to_owned)
                        .ok_or("expected a short explanation")
                };
                let (hypothesis, alternative) = (role("hypothesis")?, role("alternative")?);
                if hypothesis.eq_ignore_ascii_case(&alternative) {
                    return Err("need distinct explanations".into());
                }
                let next = recommend(
                    &Known {
                        supported: false,
                        unindexed_harvest: false,
                        usable_harvest: false,
                        credible_links: 0,
                        stage: Stage::None,
                        world_systems_missing: false,
                        competing_roles: vec![hypothesis, alternative],
                        pass_gains: vec![],
                        blocked: None,
                        covered: vec!["Leaf activity".into()],
                        missing: vec!["An independent outcome".into()],
                    },
                    &Policy::default(),
                );
                Ok(
                    json!({"function":packet["items"][0]["id"],"recommendation":next,
                    "next_check":packet["items"][0]["next_check"],
                    "requirements":"Freeze a rival location and prediction. Use independent leaf sessions and at least five usable positives, matched negatives and confounders per split.",
                    "status":"proposal_only"}),
                )
            }
            Some(name @ ("diff_traces" | "compare_recordings"))
                if self.discovery == (name == "diff_traces")
                    && (args.is_null() || args.as_object().is_some_and(|a| a.is_empty())) =>
            {
                let (folder, plan) = self.comparison.as_ref().ok_or("no operator plan")?;
                self.query(None, None, 1)?;
                let evaluate = if self.discovery {
                    investigation::discover
                } else {
                    investigation::compare
                };
                let result = evaluate(&self.project, folder, plan)?;
                self.query(None, None, 1)?;
                Ok(result)
            }
            Some("triage_conflicts") => self.triage_conflicts(args),
            Some("inspect_struct_diff") => self.inspect_struct_diff(args),
            Some("inspect_object_graph") => self.inspect_object_graph(args),
            _ => Err("tool or arguments unavailable in read-only research mode".into()),
        }
    }

    /// Process one stdio MCP message. The allowlist is enforced on every call.
    pub fn handle(&self, msg: &Value) -> Option<Value> {
        let id = msg.get("id")?;
        let params = &msg["params"];
        let result = match msg["method"].as_str() {
            Some("initialize") => {
                let mut v = super::initialize(params, "research-only", &json!(self.tools()));
                v["instructions"]=json!("Investigate sampled locations and review read-only triage/diff/object-graph packets. Keep a competing explanation and test predictions on independent evidence. These tools cannot assign names, apply repairs, prove behavior or modify the game.");
                v
            }
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools":self.tools()}),
            Some("tools/call") => match self.call(params) {
                Ok(v) => {
                    json!({"content":[{"type":"text","text":v.to_string()}],"structuredContent":v})
                }
                Err(e) => json!({"content":[{"type":"text","text":e}],"isError":true}),
            },
            _ => {
                return Some(
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}}),
                )
            }
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }
}
