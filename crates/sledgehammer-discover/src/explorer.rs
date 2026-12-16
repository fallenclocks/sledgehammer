//! Publish a private, self-contained, offline view of one verified project run.
//! Only the final atomic replacement of report.html makes a snapshot current.

mod activity;
pub use crate::anchor_queue;
mod catalog;
pub mod investigation;
pub mod pilot;
mod review;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};

use crate::naming::file_sha256;
use crate::project::{self, Project, RunSummary, Status};
use crate::recordings::{Import, Summary};
use activity::Activity;

fn error(e: impl std::fmt::Display) -> String {
    format!("report: {e}")
}

fn function_key(rva: u32) -> String {
    format!("fn:0x{rva:08X}")
}

#[derive(Default)]
struct Buffer {
    data: Vec<u8>,
    count: usize,
}

type Group = (String, String, String);

struct Sink<'a> {
    dir: &'a Path,
    cancelled: &'a dyn Fn() -> bool,
    buffers: BTreeMap<Group, Buffer>,
    pages: Vec<Value>,
    kinds: BTreeMap<String, usize>,
    statuses: BTreeSet<String>,
    activity: BTreeSet<String>,
    // Loaded and drained only while emitting the verified main module.
    suggestions: BTreeMap<String, Value>,
    bytes: u64,
    reserve: u64,
}

impl Sink<'_> {
    fn check(&self) -> Result<(), String> {
        if (self.cancelled)() {
            Err("report cancelled".into())
        } else {
            Ok(())
        }
    }

    // Scripts are external even under file://. Only JSON from serde is placed
    // between the fixed delimiters. Nothing from the game becomes HTML or a URL.
    #[allow(clippy::too_many_arguments)]
    fn row(
        &mut self,
        kind: &str,
        module: &str,
        key: &str,
        label: &str,
        source: &str,
        status: &str,
        activity: &str,
        mut detail: Value,
        mut links: Vec<String>,
    ) -> Result<(), String> {
        self.check()?;
        let tagged;
        let mut status = status;
        if kind == "function" {
            if let Some(suggestion) = self.suggestions.remove(key) {
                links.push(format!("pilot:{}", suggestion["id"].as_str().unwrap()));
                detail["suggestion"] = suggestion;
                tagged = format!("{status} pilot");
                status = &tagged;
            }
        }
        *self.kinds.entry(kind.into()).or_default() += 1;
        self.statuses
            .extend(status.split_whitespace().map(str::to_owned));
        self.activity
            .extend(activity.split_whitespace().map(str::to_owned));
        let group = (kind.to_owned(), module.to_owned(), source.to_owned());
        let buffer = self.buffers.entry(group.clone()).or_default();
        if buffer.count == 0 {
            buffer.data.extend(b"window.receive([");
        } else {
            buffer.data.push(b',');
        }
        #[derive(Serialize)]
        struct Row<'a> {
            kind: &'a str,
            module: &'a str,
            key: &'a str,
            label: &'a str,
            source: &'a str,
            status: &'a str,
            activity: &'a str,
            detail: Value,
            links: Vec<String>,
        }
        serde_json::to_writer(
            &mut buffer.data,
            &Row {
                kind,
                module,
                key,
                label,
                source,
                status,
                activity,
                detail,
                links,
            },
        )
        .map_err(error)?;
        buffer.count += 1;
        if buffer.count >= 2000 || buffer.data.len() >= 1024 * 1024 {
            self.flush(&group)?;
        }
        Ok(())
    }

    fn flush(&mut self, group: &Group) -> Result<(), String> {
        self.check()?;
        let Some(mut buffer) = self.buffers.remove(group) else {
            return Ok(());
        };
        buffer.data.extend(b"]);");
        self.page(
            &buffer.data,
            json!({"count":buffer.count,
            "kind":group.0,"module":group.1,"source":group.2}),
        )
    }

    // One catalog can contain millions of edges. Store only the numeric
    // endpoints (and write flag for globals), sharing provenance per page.
    fn edges(
        &mut self,
        module: &str,
        source: &str,
        catalog: &str,
        graph: &crate::callgraph::GraphEdges,
    ) -> Result<(), String> {
        const CHUNK: usize = 16_384;
        for (kind, pairs) in [("call", &graph.calls), ("global", &graph.globals)] {
            if pairs.is_empty() {
                continue;
            }
            *self.kinds.entry(kind.into()).or_default() += pairs.len();
            self.statuses.insert("static".into());
            let mut writes = BTreeSet::new();
            if kind == "global" {
                writes.extend(graph.global_writes.iter().copied());
                if !writes.is_empty() {
                    self.statuses.insert("write".into());
                }
                if writes.len() < pairs.len() {
                    self.statuses.insert("reference".into());
                }
            }
            for (page, chunk) in pairs.chunks(CHUNK).enumerate() {
                self.check()?;
                let mut data = b"window.receive(".to_vec();
                if kind == "global" {
                    let rows: Vec<_> = chunk
                        .iter()
                        .map(|&(a, b)| (a, b, writes.contains(&(a, b))))
                        .collect();
                    serde_json::to_writer(&mut data, &rows).map_err(error)?;
                } else {
                    serde_json::to_writer(&mut data, chunk).map_err(error)?;
                }
                data.extend(b");");
                self.page(
                    &data,
                    json!({"count":chunk.len(),"kind":kind,"module":module,"source":source,
                    "catalog":catalog,"first":page*CHUNK,"encoding":"edges"}),
                )?;
            }
        }
        Ok(())
    }

    fn page(&mut self, data: &[u8], mut description: Value) -> Result<(), String> {
        if description["kind"] == "investigation" {
            description["sha256"] = json!(file_sha256(data));
        }
        let file = format!("{}.js", self.pages.len());
        let size = data.len() as u64;
        if fs4::available_space(self.dir).map_err(error)? < size.saturating_add(self.reserve) {
            return Err("insufficient free space for report".into());
        }
        fs::write(self.dir.join(&file), data).map_err(error)?;
        self.bytes += size;
        description["file"] = Value::String(file);
        self.pages.push(description);
        Ok(())
    }

    fn finish_module(&mut self) -> Result<(), String> {
        while let Some(group) = self.buffers.keys().next().cloned() {
            self.flush(&group)?;
        }
        Ok(())
    }
}

/// Output paths and per-invocation measurements. The counts file excludes
/// paths, digests, labels, evidence and timings.
#[derive(Serialize)]
pub struct Report {
    /// Stable entry point, relative to the invocation if --out was relative.
    pub entry: PathBuf,
    /// Published snapshot's machine-readable manifest.
    pub manifest: PathBuf,
    /// Shareable aggregate counts for this snapshot.
    pub counts: PathBuf,
    /// Whether any verified recording material was available.
    pub mode: &'static str,
    /// Wall time for the optional import.
    pub import_ms: u128,
    /// Wall time for generating and publishing the report.
    pub report_ms: u128,
    /// Size of the paged records, in bytes.
    pub bytes: u64,
    /// Recording issues, including excluded or missing inputs.
    pub warning: Option<String>,
    /// Eligible jobs left pending, including budget deferrals and failed calls.
    pub investigation_remaining: u64,
}

/// Inputs to the report stage. A missing import never implicitly selects
/// previously saved recordings.
pub struct Inputs<'a> {
    /// Disk run to which the report must belong.
    pub run: &'a RunSummary,
    /// Fresh recordings or the failure of the requested import.
    pub recordings: Option<Result<&'a (Import, Summary), &'a String>>,
    /// Explicit paired model results for the current import, pending validation.
    pub pilot_results: Option<&'a [u8]>,
    /// Optional discovery-only trial labels.
    pub differential: Option<&'a [u8]>,
    /// Explicit fixed comparison of two candidates on independent recordings.
    pub comparison: Option<&'a [u8]>,
    /// Explicit local investigation worker. No requests without this option.
    pub investigator: Option<&'a crate::worker::Config>,
    /// Time spent on the import.
    pub import_ms: u128,
    /// Optional output of the independent export-review checks.
    pub reviewed: Option<&'a Value>,
    /// Keep this much space free while writing pages.
    pub reserve: u64,
}

fn saved_import(out: &Path, project: &Project) -> Result<Option<Summary>, String> {
    let load = |path: &str| project::read_private(out, Path::new(path), 64 << 20);
    let bytes = match load("recordings/summary.json") {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(error(e)),
    };
    let summary: Summary = serde_json::from_slice(&bytes).map_err(error)?;
    if summary.schema != crate::recordings::SCHEMA
        || summary.exe_sha256.as_ref() != Some(&project.main_sha256)
        || summary.revision.as_ref() != Some(&project.revision)
        || summary.import_sha256 != file_sha256(&load("recordings/sessions.jsonl").map_err(error)?)
    {
        return Err("saved recordings do not match this build, revision or import digest".into());
    }
    Ok(Some(summary))
}

fn word(value: &Value) -> String {
    value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned)
}

fn sources(
    sink: &mut Sink<'_>,
    project: &Project,
    reasons: &mut BTreeMap<String, usize>,
) -> Result<(), String> {
    for (n, source) in project.sources.iter().enumerate() {
        let detail = json!(source);
        let reason = &detail["reason"];
        if !reason.is_null() {
            *reasons
                .entry(word(reason.get("inventory").unwrap_or(reason)))
                .or_default() += 1;
        }
        let module = source
            .sha256
            .as_deref()
            .filter(|_| source.status == Status::Indexed)
            .unwrap_or("");
        sink.row(
            "source",
            module,
            &format!("source:{n}"),
            &source.locator,
            "disk",
            &word(&detail["status"]),
            "",
            detail,
            if module.is_empty() {
                vec![]
            } else {
                vec!["catalog:disk".into()]
            },
        )?;
    }
    Ok(())
}

/// Additional main-module static analysis results published alongside a disk snapshot.
#[derive(Default)]
pub(crate) struct StaticEnrichment {
    pub(crate) reflection: Option<crate::reflection_scan::ReflectionScanReport>,
    pub(crate) pack_run: Option<crate::engine_pack::apply::PackRun>,
    pub(crate) library_matches: Option<crate::library_match::LibrarySubtractionReport>,
    pub(crate) disk_coverage: Option<anchor_queue::DiskCoverage>,
    pub(crate) live_registries: Option<(String, crate::live_registry::LiveRegistriesReport)>,
    pub(crate) hazard_warnings: Vec<String>,
}

/// Generate a standalone snapshot under the writer lock. The disk revision
/// and earlier reports remain usable on any error or cooperative interruption.
///
/// # Errors
/// Returns an error for a changed project, stale import, cancellation or I/O failure.
pub fn publish(
    out: &Path,
    inputs: Inputs<'_>,
    cancelled: impl Fn() -> bool,
) -> Result<Report, String> {
    publish_with_diff(out, inputs, None, cancelled)
}

/// Generate a standalone snapshot under the writer lock with an optional
/// two-build structural diff report ([`StructDiffReport`](crate::struct_diff::StructDiffReport)).
///
/// # Errors
/// Returns an error for a changed project, stale import, build mismatch,
/// cancellation or I/O failure.
pub fn publish_with_diff(
    out: &Path,
    inputs: Inputs<'_>,
    struct_diff: Option<&crate::struct_diff::StructDiffReport>,
    cancelled: impl Fn() -> bool,
) -> Result<Report, String> {
    let writer = project::Writer::acquire(&out.canonicalize().map_err(error)?)?;
    publish_locked(out, inputs, struct_diff, None, cancelled, &writer, None)
}

pub(crate) fn publish_locked(
    out: &Path,
    inputs: Inputs<'_>,
    struct_diff: Option<&crate::struct_diff::StructDiffReport>,
    enrichment: Option<&StaticEnrichment>,
    cancelled: impl Fn() -> bool,
    _writer: &project::Writer,
    offline_run: Option<Value>,
) -> Result<Report, String> {
    let start = Instant::now();
    let absolute = out.canonicalize().map_err(error)?;
    let active = Project::open(&absolute)?;
    if active.revision != inputs.run.revision {
        return Err("project changed after disk run, retry with --resume".into());
    }
    let saved = saved_import(&absolute, &active);
    let mut warning = None;
    let mut saved_note = None;
    let (import, summary) = match inputs.recordings {
        Some(Ok((found, summary))) => {
            if saved?.as_ref() != Some(summary)
                || found.exe_sha256.as_ref() != Some(&active.main_sha256)
                || file_sha256(&crate::recordings::records(found)) != summary.import_sha256
            {
                return Err("recording import changed before publication".into());
            }
            if !found.skipped.is_empty() {
                warning = Some(
                    "Some recording files were excluded. Inspect skipped records for build mismatches or damage.".to_owned()
                );
            }
            if !found.has_verified_material() {
                warning = Some(
                    "No matching recordings. Check the build and folder, inspect skipped records and retry with --resume --recordings <folder>.".into()
                );
            }
            (Some(found), Some(summary))
        }
        other => {
            if let Some(Err(e)) = other {
                warning = Some(format!(
                    "Recording import failed ({e}). Disk only. Retry with --resume --recordings <folder>."
                ));
            }
            saved_note = match saved {
                Ok(Some(_)) => Some(
                    "A saved import matches this revision. It was excluded because no fresh import succeeded."
                ),
                Err(_) => Some("Stale or damaged saved recordings were excluded."),
                _ => None,
            };
            (None, None)
        }
    };
    let reports = absolute.join("reports");
    project::directory(&reports)?;
    let temp = tempfile::Builder::new()
        .prefix("snapshot-")
        .tempdir_in(&reports)
        .map_err(error)?;
    let dir = temp.path();
    let mut sink = Sink {
        dir,
        cancelled: &cancelled,
        buffers: BTreeMap::new(),
        pages: Vec::new(),
        kinds: BTreeMap::new(),
        statuses: BTreeSet::new(),
        activity: BTreeSet::new(),
        suggestions: BTreeMap::new(),
        bytes: 0,
        reserve: inputs.reserve,
    };
    sink.check()?;
    let main = &active.main_sha256;
    let empty_library_labels = BTreeMap::new();
    let main_library_labels = enrichment
        .and_then(|e| e.library_matches.as_ref())
        .map(crate::library_match::LibrarySubtractionReport::names_by_rva)
        .unwrap_or_default();
    let (live_pack_runs, mut live_registries, live_watchpoints) =
        anchor_queue::collect_live_slices(import);
    let direct_live_registries = enrichment.and_then(|e| e.live_registries.as_ref());
    if let Some((_, rep)) = direct_live_registries {
        live_registries.push(rep);
    }
    let mut main_api_anchors = None;
    let mut main_anchor_queue = None;
    let mut main_hybrid_harvest_counts: Option<Value> = None;
    let mut main_hybrid_harvest_manifest: Option<Value> = None;
    let mut modules = BTreeMap::new();
    let mut reasons = BTreeMap::new();
    let mut coverage = Value::Null;
    let cache = summary.map(|s| pilot::cache_path(&active, s));
    let cached = if inputs.pilot_results.is_none() {
        cache
            .as_ref()
            .map(|p| pilot::load(&absolute, p))
            .transpose()?
            .flatten()
    } else {
        None
    };
    let answers = inputs.pilot_results.or(cached.as_deref());
    let mut pilot = Value::Null;
    let mut research = Value::Null;
    if (inputs.differential.is_some()
        || inputs.comparison.is_some()
        || inputs.investigator.is_some())
        && import.is_none()
    {
        return Err("investigation requires a fresh recording import".into());
    }
    let mut project_bytes = 0;
    let mut disk_functions = 0;
    for source in active
        .sources
        .iter()
        .filter(|s| s.status == Status::Indexed)
    {
        let digest = source.sha256.as_deref().ok_or("missing module digest")?;
        if modules.contains_key(digest) {
            if digest == main && source.kind == crate::inventory::Kind::Exe {
                modules.insert(digest, &source.locator);
            }
            continue;
        }
        sink.check()?;
        let object = source.object.as_deref().ok_or("missing module object")?;
        let index = project::read_object(&absolute, digest, object)?;
        project_bytes += fs::metadata(absolute.join("objects").join(object))
            .map_err(error)?
            .len();
        disk_functions += index.functions.len();
        modules.insert(digest, &source.locator);
        let mut main_anchored_rvas = None;
        let activity = if digest == main {
            if active.has_harvest() || index.is_live_harvest() {
                let c = index.harvest.catalog.counts();
                let counts_val = json!({
                    "enabled": true,
                    "functions": index.functions.len(),
                    "classes": c.classes,
                    "strings": c.referenced_strings,
                    "registries": c.registries,
                    "call_edges": index.harvest.graph.calls.len(),
                    "imports": c.referenced_imports,
                });
                main_hybrid_harvest_manifest = Some(json!({
                    "enabled": true,
                    "harvest_sha256": active.harvest_digest,
                    "taken": index.harvest.taken,
                    "functions": index.functions.len(),
                    "classes": c.classes,
                    "strings": c.referenced_strings,
                    "registries": c.registries,
                    "call_edges": index.harvest.graph.calls.len(),
                    "imports": c.referenced_imports,
                }));
                main_hybrid_harvest_counts = Some(counts_val);
            }
            let graph = index.harvest.call_graph();
            let api_anchors = crate::api_anchors::build_api_anchors(
                &index.harvest.catalog,
                &graph,
                &crate::api_anchors::AnchorOptions::default(),
            );
            let (queue_report, anchored_rvas) = anchor_queue::build_anchor_queue(
                &anchor_queue::AnchorQueueInputs {
                    index: &index,
                    api_anchors: &api_anchors,
                    reflection: enrichment.and_then(|e| e.reflection.as_ref()),
                    disk_pack: enrichment.and_then(|e| e.pack_run.as_ref()),
                    live_pack_runs: &live_pack_runs,
                    live_registries: &live_registries,
                    watchpoints: &live_watchpoints,
                    library_labels: &main_library_labels,
                    disk_coverage: enrichment.and_then(|e| e.disk_coverage.as_ref()),
                },
                &anchor_queue::AnchorQueueOptions::default(),
            );
            main_api_anchors = Some(api_anchors);
            main_anchor_queue = Some(queue_report);
            main_anchored_rvas = Some(anchored_rvas);
            if let Some(bytes) = answers {
                pilot = pilot::emit(
                    &mut sink,
                    &active,
                    &index,
                    import.ok_or("pilot requires a verified recording import")?,
                    bytes,
                )?;
            }
            let (activity, stats) = activity::analyze(&mut sink, &index, import)?;
            if let Some(found) = import {
                let discovery = match inputs.differential {
                    Some(bytes) => crate::differential::discover(found, bytes, 20)?,
                    None => crate::differential::readiness(found),
                };
                if let (Some(training), Some(test)) =
                    (discovery["train"].as_array(), inputs.comparison)
                {
                    let plan: Value = serde_json::from_slice(test).map_err(error)?;
                    if plan["test"]
                        .as_array()
                        .is_some_and(|ids| ids.iter().any(|id| training.contains(id)))
                    {
                        return Err("discovery cannot use comparison test sessions".into());
                    }
                }
                research = pilot::queue::emit(
                    &mut sink,
                    &absolute,
                    &active,
                    &index,
                    found,
                    &main_library_labels,
                    inputs.comparison,
                    inputs.investigator,
                )?;
                if let Some(rows) = discovery["candidates"].as_array() {
                    for (i, row) in rows.iter().enumerate() {
                        let rva = row["rva"].as_u64().ok_or("missing candidate location")? as u32;
                        sink.row(
                            "differential",
                            main,
                            &format!("differential:{rva:08x}"),
                            &format!("Rank {} - 0x{rva:X}", i + 1),
                            "trace",
                            "candidate withheld",
                            "leaf",
                            row.clone(),
                            vec![function_key(rva)],
                        )?;
                    }
                }
                research["discovery"] = discovery;
            }
            coverage = stats;
            activity
        } else {
            Activity::default()
        };
        let lib_labels = if digest == main {
            &main_library_labels
        } else {
            &empty_library_labels
        };
        catalog::module(
            &mut sink,
            &index,
            &activity,
            lib_labels,
            main_anchored_rvas.as_ref(),
        )?;
        if !sink.suggestions.is_empty() {
            return Err("pilot subject missing from the main module".into());
        }
        sink.finish_module()?;
    }
    if disk_functions != inputs.run.index.functions || modules.len() != inputs.run.index.modules {
        return Err("disk counts changed before publication".into());
    }
    let api_anchors_summary = if let Some(ref anchors) = main_api_anchors {
        emit_api_anchors(&mut sink, main, anchors)?
    } else {
        Value::Null
    };
    let anchor_queue_summary = if let Some(ref queue) = main_anchor_queue {
        emit_anchor_queue(&mut sink, main, queue)?
    } else {
        Value::Null
    };
    let reflection_summary = if let Some(refl) = enrichment.and_then(|e| e.reflection.as_ref()) {
        emit_reflection_scan(&mut sink, main, refl)?
    } else {
        Value::Null
    };
    let (pack_run_summary, pack_run_counts) =
        if let Some(pack_run) = enrichment.and_then(|e| e.pack_run.as_ref()) {
            let (summary, counts) = emit_pack_run(&mut sink, main, pack_run)?;
            (summary, Some(counts))
        } else {
            (Value::Null, None)
        };
    let library_summary = if let Some(lib) = enrichment.and_then(|e| e.library_matches.as_ref()) {
        emit_library_matches(&mut sink, main, lib)?
    } else {
        Value::Null
    };
    sink.finish_module()?;
    sources(&mut sink, &active, &mut reasons)?;
    sink.finish_module()?;
    let mut live_artifacts_summary = Value::Null;
    let mut live_artifacts_counts = None;
    if let Some(found) = import {
        for (source, h) in found.harvests.iter().zip(&found.harvest_data) {
            sink.row(
                "harvest",
                main,
                &format!("harvest:{}", source.sha256),
                &source.locator,
                "harvest",
                &word(&json!(source.role)),
                "",
                json!(source),
                vec![],
            )?;
            catalog::harvest(&mut sink, main, &source.sha256, h)?;
            sink.finish_module()?;
        }
        for (n, skipped) in found.skipped.iter().enumerate() {
            let reason = word(&json!(skipped.reason));
            *reasons.entry(reason.clone()).or_default() += 1;
            sink.row(
                "skipped",
                main,
                &format!("skipped:{n}"),
                &skipped.locator,
                "recording",
                &reason,
                "",
                json!(skipped),
                vec![],
            )?;
        }
    }
    if import.is_some_and(|f| !f.artifacts.is_empty()) || direct_live_registries.is_some() {
        let (summary, counts) =
            emit_live_artifacts(&mut sink, main, import, direct_live_registries)?;
        live_artifacts_summary = summary;
        live_artifacts_counts = Some(counts);
        sink.finish_module()?;
    }
    review::emit(&mut sink, &absolute, &active, inputs.reviewed)?;
    sink.finish_module()?;
    let struct_diff_summary = if let Some(diff) = struct_diff {
        emit_struct_diff(&mut sink, main, diff)?
    } else {
        Value::Null
    };
    sink.finish_module()?;
    let total = sink.kinds.values().sum::<usize>();
    let has_hybrid_harvest = active.has_harvest();
    let mode = match (
        has_hybrid_harvest,
        import.is_some_and(Import::has_verified_material),
    ) {
        (true, true) => "Hybrid (disk + harvest + recordings)",
        (true, false) => "Hybrid (disk + harvest)",
        (false, true) => "Disk + recordings",
        (false, false) => "Disk only",
    };
    let remaining = research
        .pointer("/worker/remaining")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if remaining > 0 {
        let issue=format!("{remaining} investigations pending. Check the worker status and resume with the same configuration.");
        warning = Some(warning.map_or_else(|| issue.clone(), |w| format!("{w} {issue}")));
    }
    let mut run_details = json!(inputs.run);
    if remaining > 0 {
        run_details["partial"] = json!(true);
    }
    let mut counts = json!({"disk":inputs.run.index,"kinds":sink.kinds,"total":total,"coverage":coverage,"reasons":reasons,"pilot":pilot.get("arms"),
        "investigation":{"eligible":research.get("eligible"),"typed":research.get("typed"),"middleware_hidden":research.get("middleware_hidden"),"remaining":remaining}});
    if let Some(obj) = counts.as_object_mut() {
        if let Some(ref anchors) = main_api_anchors {
            obj.insert("api_anchors".into(), json!(anchors.counts));
        }
        if let Some(ref queue) = main_anchor_queue {
            obj.insert("anchor_queue".into(), json!(queue.counts));
        }
        if let Some(cov) = enrichment.and_then(|e| e.disk_coverage.as_ref()) {
            obj.insert("disk_coverage".into(), cov.counts_json());
        }
        if let Some(hybrid) = main_hybrid_harvest_counts {
            obj.insert("hybrid_harvest".into(), hybrid);
        }
        if let Some(refl) = enrichment.and_then(|e| e.reflection.as_ref()) {
            obj.insert("reflection".into(), json!(refl.counts));
        }
        if let Some(pack_counts) = pack_run_counts {
            obj.insert("engine_pack".into(), pack_counts);
        }
        if let Some(lib) = enrichment.and_then(|e| e.library_matches.as_ref()) {
            obj.insert("library_subtraction".into(), json!(lib.counts));
        }
        if let Some(live_counts) = live_artifacts_counts {
            obj.insert("live_artifacts".into(), live_counts);
        }
        if let Some(diff) = struct_diff {
            obj.insert("struct_diff".into(), json!(diff.counts));
        }
    }
    let disk_coverage_summary = enrichment
        .and_then(|e| e.disk_coverage.as_ref())
        .map_or(Value::Null, |cov| json!(cov));
    let hybrid_harvest_summary = main_hybrid_harvest_manifest.unwrap_or(Value::Null);
    let hazard_warnings = enrichment
        .map(|e| e.hazard_warnings.as_slice())
        .unwrap_or(&[]);
    let mut manifest = json!({
        "schema":"sledgehammer.explorer/1","build":main,"revision":active.revision,
        "mode":mode,"warning":warning,"saved":saved_note,"run":run_details,"pilot":pilot,"investigation":research,
        "api_anchors":api_anchors_summary,
        "anchor_queue":anchor_queue_summary,
        "disk_coverage":disk_coverage_summary,
        "hybrid_harvest":hybrid_harvest_summary,
        "hazard_warnings":hazard_warnings,
        "reflection":reflection_summary,
        "engine_pack":pack_run_summary,
        "library_subtraction":library_summary,
        "live_artifacts":live_artifacts_summary,
        "struct_diff":struct_diff_summary,
        "import":summary,"coverage":coverage,"import_ms":inputs.import_ms,"report_ms":start.elapsed().as_millis(),
        "bytes":sink.bytes,"project_bytes":project_bytes,"reasons":reasons,"modules":modules,
        "kinds":sink.kinds,"total":total,"pages":sink.pages,"statuses":sink.statuses,"activity":sink.activity,
        "limits":[
            "Only supported x64 modules and supplied evidence are indexed. Archives are not unpacked. Sparse references can leave many starts unnamed.",
            "A disk start is identified by module digest and relative address. A sampled location need not be a function start. Static relationships do not prove execution.",
            "Recording comparisons cover the main executable only. An overlap uses available sources. No total for the entire game is known.",
            "Window links show the eight strongest locations per count type. Expand the hit lists for every location. Raw control inputs and screenshots stay in the source recording.",
            "Up to ten coarse transitions per trace, at least ten seconds apart, for spans up to seven days. Moment details link up to eight rises and falls. Timing alone cannot establish a gameplay effect.",
            "Detailed changes use a common measurement across compatible sessions. Sessions without leaf counts are excluded when grouping by leaf. Each change links up to eight locations.",
            "Observation paths stop at 16 levels or 1,024 edges. Truncated queries retain their individual observations. A proposed label never authorizes an ID."
        ]
    });
    if let Some(mut descriptor) = offline_run {
        descriptor["build"] = json!(main);
        descriptor["revision"] = json!(active.revision);
        descriptor["import_sha256"] = json!(summary.map(|s| &s.import_sha256));
        descriptor["evidence_sha256"] = json!(active.observation_digest);
        descriptor["derived_trace_sha256"] = json!(active.trace_digest);
        descriptor["partial"] = run_details["partial"].clone();
        manifest["offline_run"] = descriptor;
    }
    let bytes = sink.bytes;
    let data = serde_json::to_string(&manifest).map_err(error)?;
    let files = [
        ("manifest.json", data.as_str()),
        ("viewer.js", include_str!("explorer/viewer.js")),
        ("viewer.css", include_str!("explorer/viewer.css")),
        ("manifest.js", &format!("window.manifest={data};")),
        (
            "counts.json",
            &serde_json::to_string_pretty(&counts).map_err(error)?,
        ),
        (
            "index.html",
            &include_str!("explorer/index.html").replace("__SNAPSHOT__", "."),
        ),
    ];
    for (path, content) in files {
        fs::write(dir.join(path), content).map_err(error)?;
    }
    let name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid snapshot path")?;
    let snapshot = out.join("reports").join(name);
    let mut entry =
        include_str!("explorer/index.html").replace("__SNAPSHOT__", &format!("reports/{name}"));
    entry.push_str(&format!(
        "\n<!-- sledgehammer-report {name} {} -->\n",
        file_sha256(data.as_bytes())
    ));
    sink.check()?;
    if let Some(bytes) = inputs.pilot_results {
        if pilot.is_null() {
            return Err("pilot results could not be matched".into());
        }
        project::directory(&absolute.join("pilots"))?;
        project::atomic(
            &absolute.join(cache.ok_or("pilot requires recordings")?),
            bytes,
        )?;
    }
    // A non-cooperating editor can still replace project files while pages are built.
    if Project::open(&absolute)?.revision != active.revision {
        return Err("project changed during report publication".into());
    }
    if let Some(expected) = summary {
        if saved_import(&absolute, &active)?.as_ref() != Some(expected) {
            return Err("recording import changed during report publication".into());
        }
    }
    sink.check()?;
    project::atomic(&absolute.join("report.html"), entry.as_bytes())?;
    let _published = temp.keep();
    Ok(Report {
        entry: out.join("report.html"),
        manifest: snapshot.join("manifest.json"),
        counts: snapshot.join("counts.json"),
        mode,
        warning,
        investigation_remaining: remaining,
        import_ms: inputs.import_ms,
        report_ms: start.elapsed().as_millis(),
        bytes,
    })
}

fn emit_struct_diff(
    sink: &mut Sink<'_>,
    main: &str,
    diff: &crate::struct_diff::StructDiffReport,
) -> Result<Value, String> {
    if diff.schema != crate::struct_diff::STRUCT_DIFF_SCHEMA || diff.current_build != main {
        return Err("struct diff report does not match active project build".into());
    }
    let fmt_opt_rva =
        |rva: Option<u32>| rva.map_or_else(|| "missing".to_owned(), |r| format!("0x{r:X}"));
    let fmt_opt_off = |off: Option<i64>| {
        off.map_or_else(
            || "missing".to_owned(),
            |o| {
                if o < 0 {
                    format!("-0x{:X}", o.unsigned_abs())
                } else {
                    format!("+0x{o:X}")
                }
            },
        )
    };

    for (idx, func) in diff.functions.iter().enumerate() {
        let label = format!(
            "fn {} → {}",
            fmt_opt_rva(func.baseline_rva),
            fmt_opt_rva(func.current_rva)
        );
        let status = format!(
            "{} {}",
            func.bucket.as_str(),
            if func.verified {
                "reviewed"
            } else {
                "unverified"
            }
        );
        let mut detail = serde_json::to_value(func).map_err(error)?;
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("entry_kind".into(), json!("function"));
        }
        let links: Vec<String> = func.current_rva.map(function_key).into_iter().collect();
        sink.row(
            "diff-function",
            main,
            &format!("diff-fn:{idx}"),
            &label,
            "struct-diff",
            &status,
            "",
            detail,
            links,
        )?;
    }

    for (idx, field) in diff.fields.iter().enumerate() {
        let owner_label = field.owner_type.as_deref().unwrap_or(&field.owner_kind);
        let label = format!(
            "{owner_label} {} → {}",
            fmt_opt_off(field.old_offset),
            fmt_opt_off(field.new_offset)
        );
        let mut status = format!(
            "{} {}",
            field.bucket.as_str(),
            if field.verified {
                "reviewed"
            } else {
                "unverified"
            }
        );
        if field.disp8_to_disp32_crossing {
            status.push_str(" disp8_to_disp32");
        }
        let mut detail = serde_json::to_value(field).map_err(error)?;
        if let Some(obj) = detail.as_object_mut() {
            obj.insert("entry_kind".into(), json!("field"));
        }
        let links: Vec<String> = field
            .current_function_rva
            .map(function_key)
            .into_iter()
            .collect();
        sink.row(
            "diff-field",
            main,
            &format!("diff-field:{idx}"),
            &label,
            "struct-diff",
            &status,
            "",
            detail,
            links,
        )?;
    }

    Ok(json!({
        "schema": diff.schema,
        "baseline_build": diff.baseline_build,
        "current_build": diff.current_build,
        "counts": diff.counts,
        "provenance": diff.provenance,
        "limits": diff.limits,
        "truncated": diff.truncated,
    }))
}

fn write_sidecar_json<T: Serialize>(
    sink: &mut Sink<'_>,
    filename: &str,
    value: &T,
) -> Result<(), String> {
    sink.check()?;
    let data = serde_json::to_vec_pretty(value).map_err(error)?;
    let size = data.len() as u64;
    if fs4::available_space(sink.dir).map_err(error)? < size.saturating_add(sink.reserve) {
        return Err("insufficient free space for report".into());
    }
    fs::write(sink.dir.join(filename), &data).map_err(error)?;
    sink.bytes += size;
    Ok(())
}

fn emit_api_anchors(
    sink: &mut Sink<'_>,
    main: &str,
    report: &crate::api_anchors::ApiAnchorReport,
) -> Result<Value, String> {
    write_sidecar_json(sink, "api-anchors.json", report)?;
    for (idx, hit) in report.anchors.iter().enumerate() {
        let mut status = format!("static boundary {}", hit.category.as_str());
        if hit.hub_capped {
            status.push_str(" hub_capped");
        }
        let apis_preview = hit.apis.first().map_or("api", String::as_str);
        let label = format!(
            "{} · hop {} · {}",
            hit.category.as_str(),
            hit.min_hops,
            apis_preview
        );
        let mut links = vec![function_key(hit.rva.0)];
        for step in &hit.path_to_api {
            let key = function_key(step.0);
            if !links.contains(&key) {
                links.push(key);
            }
        }
        sink.row(
            "api-anchor",
            main,
            &format!("api-anchor:{idx}"),
            &label,
            "disk",
            &status,
            "",
            serde_json::to_value(hit).map_err(error)?,
            links,
        )?;
    }
    Ok(json!({
        "schema": report.schema,
        "max_hops": report.max_hops,
        "file": "api-anchors.json",
        "counts": report.counts,
    }))
}

fn emit_reflection_scan(
    sink: &mut Sink<'_>,
    main: &str,
    report: &crate::reflection_scan::ReflectionScanReport,
) -> Result<Value, String> {
    if report.schema != crate::reflection_scan::REFLECTION_SCAN_SCHEMA || report.build != main {
        return Err("reflection scan report does not match active project build".into());
    }
    write_sidecar_json(sink, "reflection-scan.json", report)?;
    for (idx, cluster) in report.clusters.iter().enumerate() {
        let status = format!("static unverified {}", cluster.kind);
        let owner = cluster
            .entries
            .iter()
            .find_map(|e| e.class_name.as_deref())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("0x{:X}", cluster.registrar_rva));
        let label = format!(
            "Reflection {} · {} ({} fields)",
            cluster.kind,
            owner,
            cluster.entries.len()
        );
        let links = if cluster.kind == "call_site" {
            vec![function_key(cluster.registrar_rva)]
        } else {
            vec![]
        };
        sink.row(
            "reflection",
            main,
            &format!("reflection:{idx}"),
            &label,
            "disk",
            &status,
            "",
            json!({
                "registrar_rva": cluster.registrar_rva,
                "kind": cluster.kind,
                "verified": false,
                "field_count": cluster.entries.len(),
                "entries": cluster.entries,
            }),
            links,
        )?;
    }
    Ok(json!({
        "schema": report.schema,
        "verified": report.verified,
        "file": "reflection-scan.json",
        "counts": report.counts,
    }))
}

fn emit_pack_run(
    sink: &mut Sink<'_>,
    main: &str,
    pack_run: &crate::engine_pack::apply::PackRun,
) -> Result<(Value, Value), String> {
    use crate::engine_pack::recipe::Cell;

    const MAX_PACK_ENTRY_ROWS_PER_RECIPE: usize = 4096;

    if pack_run.schema != crate::engine_pack::apply::PACK_RUN_SCHEMA || pack_run.build != main {
        return Err("engine pack run does not match active project build".into());
    }
    write_sidecar_json(sink, "pack-run.json", pack_run)?;

    let mut disk_succeeded = 0usize;
    let mut disk_failed = 0usize;
    let mut loaded_deferred = 0usize;
    let mut total_rows = 0usize;

    for (idx, recipe) in pack_run.recipes.iter().enumerate() {
        let recipe_key = format!("pack-recipe:{idx}");
        let status = match recipe.error.as_deref() {
            None => {
                disk_succeeded += 1;
                total_rows += recipe.rows.len();
                format!("pack-ok {}", recipe.grade)
            }
            Some(msg) if msg.contains("reads the loaded image") => {
                loaded_deferred += 1;
                "pack-loaded-deferred".to_owned()
            }
            Some(_) => {
                disk_failed += 1;
                "pack-error".to_owned()
            }
        };

        let mut recipe_links = Vec::new();
        for (row_idx, row) in recipe
            .rows
            .iter()
            .take(MAX_PACK_ENTRY_ROWS_PER_RECIPE)
            .enumerate()
        {
            let rvas: Vec<u32> = row
                .iter()
                .filter_map(|c| match c {
                    Cell::Rva(r) => Some(*r),
                    _ => None,
                })
                .collect();
            let entry_label = row
                .iter()
                .find_map(|c| match c {
                    Cell::Text(t) => Some(t.clone()),
                    Cell::Number(n) => Some(format!("0x{n:X}")),
                    Cell::Rva(_) => None,
                })
                .unwrap_or_else(|| format!("{}:row:{row_idx}", recipe.recipe));

            let mut links = vec![recipe_key.clone()];
            for rva in &rvas {
                let fk = function_key(*rva);
                if recipe_links.len() < 64 && !recipe_links.contains(&fk) {
                    recipe_links.push(fk.clone());
                }
                if !links.contains(&fk) {
                    links.push(fk);
                }
            }
            sink.row(
                "pack-entry",
                main,
                &format!("pack-entry:{idx}:{row_idx}"),
                &entry_label,
                "engine-pack",
                &format!("pack {}", recipe.grade),
                "",
                json!({
                    "pack": pack_run.pack,
                    "recipe": recipe.recipe,
                    "role": recipe.role,
                    "grade": recipe.grade,
                    "hash": recipe.hash,
                    "contract": recipe.contract,
                    "columns": recipe.columns,
                    "cells": row,
                }),
                links,
            )?;
        }

        sink.row(
            "pack-recipe",
            main,
            &recipe_key,
            &format!("{} ({})", recipe.recipe, recipe.role),
            "engine-pack",
            &status,
            "",
            json!({
                "pack": pack_run.pack,
                "version": pack_run.version,
                "recipe": recipe.recipe,
                "role": recipe.role,
                "grade": recipe.grade,
                "hash": recipe.hash,
                "contract": recipe.contract,
                "error": recipe.error,
                "columns": recipe.columns,
                "row_count": recipe.rows.len(),
            }),
            recipe_links,
        )?;
    }

    let counts = json!({
        "recipes": pack_run.recipes.len(),
        "disk_succeeded": disk_succeeded,
        "disk_failed": disk_failed,
        "loaded_deferred": loaded_deferred,
        "rows": total_rows,
    });
    let summary = json!({
        "schema": pack_run.schema,
        "pack": pack_run.pack,
        "version": pack_run.version,
        "file": "pack-run.json",
        "counts": counts,
    });
    Ok((summary, counts))
}

fn emit_library_matches(
    sink: &mut Sink<'_>,
    main: &str,
    report: &crate::library_match::LibrarySubtractionReport,
) -> Result<Value, String> {
    if report.schema != crate::library_match::LIBRARY_MATCHES_SCHEMA || report.game_build != main {
        return Err("library subtraction report does not match active project build".into());
    }
    write_sidecar_json(sink, "library-matches.json", report)?;

    let mut idx = 0usize;
    for lib_report in &report.reports {
        for hit in &lib_report.names {
            sink.row(
                "library-match",
                main,
                &format!("library-match:{idx}"),
                &hit.name,
                "library-match",
                "static middleware archive_matched",
                "",
                json!({
                    "library": lib_report.library,
                    "version": lib_report.version,
                    "game_rva": hit.game_rva,
                    "ref_rva": hit.ref_rva,
                    "reason": hit.reason,
                    "evidence": "archive_matched",
                }),
                vec![function_key(hit.game_rva)],
            )?;
            idx += 1;
        }
    }
    Ok(json!({
        "schema": report.schema,
        "file": "library-matches.json",
        "counts": report.counts,
    }))
}

fn emit_anchor_queue(
    sink: &mut Sink<'_>,
    main: &str,
    report: &anchor_queue::AnchorQueueReport,
) -> Result<Value, String> {
    if report.schema != anchor_queue::ANCHOR_QUEUE_SCHEMA || report.build != main {
        return Err("anchor queue report does not match active project build".into());
    }
    write_sidecar_json(sink, "anchor-queue.json", report)?;

    for (idx, item) in report.items.iter().enumerate() {
        let is_live = item.signals.iter().any(|s| {
            matches!(
                s,
                anchor_queue::AnchorSignal::Watchpoint
                    | anchor_queue::AnchorSignal::LivePack
                    | anchor_queue::AnchorSignal::LiveRegistry
            )
        });
        let source = if is_live { "live" } else { "disk" };
        let mut status = if item.middleware {
            "middleware archive_matched".to_owned()
        } else if item.anchored {
            "anchored".to_owned()
        } else {
            "unanchored".to_owned()
        };
        if let Some(primary) = item.signals.first() {
            status.push(' ');
            status.push_str(&word(&json!(primary)));
        }
        sink.row(
            "anchor-lead",
            main,
            &format!("anchor-lead:{idx}"),
            &item.label,
            source,
            &status,
            "",
            serde_json::to_value(item).map_err(error)?,
            vec![function_key(item.rva.0)],
        )?;
    }

    Ok(json!({
        "schema": report.schema,
        "file": "anchor-queue.json",
        "include_middleware": report.include_middleware,
        "include_unanchored": report.include_unanchored,
        "counts": report.counts,
        "next_step": report.next_step,
    }))
}

fn emit_live_artifacts(
    sink: &mut Sink<'_>,
    main: &str,
    found: Option<&Import>,
    direct_live_registries: Option<&(String, crate::live_registry::LiveRegistriesReport)>,
) -> Result<(Value, Value), String> {
    use crate::engine_pack::recipe::Cell;
    use crate::live_registry::ValueKind;
    use crate::recordings::{LiveArtifactKind, LiveArtifactPayload, LiveArtifactSource};

    const MAX_LIVE_ROWS_PER_GROUP: usize = 4096;

    let mut address_dbs = Vec::new();
    let mut address_db_functions = 0usize;
    let mut memory_reports = Vec::new();
    let mut structures = Vec::new();
    let mut structure_functions = 0usize;
    let mut pack_runs = Vec::new();
    let mut pack_rows = 0usize;
    let mut registries = Vec::new();
    let mut registry_entries = 0usize;
    let mut watchpoints = Vec::new();
    let mut watchpoint_observations = 0usize;

    let mut live_pack_idx = 0usize;
    let mut live_reg_idx = 0usize;
    let mut watch_idx = 0usize;
    let mut sources_out: Vec<LiveArtifactSource> = Vec::new();

    if let Some((digest, rep)) = direct_live_registries {
        let items: usize = rep.scan.groups.iter().map(|g| g.entries.len()).sum();
        let src = LiveArtifactSource {
            sha256: digest.clone(),
            locator: "--live-registries".to_owned(),
            run: "direct".to_owned(),
            kind: LiveArtifactKind::LiveRegistries,
            items,
            copies: Vec::new(),
        };
        let artifact_key = format!("live-artifact:{digest}");
        sink.row(
            "live-artifact",
            main,
            &artifact_key,
            &src.locator,
            "live-registry",
            "live live_registries",
            "",
            json!(&src),
            vec![],
        )?;
        sources_out.push(src);
        registries.push(rep);
        for group in &rep.scan.groups {
            registry_entries += group.entries.len();
            for entry in group.entries.iter().take(MAX_LIVE_ROWS_PER_GROUP) {
                let mut links = vec![artifact_key.clone()];
                if group.value_kind == ValueKind::Function {
                    if let Ok(rva) = u32::try_from(entry.value) {
                        links.push(function_key(rva));
                    }
                }
                sink.row(
                    "live-registry",
                    main,
                    &format!("live-registry:{live_reg_idx}"),
                    &entry.name,
                    "live-registry",
                    &format!("live {} {}", group.grade, word(&json!(group.value_kind))),
                    "",
                    json!({
                        "vtable": group.vtable,
                        "class": group.class,
                        "value_kind": group.value_kind,
                        "value": entry.value,
                        "grade": group.grade,
                    }),
                    links,
                )?;
                live_reg_idx += 1;
            }
        }
    }

    let import_artifacts = found.map(|f| (f.artifacts.as_slice(), f.artifact_data.as_slice()));
    for (src, payload) in import_artifacts
        .into_iter()
        .flat_map(|(a, d)| a.iter().zip(d.iter()))
    {
        sources_out.push(src.clone());
        let artifact_key = format!("live-artifact:{}", src.sha256);
        let kind_word = word(&json!(src.kind));
        sink.row(
            "live-artifact",
            main,
            &artifact_key,
            &src.locator,
            "recording",
            &format!("live {kind_word}"),
            "",
            json!(src),
            vec![],
        )?;

        match payload {
            LiveArtifactPayload::AddressDb(db) => {
                address_db_functions += db.functions.len();
                address_dbs.push(db.as_ref());
            }
            LiveArtifactPayload::MemoryDbReport(rep) => {
                memory_reports.push(rep.as_ref());
            }
            LiveArtifactPayload::Structure(batch) => {
                structure_functions += batch.functions.len();
                structures.push(batch.as_ref());
            }
            LiveArtifactPayload::PackRuns(runs) => {
                for run in runs {
                    pack_runs.push(run);
                    for recipe in &run.recipes {
                        let recipe_key = format!("live-pack-recipe:{live_pack_idx}");
                        live_pack_idx += 1;
                        let status = if recipe.error.is_none() {
                            pack_rows += recipe.rows.len();
                            format!("live pack-ok {}", recipe.grade)
                        } else {
                            "live pack-error".to_owned()
                        };
                        let mut recipe_links = vec![artifact_key.clone()];
                        for (row_idx, row) in
                            recipe.rows.iter().take(MAX_LIVE_ROWS_PER_GROUP).enumerate()
                        {
                            let entry_label = row
                                .iter()
                                .find_map(|c| match c {
                                    Cell::Text(t) => Some(t.clone()),
                                    Cell::Number(n) => Some(format!("0x{n:X}")),
                                    Cell::Rva(_) => None,
                                })
                                .unwrap_or_else(|| format!("{}:row:{row_idx}", recipe.recipe));
                            let mut links = vec![recipe_key.clone()];
                            for cell in row {
                                if let Cell::Rva(rva) = cell {
                                    let fk = function_key(*rva);
                                    if recipe_links.len() < 64 && !recipe_links.contains(&fk) {
                                        recipe_links.push(fk.clone());
                                    }
                                    if !links.contains(&fk) {
                                        links.push(fk);
                                    }
                                }
                            }
                            sink.row(
                                "live-pack-entry",
                                main,
                                &format!("live-pack-entry:{live_pack_idx}:{row_idx}"),
                                &entry_label,
                                "live-pack",
                                &format!("live {}", recipe.grade),
                                "",
                                json!({
                                    "pack": run.pack,
                                    "recipe": recipe.recipe,
                                    "role": recipe.role,
                                    "grade": recipe.grade,
                                    "columns": recipe.columns,
                                    "cells": row,
                                }),
                                links,
                            )?;
                        }
                        sink.row(
                            "live-pack-recipe",
                            main,
                            &recipe_key,
                            &format!("{} ({})", recipe.recipe, recipe.role),
                            "live-pack",
                            &status,
                            "",
                            json!({
                                "pack": run.pack,
                                "version": run.version,
                                "recipe": recipe.recipe,
                                "role": recipe.role,
                                "grade": recipe.grade,
                                "error": recipe.error,
                                "columns": recipe.columns,
                                "row_count": recipe.rows.len(),
                            }),
                            recipe_links,
                        )?;
                    }
                }
            }
            LiveArtifactPayload::LiveRegistries(rep) => {
                registries.push(rep.as_ref());
                for group in &rep.scan.groups {
                    registry_entries += group.entries.len();
                    for entry in group.entries.iter().take(MAX_LIVE_ROWS_PER_GROUP) {
                        let mut links = vec![artifact_key.clone()];
                        if group.value_kind == ValueKind::Function {
                            if let Ok(rva) = u32::try_from(entry.value) {
                                links.push(function_key(rva));
                            }
                        }
                        sink.row(
                            "live-registry",
                            main,
                            &format!("live-registry:{live_reg_idx}"),
                            &entry.name,
                            "live-registry",
                            &format!("live {} {}", group.grade, word(&json!(group.value_kind))),
                            "",
                            json!({
                                "vtable": group.vtable,
                                "class": group.class,
                                "value_kind": group.value_kind,
                                "value": entry.value,
                                "grade": group.grade,
                            }),
                            links,
                        )?;
                        live_reg_idx += 1;
                    }
                }
            }
            LiveArtifactPayload::Watchpoints(batch) => {
                watchpoints.push(batch.as_ref());
                watchpoint_observations += batch.observations.len();
                for obs in &batch.observations {
                    sink.row(
                        "watchpoint",
                        main,
                        &format!("watchpoint:{watch_idx}"),
                        &format!("{} (+0x{:X})", obs.id, obs.offset),
                        "watchpoint",
                        &format!("live watchpoint {}", word(&json!(obs.label_evidence))),
                        "",
                        serde_json::to_value(obs).map_err(error)?,
                        vec![artifact_key.clone(), function_key(obs.fn_rva)],
                    )?;
                    watch_idx += 1;
                }
            }
        }
    }

    let mut sidecar_files = BTreeMap::<&str, &str>::new();
    if !address_dbs.is_empty() {
        write_sidecar_json(sink, "live-address-db.json", &address_dbs)?;
        sidecar_files.insert("address_db", "live-address-db.json");
    }
    if !memory_reports.is_empty() {
        write_sidecar_json(sink, "live-memory-reports.json", &memory_reports)?;
        sidecar_files.insert("memory_reports", "live-memory-reports.json");
    }
    if !structures.is_empty() {
        write_sidecar_json(sink, "live-structures.json", &structures)?;
        sidecar_files.insert("structures", "live-structures.json");
    }
    if !pack_runs.is_empty() {
        write_sidecar_json(sink, "live-pack-runs.json", &pack_runs)?;
        sidecar_files.insert("pack_runs", "live-pack-runs.json");
    }
    if !registries.is_empty() {
        write_sidecar_json(sink, "live-registries.json", &registries)?;
        sidecar_files.insert("registries", "live-registries.json");
    }
    if !watchpoints.is_empty() {
        write_sidecar_json(sink, "live-watchpoints.json", &watchpoints)?;
        sidecar_files.insert("watchpoints", "live-watchpoints.json");
    }

    let counts = json!({
        "files": sources_out.len(),
        "address_dbs": address_dbs.len(),
        "address_db_functions": address_db_functions,
        "memory_reports": memory_reports.len(),
        "structures": structures.len(),
        "structure_functions": structure_functions,
        "pack_runs": pack_runs.len(),
        "pack_rows": pack_rows,
        "registries": registries.len(),
        "registry_entries": registry_entries,
        "watchpoint_batches": watchpoints.len(),
        "watchpoint_observations": watchpoint_observations,
    });
    let summary = json!({
        "counts": counts,
        "files": sidecar_files,
        "sources": sources_out,
    });
    Ok((summary, counts))
}
