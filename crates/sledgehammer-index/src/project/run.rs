//! Coordination for a single local disk pass.
use super::{atomic, execute, io_error, stream_hash, IndexOptions, IndexSummary, Source};
use crate::inventory::{self, Entry};
use crate::observations::{Observations, Outcome};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

/// Per-invocation statistics, kept separate from deterministic revision facts.
#[derive(Debug, Serialize)]
pub struct RunSummary {
    /// Revision published by this invocation, for subsequent stages.
    #[serde(skip)]
    pub revision: String,
    /// Counts for this disk pass.
    pub index: IndexSummary,
    /// Some inputs failed or a requested capability was unavailable.
    pub partial: bool,
    /// Wall time including revalidation.
    pub elapsed_ms: u64,
    /// Existing checkpoints or an active project were present.
    pub resumed: bool,
    /// Unavailable capabilities requested by the caller.
    pub deferred: Vec<String>,
    /// Why the derived trace was skipped. The disk pass is still published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_skipped: Option<String>,
}

/// Coordinate one disk pass. Optional recordings and model jobs are deferred.
///
/// # Errors
/// Input, storage, lock, resume policy, or source verification failure.
pub fn run(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
    resume: bool,
    recordings_requested: bool,
    model_requested: bool,
) -> Result<RunSummary, String> {
    run_until(
        root,
        out,
        options,
        resume,
        recordings_requested,
        model_requested,
        || false,
    )
}

/// Like [run], with cooperative cancellation between batches and before activation.
///
/// # Errors
/// As for [run], plus cancellation. Completed module checkpoints remain reusable.
pub fn run_until(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
    resume: bool,
    recordings_requested: bool,
    model_requested: bool,
    cancelled: impl FnMut() -> bool,
) -> Result<RunSummary, String> {
    run_locked(
        root,
        out,
        options,
        resume,
        recordings_requested,
        model_requested,
        cancelled,
    )
    .map(|(result, _)| result)
}

/// Internal cross-crate helper: run indexing while keeping the project writer lock active.
///
/// # Errors
/// Returns an error if locking, inventory, or indexing fails.
#[doc(hidden)]
pub fn run_locked(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
    resume: bool,
    recordings_requested: bool,
    model_requested: bool,
    cancelled: impl FnMut() -> bool,
) -> Result<(RunSummary, Writer), String> {
    let start = Instant::now();
    let mut deferred = Vec::new();
    if recordings_requested {
        deferred.push("recordings".into())
    }
    if model_requested {
        deferred.push("local-model".into())
    }
    let (index, resumed, revision, writer) =
        execute(root, out, options, Some(resume), &deferred, cancelled)?;
    Ok((
        RunSummary {
            revision,
            partial: index.failed > 0 || !deferred.is_empty() || index.trace_skipped.is_some(),
            trace_skipped: index.trace_skipped.clone(),
            index,
            resumed,
            deferred,
            elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        },
        writer,
    ))
}

/// Internal cross-crate project writer lock guard.
#[doc(hidden)]
pub struct Writer(PathBuf);
impl Writer {
    /// Acquire the exclusive `.writer.lock` inside `out`.
    ///
    /// # Errors
    /// Returns an error if another writer holds the lock or the lock file cannot be created.
    pub fn acquire(out: &Path) -> Result<Self, String> {
        let path = out.join(".writer.lock");
        let mut file = fs::File::create_new(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                "project writer lock exists. Check for an active writer before removing a stale .writer.lock".into()
            } else {
                io_error(e)
            }
        })?;
        let guard = Self(path);
        let result = writeln!(file, "{}", std::process::id());
        drop(file);
        result.map_err(io_error)?;
        Ok(guard)
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

pub(super) fn existing(out: &Path) -> Result<bool, String> {
    if out.join("project.json").try_exists().map_err(io_error)? {
        return Ok(true);
    }
    for name in ["cache", "objects", "revisions"] {
        if fs::read_dir(out.join(name))
            .map_err(io_error)?
            .next()
            .is_some()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn verify(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
    entries: &[Entry],
    sources: &[Source],
    cancelled: &mut impl FnMut() -> bool,
) -> Result<(), String> {
    if super::inventory_for(root, out, options)? != entries {
        return Err("installation inventory changed during run".into());
    }
    for (entry, source) in entries.iter().zip(sources) {
        if cancelled() {
            return Err("run cancelled".into());
        }
        if let Some(expected) = &source.sha256 {
            let file = inventory::open_file(root, &entry.path).map_err(io_error)?;
            if stream_hash(file).map_err(io_error)? != *expected {
                return Err("source digest changed during run".into());
            }
        }
    }
    Ok(())
}

pub(super) fn report(
    dir: &Path,
    revision: &str,
    build: &str,
    summary: &IndexSummary,
    observations: Option<&Observations>,
    trace: Option<&serde_json::Value>,
) -> Result<(), String> {
    let mut candidates = Vec::new();
    let mut total = 0;
    // Counts cover every request subject, not only the listed examples.
    // Without observations they are absent, never zero discoveries.
    let mut counts = serde_json::Value::Null;
    if let Some(set) = observations {
        let choices: BTreeSet<_> = set
            .records()
            .iter()
            .filter(|r| r.predicate == "requests")
            .map(|r| r.subject.as_str())
            .collect();
        total = choices.len();
        let mut outcomes = BTreeMap::<String, usize>::new();
        let mut fields = BTreeSet::new();
        let mut handlers = BTreeSet::new();
        let mut conflicts = 0;
        for (i, choice) in choices.into_iter().enumerate() {
            let result = set.query(choice);
            let outcome = serde_json::to_value(&result.outcome).map_err(io_error)?;
            *outcomes
                .entry(outcome.as_str().unwrap_or_default().to_owned())
                .or_default() += 1;
            if result.outcome == Outcome::SupportedPath {
                fields.extend(result.fields.iter().copied());
            }
            handlers.extend(result.handlers.iter().copied());
            conflicts += result.conflicts.len();
            if i < 32 {
                candidates.push(serde_json::json!({
                    "query": choice,
                    "outcome": result.outcome,
                    "evidence": result.evidence.iter().map(|r| &r.id).collect::<Vec<_>>(),
                    "alternatives": result.conflicts.iter().map(|r| &r.id).collect::<Vec<_>>(),
                    "exportable": false
                }));
            }
        }
        // The cheapest missing input for the most subjects.
        let missing = outcomes.get("missing_route").copied().unwrap_or_default();
        let handler_only = outcomes.get("handler_only").copied().unwrap_or_default();
        let next = if missing == 0 && handler_only == 0 {
            serde_json::Value::Null
        } else if missing >= handler_only {
            "registration".into()
        } else {
            "access".into()
        };
        counts = serde_json::json!({
            "subjects": total,
            "outcomes": outcomes,
            "handlers": handlers.len(),
            "fields": fields.len(),
            "conflicts": conflicts,
            "withheld_exports": total,
            "omitted_examples": total.saturating_sub(candidates.len()),
            "next_observation": next
        });
    }
    let examples = candidates.len();
    let document = serde_json::json!({
        "revision": revision,
        "main_sha256": build,
        "queries": candidates,
        "total": total,
        "truncated": total > examples,
        "counts": counts,
        "trace": trace
    });
    atomic(
        &dir.join("candidates.json"),
        &serde_json::to_vec(&document).map_err(io_error)?,
    )?;
    let outcomes = match counts["outcomes"].as_object() {
        Some(map) if !map.is_empty() => map
            .iter()
            .map(|(k, v)| format!("{k} {v}"))
            .collect::<Vec<_>>()
            .join(", "),
        Some(_) => "none".into(),
        None => "not available without observations".into(),
    };
    let report = format!(
        "# Private disk discovery\n\nBuild {build}\n\nRevision {revision}\n\n\
         Examined {} items, skipped {}, failed {}.\n\n\
         Across {} distinct modules, found {} candidate function starts, \
         {} registry entries and {} global writes.\n\n\
         Validated {} observations. See candidates.json for {examples} of {total} request subjects. \
         Outcomes: {outcomes}. \
         Use explain to inspect individual evidence and conflicting records. \
         Supply matching observations to investigate missing links. \
         No candidates are approved for export.\n",
        summary.examined, summary.skipped, summary.failed, summary.modules,
        summary.functions, summary.registrations, summary.global_writes, summary.observations
    );
    atomic(&dir.join("report.md"), report.as_bytes())
}
