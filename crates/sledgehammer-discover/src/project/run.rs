//! Coordination for a single local disk pass.
use super::{atomic, execute, io_error, stream_hash, IndexOptions, IndexSummary, Source};
use crate::inventory::{self, Entry};
use crate::observations::Observations;
use serde::Serialize;
use std::collections::BTreeSet;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

/// Per-invocation statistics, kept separate from deterministic revision facts.
#[derive(Debug, Serialize)]
pub struct RunSummary {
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
    let start = Instant::now();
    let (index, resumed) = execute(root, out, options, Some(resume), cancelled)?;
    let mut deferred = Vec::new();
    if recordings_requested {
        deferred.push("recordings".into())
    }
    if model_requested {
        deferred.push("local-model".into())
    }
    Ok(RunSummary {
        partial: index.failed > 0 || !deferred.is_empty(),
        index,
        resumed,
        deferred,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

pub(super) struct Writer(PathBuf);
impl Writer {
    pub(super) fn acquire(out: &Path) -> Result<Self, String> {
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
    entries: &[Entry],
    sources: &[Source],
    cancelled: &mut impl FnMut() -> bool,
) -> Result<(), String> {
    if inventory::scan(root, out)? != entries {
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
) -> Result<(), String> {
    let mut candidates = Vec::new();
    let mut total = 0;
    if let Some(set) = observations {
        let choices: BTreeSet<_> = set
            .records()
            .iter()
            .filter(|r| r.predicate == "requests")
            .map(|r| r.subject.as_str())
            .collect();
        total = choices.len();
        for choice in choices.into_iter().take(32) {
            let result = set.query(choice);
            candidates.push(serde_json::json!({
                "query": choice,
                "outcome": result.outcome,
                "evidence": result.evidence.iter().map(|r| &r.id).collect::<Vec<_>>(),
                "alternatives": result.conflicts.iter().map(|r| &r.id).collect::<Vec<_>>(),
                "exportable": false
            }));
        }
    }
    let examples = candidates.len();
    let document = serde_json::json!({
        "revision": revision,
        "main_sha256": build,
        "queries": candidates,
        "total": total,
        "truncated": total > examples
    });
    atomic(
        &dir.join("candidates.json"),
        &serde_json::to_vec(&document).map_err(io_error)?,
    )?;
    let report = format!(
        "# Private disk discovery\n\nBuild {build}\n\nRevision {revision}\n\n\
         Examined {} items, skipped {}, failed {}.\n\n\
         Across {} distinct modules, found {} candidate function starts, \
         {} registry entries and {} global writes.\n\n\
         Validated {} observations. See candidates.json for {examples} of {total} request subjects. \
         Use explain to inspect individual evidence and conflicting records. \
         Supply matching observations to investigate missing links. \
         No candidates are approved for export.\n",
        summary.examined, summary.skipped, summary.failed, summary.modules,
        summary.functions, summary.registrations, summary.global_writes, summary.observations
    );
    atomic(&dir.join("report.md"), report.as_bytes())
}
