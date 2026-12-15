//! Bounded read-only access to the current private investigation queue.
//! Only verified data arrays are parsed. The viewer scripts are never run.
use super::{error, saved_import};
use crate::{
    evidence, experiment,
    naming::file_sha256,
    project::{self, Project},
    recordings,
};
use serde_json::{json, Value};
use std::path::Path;
/// Restrict the queue using recorded counts only.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum QueueFilter {
    #[default]
    /// Keep every location.
    All,
    /// Sampled in at least two sessions.
    MultipleSessions,
    /// Leaf hits in at least two windows.
    RepeatedWindows,
    /// At least one typed observation.
    WithObservations,
    /// Explicitly zero typed observations.
    WithoutObservations,
}
/// Numeric ordering of the verified queue, with missing counts last.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum QueueSort {
    #[default]
    /// Original report order.
    Recommended,
    /// Most leaf hits first.
    Leaf,
    /// Most leaf windows first.
    Windows,
    /// Most stack hits first.
    Stack,
    /// Most sampled sessions first.
    Sessions,
    /// Most typed observations first.
    Typed,
    /// Lowest relative address first.
    Address,
}

/// Compare a frozen pair of candidates against this project's current recordings.
///
/// # Errors
/// Refuses a stale import, changed revision, unverified split or invalid plan.
pub fn compare(out: &Path, folder: &Path, plan: &[u8]) -> Result<Value, String> {
    with_recordings(out, folder, |found| experiment::evaluate(found, plan))
}

/// Rank training trials from the same verified import as the report.
/// # Errors
/// Reject stale projects, changed imports or invalid training plans.
pub fn discover(out: &Path, folder: &Path, plan: &[u8]) -> Result<Value, String> {
    with_recordings(out, folder, |found| {
        crate::differential::discover(found, plan, 20)
    })
}

fn with_recordings(
    out: &Path,
    folder: &Path,
    evaluate: impl FnOnce(&recordings::Import) -> Result<Value, String>,
) -> Result<Value, String> {
    let active = Project::open(out)?;
    let summary = saved_import(out, &active)?.ok_or("run with --recordings first")?;
    let found = recordings::import(folder, Some(&active.main_sha256));
    if summary.import_sha256 != file_sha256(&recordings::records(&found)) {
        return Err("comparison recordings differ from active import".into());
    }
    let result = evaluate(&found)?;
    if Project::open(out)?.revision != active.revision
        || saved_import(out, &active)?.as_ref() != Some(&summary)
    {
        return Err("comparison inputs changed".into());
    }
    Ok(result)
}

fn marker(current: &[u8]) -> Result<(&str, &str), String> {
    let (name, digest) = std::str::from_utf8(current)
        .map_err(error)?
        .trim_end()
        .lines()
        .next_back()
        .and_then(|s| s.strip_prefix("<!-- sledgehammer-report "))
        .and_then(|s| s.strip_suffix(" -->"))
        .and_then(|s| s.split_once(' '))
        .filter(|(n, _)| {
            n.starts_with("snapshot-")
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .ok_or("refresh the report with --recordings to prepare investigations")?;
    Ok((name, digest))
}

/// The verified report pointer, without private manifest fields.
pub struct Publication {
    /// Digest of the entry including the immutable snapshot name and manifest digest.
    pub entry_sha256: String,
    /// Whether the published report includes verified recording evidence.
    pub recordings: bool,
}

/// Verify the active publication independently of any leftover saved import.
/// # Errors
/// Reject stale, damaged, linked or incomplete reports. An unpublished import
/// cannot stand in for a published investigation.
pub fn publication(out: &Path, project: &Project) -> Result<Option<Publication>, String> {
    use std::io::ErrorKind;
    let entry = || project::read_private(out, Path::new("report.html"), 1 << 20);
    let current = match entry() {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            for file in [
                "recordings/summary.json",
                "recordings/sessions.jsonl",
                "recordings/harvest.json",
            ] {
                match crate::inventory::open_file(out, Path::new(file)) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    _ => return Err("unpublished recording import".into()),
                }
            }
            return Ok(None);
        }
        Err(e) => return Err(error(e)),
    };
    let (name, digest) = marker(&current)?;
    let path = Path::new("reports").join(name).join("manifest.json");
    let bytes = project::read_private(out, &path, 64 << 20).map_err(error)?;
    if file_sha256(&bytes) != digest {
        return Err("report digest mismatch".into());
    }
    let manifest: Value = serde_json::from_slice(&bytes).map_err(error)?;
    if manifest["schema"] != "sledgehammer.explorer/1"
        || manifest["build"] != project.main_sha256
        || manifest["revision"] != project.revision
        || entry().map_err(error)? != current
        || Project::open(out)?.revision != project.revision
    {
        return Err("stale report".into());
    }
    let recordings = match manifest["mode"].as_str() {
        Some("Disk only") => false,
        Some("Disk + recordings") => true,
        _ => return Err("unknown report mode".into()),
    };
    Ok(Some(Publication {
        entry_sha256: file_sha256(&current),
        recordings,
    }))
}

/// Return one build-scoped location or a bounded page of evidence, without any
/// model predictions. Refreshes invalidate cursors even on the same build.
///
/// # Errors
/// Rejects stale or malformed reports, cross-build lookups and invalid cursors.
pub fn query(
    out: &Path,
    function: Option<&str>,
    cursor: Option<&str>,
    limit: usize,
) -> Result<Value, String> {
    if !(1..=16).contains(&limit) || (function.is_some() && cursor.is_some()) {
        return Err("choose function or cursor and a limit of 1–16".into());
    }
    let report = Report::open(out)?;
    let project = &report.project;
    let positions = report.positions();
    let digest = &report.digest;
    let start = if let Some(key) = function {
        let r = evidence::function_key(key, &project.main_sha256).map_err(|e| e.to_string())?;
        positions
            .iter()
            .position(|v| v == r)
            .ok_or("not an unnamed leaf location in this queue")?
    } else if let Some(c) = cursor {
        let (token, offset) = c.split_once(':').ok_or("invalid cursor")?;
        if token != digest {
            return Err("stale investigation cursor".into());
        }
        let pos = offset.parse::<usize>().map_err(error)?;
        if pos >= positions.len() {
            return Err("cursor outside queue".into());
        }
        pos
    } else {
        0
    };
    let end = positions
        .len()
        .min(start + if function.is_some() { 1 } else { limit });

    report.packet(
        &(start..end).collect::<Vec<_>>(),
        positions.len(),
        (function.is_none() && end < positions.len()).then(|| format!("{digest}:{end}")),
        &|| false,
    )
}

fn checked(
    out: &Path,
    dir: &Path,
    file: &str,
    expected: &str,
    cap: u64,
) -> Result<Vec<u8>, String> {
    let data = project::read_private(out, &dir.join(file), cap).map_err(error)?;
    if file_sha256(&data) != expected {
        return Err("investigation digest mismatch".into());
    }
    Ok(data)
}

struct Report<'a> {
    out: &'a Path,
    project: Project,
    summary: recordings::Summary,
    current: Vec<u8>,
    digest: String,
    dir: std::path::PathBuf,
    manifest: Value,
}
impl<'a> Report<'a> {
    fn open(out: &'a Path) -> Result<Self, String> {
        let project = Project::open(out)?;
        let summary = saved_import(out, &project)?.ok_or("run with --recordings first")?;
        let entry = || project::read_private(out, Path::new("report.html"), 1 << 20).map_err(error);
        let current = entry()?;
        let (name, digest) = marker(&current)?;
        let dir = Path::new("reports").join(name);

        let m: Value =
            serde_json::from_slice(&checked(out, &dir, "manifest.json", digest, 64 << 20)?)
                .map_err(error)?;
        let info = &m["investigation"];
        if m["build"] != project.main_sha256
            || m["revision"] != project.revision
            || m["import"]["import_sha256"] != summary.import_sha256
            || info.is_null()
        {
            return Err("stale or missing investigation. Refresh with --recordings".into());
        }

        info["rvas"].as_array().ok_or("missing positions")?;
        Ok(Self {
            out,
            project,
            summary,
            digest: digest.to_owned(),
            current,
            dir,
            manifest: m,
        })
    }
    fn positions(&self) -> &[Value] {
        self.manifest["investigation"]["rvas"]
            .as_array()
            .expect("validated positions")
    }

    // The same page boundaries, envelope and subject checks apply to ordinary
    // queries, the initial scan, and the selected rows on a cache hit.
    fn visit(
        &self,
        selected: Option<&[usize]>,
        cancelled: &dyn Fn() -> bool,
        mut receive: impl FnMut(usize, u64, &Value) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut offset = 0usize;
        let mut scanned = 0usize;
        let positions = self.positions();
        let pages = self.manifest["pages"].as_array().ok_or("missing pages")?;
        for page in pages.iter().filter(|p| p["kind"] == "investigation") {
            if cancelled() {
                return Err("Cancelled".into());
            }
            let n = page["count"]
                .as_u64()
                .filter(|&n| n <= 2000)
                .ok_or("invalid page size")? as usize;
            let end = offset
                .checked_add(n)
                .filter(|&end| end <= positions.len())
                .ok_or("invalid page range")?;
            if selected.is_none_or(|ids| ids.iter().any(|id| (offset..end).contains(id))) {
                let file = page["file"]
                    .as_str()
                    .filter(|s| {
                        s.strip_suffix(".js")
                            .is_some_and(|v| v.parse::<usize>().is_ok())
                    })
                    .ok_or("invalid page")?;
                let bytes = checked(
                    self.out,
                    &self.dir,
                    file,
                    page["sha256"].as_str().ok_or("missing digest")?,
                    4 << 20,
                )?;
                scanned += bytes.len();
                if scanned > 256 << 20 {
                    return Err("Investigation scan exceeds 256 MiB".into());
                }
                let rows: Vec<Value> = serde_json::from_slice(
                    bytes
                        .strip_prefix(b"window.receive(")
                        .and_then(|b| b.strip_suffix(b");"))
                        .ok_or("invalid envelope")?,
                )
                .map_err(error)?;
                if rows.len() != n {
                    return Err("incomplete page".into());
                }

                for (i, row) in (offset..end).zip(rows) {
                    if selected.is_some_and(|ids| !ids.contains(&i)) {
                        continue;
                    }
                    let r = positions[i].as_u64().ok_or("invalid position")?;
                    if row["module"] != self.project.main_sha256
                        || row["kind"] != "investigation"
                        || row["detail"]["id"] != format!("{}+0x{r:X}", self.project.main_sha256)
                    {
                        return Err("wrong investigation subject".into());
                    }
                    receive(i, r, &row["detail"])?;
                }
            }
            offset = end;
        }
        if offset != positions.len() {
            return Err("incomplete or changed investigation".into());
        }
        Ok(())
    }

    fn packet(
        &self,
        ids: &[usize],
        total: usize,
        next: Option<String>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Value, String> {
        let mut items = vec![Value::Null; ids.len()];
        self.visit(Some(ids), cancelled, |i, _, detail| {
            let slot = ids
                .iter()
                .position(|id| *id == i)
                .ok_or("missing position")?;
            items[slot] = detail.clone();
            Ok(())
        })?;
        let project = &self.project;
        if items.iter().any(Value::is_null)
            || project::read_private(self.out, Path::new("report.html"), 1 << 20).map_err(error)?
                != self.current
            || Project::open(self.out)?.revision != project.revision
            || saved_import(self.out, project)?.as_ref() != Some(&self.summary)
        {
            return Err("incomplete or changed investigation".into());
        }
        if cancelled() {
            return Err("Cancelled".into());
        }
        Ok(
            json!({"schema":"sledgehammer.investigation/1","build":project.main_sha256,"revision":project.revision,
        "report_sha256":file_sha256(&self.current),"import_sha256":self.summary.import_sha256,"total":total,"items":items,
        "next":next,"scope":"Activity and topic cues only. Verify outcomes independently. No role or signature is certified."}),
        )
    }
}

#[derive(Debug)]
struct Counts {
    address: u64,
    leaf: Option<u64>,
    windows: Option<u64>,
    stack: Option<u64>,
    sessions: Option<u64>,
    typed: Option<u64>,
}
impl Counts {
    fn matches(&self, filter: QueueFilter) -> bool {
        match filter {
            QueueFilter::All => true,
            QueueFilter::MultipleSessions => self.sessions >= Some(2),
            QueueFilter::RepeatedWindows => self.windows >= Some(2),
            QueueFilter::WithObservations => self.typed >= Some(1),
            QueueFilter::WithoutObservations => self.typed == Some(0),
        }
    }
    fn metric(&self, sort: QueueSort) -> Option<u64> {
        match sort {
            QueueSort::Recommended => None,
            QueueSort::Address => Some(u64::MAX - self.address),
            QueueSort::Leaf => self.leaf,
            QueueSort::Windows => self.windows,
            QueueSort::Stack => self.stack,
            QueueSort::Sessions => self.sessions,
            QueueSort::Typed => self.typed,
        }
    }
}

/// A single reader's compact index. Each row's vector position is its original ordinal.
#[derive(Default)]
pub struct QueueIndex {
    identity: Option<(std::path::PathBuf, String, String, String, String, String)>,
    rows: Vec<Counts>,
}

/// Query a globally sorted and filtered queue. No page payloads are cached.
///
/// # Errors
/// Rejects invalid offsets, cancellation, excessive scans and stale or damaged data.
pub fn queue(
    out: &Path,
    index: &mut QueueIndex,
    filter: QueueFilter,
    sort: QueueSort,
    offset: usize,
    limit: usize,
    cancelled: &dyn Fn() -> bool,
) -> Result<Value, String> {
    if !(1..=16).contains(&limit) || !offset.is_multiple_of(limit) {
        return Err("Invalid investigation page".into());
    }
    let report = Report::open(out)?;
    if report.positions().len() > 500_000 {
        return Err("Investigation scan exceeds 500,000 locations".into());
    }
    let identity = (
        out.to_owned(),
        report.project.main_sha256.clone(),
        report.project.revision.clone(),
        report.digest.clone(),
        file_sha256(&report.current),
        report.summary.import_sha256.clone(),
    );
    let mut fresh = Vec::new();
    let rebuild = index.identity.as_ref() != Some(&identity);
    let rows = if rebuild {
        report.visit(None, cancelled, |_, address, v| {
            let s = &v["sampling"];
            let number = |n: &Value| {
                if n.is_null() {
                    Ok(None)
                } else {
                    n.as_u64().map(Some).ok_or("invalid investigation count")
                }
            };
            fresh.push(Counts {
                address,
                leaf: number(&s["leaf_hits"])?,
                windows: number(&s["windows"])?,
                stack: number(&s["stack_hits"])?,
                sessions: number(&s["sampled_sessions"])?,
                typed: number(&v["typed_total"])?,
            });
            Ok(())
        })?;
        &fresh
    } else {
        &index.rows
    };
    let mut order: Vec<usize> = (0..rows.len())
        .filter(|&i| rows[i].matches(filter))
        .collect();
    if sort != QueueSort::Recommended {
        order.sort_by_key(|&i| std::cmp::Reverse(rows[i].metric(sort)));
    }
    if offset > 0 && offset >= order.len() {
        return Err("Page outside the investigation queue.".into());
    }
    let end = (offset + limit).min(order.len());
    let packet = report.packet(
        &order[offset..end],
        order.len(),
        (end < order.len()).then(String::new),
        cancelled,
    )?;
    if rebuild {
        index.identity = Some(identity);
        index.rows = fresh;
    }
    Ok(packet)
}
