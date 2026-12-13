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
    let project = Project::open(out)?;
    let summary = saved_import(out, &project)?.ok_or("run with --recordings first")?;
    let entry = || project::read_private(out, Path::new("report.html"), 1 << 20).map_err(error);
    let current = entry()?;
    let (name, digest) = std::str::from_utf8(&current)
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
    let dir = Path::new("reports").join(name);
    let load = |file: &str, expected: &str, cap| -> Result<Vec<u8>, String> {
        let data = project::read_private(out, &dir.join(file), cap).map_err(error)?;
        if file_sha256(&data) != expected {
            return Err("investigation digest mismatch".into());
        }
        Ok(data)
    };
    let m: Value =
        serde_json::from_slice(&load("manifest.json", digest, 64 << 20)?).map_err(error)?;
    let info = &m["investigation"];
    if m["build"] != project.main_sha256
        || m["revision"] != project.revision
        || m["import"]["import_sha256"] != summary.import_sha256
        || info.is_null()
    {
        return Err("stale or missing investigation. Refresh with --recordings".into());
    }
    let positions = info["rvas"].as_array().ok_or("missing positions")?;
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
    let mut items = Vec::new();
    let mut offset = 0;
    let pages = m["pages"].as_array().ok_or("missing pages")?;
    for page in pages.iter().filter(|p| p["kind"] == "investigation") {
        let n = page["count"]
            .as_u64()
            .filter(|&n| n <= 2000)
            .ok_or("invalid page size")? as usize;
        if offset < end && offset + n > start {
            let file = page["file"]
                .as_str()
                .filter(|s| {
                    s.strip_suffix(".js")
                        .is_some_and(|v| v.parse::<usize>().is_ok())
                })
                .ok_or("invalid page")?;
            let bytes = load(
                file,
                page["sha256"].as_str().ok_or("missing digest")?,
                4 << 20,
            )?;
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
            for i in start.max(offset)..end.min(offset + n) {
                let row = &rows[i - offset];
                let r = positions[i].as_u64().ok_or("invalid position")?;
                if row["module"] != project.main_sha256
                    || row["kind"] != "investigation"
                    || row["detail"]["id"] != format!("{}+0x{r:X}", project.main_sha256)
                {
                    return Err("wrong investigation subject".into());
                }
                items.push(row["detail"].clone());
            }
        }
        offset += n;
    }
    if offset != positions.len()
        || items.len() != end - start
        || entry()? != current
        || Project::open(out)?.revision != project.revision
        || saved_import(out, &project)?.as_ref() != Some(&summary)
    {
        return Err("incomplete or changed investigation".into());
    }
    Ok(
        json!({"schema":"sledgehammer.investigation/1","build":project.main_sha256,"revision":project.revision,
        "import_sha256":summary.import_sha256,"total":positions.len(),"items":items,
        "next":(function.is_none() && end<positions.len()).then(||format!("{digest}:{end}")),
        "scope":"Activity and topic cues only. Verify outcomes independently. No role or signature is certified."}),
    )
}
