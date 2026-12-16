//! Local, digest-pinned independent review batches. Only validated exports are combined.
use super::{decode, export_review, file_sha256};
use crate::{inventory::open_file, project::Project};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    schema: String,
    batches: Vec<Batch>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    selection: String,
    selection_sha256: String,
    review: String,
    review_sha256: String,
}

pub(super) fn bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    let root = path.ancestors().last().ok_or("invalid review path")?;
    let file = open_file(root, path.strip_prefix(root).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err("review set size limit exceeded".into());
    }
    Ok(bytes)
}

pub(super) fn export(
    path: &Path,
    index: &[u8],
    project: &Path,
    exe: &[u8],
    names: Option<&[u8]>,
) -> Result<Value, String> {
    let set: Index = decode(index)?;
    if set.schema != "sledgehammer.review-set/1" || !(2..=64).contains(&set.batches.len()) {
        return Err("expected a review set with 2 to 64 batches".into());
    }
    let dir = path.parent().ok_or("missing review set directory")?;
    let mut files = BTreeSet::new();
    let mut remaining = 64 * 1024 * 1024;
    let mut pinned = |name: &str, hash: &str| -> Result<Vec<u8>, String> {
        if name.len() > 128
            || !name
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            || name.ends_with('.')
            || !files.insert(name.to_ascii_lowercase())
        {
            return Err("expected unique adjacent review filenames".into());
        }
        let data = bounded(&dir.join(name), remaining.min(16 * 1024 * 1024))?;
        remaining -= data.len() as u64;
        if file_sha256(&data) != hash {
            return Err("review set member digest mismatch".into());
        }
        Ok(data)
    };
    let revision = Project::open(project)?.revision;
    let mut seen = BTreeSet::new();
    let mut previous = BTreeMap::new();
    let mut merged = json!({"candidates":[],"approved":[],"rejected":[]});
    for b in set.batches {
        let selection = pinned(&b.selection, &b.selection_sha256)?;
        let review = pinned(&b.review, &b.review_sha256)?;
        let mut result = export_review(project, exe, &selection, &review, names)?;
        let input: Value = decode(&selection)?;
        let decisions: Value = decode(&review)?;
        if result["revision"] != revision
            || decisions["decisions"]
                .as_array()
                .ok_or("missing decisions")?
                .len()
                != input["entries"].as_array().ok_or("missing entries")?.len()
        {
            return Err("inconsistent revision or incomplete batch decisions".into());
        }
        for prior in input["previous"].as_array().into_iter().flatten() {
            let key = prior["id"].as_str().ok_or("invalid prior ID")?;
            if previous
                .insert(key.to_owned(), prior.clone())
                .is_some_and(|old| old != *prior)
            {
                return Err("inconsistent previous metadata".into());
            }
        }
        for entry in input["entries"].as_array().ok_or("missing entries")? {
            let key = entry["id"].as_str().ok_or("invalid review ID")?;
            if !seen.insert(key.to_owned()) {
                return Err("duplicate ID across review batches".into());
            }
        }
        for key in ["candidates", "approved", "rejected"] {
            merged[key]
                .as_array_mut()
                .ok_or("invalid batch")?
                .append(result[key].as_array_mut().ok_or("invalid export")?);
        }
    }
    // A baseline in another batch must still tighten the approval for this key.
    for (key, (entry, decision)) in super::decisions(&merged)? {
        if let Some(old) = previous.get(key) {
            if old["kind"] != entry["kind"]
                || old["contract_revision"].as_u64() > decision["contract_revision"].as_u64()
            {
                return Err("approval conflicts with previous metadata from another batch".into());
            }
        }
    }
    if Project::open(project)?.revision != revision {
        return Err("project changed during review set export".into());
    }
    Ok(merged)
}
