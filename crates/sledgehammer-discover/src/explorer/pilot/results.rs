//! Attach paired, blinded proposals only to the exact study that produced them.
use super::{file_sha256, function_key, study, Import, ModuleIndex, Project, Subject};
use crate::audit::{Claim, Proposal};
use crate::explorer::Sink;
use crate::{project, recordings::Summary, worker};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(in crate::explorer) fn cache_path(project: &Project, summary: &Summary) -> PathBuf {
    let key =
        file_sha256(format!("pilot-v1:{}:{}", project.revision, summary.import_sha256).as_bytes());
    Path::new("pilots").join(format!("{key}.json"))
}

pub(in crate::explorer) fn load(out: &Path, path: &Path) -> Result<Option<Vec<u8>>, String> {
    match project::read_private(out, path, 16 << 20) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot load naming pilot: {e}")),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    id: String,
    status: Claim,
    label: Option<String>,
    tags: Vec<String>,
    support: Vec<String>,
    against: Vec<String>,
    reason: String,
    alternative: String,
    next_check: String,
}
fn valid_text(s: &str, limit: usize) -> bool {
    !s.trim().is_empty() && s.chars().count() <= limit && !s.chars().any(char::is_control)
}
impl Answer {
    fn check(&self, subject: &Subject, context: bool) -> Result<(), String> {
        if self.id != subject.id {
            return Err("answers missing, duplicated or out of order".into());
        }
        worker::validate_proposal(&Proposal {
            subject: self.id.clone(),
            status: self.status,
            label: self.label.clone(),
            tags: self.tags.clone(),
            support: self.support.clone(),
            against: self.against.clone(),
            alternative: Some(self.alternative.clone()),
            next_check: Some(self.next_check.clone()),
            signature: None,
            fields: vec![],
        })?;
        if !valid_text(&self.reason, 400)
            || !valid_text(&self.alternative, 200)
            || !valid_text(&self.next_check, 200)
            || (self.status != Claim::Unknown
                && !self.label.as_deref().is_some_and(|s| valid_text(s, 80)))
            || self.tags.iter().any(|s| !valid_text(s, 32))
        {
            return Err("missing or invalid proposal text".into());
        }
        let mut seen = BTreeSet::new();
        for id in self.support.iter().chain(&self.against) {
            if !seen.insert(id)
                || !subject
                    .evidence
                    .iter()
                    .any(|f| &f.id == id && (context || id.starts_with('D')))
            {
                return Err("citation repeated or unavailable to this evaluator".into());
            }
        }
        if self.status == Claim::InferredRole
            && !subject.evidence.iter().any(|f| {
                f.id.starts_with('D') && f.kind != "static" && self.support.contains(&f.id)
            })
        {
            return Err("a role needs specific direct support beyond counts".into());
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Time {
    direct: u64,
    context: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Results {
    schema: String,
    digest: String,
    per_group: usize,
    model: String,
    effort: String,
    elapsed_seconds: Time,
    direct: Vec<Answer>,
    context: Vec<Answer>,
}

fn counts(arm: &[Answer]) -> Value {
    let count = |claim| arm.iter().filter(|a| a.status == claim).count();
    json!({"inferred_role":count(Claim::InferredRole),"subsystem_only":count(Claim::SubsystemOnly),"unknown":count(Claim::Unknown)})
}

pub(in crate::explorer) fn emit(
    sink: &mut Sink<'_>,
    active: &Project,
    main: &ModuleIndex,
    import: &Import,
    bytes: &[u8],
) -> Result<Value, String> {
    let results: Results =
        serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
            .map_err(|e| format!("invalid pilot results: {e}"))?;
    if results.schema != "sledgehammer.pilot-results/1"
        || !valid_text(&results.model, 100)
        || !valid_text(&results.effort, 32)
    {
        return Err("invalid naming pilot metadata".into());
    }
    let study = study(active, main, import, results.per_group)?;
    let n = study.subjects.len();
    if results.digest != study.digest()? || results.direct.len() != n || results.context.len() != n
    {
        return Err(
            "pilot results incomplete or for a different study, rerun pilot-prepare".into(),
        );
    }
    let mut cohorts = BTreeMap::new();
    for ((s, d), c) in study
        .subjects
        .iter()
        .zip(&results.direct)
        .zip(&results.context)
    {
        for (arm, answer) in [("direct", d), ("context", c)] {
            answer
                .check(s, arm == "context")
                .map_err(|e| format!("pilot {} {arm}: {e}", s.id))?;
        }
        *cohorts.entry(s.cohort).or_insert(0usize) += 1;
        let mut detail = json!(s);
        detail["direct"] = json!(d);
        detail["context"] = json!(c);
        let key = function_key(s.rva.0);
        let fallback = format!("Unknown · {}", s.id);
        let status = crate::explorer::word(&json!(c.status));
        sink.row(
            "pilot",
            &main.sha256,
            &format!("pilot:{}", s.id),
            c.label.as_deref().unwrap_or(&fallback),
            "model",
            &format!("suggestion withheld {} {status}", s.cohort),
            if s.stack { "leaf stack" } else { "leaf" },
            detail,
            vec![key.clone()],
        )?;
        sink.suggestions.insert(
            key,
            json!({"id":s.id,"status":c.status,"label":c.label,"tags":c.tags}),
        );
    }
    let digest = file_sha256(&serde_json::to_vec(&results).map_err(crate::explorer::error)?);
    Ok(
        json!({"digest":digest,"subjects":n,"cohorts":cohorts,"population":study.population,
        "model":results.model,"effort":results.effort,"elapsed_seconds":results.elapsed_seconds,
        "arms":{"direct":counts(&results.direct),"context":counts(&results.context)}}),
    )
}
