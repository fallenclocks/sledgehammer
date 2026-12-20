//! Freeze a falsifiable prediction before collecting test recordings.
//! The digest detects edits. Preserve it separately to audit replacement.
use crate::{
    comparison::{self, Moment},
    differential,
    naming::file_sha256,
    recordings::Import,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Prediction {
    hypothesis: String,
    alternative: String,
    falsifier: String,
    candidate_rva: u32,
    rival_rva: u32,
    training: differential::Plan,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Locked {
    prediction: Prediction,
    known_traces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    project_revision: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    schema: String,
    frozen: Locked,
    commitment: String,
    test: Vec<String>,
    labels: Vec<Moment>,
}

fn encode(v: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
}

/// Select a standalone recording import by the explicit plan's digest.
/// # Errors
/// Missing or malformed build key.
pub fn build(bytes: &[u8]) -> Result<String, String> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    [
        "/exe_sha256",
        "/training/exe_sha256",
        "/frozen/prediction/training/exe_sha256",
    ]
    .iter()
    .find_map(|key| doc.pointer(key)?.as_str())
    .filter(|s| sledgehammer_scan::is_valid_sha256(s))
    .map(str::to_owned)
    .ok_or_else(|| "missing or invalid plan build".into())
}

fn validate(found: &Import, p: &Prediction) -> Result<(), String> {
    let texts = [&p.hypothesis, &p.alternative, &p.falsifier];
    let mut unique = std::collections::BTreeSet::new();
    for s in texts {
        if s.trim().is_empty() || s.len() > 512 || !unique.insert(s.trim().to_lowercase()) {
            return Err("provide distinct short hypothesis, alternative and falsifier".into());
        }
    }
    let d = differential::discover(found, &encode(&p.training)?, 100)?;
    if p.candidate_rva == 0
        || p.rival_rva == 0
        || p.candidate_rva == p.rival_rva
        || !d["candidates"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|r| r["rva"] == p.candidate_rva))
    {
        return Err("select a ranked training candidate and a distinct rival".into());
    }
    if !found.verified().any(|(s, t)| {
        p.training.train.contains(&s.trace_sha256)
            && t.windows
                .iter()
                .any(|w| w.leaf.iter().any(|&(r, n)| r == p.rival_rva && n > 0))
    }) {
        return Err("rival absent from training leaf samples".into());
    }
    Ok(())
}

/// Create a comparison template. Only append test digests and test labels.
/// # Errors
/// Insufficient evidence, invalid rival or invalid prediction.
pub fn freeze(found: &Import, bytes: &[u8]) -> Result<Value, String> {
    freeze_scoped(found, bytes, None)
}

pub(crate) fn freeze_for_goal(
    found: &Import,
    bytes: &[u8],
    goal: &str,
    revision: &str,
) -> Result<Value, String> {
    freeze_scoped(found, bytes, Some((goal, revision)))
}

fn freeze_scoped(
    found: &Import,
    bytes: &[u8],
    scope: Option<(&str, &str)>,
) -> Result<Value, String> {
    let prediction: Prediction = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    validate(found, &prediction)?;
    let mut known_traces: Vec<_> = found
        .verified()
        .map(|(s, _)| s.trace_sha256.clone())
        .collect();
    known_traces.sort();
    let frozen = Locked {
        prediction,
        known_traces,
        goal_id: scope.map(|(goal, _)| goal.to_owned()),
        project_revision: scope.map(|(_, revision)| revision.to_owned()),
    };
    Ok(
        json!({"schema":"sledgehammer.experiment/1","commitment":file_sha256(&encode(&frozen)?),"frozen":frozen,"test":[],"labels":[]}),
    )
}

/// Check a frozen experiment or a legacy (uncommitted) schema-1 comparison.
/// # Errors
/// Reject edits, reused traces, training-label injection or invalid comparisons.
pub fn evaluate(found: &Import, bytes: &[u8]) -> Result<Value, String> {
    let doc: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if doc["schema"] == 1 {
        return comparison::evaluate(found, bytes);
    }
    evaluate_frozen(found, bytes, None).map(|(report, _, _)| report)
}

pub(crate) fn evaluate_for_goal(
    found: &Import,
    bytes: &[u8],
    goal: &str,
    revision: &str,
) -> Result<(Value, Vec<String>, String), String> {
    evaluate_frozen(found, bytes, Some((goal, revision)))
}

fn evaluate_frozen(
    found: &Import,
    bytes: &[u8],
    scope: Option<(&str, &str)>,
) -> Result<(Value, Vec<String>, String), String> {
    let mut trial: Trial = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if trial.schema != "sledgehammer.experiment/1"
        || file_sha256(&encode(&trial.frozen)?) != trial.commitment
    {
        return Err("experiment schema or commitment mismatch".into());
    }
    if let Some((goal, revision)) = scope {
        if trial.frozen.goal_id.as_deref() != Some(goal)
            || trial.frozen.project_revision.as_deref() != Some(revision)
        {
            return Err(format!("experiment was not frozen for goal '{goal}' on this project revision; freeze a new prediction before collecting test recordings"));
        }
    }
    if trial
        .test
        .iter()
        .any(|id| trial.frozen.known_traces.contains(id))
        || trial.labels.iter().any(|m| !trial.test.contains(&m.trace))
    {
        return Err("use fresh test recordings and test labels only".into());
    }
    // Serialize the typed trial before merging training labels into the test set.
    // This binds every label field, including defaulted uncertainty, to the review.
    let trial_sha256 = file_sha256(&encode(&trial)?);
    let p = trial.frozen.prediction;
    validate(found, &p)?;
    let mut plan = json!(p.training);
    plan["candidate_rva"] = json!(p.candidate_rva);
    plan["rival_rva"] = json!(p.rival_rva);
    plan["test"] = json!(trial.test);
    trial.labels.extend(p.training.labels);
    plan["labels"] = json!(trial.labels);
    let mut result = comparison::evaluate(found, &encode(&plan)?)?;
    result["experiment"] = json!({"hypothesis":p.hypothesis,"alternative":p.alternative,
        "falsifier":p.falsifier,"commitment":trial.commitment,"input_sha256":file_sha256(bytes)});
    Ok((result, trial.test, trial_sha256))
}
