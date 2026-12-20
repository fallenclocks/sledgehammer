//! Owner-local comparison of saved locator assessments. Never emits individual results.
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use sledgehammer_discover::goals::GoalStatus;
use sledgehammer_scan::{is_valid_sha256, TargetKind};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::Read,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    schema: String,
    build: String,
    installation_digest: String,
    active_review_seconds: Option<u64>,
    answers: Vec<Answer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Answer {
    goal_id: String,
    kind: TargetKind,
    expected: Expected,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Expected {
    MainRva(u32),
    FieldOffset(u32),
    Absent,
}

// Only consume the scoring projection. Descriptive and preview data carry no authority.
#[derive(Deserialize)]
struct Inventory {
    schema: String,
    build: String,
    installation_digest: String,
    goals: usize,
    patch_hypotheses: usize,
    rows: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    goal_id: String,
    kind: TargetKind,
    module_id: String,
    module_sha256: String,
    installation_digest: String,
    owner_review: String,
    activated: bool,
    #[serde(flatten)]
    assessment: Assessment,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Assessment {
    PatchHypothesis {
        approved: bool,
    },
    Current {
        status: GoalStatus,
        verification: bool,
        structurally_reviewed: bool,
        package_preview_eligible: bool,
        blocked_by: Vec<String>,
        withheld_reason: Option<String>,
        candidate_rva: Option<u32>,
        field_offset: Option<u32>,
        field_writer_verified: bool,
    },
}

fn read<T: DeserializeOwned>(path: &str) -> Option<T> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > LIMIT {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

pub(crate) fn run(args: &[String]) -> Option<Value> {
    let [a, b, c, d] = args else { return None };
    match (a.as_str(), c.as_str()) {
        ("--inventory", "--key") => score(read(b)?, read(d)?),
        ("--key", "--inventory") => score(read(d)?, read(b)?),
        _ => None,
    }
}

fn score(inv: Inventory, key: Key) -> Option<Value> {
    if inv.schema != "sledgehammer.capabilities/1"
        || key.schema != "sledgehammer.capability-answers/1"
        || !is_valid_sha256(&inv.build)
        || !is_valid_sha256(&inv.installation_digest)
        || inv.build != key.build
        || inv.installation_digest != key.installation_digest
    {
        return None;
    }
    let mut current = HashMap::new();
    let mut patches = HashSet::new();
    for row in inv.rows {
        if row.goal_id.trim().is_empty()
            || row.module_id != "main"
            || row.module_sha256 != inv.build
            || row.installation_digest != inv.installation_digest
            || row.activated
        {
            return None;
        }
        match row.assessment {
            Assessment::PatchHypothesis { approved } => {
                if approved || row.owner_review != "required" || !patches.insert(row.goal_id) {
                    return None;
                }
            }
            Assessment::Current {
                status,
                verification,
                structurally_reviewed,
                package_preview_eligible,
                blocked_by,
                withheld_reason,
                candidate_rva,
                field_offset,
                field_writer_verified,
            } => {
                let field = row.kind == TargetKind::FieldOffset;
                if field && candidate_rva.is_some()
                    || !field && field_offset.is_some()
                    || !matches!(row.owner_review.as_str(), "required" | "model" | "reviewed")
                {
                    return None;
                }
                let usable = status == GoalStatus::Approved
                    && row.owner_review == "reviewed"
                    && verification
                    && structurally_reviewed
                    && package_preview_eligible
                    && blocked_by.is_empty()
                    && withheld_reason.is_none()
                    && (!field || field_writer_verified);
                let location = if usable {
                    candidate_rva.or(field_offset)
                } else {
                    None
                };
                if current
                    .insert(row.goal_id, (row.kind, status, location))
                    .is_some()
                {
                    return None;
                }
            }
        }
    }
    if current.len() != inv.goals || patches.len() != inv.patch_hypotheses {
        return None;
    }
    let mut seen = HashSet::new();
    let (mut correct, mut wrong, mut held, mut missing, mut correctly_absent) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for answer in key.answers {
        let expected = match answer.expected {
            Expected::Absent => None,
            Expected::MainRva(n) if answer.kind != TargetKind::FieldOffset => Some(n),
            Expected::FieldOffset(n) if answer.kind == TargetKind::FieldOffset => Some(n),
            _ => return None,
        };
        if answer.goal_id.trim().is_empty() || !seen.insert(answer.goal_id.clone()) {
            return None;
        }
        let actual = match current.remove(&answer.goal_id) {
            Some((kind, _, _)) if kind != answer.kind => return None,
            Some((_, GoalStatus::Held, _)) => {
                held += 1;
                continue;
            }
            Some((_, _, location)) => location,
            None => None,
        };
        match (actual, expected) {
            (None, None) => correctly_absent += 1,
            (None, Some(_)) => missing += 1,
            (Some(a), Some(b)) if a == b => correct += 1,
            _ => wrong += 1,
        }
    }
    Some(
        json!({"schema":"sledgehammer.capability-score/1","correct":correct,"wrong":wrong,
        "held":held,"missing":missing,"correctly_absent":correctly_absent,"unscored":current.len(),
        "active_review_seconds":key.active_review_seconds}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Value, Value) {
        let build = "a".repeat(64);
        let digest = "b".repeat(64);
        let mut rows = Vec::new();
        let mut answers = Vec::new();
        for id in [
            "right",
            "wrong",
            "field",
            "held",
            "lead",
            "patch",
            "unknown",
            "absent",
            "unexpected",
        ] {
            let field = id == "field";
            let kind = if field { "field_offset" } else { "function" };
            let mut row = json!({"type":"current","goal_id":id,"kind":kind,"module_id":"main",
                "module_sha256":build,"installation_digest":digest,"owner_review":"reviewed",
                "activated":false,"status":"approved","verification":true,"structurally_reviewed":true,
                "package_preview_eligible":true,"blocked_by":[],"withheld_reason":null,
                "candidate_rva":(!field).then_some(123456),"field_offset":field.then_some(0),
                "field_writer_verified":field});
            match id {
                "held" => row["status"] = json!("held"),
                "lead" => row["owner_review"] = json!("model"),
                "patch" => {
                    row["type"] = json!("patch_hypothesis");
                    row["approved"] = json!(false);
                    row["owner_review"] = json!("required");
                }
                _ => {}
            }
            if id != "absent" {
                rows.push(row);
            }
            let expected = match id {
                "unknown" => continue,
                "absent" | "unexpected" => json!("absent"),
                "field" => json!({"field_offset":0}),
                "wrong" => json!({"main_rva":987654}),
                _ => json!({"main_rva":123456}),
            };
            answers.push(json!({"goal_id":id,"kind":kind,"expected":expected}));
        }
        (
            json!({"schema":"sledgehammer.capabilities/1","build":build,"installation_digest":digest,
            "goals":7,"patch_hypotheses":1,"rows":rows,"review_timing":{"longest_wait_ms":99999}}),
            json!({"schema":"sledgehammer.capability-answers/1","build":build,"installation_digest":digest,
            "answers":answers}),
        )
    }

    fn compare(inv: &Value, key: &Value) -> Option<Value> {
        score(
            serde_json::from_value(inv.clone()).ok()?,
            serde_json::from_value(key.clone()).ok()?,
        )
    }

    #[test]
    fn only_counts_reviewed_current_locators() {
        let (inv, mut key) = fixture();
        assert_eq!(
            compare(&inv, &key),
            Some(json!({"schema":"sledgehammer.capability-score/1",
            "correct":2,"wrong":2,"held":1,"missing":2,"correctly_absent":1,"unscored":1,
            "active_review_seconds":null}))
        );
        key["active_review_seconds"] = json!(42);
        assert_eq!(compare(&inv, &key).unwrap()["active_review_seconds"], 42);
    }

    #[test]
    fn rejects_duplicates_mismatches_and_invalid_answers() {
        let (inv, key) = fixture();
        for pointer in [
            "/build",
            "/installation_digest",
            "/rows/0/module_sha256",
            "/rows/0/installation_digest",
        ] {
            let mut stale = inv.clone();
            *stale.pointer_mut(pointer).unwrap() = json!("c".repeat(64));
            assert!(compare(&stale, &key).is_none());
        }
        let mut duplicate = inv.clone();
        duplicate["rows"][1] = inv["rows"][0].clone();
        assert!(compare(&duplicate, &key).is_none());
        let mut invalid = key.clone();
        invalid["answers"][1] = key["answers"][0].clone();
        assert!(compare(&inv, &invalid).is_none());
        invalid = key.clone();
        invalid["answers"][0]["kind"] = json!("data");
        assert!(compare(&inv, &invalid).is_none());
        invalid["answers"][0]["expected"] = json!({"field_offset":0});
        assert!(compare(&inv, &invalid).is_none());
        invalid["answers"][0]["extra"] = json!("private");
        assert!(compare(&inv, &invalid).is_none());
    }

    #[test]
    fn private_cli_redacts_failures_and_returns_nonzero_for_wrong() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("private-inventory");
        let b = dir.path().join("private-key");
        let args = [
            "score".into(),
            "--inventory".into(),
            a.display().to_string(),
            "--key".into(),
            b.display().to_string(),
        ];
        let (inv, key) = fixture();
        std::fs::write(a, inv.to_string()).unwrap();
        std::fs::write(&b, key.to_string()).unwrap();
        assert_eq!(crate::cli::run(&args), Ok(1));
        std::fs::write(b, "sensitive malformed input").unwrap();
        assert_eq!(
            crate::cli::run(&args).unwrap_err(),
            "invalid private scoring inputs or mismatched pins"
        );
    }
}
