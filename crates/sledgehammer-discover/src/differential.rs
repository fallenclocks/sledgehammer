//! Rank leaf RVAs on labelled training trials only. See docs/DIFFERENTIAL.md.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::is_valid_sha256;
use sledgehammer_trace::{has_leaf, occurrence::Scored};

use crate::{
    comparison::{prepare, valid_windows, Criteria, Moment},
    naming::file_sha256,
    recordings::Import,
};

// No test field, not even an optional one. Adding a rival, candidate, test
// digests and test labels turns this into a comparison plan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Plan {
    pub(crate) schema: u32,
    pub(crate) exe_sha256: String,
    pub(crate) criteria: Criteria,
    pub(crate) train: Vec<String>,
    pub(crate) labels: Vec<Moment>,
}

/// Inventory compatible recording groups without inferring any labels.
#[must_use]
pub fn readiness(found: &Import) -> Value {
    let mut groups = BTreeMap::<u32, Vec<&str>>::new();
    let mut verified = 0;
    let mut leaf = 0;
    let exe = found.exe_sha256.as_deref().filter(|s| is_valid_sha256(s));
    for (session, trace) in found.verified() {
        if Some(session.exe_sha256.as_str()) != exe
            || !trace.exe_sha256.eq_ignore_ascii_case(&session.exe_sha256)
            || !is_valid_sha256(&session.trace_sha256)
        {
            continue;
        }
        verified += 1;
        if has_leaf(trace) {
            leaf += 1;
            if valid_windows(trace) {
                groups
                    .entry(trace.window_ms)
                    .or_default()
                    .push(&session.trace_sha256);
            }
        }
    }
    for ids in groups.values_mut() {
        ids.sort_unstable();
    }
    let eligible: usize = groups.values().map(Vec::len).sum();
    let mut reasons = vec!["missing_training_labels"];
    if eligible == 0 {
        reasons.push("no_eligible_leaf_session");
    }
    json!({
        "schema": 1, "exe_sha256": exe, "verdict": "insufficient_evidence",
        "reasons": reasons, "verified_sessions": verified, "leaf_sessions": leaf,
        "eligible_sessions": eligible, "window_ms_groups": groups, "candidates": [],
    })
}

fn candidate(row: &Scored) -> Value {
    // Both denominators come from nonempty groups of at most 4096 trials.
    let rate = |hits: usize, total: usize| hits as f64 / total as f64;
    let rates: BTreeMap<_, _> = row
        .controls
        .iter()
        .map(|(key, &(hits, total))| (key, rate(hits, total)))
        .collect();
    let mut out = json!(row);
    out["positive_rate"] = json!(rate(row.positive, row.positive_trials));
    out["control_rates"] = json!(rates);
    out
}

/// Discover training associations. The control with the highest trial hit
/// rate sets the penalty, regardless of how often any function was sampled.
///
/// # Errors
/// Refuses test fields, malformed or mixed inputs and limits outside 1..=100.
pub fn discover(found: &Import, input: &[u8], limit: usize) -> Result<Value, String> {
    if !(1..=100).contains(&limit) {
        return Err("differential limit must be 1..=100".into());
    }
    let plan: Plan =
        serde_json::from_slice(input).map_err(|e| format!("differential plan: {e}"))?;
    if plan.train.is_empty() {
        return Err("need at least one training trace".into());
    }
    let study = prepare(
        found,
        plan.schema,
        &plan.exe_sha256,
        &plan.criteria,
        plan.train.iter(),
        &plan.labels,
    )?;
    // Every row: the order also weighs how often a function runs elsewhere, so one below the
    // score asked for can stand before one above it.
    let (result, reasons) = study.score(&plan.train, usize::MAX);
    let mut ranked = result
        .functions
        .iter()
        .filter(|f| reasons.is_empty() && f.score.is_some_and(|s| s >= plan.criteria.min_score));
    let candidates: Vec<_> = ranked.by_ref().take(limit).map(candidate).collect();
    let truncated = ranked.next().is_some();
    let verdict = if !reasons.is_empty() {
        "insufficient_evidence"
    } else if candidates.is_empty() {
        "no_candidates"
    } else {
        "ranked"
    };
    Ok(json!({
        "schema": 1, "exe_sha256": plan.exe_sha256, "plan_sha256": file_sha256(input),
        "criteria": plan.criteria, "train": plan.train, "label_sources": study.origins,
        "count": result.count, "trials": result.trials, "dropped": result.dropped,
        "verdict": verdict, "reasons": reasons, "candidates": candidates,
        "limit": limit, "truncated": truncated,
        "scope": "Training associations only. Test a fixed pair on independent sessions.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{comparison, recordings};
    use sledgehammer_trace::TraceWriter;

    // 15 trials, each with one preceding and two following windows. 30 is
    // repeated heavily but only in one trial. 40 tracks the confounder too.
    fn fixture() -> (Import, Value, Value) {
        let dir = tempfile::tempdir().unwrap();
        let exe = "ab".repeat(32);
        let mut plans = Vec::new();
        for i in 0..2 {
            let mut writer = TraceWriter::new(Vec::new(), 100, &exe).unwrap();
            for n in 0..45 {
                let mut hits = vec![(100 + i, 1)];
                if n % 3 != 0 {
                    if n < 15 {
                        hits.extend([(10, 2), (20, 1)]);
                    }
                    if n < 3 {
                        hits.push((30, 900));
                    }
                    if !(15..30).contains(&n) {
                        hits.push((40, 1));
                    }
                    if n < 18 {
                        hits.push((50, 1));
                    }
                }
                let mut leaf = hits.clone();
                writer
                    .window_with_leaf(n * 100, 1000, &mut hits, &mut leaf)
                    .unwrap();
            }
            let bytes = writer.finish().unwrap();
            std::fs::write(dir.path().join(format!("{i}.shtrace")), &bytes).unwrap();
            let id = file_sha256(&bytes);
            let labels: Vec<_> = (0..15).map(|n| {
                let role = ["positive", "matched_negative", "confounder"][n / 5];
                json!({"trace":id, "t_ms":n*300+100, "role":role, "cohort":"a", "source":"manual"})
            }).collect();
            plans.push(json!({
                "schema":1, "exe_sha256":exe, "train":[id], "labels":labels,
                "criteria":{"before_ms":100,"after_ms":200,"min_per_role":5,"min_score":0.5,"min_margin":0.2}
            }));
        }
        let [train, test]: [Value; 2] = plans.try_into().unwrap();
        (recordings::import(dir.path(), Some(&exe)), train, test)
    }

    fn run(found: &Import, plan: &Value, limit: usize) -> Result<Value, String> {
        discover(found, &serde_json::to_vec(plan).unwrap(), limit)
    }

    #[test]
    fn commitment_binds_the_original_training_and_requires_fresh_trials() {
        use crate::experiment::{evaluate, freeze};
        let (mut found, train, test) = fixture();
        let proposal = json!({"training":train,"hypothesis":"specific action","alternative":"any action",
            "falsifier":"no difference from confounder","candidate_rva":10,"rival_rva":40});
        let bytes = proposal.to_string();
        let mut already_seen = freeze(&found, bytes.as_bytes()).unwrap();
        already_seen["test"] = test["train"].clone();
        assert!(evaluate(&found, already_seen.to_string().as_bytes()).is_err());
        let second = found
            .sessions
            .iter()
            .position(|s| s.trace_sha256 == test["train"][0])
            .unwrap();
        let session = found.sessions.remove(second);
        let trace = found.traces.remove(second);
        let mut frozen = freeze(&found, bytes.as_bytes()).unwrap();
        found.sessions.push(session);
        found.traces.push(trace);
        frozen["test"] = test["train"].clone();
        frozen["labels"] = test["labels"].clone();
        let check = |v: &Value| evaluate(&found, v.to_string().as_bytes());
        let verdict = check(&frozen).unwrap();
        assert_eq!(verdict["verdict"], "supported");
        assert_eq!(verdict["experiment"]["commitment"], frozen["commitment"]);
        for path in [
            "/frozen/prediction/hypothesis",
            "/frozen/prediction/rival_rva",
            "/frozen/prediction/training/criteria/min_margin",
            "/labels/0/trace",
        ] {
            let mut bad = frozen.clone();
            let v = bad.pointer_mut(path).unwrap();
            *v = if path.ends_with("hypothesis") {
                json!("other")
            } else if path.ends_with("trace") {
                train["train"][0].clone()
            } else if path.ends_with("rva") {
                json!(50)
            } else {
                json!(0.01)
            };
            assert!(check(&bad).is_err(), "{path}");
        }
    }

    #[test]
    fn trial_rates_ties_limits_and_comparison_agree() {
        let (found, mut plan, test) = fixture();
        let all = run(&found, &plan, 20).unwrap();
        let rows = all["candidates"].as_array().unwrap();
        assert_eq!(all["verdict"], "ranked");
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["rva"], 10);
        assert_eq!(rows[1]["rva"], 20);
        assert_eq!(rows[2]["rva"], 50);
        assert_eq!(rows[2]["positive"], 5);
        assert_eq!(rows[2]["positive_rate"], 1.0);
        assert_eq!(rows[2]["controls"]["matched_negative/a"], json!([1, 5]));
        assert_eq!(rows[2]["control_rates"]["matched_negative/a"], 0.2);
        assert_eq!(rows[2]["score"], 0.8);
        assert_eq!(all["truncated"], false);
        let one = run(&found, &plan, 1).unwrap();
        assert_eq!(one["truncated"], true);
        assert_eq!(one["candidates"], json!([rows[0]]));
        assert_eq!(all, run(&found, &plan, 20).unwrap());

        plan["test"] = test["train"].clone();
        plan["labels"]
            .as_array_mut()
            .unwrap()
            .extend_from_slice(test["labels"].as_array().unwrap());
        plan["candidate_rva"] = json!(10);
        plan["rival_rva"] = json!(40);
        let checked = comparison::evaluate(&found, &serde_json::to_vec(&plan).unwrap()).unwrap();
        assert_eq!(checked["train"]["candidate"]["score"], rows[0]["score"]);
        assert_eq!(checked["verdict"], "supported");
    }

    /// The rest of the recording orders the functions, but the score decides who is listed.
    #[test]
    fn functions_that_run_all_the_time_move_down_but_stay_listed() {
        let (mut found, plan, _) = fixture();
        let last = found.traces[0].windows.last().unwrap().clone();
        for n in 45..245 {
            let mut w = last.clone();
            w.t = n * 100;
            w.leaf = vec![(10, 1), (20, 1), (100, 1)];
            w.hits.clone_from(&w.leaf);
            found.traces[0].windows.push(w);
        }
        let out = run(&found, &plan, 20).unwrap();
        let rows = out["candidates"].as_array().unwrap();
        let rvas: Vec<_> = rows.iter().map(|r| r["rva"].as_u64().unwrap()).collect();
        // 40 scores 0 and stands between 50 and the busy two.
        assert_eq!(rvas, [50, 10, 20]);
        assert_eq!(rows[1]["score"], 1.0);
        assert!(rows[1]["background"].as_f64().unwrap() > 0.8);
        let one = run(&found, &plan, 1).unwrap();
        assert_eq!(one["truncated"], true);
    }

    #[test]
    fn no_selection_from_holdout_or_unlabelled_import() {
        let (mut found, mut plan, test) = fixture();
        let report = readiness(&found);
        assert_eq!(
            report["window_ms_groups"]["100"].as_array().unwrap().len(),
            2
        );
        assert_eq!(report["verdict"], "insufficient_evidence");
        assert_eq!(report["candidates"], json!([]));
        let before = run(&found, &plan, 2).unwrap();
        found.traces[1].windows.clear();
        assert_eq!(before, run(&found, &plan, 2).unwrap());
        plan["test"] = test["train"].clone();
        assert!(run(&found, &plan, 2).is_err());
        plan.as_object_mut().unwrap().remove("test");
        plan["labels"][0] = test["labels"][0].clone();
        assert!(run(&found, &plan, 2).is_err());
    }

    #[test]
    fn insufficient_and_no_effect_are_different_outcomes() {
        let (mut found, plan, _) = fixture();
        for w in &mut found.traces[0].windows {
            w.leaf.retain(|&(r, _)| r >= 100);
        }
        let out = run(&found, &plan, 10).unwrap();
        assert_eq!(out["verdict"], "no_candidates");
        found.traces[0].windows.remove(44);
        let out = run(&found, &plan, 10).unwrap();
        assert_eq!(out["verdict"], "insufficient_evidence");
        assert_eq!(out["dropped"]["incomplete"], 1);
        assert_eq!(out["reasons"], json!(["too_few_confounder"]));
        assert_eq!(out["candidates"], json!([]));
        for w in &mut found.traces[0].windows {
            w.leaf.clear();
        }
        let out = run(&found, &plan, 10).unwrap();
        assert_eq!(out["reasons"][0], "stack_only");
        assert_eq!(out["candidates"], json!([]));
    }

    #[test]
    fn unmatched_session_after_exclusions_withholds_the_ranking() {
        let (found, mut plan, test) = fixture();
        plan["train"] = json!([plan["train"][0], test["train"][0]]);
        let labels = plan["labels"].as_array_mut().unwrap();
        labels.push(test["labels"][0].clone());
        labels.push(test["labels"][5].clone());
        assert_eq!(run(&found, &plan, 10).unwrap()["verdict"], "ranked");
        plan["labels"][16]["uncertainty_ms"] = json!(201);
        let out = run(&found, &plan, 10).unwrap();
        assert_eq!(out["verdict"], "insufficient_evidence");
        assert_eq!(out["trials"]["matched_negative/a"], 5);
        assert_eq!(out["dropped"]["uncertain"], 1);
        assert!(out["reasons"][0]
            .as_str()
            .unwrap()
            .starts_with("unmatched_session "));
        assert_eq!(out["candidates"], json!([]));
    }

    #[test]
    fn refuses_bad_identity_counts_clock_or_source() {
        let (mut found, plan, _) = fixture();
        for limit in [0, 101] {
            assert!(run(&found, &plan, limit).is_err());
        }
        for (key, value) in [
            ("/train", json!([plan["train"][0], plan["train"][0]])),
            ("/exe_sha256", json!("00".repeat(32))),
            ("/labels/0/source", json!("detector")),
            ("/labels/0/t_ms", json!(u64::MAX)),
            ("/criteria/after_ms", json!(99)),
        ] {
            let mut bad = plan.clone();
            *bad.pointer_mut(key).unwrap() = value;
            assert!(run(&found, &bad, 5).is_err(), "{key}");
        }
        found.traces[0].windows[1].t = 0;
        assert!(run(&found, &plan, 5).is_err());
        found.traces[0].windows[1].t = 101;
        assert!(run(&found, &plan, 5).is_err());
        found.traces[0].windows[1].t = 100;
        found.traces[0].windows[1].leaf[0].1 = 0;
        assert!(run(&found, &plan, 5).is_err());
        found.traces[0].windows[1].leaf.clear();
        assert!(run(&found, &plan, 5).is_err());
    }
}
