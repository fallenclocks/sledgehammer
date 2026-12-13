//! Check a fixed pair of RVAs against independently labelled, held-out sessions.
//! A passing comparison is an association only. See docs/COMPARISONS.md.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::is_valid_sha256;
use sledgehammer_trace::occurrence::{score, Label, Occurrences, Params, Role, Source};
use sledgehammer_trace::{has_leaf, Count, Trace};

use crate::{naming::file_sha256, recordings::Import};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: u32,
    exe_sha256: String,
    candidate_rva: u32,
    rival_rva: u32,
    criteria: Criteria,
    train: Vec<String>,
    test: Vec<String>,
    labels: Vec<Moment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Criteria {
    pub(crate) before_ms: u64,
    pub(crate) after_ms: u64,
    pub(crate) min_per_role: usize,
    pub(crate) min_score: f64,
    pub(crate) min_margin: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Origin {
    Manual,
    IndependentMarker,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Moment {
    pub(crate) trace: String,
    pub(crate) t_ms: u64,
    pub(crate) role: Role,
    pub(crate) cohort: String,
    pub(crate) source: Origin,
    #[serde(default)]
    pub(crate) uncertainty_ms: u64,
}

// Discovery and confirmation must admit exactly the same trials. Only the
// selected digests are checked for sampling and used in either calculation.
pub(crate) struct Study<'a> {
    verified: BTreeMap<&'a str, &'a Trace>,
    criteria: &'a Criteria,
    labels: &'a [Moment],
    cohorts: usize,
    pub(crate) origins: BTreeMap<&'static str, usize>,
}

pub(crate) fn valid_windows(trace: &Trace) -> bool {
    let w = u64::from(trace.window_ms);
    let leaf = has_leaf(trace);
    // The occurrence scorer counts complete slots. A duplicate or off-clock
    // window could otherwise hide a missing slot and produce a false control.
    w != 0
        && trace.windows.windows(2).all(|p| p[0].t < p[1].t)
        && trace.windows.iter().all(|win| {
            win.t % w == 0
                && win.t.checked_add(w).is_some()
                && (!leaf || win.hits.is_empty() || !win.leaf.is_empty())
                && win.leaf.iter().all(|&(rva, n)| rva != 0 && n != 0)
        })
}

pub(crate) fn prepare<'a>(
    found: &'a Import,
    schema: u32,
    exe: &str,
    c: &'a Criteria,
    ids: impl Iterator<Item = &'a String>,
    labels: &'a [Moment],
) -> Result<Study<'a>, String> {
    if schema != 1 || !is_valid_sha256(exe) || found.exe_sha256.as_deref() != Some(exe) {
        return Err("need schema 1 and the selected EXE digest".into());
    }
    if c.before_ms == 0
        || c.after_ms == 0
        || c.min_per_role < 5
        || !(0.0 < c.min_score && c.min_score <= 1.0)
        || !(0.0 < c.min_margin && c.min_margin <= 2.0)
    {
        return Err(
            "need positive spans, min_per_role >= 5, min_score in (0,1], min_margin in (0,2]"
                .into(),
        );
    }

    // Pairwise overlap checks and the number of cohorts retained per RVA.
    if labels.len() > 4096 {
        return Err("at most 4096 labels".into());
    }
    let verified: BTreeMap<_, _> = found
        .verified()
        .filter(|(s, t)| {
            s.exe_sha256 == exe
                && t.exe_sha256.eq_ignore_ascii_case(exe)
                && is_valid_sha256(&s.trace_sha256)
        })
        .map(|(s, t)| (s.trace_sha256.as_str(), t))
        .collect();
    let mut seen = BTreeSet::new();
    let mut sampling = None;
    for digest in ids {
        if !seen.insert(digest) {
            return Err("duplicate trace within or across splits".into());
        }
        let trace = verified
            .get(digest.as_str())
            .ok_or("unknown or unverified trace digest")?;
        let w = u64::from(trace.window_ms);
        if w > c.before_ms || w > c.after_ms || !valid_windows(trace) {
            return Err(
                "invalid window clock, leaf counts or spans shorter than one window".into(),
            );
        }
        let mode = (has_leaf(trace), w);
        if sampling.replace(mode).is_some_and(|prev| prev != mode) {
            return Err("mixed count types or window lengths".into());
        }
    }
    let mut origins = BTreeMap::<_, usize>::new();
    let mut cohorts = BTreeSet::new();
    for l in labels {
        if !seen.contains(&l.trace)
            || l.t_ms.checked_add(c.after_ms).is_none()
            || l.role == Role::Unknown
            || l.cohort.trim().is_empty()
            || l.cohort.len() > 128
        {
            return Err("label requires a selected trace, valid time, role and cohort".into());
        }
        let origin = match l.source {
            Origin::Manual => "manual",
            Origin::IndependentMarker => "independent_marker",
        };
        *origins.entry(origin).or_default() += 1;
        cohorts.insert((l.role, &l.cohort));
    }
    if cohorts.len() > 64 {
        return Err("at most 64 role/cohort combinations".into());
    }
    Ok(Study {
        verified,
        criteria: c,
        labels,
        cohorts: cohorts.len(),
        origins,
    })
}

impl Study<'_> {
    pub(crate) fn score(&self, ids: &[String], limit: usize) -> (Occurrences, Vec<String>) {
        let c = self.criteria;
        let mut insufficient = Vec::new();
        let sessions: Vec<_> = ids
            .iter()
            .map(|id| (id.as_str(), self.verified[id.as_str()]))
            .collect();
        let labels: Vec<_> = self
            .labels
            .iter()
            .filter(|l| ids.contains(&l.trace))
            .map(|l| Label {
                trace: l.trace.clone(),
                t_ms: l.t_ms,
                uncertainty_ms: l.uncertainty_ms,
                role: l.role,
                cohort: l.cohort.clone(),
                source: Source::Marker,
                instant: Default::default(),
                notes: None,
            })
            .collect();
        let params = Params {
            before_ms: c.before_ms,
            after_ms: c.after_ms,
            merge_ms: c.after_ms,
            min_positives: c.min_per_role,
            min_controls: c.min_per_role,
            limit,
            instant: None,
        };
        let result = score(&sessions, &labels, &params);
        if result.count != Count::Leaf {
            insufficient.push("stack_only".into());
        }
        for role in ["positive", "matched_negative", "confounder"] {
            if trials(&result, role) < c.min_per_role {
                insufficient.push(format!("too_few_{role}"));
            }
        }
        if result.trials.len() != self.cohorts {
            insufficient.push("missing_valid_cohort".into());
        }
        if sessions.len() > 1 {
            let filtered = result.trials.values().sum::<usize>() != labels.len();
            for &(id, trace) in &sessions {
                let own: Vec<_> = labels.iter().filter(|l| l.trace == id).cloned().collect();
                // Ordinarily no labels were dropped. Only rescore when we
                // cannot tell which session lost a positive or a negative.
                let matched = if filtered {
                    let one = score(&[(id, trace)], &own, &Params { limit: 0, ..params });
                    trials(&one, "positive") > 0 && trials(&one, "matched_negative") > 0
                } else {
                    own.iter().any(|l| l.role == Role::Positive)
                        && own.iter().any(|l| l.role == Role::MatchedNegative)
                };
                if !matched {
                    insufficient.push(format!("unmatched_session {id}"));
                }
            }
        }
        (result, insufficient)
    }
}

/// Evaluate the same fixed criteria on disjoint sets of verified sessions.
/// Evidence shortfalls and failed predictions are reported separately.
///
/// # Errors
/// Refuses malformed plans, split leakage, unverified inputs and mixed count types.
pub fn evaluate(found: &Import, input: &[u8]) -> Result<Value, String> {
    let plan: Plan = serde_json::from_slice(input).map_err(|e| format!("comparison plan: {e}"))?;
    if plan.candidate_rva == 0 || plan.rival_rva == 0 || plan.candidate_rva == plan.rival_rva {
        return Err("candidate and rival must be distinct nonzero RVAs".into());
    }
    let c = &plan.criteria;
    if plan.train.is_empty() || plan.test.is_empty() {
        return Err("need train and test sessions".into());
    }
    let study = prepare(
        found,
        plan.schema,
        &plan.exe_sha256,
        c,
        plan.train.iter().chain(&plan.test),
        &plan.labels,
    )?;
    let mut insufficient = Vec::new();
    let mut failed = Vec::new();
    let mut split = |name: &str, ids: &[String]| {
        // A weak rival must not disappear at the ranking cutoff.
        let (result, reasons) = study.score(ids, usize::MAX);
        for (which, rva) in [("candidate", plan.candidate_rva), ("rival", plan.rival_rva)] {
            if !ids.iter().any(|id| {
                study.verified[id.as_str()]
                    .windows
                    .iter()
                    .any(|w| w.leaf.iter().any(|&(r, n)| r == rva && n > 0))
            }) {
                insufficient.push(format!("{name}: {which}_not_observed_at_leaf"));
            }
        }
        insufficient.extend(reasons.into_iter().map(|r| format!("{name}: {r}")));
        let row = |rva| result.functions.iter().find(|f| f.rva == rva);
        let candidate = row(plan.candidate_rva);
        let rival = row(plan.rival_rva);
        let score = candidate.and_then(|f| f.score);
        // With no positive hits a rival scores at most zero. Its control
        // hits are unavailable, so report a conservative lower bound.
        let margin = score.map(|s| s - rival.and_then(|f| f.score).unwrap_or(0.0));
        if score.is_none_or(|s| s < c.min_score) {
            failed.push(format!("{name}: below_min_score"));
        }
        if margin.is_none_or(|m| m < c.min_margin) {
            failed.push(format!("{name}: below_min_margin"));
        }
        json!({
            "trace_sha256s": ids, "count": result.count, "trials": result.trials,
            "dropped": result.dropped, "candidate": candidate, "rival": rival,
            "margin": margin, "margin_is_lower_bound": margin.is_some() && rival.is_none(),
        })
    };
    let train = split("train", &plan.train);
    let test = split("test", &plan.test);
    let (verdict, reasons) = if !insufficient.is_empty() {
        ("insufficient_evidence", insufficient)
    } else if !failed.is_empty() {
        ("rejected", failed)
    } else {
        ("supported", Vec::new())
    };
    Ok(json!({
        "schema": 1, "plan_sha256": file_sha256(input), "exe_sha256": plan.exe_sha256,
        "candidate_rva": plan.candidate_rva, "rival_rva": plan.rival_rva,
        "criteria": c, "label_sources": study.origins, "train": train, "test": test,
        "verdict": verdict, "reasons": reasons,
        "scope": "Association only. Cannot establish a role, call, name or ID.",
    }))
}

fn trials(result: &Occurrences, role: &str) -> usize {
    result
        .trials
        .iter()
        .filter(|(k, _)| k.split('/').next() == Some(role))
        .map(|(_, n)| n)
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_trace::TraceWriter;

    fn fixture(reverse_test: bool, stack_test: bool) -> (Import, Value) {
        let dir = tempfile::tempdir().unwrap();
        let exe = "ab".repeat(32);
        let mut labels = vec![];
        let mut ids = vec![];
        for i in 0..2 {
            let mut writer = TraceWriter::new(Vec::new(), 100, &exe).unwrap();
            for n in 0..30 {
                let mut hits = vec![(1000 + i, 1)];
                if n % 2 == 1 {
                    let (specific, broad) = if i == 1 && reverse_test {
                        (512, 256)
                    } else {
                        (256, 512)
                    };
                    if n < 10 {
                        hits.push((specific, 1));
                    }
                    if n < 20 {
                        hits.push((broad, 1));
                    }
                }
                if stack_test && i == 1 {
                    writer.window(n * 100, 4, &mut hits).unwrap();
                } else {
                    let mut leaf = hits.clone();
                    writer
                        .window_with_leaf(n * 100, 4, &mut hits, &mut leaf)
                        .unwrap();
                }
            }
            let bytes = writer.finish().unwrap();
            std::fs::write(dir.path().join(format!("{i}.shtrace")), &bytes).unwrap();
            let id = file_sha256(&bytes);
            for n in 0..15 {
                let role = ["positive", "matched_negative", "confounder"][n / 5];
                labels.push(json!({"trace":id, "t_ms":n*200+100, "role":role,
                    "cohort":"same_context","source":"manual"}));
            }
            ids.push(id);
        }
        (
            crate::recordings::import(dir.path(), Some(&exe)),
            json!({
                "schema":1, "exe_sha256":exe, "candidate_rva":256, "rival_rva":512,
                "criteria":{"before_ms":100,"after_ms":100,"min_per_role":5,"min_score":0.5,"min_margin":0.2},
                "train":[ids[0]],"test":[ids[1]],"labels":labels,
            }),
        )
    }

    fn run(found: &Import, plan: &Value) -> Result<Value, String> {
        evaluate(found, &serde_json::to_vec(plan).unwrap())
    }

    #[test]
    fn holds_out_whole_sessions_and_checks_rival_against_worst_control() {
        let (found, plan) = fixture(false, false);
        let out = run(&found, &plan).unwrap();
        assert_eq!(out["verdict"], "supported");
        assert_eq!(out["test"]["candidate"]["score"], 1.0);
        assert_eq!(out["test"]["rival"]["score"], 0.0);
        assert_eq!(out, run(&found, &plan).unwrap());
        let (found, plan) = fixture(true, false);
        let out = run(&found, &plan).unwrap();
        assert_eq!(out["train"]["margin"], 1.0);
        assert_eq!(out["test"]["margin"], -1.0);
        assert_eq!(out["verdict"], "rejected");
    }

    #[test]
    fn minimum_applies_after_filtering_in_each_split() {
        let (found, mut plan) = fixture(false, false);
        plan["labels"][29]["uncertainty_ms"] = json!(101);
        let out = run(&found, &plan).unwrap();
        assert_eq!(out["verdict"], "insufficient_evidence");
        assert_eq!(out["test"]["dropped"]["uncertain"], 1);
        assert_eq!(out["reasons"], json!(["test: too_few_confounder"]));
    }

    #[test]
    fn refuses_leakage_untrusted_labels_and_mixed_counts() {
        let (found, plan) = fixture(false, false);
        for (key, val) in [
            ("/test/0", plan["train"][0].clone()),
            ("/test/0", json!("ef".repeat(32))),
            ("/labels/0/trace", json!("ef".repeat(32))),
            ("/labels/0/source", json!("detector")),
            ("/labels/0/t_ms", json!(u64::MAX)),
            ("/criteria/min_per_role", json!(1)),
            ("/rival_rva", json!(256)),
            ("/exe_sha256", json!("ef".repeat(32))),
        ] {
            let mut invalid = plan.clone();
            *invalid.pointer_mut(key).unwrap() = val;
            assert!(run(&found, &invalid).is_err(), "{key}");
        }
        let (found, plan) = fixture(false, true);
        assert!(run(&found, &plan).unwrap_err().contains("mixed count"));
    }
}
