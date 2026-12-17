//! Action marks importer (`sledgehammer.action-marks/1`, `S-08`).
//!
//! Reads a JSON Lines marks file written by a framework (`sledgehammer.action-marks/1`,
//! Appendix B.5), validates every action ID against a `sledgehammer.run-directions/1` file,
//! maps each trial's QPC timestamps onto the `.shtrace` clock using the trace's
//! [`QpcAnchor`] (or an explicit anchor override), enforces the five-trial minimum per role,
//! and emits a [`crate::differential::Plan`] JSON whose moments carry
//! `source: "independent_marker"` and an honest `uncertainty_ms`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::run_directions::Directions;
use sledgehammer_scan::is_valid_sha256;
use sledgehammer_trace::occurrence::Role;
use sledgehammer_trace::{QpcAnchor, Trace};

use crate::comparison::{Criteria, Moment, Origin};
use crate::differential::Plan as DifferentialPlan;

/// Schema identifier for action-marks JSONL files (Appendix B.5).
pub const ACTION_MARKS_SCHEMA: &str = "sledgehammer.action-marks/1";

/// Minimum number of independent trials required per role (matches `comparison.rs`).
pub const MIN_TRIALS_PER_ROLE: usize = 5;

/// Header line (line 1) of a `sledgehammer.action-marks/1` JSONL file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarksHeader {
    /// Must equal [`ACTION_MARKS_SCHEMA`].
    pub schema: String,
    /// Lowercase 64-hex SHA-256 of the game executable.
    pub exe_sha256: String,
    /// Performance counter ticks per second (`QueryPerformanceFrequency`).
    pub qpc_frequency: u64,
    /// Directions title or identifier (e.g. `"fable"`).
    pub directions: String,
    /// Directions schema/content version number.
    pub directions_version: u32,
    /// Producing framework identifier (e.g. `"fablex"`).
    pub origin: String,
}

/// Step kind inside a single action-mark trial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkStep {
    /// Start of the matched idle/baseline interval.
    BaselineBegin,
    /// End of the matched idle/baseline interval.
    BaselineEnd,
    /// Start of the marked action interval.
    Begin,
    /// End of the marked action interval.
    End,
}

/// One step line (line 2+) of a `sledgehammer.action-marks/1` JSONL file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkRecord {
    /// Action ID from `run-directions`.
    pub action: String,
    /// 1-based (or 0-based) trial number pairing steps belonging to one trial.
    pub trial: u32,
    /// Step within the trial.
    pub step: MarkStep,
    /// Raw `QueryPerformanceCounter` reading at the step boundary.
    pub qpc: u64,
    /// Frame counter at the step boundary.
    pub frame: u64,
}

/// Parsed `sledgehammer.action-marks/1` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionMarksFile {
    /// First-line header metadata.
    pub header: MarksHeader,
    /// Subsequent mark records in file order.
    pub records: Vec<MarkRecord>,
}

/// Options controlling differential plan generation from action marks.
#[derive(Debug, Clone, PartialEq)]
pub struct ImportMarksOptions {
    /// Pre-moment window span in milliseconds (must be `>= trace.window_ms`; default `200`).
    pub before_ms: u64,
    /// Post-moment window span in milliseconds (must be `>= trace.window_ms`; default `300`).
    pub after_ms: u64,
    /// Minimum trials required per role (must be `>= 5`; default `5`).
    pub min_per_role: usize,
    /// Minimum differential score threshold in `(0, 1]` (default `0.5`).
    pub min_score: f64,
    /// Minimum differential margin threshold in `(0, 2]` (default `0.2`).
    pub min_margin: f64,
    /// Optional explicit QPC anchor when importing an older trace that predates `qpc_anchor`.
    pub qpc_anchor: Option<QpcAnchor>,
}

impl Default for ImportMarksOptions {
    fn default() -> Self {
        Self {
            before_ms: 200,
            after_ms: 300,
            min_per_role: MIN_TRIALS_PER_ROLE,
            min_score: 0.5,
            min_margin: 0.2,
            qpc_anchor: None,
        }
    }
}

/// Summary and generated differential plan returned by [`import_marks_to_plan`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ImportMarksResult {
    /// Target action ID imported as `positive`.
    pub action: String,
    /// SHA-256 digest of the trace file used for `plan.train`.
    pub trace_sha256: String,
    /// `true` if the QPC clock anchor came directly from the trace file.
    pub trace_had_qpc_anchor: bool,
    /// Number of paired `positive` moments emitted.
    pub positive_trials: usize,
    /// Number of paired `matched_negative` moments emitted.
    pub negative_trials: usize,
    /// Number of paired `confounder` moments emitted (from competing/other actions).
    pub confounder_trials: usize,
    /// Valid `differential::Plan` JSON ready for `sledgehammer-discover differential`.
    pub plan: Value,
}

/// Parses and validates a `sledgehammer.action-marks/1` JSON Lines buffer.
///
/// # Errors
/// Returns an error if the buffer is empty, invalid UTF-8, has a malformed header or
/// record, uses the wrong schema, has an invalid executable digest, or has `qpc_frequency == 0`.
pub fn parse_action_marks(bytes: &[u8]) -> Result<ActionMarksFile, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("action marks utf8: {e}"))?;
    let mut lines = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty());

    let Some((first_idx, first_line)) = lines.next() else {
        return Err("action marks file is empty".into());
    };
    let header: MarksHeader = serde_json::from_str(first_line)
        .map_err(|e| format!("action marks header (line {}): {e}", first_idx + 1))?;
    if header.schema != ACTION_MARKS_SCHEMA {
        return Err(format!(
            "unsupported action marks schema '{}' (expected '{ACTION_MARKS_SCHEMA}')",
            header.schema
        ));
    }
    if !is_valid_sha256(&header.exe_sha256) {
        return Err(format!(
            "invalid exe_sha256 in action marks header: '{}'",
            header.exe_sha256
        ));
    }
    if header.qpc_frequency == 0 {
        return Err("action marks header qpc_frequency must be > 0".into());
    }

    let mut records = Vec::new();
    for (idx, line) in lines {
        let rec: MarkRecord = serde_json::from_str(line)
            .map_err(|e| format!("action marks record (line {}): {e}", idx + 1))?;
        if rec.action.trim().is_empty() {
            return Err(format!("empty action id on line {}", idx + 1));
        }
        records.push(rec);
    }

    Ok(ActionMarksFile { header, records })
}

#[derive(Default)]
struct TrialSpan {
    baseline_begin: Option<u64>,
    baseline_end: Option<u64>,
    begin: Option<u64>,
    end: Option<u64>,
}

fn qpc_span_to_moment_time(
    start_qpc: u64,
    end_qpc: u64,
    anchor: QpcAnchor,
    window_ms: u32,
    trace_duration_ms: u64,
) -> Result<(u64, u64), String> {
    if end_qpc < start_qpc {
        return Err(format!(
            "mark end qpc ({end_qpc}) precedes start qpc ({start_qpc})"
        ));
    }
    if anchor.frequency == 0 {
        return Err("qpc anchor frequency must be > 0".into());
    }
    let mid_qpc = start_qpc + (end_qpc - start_qpc) / 2;
    let delta_ticks = mid_qpc.checked_sub(anchor.qpc).ok_or_else(|| {
        format!(
            "mark qpc ({mid_qpc}) precedes trace qpc anchor ({})",
            anchor.qpc
        )
    })?;
    let delta_ms = (u128::from(delta_ticks) * 1000) / u128::from(anchor.frequency);
    let t_ms = anchor
        .t_ms
        .checked_add(u64::try_from(delta_ms).map_err(|_| "mark timestamp overflow")?)
        .ok_or("mark timestamp overflow")?;
    if trace_duration_ms > 0 && t_ms > trace_duration_ms {
        return Err(format!(
            "mark t_ms ({t_ms}) falls past trace end ({trace_duration_ms} ms)"
        ));
    }
    let span_ticks = end_qpc - start_qpc;
    let half_span_ms = ((u128::from(span_ticks) * 1000) / u128::from(anchor.frequency)) / 2;
    let half_span_ms = u64::try_from(half_span_ms).unwrap_or(u64::MAX);
    // Honest uncertainty: at least half the marked interval span and half a trace window.
    let uncertainty_ms = half_span_ms.max(u64::from(window_ms) / 2);
    Ok((t_ms, uncertainty_ms))
}

/// Converts a parsed [`ActionMarksFile`] + [`Directions`] + `.shtrace` bytes into a
/// validated differential [`Plan`](crate::differential::Plan) for `action_id`.
///
/// * Every action in the marks file and `action_id` itself must exist in `directions.actions`.
/// * Maps QPC timestamps onto the trace clock via `Trace::qpc_anchor()` or `opts.qpc_anchor`.
/// * Enforces the 5-trial minimum per role (`positive` and `matched_negative`, plus any
///   present `confounder` role).
/// * Emits moments with `source: Origin::IndependentMarker` and honest `uncertainty_ms`.
///
/// # Errors
/// Fails closed on unknown action IDs, mismatched executable digests, missing QPC clock
/// anchors, unpaired/out-of-range marks, or fewer than `min_per_role` (`>= 5`) trials.
pub fn import_marks_to_plan(
    marks: &ActionMarksFile,
    directions: &Directions,
    trace_bytes: &[u8],
    action_id: &str,
    opts: &ImportMarksOptions,
) -> Result<ImportMarksResult, String> {
    if opts.min_per_role < MIN_TRIALS_PER_ROLE {
        return Err(format!(
            "min_per_role must be >= {MIN_TRIALS_PER_ROLE} (got {})",
            opts.min_per_role
        ));
    }

    let valid_actions: BTreeSet<&str> = directions.actions.iter().map(|a| a.id.as_str()).collect();
    if !valid_actions.contains(action_id) {
        return Err(format!(
            "action '{action_id}' is not declared in run-directions '{}'",
            directions.game.title
        ));
    }
    for rec in &marks.records {
        if !valid_actions.contains(rec.action.as_str()) {
            return Err(format!(
                "marks file references unknown action '{}' not in run-directions '{}'",
                rec.action, directions.game.title
            ));
        }
    }

    let trace = Trace::read(trace_bytes).map_err(|e| format!("read trace: {e}"))?;
    let exe_sha = marks.header.exe_sha256.to_ascii_lowercase();
    if !trace.exe_sha256.eq_ignore_ascii_case(&exe_sha) {
        return Err(format!(
            "marks exe_sha256 ({exe_sha}) does not match trace exe_sha256 ({})",
            trace.exe_sha256
        ));
    }

    let trace_anchor = trace.qpc_anchor();
    let trace_had_qpc_anchor = trace_anchor.is_some();
    let anchor = trace_anchor
        .or(opts.qpc_anchor)
        .ok_or("trace lacks a qpc_anchor event and no --qpc-start override was supplied")?;
    if anchor.frequency != marks.header.qpc_frequency {
        return Err(format!(
            "qpc frequency mismatch: trace anchor has {} Hz vs marks header {} Hz",
            anchor.frequency, marks.header.qpc_frequency
        ));
    }

    let window_ms = trace.window_ms;
    if u64::from(window_ms) == 0 {
        return Err("trace window_ms must be > 0".into());
    }
    let before_ms = opts.before_ms.max(u64::from(window_ms));
    let after_ms = opts.after_ms.max(u64::from(window_ms));
    let duration_ms = trace.duration_ms();
    let trace_sha256 = file_sha256(trace_bytes);

    // Group steps by (action, trial).
    let mut spans: BTreeMap<(&str, u32), TrialSpan> = BTreeMap::new();
    for rec in &marks.records {
        let entry = spans.entry((rec.action.as_str(), rec.trial)).or_default();
        match rec.step {
            MarkStep::BaselineBegin => entry.baseline_begin = Some(rec.qpc),
            MarkStep::BaselineEnd => entry.baseline_end = Some(rec.qpc),
            MarkStep::Begin => entry.begin = Some(rec.qpc),
            MarkStep::End => entry.end = Some(rec.qpc),
        }
    }

    // Check if run-directions declares a wish for `action_id` (to inherit its negative/competing names).
    let wish = directions
        .wishes
        .iter()
        .find(|w| w.action.as_deref() == Some(action_id));
    let negative_cohort = wish
        .and_then(|w| w.negative.as_deref())
        .unwrap_or("idle")
        .to_owned();
    let competing_actions: BTreeSet<&str> = wish
        .map(|w| w.competing.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let mut labels: Vec<Moment> = Vec::new();
    let mut positive_trials = 0usize;
    let mut negative_trials = 0usize;
    let mut confounder_trials = 0usize;

    for ((act, trial), span) in spans {
        if act == action_id {
            if let (Some(b0), Some(b1)) = (span.baseline_begin, span.baseline_end) {
                let (t_ms, uncertainty_ms) =
                    qpc_span_to_moment_time(b0, b1, anchor, window_ms, duration_ms)
                        .map_err(|e| format!("{act} trial {trial} baseline: {e}"))?;
                labels.push(Moment {
                    trace: trace_sha256.clone(),
                    t_ms,
                    role: Role::MatchedNegative,
                    cohort: negative_cohort.clone(),
                    source: Origin::IndependentMarker,
                    uncertainty_ms,
                });
                negative_trials += 1;
            }
            if let (Some(s0), Some(s1)) = (span.begin, span.end) {
                let (t_ms, uncertainty_ms) =
                    qpc_span_to_moment_time(s0, s1, anchor, window_ms, duration_ms)
                        .map_err(|e| format!("{act} trial {trial} action: {e}"))?;
                labels.push(Moment {
                    trace: trace_sha256.clone(),
                    t_ms,
                    role: Role::Positive,
                    cohort: action_id.to_owned(),
                    source: Origin::IndependentMarker,
                    uncertainty_ms,
                });
                positive_trials += 1;
            }
        } else if competing_actions.is_empty() || competing_actions.contains(act) {
            if let (Some(s0), Some(s1)) = (span.begin, span.end) {
                let (t_ms, uncertainty_ms) =
                    qpc_span_to_moment_time(s0, s1, anchor, window_ms, duration_ms)
                        .map_err(|e| format!("competing {act} trial {trial}: {e}"))?;
                labels.push(Moment {
                    trace: trace_sha256.clone(),
                    t_ms,
                    role: Role::Confounder,
                    cohort: act.to_owned(),
                    source: Origin::IndependentMarker,
                    uncertainty_ms,
                });
                confounder_trials += 1;
            }
        }
    }

    // Enforce the five-trial minimum rule strictly (matching `comparison.rs`).
    if positive_trials < opts.min_per_role {
        return Err(format!(
            "too few positive trials for '{action_id}': got {positive_trials}, need at least {}",
            opts.min_per_role
        ));
    }
    if negative_trials < opts.min_per_role {
        return Err(format!(
            "too few matched_negative baseline trials for '{action_id}': got {negative_trials}, need at least {}",
            opts.min_per_role
        ));
    }
    if confounder_trials > 0 && confounder_trials < opts.min_per_role {
        return Err(format!(
            "too few confounder trials for '{action_id}': got {confounder_trials}, need at least {}",
            opts.min_per_role
        ));
    }

    labels.sort_by_key(|m| m.t_ms);

    let plan = DifferentialPlan {
        schema: 1,
        exe_sha256: exe_sha,
        criteria: Criteria {
            before_ms,
            after_ms,
            min_per_role: opts.min_per_role,
            min_score: opts.min_score,
            min_margin: opts.min_margin,
        },
        train: vec![trace_sha256.clone()],
        labels,
    };

    let plan_value = serde_json::to_value(&plan).map_err(|e| format!("serialize plan: {e}"))?;
    Ok(ImportMarksResult {
        action: action_id.to_owned(),
        trace_sha256,
        trace_had_qpc_anchor,
        positive_trials,
        negative_trials,
        confounder_trials,
        plan: plan_value,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{differential, recordings};
    use serde_json::json;
    use sledgehammer_trace::TraceWriter;

    fn sample_directions() -> Directions {
        let doc = json!({
            "schema": "sledgehammer.run-directions/1",
            "id": "fable-main",
            "version": 2,
            "maintained_in": "fallenclocks/fable-ext",
            "game": { "pack": "", "title": "fable", "exe": "Fable.exe" },
            "mode": "Single player",
            "start": "world",
            "states": [
                { "id": "world", "looks_like": "Hero standing in town" }
            ],
            "actions": [
                { "id": "idle", "from": "world", "to": "world", "steps": [], "settle_ms": 500 },
                { "id": "buy_item", "from": "world", "to": "world", "steps": [{ "press": "E" }], "settle_ms": 500 },
                { "id": "open_bag", "from": "world", "to": "world", "steps": [{ "press": "I" }], "settle_ms": 500 }
            ],
            "wishes": [
                {
                    "id": "economy.buy",
                    "action": "buy_item",
                    "repeats": 5,
                    "negative": "idle",
                    "competing": ["open_bag"],
                    "domain": "cap.economy",
                    "note": "Locate item purchase handler"
                }
            ]
        });
        Directions::parse(&serde_json::to_vec(&doc).unwrap()).unwrap()
    }

    fn build_marks_jsonl(exe: &str, freq: u64, base_qpc: u64, n_trials: u32) -> Vec<u8> {
        let mut lines = Vec::new();
        lines.push(
            json!({
                "schema": ACTION_MARKS_SCHEMA,
                "exe_sha256": exe,
                "qpc_frequency": freq,
                "directions": "fable",
                "directions_version": 2,
                "origin": "fablex"
            })
            .to_string(),
        );
        let ms_to_qpc = |ms: u64| base_qpc + ms * (freq / 1000);
        // Layout matches `differential.rs` test: 5 positive, 5 matched_negative, 5 confounder trials
        // spaced cleanly by 600 ms so windows never overlap.
        for t in 0..n_trials {
            let pos_ms = u64::from(t) * 600 + 200;
            let neg_ms = 3600 + u64::from(t) * 600 + 200;
            let conf_ms = 7200 + u64::from(t) * 600 + 200;

            lines.push(json!({"action": "buy_item", "trial": t + 1, "step": "baseline_begin", "qpc": ms_to_qpc(neg_ms - 40), "frame": 100 + t * 10}).to_string());
            lines.push(json!({"action": "buy_item", "trial": t + 1, "step": "baseline_end", "qpc": ms_to_qpc(neg_ms + 40), "frame": 104 + t * 10}).to_string());
            lines.push(json!({"action": "buy_item", "trial": t + 1, "step": "begin", "qpc": ms_to_qpc(pos_ms - 40), "frame": 200 + t * 10}).to_string());
            lines.push(json!({"action": "buy_item", "trial": t + 1, "step": "end", "qpc": ms_to_qpc(pos_ms + 40), "frame": 204 + t * 10}).to_string());
            lines.push(json!({"action": "open_bag", "trial": t + 1, "step": "begin", "qpc": ms_to_qpc(conf_ms - 40), "frame": 300 + t * 10}).to_string());
            lines.push(json!({"action": "open_bag", "trial": t + 1, "step": "end", "qpc": ms_to_qpc(conf_ms + 40), "frame": 304 + t * 10}).to_string());
        }
        lines.join("\n").into_bytes()
    }

    #[test]
    fn s08_imports_5_trial_marks_into_valid_differential_plan_and_refuses_4_trials() {
        let dir = tempfile::tempdir().unwrap();
        let exe = "ab".repeat(32);
        let freq = 10_000_000u64;
        let base_qpc = 900_000_000_000u64;
        let directions = sample_directions();

        // Build a synthetic trace covering 0..12_000 ms (100 ms windows) with QPC anchor at t=0.
        // Function 0x1000 fires exclusively during `buy_item` positive trials (t = 200, 800, 1400, 2000, 2600).
        // Function 0x2000 fires during both positive and confounder trials.
        let mut writer = TraceWriter::new(Vec::new(), 100, &exe).unwrap();
        writer.qpc_anchor(0, base_qpc, freq).unwrap();
        for w in 0..120u64 {
            let t = w * 100;
            let mut hits = vec![(0x9000u32, 1u32)]; // background loop
            if t < 3200 && (t % 600 == 200 || t % 600 == 300) {
                hits.push((0x1000, 5));
                hits.push((0x2000, 2));
            }
            if t >= 7200 && (t % 600 == 200 || t % 600 == 300) {
                hits.push((0x2000, 2));
            }
            let mut leaf = hits.clone();
            writer
                .window_with_leaf(t, 100, &mut hits, &mut leaf)
                .unwrap();
        }
        let trace_bytes = writer.finish().unwrap();
        std::fs::write(dir.path().join("session.shtrace"), &trace_bytes).unwrap();

        // 1. Valid 5-trial marks file -> valid differential Plan accepted directly by `differential::discover`.
        let marks5 = parse_action_marks(&build_marks_jsonl(&exe, freq, base_qpc, 5)).unwrap();
        let imported = import_marks_to_plan(
            &marks5,
            &directions,
            &trace_bytes,
            "buy_item",
            &ImportMarksOptions {
                before_ms: 100,
                after_ms: 200,
                ..ImportMarksOptions::default()
            },
        )
        .unwrap();
        assert!(imported.trace_had_qpc_anchor);
        assert_eq!(imported.positive_trials, 5);
        assert_eq!(imported.negative_trials, 5);
        assert_eq!(imported.confounder_trials, 5);

        let found = recordings::import(dir.path(), Some(&exe));
        let plan_bytes = serde_json::to_vec(&imported.plan).unwrap();
        let diff_out = differential::discover(&found, &plan_bytes, 10).unwrap();
        assert_eq!(diff_out["verdict"], "ranked");
        assert_eq!(diff_out["label_sources"]["independent_marker"], 15);
        let cands = diff_out["candidates"].as_array().unwrap();
        assert_eq!(cands[0]["rva"], 0x1000);

        // 2. Four-trial marks file -> refused by the five-trial rule.
        let marks4 = parse_action_marks(&build_marks_jsonl(&exe, freq, base_qpc, 4)).unwrap();
        let err = import_marks_to_plan(
            &marks4,
            &directions,
            &trace_bytes,
            "buy_item",
            &ImportMarksOptions::default(),
        )
        .unwrap_err();
        assert!(err.contains("at least 5"), "unexpected error: {err}");

        // 3. Unknown action ID not in run-directions -> refused.
        let bad_action = import_marks_to_plan(
            &marks5,
            &directions,
            &trace_bytes,
            "nonexistent_action",
            &ImportMarksOptions::default(),
        )
        .unwrap_err();
        assert!(bad_action.contains("not declared"), "{bad_action}");
    }
}
