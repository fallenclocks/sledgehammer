//! Goal-driven differential action-trace workflow (`goals trace`).
//!
//! Wraps [`crate::recordings::import`], [`crate::differential`], and [`crate::experiment`]
//! around a verified [`GoalWorkspace`], preserving strict epistemic separation:
//!
//! * **Training rankings (`trace_rank`)** may attach a **`Lead`** only (never `ObservedLive`)
//!   and require a non-trivial `--counterevidence` check.
//! * **Pre-registered commitments (`trace_freeze`)** lock a candidate vs. rival hypothesis
//!   before held-out test traces are collected.
//! * **Held-out evaluations (`trace_confirm`)**:
//!   * `"supported"` attaches [`EvidenceKind::LiveDifferential`] (`Supporting`), transitions the
//!     goal to **`ObservedLive`** (optionally synthesizing & verifying signatures on `--exe`), and
//!     logs a `Confirmed` [`ReplicationStrategy::LiveActionTrace`] attempt.
//!   * `"rejected"` attaches a **`Contradictory`** [`EvidenceKind::LiveDifferential`] citation
//!     (auto-holding `ObservedLive`/`Approved` goals fail-closed) and logs a `Failed` replication.
//!   * `"insufficient_evidence"` leaves the goal unpromoted and logs an `Inconclusive` replication
//!     with the concrete missing-trial reasons as testing suggestions.

use std::path::Path;

use serde_json::{json, Value};
use sledgehammer_goals::{
    approvals::{
        record_replication_attempt, NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
    },
    attest::{tool_names, Attestation},
    goals::{
        validate_counterevidence, EvidenceItem, EvidenceKind, EvidenceStance, GoalCandidate,
        GoalSource,
    },
    goals_ops::{synthesize_candidate_signatures, GoalWorkspace},
};
use sledgehammer_index::{project, recordings};
use sledgehammer_scan::{PeImage, TargetKind};

use crate::{differential, experiment};

/// Inventories build-matching `.shtrace` sessions in `recordings_dir` and pairs readiness with
/// optional goal action/negative/competing guidance.
///
/// # Errors
/// Fails closed if `goal_id` is unknown or `goals.json` cannot be reloaded.
pub fn trace_readiness(
    ws: &mut GoalWorkspace,
    recordings_dir: &Path,
    goal_id: Option<&str>,
) -> Result<Value, String> {
    ws.reload_goals()?;
    let build = ws.build().to_owned();
    let found = recordings::import(recordings_dir, Some(&build));
    let ready = differential::readiness(&found);

    let goal_guidance = if let Some(gid) = goal_id {
        let goal = ws
            .catalog_mut()
            .get(gid)
            .ok_or_else(|| format!("unknown goal '{gid}'"))?;
        let controls = match &goal.source {
            GoalSource::FrameworkWish {
                directions_id,
                action,
                negative,
                competing,
                repeats,
            } => json!({
                "source": "framework_wish",
                "directions_id": directions_id,
                "positive_action": action,
                "negative_control": negative,
                "competing_controls": competing,
                "repeats": repeats,
            }),
            _ => json!({
                "source": goal.source.kind_name(),
                "positive_action": format!("Trigger '{}'", goal.title),
                "negative_control": "idle (same screen state, no input)",
                "competing_controls": ["unrelated menu/action from same state"],
                "repeats": 6,
            }),
        };
        Some(json!({
            "goal_id": goal.id,
            "title": goal.title,
            "status": goal.status.as_str(),
            "playbook": goal.playbook.as_str(),
            "controls": controls,
        }))
    } else {
        None
    };

    Ok(json!({
        "build": build,
        "recordings_dir": recordings_dir.display().to_string(),
        "readiness": ready,
        "goal": goal_guidance,
    }))
}

/// Scores leaf RVAs on labelled training trials only, enriching candidates with project labels
/// (respecting `--redact`). When `attach_lead` is `true`, attaches rank #1 as a `Lead` only
/// (never `ObservedLive`) after validating non-trivial `counterevidence`.
///
/// # Errors
/// Fails closed if `goal_id` is unknown, the plan's build mismatches the project, `differential::discover`
/// rejects the plan, or `attach_lead` is requested without valid `counterevidence`.
#[allow(clippy::too_many_arguments)]
pub fn trace_rank(
    ws: &mut GoalWorkspace,
    recordings_dir: &Path,
    goal_id: &str,
    plan_bytes: &[u8],
    limit: usize,
    attach_lead: bool,
    auto_sig: bool,
    counterevidence: Option<&str>,
) -> Result<Value, String> {
    ws.reload_goals()?;
    let build = ws.build().to_owned();
    let revision = ws.revision().to_owned();
    let goal = ws
        .catalog_mut()
        .get(goal_id)
        .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
        .clone();

    let plan_build = experiment::build(plan_bytes)?;
    if !plan_build.eq_ignore_ascii_case(&build) {
        return Err(format!(
            "differential plan build ({}) does not match project build ({build})",
            &plan_build[..12.min(plan_build.len())]
        ));
    }

    let found = recordings::import(recordings_dir, Some(&build));
    let mut report = differential::discover(&found, plan_bytes, limit)?;

    // Enrich candidate rows with hex RVA and project label (respecting --redact).
    let mut top_rva: Option<(u32, f64)> = None;
    if let Some(rows) = report.get_mut("candidates").and_then(Value::as_array_mut) {
        for (idx, row) in rows.iter_mut().enumerate() {
            if let Some(rva) = row
                .get("rva")
                .and_then(Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
            {
                if idx == 0 {
                    let score = row.get("score").and_then(Value::as_f64).unwrap_or(0.0);
                    top_rva = Some((rva, score));
                }
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("rva_hex".into(), json!(format!("0x{rva:X}")));
                    obj.insert("source_ref".into(), json!(format!("fn:0x{rva:08X}")));
                    if let Some(label) = ws.label_for_rva(rva) {
                        obj.insert("label".into(), json!(label));
                    }
                }
            }
        }
    }

    let lead_attachment = if attach_lead {
        let Some((rva, score)) = top_rva else {
            return Err(
                "cannot attach lead: differential training returned no ranked candidates".into(),
            );
        };
        if goal.kind != TargetKind::Function {
            return Err(format!(
                "cannot attach differential function RVA to goal '{}' of kind '{}'",
                goal.id,
                goal.kind.as_str()
            ));
        }
        let ce = validate_counterevidence(counterevidence.unwrap_or(""))?;
        let mut signatures = Vec::new();
        let mut verified_res = None;
        if auto_sig {
            let exe_bytes = ws
                .exe_bytes()
                .ok_or("--auto-sig requires --exe <game.exe> matching the project build")?
                .to_vec();
            let img = PeImage::from_file_bytes(&exe_bytes).map_err(|e| e.to_string())?;
            signatures = synthesize_candidate_signatures(
                &img,
                None,
                TargetKind::Function,
                rva,
                None,
                &goal.evidence,
                &[],
            )?;
        }
        let ev = EvidenceItem {
            id: format!("trace-train:{}:0x{:X}", goal.id, rva),
            kind: EvidenceKind::AiProposal,
            stance: EvidenceStance::Supporting,
            summary: format!(
                "Training differential action trace rank #1 at 0x{rva:X} (score {score:.3}; freeze and confirm on held-out test trials before approving)."
            ),
            source_ref: format!("fn:0x{rva:08X}"),
            build: build.clone(),
            project_revision: Some(revision),
            target_value: Some(rva),
            stale: false,
            // This code path ranked the training trials; the rank is a lead, never a road.
            attested_by: Some(Attestation::tool(
                tool_names::TRACE_RANK,
                env!("CARGO_PKG_VERSION"),
            )?),
        };
        let status = ws
            .catalog_mut()
            .propose_lead(
                &goal.id,
                GoalCandidate {
                    kind: TargetKind::Function,
                    rva: Some(rva),
                    fn_rva: None,
                    signatures,
                    contract: None,
                    field_spec: None,
                    icf_shared: false,
                    hook_mechanism: None,
                    verified_build: None,
                    verification_errors: Vec::new(),
                    counterevidence: Some(ce),
                },
                vec![ev],
            )?
            .status;
        if auto_sig {
            if let Some(exe_bytes) = ws.exe_bytes().map(<[u8]>::to_vec) {
                let img = PeImage::from_file_bytes(&exe_bytes).map_err(|e| e.to_string())?;
                verified_res = Some(ws.catalog_mut().verify_goal(&goal.id, &img, &build)?);
            }
        }
        ws.save_goals()?;
        Some(json!({
            "goal_id": goal.id,
            "attached_rva": format!("0x{rva:X}"),
            "status": status.as_str(),
            "verified": verified_res,
            "note": "Training associations stop at Lead. Freeze a prediction (`goals trace freeze`) and confirm on fresh held-out test recordings (`goals trace confirm`) to promote to ObservedLive.",
        }))
    } else {
        None
    };

    Ok(json!({
        "goal_id": goal.id,
        "build": build,
        "redacted": ws.redact(),
        "differential": report,
        "lead_attachment": lead_attachment,
    }))
}

/// Freezes a pre-registered candidate vs. rival hypothesis (`sledgehammer.experiment/1`)
/// before held-out test traces are collected, optionally writing it atomically to `out_path`.
///
/// # Errors
/// Fails closed if `goal_id` is unknown, the proposal build mismatches, `experiment::freeze`
/// rejects the proposal, or `out_path` cannot be written.
pub fn trace_freeze(
    ws: &mut GoalWorkspace,
    recordings_dir: &Path,
    goal_id: &str,
    proposal_bytes: &[u8],
    out_path: Option<&Path>,
) -> Result<Value, String> {
    ws.reload_goals()?;
    let build = ws.build().to_owned();
    if ws.catalog_mut().get(goal_id).is_none() {
        return Err(format!("unknown goal '{goal_id}'"));
    }
    let prop_build = experiment::build(proposal_bytes)?;
    if !prop_build.eq_ignore_ascii_case(&build) {
        return Err(format!(
            "proposal build ({}) does not match project build ({build})",
            &prop_build[..12.min(prop_build.len())]
        ));
    }
    let found = recordings::import(recordings_dir, Some(&build));
    let frozen = experiment::freeze_for_goal(&found, proposal_bytes, goal_id, ws.revision())?;
    if let Some(dest) = out_path {
        let mut bytes = serde_json::to_vec_pretty(&frozen)
            .map_err(|e| format!("serialize frozen experiment: {e}"))?;
        bytes.push(b'\n');
        project::atomic(dest, &bytes)?;
    }
    Ok(json!({
        "goal_id": goal_id,
        "build": build,
        "commitment": frozen["commitment"],
        "out": out_path.map(|p| p.display().to_string()),
        "frozen": frozen,
    }))
}

/// Evaluates a frozen held-out action-trace experiment against independent test recordings,
/// updating `<project>/goals.json` and logging the replication attempt to
/// `<project>/approvals/replications.jsonl`:
///
/// * `"supported"` -> attaches `EvidenceKind::LiveDifferential` (`Supporting`), upgrades goal to
///   **`ObservedLive`** (with optional `--auto-sig` verification), logs `Confirmed` replication.
/// * `"rejected"` -> attaches `Contradictory` `LiveDifferential` evidence (auto-holding live/approved
///   goals fail-closed) and logs `Failed` replication with testing suggestions.
/// * `"insufficient_evidence"` -> leaves goal unpromoted and logs `Inconclusive` replication with
///   concrete missing-trial suggestions.
///
/// # Errors
/// Fails closed if `goal_id` is unknown, the plan build mismatches, or `experiment::evaluate`
/// rejects tampered commitments or reused training traces.
pub fn trace_confirm(
    ws: &mut GoalWorkspace,
    recordings_dir: &Path,
    goal_id: &str,
    frozen_test_bytes: &[u8],
    auto_sig: bool,
) -> Result<Value, String> {
    ws.reload_goals()?;
    let build = ws.build().to_owned();
    let revision = ws.revision().to_owned();
    let project_dir = ws.project_dir().to_path_buf();
    let goal = ws
        .catalog_mut()
        .get(goal_id)
        .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
        .clone();

    let plan_build = experiment::build(frozen_test_bytes)?;
    if !plan_build.eq_ignore_ascii_case(&build) {
        return Err(format!(
            "experiment build ({}) does not match project build ({build})",
            &plan_build[..12.min(plan_build.len())]
        ));
    }

    let found = recordings::import(recordings_dir, Some(&build));
    let eval = experiment::evaluate_for_goal(&found, frozen_test_bytes, goal_id, &revision)?;

    let verdict = eval
        .get("verdict")
        .and_then(Value::as_str)
        .unwrap_or("insufficient_evidence");
    let cand_rva = eval
        .get("candidate_rva")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .ok_or("evaluation output missing candidate_rva")?;
    let rival_rva = eval
        .get("rival_rva")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(0);
    let test_margin = eval
        .pointer("/test/margin")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let cand_score = eval
        .pointer("/test/candidate/score")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let rival_score = eval
        .pointer("/test/rival/score")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let commitment = eval
        .pointer("/experiment/commitment")
        .and_then(Value::as_str)
        .map(|s| s.get(..12).unwrap_or(s).to_owned());
    let reasons: Vec<String> = eval
        .get("reasons")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let source_ref = format!("fn:0x{cand_rva:08X}");
    // This code path evaluated the frozen experiment on held-out recordings, so it attests the
    // evidence and the replication it logs.
    let attested_by =
        Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, env!("CARGO_PKG_VERSION"))?;
    let mut verified_res = None;
    let updated_status;
    let rep_outcome;
    let rep_summary;
    let mut suggested_test: Option<String> = None;

    match verdict {
        "supported" => {
            if goal.kind != TargetKind::Function {
                return Err(format!(
                    "cannot confirm differential function RVA on goal '{}' of kind '{}'",
                    goal.id,
                    goal.kind.as_str()
                ));
            }
            let existing_sigs = goal
                .candidate
                .as_ref()
                .filter(|c| c.rva == Some(cand_rva))
                .map(|c| c.signatures.clone())
                .unwrap_or_default();
            let signatures = if auto_sig {
                let exe_bytes = ws
                    .exe_bytes()
                    .ok_or("--auto-sig requires --exe <game.exe> matching the project build")?
                    .to_vec();
                let img = PeImage::from_file_bytes(&exe_bytes).map_err(|e| e.to_string())?;
                synthesize_candidate_signatures(
                    &img,
                    None,
                    TargetKind::Function,
                    cand_rva,
                    None,
                    &goal.evidence,
                    &existing_sigs,
                )?
            } else {
                existing_sigs
            };
            let counterevidence = goal
                .candidate
                .as_ref()
                .and_then(|c| c.counterevidence.clone())
                .unwrap_or_else(|| {
                    format!(
                        "Held-out differential action trace tested candidate 0x{cand_rva:X} (score {cand_score:.2}) directly against rival 0x{rival_rva:X} (score {rival_score:.2}, margin {test_margin:+.2})."
                    )
                });
            let candidate_update = Some(GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(cand_rva),
                fn_rva: None,
                signatures,
                contract: goal.candidate.as_ref().and_then(|c| c.contract.clone()),
                field_spec: goal.candidate.as_ref().and_then(|c| c.field_spec.clone()),
                icf_shared: goal.candidate.as_ref().is_some_and(|c| c.icf_shared),
                hook_mechanism: goal.candidate.as_ref().and_then(|c| c.hook_mechanism),
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(counterevidence),
            });
            let commit_note = commitment
                .as_deref()
                .map(|c| format!(" [commitment {c}]"))
                .unwrap_or_default();
            let summary = format!(
                "Held-out differential trace supported 0x{cand_rva:X} over rival 0x{rival_rva:X} (test score {cand_score:.2} vs {rival_score:.2}, margin {test_margin:+.2}){commit_note}."
            );
            let ev = EvidenceItem {
                id: format!("trace-heldout:{}:0x{:X}", goal.id, cand_rva),
                kind: EvidenceKind::LiveDifferential,
                stance: EvidenceStance::Supporting,
                summary: summary.clone(),
                source_ref: source_ref.clone(),
                build: build.clone(),
                project_revision: Some(revision),
                target_value: Some(cand_rva),
                stale: false,
                attested_by: Some(attested_by.clone()),
            };
            updated_status = ws
                .catalog_mut()
                .record_live_observation(&goal.id, candidate_update, ev)?
                .status;
            if let Some(exe_bytes) = ws.exe_bytes().map(<[u8]>::to_vec) {
                let has_sigs = ws
                    .catalog_mut()
                    .get(&goal.id)
                    .and_then(|g| g.candidate.as_ref())
                    .is_some_and(|c| !c.signatures.is_empty());
                if has_sigs {
                    let img = PeImage::from_file_bytes(&exe_bytes).map_err(|e| e.to_string())?;
                    verified_res = Some(ws.catalog_mut().verify_goal(&goal.id, &img, &build)?);
                }
            }
            ws.save_goals()?;
            rep_outcome = ReplicationOutcome::Confirmed;
            rep_summary = summary;
        }
        "rejected" => {
            let reason_str = if reasons.is_empty() {
                format!("margin {test_margin:+.2} below threshold")
            } else {
                reasons.join(", ")
            };
            let summary = format!(
                "Held-out differential trace REJECTED 0x{cand_rva:X} against rival 0x{rival_rva:X} (test score {cand_score:.2} vs {rival_score:.2}, margin {test_margin:+.2}; {reason_str})."
            );
            let ev = EvidenceItem {
                id: format!("trace-rejected:{}:0x{:X}", goal.id, cand_rva),
                kind: EvidenceKind::LiveDifferential,
                stance: EvidenceStance::Contradictory,
                summary: summary.clone(),
                source_ref: source_ref.clone(),
                build: build.clone(),
                project_revision: Some(revision),
                target_value: Some(cand_rva),
                stale: false,
                attested_by: Some(attested_by.clone()),
            };
            updated_status = ws
                .catalog_mut()
                .record_live_observation(&goal.id, None, ev)?
                .status;
            ws.save_goals()?;
            rep_outcome = ReplicationOutcome::Failed;
            rep_summary = summary;
            suggested_test = Some(format!(
                "Re-examine rival 0x{rival_rva:X} or record fresh paired trials for '{}' with a tighter competing control.",
                goal.title
            ));
        }
        _ => {
            let reason_str = if reasons.is_empty() {
                "insufficient held-out trials".to_owned()
            } else {
                reasons.join(", ")
            };
            updated_status = goal.status;
            rep_outcome = ReplicationOutcome::Inconclusive;
            rep_summary = format!(
                "Held-out differential trace inconclusive for 0x{cand_rva:X} vs 0x{rival_rva:X}: {reason_str}."
            );
            suggested_test = Some(format!(
                "Collect additional held-out test trials for '{}' addressing: {reason_str}.",
                goal.title
            ));
        }
    }

    let rep_id = record_replication_attempt(
        &project_dir,
        NewReplicationAttempt {
            goal_id: goal.id.clone(),
            strategy: ReplicationStrategy::LiveActionTrace,
            hypothesis: eval
                .pointer("/experiment/hypothesis")
                .and_then(Value::as_str)
                .filter(|s| s.chars().count() >= 10)
                .map_or_else(
                    || {
                        format!(
                            "Candidate 0x{cand_rva:X} should outperform rival 0x{rival_rva:X} on fresh held-out action trials."
                        )
                    },
                    str::to_owned,
                ),
            command: format!("goals trace confirm --goal {}", goal.id),
            outcome: rep_outcome,
            summary: rep_summary,
            evidence_refs: vec![source_ref],
            suggested_human_test: suggested_test,
            attested_by,
        },
    )
    .ok()
    .map(|r| r.id);

    Ok(json!({
        "goal_id": goal.id,
        "build": build,
        "redacted": ws.redact(),
        "verdict": verdict,
        "candidate_rva": format!("0x{cand_rva:X}"),
        "candidate_label": ws.label_for_rva(cand_rva),
        "rival_rva": format!("0x{rival_rva:X}"),
        "rival_label": ws.label_for_rva(rival_rva),
        "status": updated_status.as_str(),
        "verified": verified_res,
        "replication_id": rep_id,
        "evaluation": eval,
    }))
}
