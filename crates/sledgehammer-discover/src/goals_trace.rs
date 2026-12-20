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

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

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
use sledgehammer_index::{inventory, naming::file_sha256, project, recordings};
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

const FREEZES: &str = "trace-freezes";

// Only private, local provenance. File times help catch stale copies and moves,
// but cannot establish the origin of bytes rewritten by the machine owner.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FreezeRecord {
    goal_id: String,
    build: String,
    revision: String,
    commitment: String,
    project_id: String,
    recordings_id: String,
    recordings_created: Option<SystemTime>,
    frozen_at: SystemTime,
}

fn plain_directory(path: &Path) -> Result<PathBuf, String> {
    let absolute = std::path::absolute(path).map_err(|e| e.to_string())?;
    for parent in absolute.ancestors() {
        let meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        if !meta.is_dir() || inventory::linked(&meta) {
            return Err("expected a plain directory without links".into());
        }
    }
    absolute.canonicalize().map_err(|e| e.to_string())
}

fn directory_id(path: &Path) -> String {
    file_sha256(path.as_os_str().as_encoded_bytes())
}

fn record_path(folder: &Path, commitment: &str) -> Result<PathBuf, String> {
    if !sledgehammer_scan::is_valid_sha256(commitment) {
        return Err("invalid experiment identity".into());
    }
    let created = fs::metadata(folder)
        .map_err(|e| e.to_string())?
        .created()
        .ok();
    let key = serde_json::to_vec(&(directory_id(folder), created, commitment))
        .map_err(|e| e.to_string())?;
    Ok(Path::new(FREEZES).join(format!("{}.json", file_sha256(&key))))
}

// Neither registration nor publication may replace another writer's file.
fn publish_new(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    temp.write_all(bytes)
        .and_then(|()| temp.as_file().sync_all())
        .map_err(|e| e.to_string())?;
    temp.persist_noclobber(dest)
        .map_err(|e| e.error.to_string())?;
    Ok(())
}

fn save_freeze(
    ws: &GoalWorkspace,
    folder: &Path,
    goal: &str,
    commitment: &str,
) -> Result<(), String> {
    let root = ws.project_dir();
    let dir = root.join(FREEZES);
    if dir.starts_with(folder) {
        return Err("freeze records must be outside the recordings directory".into());
    }
    project::directory(&dir)?;
    if plain_directory(&dir)? != dir {
        return Err("unsafe freeze directory".into());
    }
    let dest = root.join(record_path(folder, commitment)?);
    match fs::symlink_metadata(&dest) {
        Ok(meta) if inventory::linked(&meta) || !meta.is_file() => {
            return Err("unsafe freeze record".into())
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.to_string()),
        // An exact repeat keeps the original collection boundary. An invalid
        // or mismatched record must never be repaired by silently replacing it.
        Ok(_) => return read_freeze(ws, folder, goal, commitment).map(|_| ()),
        Err(_) => {}
    }
    let record = FreezeRecord {
        goal_id: goal.into(),
        build: ws.build().into(),
        revision: ws.revision().into(),
        commitment: commitment.into(),
        project_id: directory_id(root),
        recordings_id: directory_id(folder),
        recordings_created: fs::metadata(folder)
            .map_err(|e| e.to_string())?
            .created()
            .ok(),
        frozen_at: SystemTime::now(),
    };
    publish_new(
        &dest,
        &serde_json::to_vec(&record).map_err(|e| e.to_string())?,
    )
}

fn read_freeze(
    ws: &GoalWorkspace,
    folder: &Path,
    goal: &str,
    commitment: &str,
) -> Result<FreezeRecord, String> {
    let bytes = project::read_private(ws.project_dir(), &record_path(folder, commitment)?, 4096)
        .map_err(|_| "missing or unsafe project freeze record for this recordings directory; freeze a new prediction before recording tests")?;
    let record: FreezeRecord =
        serde_json::from_slice(&bytes).map_err(|_| "invalid project freeze record")?;
    if record.commitment != commitment
        || record.goal_id != goal
        || record.build != ws.build()
        || record.revision != ws.revision()
        || record.project_id != directory_id(ws.project_dir())
        || record.recordings_id != directory_id(folder)
        || record.recordings_created
            != fs::metadata(folder)
                .map_err(|e| e.to_string())?
                .created()
                .ok()
    {
        return Err("project freeze record does not match this goal, build, revision or recordings directory".into());
    }
    Ok(record)
}

fn check_freeze(
    ws: &GoalWorkspace,
    folder: &Path,
    goal: &str,
    commitment: &str,
    found: &recordings::Import,
    tests: &[String],
) -> Result<(), String> {
    let record = read_freeze(ws, folder, goal, commitment)?;
    for digest in tests {
        let (session, _) = found
            .verified()
            .find(|(session, _)| &session.trace_sha256 == digest)
            .ok_or("missing verified held-out recording")?;
        for locator in std::iter::once(&session.locator).chain(&session.copies) {
            let meta = inventory::open_file(folder, Path::new(locator))
                .and_then(|f| f.metadata())
                .map_err(|_| "unsafe held-out recording")?;
            if meta
                .modified()
                .map_err(|_| "unknown recording modification time")?
                <= record.frozen_at
                || meta
                    .created()
                    .is_ok_and(|created| created <= record.frozen_at)
            {
                return Err(
                    "held-out recording or copy predates the freeze; collect fresh test recordings"
                        .into(),
                );
            }
        }
    }
    Ok(())
}

/// Freezes a pre-registered candidate vs. rival hypothesis (`sledgehammer.experiment/1`)
/// before held-out test traces are collected. A private record pins the project
/// and recording directory. An optional new plan file is written to `out_path`.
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
    let folder = plain_directory(recordings_dir)?;
    let found = recordings::import(&folder, Some(&build));
    let frozen = experiment::freeze_for_goal(&found, proposal_bytes, goal_id, ws.revision())?;
    let commitment = frozen["commitment"]
        .as_str()
        .ok_or("missing experiment identity")?;
    let publication = if let Some(dest) = out_path {
        let parent = plain_directory(
            dest.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        if parent.starts_with(&folder)
            || parent.starts_with(ws.project_dir().join(FREEZES))
            || parent
                .ancestors()
                .any(|dir| dir.join(ws.exe_name()).is_file())
            || fs::symlink_metadata(dest).is_ok()
        {
            return Err("choose a new plan file outside the installation, freeze records and recordings directory".into());
        }
        let mut bytes = serde_json::to_vec_pretty(&frozen)
            .map_err(|e| format!("serialize frozen experiment: {e}"))?;
        bytes.push(b'\n');
        Some((dest, bytes))
    } else {
        None
    };
    save_freeze(ws, &folder, goal_id, commitment)?;
    if let Some((dest, bytes)) = publication {
        publish_new(dest, &bytes)?;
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

    let folder = plain_directory(recordings_dir)?;
    let found = recordings::import(&folder, Some(&build));
    let (eval, tests) =
        experiment::evaluate_for_goal(&found, frozen_test_bytes, goal_id, &revision)?;
    check_freeze(
        ws,
        &folder,
        goal_id,
        eval.pointer("/experiment/commitment")
            .and_then(Value::as_str)
            .ok_or("missing experiment identity")?,
        &found,
        &tests,
    )?;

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
