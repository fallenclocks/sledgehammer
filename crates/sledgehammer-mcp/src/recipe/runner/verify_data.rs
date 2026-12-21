//! Read-only live semantic verification steps for `Data`, `Vtable`, and `FieldOffset` goals:
//!
//! * `verify_table` (`Step::VerifyTable`): probes a live registry table, RTTI descriptor array,
//!   or vtable over the live link (`probe_table`), verifies structural invariants (valid base,
//!   minimum readable pointers, module-internal pointers, and named entries), and attaches
//!   `EvidenceKind::LiveRegistry` attested by `tool:mcp-live-table-verify`
//!   (`RoadClass::SemanticSelfDescribing`).
//! * `probe_field` (`Step::ProbeField`): follows a bounded pointer chain from a live global RVA
//!   (`probe_memory`) and validates mathematical or behavioral invariants (`OrthonormalBasis`,
//!   `ChangesOnAction`, or `FiniteRange`), attaching `EvidenceKind::LiveFieldProbe` attested by
//!   `tool:mcp-live-field-probe` (`RoadClass::SemanticObserved`).

use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{hash_value, NewEntry, Status};
use sledgehammer_autopilot::recipe::{
    FieldCheck, FnRva, ScanType, Step, FIELD_PROBE_LINE, TABLE_VERIFY_LINE,
};
use sledgehammer_autopilot::screen::LIVE_STAGE;
use sledgehammer_discover::approvals::{
    record_replication_attempt, NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{EvidenceItem, EvidenceKind, EvidenceStance};
use sledgehammer_scan::TargetKind;

use super::{Runner, Stop};

pub(super) struct VerifyTableParams<'a> {
    pub goal_id: Option<&'a str>,
    pub candidate_rva: Option<FnRva>,
    pub stride: u32,
    pub max_entries: Option<u32>,
    pub ptr_offset: Option<u32>,
    pub name_offset: Option<u32>,
    pub deref_first: bool,
    pub min_valid_entries: u32,
    pub min_module_ptrs: Option<u32>,
    pub min_named_entries: Option<u32>,
}

pub(super) struct ProbeFieldParams<'a> {
    pub goal_id: Option<&'a str>,
    pub candidate_rva: Option<FnRva>,
    pub deref_offsets: &'a [u32],
    pub ty: ScanType,
    pub count: u32,
    pub action: Option<&'a str>,
    pub after_action: Option<&'a str>,
    pub window_ms: Option<u64>,
    pub check: &'a FieldCheck,
}

impl Runner<'_> {
    pub(super) fn verify_table(
        &mut self,
        path: &str,
        step: &Step,
        params: &VerifyTableParams<'_>,
    ) -> Result<Value, Stop> {
        let goal_id = params.goal_id.unwrap_or(&self.recipe.goal).to_owned();
        let cand_rva = self.resolve_target_rva(
            &goal_id,
            params.candidate_rva,
            &[TargetKind::Data, TargetKind::Vtable, TargetKind::Function],
            "verify_table",
        )?;
        self.check_not_opaque(cand_rva, "verify_table")?;

        let started = {
            let Some(mode) = self.server.autopilot.as_ref() else {
                return Err(Stop::failed("verify_table runs only in an Autopilot run"));
            };
            mode.journal()
                .append(
                    NewEntry::new(LIVE_STAGE, TABLE_VERIFY_LINE, Status::Started)
                        .tool("run_recipe")
                        .goal(Some(&goal_id))
                        .inputs(hash_value(&json!(step))),
                )
                .map_err(|e| Stop::failed(format!("the run journal cannot be written ({e})")))?
        };

        let result = self.run_verify_table(&goal_id, cand_rva, params);
        let (status, note) = match &result {
            Ok(_) => (Status::Done, "passed"),
            Err(stop) => (
                if stop.refused {
                    Status::Refused
                } else {
                    Status::Failed
                },
                if stop.refused { "refused" } else { "failed" },
            ),
        };
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::ending(&started, status)
                    .outputs(hash_value(&json!({ "outcome": note, "step": path })))
                    .note(note),
            );
        }
        result
    }

    fn run_verify_table(
        &mut self,
        goal_id: &str,
        cand_rva: u32,
        params: &VerifyTableParams<'_>,
    ) -> Result<Value, Stop> {
        let req = json!({
            "cmd": "probe_table",
            "rva": cand_rva,
            "stride": params.stride,
            "max_entries": params.max_entries.unwrap_or(64),
            "ptr_offset": params.ptr_offset.unwrap_or(0),
            "name_offset": params.name_offset,
            "deref_first": params.deref_first,
        });
        let reply = {
            let session = self
                .server
                .live_session
                .as_mut()
                .ok_or_else(|| Stop::failed("no live session is running"))?;
            session
                .ask(&req)
                .map_err(|e| Stop::failed(format!("probe_table failed: {e}")))?
        };
        let base_valid = reply
            .get("base_valid")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let entries_scanned = reply
            .get("entries_scanned")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let non_null_ptrs = reply
            .get("non_null_ptrs")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let module_ptrs = reply
            .get("module_ptrs")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;
        let named_entries = reply
            .get("named_entries")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32;

        let mut failures = Vec::new();
        if !base_valid {
            failures.push("table base pointer was null or unreadable".to_owned());
        }
        if non_null_ptrs < params.min_valid_entries {
            failures.push(format!(
                "found {non_null_ptrs} valid readable pointers (required >= {})",
                params.min_valid_entries
            ));
        }
        if let Some(min_mod) = params.min_module_ptrs {
            if module_ptrs < min_mod {
                failures.push(format!(
                    "found {module_ptrs} module-internal pointers (required >= {min_mod})"
                ));
            }
        }
        if let Some(min_named) = params.min_named_entries {
            if named_entries < min_named {
                failures.push(format!(
                    "found {named_entries} named ASCII entries (required >= {min_named})"
                ));
            }
        }

        let attested_by =
            Attestation::tool(tool_names::MCP_LIVE_TABLE_VERIFY, env!("CARGO_PKG_VERSION"))
                .map_err(Stop::failed)?;
        let source_ref = format!("live_table:0x{cand_rva:08X}");
        let (outcome, summary) = if failures.is_empty() {
            (
                ReplicationOutcome::Confirmed,
                format!(
                    "Live table probe at {cand_rva:#x} (stride {}) scanned {entries_scanned} entries: {non_null_ptrs} readable pointers, {module_ptrs} module-internal pointers, {named_entries} named ASCII entries.",
                    params.stride
                ),
            )
        } else {
            (
                ReplicationOutcome::Failed,
                format!(
                    "Live table probe at {cand_rva:#x} failed criteria: {}.",
                    failures.join("; ")
                ),
            )
        };

        let attempt = record_replication_attempt(
            self.server.workspace.project_dir(),
            NewReplicationAttempt {
                goal_id: goal_id.to_owned(),
                strategy: ReplicationStrategy::LiveTableVerify,
                hypothesis: format!(
                    "Table at {cand_rva:#x} (stride {}) contains at least {} valid runtime entries.",
                    params.stride, params.min_valid_entries
                ),
                command: format!(
                    "run_recipe verify_table goal={goal_id} rva={cand_rva:#x} stride={}",
                    params.stride
                ),
                outcome,
                summary: summary.clone(),
                evidence_refs: vec![source_ref.clone()],
                suggested_human_test: None,
                attested_by: attested_by.clone(),
            },
        )
        .map_err(|e| Stop::failed(format!("verify_table replication cannot be recorded: {e}")))?;

        if outcome != ReplicationOutcome::Confirmed {
            return Err(Stop::failed(format!(
                "{summary} (replication {})",
                attempt.id
            )));
        }

        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let build = self.server.workspace.catalog_mut().build.clone();
        let goal_status = {
            let catalog = self.server.workspace.catalog_mut();
            let ev = EvidenceItem {
                id: format!("live-table:{goal_id}:0x{cand_rva:X}"),
                kind: EvidenceKind::LiveRegistry,
                stance: EvidenceStance::Supporting,
                summary,
                source_ref,
                build,
                project_revision: None,
                target_value: Some(cand_rva),
                stale: false,
                attested_by: Some(attested_by),
            };
            let updated = catalog
                .record_live_observation(goal_id, None, ev)
                .map_err(|e| Stop::failed(format!("cannot attach LiveRegistry evidence: {e}")))?;
            updated.status.as_str().to_owned()
        };
        self.server
            .workspace
            .save_goals()
            .map_err(|e| Stop::failed(format!("cannot save goals.json: {e}")))?;

        let is_named_registry_goal = goal_id.contains("reflection") || goal_id.contains("registry");
        let semantic_warning = if is_named_registry_goal && named_entries == 0 {
            Some(
                "Pointer-only table density passed without dereferenced ASCII entry names; confirm name_offset/min_named_entries or cross-check against script_registry callers to distinguish the root reflection table from other module-pointer tables.",
            )
        } else {
            None
        };

        Ok(json!({
            "passed": true,
            "candidate_rva": format!("{cand_rva:#x}"),
            "entries_scanned": entries_scanned,
            "non_null_ptrs": non_null_ptrs,
            "module_ptrs": module_ptrs,
            "named_entries": named_entries,
            "semantic_warning": semantic_warning,
            "goal_status": goal_status,
            "replication": attempt.id,
            "attested_by": attempt.attested_by.map(|a| a.to_string()),
        }))
    }

    pub(super) fn probe_field(
        &mut self,
        path: &str,
        step: &Step,
        params: &ProbeFieldParams<'_>,
    ) -> Result<Value, Stop> {
        let goal_id = params.goal_id.unwrap_or(&self.recipe.goal).to_owned();
        let cand_rva = self.resolve_target_rva(
            &goal_id,
            params.candidate_rva,
            &[TargetKind::Data, TargetKind::FieldOffset],
            "probe_field",
        )?;
        self.check_not_opaque(cand_rva, "probe_field")?;

        let started = {
            let Some(mode) = self.server.autopilot.as_ref() else {
                return Err(Stop::failed("probe_field runs only in an Autopilot run"));
            };
            mode.journal()
                .append(
                    NewEntry::new(LIVE_STAGE, FIELD_PROBE_LINE, Status::Started)
                        .tool("run_recipe")
                        .goal(Some(&goal_id))
                        .inputs(hash_value(&json!(step))),
                )
                .map_err(|e| Stop::failed(format!("the run journal cannot be written ({e})")))?
        };

        let result = self.run_probe_field(&goal_id, cand_rva, params);
        let (status, note) = match &result {
            Ok(_) => (Status::Done, "passed"),
            Err(stop) => (
                if stop.refused {
                    Status::Refused
                } else {
                    Status::Failed
                },
                if stop.refused { "refused" } else { "failed" },
            ),
        };
        if let Some(mode) = self.server.autopilot.as_ref() {
            let _ = mode.journal().append(
                NewEntry::ending(&started, status)
                    .outputs(hash_value(&json!({ "outcome": note, "step": path })))
                    .note(note),
            );
        }
        result
    }

    fn run_probe_field(
        &mut self,
        goal_id: &str,
        cand_rva: u32,
        params: &ProbeFieldParams<'_>,
    ) -> Result<Value, Stop> {
        let before =
            self.link_probe_memory(cand_rva, params.deref_offsets, params.ty, params.count)?;
        let (passed, detail, after) = match params.check {
            FieldCheck::OrthonormalBasis => {
                let (ok, msg) = check_orthonormal_basis(&before);
                (ok, msg, None)
            }
            FieldCheck::FiniteRange { min, max } => {
                let all_in_range = !before.is_empty()
                    && before
                        .iter()
                        .all(|v| v.is_finite() && *v >= *min && *v <= *max);
                let any_non_zero = before.iter().any(|v| v.abs() > 1e-9);
                if all_in_range && any_non_zero {
                    (
                        true,
                        format!(
                            "All {} probed scalar(s) are finite within [{min}, {max}] and non-zero.",
                            before.len()
                        ),
                        None,
                    )
                } else if !all_in_range {
                    (
                        false,
                        format!("Probed scalar(s) fell outside finite range [{min}, {max}]."),
                        None,
                    )
                } else {
                    (
                        false,
                        "All probed scalars were identically zero.".to_owned(),
                        None,
                    )
                }
            }
            FieldCheck::ChangesOnAction { min_delta } => {
                let act_id = params
                    .action
                    .ok_or_else(|| Stop::failed("changes_on_action requires an action"))?;
                let act = self.d.action(act_id).cloned().ok_or_else(|| {
                    Stop::failed(format!("{act_id} is not an action of the directions"))
                })?;
                let _ = self.act(&act)?;
                self.sleep(Duration::from_millis(params.window_ms.unwrap_or(300)));
                let after = self.link_probe_memory(
                    cand_rva,
                    params.deref_offsets,
                    params.ty,
                    params.count,
                )?;
                if let Some(after_id) = params.after_action {
                    if let Some(rec) = self.d.action(after_id).cloned() {
                        let _ = self.act(&rec);
                    }
                }
                let eps = min_delta.unwrap_or(1e-4);
                let finite =
                    before.iter().all(|v| v.is_finite()) && after.iter().all(|v| v.is_finite());
                let max_delta = before
                    .iter()
                    .zip(after.iter())
                    .map(|(a, b)| (b - a).abs())
                    .fold(0.0f64, f64::max);
                if finite && max_delta >= eps {
                    (
                        true,
                        format!(
                            "Probed {} scalar(s) changed by max delta {max_delta:.4} (>= {eps}) after '{act_id}'.",
                            before.len()
                        ),
                        Some(after),
                    )
                } else if !finite {
                    (
                        false,
                        "Probed scalar(s) contained NaN or infinity.".to_owned(),
                        Some(after),
                    )
                } else {
                    (
                        false,
                        format!(
                            "Probed scalar(s) did not change enough after '{act_id}' (max delta {max_delta:.6} < {eps})."
                        ),
                        Some(after),
                    )
                }
            }
        };

        let attested_by =
            Attestation::tool(tool_names::MCP_LIVE_FIELD_PROBE, env!("CARGO_PKG_VERSION"))
                .map_err(Stop::failed)?;
        let source_ref = format!("field_probe:0x{cand_rva:08X}");
        let outcome = if passed {
            ReplicationOutcome::Confirmed
        } else {
            ReplicationOutcome::Failed
        };
        let attempt = record_replication_attempt(
            self.server.workspace.project_dir(),
            NewReplicationAttempt {
                goal_id: goal_id.to_owned(),
                strategy: ReplicationStrategy::LiveFieldProbe,
                hypothesis: format!(
                    "Live field probe at {cand_rva:#x} ({} hop(s), {} scalar(s)) satisfies runtime invariant.",
                    params.deref_offsets.len(),
                    params.count
                ),
                command: format!(
                    "run_recipe probe_field goal={goal_id} rva={cand_rva:#x} hops={} count={}",
                    params.deref_offsets.len(),
                    params.count
                ),
                outcome,
                summary: detail.clone(),
                evidence_refs: vec![source_ref.clone()],
                suggested_human_test: None,
                attested_by: attested_by.clone(),
            },
        )
        .map_err(|e| Stop::failed(format!("probe_field replication cannot be recorded: {e}")))?;

        if !passed {
            return Err(Stop::failed(format!(
                "{detail} (replication {})",
                attempt.id
            )));
        }

        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let build = self.server.workspace.catalog_mut().build.clone();
        let goal_status = {
            let catalog = self.server.workspace.catalog_mut();
            let ev = EvidenceItem {
                id: format!("field-probe:{goal_id}:0x{cand_rva:X}"),
                kind: EvidenceKind::LiveFieldProbe,
                stance: EvidenceStance::Supporting,
                summary: detail,
                source_ref,
                build,
                project_revision: None,
                target_value: Some(cand_rva),
                stale: false,
                attested_by: Some(attested_by),
            };
            let updated = catalog
                .record_live_observation(goal_id, None, ev)
                .map_err(|e| Stop::failed(format!("cannot attach LiveFieldProbe evidence: {e}")))?;
            updated.status.as_str().to_owned()
        };
        self.server
            .workspace
            .save_goals()
            .map_err(|e| Stop::failed(format!("cannot save goals.json: {e}")))?;

        Ok(json!({
            "passed": true,
            "candidate_rva": format!("{cand_rva:#x}"),
            "count": before.len(),
            "changed": after.is_some(),
            "goal_status": goal_status,
            "replication": attempt.id,
            "attested_by": attempt.attested_by.map(|a| a.to_string()),
        }))
    }

    fn resolve_target_rva(
        &mut self,
        goal_id: &str,
        override_rva: Option<FnRva>,
        allowed_kinds: &[TargetKind],
        step_name: &str,
    ) -> Result<u32, Stop> {
        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let catalog = self.server.workspace.catalog_mut();
        let goal = catalog
            .get(goal_id)
            .ok_or_else(|| Stop::failed(format!("goal {goal_id} is not in goals.json")))?;
        if !allowed_kinds.contains(&goal.kind) {
            return Err(Stop::failed(format!(
                "goal {goal_id} has kind {}, which is not supported by {step_name}",
                goal.kind.as_str()
            )));
        }
        let cand_rva = match override_rva {
            Some(r) => r.0,
            None => goal
                .candidate
                .as_ref()
                .and_then(|c| c.rva)
                .ok_or_else(|| {
                    Stop::failed(format!(
                        "goal {goal_id} has no candidate RVA yet: set candidate_rva or propose_candidate first"
                    ))
                })?,
        };
        if let Some(existing) = goal.candidate.as_ref().and_then(|c| c.rva) {
            if existing != cand_rva {
                return Err(Stop::failed(format!(
                    "{step_name} candidate_rva {cand_rva:#x} does not match goal {goal_id}'s active candidate {existing:#x}"
                )));
            }
        }
        Ok(cand_rva)
    }

    fn check_not_opaque(&self, rva: u32, step_name: &str) -> Result<(), Stop> {
        let Some(mode) = self.server.autopilot.as_ref() else {
            return Ok(());
        };
        for range in mode.fence().opaque_ranges() {
            if range.start <= rva && rva < range.end {
                return Err(Stop::refused(format!(
                    "{step_name} RVA {rva:#x} lies inside an opaque code range ({:#x}..{:#x})",
                    range.start, range.end
                )));
            }
        }
        Ok(())
    }

    fn link_probe_memory(
        &mut self,
        rva: u32,
        deref_offsets: &[u32],
        ty: ScanType,
        count: u32,
    ) -> Result<Vec<f64>, Stop> {
        let req = json!({
            "cmd": "probe_memory",
            "rva": rva,
            "deref_offsets": deref_offsets,
            "ty": ty.as_str(),
            "count": count,
        });
        let reply = {
            let session = self
                .server
                .live_session
                .as_mut()
                .ok_or_else(|| Stop::failed("no live session is running"))?;
            session
                .ask(&req)
                .map_err(|e| Stop::failed(format!("probe_memory failed: {e}")))?
        };
        let arr = reply
            .get("values")
            .and_then(Value::as_array)
            .ok_or_else(|| Stop::failed("probe_memory reply missing values array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            let f = v
                .as_f64()
                .ok_or_else(|| Stop::failed("probe_memory value is not numeric"))?;
            out.push(f);
        }
        if out.len() != count as usize {
            return Err(Stop::failed(format!(
                "probe_memory returned {} values, expected {count}",
                out.len()
            )));
        }
        Ok(out)
    }
}

/// Checks whether 9 (3x3), 12 (3x4), or 16 (4x4) scalars form an orthonormal 3D basis.
pub(crate) fn check_orthonormal_basis(v: &[f64]) -> (bool, String) {
    if v.iter().any(|x| !x.is_finite()) {
        return (false, "basis contains NaN or infinity".to_owned());
    }
    let (a, b, c) = match v.len() {
        9 => ([v[0], v[1], v[2]], [v[3], v[4], v[5]], [v[6], v[7], v[8]]),
        12 | 16 => ([v[0], v[1], v[2]], [v[4], v[5], v[6]], [v[8], v[9], v[10]]),
        n => return (false, format!("expected 9, 12, or 16 scalars, got {n}")),
    };
    let dot = |u: [f64; 3], w: [f64; 3]| u[0] * w[0] + u[1] * w[1] + u[2] * w[2];
    let norm = |u: [f64; 3]| dot(u, u).sqrt();
    let (na, nb, nc) = (norm(a), norm(b), norm(c));
    let (dab, dbc, dca) = (dot(a, b).abs(), dot(b, c).abs(), dot(c, a).abs());
    let tol = 0.05;
    if (na - 1.0).abs() <= tol
        && (nb - 1.0).abs() <= tol
        && (nc - 1.0).abs() <= tol
        && dab <= tol
        && dbc <= tol
        && dca <= tol
    {
        (
            true,
            format!(
                "Live orthonormal basis confirmed (norms {na:.3}, {nb:.3}, {nc:.3}; max |dot| {:.4}).",
                dab.max(dbc).max(dca)
            ),
        )
    } else {
        (
            false,
            format!(
                "Vectors are not orthonormal (norms {na:.3}, {nb:.3}, {nc:.3}; |dots| {dab:.3}, {dbc:.3}, {dca:.3})."
            ),
        )
    }
}
