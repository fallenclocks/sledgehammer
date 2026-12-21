//! Ephemeral reversible behavioral hook probe runner (`Step::VerifyHook`).
//!
//! * `capture_rcx`: arms a non-destructive `RCX` (`this` pointer) capture stub, observes
//!   hits for `window_ms`, unconditionally disarms, and reports whether a non-zero pointer
//!   was captured.
//! * `return_override`: refuses unless the target goal is already `ObservedLive` or
//!   `Approved`, arms a bounded constant `u64` return-value override for `window_ms`,
//!   unconditionally disarms, and confirms hits occurred before rollback.
//!
//! **Unconditional disarm:** From the moment `probe_arm_*` succeeds, every exit path calls
//! `probe_disarm` (up to 3 attempts). A disarm failure latches the run's `stop` flag,
//! journals `probe_disarm_failed` + `hazard`, and terminates the live session.

use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::{hash_value, NewEntry, Status, HAZARD_STEP};
use sledgehammer_autopilot::live_session::end_reason;
use sledgehammer_autopilot::recipe::{
    FnRva, HookProbeKind, Step, PROBE_DISARM_FAILED_LINE, VERIFY_HOOK_LINE,
};
use sledgehammer_autopilot::rundir::Flag;
use sledgehammer_autopilot::screen::LIVE_STAGE;
use sledgehammer_discover::approvals::{
    record_checked_replication_attempt, NewReplicationAttempt, ReplicationOutcome,
    ReplicationStrategy,
};
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::GoalStatus;
use sledgehammer_scan::TargetKind;

use super::{Runner, Stop};

const DISARM_TRIES: u32 = 3;
const DISARM_RETRY_WAIT: Duration = Duration::from_millis(250);

pub(super) struct VerifyHookParams<'a> {
    pub goal_id: Option<&'a str>,
    pub candidate_rva: Option<FnRva>,
    pub probe: &'a HookProbeKind,
}

impl Runner<'_> {
    pub(super) fn verify_hook(
        &mut self,
        path: &str,
        step: &Step,
        params: &VerifyHookParams<'_>,
    ) -> Result<Value, Stop> {
        let goal_id = params.goal_id.unwrap_or(&self.recipe.goal).to_owned();
        let started = {
            let Some(mode) = self.server.autopilot.as_ref() else {
                return Err(Stop::failed("verify_hook runs only in an Autopilot run"));
            };
            mode.journal()
                .append(
                    NewEntry::new(LIVE_STAGE, VERIFY_HOOK_LINE, Status::Started)
                        .tool("run_recipe")
                        .goal(Some(&goal_id))
                        .inputs(hash_value(&json!(step))),
                )
                .map_err(|e| Stop::failed(format!("the run journal cannot be written ({e})")))?
        };

        let result = self.run_verify_hook(&goal_id, params);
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

    fn run_verify_hook(
        &mut self,
        goal_id: &str,
        params: &VerifyHookParams<'_>,
    ) -> Result<Value, Stop> {
        // 1. Validate goal kind, status gate, and candidate RVA.
        self.server
            .workspace
            .reload_goals()
            .map_err(|e| Stop::failed(format!("cannot reload goals.json: {e}")))?;
        let (cand_rva, goal_status) = {
            let catalog = self.server.workspace.catalog_mut();
            let goal = catalog
                .get(goal_id)
                .ok_or_else(|| Stop::failed(format!("unknown goal '{goal_id}'")))?;
            if goal.kind != TargetKind::Function {
                return Err(Stop::failed(format!(
                    "goal '{goal_id}' is a {} goal; verify_hook supports Function goals only",
                    goal.kind.as_str()
                )));
            }
            let active = goal.candidate.as_ref().and_then(|c| c.rva);
            let rva = match (params.candidate_rva.map(|r| r.0), active) {
                (Some(explicit), Some(curr)) if explicit != curr => {
                    return Err(Stop::failed(format!(
                        "candidate_rva {explicit:#x} does not match goal '{goal_id}' active candidate {curr:#x}"
                    )));
                }
                (Some(explicit), Some(_)) => explicit,
                (None, Some(curr)) => curr,
                (_, None) => {
                    return Err(Stop::failed(format!(
                        "goal '{goal_id}' has no active candidate RVA yet"
                    )));
                }
            };
            (rva, goal.status)
        };

        if matches!(params.probe, HookProbeKind::ReturnOverride { .. })
            && !matches!(goal_status, GoalStatus::ObservedLive | GoalStatus::Approved)
        {
            return Err(Stop::refused(format!(
                "return_override refused for goal '{goal_id}' (status {}): verify the function passively first so its status is observed_live or approved",
                goal_status.as_str()
            )));
        }

        // 2. Opaque code range fence check.
        if let Some(mode) = self.server.autopilot.as_ref() {
            for range in mode.fence().opaque_ranges() {
                if range.start <= cand_rva && cand_rva < range.end {
                    return Err(Stop::refused(format!(
                        "verify_hook RVA {cand_rva:#x} lies inside an opaque code range ({:#x}..{:#x}); refused by fence",
                        range.start, range.end
                    )));
                }
            }
        }

        // 3. Check live session is up.
        let status = self.call("live_session_status", &json!({}))?;
        if status.get("up").and_then(Value::as_bool) != Some(true) {
            return Err(Stop::failed("no live session is up for verify_hook"));
        }

        // 4. Arm the behavioral probe.
        let (arm_req, mode_word, window_ms, min_hits) = match params.probe {
            HookProbeKind::CaptureRcx {
                window_ms,
                min_hits,
                ..
            } => (
                json!({ "cmd": "probe_arm_capture", "rva": cand_rva }),
                "capture_rcx",
                window_ms.unwrap_or(500),
                min_hits.unwrap_or(1),
            ),
            HookProbeKind::ReturnOverride {
                value,
                window_ms,
                min_hits,
            } => (
                json!({ "cmd": "probe_arm_return", "rva": cand_rva, "value": *value }),
                "return_override",
                window_ms.unwrap_or(500),
                min_hits.unwrap_or(1),
            ),
        };
        {
            let session = self
                .server
                .live_session
                .as_mut()
                .ok_or_else(|| Stop::failed("no live session is running"))?;
            let reply = session
                .ask(&arm_req)
                .map_err(|e| Stop::failed(format!("probe_arm failed: {e}")))?;
            if reply.get("armed").and_then(Value::as_bool) != Some(true) {
                return Err(Stop::failed(
                    "the game did not confirm arming the behavioral probe",
                ));
            }
        }

        // 5. Observe during window_ms, then UNCONDITIONALLY disarm before evaluating/returning.
        self.sleep(Duration::from_millis(window_ms));
        let read_result = {
            let session = self
                .server
                .live_session
                .as_mut()
                .ok_or_else(|| Stop::failed("no live session is running"))?;
            session.ask(&json!({ "cmd": "probe_read" }))
        };

        self.disarm_probe_or_latch(goal_id)?;

        let snap = read_result.map_err(|e| {
            Stop::failed(format!(
                "probe_read failed ({e}); the behavioral probe was disarmed cleanly"
            ))
        })?;
        let hits = snap.get("hits").and_then(Value::as_u64).unwrap_or(0);
        let value = snap.get("value").and_then(Value::as_u64).unwrap_or(0);

        let (passed, detail) = match params.probe {
            HookProbeKind::CaptureRcx {
                require_nonzero_rcx,
                ..
            } => {
                let need_nz = require_nonzero_rcx.unwrap_or(true);
                if hits < min_hits {
                    (
                        false,
                        format!(
                            "capture_rcx on {cand_rva:#x} saw {hits} hit(s) (required >= {min_hits}) and disarmed cleanly."
                        ),
                    )
                } else if need_nz && value == 0 {
                    (
                        false,
                        format!(
                            "capture_rcx on {cand_rva:#x} saw {hits} hit(s) but captured null RCX (0x0), and disarmed cleanly."
                        ),
                    )
                } else {
                    (
                        true,
                        format!(
                            "capture_rcx on {cand_rva:#x} observed {hits} hit(s) with non-zero RCX receiver and disarmed cleanly."
                        ),
                    )
                }
            }
            HookProbeKind::ReturnOverride {
                value: expected, ..
            } => {
                if hits < min_hits {
                    (
                        false,
                        format!(
                            "return_override({expected}) on {cand_rva:#x} saw {hits} hit(s) (required >= {min_hits}) and disarmed cleanly."
                        ),
                    )
                } else {
                    (
                        true,
                        format!(
                            "return_override({expected}) on {cand_rva:#x} executed {hits} time(s) and disarmed cleanly."
                        ),
                    )
                }
            }
        };

        let attested_by =
            Attestation::tool(tool_names::MCP_LIVE_HOOK_PROBE, env!("CARGO_PKG_VERSION"))
                .map_err(Stop::failed)?;
        let outcome = if passed {
            ReplicationOutcome::Confirmed
        } else {
            ReplicationOutcome::Failed
        };
        let attempt = record_checked_replication_attempt(
            self.server.workspace.project_dir(),
            NewReplicationAttempt {
                goal_id: goal_id.to_owned(),
                strategy: ReplicationStrategy::CustomProbe,
                hypothesis: format!(
                    "Ephemeral reversible behavioral hook probe ({mode_word}) on {cand_rva:#x} observes >= {min_hits} hit(s) and disarms cleanly."
                ),
                command: format!(
                    "run_recipe verify_hook mode={mode_word} goal={goal_id} rva={cand_rva:#x}"
                ),
                outcome,
                summary: detail.clone(),
                evidence_refs: vec![format!("fn:0x{cand_rva:08X}")],
                suggested_human_test: None,
                attested_by,
            },
            cand_rva,
        )
        .map_err(|e| Stop::failed(format!("verify_hook replication cannot be recorded: {e}")))?;

        if !passed {
            return Err(Stop::failed(format!(
                "{detail} (replication {})",
                attempt.id
            )));
        }

        Ok(json!({
            "passed": true,
            "mode": mode_word,
            "candidate_rva": format!("{cand_rva:#x}"),
            "hits": hits,
            "captured_rcx": (mode_word == "capture_rcx").then(|| format!("{value:#x}")),
            "captured_rcx_nonzero": (mode_word == "capture_rcx").then_some(value != 0),
            "disarmed": true,
            "replication": attempt.id,
            "attested_by": attempt.attested_by.map(|a| a.to_string()),
        }))
    }

    fn disarm_probe_or_latch(&mut self, goal_id: &str) -> Result<(), Stop> {
        let mut last_err = String::new();
        for try_idx in 0..DISARM_TRIES {
            let reply = self
                .server
                .live_session
                .as_mut()
                .ok_or_else(|| Stop::failed("no live session"))
                .and_then(|s| {
                    s.ask(&json!({ "cmd": "probe_disarm" }))
                        .map_err(Stop::failed)
                });
            match reply {
                Ok(v) if v.get("armed").and_then(Value::as_bool) == Some(false) => return Ok(()),
                Ok(v) => last_err = format!("probe_disarm returned unexpected reply: {v}"),
                Err(e) => last_err = e.why,
            }
            if try_idx + 1 < DISARM_TRIES {
                self.sleep(DISARM_RETRY_WAIT);
            }
        }

        // Disarm failed after retries: latch stop flag, journal hazard, end live session!
        let note = "behavioral hook probe could not be disarmed";
        if let Some(mode) = self.server.autopilot.as_mut() {
            mode.latch_stop(note);
            let _ = mode.live_parts().0.dir.set_flag(Flag::Stop, note);
            let _ = mode.journal().append(
                NewEntry::new(LIVE_STAGE, PROBE_DISARM_FAILED_LINE, Status::Failed)
                    .tool("run_recipe")
                    .goal(Some(goal_id))
                    .note("probe_disarm_failed"),
            );
            let _ = mode.journal().append(
                NewEntry::new(LIVE_STAGE, HAZARD_STEP, Status::Done)
                    .tool("run_recipe")
                    .goal(Some(goal_id))
                    .note("probe_disarm_failed"),
            );
        }
        let _ = self.end_existing(
            end_reason::PROBE_DISARM_FAILED,
            "behavioral hook probe could not be disarmed",
        );
        Err(Stop::failed(format!(
            "the behavioral hook probe could not be disarmed ({last_err}); stop flag latched and live session ended"
        )))
    }
}
