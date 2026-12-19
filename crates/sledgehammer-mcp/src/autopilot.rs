//! Autopilot mode of the goals server: `--goals-project <dir> --autopilot <run-dir>`.
//!
//! The Autopilot harness (`sledgehammer-autopilot run`) starts the model's session
//! with this server. In this mode the server:
//!
//! * reads the run's `mission.toml` and `recon.json` when it starts, and refuses to
//!   start without them or for another project's run;
//! * forces `--redact` when the mission says so, and opens no live session unless the
//!   fence's live verdict allows live play;
//! * wraps every `tools/call`: it journals `started`, then checks the owner's `pause`
//!   and `stop` flags and the stop rules (an error that tells the model to end its
//!   session), then the fence, runs the tool, and journals `done`, `failed` or
//!   `refused` with digests of the call's input and output;
//! * adds `autopilot_status` and `hold_goal`.
//!
//! Outside this mode the server behaves exactly as before.

use std::path::Path;
use std::time::Instant;

use serde_json::{json, Value};
use sledgehammer_autopilot::fence::{Fence, ToolCall};
use sledgehammer_autopilot::journal::{
    hash_value, CrashAt, Entry, Follower, Journal, NewEntry, Status, TOOL_CALL_STEP,
};
use sledgehammer_autopilot::mission::{normalize, Mission};
use sledgehammer_autopilot::recon::{read_recon, ReconReport};
use sledgehammer_autopilot::rundir::{RunDir, RunStatus};
use sledgehammer_autopilot::stage_for_tool;
use sledgehammer_autopilot::stop::{self, Halt, StopInputs, MAX_CRASHES, MAX_MISSES};
use sledgehammer_scan::TargetKind;

use crate::goals_server::{GoalsConfig, GoalsServer};

/// The tools only autopilot mode adds.
pub const AUTOPILOT_TOOL_NAMES: &[&str] = &["autopilot_status", "hold_goal"];

/// Longest `hold_goal` reason, in characters.
const MAX_HOLD_REASON: usize = 600;

/// One Autopilot run, as the goals server sees it.
#[derive(Debug)]
pub struct AutopilotMode {
    run: RunDir,
    mission: Mission,
    recon: ReconReport,
    fence: Fence,
    journal: Journal,
    follower: Follower,
}

impl AutopilotMode {
    /// Opens the run folder `run_dir` for the project `project_dir`.
    ///
    /// # Errors
    /// The folder is not a run, its mission copy or recon report is missing or
    /// invalid, the run belongs to another project, or it is stopped or finished.
    pub fn open(run_dir: &Path, project_dir: &Path) -> Result<Self, String> {
        let run = RunDir::open(run_dir).map_err(|e| format!("--autopilot: {e}"))?;
        if !run.mission_path().is_file() {
            return Err(format!(
                "--autopilot: run {} has no mission.toml; start runs with sledgehammer-autopilot run",
                run.id()
            ));
        }
        let mission =
            Mission::load(&run.mission_path()).map_err(|e| format!("--autopilot: {e}"))?;
        if !run.recon_path().is_file() {
            return Err(format!(
                "--autopilot: run {} has no recon.json; stage S1 (recon) must finish first",
                run.id()
            ));
        }
        let recon = read_recon(&run.recon_path()).map_err(|e| format!("--autopilot: {e}"))?;
        let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| normalize(p));
        if real(&mission.game.project) != real(project_dir) {
            return Err(format!(
                "--autopilot: run {} belongs to project {}, not {}",
                run.id(),
                mission.game.project.display(),
                project_dir.display()
            ));
        }
        let state = run.read_state().map_err(|e| format!("--autopilot: {e}"))?;
        if matches!(state.status, RunStatus::Stopped | RunStatus::Finished) {
            return Err(format!(
                "--autopilot: run {} is {}; nothing more runs in it",
                run.id(),
                state.status.as_str()
            ));
        }
        let base = std::env::current_dir().map_err(|e| format!("current folder: {e}"))?;
        let fence = Fence::new(&mission, &recon, &base);
        Ok(Self {
            journal: Journal::new(run.journal_path()),
            follower: Follower::new(run.journal_path()),
            run,
            mission,
            recon,
            fence,
        })
    }

    /// Applies the mission to the server's configuration: redaction when the mission
    /// asks for it, the mission's EXE when none is given, and no live session unless
    /// the fence allows live play.
    pub fn configure(&self, config: &mut GoalsConfig) {
        if self.mission.settings.redact {
            config.redact = true;
        }
        if config.exe_path.is_none() {
            config.exe_path = Some(self.mission.game.exe.clone());
        }
        if !self.fence.live_allowed() {
            config.live = false;
            config.free_play = false;
        }
    }

    /// The run's mission copy.
    #[must_use]
    pub const fn mission(&self) -> &Mission {
        &self.mission
    }

    /// The fence for this run.
    #[must_use]
    pub const fn fence(&self) -> &Fence {
        &self.fence
    }

    /// What `initialize` reports about the run.
    #[must_use]
    pub fn server_info(&self) -> Value {
        json!({
            "run_id": self.run.id(),
            "live_allowed": self.fence.live_allowed(),
            "live_refused_because": self.fence.live().refused_because(),
            "journal": "every tool call is journaled; when a call says the run is paused or stopped, end the session",
        })
    }

    fn halt(&mut self) -> Result<Option<Halt>, String> {
        let summary = self.follower.refresh()?;
        Ok(stop::check(&StopInputs {
            cap_usd: self.mission.settings.model_usd,
            summary,
            flags: self.run.flags(),
            recon_hazard: self.recon.refuses_all(),
        }))
    }

    fn status(&mut self) -> Result<Value, String> {
        let halt = self.halt()?;
        let summary = self.follower.summary();
        let state = self.run.read_state()?;
        Ok(json!({
            "run_id": self.run.id(),
            "status": state.status.as_str(),
            "stage": state.stage,
            "spend_usd": summary.cost_usd(),
            "cap_usd": self.mission.settings.model_usd,
            "cap_note": "0 means no cap; spend is always reported",
            "stop_counters": {
                "consecutive_misses": summary.consecutive_misses,
                "max_misses": MAX_MISSES,
                "crashes": summary.crashes,
                "max_crashes": MAX_CRASHES,
                "hazards": summary.hazards,
            },
            "halt": halt.map(|h| h.to_json()),
            "flags": self.run.flags(),
            "journal": { "lines": summary.entries, "open_steps": summary.open_steps().len() },
            "fence": self.fence.summary(),
        }))
    }
}

/// The definitions of the autopilot-only tools.
#[must_use]
pub fn tools() -> Vec<Value> {
    vec![
        json!({
            "name": "autopilot_status",
            "description": "Autopilot run status: run ID, stage, spend so far and the owner's cap (0 means no cap), the stop counters (failed steps in a row, game crashes, hazards), whether a stop or pause rule holds now, and the fence (live verdict, code ranges tools may not touch, the five rules). Read-only.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "hold_goal",
            "description": "Hold a goal this run cannot finish honestly, with the reason (the same as `goals hold` on the command line). A held goal stays out of exports until the owner reopens it; the owner sees the reason in the run report.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "reason": { "type": "string", "minLength": 1, "maxLength": MAX_HOLD_REASON }
                },
                "required": ["goal_id", "reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
    ]
}

fn error_result(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

fn ok_result(v: Value) -> Value {
    json!({ "content": [{ "type": "text", "text": v.to_string() }], "structuredContent": v })
}

fn is_live_tool(name: &str) -> bool {
    name.starts_with("live_") || name.starts_with("session_")
}

impl GoalsServer {
    /// A test seam: this server's journal dies at a line, as if its process did.
    #[doc(hidden)]
    pub fn set_autopilot_crash_at(&mut self, at: Option<CrashAt>) {
        if let Some(mode) = &mut self.autopilot {
            mode.journal.set_crash_at(at);
        }
    }

    /// Whether `rva` arguments of this call are field offsets: the call names a field
    /// kind, or names no kind and its goal is a field-offset goal.
    fn rva_is_offset(&mut self, args: &Value, goal: Option<&str>) -> bool {
        let kind = args
            .get("kind")
            .and_then(Value::as_str)
            .map(|k| k.trim().to_ascii_lowercase());
        match kind.as_deref() {
            Some("field_offset" | "field") => true,
            Some("function" | "fn" | "data" | "global" | "vtable") => false,
            _ => goal.is_some_and(|id| {
                self.workspace
                    .catalog_mut()
                    .get(id)
                    .is_some_and(|g| g.kind == TargetKind::FieldOffset)
            }),
        }
    }

    /// `tools/call` in autopilot mode.
    pub(crate) fn autopilot_call(&mut self, params: &Value) -> Value {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let goal = args
            .get("goal_id")
            .and_then(Value::as_str)
            .filter(|g| !g.is_empty() && g.len() <= 200 && !g.chars().any(char::is_control))
            .map(str::to_owned);
        let rva_is_offset = self.rva_is_offset(&args, goal.as_deref());
        let Some(mode) = self.autopilot.as_mut() else {
            return self.run_tool(params);
        };

        // The tool name goes into the journal only when it is a plain word.
        let journal_name = if !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            name.clone()
        } else {
            "unknown_tool".to_owned()
        };
        let started = match mode.journal.append(
            NewEntry::new(stage_for_tool(&name), TOOL_CALL_STEP, Status::Started)
                .tool(&journal_name)
                .goal(goal.as_deref())
                .inputs(hash_value(&args)),
        ) {
            Ok(e) => e,
            Err(e) => {
                return error_result(&format!(
                    "the run journal cannot be written ({e}), so nothing ran; end your session so the harness can resume the run"
                ))
            }
        };

        if name != "autopilot_status" {
            let halt = match mode.halt() {
                Ok(h) => h,
                Err(e) => Some(Halt::Hazard {
                    reason: format!("the run journal cannot be read: {e}"),
                }),
            };
            if let Some(halt) = halt {
                let verb = if halt.is_pause() { "paused" } else { "stopped" };
                let text = format!(
                    "the run is {verb}: {}. Nothing ran. End your session now; {}",
                    halt.reason(),
                    if halt.is_pause() {
                        "the harness resumes the run when the owner says so."
                    } else {
                        "the run will not resume."
                    }
                );
                return Self::refuse(mode, &started, &text);
            }
            let call = ToolCall {
                tool: &name,
                args: &args,
                live: is_live_tool(&name),
                rva_is_offset,
            };
            if let Err(refusal) = mode.fence.check(&call) {
                return Self::refuse(mode, &started, &refusal.to_string());
            }
        }

        let t0 = Instant::now();
        let result = match name.as_str() {
            "autopilot_status" => match mode.status() {
                Ok(v) => ok_result(v),
                Err(e) => error_result(&e),
            },
            "hold_goal" => match self.hold_goal(&args) {
                Ok(v) => ok_result(v),
                Err(e) => error_result(&e),
            },
            _ => self.run_tool(params),
        };
        let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let failed = result.get("isError").and_then(Value::as_bool) == Some(true);
        let output = result
            .get("structuredContent")
            .or_else(|| result.get("content"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut end =
            NewEntry::ending(&started, if failed { Status::Failed } else { Status::Done })
                .outputs(hash_value(&output))
                .ms(ms);
        if failed {
            if let Some(text) = result.pointer("/content/0/text").and_then(Value::as_str) {
                end = end.note(text);
            }
        }
        let Some(mode) = self.autopilot.as_mut() else {
            return result;
        };
        match mode.journal.append(end) {
            Ok(_) => result,
            Err(e) => error_result(&format!(
                "the tool ran, but the run journal cannot be written ({e}); end your session so the harness can resume the run"
            )),
        }
    }

    fn refuse(mode: &mut AutopilotMode, started: &Entry, text: &str) -> Value {
        match mode
            .journal
            .append(NewEntry::ending(started, Status::Refused).note(text))
        {
            Ok(_) => error_result(text),
            Err(e) => error_result(&format!(
                "{text} (and the run journal cannot be written: {e})"
            )),
        }
    }

    /// `hold_goal`: the `goals hold` path, through the workspace.
    fn hold_goal(&mut self, args: &Value) -> Result<Value, String> {
        let id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or("goal_id (non-empty string) is required")?;
        let reason = args
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or("reason (non-empty string) is required")?;
        if reason.chars().count() > MAX_HOLD_REASON {
            return Err(format!(
                "reason is longer than {MAX_HOLD_REASON} characters"
            ));
        }
        self.workspace.reload_goals()?;
        self.workspace.catalog_mut().hold_goal(id, reason)?;
        self.workspace.save_goals()?;
        Ok(json!({ "goal_id": id, "status": "held", "hold_reason": reason }))
    }
}
