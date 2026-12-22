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
//! * adds `autopilot_status`, `hold_goal` and `approve_goal`;
//! * when the fence allows live play, adds the live session tools
//!   (`crate::live_driver`), and refuses every other live tool until a session started
//!   through them is up.
//!
//! `approve_goal` is the only way a model approves a goal. The server signs the approval as
//! the mission's lead model (`model:<id>`), follows the run's policy (`policy.json`, see
//! [`sledgehammer_autopilot::policy`]), counts the game's clean runs from the trust ledger
//! ([`sledgehammer_autopilot::trust`]) and writes the ledger line before the approval.
//!
//! Outside this mode the server behaves exactly as before: no `approve_goal`, and agents
//! cannot approve.

use std::path::Path;
use std::time::Instant;

use serde_json::{json, Value};
use sledgehammer_autopilot::fence::{Fence, ToolCall, FIELD_OFFSET_TOOL, GOAL_CODE_TOOLS};
use sledgehammer_autopilot::journal::{
    hash_value, CrashAt, Entry, Follower, Journal, NewEntry, Status, TOOL_CALL_STEP,
};
use sledgehammer_autopilot::live_session::{LiveDriver, LiveError, LiveWorld, RunContext};
use sledgehammer_autopilot::mission::{normalize, Mission};
use sledgehammer_autopilot::policy::{
    measured_road_error_ppm_for, read_run_policy, run_policy, run_policy_path, RunPolicy,
};
use sledgehammer_autopilot::recon::{read_recon, ReconReport};
use sledgehammer_autopilot::rundir::{RunDir, RunLock, RunStatus, MCP_LOCK_FILE};
use sledgehammer_autopilot::stage_for_tool;
use sledgehammer_autopilot::stop::{self, Halt, StopInputs, MAX_CRASHES, MAX_MISSES};
use sledgehammer_autopilot::trust::{self, TrustEvent};
use sledgehammer_discover::approvals::load_approval_queue;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::Goal;
use sledgehammer_discover::model_approval::{
    check_run_may_hold, record_model_approval, ModelApprovalInput, MAX_MODEL_NOTES,
    MODEL_NOTE_CHARS, MODEL_REASON_CHARS,
};
use sledgehammer_discover::policy::{road_kind, ApprovalTier};
use sledgehammer_scan::{PeImage, TargetKind};

use crate::goals_server::{GoalsConfig, GoalsServer};

/// The tools only autopilot mode adds.
pub const AUTOPILOT_TOOL_NAMES: &[&str] = &["autopilot_status", "hold_goal", "approve_goal"];

/// Longest `hold_goal` reason, in characters.
const MAX_HOLD_REASON: usize = 600;

/// The arguments `approve_goal` takes.
const APPROVE_KEYS: [&str; 5] = ["goal_id", "tier", "beliefs", "rivals_ruled_out", "reason"];

/// What the server tells the model about approvals in autopilot mode, in place of the
/// offline note that agents cannot approve.
const APPROVAL_NOTE: &str = "In this run you may approve a goal with approve_goal, as the run's lead model and under the run's policy: the server re-judges the goal, keeps only tool-checked roads as evidence, flags what is missing, and refuses tiers the policy leaves to the owner, Held goals and goals with active contradictions. Contract-tier approvals wait for the owner's batch until this game has enough clean runs, and the owner may revert any model approval.";

/// The offline note that [`APPROVAL_NOTE`] replaces.
const OWNER_ONLY_NOTE: &str =
    "Agents cannot approve; only the maintainer approves via Desktop or CLI.";

/// The server's instructions text for an autopilot run, from the offline text `extra`.
#[must_use]
pub(crate) fn approval_instructions(extra: &str) -> String {
    if extra.contains(OWNER_ONLY_NOTE) {
        extra.replace(OWNER_ONLY_NOTE, APPROVAL_NOTE)
    } else {
        format!("{extra} {APPROVAL_NOTE}")
    }
}

/// One Autopilot run, as the goals server sees it.
#[derive(Debug)]
pub struct AutopilotMode {
    run: RunDir,
    mission: Mission,
    recon: ReconReport,
    fence: Fence,
    journal: Journal,
    follower: Follower,
    /// The run's MCP server lock, once [`Self::lock_run`] took it; held until the process
    /// ends.
    server_lock: Option<RunLock>,
    /// The live session driver.
    live: LiveDriver,
    latched_stop: Option<String>,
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
            server_lock: None,
            live: LiveDriver::new(LiveWorld::system()),
            latched_stop: None,
        })
    }

    /// The run's context and its live session driver.
    pub(crate) fn live_parts(&mut self) -> (RunContext<'_>, &mut LiveDriver) {
        (
            RunContext {
                dir: &self.run,
                mission: &self.mission,
                recon: &self.recon,
                journal: &self.journal,
            },
            &mut self.live,
        )
    }

    /// Replaces the live session driver's world (tests).
    pub(crate) fn set_live_world(&mut self, world: LiveWorld) {
        self.live = LiveDriver::new(world);
    }

    /// Takes the run's MCP server lock ([`MCP_LOCK_FILE`]) for the rest of this process's
    /// life. A server that serves tools takes it before it reads its first request, so no
    /// two servers change the project at once: a session that outlived its kill keeps the
    /// lock until the operating system ends it, and the next session's server refuses to
    /// start meanwhile.
    ///
    /// # Errors
    /// Another server holds the lock, or the lock file cannot be opened.
    pub fn lock_run(&mut self) -> Result<(), String> {
        if self.server_lock.is_some() {
            return Ok(());
        }
        let lock = self
            .run
            .try_lock_mcp()
            .map_err(|e| format!("--autopilot: {e}"))?
            .ok_or_else(|| {
                format!(
                    "--autopilot: another sledgehammer-mcp server holds run {}'s {MCP_LOCK_FILE}; only one server serves a run at a time, and the lock is released when that process ends",
                    self.run.id()
                )
            })?;
        self.server_lock = Some(lock);
        // A live session whose server died is marked interrupted before this one serves.
        let (ctx, driver) = self.live_parts();
        driver
            .recover(&ctx)
            .map_err(|e| format!("--autopilot: live sessions: {e}"))?;
        Ok(())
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

    /// Recon's thin-catalog number (null for a recon report written before it existed).
    pub(crate) fn thin_catalog_json(&self) -> Value {
        json!(self.recon.thin_catalog)
    }

    /// The run's journal (`read_screen` journals its step and helper calls in it).
    pub(crate) const fn journal(&self) -> &Journal {
        &self.journal
    }

    /// The run folder (helper calls run in it).
    pub(crate) fn run_path(&self) -> &Path {
        self.run.path()
    }

    /// Sleeps on the live session driver's clock (a recipe's watch waits for hits).
    pub(crate) fn live_sleep(&self, d: std::time::Duration) {
        self.live.world().clock.sleep(d);
    }

    /// The live session driver's clock (`read_screen` spaces double reads and wait rounds
    /// through it).
    pub(crate) fn live_clock(&self) -> &dyn sledgehammer_autopilot::consent::Clock {
        self.live.world().clock.as_ref()
    }

    /// Whether the run is paused or stopped now (a long `read_screen` wait asks).
    pub(crate) fn check_halt(&mut self) -> Result<Option<Halt>, String> {
        self.halt()
    }

    /// What `initialize` reports about the run.
    #[must_use]
    pub fn server_info(&self) -> Value {
        json!({
            "run_id": self.run.id(),
            "live_allowed": self.fence.live_allowed(),
            "live_refused_because": self.fence.live().refused_because(),
            "journal": "every tool call is journaled; when a call says the run is paused or stopped, end the session",
            "live_sessions": if self.fence.live_allowed() {
                "live tools work only while a session started with live_session_start is up"
            } else {
                "no live play in this run"
            },
        })
    }

    /// A failed rollback must block subsequent work even if storage has failed.
    pub(crate) fn latch_stop(&mut self, reason: &str) {
        self.latched_stop = Some(reason.to_owned());
    }

    fn halt(&mut self) -> Result<Option<Halt>, String> {
        if let Some(reason) = &self.latched_stop {
            return Ok(Some(Halt::Hazard {
                reason: reason.clone(),
            }));
        }
        // A run that is over refuses every call, whatever its journal and flags say.
        let state = self.run.read_state()?;
        if matches!(state.status, RunStatus::Stopped | RunStatus::Finished) {
            return Ok(Some(Halt::RunOver {
                status: state.status.as_str().to_owned(),
            }));
        }
        let summary = self.follower.refresh()?;
        Ok(stop::check(&StopInputs {
            cap_usd: self.mission.settings.model_usd,
            summary,
            flags: self.run.flags(),
            recon_hazard: self.recon.refuses_all(),
        }))
    }

    /// The run's policy: its `policy.json`, or, for a run started before runs kept one, the
    /// policy its mission copy gives.
    pub(crate) fn policy(&self) -> Result<RunPolicy, String> {
        if std::fs::symlink_metadata(run_policy_path(&self.run)).is_ok() {
            read_run_policy(&self.run)
        } else {
            run_policy(&self.mission)
        }
    }

    /// What `autopilot_status` says about model approvals in this run.
    fn approvals(&self) -> Value {
        let found = self.policy().and_then(|p| {
            trust::clean_runs(&p.trust_ledger, &p.game)
                .map(|t| (p, t.clean_runs))
                .map_err(|e| format!("trust ledger: {e}"))
        });
        match found {
            Ok((p, clean_runs)) => json!({
                "model_may_approve": p.effective.model_may_approve,
                "game": p.game,
                "clean_runs": clean_runs,
                "contract_after_clean_runs": p.effective.contract_after_clean_runs,
                "contract_waits_for_owner": clean_runs < p.effective.contract_after_clean_runs,
                "confirm_own_trials": p.effective.confirm_own_trials,
            }),
            Err(e) => json!({ "error": e, "note": "approve_goal is refused until this is fixed" }),
        }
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
            "thin_catalog": self.thin_catalog_json(),
            "approvals": self.approvals(),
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
            "description": "Hold a goal this run cannot finish honestly, with the reason (the same as `goals hold` on the command line). A held goal stays out of exports until the owner reopens it; the owner sees the reason in the run report. An Approved goal can be held only when this run's own model approval approved it; the owner's approvals stay.",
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
        json!({
            "name": "approve_goal",
            "description": "Approve a goal as the run's lead model, under the run's policy (see autopilot_status.approvals). The server re-judges the goal and records the approval with its tool-checked roads and flags (no tool-checked semantic road; judge below high_confidence_ready; a road kind whose measured error is above the ceiling) next to your beliefs, the rivals you ruled out and your reason; you cannot attest roads yourself. Refused for a tier the policy leaves to the owner, a Held goal, a goal with active contradictory evidence, and a goal the judge still bounces (more research or a self-replication first). Contract-tier approvals wait for the owner's batch until this game has enough clean runs; an approval that does not wait approves the goal exactly as the owner's would, with every signature re-verified on the EXE. The owner may revert any model approval.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "tier": {
                        "type": "string",
                        "enum": ["contract", "breadth", "patch_carry"],
                        "description": "The goal's tier, when you name one; the server derives it and refuses a looser one."
                    },
                    "beliefs": {
                        "type": "array",
                        "items": { "type": "string", "minLength": MODEL_NOTE_CHARS.0, "maxLength": MODEL_NOTE_CHARS.1 },
                        "minItems": 1,
                        "maxItems": MAX_MODEL_NOTES,
                        "description": "What you believe the goal's target does, one short sentence each."
                    },
                    "rivals_ruled_out": {
                        "type": "array",
                        "items": { "type": "string", "minLength": MODEL_NOTE_CHARS.0, "maxLength": MODEL_NOTE_CHARS.1 },
                        "minItems": 1,
                        "maxItems": MAX_MODEL_NOTES,
                        "description": "The rival candidates you ruled out, and how."
                    },
                    "reason": { "type": "string", "minLength": MODEL_REASON_CHARS.0, "maxLength": MODEL_REASON_CHARS.1 }
                },
                "required": ["goal_id", "beliefs", "rivals_ruled_out", "reason"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }),
    ]
}

/// `approve_goal`'s arguments, checked.
struct ApproveArgs {
    goal_id: String,
    tier: Option<ApprovalTier>,
    beliefs: Vec<String>,
    rivals_ruled_out: Vec<String>,
    reason: String,
}

impl ApproveArgs {
    /// Checks the arguments' shape; the approval checks their content.
    fn parse(args: &Value) -> Result<Self, String> {
        let map = args.as_object().ok_or("arguments must be an object")?;
        if let Some(key) = map.keys().find(|k| !APPROVE_KEYS.contains(&k.as_str())) {
            return Err(format!(
                "unknown argument '{key}'; approve_goal takes {}",
                APPROVE_KEYS.join(", ")
            ));
        }
        let text = |key: &str| {
            map.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
                .ok_or_else(|| format!("{key} (non-empty string) is required"))
        };
        let notes = |key: &str| -> Result<Vec<String>, String> {
            map.get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("{key} (array of strings) is required"))?
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{key} holds strings only"))
                })
                .collect()
        };
        let tier = match map.get("tier") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(ApprovalTier::parse(s)?),
            Some(_) => return Err("tier must be contract, breadth or patch_carry".into()),
        };
        Ok(Self {
            goal_id: text("goal_id")?,
            tier,
            beliefs: notes("beliefs")?,
            rivals_ruled_out: notes("rivals_ruled_out")?,
            reason: text("reason")?,
        })
    }
}

pub(crate) fn error_result(text: &str) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": true })
}

pub(crate) fn ok_result(v: Value) -> Value {
    json!({ "content": [{ "type": "text", "text": v.to_string() }], "structuredContent": v })
}

/// `true` for an MCP result that is an error.
pub(crate) fn is_error(result: &Value) -> bool {
    result.get("isError").and_then(Value::as_bool) == Some(true)
}

fn is_live_tool(name: &str) -> bool {
    name.starts_with("live_")
        || name.starts_with("session_")
        || name == "read_screen"
        || matches!(name, "run_recipe" | "follow_plan")
        || name == sledgehammer_autopilot::harvest::HARVEST_TOOL
}

/// Cleanup remains available even when a hazard ended the run.
pub(crate) fn hazard_blocks(name: &str) -> bool {
    is_live_tool(name) && !is_cleanup(name)
}

fn is_cleanup(name: &str) -> bool {
    matches!(name, "live_session_end" | "session_end" | "live_end")
}

/// Whether a call starts its own game and so needs no live session up: the harvest tool,
/// and `run_recipe` with a recipe made of harvest steps alone (the format keeps those apart
/// from every other step).
fn starts_own_session(name: &str, args: &Value) -> bool {
    match name {
        n if n == sledgehammer_autopilot::harvest::HARVEST_TOOL => true,
        "run_recipe" => args
            .get("recipe")
            .and_then(|r| sledgehammer_autopilot::recipe::Recipe::from_value(r).ok())
            .is_some_and(|r| r.is_harvest()),
        _ => false,
    }
}

/// How [`GoalsServer::checked_call`] journals one call.
pub(crate) struct Line<'a> {
    /// The journal stage.
    pub(crate) stage: &'a str,
    /// The journal step: `tool_call` for the model's own calls.
    pub(crate) step: &'a str,
    /// The goal the call is about.
    pub(crate) goal: Option<&'a str>,
    /// Whether an error's or a refusal's text goes into the line's note (the model's own
    /// calls, as before). A recipe's steps note only what refused or failed them, never a
    /// text that may hold an address or a value.
    pub(crate) texts: bool,
}

/// What one call through [`GoalsServer::checked_call`] came to.
pub(crate) struct Checked {
    /// The MCP result.
    pub(crate) result: Value,
    /// How its journal line ended.
    pub(crate) status: Status,
    /// What refused it, when a rule did: `halt`, `fence`, `live_gate`, `screen_gate` or
    /// `driver`. A screen-gate refusal ends its line `failed` (a miss toward the stop
    /// rule, as it always was); the others end `refused`.
    pub(crate) refused_by: Option<&'static str>,
}

/// What a tool's own code answered, before the journal's last line.
pub(crate) struct Ran {
    /// The MCP result.
    pub(crate) result: Value,
    /// The line's status, when the tool decides it (a recipe that ran but failed);
    /// otherwise an error result is `failed` and anything else `done`.
    pub(crate) status: Option<Status>,
    /// The line's note, when the tool decides it.
    pub(crate) note: Option<String>,
}

impl Ran {
    fn plain(result: Value) -> Self {
        Self {
            result,
            status: None,
            note: None,
        }
    }
}

impl From<Result<Value, String>> for Ran {
    fn from(r: Result<Value, String>) -> Self {
        Self::plain(match r {
            Ok(v) => ok_result(v),
            Err(e) => error_result(&e),
        })
    }
}

/// What the fence reads from the project for one call (see `GoalsServer::stored_fence`).
#[derive(Debug, Default)]
pub(crate) struct StoredFence {
    /// The call's top-level `rva` is a field offset.
    rva_is_offset: bool,
    /// The goals whose stored addresses the tool reads.
    goals: Vec<Goal>,
    /// The rivals the named goal's open approval requests list.
    rivals: Vec<u32>,
}

impl GoalsServer {
    /// A test seam: this server's journal dies at a line, as if its process did.
    #[doc(hidden)]
    pub fn set_autopilot_crash_at(&mut self, at: Option<CrashAt>) {
        if let Some(mode) = &mut self.autopilot {
            mode.journal.set_crash_at(at);
        }
    }

    /// In autopilot mode, takes the run's MCP server lock for the rest of this process's
    /// life ([`AutopilotMode::lock_run`]); without autopilot mode it does nothing. The
    /// server binary calls it before it serves; `--describe` and `--client-config` serve
    /// nothing and do not.
    ///
    /// # Errors
    /// Another server holds the run's lock, or the lock file cannot be opened.
    pub fn lock_autopilot_run(&mut self) -> Result<(), String> {
        match &mut self.autopilot {
            Some(mode) => mode.lock_run(),
            None => Ok(()),
        }
    }

    /// What the fence needs from `goals.json` for one call, reloaded now: the goal may have
    /// changed since the server opened (the harness and the owner write `goals.json` too),
    /// and an old candidate must not decide the fence. Nothing here comes from the call's
    /// own arguments but the goal it names.
    ///
    /// For a tool on [`GOAL_CODE_TOOLS`]: whether the call's top-level `rva` is a field
    /// offset (only `propose_candidate` on a goal stored as `field_offset`), and the goals
    /// whose stored addresses the fence checks (the named goal; for `verify_candidates`
    /// with no goal, every goal with a candidate). For `run_replication`, also the rivals
    /// the named goal's approval requests list, which the rival check reads.
    pub(crate) fn stored_fence(&mut self, tool: &str, args: &Value) -> Result<StoredFence, String> {
        let mut out = StoredFence::default();
        if !GOAL_CODE_TOOLS.contains(&tool) {
            return Ok(out);
        }
        self.workspace.reload_goals().map_err(|e| {
            format!("goals.json cannot be read, so the fence cannot check this call: {e}")
        })?;
        let named = args.get("goal_id").and_then(Value::as_str).map(str::trim);
        let catalog = self.workspace.catalog_mut();
        out.goals = match named {
            Some(id) => catalog.get(id).cloned().into_iter().collect(),
            None if tool == "verify_candidates" => catalog
                .goals
                .iter()
                .filter(|g| g.candidate.is_some())
                .cloned()
                .collect(),
            None => Vec::new(),
        };
        out.rva_is_offset = tool == FIELD_OFFSET_TOOL
            && named.is_some()
            && out
                .goals
                .first()
                .is_some_and(|g| g.kind == TargetKind::FieldOffset);
        if tool == "run_replication" {
            if let Some(goal) = out.goals.first() {
                let queue = load_approval_queue(self.workspace.project_dir()).map_err(|e| {
                    format!("the approval queue cannot be read, so the fence cannot check this call: {e}")
                })?;
                out.rivals = queue
                    .pending_clear
                    .iter()
                    .chain(&queue.pending_needs_decision)
                    .filter(|r| r.goal_id == goal.id)
                    .flat_map(|r| r.rival_options.iter().map(|o| o.rva))
                    .collect();
            }
        }
        Ok(out)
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
        if self.autopilot.is_none() {
            return self.run_tool(params);
        }
        let line = Line {
            stage: stage_for_tool(&name),
            step: TOOL_CALL_STEP,
            goal: goal.as_deref(),
            texts: true,
        };
        self.checked_call(&name, &args, &line).result
    }

    /// One tool call in autopilot mode, through the one path every call takes: the
    /// journal's `started` line, the halt and stop rules, the fence, the live gate, the
    /// screen gate, the tool, and the journal's last line. The model's own calls come here
    /// (`tool_call` lines), and so does every call a live recipe makes (`recipe_step`
    /// lines): nothing a recipe does goes around a rule.
    pub(crate) fn checked_call(&mut self, name: &str, args: &Value, line: &Line<'_>) -> Checked {
        let params = json!({ "name": name, "arguments": args });
        let stored = self.stored_fence(name, args);
        let live_offered = self.offers_live_sessions();
        let Some(mode) = self.autopilot.as_mut() else {
            let result = self.run_tool(&params);
            let status = if is_error(&result) {
                Status::Failed
            } else {
                Status::Done
            };
            return Checked {
                result,
                status,
                refused_by: None,
            };
        };

        // The tool name goes into the journal only when it is a plain word.
        let journal_name = if !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            name.to_owned()
        } else {
            "unknown_tool".to_owned()
        };
        let hazard = self
            .screen
            .hazard
            .as_ref()
            .filter(|_| hazard_blocks(name))
            .map(|seen| format!("read_screen saw {seen} on screen. This hazard blocks live work."));
        let started = match mode.journal.append(
            NewEntry::new(line.stage, line.step, Status::Started)
                .tool(&journal_name)
                .goal(line.goal)
                .inputs(hash_value(args)),
        ) {
            Ok(e) => e,
            Err(e) => {
                if is_cleanup(name) {
                    self.shutdown_live();
                }
                let why = hazard.unwrap_or_else(|| format!("the run journal cannot be written ({e}); end your session so the harness can resume the run"));
                return Checked {
                    result: error_result(&why),
                    status: Status::Failed,
                    refused_by: None,
                };
            }
        };

        if let Some(why) = hazard {
            return Self::refuse(mode, &started, &why, line, "screen_gate");
        }
        if name != "autopilot_status" {
            let halt = match mode.halt() {
                Ok(h) => h,
                Err(e) => Some(Halt::Hazard {
                    reason: format!("the run journal cannot be read: {e}"),
                }),
            };
            if let Some(halt) = halt.filter(|_| !is_cleanup(name)) {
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
                return Self::refuse(mode, &started, &text, line, "halt");
            }
            // The arguments, then what the tool reads from the project: the stored
            // addresses of the goals whose code it reads, and the rivals it takes from the
            // goal's approval requests. A tool that names a goal, not an address, never
            // works inside an opaque range either.
            let stored = match stored {
                Ok(s) => s,
                Err(e) => return Self::refuse(mode, &started, &e, line, "fence"),
            };
            let checked = stored.check(&mode.fence, name, args);
            if let Err(refusal) = checked {
                return Self::refuse(mode, &started, &refusal.to_string(), line, "fence");
            }
            if is_live_tool(name) && !starts_own_session(name, args) {
                if name == "read_screen" && self.screen.defer_hazard {
                    // All admission checks still apply. A refusal must not end
                    // the link needed to restore the original value.
                    let mut guard_failed = false;
                    let check = crate::live_driver::with_driver(
                        mode,
                        self.live_session.as_mut(),
                        |ctx, driver, link| {
                            driver.check_rollback_read(ctx, link, &mut guard_failed)
                        },
                    );
                    if let Err(e) = check {
                        let gate = if guard_failed {
                            "rollback_guard"
                        } else {
                            "rollback_gate"
                        };
                        return Self::refuse(mode, &started, &e.to_string(), line, gate);
                    }
                } else if let Some(text) =
                    crate::live_driver::gate(mode, self.live_session.as_mut(), name)
                {
                    return Self::refuse(mode, &started, &text, line, "live_gate");
                }
            }
        }

        // The screen gate, for the tools the server's own dispatch runs (it checks them
        // there as well; the check changes nothing a second time). Its refusal ends the
        // line `failed`, as it always has, so it counts as a miss toward the stop rule;
        // the caller still learns which rule it was.
        let served = !matches!(name, "autopilot_status" | "hold_goal" | "approve_goal")
            && !crate::live_driver::is_session_tool(name)
            && !crate::recipe::RECIPE_TOOL_NAMES.contains(&name)
            && name != sledgehammer_autopilot::harvest::HARVEST_TOOL;
        let gate = if served {
            self.screen_gate(name, args).err()
        } else {
            None
        };
        let refused_by = gate.as_ref().map(|_| "screen_gate");

        let t0 = Instant::now();
        let Some(mode) = self.autopilot.as_mut() else {
            return Checked {
                result: error_result("autopilot mode ended"),
                status: Status::Failed,
                refused_by,
            };
        };
        if name == "read_screen" {
            self.screen.cancelled = false;
        }
        let ran: Ran = match name {
            _ if gate.is_some() => {
                let why = gate.unwrap_or_default();
                Ran {
                    result: error_result(&why),
                    status: Some(Status::Failed),
                    note: Some(if line.texts {
                        why
                    } else {
                        "refused by the screen gate".to_owned()
                    }),
                }
            }
            "autopilot_status" => mode.status().into(),
            "hold_goal" => self.hold_goal(args).into(),
            "approve_goal" => self.approve_goal(args).into(),
            "recipe_starter" => self.tool_recipe_starter(args).into(),
            "run_recipe" => self.tool_run_recipe(args),
            "plan_next" => self.tool_plan_next(args).into(),
            "follow_plan" => self.tool_follow_plan(args),
            sledgehammer_autopilot::harvest::HARVEST_TOOL => self.tool_harvest_registries(args),
            n if crate::live_driver::is_session_tool(n) => {
                match crate::live_driver::call(
                    mode,
                    self.live_session.as_mut(),
                    n,
                    args,
                    live_offered,
                ) {
                    Ok(v) => Ok(v).into(),
                    Err(LiveError::Refused(text)) => {
                        return Self::refuse(mode, &started, &text, line, "driver")
                    }
                    Err(LiveError::Failed(text)) => Err(text).into(),
                }
            }
            _ => {
                let result = self.run_tool(&params);
                self.follow_game_end(name, &result);
                Ran::plain(result)
            }
        };
        let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let cancelled = name == "read_screen" && self.screen.cancelled;
        let refused_by = if cancelled { Some("halt") } else { refused_by };
        let status = ran.status.unwrap_or(if cancelled {
            Status::Refused
        } else if is_error(&ran.result) {
            Status::Failed
        } else {
            Status::Done
        });
        let result = ran.result;
        let output = result
            .get("structuredContent")
            .or_else(|| result.get("content"))
            .cloned()
            .unwrap_or(Value::Null);
        let mut end = NewEntry::ending(&started, status)
            .outputs(hash_value(&output))
            .ms(ms);
        if let Some(note) = ran.note {
            end = end.note(note);
        } else if status != Status::Done {
            if !line.texts || name == "read_screen" {
                end = end.note(status.as_str());
            } else if let Some(text) = result.pointer("/content/0/text").and_then(Value::as_str) {
                end = end.note(text);
            }
        }
        let Some(mode) = self.autopilot.as_mut() else {
            return Checked {
                result,
                status,
                refused_by,
            };
        };
        match mode.journal.append(end) {
            Ok(_) => Checked {
                result,
                status,
                refused_by,
            },
            Err(e) => Checked {
                result: error_result(&format!(
                    "the tool ran, but the run journal cannot be written ({e}); end your session so the harness can resume the run"
                )),
                status: Status::Failed,
                refused_by,
            },
        }
    }

    fn refuse(
        mode: &mut AutopilotMode,
        started: &Entry,
        text: &str,
        line: &Line<'_>,
        by: &'static str,
    ) -> Checked {
        // A recipe's step notes only what refused it: the text may hold an address.
        let note = if line.texts {
            text.to_owned()
        } else {
            format!("refused by the {}", by.replace('_', " "))
        };
        let result = match mode
            .journal
            .append(NewEntry::ending(started, Status::Refused).note(note))
        {
            Ok(_) => error_result(text),
            Err(e) => error_result(&format!(
                "{text} (and the run journal cannot be written: {e})"
            )),
        };
        Checked {
            result,
            status: Status::Refused,
            refused_by: Some(by),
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
        let run_id = self
            .autopilot
            .as_ref()
            .map(|m| m.run.id().to_owned())
            .ok_or("hold_goal exists only in an Autopilot run")?;
        self.workspace.reload_goals()?;
        check_run_may_hold(self.workspace.project_dir(), id, &run_id)?;
        self.workspace.catalog_mut().hold_goal(id, reason)?;
        self.workspace.save_goals()?;
        Ok(json!({ "goal_id": id, "status": "held", "hold_reason": reason }))
    }

    /// `approve_goal`: the model's approval, under the run's policy.
    ///
    /// The approval is signed as the mission's lead model; the clean runs come from the
    /// trust ledger, whose line is written before the approval. An approval that does not
    /// wait for the owner needs the game's EXE (fail closed).
    fn approve_goal(&mut self, args: &Value) -> Result<Value, String> {
        let args = ApproveArgs::parse(args)?;
        let mode = self
            .autopilot
            .as_ref()
            .ok_or("approve_goal exists only in an Autopilot run")?;
        let policy = mode.policy().map_err(|e| {
            format!("the run's policy cannot be read, so nothing was approved: {e}")
        })?;
        let model = Attestation::model(&mode.mission.model.lead).map_err(|e| {
            format!(
                "the mission's lead model cannot sign an approval, so nothing was approved: {e}"
            )
        })?;
        let trust = trust::clean_runs(&policy.trust_ledger, &policy.game).map_err(|e| {
            format!("the trust ledger cannot be read, so nothing was approved: {e}")
        })?;
        let run_id = mode.run.id().to_owned();
        let project = self.workspace.project_dir().to_path_buf();
        let rates = measured_road_error_ppm_for(&mode.mission).map_err(|e| {
            format!("the road calibration table cannot be read, so nothing was approved: {e}")
        })?;
        let input = ModelApprovalInput {
            goal_id: &args.goal_id,
            tier: args.tier,
            beliefs: &args.beliefs,
            rivals_ruled_out: &args.rivals_ruled_out,
            reason: &args.reason,
            model: &model,
            run_id: &run_id,
            game: &policy.game,
            policy: &policy.effective,
            clean_runs: trust.clean_runs,
            breadth_wrong_rate: None,
            road_error_rates: &rates,
        };
        let image = self
            .workspace
            .exe_bytes()
            .map(PeImage::from_file_bytes)
            .transpose()
            .map_err(|e| format!("the game's EXE cannot be read: {e}"))?;
        let build = self.workspace.build();
        let ledger = &policy.trust_ledger;
        let (outcome, _) = record_model_approval(
            &project,
            &input,
            image.as_ref().map(|img| (img, build)),
            &mut |request| trust::append(ledger, &TrustEvent::approval(&project, request)?),
        )?;
        drop(image);
        self.workspace.reload_goals()?;

        let approval = outcome
            .request
            .model_approval
            .as_ref()
            .ok_or("the approval was recorded without its model approval")?;
        let roads: Vec<Value> = approval
            .roads
            .iter()
            .map(|r| {
                json!({
                    "road": r.road,
                    "class": r.class,
                    "attested_by": r.attested_by.as_ref().map(ToString::to_string),
                    "error_ppm": approval.road_error_ppm.get(road_kind(&r.road)),
                })
            })
            .collect();
        Ok(json!({
            "goal_id": outcome.request.goal_id,
            "request_id": outcome.request.id,
            "status": if approval.waits_for_owner { "waiting_for_owner" } else { "approved" },
            "tier": approval.tier,
            "decided_by": approval.decided_by.to_string(),
            "judge_tier": approval.judge_tier,
            "semantic_road_checked": approval.semantic_road_checked,
            "roads": roads,
            "flags": approval.flags,
            "road_error_ppm": approval.road_error_ppm,
            "waits_for_owner": approval.waits_for_owner,
            "wait_reason": approval.wait_reason,
            "game": approval.game,
            "clean_runs": approval.clean_runs,
            "contract_after_clean_runs": approval.contract_after_clean_runs,
            "note": if approval.waits_for_owner {
                "nothing is approved yet: the request waits in the owner's queue, marked as yours with its evidence"
            } else {
                "approved as the owner's approval would be; the owner may revert it"
            },
        }))
    }
}

impl StoredFence {
    pub(crate) fn check(
        &self,
        fence: &Fence,
        name: &str,
        args: &Value,
    ) -> Result<(), sledgehammer_autopilot::fence::FenceRefusal> {
        let call = ToolCall {
            tool: name,
            args,
            live: is_live_tool(name),
            rva_is_offset: self.rva_is_offset,
        };
        let rivals = json!({ "approval_request_rivals": self.rivals });
        fence
            .check(&call)
            .and_then(|()| self.goals.iter().try_for_each(|g| fence.check_goal(g)))
            .and_then(|()| {
                fence.check(&ToolCall {
                    args: &rivals,
                    rva_is_offset: false,
                    ..call
                })
            })
    }
}
