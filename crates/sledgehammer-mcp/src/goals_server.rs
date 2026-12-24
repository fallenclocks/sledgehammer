//! Unified Goal-Driven MCP Server (`sledgehammer-mcp --goals-project <dir>`).
//!
//! Operates in two clean modes on top of the shared [`GoalWorkspace`] offline core in
//! `sledgehammer-discover::goals_ops` (which also powers the zero-config `sledgehammer-discover goals`
//! CLI workflow):
//!
//! 1. **Offline Discovery Mode (default):** Exposes 9 narrow, hypothesis-driven tools
//!    (`goals_list`, `goal_brief`, `anchor_search`, `function_inspect`, `struct_slice`,
//!    `propose_candidate`, `verify_candidates`, `plan_live_check`, `export_preview`)
//!    over a verified Sledgehammer project and its private `<project>/goals.json`.
//! 2. **Live Guided Session Mode (`--live`):** Explicit opt-in that delegates safe
//!    runtime tools (`live_pack_run`, `live_registries`, `live_scan`, `live_candidates`,
//!    `live_watch`, `live_hits`, `live_promote_watchpoint`, plus `session_*` when
//!    `--directions` is supplied) to an inner [`Session`]. Automatically refused when
//!    any attached engine pack declares `refuse_discovery_probes` for the title.
//!    Promoting a hardware watchpoint automatically records `Observed Live` evidence on
//!    the matching goal and runs static `struct_slice` fan-out to surface sibling fields.
//! 3. **Autopilot mode (`--autopilot <run-dir>`):** the same tools inside an Autopilot
//!    run: every call is journaled and checked against the run's flags, stop rules and
//!    fence, plus `autopilot_status`, `hold_goal` and `approve_goal` (see [`crate::autopilot`]).

use std::path::PathBuf;

use serde_json::{json, Value};
use sledgehammer_autopilot::journal::CrashAt;
use sledgehammer_discover::{
    activity::{Client, Scope, Tool},
    approvals::{
        check_watched_function, evidence_is_for_candidate, record_replication_attempt,
        NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
    },
    attest::{tool_names, Attestation, MCP_DEFAULT_AGENT},
    goals::{
        EvidenceItem, EvidenceKind, EvidenceStance, FieldValueType, GoalCandidate, GoalFieldSpec,
    },
    goals_ops::{
        is_forbidden_answer_key_path, parse_rva_value, redact_live_hits_value,
        redact_live_registries_value, GoalWorkspace, GoalWorkspaceConfig,
    },
    goals_trace::{
        trace_confirm, trace_confirm_own_session, trace_freeze, trace_rank, trace_readiness,
    },
    offline::read_private_input,
    propagate::{run_propagation_indexed, IndexedPropagationOptions, PropagationSeed},
};
use sledgehammer_scan::{rtti::undecorate_type_name, sig::Signature, PeImage, TargetKind};

pub use sledgehammer_discover::goals_ops::{LOCAL_CONTEXT_PRIVACY_NOTICE, REDACTED_PRIVACY_NOTICE};

use crate::autopilot::{self, AutopilotMode, AUTOPILOT_TOOL_NAMES};
use crate::{ai_session, directed, live, LiveLink, Session};

/// The 21 narrow Offline Discovery tools exposed in `--goals-project` mode.
pub const OFFLINE_TOOL_NAMES: &[&str] = &[
    "goals_list",
    "goal_brief",
    "anchor_search",
    "function_inspect",
    "struct_slice",
    "member_users",
    "propagate_leads",
    "decompile_target",
    "propose_candidate",
    "verify_candidates",
    "judge_goal",
    "record_replication",
    "run_replication",
    "request_approval",
    "check_approvals",
    "trace_readiness",
    "trace_rank",
    "trace_freeze",
    "trace_confirm",
    "plan_live_check",
    "export_preview",
];

/// Safe runtime tools added when `--live` is explicitly enabled and no pack hazard refuses probes.
pub const LIVE_TOOL_NAMES: &[&str] = &[
    "live_status",
    "live_pack_run",
    "live_registries",
    "live_scan",
    "live_candidates",
    "live_watch",
    "live_hits",
    "live_probe_object",
    "live_probe_diff",
    "live_pointer_path",
    "live_promote_watchpoint",
];

/// Directed session tools added when `--live` and `--directions` are both active.
pub const SESSION_TOOL_NAMES: &[&str] = &[
    "session_brief",
    "session_look",
    "session_confirm",
    "session_next",
    "session_act",
    "session_score",
    "session_end",
];

/// AI-session visual & input tools added when `--live` and `--free-play` are both active.
pub const FREE_PLAY_TOOL_NAMES: &[&str] = &[
    "live_screenshot",
    "live_wait_settled",
    "live_play",
    "live_play_status",
    "live_focus_game",
    "live_hud_watch",
    "live_feed_burst",
    "live_react",
    "live_steer",
    "live_end",
];

const USAGE: &str = "expected <project> [--exe <game.exe>] [--tools-dir <dir>] [--redact] [--live [--live-pipe <name>] [--free-play]] [--pack <pack.json>]... [--directions <directions.json>] [--title <id>] [--install <dir>] [--autopilot <run-dir>] [--desktop-activity codex|claude|antigravity|local-check] [--describe | --client-config codex|claude|antigravity]";

/// Configuration for launching a [`GoalsServer`].
#[derive(Debug, Clone)]
pub struct GoalsConfig {
    /// Path to the private Sledgehammer project directory (from `sledgehammer-discover run`).
    pub project_dir: PathBuf,
    /// Optional path to the exact game executable matching the project's `main_sha256`.
    pub exe_path: Option<PathBuf>,
    /// Optional managed toolchain directory overriding default Ghidra/JDK resolution.
    pub tools_dir: Option<PathBuf>,
    /// When `true`, masks game strings, RTTI names, registry names, and field labels.
    pub redact: bool,
    /// Explicit opt-in for Live Guided Session tools (`--live`).
    pub live: bool,
    /// Optional recorder live-link pipe name (default `sledgehammer-live`).
    pub live_pipe: Option<String>,
    /// Optional engine packs for hazard checks and live pack walks.
    pub packs: Vec<PathBuf>,
    /// Optional `sledgehammer.run-directions/1` file for directed sessions.
    pub directions: Option<PathBuf>,
    /// Optional explicit title ID for engine-pack hazard matching.
    pub title: Option<String>,
    /// Optional game install directory for engine-pack recognition clues.
    pub install: Option<PathBuf>,
    /// Opt-in free-play flag forwarded only when `--live` is active.
    pub free_play: bool,
    /// Optional Desktop activity client label (`--desktop-activity`).
    pub activity_client: Option<Client>,
    /// Optional Autopilot run folder (`--autopilot`): journal and fence every call.
    pub autopilot: Option<PathBuf>,
}

impl GoalsConfig {
    /// Creates an Offline Discovery configuration for `project_dir`.
    #[must_use]
    pub fn offline(project_dir: PathBuf) -> Self {
        Self {
            project_dir,
            exe_path: None,
            tools_dir: None,
            redact: false,
            live: false,
            live_pipe: None,
            packs: Vec::new(),
            directions: None,
            title: None,
            install: None,
            free_play: false,
            activity_client: None,
            autopilot: None,
        }
    }
}

/// Unified Goal-Driven MCP server backed by a verified Sledgehammer project.
pub struct GoalsServer {
    pub(crate) workspace: GoalWorkspace,
    live_requested: bool,
    activity_client: Option<Client>,
    pub(crate) live_session: Option<Session>,
    /// Who the client's own records (`propose_candidate`, `record_replication`) are attested
    /// as: `agent:<client>` from `initialize` `clientInfo.name`, `agent:mcp` until then.
    agent: Attestation,
    pub(crate) autopilot: Option<AutopilotMode>,
    /// What `read_screen` knows of the screen, in autopilot mode.
    pub(crate) screen: crate::read_screen::ScreenGate,
    /// The completed plan of a held-out session the action hunt ran itself, set only around
    /// its own `trace_confirm` call. No tool argument can set it.
    pub(crate) own_trials: Option<Value>,
}

impl GoalsServer {
    /// Opens a Goal-Driven MCP server for `config`, failing closed on mismatched EXEs,
    /// invalid projects, forbidden answer-key inputs, or invalid packs/directions.
    ///
    /// # Errors
    /// Returns an error if the project cannot be opened, `--exe` mismatches the project build,
    /// or `--live` is requested without `--exe`.
    pub fn open(config: GoalsConfig) -> Result<Self, String> {
        let autopilot = match &config.autopilot {
            Some(run_dir) => Some(AutopilotMode::open(run_dir, &config.project_dir)?),
            None => None,
        };
        let mut config = config;
        if let Some(mode) = &autopilot {
            mode.configure(&mut config);
        }
        if let Some(ref dir) = config.directions {
            if is_forbidden_answer_key_path(dir) {
                return Err(format!(
                    "refusing forbidden answer-key or oracle path: {}",
                    dir.display()
                ));
            }
        }

        let mut workspace = GoalWorkspace::open(GoalWorkspaceConfig {
            project_dir: config.project_dir.clone(),
            exe_path: config.exe_path.clone(),
            redact: config.redact,
            packs: config.packs.clone(),
            title: config.title.clone(),
            install: config.install.clone(),
            tools_dir: config.tools_dir.clone(),
        })?;

        let live_session = if config.live {
            if workspace.probes_refused().is_some() {
                None
            } else {
                let Some(bytes) = workspace.exe_bytes() else {
                    return Err(
                        "--live requires --exe <game.exe> matching the project build".into(),
                    );
                };
                let mut session = Session::open(bytes, None)?;
                if let Some(ref pipe) = config.live_pipe {
                    session.set_live_link(crate::pipe_link(pipe.clone()));
                }
                if config.free_play {
                    session.allow_free_play();
                }
                if !workspace.loaded_packs().is_empty() {
                    session.apply_pack_hazards(
                        workspace.loaded_packs(),
                        workspace.exe_name(),
                        config.title.as_deref(),
                        config.install.as_deref(),
                    )?;
                    if let Some(why) = session.probes_refused() {
                        workspace.set_probes_refused(Some(why.to_owned()));
                    }
                }
                if workspace.probes_refused().is_some() {
                    None
                } else {
                    if let Some(ref dir_path) = config.directions {
                        let bytes = std::fs::read(dir_path)
                            .map_err(|e| format!("--directions {}: {e}", dir_path.display()))?;
                        session.direct(&bytes, workspace.exe_name(), workspace.loaded_packs())?;
                    }
                    Some(session)
                }
            }
        } else {
            None
        };

        Ok(Self {
            workspace,
            live_requested: config.live,
            activity_client: config.activity_client,
            live_session,
            agent: Attestation::agent(MCP_DEFAULT_AGENT)?,
            autopilot,
            screen: crate::read_screen::ScreenGate::default(),
            own_trials: None,
        })
    }

    /// Who this client's own records are attested as (`agent:<client>`, `agent:mcp` before
    /// `initialize` names the client). A client can never record a `tool:` attestation.
    #[must_use]
    pub fn agent_attestation(&self) -> &Attestation {
        &self.agent
    }

    /// Replaces the live-link transport on the inner live session (for deterministic tests).
    pub fn set_live_link(&mut self, link: LiveLink) {
        if let Some(session) = &mut self.live_session {
            session.set_live_link(link);
        }
    }

    /// `true` when Live Guided Session tools are currently active (not refused by pack hazards).
    #[must_use]
    pub fn is_live_active(&self) -> bool {
        self.live_session.is_some() && self.workspace.probes_refused().is_none()
    }

    /// Reason why `--live` probes were refused by an engine-pack hazard, if any.
    #[must_use]
    pub fn probes_refused(&self) -> Option<&str> {
        self.workspace.probes_refused()
    }

    /// Active mode label (`"offline"` or `"live"`).
    #[must_use]
    pub fn mode_label(&self) -> &'static str {
        if self.is_live_active() {
            "live"
        } else {
            "offline"
        }
    }

    /// Desktop activity scope when `--desktop-activity` was requested.
    #[must_use]
    pub fn desktop_activity(&self) -> Option<(Scope, Client)> {
        let client = self.activity_client?;
        Some((
            Scope::new(
                self.workspace.project_dir(),
                self.workspace.build(),
                self.workspace.revision(),
                self.workspace.report_sha256(),
            )?,
            client,
        ))
    }

    /// Maps an advertised tool name into Desktop's public activity categories.
    #[must_use]
    pub fn activity_tool(&self, name: &str) -> Option<Tool> {
        if self.advertises(name) {
            Some(match name {
                "plan_live_check" | "judge_goal" | "trace_readiness" | "trace_freeze" => {
                    Tool::NextExperiment
                }
                "goal_brief" | "function_inspect" | "struct_slice" | "member_users"
                | "decompile_target" | "run_replication" | "check_approvals" | "trace_rank"
                | "trace_confirm" => Tool::ExplainEvidence,
                _ => Tool::Research,
            })
        } else {
            None
        }
    }

    /// `true` when `name` is in the active server's advertised tool list.
    #[must_use]
    pub fn advertises(&self, name: &str) -> bool {
        if OFFLINE_TOOL_NAMES.contains(&name) {
            return true;
        }
        if self.autopilot.is_some() && AUTOPILOT_TOOL_NAMES.contains(&name) {
            return true;
        }
        if self.offers_live_sessions() && crate::live_driver::is_session_tool(name) {
            return true;
        }
        if name == crate::read_screen::TOOL {
            return self.read_screen_offered();
        }
        if crate::recipe::RECIPE_TOOL_NAMES.contains(&name) {
            return self.recipes_offered();
        }
        if crate::harvest_tool::HARVEST_TOOL_NAMES.contains(&name) {
            return self.offers_live_sessions();
        }
        if self.is_live_active() {
            if LIVE_TOOL_NAMES.contains(&name) {
                return true;
            }
            if self.live_session.as_ref().is_some_and(|s| s.free_play)
                && FREE_PLAY_TOOL_NAMES.contains(&name)
            {
                return true;
            }
            if self
                .live_session
                .as_ref()
                .is_some_and(|s| s.directed.is_some())
                && SESSION_TOOL_NAMES.contains(&name)
            {
                return true;
            }
        }
        false
    }

    /// Returns the JSON array of tool definitions advertised by this server.
    #[must_use]
    pub fn tools(&self) -> Value {
        let mut list = offline_tools(self.workspace.redact());
        if self.autopilot.is_some() {
            list.extend(autopilot::tools());
        }
        if self.offers_live_sessions() {
            list.extend(crate::live_driver::tools());
            list.push(crate::harvest_tool::tool());
        }
        if self.is_live_active() {
            if let Some(session) = &self.live_session {
                if let Value::Array(live_all) = live::tools(true) {
                    for mut tool in live_all {
                        let name = tool["name"].as_str().unwrap_or("");
                        if LIVE_TOOL_NAMES.contains(&name) {
                            if name == "live_promote_watchpoint" {
                                if let Some(props) = tool
                                    .pointer_mut("/inputSchema/properties")
                                    .and_then(Value::as_object_mut)
                                {
                                    props.insert(
                                        "goal_id".into(),
                                        json!({
                                            "type": "string",
                                            "description": "Optional goal ID in goals.json to update to Observed Live (defaults to matching `id`). Also runs static struct_slice fan-out to surface sibling fields."
                                        }),
                                    );
                                }
                            }
                            list.push(tool);
                        }
                    }
                }
                if session.free_play {
                    for tool in ai_session::tools(true) {
                        let name = tool["name"].as_str().unwrap_or("");
                        if FREE_PLAY_TOOL_NAMES.contains(&name) {
                            list.push(tool);
                        }
                    }
                }
                if let Some(ref dir) = session.directed {
                    list.extend(directed::tools(dir));
                }
            }
        }
        if self.read_screen_offered() {
            list.push(self.read_screen_tool());
        }
        if self.recipes_offered() {
            list.extend(crate::recipe::tools());
        }
        Value::Array(list)
    }

    /// Handles one JSON-RPC 2.0 MCP message. Notifications return `None`.
    pub fn handle(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id")?;
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = match method {
            "initialize" => {
                if let Some(agent) = agent_from_client_info(&params) {
                    self.agent = agent;
                }
                Ok(self.initialize(&params))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tools() })),
            "tools/call" => Ok(self.call(&params)),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
            Err((code, message)) => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
            }
        })
    }

    fn initialize(&self, params: &Value) -> Value {
        let mode = if self.is_live_active() {
            "goals-live"
        } else {
            "goals-offline"
        };
        let tools = self.tools();
        let mut init = crate::initialize(params, mode, &tools);
        init["serverInfo"]["build"] = json!(self.workspace.build());
        init["serverInfo"]["revision"] = json!(self.workspace.revision());
        init["serverInfo"]["mode"] = json!(self.mode_label());
        init["serverInfo"]["redacted"] = json!(self.workspace.redact());
        init["serverInfo"]["live_requested"] = json!(self.live_requested);
        init["serverInfo"]["live_active"] = json!(self.is_live_active());
        if let Some(why) = self.workspace.probes_refused() {
            init["serverInfo"]["live_refused_reason"] = json!(why);
        }
        let notice = if self.workspace.redact() {
            REDACTED_PRIVACY_NOTICE
        } else {
            LOCAL_CONTEXT_PRIVACY_NOTICE
        };
        init["serverInfo"]["privacy_notice"] = json!(notice);
        let extra = if self.is_live_active() {
            "Live Guided Session tools are active. Promoting a watchpoint records Observed Live evidence on the matching goal and automatically returns static sibling struct fields."
        } else {
            self.workspace.probes_refused().unwrap_or("Offline Discovery Mode is active (20 tools). Start with goals_list -> goal_brief -> anchor_search -> function_inspect / struct_slice / member_users / decompile_target / trace_* -> propose_candidate -> verify_candidates -> judge_goal -> run_replication (tool-checked) / record_replication (your claim) -> request_approval -> check_approvals. What you log with propose_candidate and record_replication is recorded as your claim (agent:<client>) and never counts as a tool check. Agents cannot approve; only the maintainer approves via Desktop or CLI.")
        };
        init["instructions"] = json!(format!("{extra} {notice}"));
        if let Some(mode) = &self.autopilot {
            init["serverInfo"]["autopilot"] = mode.server_info();
            init["instructions"] = json!(format!(
                "Autopilot run: every tool call is journaled and checked against the owner's flags, the stop rules and the fence; when a call says the run is paused or stopped, end your session. {} {notice}",
                autopilot::approval_instructions(extra)
            ));
        }
        init
    }

    fn call(&mut self, params: &Value) -> Value {
        if self.autopilot.is_some() {
            return self.autopilot_call(params);
        }
        self.run_tool(params)
    }

    /// Runs one tool call (the server's behaviour outside autopilot mode).
    pub(crate) fn run_tool(&mut self, params: &Value) -> Value {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        if (name.starts_with("live_") || name.starts_with("session_")) && !self.is_live_active() {
            let msg = if let Some(why) = self.workspace.probes_refused() {
                format!("live tool '{name}' refused by engine-pack hazard: {why}")
            } else {
                format!(
                    "live tool '{name}' is unavailable in Offline Discovery Mode (restart with --live and --exe <game.exe>)"
                )
            };
            return json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true,
            });
        }
        if let Err(why) = self.screen_gate(name, &args) {
            return json!({
                "content": [{ "type": "text", "text": why }],
                "isError": true,
            });
        }

        let live_active = self.is_live_active();
        let mode_label = self.mode_label();
        let out = match name {
            "goals_list" => self.workspace.goals_list(&args, mode_label),
            "goal_brief" => self.workspace.goal_brief(&args),
            "anchor_search" => self.workspace.anchor_search(&args),
            "function_inspect" => self.workspace.function_inspect(&args),
            "struct_slice" => self.workspace.struct_slice(&args),
            "member_users" => self.workspace.member_users(&args),
            "propagate_leads" => self.tool_propagate_leads(&args),
            "decompile_target" => self.workspace.decompile_target(&args),
            "propose_candidate" => self.workspace.propose_candidate(&args, &self.agent),
            "verify_candidates" => self.workspace.verify_candidates(&args),
            "judge_goal" => self.workspace.judge_goals(&args),
            "record_replication" => self.workspace.record_replication(&args, &self.agent),
            "run_replication" => self.workspace.run_replication_tool(&args),
            "request_approval" => self.workspace.request_approval(&args, "mcp"),
            "check_approvals" => self.workspace.check_approvals(&args),
            "trace_readiness" => self.tool_trace_readiness(&args),
            "trace_rank" => self.tool_trace_rank(&args),
            "trace_freeze" => self.tool_trace_freeze(&args),
            "trace_confirm" => self.tool_trace_confirm(&args),
            "plan_live_check" => self
                .workspace
                .plan_live_check(&args, live_active)
                .map(|plan| self.plan_with_recipe(plan)),
            "export_preview" => self.workspace.export_preview(),
            "live_promote_watchpoint" => self.tool_live_promote_watchpoint(&args),
            "read_screen" if self.read_screen_offered() => self.tool_read_screen(&args),
            // Never offered to a model: only the mutation check's own write, while it holds
            // the door open (`ScreenGate::write_open`), runs through the checked path.
            "live_write" if self.screen.write_open => self
                .live_session
                .as_mut()
                .ok_or_else(|| "live session is not active".to_owned())
                .and_then(|s| s.live_write(&args)),
            other if self.advertises(other) => self.delegate_live_tool(other, &args),
            other => Err(format!("unknown or disabled tool '{other}'")),
        };

        match out {
            Ok(mut v) => {
                let images = crate::extract_mcp_images(&mut v);
                let mut content = vec![json!({ "type": "text", "text": v.to_string() })];
                content.extend(images);
                json!({ "content": content, "structuredContent": v })
            }
            Err(e) => json!({
                "content": [{ "type": "text", "text": e }],
                "isError": true,
            }),
        }
    }

    fn delegate_live_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let session = self
            .live_session
            .as_mut()
            .ok_or("live session is not active")?;
        let mut reply = match name {
            "live_status" => session.live_status()?,
            "live_scan" => session.live_scan(args)?,
            "live_candidates" => session.live_candidates(args)?,
            "live_watch" => session.live_watch(args)?,
            "live_hits" => session.live_hits()?,
            "live_probe_object" => session.live_probe_object(args)?,
            "live_probe_diff" => session.live_probe_diff(args)?,
            "live_pointer_path" => session.live_pointer_path(args)?,
            "live_registries" => session.live_registries(args)?,
            "live_pack_run" => session.live_pack_run(args)?,
            "live_screenshot" => session.live_screenshot(args)?,
            "live_wait_settled" => session.live_wait_settled(args)?,
            "live_play" => session.live_play(args)?,
            "live_play_status" => session.live_play_status(args)?,
            "live_focus_game" => session.live_focus_game()?,
            "live_hud_watch" => session.live_hud_watch(args)?,
            "live_feed_burst" => session.live_feed_burst(args)?,
            "live_react" => session.live_react(args)?,
            "live_steer" => session.live_steer(args)?,
            "live_end" => session.live_end()?,
            "session_brief" => session.session_brief(args)?,
            "session_look" => session.session_look(args)?,
            "session_confirm" => session.session_confirm(args)?,
            "session_next" => session.session_next()?,
            "session_act" => session.session_act(args)?,
            "session_score" => session.session_score(args)?,
            "session_end" => session.session_end()?,
            other => return Err(format!("unsupported live tool '{other}'")),
        };
        if self.workspace.redact() {
            match name {
                "live_registries" => redact_live_registries_value(&mut reply),
                "live_hits" => redact_live_hits_value(&mut reply),
                _ => {}
            }
        }
        Ok(reply)
    }

    fn tool_live_promote_watchpoint(&mut self, args: &Value) -> Result<Value, String> {
        let explicit_goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let id_arg = args.get("id").and_then(Value::as_str).map(str::to_owned);

        let mut forwarded = args.clone();
        if let Some(obj) = forwarded.as_object_mut() {
            obj.remove("goal_id");
        }

        let mut promoted = {
            let session = self
                .live_session
                .as_mut()
                .ok_or("live session is not active")?;
            session.live_promote_watchpoint(&forwarded)?
        };

        let fn_rva = promoted.get("fn_rva").and_then(parse_rva_value);
        let insn_rva = promoted.get("insn_rva").and_then(parse_rva_value);
        let offset_bytes = promoted
            .get("offset_bytes")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let hit_count = promoted
            .pointer("/locator/hits")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let owner_class = promoted
            .pointer("/locator/owner_class")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let sig: Option<Signature> = promoted
            .get("signature")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let base_reg = match &sig {
            Some(Signature::FieldInsn { base_reg, .. }) => *base_reg,
            _ => None,
        };

        // 1. Attach `Observed Live` evidence to matching goal in goals.json.
        self.workspace.reload_goals()?;
        let target_goal_id = explicit_goal_id.or_else(|| {
            id_arg
                .as_deref()
                .filter(|id| self.workspace.catalog_mut().get(id).is_some())
                .map(str::to_owned)
        });
        let build = self.workspace.build().to_owned();
        let revision = self.workspace.revision().to_owned();
        let goal_update = if let Some(goal_id) = target_goal_id {
            if let Some(goal) = self.workspace.catalog_mut().get(&goal_id) {
                let goal_kind = goal.kind;
                let watched = check_watched_function(goal, fn_rva.unwrap_or(0));
                let width_bytes = promoted
                    .pointer("/locator/width")
                    .and_then(Value::as_u64)
                    .unwrap_or(4);
                let inferred_ty = match width_bytes {
                    1 => FieldValueType::U8,
                    2 => FieldValueType::U16,
                    8 => FieldValueType::U64,
                    _ => FieldValueType::U32,
                };
                let inferred_owner = owner_class
                    .as_deref()
                    .map(undecorate_type_name)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| {
                        goal_id
                            .split('.')
                            .next()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("game")
                            .to_owned()
                    });
                let candidate_update = match (goal_kind, offset_bytes, &sig) {
                    (TargetKind::FieldOffset, Some(off), Some(signature)) => Some(GoalCandidate {
                        kind: TargetKind::FieldOffset,
                        rva: Some(off),
                        fn_rva,
                        signatures: vec![signature.clone()],
                        contract: Some(format!(
                            "{inferred_owner}+0x{off:X}:{}",
                            inferred_ty.as_str()
                        )),
                        field_spec: Some(GoalFieldSpec {
                            owner: inferred_owner,
                            value_type: inferred_ty,
                        }),
                        icf_shared: false,
                        hook_mechanism: None,
                        verified_build: None,
                        verification_errors: Vec::new(),
                        counterevidence: None,
                    }),
                    _ => None,
                };
                let ev_summary = format!(
                    "Hardware watchpoint hit {hit_count}x at {} (fn {}, offset +0x{:X}).",
                    promoted["insn_rva"].as_str().unwrap_or("?"),
                    promoted["fn_rva"].as_str().unwrap_or("?"),
                    offset_bytes.unwrap_or(0),
                );
                // This code path promoted the recorded hit, so it attests the evidence and the
                // replication it logs.
                let attested_by =
                    Attestation::tool(tool_names::MCP_WATCH_PROMOTE, env!("CARGO_PKG_VERSION"))?;
                let ev_item = EvidenceItem {
                    id: format!(
                        "wp:{}:0x{:X}",
                        promoted["id"].as_str().unwrap_or(&goal_id),
                        insn_rva.unwrap_or(0)
                    ),
                    kind: EvidenceKind::LiveWatchpoint,
                    stance: EvidenceStance::Supporting,
                    summary: ev_summary,
                    source_ref: format!(
                        "watchpoint:fn:0x{:08X}@0x{:X}",
                        fn_rva.unwrap_or(0),
                        insn_rva.unwrap_or(0)
                    ),
                    build,
                    project_revision: Some(revision),
                    target_value: if goal_kind == TargetKind::FieldOffset {
                        offset_bytes
                    } else {
                        fn_rva
                    },
                    stale: false,
                    attested_by: Some(attested_by.clone()),
                };
                let recorded = watched.and_then(|()| {
                    self.workspace.catalog_mut().record_live_observation(
                        &goal_id,
                        candidate_update,
                        ev_item.clone(),
                    )
                });
                match recorded {
                    Ok(updated) => {
                        let status_str = updated.status.as_str().to_owned();
                        // An approved goal keeps its candidate and is held when the hit shows
                        // another one: the log must not file this check under it.
                        let for_candidate = evidence_is_for_candidate(updated, &ev_item);
                        self.workspace.save_goals()?;
                        let attempt = for_candidate.then(|| {
                            NewReplicationAttempt {
                                goal_id: goal_id.clone(),
                                strategy: ReplicationStrategy::LiveWatchpoint,
                                hypothesis: format!(
                                    "Hardware watchpoint should trap field access at 0x{:X} (+0x{:X}).",
                                    insn_rva.unwrap_or(0),
                                    offset_bytes.unwrap_or(0)
                                ),
                                command: format!(
                                    "live_promote_watchpoint goal_id={goal_id} insn_rva=0x{:X}",
                                    insn_rva.unwrap_or(0)
                                ),
                                outcome: ReplicationOutcome::Confirmed,
                                summary: format!(
                                    "Promoted FieldInsn at 0x{:X} (fn 0x{:X}, +0x{:X}, {hit_count} hits).",
                                    insn_rva.unwrap_or(0),
                                    fn_rva.unwrap_or(0),
                                    offset_bytes.unwrap_or(0)
                                ),
                                evidence_refs: vec![format!(
                                    "watchpoint:fn:0x{:08X}@0x{:X}",
                                    fn_rva.unwrap_or(0),
                                    insn_rva.unwrap_or(0)
                                )],
                                suggested_human_test: None,
                                attested_by,
                            }
                        });
                        if let Some(attempt) = attempt {
                            let _ =
                                record_replication_attempt(self.workspace.project_dir(), attempt);
                        }
                        Some(json!({
                            "goal_id": goal_id,
                            "status": status_str,
                            "saved": true,
                        }))
                    }
                    Err(e) => Some(json!({
                        "goal_id": goal_id,
                        "saved": false,
                        "warning": e,
                    })),
                }
            } else {
                Some(json!({
                    "goal_id": goal_id,
                    "saved": false,
                    "warning": format!("goal '{goal_id}' not found in goals.json"),
                }))
            }
        } else {
            None
        };

        // 2. Automatic static `struct_slice` fan-out from the watched instruction & owner class.
        let redact = self.workspace.redact();
        let sibling_slice = if fn_rva.is_some() || (!redact && owner_class.is_some()) {
            let owner_for_slice = if redact { None } else { owner_class.as_deref() };
            self.workspace
                .compute_struct_slice(owner_for_slice, fn_rva, base_reg, insn_rva, 48)
                .ok()
        } else {
            None
        };

        // 3. Automatic fast 1-hop pointer-type propagation from the watched function & owner class.
        let propagated_leads = if let (Some(seed_fn), Some(raw_owner)) =
            (fn_rva, owner_class.as_deref())
        {
            let clean_owner = undecorate_type_name(raw_owner);
            if !clean_owner.trim().is_empty() {
                let seed = PropagationSeed {
                    seed_id: format!("watchpoint:{}", promoted["id"].as_str().unwrap_or("field")),
                    source: "watchpoint".to_owned(),
                    fn_rva: seed_fn,
                    param_index: 0,
                    type_name: clean_owner,
                };
                self.run_indexed_propagation_summary(&[seed], 1, true, false, 16)
                    .ok()
            } else {
                None
            }
        } else {
            None
        };

        if redact {
            if let Some(loc) = promoted.get_mut("locator").and_then(Value::as_object_mut) {
                if let Some(oc) = loc
                    .get("owner_class")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    loc.insert(
                        "owner_class".into(),
                        json!(self.workspace.redact_text(&undecorate_type_name(&oc))),
                    );
                }
            }
            if let Some(sig_obj) = promoted.get_mut("signature").and_then(Value::as_object_mut) {
                for key in ["type_name", "string"] {
                    if sig_obj.get(key).is_some_and(Value::is_string) {
                        sig_obj.insert(key.into(), json!("[redacted]"));
                    }
                }
            }
        }

        if let Some(obj) = promoted.as_object_mut() {
            if let Some(update) = goal_update {
                obj.insert("goal_update".into(), update);
            }
            if let Some(slice) = sibling_slice {
                obj.insert("sibling_fields".into(), slice);
            }
            if let Some(prop) = propagated_leads {
                obj.insert("propagated_leads".into(), prop);
            }
        }

        Ok(promoted)
    }

    fn run_indexed_propagation_summary(
        &mut self,
        extra_seeds: &[PropagationSeed],
        max_hops: u32,
        only_extra_seeds: bool,
        persist_leads: bool,
        limit: usize,
    ) -> Result<Value, String> {
        if persist_leads {
            self.workspace.reload_goals()?;
        }
        let build = self.workspace.build().to_owned();
        let redact = self.workspace.redact();
        let report = {
            let (exe_bytes, harvest, catalog) = self
                .workspace
                .propagation_parts_mut()
                .ok_or("propagate_leads requires the project EXE (--exe)")?;
            let image = PeImage::from_file_bytes(exe_bytes)
                .map_err(|e| format!("parse project EXE for propagation: {e}"))?;
            run_propagation_indexed(
                &image,
                &build,
                harvest,
                catalog,
                extra_seeds,
                IndexedPropagationOptions {
                    max_hops,
                    only_extra_seeds,
                    persist_leads,
                },
            )?
        };
        if persist_leads && report.catalog_leads_written > 0 {
            self.workspace.save_goals()?;
        }
        let leads: Vec<Value> = report
            .leads
            .iter()
            .take(limit)
            .map(|lead| {
                json!({
                    "fn_rva": format!("0x{:X}", lead.fn_rva),
                    "label": self.workspace.label_for_rva(lead.fn_rva),
                    "param_index": lead.param_index,
                    "type_name": self.workspace.redact_text(&lead.type_name),
                    "hop": lead.hop,
                    "direction": lead.direction.as_str(),
                    "seed_id": if redact {
                        self.workspace.redact_text(&lead.seed_id)
                    } else {
                        lead.seed_id.clone()
                    },
                    "seed_rva": format!("0x{:X}", lead.seed_rva),
                    "via_site_rva": format!("0x{:X}", lead.via_site_rva),
                })
            })
            .collect();
        Ok(json!({
            "build": report.exe_sha256,
            "redacted": redact,
            "verified": false,
            "max_hops": report.max_hops,
            "seeds_count": report.seeds_count,
            "leads_count": report.leads_count,
            "returned": leads.len(),
            "virtual_targets_resolved": report.virtual_targets_resolved,
            "catalog_leads_written": report.catalog_leads_written,
            "by_hop": report.by_hop,
            "leads": leads,
        }))
    }

    fn tool_propagate_leads(&mut self, args: &Value) -> Result<Value, String> {
        let seed_rva = args.get("seed_rva").and_then(parse_rva_value);
        let seed_type = args
            .get("seed_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if self.workspace.redact() && seed_type.is_some() {
            return Err(
                "seed_type is disabled in --redact mode; omit seed_type to propagate from existing project goals and RTTI seeds"
                    .into(),
            );
        }
        let param_index = match args.get("param_index").and_then(Value::as_u64) {
            None => 0u32,
            Some(v) if v <= 3 => v as u32,
            Some(v) => return Err(format!("param_index must be 0..=3 (got {v})")),
        };
        let max_hops = match args.get("max_hops").and_then(Value::as_u64) {
            None => 2u32,
            Some(v) if (1..=4).contains(&v) => v as u32,
            Some(v) => return Err(format!("max_hops must be 1..=4 (got {v})")),
        };
        let save_leads = args
            .get("save_leads")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(40)
            .clamp(1, 100) as usize;

        let mut extra_seeds = Vec::new();
        let mut only_extra_seeds = false;
        match (seed_rva, seed_type) {
            (Some(rva), Some(ty)) => {
                extra_seeds.push(PropagationSeed {
                    seed_id: format!("seed:0x{rva:X}"),
                    source: "explicit".to_owned(),
                    fn_rva: rva,
                    param_index,
                    type_name: undecorate_type_name(ty),
                });
                only_extra_seeds = true;
            }
            (Some(rva), None) => {
                // Allow seeding from a function RVA whose class is already known from RTTI vtables.
                let inferred = self
                    .workspace
                    .harvest()
                    .catalog
                    .classes
                    .iter()
                    .find(|cls| {
                        cls.vtables
                            .iter()
                            .any(|vt| vt.slots.iter().any(|s| s.0 == rva))
                    })
                    .map(|cls| undecorate_type_name(&cls.name));
                let Some(ty) = inferred else {
                    return Err(
                        "seed_rva has no RTTI vtable owner; pass seed_type (in local-context mode) or omit seed_rva to propagate from project goals and RTTI vtables"
                            .into(),
                    );
                };
                extra_seeds.push(PropagationSeed {
                    seed_id: format!("seed:0x{rva:X}"),
                    source: "vtable".to_owned(),
                    fn_rva: rva,
                    param_index,
                    type_name: ty,
                });
                only_extra_seeds = true;
            }
            (None, Some(_)) => {
                return Err("seed_type requires seed_rva".into());
            }
            (None, None) => {}
        }

        self.run_indexed_propagation_summary(
            &extra_seeds,
            max_hops,
            only_extra_seeds,
            save_leads,
            limit,
        )
    }

    fn read_checked_json_arg(
        args: &Value,
        inline_key: &str,
        path_key: &str,
    ) -> Result<Vec<u8>, String> {
        match (
            args.get(inline_key),
            args.get(path_key).and_then(Value::as_str),
        ) {
            (Some(_), Some(_)) => Err(format!(
                "provide either '{inline_key}' or '{path_key}', not both"
            )),
            (Some(val), None) => {
                serde_json::to_vec(val).map_err(|e| format!("serialize {inline_key}: {e}"))
            }
            (None, Some(path_str)) => {
                let p = PathBuf::from(path_str);
                if is_forbidden_answer_key_path(&p) {
                    return Err(format!(
                        "refusing forbidden answer-key or oracle path: {}",
                        p.display()
                    ));
                }
                read_private_input(&p)
            }
            (None, None) => Err(format!("missing required '{inline_key}' or '{path_key}'")),
        }
    }

    fn checked_recordings_dir(args: &Value) -> Result<PathBuf, String> {
        let raw = args
            .get("recordings_dir")
            .and_then(Value::as_str)
            .ok_or("missing required 'recordings_dir'")?;
        let p = PathBuf::from(raw);
        if is_forbidden_answer_key_path(&p) {
            return Err(format!(
                "refusing forbidden answer-key or oracle path: {}",
                p.display()
            ));
        }
        Ok(p)
    }

    fn tool_trace_readiness(&mut self, args: &Value) -> Result<Value, String> {
        let recordings_dir = Self::checked_recordings_dir(args)?;
        let goal_id = args.get("goal_id").and_then(Value::as_str);
        trace_readiness(&mut self.workspace, &recordings_dir, goal_id)
    }

    fn tool_trace_rank(&mut self, args: &Value) -> Result<Value, String> {
        let recordings_dir = Self::checked_recordings_dir(args)?;
        let goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .ok_or("trace_rank requires 'goal_id'")?;
        let plan_bytes = Self::read_checked_json_arg(args, "plan", "plan_path")?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(20, |n| usize::try_from(n).unwrap_or(20).clamp(1, 100));
        let attach_lead = args
            .get("attach_lead")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let auto_sig = args
            .get("auto_sig")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let counterevidence = args.get("counterevidence").and_then(Value::as_str);
        trace_rank(
            &mut self.workspace,
            &recordings_dir,
            goal_id,
            &plan_bytes,
            limit,
            attach_lead,
            auto_sig,
            counterevidence,
        )
    }

    fn tool_trace_freeze(&mut self, args: &Value) -> Result<Value, String> {
        let recordings_dir = Self::checked_recordings_dir(args)?;
        let goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .ok_or("trace_freeze requires 'goal_id'")?;
        let proposal_bytes = Self::read_checked_json_arg(args, "proposal", "proposal_path")?;
        trace_freeze(
            &mut self.workspace,
            &recordings_dir,
            goal_id,
            &proposal_bytes,
            None,
        )
    }

    fn tool_trace_confirm(&mut self, args: &Value) -> Result<Value, String> {
        if args.as_object().is_some_and(|obj| {
            obj.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "recordings_dir" | "goal_id" | "plan" | "plan_path" | "auto_sig"
                )
            })
        }) {
            return Err("Unknown argument for trace_confirm. Owner review is available only through the local CLI.".into());
        }
        let recordings_dir = Self::checked_recordings_dir(args)?;
        let goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .ok_or("trace_confirm requires 'goal_id'")?;
        let plan_bytes = Self::read_checked_json_arg(args, "plan", "plan_path")?;
        let auto_sig = args
            .get("auto_sig")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let own = self
            .own_trials
            .take()
            .is_some_and(|plan| args.get("plan") == Some(&plan));
        let confirm = if own {
            trace_confirm_own_session
        } else {
            trace_confirm
        };
        confirm(
            &mut self.workspace,
            &recordings_dir,
            goal_id,
            &plan_bytes,
            auto_sig,
        )
    }
}

/// CLI entry point for `sledgehammer-mcp --goals-project <dir> [...]`.
///
/// Returns `Ok(Some(server))` to start serving JSON-RPC on stdio, or `Ok(None)` when
/// `--describe` or `--client-config` printed its output and exited cleanly.
///
/// `--autopilot-crash-at <line>[:torn]` is a test seam left out of the usage text: with
/// `--autopilot`, the run journal of this process dies at that line, as if the process
/// did ([`GoalsServer::set_autopilot_crash_at`]). The end-to-end tests cut a run with it.
///
/// # Errors
/// Fails closed on invalid arguments, forbidden answer-key paths, or project mismatches.
pub fn launch(args: &[String]) -> Result<Option<GoalsServer>, String> {
    let (project, rest) = args.split_first().ok_or_else(|| USAGE.to_owned())?;
    let mut config = GoalsConfig::offline(PathBuf::from(project));
    let mut describe = false;
    let mut client_config: Option<String> = None;
    let mut activity_label: Option<String> = None;
    let mut crash_at: Option<CrashAt> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--exe" => {
                i += 1;
                config.exe_path =
                    Some(PathBuf::from(rest.get(i).ok_or("--exe needs a file path")?));
            }
            "--tools-dir" => {
                i += 1;
                config.tools_dir = Some(PathBuf::from(
                    rest.get(i).ok_or("--tools-dir needs a directory path")?,
                ));
            }
            "--redact" => config.redact = true,
            "--live" => config.live = true,
            "--live-pipe" => {
                i += 1;
                config.live_pipe =
                    Some(rest.get(i).ok_or("--live-pipe needs a pipe name")?.clone());
            }
            "--free-play" => config.free_play = true,
            "--pack" => {
                i += 1;
                config.packs.push(PathBuf::from(
                    rest.get(i).ok_or("--pack needs a file path")?,
                ));
            }
            "--directions" => {
                i += 1;
                config.directions = Some(PathBuf::from(
                    rest.get(i).ok_or("--directions needs a file path")?,
                ));
            }
            "--title" => {
                i += 1;
                config.title = Some(rest.get(i).ok_or("--title needs a title ID")?.clone());
            }
            "--install" => {
                i += 1;
                config.install = Some(PathBuf::from(
                    rest.get(i).ok_or("--install needs a directory path")?,
                ));
            }
            "--autopilot" => {
                i += 1;
                config.autopilot = Some(PathBuf::from(
                    rest.get(i).ok_or("--autopilot needs a run folder")?,
                ));
            }
            "--autopilot-crash-at" => {
                i += 1;
                let raw = rest
                    .get(i)
                    .ok_or("--autopilot-crash-at needs <line>[:torn]")?;
                crash_at = Some(parse_crash_at(raw)?);
            }
            "--desktop-activity" => {
                i += 1;
                let label = rest
                    .get(i)
                    .ok_or("--desktop-activity needs codex|claude|antigravity|local-check")?;
                let client = match label.as_str() {
                    "codex" => Client::Codex,
                    "claude" => Client::Claude,
                    "antigravity" => Client::Antigravity,
                    "local-check" => Client::LocalCheck,
                    _ => return Err(USAGE.to_owned()),
                };
                config.activity_client = Some(client);
                activity_label = Some(label.clone());
            }
            "--describe" => describe = true,
            "--client-config" => {
                i += 1;
                client_config = Some(
                    rest.get(i)
                        .ok_or("--client-config needs codex|claude|antigravity")?
                        .clone(),
                );
            }
            other => return Err(format!("unexpected argument '{other}' ({USAGE})")),
        }
        i += 1;
    }

    if config.free_play && !config.live {
        return Err("--free-play requires --live".into());
    }
    if crash_at.is_some() && config.autopilot.is_none() {
        return Err("--autopilot-crash-at goes with --autopilot".into());
    }

    let mut server = GoalsServer::open(config.clone())?;
    server.set_autopilot_crash_at(crash_at);

    if describe {
        println!("{}", server.initialize(&Value::Null)["serverInfo"]);
        return Ok(None);
    }

    if let Some(client) = client_config {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let command = exe.to_str().ok_or("non-UTF-8 executable path")?;
        let project_str = server
            .workspace
            .project_dir()
            .to_str()
            .ok_or("non-UTF-8 project path")?;
        if command
            .chars()
            .chain(project_str.chars())
            .any(char::is_control)
        {
            return Err("invalid control character in path".into());
        }
        let mut cli_args: Vec<String> = vec!["--goals-project".into(), project_str.into()];
        if let Some(ref exe_path) = config.exe_path {
            let abs = exe_path.canonicalize().unwrap_or_else(|_| exe_path.clone());
            cli_args.push("--exe".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref td) = config.tools_dir {
            let abs = td.canonicalize().unwrap_or_else(|_| td.clone());
            cli_args.push("--tools-dir".into());
            cli_args.push(abs.display().to_string());
        }
        if config.redact {
            cli_args.push("--redact".into());
        }
        if config.live {
            cli_args.push("--live".into());
        }
        if config.free_play {
            cli_args.push("--free-play".into());
        }
        if let Some(ref pipe) = config.live_pipe {
            cli_args.push("--live-pipe".into());
            cli_args.push(pipe.clone());
        }
        for pack in &config.packs {
            let abs = pack.canonicalize().unwrap_or_else(|_| pack.clone());
            cli_args.push("--pack".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref dir) = config.directions {
            let abs = dir.canonicalize().unwrap_or_else(|_| dir.clone());
            cli_args.push("--directions".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref title) = config.title {
            cli_args.push("--title".into());
            cli_args.push(title.clone());
        }
        if let Some(ref install) = config.install {
            let abs = install.canonicalize().unwrap_or_else(|_| install.clone());
            cli_args.push("--install".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref run_dir) = config.autopilot {
            let abs = run_dir.canonicalize().unwrap_or_else(|_| run_dir.clone());
            cli_args.push("--autopilot".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref label) = activity_label {
            if label != &client {
                return Err("--desktop-activity label must match --client-config client".into());
            }
            cli_args.push("--desktop-activity".into());
            cli_args.push(label.clone());
        }
        if cli_args.iter().any(|a| a.chars().any(char::is_control)) {
            return Err("invalid control character in argument".into());
        }
        let args_json = json!(cli_args);
        match client.as_str() {
            "codex" => println!(
                "[mcp_servers.sledgehammer_goals]\ncommand = {}\nargs = {args_json}",
                json!(command)
            ),
            "antigravity" => println!(
                "{}",
                json!({"mcpServers":{"sledgehammer_goals":{"command":command,"args":args_json}}})
            ),
            "claude" => println!(
                "{}",
                json!({"mcpServers":{"sledgehammer_goals":{"type":"stdio","command":command,"args":args_json}}})
            ),
            _ => return Err("expected --client-config codex|claude|antigravity".into()),
        }
        return Ok(None);
    }

    server.lock_autopilot_run()?;
    Ok(Some(server))
}

/// Parses `--autopilot-crash-at`: a journal line number, then `:torn` when half of that
/// line reaches the file.
fn parse_crash_at(raw: &str) -> Result<CrashAt, String> {
    let (line, torn) = match raw.strip_suffix(":torn") {
        Some(line) => (line, true),
        None => (raw, false),
    };
    let seq = line
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("--autopilot-crash-at needs <line>[:torn], not '{raw}'"))?;
    Ok(CrashAt { seq, torn })
}

/// `agent:<client>` from an MCP `initialize` request's `clientInfo.name`: ASCII letters and
/// digits lowercased, `.` and `_` kept, every other run of characters turned into one `-`, at
/// most 48 characters. `None` when the name is missing or nothing usable is left, so the
/// server keeps `agent:mcp`.
fn agent_from_client_info(params: &Value) -> Option<Attestation> {
    let raw = params.pointer("/clientInfo/name").and_then(Value::as_str)?;
    let mut name = String::new();
    for c in raw.chars() {
        if c.is_ascii_alphanumeric() {
            name.push(c.to_ascii_lowercase());
        } else if name.is_empty() {
            continue;
        } else if matches!(c, '.' | '_') {
            name.push(c);
        } else if !name.ends_with('-') {
            name.push('-');
        }
    }
    let name: String = name.chars().take(48).collect();
    Attestation::agent(name.trim_end_matches('-')).ok()
}

pub(crate) fn offline_tools(redact: bool) -> Vec<Value> {
    let context_note = if redact {
        " Redacted mode is active: game strings/names are masked."
    } else {
        ""
    };
    vec![
        json!({
            "name": "goals_list",
            "description": format!("List project goals with unambiguous 5-state status (pending, lead, observed_live, approved, held), dependency readiness (depends_on, blocked_by, unblocks), missing evidence, conflicts, staleness, and recommended next_check.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["pending", "lead", "observed_live", "approved", "held"] },
                    "playbook": { "type": "string", "enum": ["registry_mine", "static_api", "action_trace", "value_watchpoint"] },
                    "source": { "type": "string", "enum": ["framework_wish", "framework_screen_value", "framework_table_key", "starter_pack", "custom"] },
                    "ready_only": { "type": "boolean", "description": "When true, omit goals currently blocked by pending prerequisites." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "goal_brief",
            "description": format!("Return the full cited evidence packet (supporting, contradictory, and stale citations), prerequisite states and RVAs, candidate locator, verification errors, and suggested starting anchors for one goal.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string", "description": "Exact goal ID from goals_list." }
                },
                "required": ["goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "anchor_search",
            "description": format!("Search the balanced anchor queue, PE API boundaries, RTTI classes, referenced strings, registries, and static reflection clusters. Hides library::* middleware by default.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Substring or hex RVA (0x...) to search." },
                    "signal": { "type": "string", "description": "Filter by anchor signal (watchpoint, live_pack, live_registry, engine_pack, registrar, registry_target, reflection_cluster, api_boundary, string_global_write, vtable_method)." },
                    "api_category": { "type": "string", "enum": ["render", "file_io", "input", "audio", "network", "window_lifecycle", "other"] },
                    "include_middleware": { "type": "boolean", "description": "Include matched library::* middleware (default false)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "function_inspect",
            "description": format!("Inspect one function RVA: callers, callees, globals read/written, strings, RTTI vtable slots, API boundary hops, watchpoints, static field-access summary, physical .text code_neighbors, and cross-binary related_functions ranked by shared globals and call peers (no raw code bytes or disassembly).{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rva": { "description": "Function RVA as hex string (0x14200) or integer." }
                },
                "required": ["rva"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "struct_slice",
            "description": format!("Extract static field reads/writes and reflection/structure offsets for an RTTI owner class or a (function_rva, base_reg/insn_rva) receiver register (no raw code bytes or disassembly).{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "owner": { "type": "string", "description": "RTTI class name (disabled in --redact mode)." },
                    "function_rva": { "description": "Function RVA to analyze statically." },
                    "base_reg": { "type": "integer", "minimum": 0, "maximum": 15, "description": "Optional x64 register index (1=RCX, 2=RDX, 8=R8, 9=R9)." },
                    "insn_rva": { "description": "Optional instruction RVA whose base owner should be sliced." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "member_users",
            "description": format!("Who else reads or writes this member? Give the instruction that a watchpoint or trace led to (insn_rva; the address after it works too), or a function and the offset in its instruction, or Type.member as the program's own list of types names it (as `sledgehammer-discover types <game.exe>` shows). Returns the member's class, the members around it, and the other functions that use the same member of the same class, best first, each graded: 'sure' is right in about 97 of 100 cases, 'likely' in about 90, 'lead' in less than half. Works without RTTI on programs built with Microsoft's compiler. The first call reads the whole program and can take a minute or two.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "insn_rva": { "description": "Instruction RVA that reads or writes the member, or the one right after it (hex string or integer)." },
                    "function_rva": { "description": "Start of a function that uses the member. Needs offset." },
                    "offset": { "description": "Offset in the function's instruction, as hex string (0x1A8) or integer." },
                    "member": { "type": "string", "description": "Type.member by the names of the program's own list of types. Not in --redact mode." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200, "description": "Most functions to return (default 40)." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "propagate_leads",
            "description": format!("Fast static pointer-type propagation across direct calls (caller <-> callee) and RTTI virtual dispatch slots from project goals, RTTI vtables, or an explicit (seed_rva, seed_type) function seed. Produces strictly static unverified leads (never ObservedLive or Approved).{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "seed_rva": { "description": "Optional focused seed function RVA (hex string like 0x1A2B30 or integer)." },
                    "seed_type": { "type": "string", "description": "Class/struct type name for seed_rva (disabled in --redact mode; optional when seed_rva is an RTTI vtable method)." },
                    "param_index": { "type": "integer", "minimum": 0, "maximum": 3, "description": "Zero-based x64 parameter slot for seed_rva (default 0 = RCX / this)." },
                    "max_hops": { "type": "integer", "minimum": 1, "maximum": 4, "description": "Maximum propagation hop distance (default 2, max 4)." },
                    "save_leads": { "type": "boolean", "description": "When true, writes discovered leads into goals.json strictly as GoalStatus::Lead (default false)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Maximum leads returned in this response (default 40)." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "decompile_target",
            "description": format!("Run cached, bounded Ghidra SSA P-Code extraction (sledgehammer.structure/2, -noanalysis targeted mode by default, zero C output) for one function RVA and return a clean-room sledgehammer.decompile-receipt/1 evidence receipt. Optionally attaches a static ghidra_pcode citation to goal_id when the RVA is that goal's candidate or the function holding its field-offset candidate.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rva": { "description": "Function entry RVA as hex string (0x14200) or integer." },
                    "goal_id": { "type": "string", "description": "Optional goal ID to attach a static ghidra_pcode citation when extraction succeeds and the RVA is that goal's candidate (or the function holding its field-offset candidate); otherwise nothing is attached and goal_attachment says why." },
                    "analysis_mode": { "type": "string", "enum": ["targeted", "auto"], "description": "Default 'targeted' (-noanalysis); use 'auto' only when targeted misses a control-flow boundary." },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 3600 },
                    "use_cache": { "type": "boolean", "description": "Reuse cached <project>/structure/v2/ entries (default true)." },
                    "type_hints": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Optional map of zero-based parameter index string to caller-supplied type name." }
                },
                "required": ["rva"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "propose_candidate",
            "description": "Attach a candidate locator (Function/Data/Vtable/FieldOffset + signatures), cited evidence, and a non-trivial counterevidence check (rival candidate ruled out or falsification test) to a goal in goals.json. Moves Pending -> Lead only (auto-holds on conflict; never approves or silently reopens Held). Cited evidence is recorded as your claim (agent:<client>), an asserted road until tool code checks it. Evidence is added, never replaced: an evidence id already on the goal is refused. When --exe is configured, set auto_sig=true (or omit signatures) to deterministically synthesize verified signatures without exposing raw EXE bytes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["function", "data", "vtable", "field_offset"] },
                    "rva": { "description": "Proposed RVA or field offset (hex string or integer)." },
                    "fn_rva": { "description": "Containing function RVA for field_offset or data accessor hints." },
                    "signatures": { "type": "array", "items": { "type": "object" }, "description": "sledgehammer-scan Signature objects." },
                    "auto_sig": { "type": "boolean", "description": "When true (requires --exe), deterministically synthesize/repair verified fallback signatures for this target without exposing raw EXE bytes." },
                    "contract": { "type": "string" },
                    "field_owner": { "type": "string", "description": "Declaring struct/class name for field_offset goals (e.g. PlayerCharacter or .?AVPlayerCharacter@@)." },
                    "field_type": { "type": "string", "enum": ["i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64", "bool", "ptr"], "description": "Exact scalar value type for field_offset goals (used for Day-1 field_offset framework sync)." },
                    "icf_shared": { "type": "boolean" },
                    "hook_mechanism": { "type": "string", "enum": ["inline_prologue", "intra_func_call_site", "rdata_vtable_slot", "instance_shadow_vtable"] },
                    "counterevidence": {
                        "type": "string",
                        "minLength": 24,
                        "maxLength": 600,
                        "description": "Required non-trivial note naming a rival candidate/hypothesis checked and why it was ruled out, or a concrete falsification test."
                    },
                    "evidence": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "kind": { "type": "string", "enum": ["ai_proposal", "static_anchor", "ghidra_pcode", "engine_pack_disk"] },
                                "summary": { "type": "string" },
                                "source_ref": { "type": "string" }
                            },
                            "required": ["summary", "source_ref"]
                        }
                    }
                },
                "required": ["goal_id", "evidence", "counterevidence"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "verify_candidates",
            "description": "Deterministically resolve candidate locators for one goal or all goals against the exact project EXE, reporting uniqueness, signature conflicts, and /OPT:ICF hook safety.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string", "description": "Optional single goal ID; omit to verify all goals with candidates." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "judge_goal",
            "description": "Run the deterministic 4-stage readiness judge (needs_more_research | needs_self_replication | high_confidence_ready | needs_human_judgement) on one goal or all open goals, returning attested corroboration roads (checked by tool code; only these count), asserted roads (agent or person claims, listed as context), whether a tool-checked semantic road supports the goal's meaning, blockers, and concrete self-replication checks to execute before escalating.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string", "description": "Optional single goal ID; omit to evaluate all non-Approved goals." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "record_replication",
            "description": "Log an autonomous self-replication or falsification attempt into <project>/approvals/replications.jsonl and return the updated deterministic judgement tier. The attempt is recorded as your claim (agent:<client>): judge_goal lists it as an asserted road and never counts it toward high_confidence_ready. Only checks that tool code runs (decompile_target, verify_candidates, trace_confirm, live_promote_watchpoint) add attested roads.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "strategy": {
                        "type": "string",
                        "enum": [
                            "ghidra_pcode",
                            "struct_slice",
                            "orthogonal_signature",
                            "rival_elimination",
                            "live_watchpoint",
                            "live_action_trace",
                            "live_registry_pack",
                            "live_mutation",
                            "custom_probe"
                        ]
                    },
                    "hypothesis": { "type": "string", "minLength": 10, "maxLength": 400 },
                    "command": { "type": "string", "minLength": 2, "maxLength": 300 },
                    "outcome": {
                        "type": "string",
                        "enum": ["confirmed", "inconclusive", "failed", "blocked_by_hazard", "needs_live_session"]
                    },
                    "summary": { "type": "string", "minLength": 6, "maxLength": 600 },
                    "evidence_refs": { "type": "array", "items": { "type": "string" } },
                    "suggested_human_test": { "type": "string", "minLength": 10, "maxLength": 400 }
                },
                "required": ["goal_id", "strategy", "hypothesis", "command", "outcome", "summary"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "run_replication",
            "description": "Run an offline replication check yourself on the goal's candidate and the exact EXE (requires --exe), and record it attested tool:<name>@<version>, so it counts as a tool-checked structural road. You pick the strategy; the tool decides and records the outcome (confirmed, failed or inconclusive) and never takes a result from you. struct_slice: the field's offset and width match the slice of its owner (fails on no access, another width or an overlapping field). orthogonal_signature: two signature families of different kinds each verify uniquely and land on the candidate. rival_elimination: each rival (yours, the open approval request's, or found sharing a caller, callee, string or global) lacks an anchor the goal states; fails when a rival has them all. ghidra_pcode: cached P-Code where a toolchain exists. A strategy that cannot run says 'not available' and records nothing. Structural roads count only beside a semantic road.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "strategy": {
                        "type": "string",
                        "enum": ["struct_slice", "orthogonal_signature", "rival_elimination", "ghidra_pcode"]
                    },
                    "rivals": {
                        "type": "array",
                        "maxItems": 8,
                        "description": "Optional rival function RVAs for rival_elimination.",
                        "items": {
                            "type": "object",
                            "properties": { "rva": { "type": ["string", "integer"] } },
                            "required": ["rva"],
                            "additionalProperties": false
                        }
                    }
                },
                "required": ["goal_id", "strategy"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "idempotentHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "request_approval",
            "description": "Submit a goal through the deterministic 4-stage judge to queue an approval request into <project>/approvals/requests.jsonl. Bounces needs_more_research and needs_self_replication without interrupting the human; queues high_confidence_ready for quiet 1-click batch approval or escalates post-replication needs_human_judgement (requiring testing_suggestions). Never approves a goal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["approve_goal", "confirm_live", "reopen_hold"] },
                    "summary": { "type": "string", "minLength": 8, "maxLength": 600 },
                    "counterevidence": { "type": "string", "minLength": 24, "maxLength": 600 },
                    "rival_options": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "rva": { "description": "Rival RVA or field offset (hex string or integer)." },
                                "label": { "type": "string" },
                                "summary": { "type": "string" }
                            },
                            "required": ["rva", "label", "summary"]
                        }
                    },
                    "testing_suggestions": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Concrete plain-English test suggestions (required when escalating to needs_human_judgement)."
                    }
                },
                "required": ["goal_id", "summary"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "check_approvals",
            "description": "Inspect the project's live HITL approval queue (<project>/approvals/requests.jsonl and decisions.jsonl) to see pending batch/decision items and maintainer decisions.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pending_only": { "type": "boolean" },
                    "request_id": { "type": "string" }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "trace_readiness",
            "description": format!("Inventory build-matching leaf `.shtrace` sessions in a local recordings directory and pair readiness with goal positive/negative/competing trial guidance.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recordings_dir": { "type": "string", "description": "Directory containing recorded `.shtrace` files for this build." },
                    "goal_id": { "type": "string", "description": "Optional goal ID for action/negative/competing control guidance." }
                },
                "required": ["recordings_dir"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "trace_rank",
            "description": format!("Rank candidate leaf function RVAs on labelled training `.shtrace` trials (`sledgehammer.differential-plan/1`). When `attach_lead` is true, attaches rank #1 as Lead ONLY (never ObservedLive) after validating non-trivial counterevidence.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recordings_dir": { "type": "string" },
                    "goal_id": { "type": "string" },
                    "plan": { "type": "object", "description": "Inline `sledgehammer.differential-plan/1` JSON object (alternative to plan_path)." },
                    "plan_path": { "type": "string", "description": "Local path to a `sledgehammer.differential-plan/1` JSON file." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100 },
                    "attach_lead": { "type": "boolean", "description": "Attach rank #1 as a Lead only (requires counterevidence)." },
                    "auto_sig": { "type": "boolean", "description": "Synthesize and verify signatures on --exe when attaching a Lead." },
                    "counterevidence": { "type": "string", "minLength": 24, "maxLength": 600 }
                },
                "required": ["recordings_dir", "goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "trace_freeze",
            "description": format!("Freeze a pre-registered candidate vs. rival prediction (`sledgehammer.experiment/1`) with a cryptographic training commitment before held-out test `.shtrace` recordings are evaluated.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recordings_dir": { "type": "string" },
                    "goal_id": { "type": "string" },
                    "proposal": { "type": "object", "description": "Inline `sledgehammer.experiment/1` proposal JSON object." },
                    "proposal_path": { "type": "string", "description": "Local path to a `sledgehammer.experiment/1` proposal JSON file." }
                },
                "required": ["recordings_dir", "goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "trace_confirm",
            "description": format!("Compare held-out trials. Results are read-only unless the owner reviewed this exact plan and recording freshness with the local goals trace attest CLI. Only reviewed results update goals or log replications. MCP cannot supply owner review.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "recordings_dir": { "type": "string" },
                    "goal_id": { "type": "string" },
                    "plan": { "type": "object", "description": "Inline frozen `sledgehammer.experiment/1` JSON with `test` trials attached." },
                    "plan_path": { "type": "string", "description": "Local path to a frozen `sledgehammer.experiment/1` JSON file with `test` trials." },
                    "auto_sig": { "type": "boolean", "description": "Synthesize and verify signatures on --exe when the held-out verdict is `supported`." }
                },
                "required": ["recordings_dir", "goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "plan_live_check",
            "description": "Generate a concrete live-verification recipe (watchpoint steps, run-directions trial plan, or live registry walk) for a goal, respecting active engine-pack hazards.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" }
                },
                "required": ["goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "export_preview",
            "description": "Read-only preview of what currently Approved bindings vs. Held tombstones will emit on export, plus readiness warnings.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
    ]
}
