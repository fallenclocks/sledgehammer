//! Caller-driven, redacted offline discovery from a fixed installation directory.

use std::path::{Component, Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::Duration;

use serde_json::{json, Value};
use sledgehammer_autopilot::{
    fence::Fence,
    game::{
        prepare_with_feedback, refresh_summary, Feedback, ReadyGame, DEFAULT_WORKSPACE,
        GAME_SCHEMA, STALE_SESSION,
    },
    rundir::{RunLock, RunStatus},
};

mod discovery;

use crate::goals_server::{
    offline_tools, GoalsConfig, GoalsServer, LOCAL_CONTEXT_PRIVACY_NOTICE, REDACTED_PRIVACY_NOTICE,
};

/// Directory mode has no project, live, or backend options.
pub const USAGE: &str =
    "sledgehammer-mcp --game-dir <folder> [--exe <game.exe>] [--workspace <base>] [--local-context] [--client-config codex|claude|gemini|antigravity|generic]";
const INSTRUCTIONS: &str = "Call game_start {} first. While preparing, wait and retry game_start {}. If needs_exe, page through choices with game_start {candidate_offset: next_offset} and ask the owner which listed relative exe to select and pass it to game_start. When ready, use game_focus for a private question or goal ID, game_inventory for capability pages and game_module for companion-only evidence. All ordinary goal tools use the main EXE only. Never transfer a companion RVA to a goal. Reconnect if stale. Then follow the next goal guidance using goals_list, goal_brief and the listed evidence tools. Call game_start {} again to refresh. Stop on pause or stop. Offline and redacted only. Never launch the game, use live tools or approve goals. Only the owner can approve.";
const LOCAL_CONTEXT_INSTRUCTIONS: &str = "Call game_start {} first. While preparing, wait and retry game_start {}. If needs_exe, page through choices with game_start {candidate_offset: next_offset} and ask the owner which listed relative exe to select and pass it to game_start. Local dev context is ON (--local-context): game strings, RTTI class names, and registry names are visible, and decompile_target, plan_live_check, and export_preview are enabled. Use game_focus for a question or goal ID, game_inventory for capability pages, and game_module for companion-only search and inspection. All ordinary goal tools use the main EXE only; never transfer a companion RVA to a goal. Reconnect if stale. Follow next_goals with goals_list, goal_brief, anchor_search, function_inspect, struct_slice, and decompile_target (when a local Ghidra toolchain is installed), then verify_candidates, run_replication, and judge_goal. Use plan_live_check to prepare live verification steps for the owner. Call game_start {} again to refresh. Stop on pause or stop. Offline only: never launch the game or approve goals; only the owner can approve.";
const STRATEGIES: [&str; 3] = ["struct_slice", "orthogonal_signature", "rival_elimination"];
const LOCAL_STRATEGIES: [&str; 4] = [
    "struct_slice",
    "orthogonal_signature",
    "rival_elimination",
    "ghidra_pcode",
];

fn tools(local_context: bool) -> Value {
    let mut tools = vec![json!({
        "name": "game_start", "description": if local_context { LOCAL_CONTEXT_INSTRUCTIONS } else { INSTRUCTIONS },
        "inputSchema": {"type":"object", "properties": {
            "candidate_offset":{"type":"integer","minimum":0,"description":"After needs_exe, use next_offset for another page, or 0 for the first page. Omit exe."},
            "exe":{"type":"string","minLength":1,"description":"Relative executable option returned by needs_exe."}
        }, "additionalProperties":false}
    })];
    tools.extend(discovery::tools(local_context));
    if local_context {
        tools.push(json!({
            "name": "live_prepare",
            "description": "Prepare a live Autopilot mission for this game folder without launching the game: auto-detects Steam AppID (or standalone EXE), writes <project>/autopilot/profile.psd1, bootstraps a valid directions.json (if absent), and writes a validated mission.toml (consent = ask). Refused if recon marks the game ineligible for live play.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "selftest_dir": { "type": "string", "description": "Optional path to the Sledgehammer selftest directory containing selftest.ps1" },
                    "directions_path": { "type": "string", "description": "Optional path to an existing sledgehammer.run-directions/1 JSON file" }
                },
                "additionalProperties": false
            }
        }));
    }
    for mut tool in offline_tools(!local_context) {
        let name = tool["name"].as_str().unwrap_or_default();
        if local_context {
            match name {
                "goals_list" | "goal_brief" | "anchor_search" | "function_inspect"
                | "struct_slice" | "member_users" | "propagate_leads" | "propose_candidate"
                | "verify_candidates" | "judge_goal" | "request_approval" | "check_approvals"
                | "plan_live_check" | "export_preview" => {}
                "decompile_target" => {
                    // Folder mode relies on the owner's managed/env Ghidra toolchain and
                    // refuses caller-supplied executable directory overrides.
                    if let Some(props) = tool["inputSchema"]["properties"].as_object_mut() {
                        props.remove("tools_dir");
                    }
                }
                "run_replication" => {
                    tool["inputSchema"]["properties"]["strategy"]["enum"] = json!(LOCAL_STRATEGIES);
                }
                _ => continue,
            }
        } else {
            match name {
                "goals_list" | "anchor_search" | "function_inspect" | "struct_slice"
                | "member_users" | "propagate_leads" => {}
                "goal_brief" => tool["description"] = json!("Inspect prerequisites, candidate addresses, evidence IDs and attestations, verification status, and starting anchors. Private notes and signatures are omitted."),
                "propose_candidate" => tool["description"] = json!("Attach a candidate, cited evidence and counterevidence to a goal as your claim. Omit signatures for automatic synthesis. Adds evidence without replacing it and never approves the goal."),
                "verify_candidates" => tool["description"] = json!("Verify one goal_id against the selected executable, or omit goal_id to verify all candidates. Returns counts, resolved values, and pass or hold status."),
                "judge_goal" => tool["description"] = json!("Evaluate one goal or all open goals. Each judgement includes the readiness tier, semantic check status, request eligibility and suggested offline run_replication calls."),
                "request_approval" => tool["description"] = json!("Ask the owner to review a goal. Returns a queued request ID or a bounced outcome with next steps. Never approves a goal."),
                "check_approvals" => tool["description"] = json!("List queue counts, request IDs, goal IDs, tiers and owner decision outcomes without private notes."),
                "run_replication" => {
                    tool["inputSchema"]["properties"]["strategy"]["enum"] = json!(STRATEGIES);
                    tool["description"] = json!("Run and record a built-in offline check against the goal candidate and selected executable.");
                }
                _ => continue,
            }
        }
        tools.push(tool);
    }
    Value::Array(tools)
}

const STALE: &str = "The installation or project changed. Reconnect to prepare a new session.";
const BUSY: &str =
    "Another MCP server is active for this project. Close it and retry game_start {}.";
const FAILED: &str = "Offline preparation failed. Check the game folder, eligible executable and writable workspace, then retry game_start {}.";

struct Active {
    _lock: RunLock,
    ready: ReadyGame,
    goals: GoalsServer,
    fence: Fence,
    local_context: bool,
}

impl Active {
    fn open(ready: ReadyGame, local_context: bool) -> Result<Self, &'static str> {
        let lock = ready
            .run_dir
            .try_lock_mcp()
            .map_err(|_| FAILED)?
            .ok_or(BUSY)?;
        let game = &ready.mission.game;
        let mut config = GoalsConfig::offline(game.project.clone());
        config.exe_path = Some(game.exe.clone());
        config.install = Some(ready.mission.install_root());
        config.redact = !local_context;
        let mut goals = GoalsServer::open(config).map_err(|_| FAILED)?;
        let live_verdict = ready.live_handoff_verdict();
        goals
            .workspace
            .set_probes_refused(live_verdict.refused_because());
        let fence = Fence::new(
            &ready.mission,
            &ready.recon,
            &std::env::current_dir().map_err(|_| FAILED)?,
        );
        Ok(Self {
            _lock: lock,
            ready,
            goals,
            fence,
            local_context,
        })
    }

    fn call(&mut self, params: &Value, name: &str, args: &Value) -> Value {
        let run = &self.ready.run_dir;
        let flags = run.flags();
        if flags.stop
            || flags.pause
            || !run
                .read_state()
                .is_ok_and(|s| s.status == RunStatus::Finished)
        {
            return error("Run unavailable. Call game_start {} to check its status.");
        }
        match name {
            "game_focus" => return self.focus(args),
            "game_module" => return self.module(args),
            "game_inventory" => return self.inventory(args),
            "live_prepare" if self.local_context => return self.live_prepare(args),
            _ => {}
        }
        if has_companion_reference(args, &self.ready.recon.exe_sha256) {
            return error(
                "Goal tools use the main EXE only. Inspect companion addresses with game_module.",
            );
        }
        // The goals API interprets an absent ID as a request to verify all.
        // A malformed value must never silently broaden a write.
        if name == "verify_candidates"
            && args.get("goal_id").is_some_and(|id| {
                !id.as_str()
                    .is_some_and(|s| !s.trim().is_empty() && s == s.trim())
            })
        {
            return error(
                "Provide a non-empty goal_id from goals_list, or omit it to verify all candidates.",
            );
        }
        let allowed_strategies: &[&str] = if self.local_context {
            &LOCAL_STRATEGIES
        } else {
            &STRATEGIES
        };
        if name == "run_replication"
            && !args["strategy"]
                .as_str()
                .is_some_and(|s| allowed_strategies.contains(&s))
        {
            return error("Choose a listed offline replication strategy.");
        }
        let Ok(stored) = self.goals.stored_fence(name, args) else {
            return error("Cannot check stored evidence. Ask the owner to check the workspace.");
        };
        if stored.check(&self.fence, name, args).is_err() {
            return error("Offline protections refused this call. Choose different evidence.");
        }
        let mut result = self.goals.run_tool(params);
        if self.local_context {
            return result;
        }
        if result["isError"] == true {
            // Filesystem errors and arbitrary invalid values can contain private
            // paths or game text. Only relay known validation diagnostics.
            let reason = result["content"][0]["text"].as_str().unwrap_or_default();
            if reason.starts_with("propose_candidate counterevidence rejected:")
                || reason.starts_with("counterevidence (non-trivial")
                || reason.starts_with("each evidence item requires")
                || reason.starts_with("auto_sig requires rva")
            {
                return result;
            }
            return error(if reason.starts_with("unknown goal") {
                "Unknown goal. Use an id from goals_list."
            } else if reason.starts_with("evidence")
                || reason.starts_with("propose_candidate requires")
            {
                "Provide cited evidence with a summary and source_ref. Omit ids or choose new, unique ids."
            } else if reason.starts_with("invalid signatures") {
                "Invalid signatures. Provide an rva and omit signatures for automatic synthesis."
            } else {
                "Goal tool failed. Check the listed argument schema and current goals."
            });
        }
        // Rebuild both MCP representations from the same public projection.
        let mut data = result["structuredContent"].take();
        public_result(name, &mut data);
        success(&data)
    }

    fn live_prepare(&self, args: &Value) -> Value {
        let verdict = self.ready.live_handoff_verdict();
        if !verdict.allowed {
            return error(&format!(
                "Live play is refused for this game: {}",
                verdict
                    .refused_because()
                    .unwrap_or_else(|| "ineligible for live play".into())
            ));
        }
        let selftest_dir = args
            .get("selftest_dir")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let directions_path = args
            .get("directions_path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let game = &self.ready.mission.game;
        match sledgehammer_autopilot::live_setup::prepare_live_setup(
            &self.ready.mission.install_root(),
            &game.exe,
            &game.project,
            &sledgehammer_autopilot::live_setup::LiveSetupOptions {
                selftest_dir: selftest_dir.as_deref(),
                directions_path: directions_path.as_deref(),
                consent: None,
            },
        ) {
            Ok(setup) => success(&json!({
                "ready": true,
                "live_setup": setup,
                "next": "Run the returned run_argv command (with owner consent) to start live Autopilot verification."
            })),
            Err(e) => error(&format!("live_prepare failed: {e}")),
        }
    }
}

// Check nested evidence and signature objects too. The ordinary goal parser
// may ignore extra fields, losing the namespace of an otherwise valid RVA.
fn has_companion_reference(value: &Value, build: &str) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            match key.replace(['_', '-'], "").to_ascii_lowercase().as_str() {
                "moduleid" | "module" => value != "main",
                "modulesha256" => value != build,
                _ => has_companion_reference(value, build),
            }
        }),
        Value::Array(items) => items
            .iter()
            .any(|item| has_companion_reference(item, build)),
        _ => false,
    }
}

// Keep the selection even if opening the goals server loses the writer lock.
struct Prepared {
    summary: Value,
    active: Result<Option<Active>, &'static str>,
}

type Outcome = Result<Prepared, &'static str>;

/// Owns one fixed launch configuration and at most one preparation worker.
pub struct GameServer {
    root: PathBuf,
    exe: Option<PathBuf>,
    workspace: Option<PathBuf>,
    local_context: bool,
    tools: Value,
    initialize: Option<Value>,
    pending: Option<(Receiver<Outcome>, Feedback)>,
    active: Option<Active>,
    summary: Value,
}

impl GameServer {
    /// Parse launch options without accessing the installation.
    ///
    /// # Errors
    /// Rejects unknown, duplicate and incomplete options.
    pub fn launch(args: &[String]) -> Result<Option<Self>, &'static str> {
        let [mode, root, rest @ ..] = args else {
            return Err(USAGE);
        };
        let valid = |s: &str| {
            !s.trim().is_empty() && !s.starts_with('-') && !s.chars().any(char::is_control)
        };
        if mode != "--game-dir" || !valid(root) {
            return Err(USAGE);
        }
        let mut exe = None;
        let mut workspace = None;
        let mut client = None;
        let mut local_context = false;
        let mut it = rest.iter();
        while let Some(flag) = it.next() {
            match flag.as_str() {
                "--local-context" if !local_context => local_context = true,
                "--client-config" if client.is_none() => {
                    let value = it.next().ok_or(USAGE)?;
                    if !valid(value) {
                        return Err(USAGE);
                    }
                    client = Some(value.as_str());
                }
                "--exe" if exe.is_none() => {
                    let value = it.next().ok_or(USAGE)?;
                    if !valid(value) {
                        return Err(USAGE);
                    }
                    exe = Some(PathBuf::from(value));
                }
                "--workspace" if workspace.is_none() => {
                    let value = it.next().ok_or(USAGE)?;
                    if !valid(value) {
                        return Err(USAGE);
                    }
                    workspace = Some(PathBuf::from(value));
                }
                _ => return Err(USAGE),
            }
        }
        if let Some(client) = client {
            let base = workspace
                .as_deref()
                .unwrap_or_else(|| Path::new(DEFAULT_WORKSPACE));
            let config =
                client_config(client, Path::new(root), exe.as_deref(), base, local_context)?;
            println!("{config}");
            return Ok(None);
        }
        Ok(Some(Self {
            root: root.into(),
            exe,
            workspace,
            local_context,
            tools: tools(local_context),
            initialize: None,
            pending: None,
            active: None,
            summary: Value::Null,
        }))
    }

    /// Handle one JSON-RPC request. Notifications need no response.
    pub fn handle(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id")?;
        let params = &msg["params"];
        let result = match msg["method"].as_str() {
            Some("initialize") => {
                self.initialize = Some(msg.clone());
                if let Some(active) = &mut self.active {
                    active.goals.handle(msg);
                }
                let mut init = crate::initialize(params, "game-dir", &self.tools);
                init["instructions"] = json!(if self.local_context {
                    LOCAL_CONTEXT_INSTRUCTIONS
                } else {
                    INSTRUCTIONS
                });
                init["serverInfo"]["redacted"] = json!(!self.local_context);
                init["serverInfo"]["local_context"] = json!(self.local_context);
                init["serverInfo"]["privacy_notice"] = json!(if self.local_context {
                    LOCAL_CONTEXT_PRIVACY_NOTICE
                } else {
                    REDACTED_PRIVACY_NOTICE
                });
                init["serverInfo"]["live_active"] = json!(false);
                init
            }
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools": self.tools}),
            Some("tools/call") => self.call(params),
            _ => {
                return Some(
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}}),
                )
            }
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }

    fn call(&mut self, params: &Value) -> Value {
        let name = params["name"].as_str().unwrap_or_default();
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let Some(schema) = self
            .tools
            .as_array()
            .and_then(|tools| tools.iter().find(|t| t["name"] == name))
        else {
            return error("Tool unavailable. Use tools/list.");
        };
        if !args.as_object().is_some_and(|o| {
            o.keys()
                .all(|k| schema["inputSchema"]["properties"].get(k).is_some())
        }) {
            if name == "propose_candidate"
                && (args.get("module_id").is_some() || args.get("module_sha256").is_some())
            {
                return error("Goal tools use the main EXE only. Inspect companion addresses with game_module.");
            }
            return error("Expected an object containing only listed arguments.");
        }
        if self.summary["status"] == "stale" {
            return if name == "game_start" {
                success(&self.summary)
            } else {
                error(STALE)
            };
        }
        if name == "game_start" {
            return self.start(&args);
        }
        let Some(active) = &mut self.active else {
            return error("Call game_start {} and wait for ready first.");
        };
        // Focus and inventory revalidate internally before accessing the project.
        // Only repeat the expensive digest check on failure to distinguish stale
        // sessions from ordinary input errors.
        let validates = matches!(name, "game_focus" | "game_inventory");
        if !validates && active.ready.check_current().is_err() {
            self.invalidate();
            return error(STALE);
        }
        let reply = active.call(params, name, &args);
        if validates && reply["isError"] == true && active.ready.check_current().is_err() {
            self.invalidate();
            return error(STALE);
        }
        reply
    }

    fn invalidate(&mut self) {
        self.active = None;
        self.summary = json!({"schema":GAME_SCHEMA,"status":"stale","next_action":STALE});
    }

    fn start(&mut self, args: &Value) -> Value {
        let mut offset = None;
        if let Some(value) = args.get("candidate_offset") {
            let Some(n) = value.as_u64().and_then(|v| usize::try_from(v).ok()) else {
                return error("Use a nonnegative integer candidate_offset.");
            };
            if self.exe.is_some()
                || args.get("exe").is_some()
                || self.pending.is_some()
                || self.active.is_some()
                || self.summary["status"] != "needs_exe"
                || n as u64 >= self.summary["candidate_count"].as_u64().unwrap_or(0)
            {
                return error(
                    "After needs_exe, pass a valid candidate_offset alone. Use next_offset or 0.",
                );
            }
            offset = Some(n);
        }
        if let Some(selection) = args.get("exe") {
            let Some(path) = selection.as_str().map(Path::new) else {
                return error("Expected a relative exe option.");
            };
            if self.exe.is_some()
                || self.pending.is_some()
                || self.active.is_some()
                || self.summary["status"] != "needs_exe"
                || !self.summary["candidates"]
                    .as_array()
                    .is_some_and(|options| options.iter().any(|c| c["path"] == *selection))
                || !path.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return error(
                    "Select a listed relative exe only after needs_exe, or call game_start {}.",
                );
            }
            // Bind an accepted choice before starting work. A failed attempt
            // must not turn a retry into automatic selection of a different EXE.
            self.exe = Some(path.into());
        }
        if self.active.is_some() {
            return self.current_summary();
        }
        let pending = self.pending.get_or_insert_with(|| {
            let (tx, rx) = mpsc::channel();
            let root = self.root.clone();
            let exe = self.exe.clone();
            let workspace = self.workspace.clone();
            let local_context = self.local_context;
            let digest = self.summary["installation_digest"].as_str().map(str::to_owned);
            let feedback = Feedback::default();
            let worker = feedback.clone();
            std::thread::spawn(move || {
                let outcome = prepare_with_feedback(&root, exe.as_deref(), workspace.as_deref(), offset, digest.as_deref(), &worker)
                    .map_err(|e| if e == STALE_SESSION { STALE } else if offset.is_some() {
                        "Cannot list this page. The installation may have changed. Call game_start {} to reassess the folder before choosing."
                    } else {
                        preparation_error(&e)
                    })
                    .map(|p| Prepared {
                        summary: p.summary,
                        active: p
                            .ready
                            .map(|ready| Active::open(ready, local_context))
                            .transpose(),
                    });
                let _ = tx.send(outcome);
            });
            (rx, feedback)
        });
        let outcome = pending.0.recv_timeout(Duration::from_millis(250));
        if matches!(outcome, Err(RecvTimeoutError::Timeout)) {
            return success(
                &json!({"schema":GAME_SCHEMA,"status":"preparing","progress":pending.1.snapshot(),
                    "retry_after_ms":1000,"next_action":"Report only a new progress.run and progress.seq pair. Wait one second, then call game_start {}."}),
            );
        }
        self.pending = None;
        let Prepared { summary, active } = match outcome {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(STALE)) => {
                self.invalidate();
                return success(&self.summary);
            }
            Ok(Err(message)) => return error(message),
            Err(_) => return error(FAILED),
        };
        if self.summary["installation_digest"].is_string()
            && self.summary["installation_digest"] != summary["installation_digest"]
        {
            self.invalidate();
            return success(&self.summary);
        }
        if self.exe.is_none() {
            self.exe = summary["selected"].as_str().map(PathBuf::from);
        }
        let mut active = match active {
            Ok(session) => session,
            Err(message) => return error(message),
        };
        if let (Some(session), Some(init)) = (&mut active, &self.initialize) {
            session.goals.handle(init);
        }
        self.active = active;
        self.summary = summary;
        if self.summary["status"] == "needs_exe" {
            self.summary["next_action"] = json!(if self.summary["next_offset"].is_number() {
                "Ask the owner to choose a listed path and call game_start {exe: path}, or call game_start {candidate_offset: next_offset} for more choices."
            } else {
                "Ask the owner to choose a listed path and call game_start {exe: path}. Call game_start {candidate_offset: 0} to return to the first page."
            });
        }
        self.current_summary()
    }

    // A completed worker may sit in the channel while the owner pauses or stops.
    // Read the current state at delivery, just as on subsequent refreshes.
    fn current_summary(&mut self) -> Value {
        if let Some(active) = &self.active {
            // A paused refresh skips inventory and its normal validation.
            let flags = active.ready.run_dir.flags();
            if (flags.pause || flags.stop) && active.ready.check_current().is_err() {
                self.invalidate();
                return success(&self.summary);
            }
            if let Err(reason) = refresh_summary(&mut self.summary, &active.ready) {
                if reason == STALE_SESSION || active.ready.check_current().is_err() {
                    self.invalidate();
                    return success(&self.summary);
                }
                return error("Cannot refresh guidance. Ask the owner to check the workspace.");
            }
        }
        if matches!(self.summary["status"].as_str(), Some("paused" | "stopped")) {
            let mut halted = self.summary.clone();
            keep(
                &mut halted,
                &[
                    "schema",
                    "status",
                    "selected",
                    "halt_cause",
                    "actionable_count",
                    "next_goals",
                    "next_action",
                    "installation_digest",
                ],
            );
            return success(&halted);
        }
        if self.local_context && self.summary["status"] == "ready" {
            if let Some(active) = &self.active {
                let mut enriched = self.summary.clone();
                let verdict = active.ready.live_handoff_verdict();
                enriched["local_context"] = json!(true);
                enriched["live_handoff"] = json!({
                    "eligible": verdict.allowed,
                    "refusals": verdict.refusals,
                    "conditions": verdict.conditions,
                    "matched_packs": active.ready.recon.identify.applies,
                    "title": active.ready.recon.title,
                    "next_step": if verdict.allowed {
                        "Call plan_live_check for any gameplay goal to prepare a live watchpoint or action-trace recipe, then ask the owner to start a live session using the CLI local.live_handoff commands."
                    } else {
                        "Live probes are refused for this build by the single-player or engine-pack safety gate. Stay offline."
                    },
                });
                return success(&enriched);
            }
        }
        success(&self.summary)
    }
}

fn error(message: &str) -> Value {
    json!({"isError":true,"content":[{"type":"text","text":message}]})
}

fn success(summary: &Value) -> Value {
    json!({"structuredContent":summary,"content":[{"type":"text","text":summary.to_string()}]})
}

// Resolve relative launch paths against the caller's working directory without
// following links or requiring that the installation already exists.
fn client_config(
    client: &str,
    root: &Path,
    exe: Option<&Path>,
    workspace: &Path,
    local_context: bool,
) -> Result<String, &'static str> {
    let absolute =
        |path: &Path| std::path::absolute(path).map_err(|_| "Cannot resolve launch path.");
    let command = std::env::current_exe().map_err(|_| "Cannot locate MCP executable.")?;
    let root = absolute(root)?;
    let workspace = absolute(workspace)?;
    let safe = |p: &Path| {
        p.to_str()
            .filter(|s| !s.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or("Invalid launch path.")
    };
    let command = safe(&command)?;
    let mut args = vec![
        "--game-dir".to_owned(),
        safe(&root)?,
        "--workspace".to_owned(),
        safe(&workspace)?,
    ];
    if let Some(exe) = exe {
        // A relative choice is interpreted under the installation by prepare.
        args.extend(["--exe".to_owned(), safe(exe)?]);
    }
    if local_context {
        args.push("--local-context".to_owned());
    }
    let mut entry = json!({"command":command,"args":args});
    match client {
        "codex" => Ok(format!(
            "[mcp_servers.sledgehammer_game]\ncommand = {}\nargs = {}",
            entry["command"], entry["args"]
        )),
        "generic" => Ok(entry.to_string()),
        "claude" | "gemini" | "antigravity" => {
            if client == "claude" {
                entry["type"] = json!("stdio");
            }
            Ok(json!({"mcpServers":{"sledgehammer_game":entry}}).to_string())
        }
        _ => Err(USAGE),
    }
}

fn preparation_error(reason: &str) -> &'static str {
    if reason.starts_with("--exe must select an eligible executable") {
        "The selected executable is unavailable. Restore it and retry game_start {}, or restart the connection to choose another executable."
    } else if reason.starts_with("selected executable exceeds the offline index limit") {
        "This executable exceeds the offline indexing size limit. Ask the owner to reconnect and select a smaller compatible executable or another installation."
    } else if reason == "game tools already active" {
        BUSY
    } else if reason == "game run already active" || reason == "game run state changed; retry" {
        "A preparation is already running or changed state. Wait for it to finish and retry game_start {}."
    } else if reason.contains(".writer.lock") {
        "The index is locked. Wait for the indexer to finish and retry game_start {}. If it was interrupted, ask the owner to check the writer or choose a separate workspace."
    } else if reason.contains("incomplete game bootstrap")
        || reason.contains("does not match the offline game mission")
        || reason.contains("interrupted")
        || reason.contains("checkpoint")
        || reason.contains("build mismatch")
        || reason.contains("unexpected run")
        || reason.contains("unrecognized game project")
    {
        "Cannot resume this offline checkpoint. Ask the owner to restart with a separate empty workspace. Keep the old project for review."
    } else if reason.contains("workspace")
        || reason.contains("installation")
        || reason.contains("linked")
    {
        "Check the installation and choose a writable workspace outside it. Use plain directories without links or parent components."
    } else {
        FAILED
    }
}

fn keep(value: &mut Value, keys: &[&str]) {
    if let Some(fields) = value.as_object_mut() {
        fields.retain(|k, _| keys.contains(&k.as_str()));
    }
}

fn each(value: &mut Value, key: &str, f: impl FnMut(&mut Value)) {
    if let Some(items) = value.get_mut(key).and_then(Value::as_array_mut) {
        items.iter_mut().for_each(f);
    }
}

fn request_item(item: &mut Value) {
    keep(
        item,
        &[
            "id",
            "goal_id",
            "kind",
            "tier",
            "verified_on_build",
            "signatures_count",
        ],
    );
}

fn judgement(item: &mut Value) {
    // Build MCP calls from the judge's strategy choices. Its command hints
    // target the CLI and may include tools outside this server's scope.
    let goal_id = item["goal_id"].clone();
    if let Some(choices) = item
        .get_mut("suggested_replications")
        .and_then(Value::as_array_mut)
    {
        choices.retain_mut(|choice| {
            let Some(strategy) = choice["strategy"].as_str().filter(|s| STRATEGIES.contains(s)) else {
                return false;
            };
            let why = match strategy {
                "struct_slice" => "Check field offset and width against the surrounding layout.",
                "orthogonal_signature" => "Check whether two different signature families each resolve uniquely to this candidate.",
                "rival_elimination" => "Check whether competing candidates lack an anchor found on this candidate.",
                _ => return false,
            };
            *choice = json!({"strategy":strategy,"why":why,"tool":"run_replication",
                "arguments":{"goal_id":goal_id,"strategy":strategy}});
            true
        });
    }
    keep(
        item,
        &[
            "goal_id",
            "status",
            "tier",
            "candidate_rva",
            "semantic_road_checked",
            "replications_logged",
            "can_submit_request",
            "suggested_replications",
        ],
    );
}

// Approval files also hold owner notes, private evidence, and replication history.
// Project only public fields, including on the nested snapshots in queued requests.
fn public_result(name: &str, data: &mut Value) {
    match name {
        "request_approval" => {
            keep(data, &["outcome", "deduplicated", "request", "judgement"]);
            if let Some(request) = data.get_mut("request") {
                request_item(request);
            }
            judgement(&mut data["judgement"]);
            if data["outcome"] == "bounced" {
                let judge = &data["judgement"];
                data["next_action"] = json!(if judge["tier"] == "needs_more_research" {
                    "Review goal_brief, address missing evidence, then run verify_candidates and judge_goal."
                } else if judge["suggested_replications"]
                    .as_array()
                    .is_some_and(|a| !a.is_empty())
                {
                    "Try a suggested run_replication call, then run judge_goal again before requesting review."
                } else {
                    "No further offline checks are suggested. Ask the owner to review the evidence."
                });
            }
        }
        "check_approvals" => {
            keep(
                data,
                &[
                    "counts",
                    "pending_clear",
                    "pending_needs_decision",
                    "stale_requests",
                    "decided",
                ],
            );
            for key in ["pending_clear", "pending_needs_decision", "stale_requests"] {
                each(data, key, request_item);
            }
            each(data, "decided", |resolved| {
                keep(resolved, &["request", "decision"]);
                request_item(&mut resolved["request"]);
                keep(
                    &mut resolved["decision"],
                    &["request_id", "goal_id", "decision"],
                );
            });
        }
        "judge_goal" => each(data, "judgements", judgement),
        "run_replication" => {
            keep(
                &mut data["report"],
                &[
                    "strategy",
                    "goal_id",
                    "recorded",
                    "outcome",
                    "attempt_id",
                    "attested_by",
                ],
            );
            judgement(&mut data["judgement"]);
        }
        // The redacted workspace projects list, brief and proposal responses for both CLI and MCP.
        "verify_candidates" => each(data, "results", |row| {
            keep(row, &["goal_id", "ok", "resolved_value", "auto_held"])
        }),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{preparation_error, Active, GameServer, Prepared};
    use serde_json::json;
    use sledgehammer_autopilot::{game::prepare, rundir::Flag};
    use sledgehammer_scan::testing::{PeBuilder, SCN_CODE};

    #[test]
    fn nested_module_aliases_do_not_match_incidental_text() {
        let payload = json!({"owner":"moduleId", "summary":"module-sha256", "module_owner":"m01", "moduleId":"main", "Module_SHA256":"build"});
        assert!(!super::has_companion_reference(&payload, "build"));
        for key in ["moduleId", "MODULE-ID", "Module_SHA_256", "moduleSha256"] {
            assert!(super::has_companion_reference(
                &json!({"candidate":{"evidence":[{(key):"m01"}]}}),
                "build"
            ));
        }
    }

    #[test]
    fn pending_result_observes_new_owner_flags_before_delivery() {
        pending_result(false);
    }

    #[test]
    fn pending_result_rejects_a_new_companion_before_delivery() {
        pending_result(true);
    }

    fn pending_result(change: bool) {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("install");
        std::fs::create_dir(&root).unwrap();
        let image = PeBuilder::new()
            .section(".text", SCN_CODE, vec![0x90, 0xc3])
            .build_file();
        std::fs::write(root.join("Alpha.exe"), image).unwrap();
        let workspace = temp.path().join("workspace");
        let mut server = GameServer::launch(&["--game-dir".into(), root.to_str().unwrap().into()])
            .unwrap()
            .unwrap();
        let prepared = prepare(&root, None, Some(&workspace)).unwrap();
        let active = Active::open(prepared.ready.unwrap(), false).unwrap();
        let run = active.ready.run_dir.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        server.pending = Some((rx, sledgehammer_autopilot::game::Feedback::default()));
        assert_eq!(prepared.summary["status"], "ready");
        tx.send(Ok(Prepared {
            summary: prepared.summary,
            active: Ok(Some(active)),
        }))
        .unwrap();
        if change {
            std::fs::write(root.join("new.dll"), b"synthetic").unwrap();
            let delivered = server.start(&json!({}));
            assert_eq!(delivered["structuredContent"]["status"], "stale");
            assert!(delivered["structuredContent"].get("inventory").is_none());
            return;
        }
        run.set_flag(Flag::Pause, "fixture").unwrap();
        let delivered = server.start(&json!({}));
        assert_eq!(delivered["structuredContent"]["status"], "paused");
        assert_eq!(delivered["structuredContent"]["next_goals"], json!([]));
        assert_eq!(delivered["structuredContent"]["actionable_count"], 0);
    }

    #[test]
    fn recovery_advice_does_not_echo_paths() {
        for (cause, expected) in [
            (
                "selected executable exceeds the offline index limit of 123 bytes",
                "size limit. Ask the owner to reconnect and select a smaller compatible executable",
            ),
            ("has a .writer.lock", "index is locked"),
            ("unverified index checkpoint", "separate empty workspace"),
            ("linked workspace ancestor", "plain directories"),
        ] {
            let message = preparation_error(&format!("{cause} C:/PRIVATE_SENTINEL"));
            assert!(message.contains(expected));
            assert!(!message.contains("PRIVATE_SENTINEL"));
        }
    }
}
