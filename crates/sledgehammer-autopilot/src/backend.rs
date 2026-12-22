//! Model backends: one interface for the lead session and for helper calls.
//!
//! * [`NoneBackend`] runs no model. The lead session is not run, and every helper call
//!   answers `no_answer`. A run with it spends nothing.
//! * [`ClaudeCodeBackend`] runs `claude -p` ([`crate::runner`]). The lead session talks
//!   to the Sledgehammer MCP server named in `<run>/mcp.json` ([`McpSpec`]); a helper
//!   call gets no tools at all. A helper call with pictures streams them in as image
//!   blocks of one user message ([`crate::runner::helper_image_args`]).
//! * [`ClaudeCodeHelpers`] runs helper calls only, with no lead session and no MCP
//!   server: the MCP server's `read_screen` and the owner's `read-screen` check
//!   ([`helpers_for_mission`]).
//! * `api` and `local` are not built yet; [`for_mission`] says so.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::helper::{self, HelperAnswer, HelperCall, RawHelper, MAX_ANSWER_BYTES};
use crate::mission::{Backend, Effort, Mission};
use crate::rundir::write_atomic;
use crate::runner::{
    classify, feed_collect, feed_stream, helper_args, helper_image_args, image_user_line,
    lead_args, resolve_claude, run_process, Collected, SessionOutcome, SessionReport, StreamState,
    MCP_SERVER_NAME,
};

/// The MCP config the lead session loads, in the run folder.
pub const MCP_FILE: &str = "mcp.json";
/// The MCP config helper calls load: it names no server.
pub const EMPTY_MCP_FILE: &str = "mcp-empty.json";
/// Longest wall-clock time of one helper call.
pub const HELPER_TIMEOUT: Duration = Duration::from_secs(300);

/// What the Sledgehammer MCP server is started with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSpec {
    /// The `sledgehammer-mcp` program.
    pub server: PathBuf,
    /// The folder of the autopilot and MCP programs (`--tools-dir`).
    pub tools_dir: PathBuf,
    /// The goals project.
    pub project: PathBuf,
    /// The run folder (`--autopilot`).
    pub run_dir: PathBuf,
    /// The game's EXE.
    pub exe: PathBuf,
    /// The game's install root.
    pub install: PathBuf,
    /// The engine packs the run keeps in its folder.
    pub packs: Vec<PathBuf>,
    /// Whether the server redacts its output (`--redact`).
    pub redact: bool,
    /// Live play, when the fence's live verdict allows it and consent is not `never`:
    /// `--live --free-play`, the run directions and the pack they name
    /// ([`crate::live_session::mcp_live`]).
    pub live: Option<crate::live_session::McpLive>,
}

impl McpSpec {
    /// The server's argument list.
    #[must_use]
    pub fn args(&self) -> Vec<String> {
        let path = |p: &Path| p.display().to_string();
        let mut args = vec![
            "--goals-project".to_owned(),
            path(&self.project),
            "--exe".to_owned(),
            path(&self.exe),
            "--install".to_owned(),
            path(&self.install),
            "--tools-dir".to_owned(),
            path(&self.tools_dir),
        ];
        for pack in &self.packs {
            args.push("--pack".into());
            args.push(path(pack));
        }
        if self.redact {
            args.push("--redact".into());
        }
        if let Some(live) = &self.live {
            args.push("--live".into());
            args.push("--free-play".into());
            for pack in live.packs.iter().filter(|p| !self.packs.contains(p)) {
                args.push("--pack".into());
                args.push(path(pack));
            }
            if let Some(directions) = &live.directions {
                args.push("--directions".into());
                args.push(path(directions));
            }
        }
        args.push("--autopilot".into());
        args.push(path(&self.run_dir));
        args
    }

    /// The config file's content: one server, [`MCP_SERVER_NAME`].
    #[must_use]
    pub fn config(&self) -> Value {
        json!({
            "mcpServers": {
                MCP_SERVER_NAME: {
                    "command": self.server.display().to_string(),
                    "args": self.args(),
                }
            }
        })
    }

    /// Writes `<run>/mcp.json`.
    ///
    /// # Errors
    /// The file cannot be written.
    pub fn write(&self) -> Result<PathBuf, String> {
        let path = self.run_dir.join(MCP_FILE);
        let mut text = serde_json::to_string_pretty(&self.config()).map_err(|e| e.to_string())?;
        text.push('\n');
        write_atomic(&path, text.as_bytes())?;
        Ok(path)
    }
}

/// One lead session to run.
#[derive(Debug, Clone)]
pub struct LeadRequest {
    /// The prompt, sent on stdin.
    pub prompt: String,
    /// The lead model.
    pub model: String,
    /// `--effort`, when the mission sets one.
    pub effort: Option<Effort>,
    /// `--max-budget-usd`: the cap minus what is spent, when the owner set a cap.
    pub budget_usd: Option<f64>,
    /// The wall-clock limit.
    pub timeout: Duration,
}

/// One helper call to run.
#[derive(Debug, Clone)]
pub struct HelperRequest {
    /// The call (its input is already redacted when the mission asks for that).
    pub call: HelperCall,
    /// The input sent, as the model sees it.
    pub input: Value,
    /// The wall-clock limit.
    pub timeout: Duration,
}

/// A model backend.
pub trait ModelBackend {
    /// The backend's name in the mission.
    fn name(&self) -> &'static str;

    /// Runs one lead session to its end. Never fails: a session that cannot start is a
    /// [`SessionOutcome::Crash`].
    fn lead_session(&self, req: &LeadRequest) -> SessionReport;

    /// Runs one helper call. Never fails: every problem is a `no_answer` or `refused`.
    fn helper_call(&self, req: &HelperRequest) -> HelperAnswer;
}

/// The backend that runs no model.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoneBackend;

impl ModelBackend for NoneBackend {
    fn name(&self) -> &'static str {
        "none"
    }

    fn lead_session(&self, _req: &LeadRequest) -> SessionReport {
        SessionReport::bare(SessionOutcome::NoModel, 0)
    }

    fn helper_call(&self, req: &HelperRequest) -> HelperAnswer {
        HelperAnswer::no_answer(&req.call, "the none backend runs no model")
    }
}

/// The `claude-code` backend.
#[derive(Debug, Clone)]
pub struct ClaudeCodeBackend {
    claude: PathBuf,
    run_dir: PathBuf,
    mcp: McpSpec,
}

impl ClaudeCodeBackend {
    /// A backend that runs `claude` with `mcp` for the lead session. Writes
    /// `<run>/mcp.json` and the empty config for helpers.
    ///
    /// # Errors
    /// The config files cannot be written.
    pub fn new(claude: PathBuf, mcp: McpSpec) -> Result<Self, String> {
        mcp.write()?;
        write_atomic(
            &mcp.run_dir.join(EMPTY_MCP_FILE),
            b"{\n  \"mcpServers\": {}\n}\n",
        )?;
        Ok(Self {
            claude,
            run_dir: mcp.run_dir.clone(),
            mcp,
        })
    }

    /// The `claude` program this backend runs.
    #[must_use]
    pub fn claude(&self) -> &Path {
        &self.claude
    }

    /// The MCP server this backend names.
    #[must_use]
    pub const fn mcp(&self) -> &McpSpec {
        &self.mcp
    }
}

impl ModelBackend for ClaudeCodeBackend {
    fn name(&self) -> &'static str {
        "claude-code"
    }

    fn lead_session(&self, req: &LeadRequest) -> SessionReport {
        let t0 = Instant::now();
        let ms = |t: Instant| u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX);
        let args = lead_args(
            &req.model,
            req.effort,
            &self.run_dir.join(MCP_FILE),
            req.budget_usd,
        );
        let out = run_process(
            &self.claude,
            &args,
            &self.run_dir,
            req.prompt.as_bytes(),
            req.timeout,
            StreamState::default(),
            feed_stream,
        );
        match out {
            Ok(mut out) => {
                out.sink.finish();
                classify(
                    &out.sink,
                    out.exit_ok,
                    out.timed_out,
                    &out.stderr,
                    req.timeout.as_secs(),
                    ms(t0),
                )
            }
            Err(e) => SessionReport::bare(SessionOutcome::Crash(e), ms(t0)),
        }
    }

    fn helper_call(&self, req: &HelperRequest) -> HelperAnswer {
        claude_helper_call(&self.claude, &self.run_dir, req)
    }
}

/// The empty MCP config of helper calls ([`EMPTY_MCP_FILE`]).
const EMPTY_MCP: &[u8] = b"{\n  \"mcpServers\": {}\n}\n";

/// The `claude-code` backend for helper calls alone: no lead session, no MCP server. The
/// MCP server's `read_screen` and the owner's `read-screen` check use it.
#[derive(Debug, Clone)]
pub struct ClaudeCodeHelpers {
    claude: PathBuf,
    dir: PathBuf,
}

impl ClaudeCodeHelpers {
    /// Helpers that run `claude` in `dir`, where the empty MCP config is written.
    ///
    /// # Errors
    /// The config file cannot be written.
    pub fn new(claude: PathBuf, dir: &Path) -> Result<Self, String> {
        write_atomic(&dir.join(EMPTY_MCP_FILE), EMPTY_MCP)?;
        Ok(Self {
            claude,
            dir: dir.to_path_buf(),
        })
    }
}

impl ModelBackend for ClaudeCodeHelpers {
    fn name(&self) -> &'static str {
        "claude-code"
    }

    fn lead_session(&self, _req: &LeadRequest) -> SessionReport {
        SessionReport::bare(
            SessionOutcome::Crash("this backend runs helper calls only".into()),
            0,
        )
    }

    fn helper_call(&self, req: &HelperRequest) -> HelperAnswer {
        claude_helper_call(&self.claude, &self.dir, req)
    }
}

/// Model-agnostic loopback HTTP vision helper backend (`[model] screens_endpoint`).
#[derive(Debug, Clone)]
pub struct LoopbackVisionHelpers {
    endpoint: crate::vision_http::LoopbackEndpoint,
}

impl LoopbackVisionHelpers {
    /// Creates a loopback vision helper backend targeting `endpoint`.
    ///
    /// # Errors
    /// `endpoint` is not a valid loopback `http://` URL.
    pub fn new(endpoint: &str) -> Result<Self, String> {
        Ok(Self {
            endpoint: crate::vision_http::parse_loopback_http_url(endpoint)?,
        })
    }
}

impl ModelBackend for LoopbackVisionHelpers {
    fn name(&self) -> &'static str {
        "local-vision"
    }

    fn lead_session(&self, _req: &LeadRequest) -> SessionReport {
        SessionReport::bare(
            SessionOutcome::Crash("this backend runs vision helper calls only".into()),
            0,
        )
    }

    fn helper_call(&self, req: &HelperRequest) -> HelperAnswer {
        crate::vision_http::call_loopback_vision(&self.endpoint, req)
    }
}

/// The backend for helper calls outside a lead session, working in `dir` (a run folder,
/// or a folder of the owner's check).
///
/// When `[model] screens_endpoint` is configured, returns [`LoopbackVisionHelpers`] so
/// `read_screen` can run against any OpenAI-compatible local vision model (Ollama, LM
/// Studio, llama.cpp, or a local vision relay) regardless of `[model] backend`.
///
/// # Errors
/// The `api` and `local` backends (not built yet), an invalid loopback endpoint, or
/// `claude` cannot be found, or the empty MCP config cannot be written.
pub fn helpers_for_mission(
    mission: &Mission,
    dir: &Path,
) -> Result<Box<dyn ModelBackend + Send + Sync>, String> {
    if let Some(ep) = mission.model.screens_endpoint.as_deref() {
        return Ok(Box::new(LoopbackVisionHelpers::new(ep)?));
    }
    match mission.model.backend {
        Backend::None => Ok(Box::new(NoneBackend)),
        Backend::ClaudeCode => {
            let claude = resolve_claude(mission.model.claude.as_deref())?;
            Ok(Box::new(ClaudeCodeHelpers::new(claude, dir)?))
        }
        other => Err(format!(
            "the {} backend is not built yet; use none or claude-code",
            other.as_str()
        )),
    }
}

/// One helper call through `claude`, run in `dir` (which holds [`EMPTY_MCP_FILE`]).
fn claude_helper_call(claude: &Path, dir: &Path, req: &HelperRequest) -> HelperAnswer {
    let call = &req.call;
    let Some(schema_json) = helper::schema(&call.answer_schema) else {
        return HelperAnswer::no_answer(call, "unknown answer schema");
    };
    // Compact, so the argument is one line.
    let compact = serde_json::from_str::<Value>(schema_json)
        .map(|v| v.to_string())
        .unwrap_or_else(|_| schema_json.to_owned());
    let empty_mcp = dir.join(EMPTY_MCP_FILE);
    let prompt = helper::prompt_for(call, &req.input);
    let killed = || {
        HelperAnswer::no_answer(
            call,
            format!(
                "the helper call ran past {} s and was killed",
                req.timeout.as_secs()
            ),
        )
    };
    if !call.images.is_empty() {
        let args = helper_image_args(&call.model, &compact, &empty_mcp);
        let line = image_user_line(&prompt, &call.images);
        let out = run_process(
            claude,
            &args,
            dir,
            line.as_bytes(),
            req.timeout,
            StreamState::default(),
            feed_stream,
        );
        let mut out = match out {
            Ok(o) => o,
            Err(e) => return HelperAnswer::no_answer(call, e),
        };
        if out.timed_out {
            return killed();
        }
        out.sink.finish();
        let (raw, cost) = read_helper_stream(&out.sink, out.exit_ok, &out.stderr);
        return helper::finish(call, raw, cost);
    }
    let args = helper_args(&call.model, &compact, &empty_mcp);
    let out = run_process(
        claude,
        &args,
        dir,
        prompt.as_bytes(),
        req.timeout,
        Collected::default(),
        feed_collect,
    );
    let out = match out {
        Ok(o) => o,
        Err(e) => return HelperAnswer::no_answer(call, e),
    };
    if out.timed_out {
        return killed();
    }
    let (raw, cost) = read_helper_output(&out.sink, out.exit_ok, &out.stderr);
    helper::finish(call, raw, cost)
}

/// Reads the `stream-json` output of a helper call with pictures: the answer is in the
/// `result` line, as with [`read_helper_output`]; a refusal may also show only in an
/// assistant message's stop reason.
fn read_helper_stream(
    state: &StreamState,
    exit_ok: Option<bool>,
    stderr: &str,
) -> (RawHelper, Option<f64>) {
    let Some(result) = &state.result else {
        if state.refusal {
            return (RawHelper::Refused("the model refused".into()), None);
        }
        let why = if exit_ok == Some(true) {
            "the helper's stream ended without a result".to_owned()
        } else {
            format!(
                "the helper failed: {}",
                stderr.lines().next().unwrap_or("no output")
            )
        };
        return (RawHelper::Nothing(why), None);
    };
    let (raw, cost) = read_result(result);
    if state.refusal {
        return (RawHelper::Refused("the model refused".into()), cost);
    }
    (raw, cost)
}

/// Reads the single JSON object `claude -p --output-format json` prints. The answer is
/// `structured_output`, or the `result` text when that is JSON.
fn read_helper_output(
    sink: &Collected,
    exit_ok: Option<bool>,
    stderr: &str,
) -> (RawHelper, Option<f64>) {
    if sink.truncated {
        return (
            RawHelper::Nothing("the helper's output was too long".into()),
            None,
        );
    }
    let text = String::from_utf8_lossy(&sink.bytes);
    let Ok(v) = serde_json::from_str::<Value>(text.trim()) else {
        let why = if exit_ok == Some(true) {
            "the helper's output was not JSON".to_owned()
        } else {
            format!(
                "the helper failed: {}",
                stderr.lines().next().unwrap_or("no output")
            )
        };
        return (RawHelper::Nothing(why), None);
    };
    // `--output-format json` prints one object; some versions print an array of events.
    let result = match &v {
        Value::Array(items) => items
            .iter()
            .rev()
            .find(|i| i.get("type").and_then(Value::as_str) == Some("result"))
            .cloned()
            .unwrap_or(Value::Null),
        other => other.clone(),
    };
    read_result(&result)
}

/// The answer and the cost of one `result` object.
fn read_result(result: &Value) -> (RawHelper, Option<f64>) {
    let cost = result
        .get("total_cost_usd")
        .and_then(Value::as_f64)
        .filter(|c| c.is_finite() && *c >= 0.0);
    if result.get("stop_reason").and_then(Value::as_str) == Some("refusal") {
        return (RawHelper::Refused("the model refused".into()), cost);
    }
    if result.get("is_error").and_then(Value::as_bool) == Some(true)
        || result
            .get("subtype")
            .and_then(Value::as_str)
            .is_some_and(|s| s != "success")
    {
        return (
            RawHelper::Nothing("the helper call ended in an error".into()),
            cost,
        );
    }
    if let Some(s) = result.get("structured_output").filter(|s| !s.is_null()) {
        return (RawHelper::Json(s.clone()), cost);
    }
    match result.get("result").and_then(Value::as_str) {
        Some(t) if t.len() <= MAX_ANSWER_BYTES => match serde_json::from_str::<Value>(t.trim()) {
            Ok(j) => (RawHelper::Json(j), cost),
            Err(_) => (RawHelper::Nothing("the answer is not JSON".into()), cost),
        },
        _ => (
            RawHelper::Nothing("the helper returned no answer".into()),
            cost,
        ),
    }
}

/// The backend a run uses.
///
/// # Errors
/// The `api` and `local` backends (not built yet), or `claude` cannot be found, or its
/// config files cannot be written.
pub fn for_mission(
    mission: &Mission,
    tools_dir: &Path,
    run_dir: &Path,
    packs: Vec<PathBuf>,
    live: Option<crate::live_session::McpLive>,
) -> Result<Box<dyn ModelBackend>, String> {
    match mission.model.backend {
        Backend::None => Ok(Box::new(NoneBackend)),
        Backend::ClaudeCode => {
            let claude = resolve_claude(mission.model.claude.as_deref())?;
            let mcp = McpSpec {
                server: tools_dir.join(crate::recon::mcp_server_file()),
                tools_dir: tools_dir.to_path_buf(),
                project: mission.game.project.clone(),
                run_dir: run_dir.to_path_buf(),
                exe: mission.game.exe.clone(),
                install: mission.install_root(),
                packs,
                redact: mission.settings.redact,
                live,
            };
            Ok(Box::new(ClaudeCodeBackend::new(claude, mcp)?))
        }
        other => Err(format!(
            "the {} backend is not built yet; use none or claude-code",
            other.as_str()
        )),
    }
}
