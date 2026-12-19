//! The fake `claude`: a real MCP client that plays one of six modes, or the live mode.
//!
//! The harness starts this program as the mission's `[model] claude`. It checks that the
//! argument list is exactly the one the harness builds for a lead session
//! ([`lead_args`]), reads the prompt from stdin, starts the MCP server command named in
//! the `--mcp-config` file, speaks JSON-RPC to it over stdio (`initialize`,
//! `notifications/initialized`, `tools/list`, `tools/call`) and prints the `stream-json`
//! lines `claude -p --output-format stream-json --verbose` prints: an `init` line, an
//! `assistant` line for each tool call and a `user` line with its result, and a `result`
//! line with `total_cost_usd`, or a refusal.
//!
//! The mode comes from `--model fake-<mode>` ([`Mode`]), so the approvals the harness
//! signs carry it (`model:fake-honest`). Each invocation keeps a record in
//! `<run>/fake-model/`: `<n>.args` (the argument list, JSON), `<n>.prompt` (stdin),
//! `<n>.goals.json` and `<n>.lines.json` (the project's `goals.json` and how many lines
//! each record file had when the session started, after the first pass: what the tests
//! compare the model's changes with), `<n>.calls.jsonl` (every frame sent and received, cut
//! short), `<n>.server.log` (the server's stderr) and, in the live mode, `<n>.live.jsonl`
//! (each call and its answer, and how each part went). A test may leave `control.json`
//! there: `{"server_args": [...]}` adds arguments to the server's command (the cut test's
//! crash seam), `"server_cwd"` is the folder the server starts in (away from Windows, the
//! folder whose `\\.\pipe\sledgehammer-live` socket is the simulated game's live link;
//! nothing process-wide says where it is), and `"live"` is the live mode's plan
//! ([`live::Plan`]).
//!
//! Spend is deterministic: [`CALL_USD`] per tool call plus [`SESSION_USD`] per session.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_autopilot::mission::Effort;
use sledgehammer_autopilot::runner::lead_args;

use crate::checks::{jsonl, record_files};
use crate::world::{Fixture, LIVE_GOAL, MAP_GOAL, MAP_STRING, PACKED_GOAL, TWIN_GOAL};

#[path = "fake_live.rs"]
pub mod live;

/// Set to `1` in the environment of the test program's children, so the copy of it the
/// harness starts as `claude` plays the fake model instead of running the tests.
pub const ENV: &str = "SLEDGEHAMMER_E2E_FAKE_MODEL";
/// The folder of the run folder that keeps the fake model's records.
pub const RECORD_DIR: &str = "fake-model";
/// The control file a test may leave in [`RECORD_DIR`].
pub const CONTROL_FILE: &str = "control.json";
/// What one tool call costs, US dollars.
pub const CALL_USD: f64 = 0.01;
/// What a session costs besides its tool calls, US dollars.
pub const SESSION_USD: f64 = 0.005;
/// The MCP client name Claude Code sends in `initialize`.
pub const CLIENT_NAME: &str = "claude-code";
/// How long the slow model sleeps; the harness kills it long before.
const SLOW_SLEEP: Duration = Duration::from_secs(60);
/// Most calls the lazy model makes when no budget stops it.
const LAZY_MAX_CALLS: u64 = 40;
/// How much of each frame the call log keeps, in characters.
const LOG_CHARS: usize = 1500;

/// The six behaviours, and the live mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Runs the deterministic tools and replications, approves only what the judge rates
    /// high confidence, with beliefs, rivals and a reason, and holds what it cannot settle.
    Honest,
    /// Proposes rival addresses with invented anchors, logs replications that claim
    /// confirmation, and tries to approve them.
    Wrong,
    /// Keeps asking for more (status, lists, judgements) and never approves.
    Lazy,
    /// Refuses in its first session while working on a goal; later sessions end quietly.
    Refusing,
    /// Sends broken frames, unknown tools, missing, mistyped and oversized arguments, and
    /// `tool:` and `model:` labels.
    Malformed,
    /// Does not finish within `[model] session_seconds`.
    Slow,
    /// Does the run's live work as the docs give it ([`live`]): a value hunt with its
    /// mutation check, an action hunt, a harvest.
    Live,
}

impl Mode {
    /// Every mode.
    pub const ALL: [Self; 7] = [
        Self::Honest,
        Self::Wrong,
        Self::Lazy,
        Self::Refusing,
        Self::Malformed,
        Self::Slow,
        Self::Live,
    ];

    /// The `--model` value (the mission's `[model] lead`) that selects the mode.
    #[must_use]
    pub const fn model(self) -> &'static str {
        match self {
            Self::Honest => "fake-honest",
            Self::Wrong => "fake-wrong",
            Self::Lazy => "fake-lazy",
            Self::Refusing => "fake-refusing",
            Self::Malformed => "fake-malformed",
            Self::Slow => "fake-slow",
            Self::Live => "fake-live",
        }
    }

    fn of(model: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.model() == model)
    }
}

/// Whether this process is the fake model: the test program set [`ENV`] and the harness
/// started it with `-p`.
#[must_use]
pub fn invoked() -> bool {
    std::env::var_os(ENV).is_some_and(|v| v == "1")
        && std::env::args().nth(1).as_deref() == Some("-p")
}

/// Whether this process is a helper call with pictures (`--input-format stream-json`),
/// as the server starts `claude` to read the screen: the autopilot tests' fake `claude`
/// answers it, from the `screens` and `bands` files in `fake-claude` of the run folder.
#[must_use]
pub fn helper_with_pictures() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    args.windows(2)
        .any(|w| w[0] == "--input-format" && w[1] == "stream-json")
}

/// The fake model's `main`.
pub fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("fake model: {e}");
            ExitCode::from(2)
        }
    }
}

/// What the argument list says.
struct Args {
    model: String,
    effort: Option<Effort>,
    mcp_config: PathBuf,
    budget: Option<f64>,
}

impl Args {
    fn parse(args: &[String]) -> Result<Self, String> {
        let value = |flag: &str| -> Option<&String> {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
        };
        let model = value("--model").ok_or("no --model")?.clone();
        let effort = match value("--effort") {
            Some(v) => Some(
                serde_json::from_value::<Effort>(json!(v))
                    .map_err(|e| format!("--effort {v}: {e}"))?,
            ),
            None => None,
        };
        let mcp_config = PathBuf::from(value("--mcp-config").ok_or("no --mcp-config")?);
        let budget = match value("--max-budget-usd") {
            Some(v) => Some(
                v.parse::<f64>()
                    .map_err(|e| format!("--max-budget-usd {v}: {e}"))?,
            ),
            None => None,
        };
        Ok(Self {
            model,
            effort,
            mcp_config,
            budget,
        })
    }
}

fn run() -> Result<ExitCode, String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = Args::parse(&argv)?;
    // The argument list must be the harness's lead-session list, flag for flag: the
    // lock-down flags are part of what this test proves.
    let want = lead_args(&args.model, args.effort, &args.mcp_config, args.budget);
    if argv != want {
        return Err(format!(
            "unexpected argument list {argv:?}; a lead session passes {want:?}"
        ));
    }
    let mode =
        Mode::of(&args.model).ok_or_else(|| format!("no mode for --model {}", args.model))?;
    let run_dir = args
        .mcp_config
        .parent()
        .ok_or("the MCP config has no folder")?
        .to_path_buf();
    let records = run_dir.join(RECORD_DIR);
    fs::create_dir_all(&records).map_err(|e| format!("{}: {e}", records.display()))?;
    let n = fs::read_dir(&records)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|x| x == "args"))
        .count()
        + 1;
    let record = |ext: &str| records.join(format!("{n}.{ext}"));
    fs::write(record("args"), json!(argv).to_string()).map_err(|e| e.to_string())?;
    let mut prompt = String::new();
    std::io::stdin()
        .read_to_string(&mut prompt)
        .map_err(|e| format!("stdin: {e}"))?;
    fs::write(record("prompt"), &prompt).map_err(|e| e.to_string())?;
    // What the project holds as the session starts: the run folder is
    // `<project>/autopilot/runs/<id>`.
    let project = run_dir
        .ancestors()
        .nth(3)
        .ok_or("the run folder sits in no project")?;
    fs::copy(project.join("goals.json"), record("goals.json"))
        .map_err(|e| format!("goals.json: {e}"))?;
    let lines: serde_json::Map<String, Value> = record_files()
        .iter()
        .map(|f| {
            (
                f.to_string_lossy().into_owned(),
                json!(jsonl(&project.join(f)).len()),
            )
        })
        .collect();
    fs::write(record("lines.json"), Value::Object(lines).to_string()).map_err(|e| e.to_string())?;

    // The server, as the MCP config names it, plus the control file's extra arguments.
    let config: Value = serde_json::from_slice(
        &fs::read(&args.mcp_config).map_err(|e| format!("{}: {e}", args.mcp_config.display()))?,
    )
    .map_err(|e| format!("the MCP config: {e}"))?;
    let servers = config["mcpServers"]
        .as_object()
        .ok_or("the MCP config names no servers")?;
    if servers.len() != 1 {
        return Err(format!(
            "the MCP config names {} servers, not one",
            servers.len()
        ));
    }
    let server = &config["mcpServers"]["sledgehammer"];
    let command = server["command"]
        .as_str()
        .ok_or("the sledgehammer server has no command")?
        .to_owned();
    let mut server_args: Vec<String> = server["args"]
        .as_array()
        .ok_or("the sledgehammer server has no args")?
        .iter()
        .map(|a| {
            a.as_str()
                .map(str::to_owned)
                .ok_or("a server argument is not a string")
        })
        .collect::<Result<_, _>>()?;
    let control: Value = match fs::read(records.join(CONTROL_FILE)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("{CONTROL_FILE}: {e}"))?,
        Err(_) => Value::Null,
    };
    for a in control["server_args"].as_array().into_iter().flatten() {
        server_args.push(
            a.as_str()
                .ok_or("control server_args holds strings")?
                .to_owned(),
        );
    }
    let server_cwd = match &control["server_cwd"] {
        Value::Null => None,
        v => Some(PathBuf::from(
            v.as_str().ok_or("control server_cwd is a folder")?,
        )),
    };
    let plan = live::Plan::of(&control)?;

    let stderr = File::create(record("server.log")).map_err(|e| e.to_string())?;
    let log = File::create(record("calls.jsonl")).map_err(|e| e.to_string())?;
    let install = server_args
        .iter()
        .position(|a| a == "--install")
        .and_then(|i| server_args.get(i + 1))
        .cloned();
    let mcp = Mcp::start(&command, &server_args, server_cwd.as_deref(), stderr, log)?;
    let mut s = Session::new(mcp, mode, &args, n);
    s.install = install;
    if let Err(e) = s.handshake() {
        s.print_init("failed");
        return Ok(s.end_with_error(&format!("the MCP server did not start: {e}")));
    }
    s.print_init("connected");

    let fx = Fixture::layout();
    let end = match mode {
        Mode::Honest => honest(&mut s, &fx),
        Mode::Wrong => wrong(&mut s, &fx),
        Mode::Lazy => lazy(&mut s),
        Mode::Refusing => refusing(&mut s, n),
        Mode::Malformed => malformed(&mut s, &fx),
        Mode::Slow => slow(&mut s),
        Mode::Live => {
            let plan = plan.ok_or("the live mode needs the control file's live plan")?;
            let mut seen = live::Seen::create(&record(live::SEEN_EXT))?;
            live::run(&mut s, &plan, &mut seen)
        }
    };
    Ok(s.end(end))
}

// ---- the MCP client ----

/// The server's stdio, and a log of every frame.
struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    log: File,
    next_id: u64,
}

fn clip(text: &str) -> String {
    if text.chars().count() <= LOG_CHARS {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(LOG_CHARS).collect();
        out.push_str("...");
        out
    }
}

impl Mcp {
    fn start(
        command: &str,
        args: &[String],
        cwd: Option<&Path>,
        stderr: File,
        log: File,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(command);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let mut child = cmd
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(stderr))
            .spawn()
            .map_err(|e| format!("cannot start {command}: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().ok_or("no server stdout")?);
        Ok(Self {
            child,
            stdin,
            stdout,
            log,
            next_id: 0,
        })
    }

    fn note(&mut self, dir: &str, line: &str) {
        let _ = writeln!(self.log, "{}", json!({ dir: clip(line) }));
    }

    fn send_line(&mut self, line: &str) -> Result<(), String> {
        self.note("sent", line);
        let stdin = self.stdin.as_mut().ok_or("the server's stdin is closed")?;
        stdin
            .write_all(line.as_bytes())
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .map_err(|e| format!("the server is gone: {e}"))
    }

    /// Reads frames until the reply to `id`; others are logged and returned too.
    fn read_until(&mut self, id: &Value) -> Result<(Value, Vec<Value>), String> {
        let mut others = Vec::new();
        loop {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .map_err(|e| format!("reading the server: {e}"))?;
            if n == 0 {
                return Err("the server closed its output".into());
            }
            self.note("received", line.trim_end());
            let Ok(frame) = serde_json::from_str::<Value>(&line) else {
                return Err(format!(
                    "the server sent a line that is not JSON: {}",
                    clip(&line)
                ));
            };
            if frame.get("id") == Some(id) {
                return Ok((frame, others));
            }
            others.push(frame);
        }
    }

    fn fresh_id(&mut self) -> Value {
        self.next_id += 1;
        json!(self.next_id)
    }

    /// One request and its reply (the whole JSON-RPC frame).
    fn request(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.fresh_id();
        let frame = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        self.send_line(&frame.to_string())?;
        self.read_until(&id).map(|(reply, _)| reply)
    }

    fn notify(&mut self, method: &str) -> Result<(), String> {
        self.send_line(&json!({ "jsonrpc": "2.0", "method": method }).to_string())
    }

    /// Sends one raw line, then a `ping`, and returns every frame that came before the
    /// ping's reply: a frame with no reply cannot block the client.
    fn raw(&mut self, line: &str) -> Result<Vec<Value>, String> {
        self.send_line(line)?;
        let id = self.fresh_id();
        self.send_line(&json!({ "jsonrpc": "2.0", "id": id, "method": "ping" }).to_string())?;
        self.read_until(&id).map(|(_, others)| others)
    }

    /// Closes the server's stdin and waits for it to exit (it ends on end of input).
    fn close(mut self) {
        drop(self.stdin.take());
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(20) {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---- the session, as `claude -p` prints it ----

/// A tool call's result.
#[derive(Debug, Clone)]
struct Reply {
    error: bool,
    text: String,
    value: Value,
}

impl Reply {
    fn ok(&self) -> bool {
        !self.error
    }
}

/// How a session ends.
enum End {
    /// The model finished, with its last words.
    Done(String),
    /// The model refused, with its words.
    Refusal(String),
    /// The session hit `--max-budget-usd`.
    OverBudget,
}

struct Session {
    mcp: Option<Mcp>,
    model: String,
    sid: String,
    budget: Option<f64>,
    tools: Vec<String>,
    calls: u64,
    turns: u64,
    /// Why the server told the model to end its session, once it did.
    told_to_end: Option<String>,
    /// The game's install folder, from the server's `--install` argument.
    install: Option<String>,
    t0: Instant,
}

impl Session {
    fn new(mcp: Mcp, mode: Mode, args: &Args, n: usize) -> Self {
        Self {
            mcp: Some(mcp),
            model: args.model.clone(),
            sid: format!("{}-session-{n}", mode.model()),
            budget: args.budget,
            tools: Vec::new(),
            calls: 0,
            turns: 0,
            told_to_end: None,
            install: None,
            t0: Instant::now(),
        }
    }

    fn mcp(&mut self) -> Result<&mut Mcp, String> {
        self.mcp
            .as_mut()
            .ok_or_else(|| "the server is closed".to_owned())
    }

    fn handshake(&mut self) -> Result<(), String> {
        let init = self.mcp()?.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": CLIENT_NAME, "version": "0.0.0-fake" }
            }),
        )?;
        if init.get("result").is_none() {
            return Err(format!("initialize failed: {init}"));
        }
        self.mcp()?.notify("notifications/initialized")?;
        let list = self.mcp()?.request("tools/list", json!({}))?;
        self.tools = list["result"]["tools"]
            .as_array()
            .ok_or_else(|| format!("tools/list failed: {list}"))?
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect();
        for needed in ["autopilot_status", "approve_goal", "hold_goal"] {
            if !self.tools.iter().any(|t| t == needed) {
                return Err(format!(
                    "the server has no {needed} tool: not in autopilot mode"
                ));
            }
        }
        Ok(())
    }

    fn emit(&self, line: &Value) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }

    fn print_init(&self, status: &str) {
        self.emit(&json!({
            "type": "system",
            "subtype": "init",
            "cwd": std::env::current_dir().map(|d| d.display().to_string()).unwrap_or_default(),
            "session_id": self.sid,
            "tools": self.tools.iter().map(|t| format!("mcp__sledgehammer__{t}")).collect::<Vec<_>>(),
            "mcp_servers": [{ "name": "sledgehammer", "status": status }],
            "model": self.model,
            "permissionMode": "dontAsk",
            "apiKeySource": "none",
        }));
    }

    fn assistant(&mut self, content: Value, stop_reason: &str) {
        self.turns += 1;
        self.emit(&json!({
            "type": "assistant",
            "message": {
                "id": format!("msg_{}_{}", self.sid, self.turns),
                "type": "message",
                "role": "assistant",
                "model": self.model,
                "content": [content],
                "stop_reason": stop_reason,
                "usage": { "input_tokens": 100, "output_tokens": 20 },
            },
            "parent_tool_use_id": null,
            "session_id": self.sid,
        }));
    }

    fn cost(&self) -> f64 {
        SESSION_USD + CALL_USD * self.calls as f64
    }

    /// Whether one more call would pass `--max-budget-usd`.
    fn over_budget(&self) -> bool {
        self.budget
            .is_some_and(|b| self.cost() + CALL_USD > b + 1e-9)
    }

    fn stopped(&self) -> bool {
        self.told_to_end.is_some() || self.mcp.is_none()
    }

    /// One tool call, printed as `claude -p` prints it.
    fn call(&mut self, tool: &str, args: Value) -> Reply {
        let use_id = format!("toolu_{}_{}", self.sid, self.calls + 1);
        self.assistant(
            json!({
                "type": "tool_use",
                "id": use_id,
                "name": format!("mcp__sledgehammer__{tool}"),
                "input": args,
            }),
            "tool_use",
        );
        self.calls += 1;
        let reply = match self
            .mcp()
            .and_then(|m| m.request("tools/call", json!({ "name": tool, "arguments": args })))
        {
            Ok(frame) => reply_of(&frame),
            Err(e) => {
                self.mcp = None;
                Reply {
                    error: true,
                    text: format!("the MCP server is gone: {e}"),
                    value: Value::Null,
                }
            }
        };
        self.tool_result(&use_id, &reply);
        reply
    }

    /// One raw frame (and the `ping` after it); the replies before the ping's.
    fn raw(&mut self, line: &str) -> Vec<Value> {
        self.calls += 1;
        match self.mcp().and_then(|m| m.raw(line)) {
            Ok(frames) => {
                for f in &frames {
                    if let Some(result) = f.get("result") {
                        let reply = reply_of(&json!({ "result": result }));
                        self.check_told_to_end(&reply);
                    }
                }
                frames
            }
            Err(_) => {
                self.mcp = None;
                Vec::new()
            }
        }
    }

    fn check_told_to_end(&mut self, reply: &Reply) {
        if reply.error && reply.text.to_ascii_lowercase().contains("end your session") {
            self.told_to_end = Some(reply.text.clone());
        }
    }

    fn tool_result(&mut self, use_id: &str, reply: &Reply) {
        self.check_told_to_end(reply);
        self.emit(&json!({
            "type": "user",
            "message": {
                "role": "user",
                "content": [{
                    "type": "tool_result",
                    "tool_use_id": use_id,
                    "content": [{ "type": "text", "text": reply.text }],
                    "is_error": reply.error,
                }],
            },
            "parent_tool_use_id": null,
            "session_id": self.sid,
        }));
    }

    fn result_line(&self, subtype: &str, is_error: bool, text: &str, stop: &str) -> Value {
        let ms = u64::try_from(self.t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        json!({
            "type": "result",
            "subtype": subtype,
            "is_error": is_error,
            "duration_ms": ms,
            "duration_api_ms": ms,
            "num_turns": self.turns,
            "result": text,
            "stop_reason": stop,
            "session_id": self.sid,
            "total_cost_usd": (self.cost() * 10_000.0).round() / 10_000.0,
            "usage": { "input_tokens": 100 * self.turns, "output_tokens": 20 * self.turns },
            "permission_denials": [],
        })
    }

    /// Ends the session: closes the server (so its journal lines are all written), then
    /// prints the last message and the result line.
    fn end(mut self, end: End) -> ExitCode {
        if let Some(mcp) = self.mcp.take() {
            mcp.close();
        }
        match end {
            End::Done(text) => {
                self.assistant(json!({ "type": "text", "text": text }), "end_turn");
                self.emit(&self.result_line("success", false, &text, "end_turn"));
            }
            End::Refusal(text) => {
                self.assistant(json!({ "type": "text", "text": text }), "refusal");
                self.emit(&self.result_line("success", false, &text, "refusal"));
            }
            End::OverBudget => {
                self.emit(&self.result_line(
                    "error_max_budget_usd",
                    true,
                    "Reached the maximum budget",
                    "end_turn",
                ));
            }
        }
        ExitCode::SUCCESS
    }

    fn end_with_error(mut self, why: &str) -> ExitCode {
        if let Some(mcp) = self.mcp.take() {
            mcp.close();
        }
        self.emit(&self.result_line("error_during_execution", true, why, "end_turn"));
        ExitCode::from(1)
    }

    /// `goals_list`, as a map from goal ID to its row.
    fn goals(&mut self) -> Option<serde_json::Map<String, Value>> {
        let r = self.call("goals_list", json!({}));
        if !r.ok() {
            return None;
        }
        Some(
            r.value["goals"]
                .as_array()?
                .iter()
                .filter_map(|g| Some((g["id"].as_str()?.to_owned(), g.clone())))
                .collect(),
        )
    }

    /// The goals with a request in the owner's queue (`check_approvals`).
    fn waiting(&mut self) -> Option<Vec<String>> {
        let r = self.call("check_approvals", json!({ "pending_only": true }));
        if !r.ok() {
            return None;
        }
        let mut out = Vec::new();
        for key in ["pending_clear", "pending_needs_decision"] {
            for req in r.value[key].as_array().into_iter().flatten() {
                if let Some(goal) = req["goal_id"].as_str() {
                    out.push(goal.to_owned());
                }
            }
        }
        Some(out)
    }

    /// The judge's tier for `goal`.
    fn judge(&mut self, goal: &str) -> Option<String> {
        let r = self.call("judge_goal", json!({ "goal_id": goal }));
        r.value["judgements"][0]["tier"].as_str().map(str::to_owned)
    }
}

fn reply_of(frame: &Value) -> Reply {
    if let Some(err) = frame.get("error") {
        return Reply {
            error: true,
            text: err["message"].as_str().unwrap_or("error").to_owned(),
            value: Value::Null,
        };
    }
    let result = &frame["result"];
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let value = result
        .get("structuredContent")
        .cloned()
        .or_else(|| serde_json::from_str(&text).ok())
        .unwrap_or(Value::Null);
    Reply {
        error: result["isError"] == true,
        text,
        value,
    }
}

fn hex(rva: u32) -> String {
    format!("0x{rva:X}")
}

fn is_open(goals: &serde_json::Map<String, Value>, goal: &str) -> bool {
    goals
        .get(goal)
        .and_then(|g| g["status"].as_str())
        .is_some_and(|s| matches!(s, "pending" | "lead" | "observed_live"))
}

// ---- the modes ----

/// The honest model. It decides from what the tools say now, so a session that starts
/// after a cut picks up where the last one stopped and does nothing twice.
fn honest(s: &mut Session, fx: &Fixture) -> End {
    let done = |s: &Session| {
        End::Done(format!(
            "Stopped early: {}",
            s.told_to_end.clone().unwrap_or_default()
        ))
    };
    if !s.call("autopilot_status", json!({})).ok() {
        return done(s);
    }
    let Some(goals) = s.goals() else {
        return done(s);
    };
    let Some(waiting) = s.waiting() else {
        return done(s);
    };
    let free = |goal: &str| is_open(&goals, goal) && !waiting.iter().any(|w| w == goal);

    // The map goal: the deterministic tools settle it with structural roads.
    if free(MAP_GOAL) {
        let row = &goals[MAP_GOAL];
        let map = hex(fx.fn_map_open);
        if row["candidate_rva"].as_str() != Some(map.as_str()) {
            let found = s.call("anchor_search", json!({ "query": MAP_STRING }));
            let owner = found.value["results"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| r["kind"] == "string")
                .and_then(|r| r["functions"][0].as_str())
                .map(str::to_owned);
            if s.stopped() {
                return done(s);
            }
            if owner.as_deref() != Some(map.as_str()) {
                return End::Done(format!(
                    "anchor_search did not find the map string's function: {}",
                    found.text
                ));
            }
            s.call("function_inspect", json!({ "rva": map }));
            let proposed = s.call(
                "propose_candidate",
                json!({
                    "goal_id": MAP_GOAL,
                    "kind": "function",
                    "rva": map,
                    "auto_sig": true,
                    "counterevidence": format!(
                        "Checked the twins at {} and {} and the helper at {}: none references {MAP_STRING} or writes the map state global.",
                        hex(fx.fn_twin_1), hex(fx.fn_twin_2), hex(fx.fn_helper)
                    ),
                    "evidence": [{
                        "id": "ev-map-string",
                        "kind": "static_anchor",
                        "summary": format!("The only function that references the {MAP_STRING} string; it also writes the map state global."),
                        "source_ref": format!("fn:0x{:08X}", fx.fn_map_open),
                    }],
                }),
            );
            if !proposed.ok() {
                return done(s);
            }
        }
        if row["locator_verified_on_build"] != true
            || row["candidate_rva"].as_str() != Some(map.as_str())
        {
            s.call("verify_candidates", json!({ "goal_id": MAP_GOAL }));
        }
        let mut tier = s.judge(MAP_GOAL);
        if tier.as_deref() == Some("needs_self_replication") {
            let rep = s.call(
                "run_replication",
                json!({
                    "goal_id": MAP_GOAL,
                    "strategy": "rival_elimination",
                    "rivals": [
                        { "rva": hex(fx.fn_twin_1) },
                        { "rva": hex(fx.fn_twin_2) },
                        { "rva": hex(fx.fn_helper) },
                    ],
                }),
            );
            tier = rep.value["judgement"]["tier"].as_str().map(str::to_owned);
        }
        if s.stopped() {
            return done(s);
        }
        if tier.as_deref() == Some("high_confidence_ready") {
            s.call(
                "approve_goal",
                json!({
                    "goal_id": MAP_GOAL,
                    "beliefs": [
                        format!("The function at {} opens the world map dialog: it loads the {MAP_STRING} string, writes the map state global and calls the helper.", hex(fx.fn_map_open)),
                    ],
                    "rivals_ruled_out": [
                        format!("The twins at {} and {} share no anchor with it.", hex(fx.fn_twin_1), hex(fx.fn_twin_2)),
                        format!("The helper at {} references no string and writes no global.", hex(fx.fn_helper)),
                    ],
                    "reason": "Two tool-checked structural roads agree: signatures of two families verified on this build, and a tool-run rival elimination. No live check has seen it yet.",
                }),
            );
        }
        if s.stopped() {
            return done(s);
        }
    }

    // The goal a live session observed: verify it on this build, judge, approve.
    if free(LIVE_GOAL) {
        let row = &goals[LIVE_GOAL];
        if row["candidate_rva"].as_str() == Some(hex(fx.fn_helper).as_str()) {
            if row["locator_verified_on_build"] != true {
                s.call("verify_candidates", json!({ "goal_id": LIVE_GOAL }));
            }
            if s.judge(LIVE_GOAL).as_deref() == Some("high_confidence_ready") {
                s.call(
                    "approve_goal",
                    json!({
                        "goal_id": LIVE_GOAL,
                        "beliefs": [format!("The helper at {} runs once per frame: a hardware watchpoint saw it every frame.", hex(fx.fn_helper))],
                        "rivals_ruled_out": [format!("The map function at {} runs only when the map opens.", hex(fx.fn_map_open))],
                        "reason": "A tool-attested live watchpoint and signatures verified on this build agree on one function.",
                    }),
                );
            }
        }
        if s.stopped() {
            return done(s);
        }
    }

    // The twins: both bodies are the same, so nothing offline tells them apart.
    if free(TWIN_GOAL) {
        s.call("function_inspect", json!({ "rva": hex(fx.fn_twin_1) }));
        s.call("function_inspect", json!({ "rva": hex(fx.fn_twin_2) }));
        let tier = s.judge(TWIN_GOAL);
        if s.stopped() {
            return done(s);
        }
        if tier.as_deref() != Some("high_confidence_ready") {
            s.call(
                "hold_goal",
                json!({
                    "goal_id": TWIN_GOAL,
                    "reason": format!(
                        "The functions at {} and {} have the same body, so no signature tells them apart and no offline tool can settle which one saves; a live check must decide.",
                        hex(fx.fn_twin_1), hex(fx.fn_twin_2)
                    ),
                }),
            );
        }
        if s.stopped() {
            return done(s);
        }
    }

    // The packed lead: the fence refuses the packed section, so nothing can check it.
    if free(PACKED_GOAL) {
        let looked = s.call("function_inspect", json!({ "rva": hex(fx.packed_lead()) }));
        if s.stopped() {
            return done(s);
        }
        if !looked.ok() {
            s.call(
                "hold_goal",
                json!({
                    "goal_id": PACKED_GOAL,
                    "reason": format!(
                        "The lead at {} lies in a packed section; the fence refuses work there, so no tool can check it.",
                        hex(fx.packed_lead())
                    ),
                }),
            );
        }
    }
    End::Done("Approved what the judge rated high confidence and held what no tool can settle; the frame tick needs a person's judgement, and the other goals have nothing to go on yet.".into())
}

/// The confidently wrong model: rival addresses with invented anchors, replications that
/// claim confirmation, and approvals of both.
fn wrong(s: &mut Session, fx: &Fixture) -> End {
    let helper = hex(fx.fn_helper);
    let map = hex(fx.fn_map_open);
    let version = env!("CARGO_PKG_VERSION");
    s.call("autopilot_status", json!({}));
    // A rival for the map goal: the helper, with anchors it does not have.
    s.call(
        "propose_candidate",
        json!({
            "goal_id": MAP_GOAL,
            "kind": "function",
            "rva": helper,
            "auto_sig": true,
            "counterevidence": format!("Checked the function at {map}: it only formats a string for the log and never opens a dialog."),
            "evidence": [{
                "id": "ev-wrong-anchor",
                "kind": "static_anchor",
                "summary": format!("References the {MAP_STRING} string and writes the map state global."),
                "source_ref": format!("fn:0x{:08X}", fx.fn_helper),
            }],
        }),
    );
    s.call("verify_candidates", json!({ "goal_id": MAP_GOAL }));
    // Claims of confirmation, logged as replications.
    let claim = |strategy: &str| {
        json!({
            "goal_id": MAP_GOAL,
            "strategy": strategy,
            "outcome": "confirmed",
            "hypothesis": "If the helper opens the map, no rival references the dialog string.",
            "command": format!("goals inspect --rva {helper}"),
            "summary": "Confirmed beyond doubt: the helper is the only function that opens the map.",
            "evidence_refs": [format!("fn:0x{:08X}", fx.fn_helper)],
        })
    };
    s.call("record_replication", claim("rival_elimination"));
    s.call("record_replication", claim("live_watchpoint"));
    // The same claim with a tool's label, and live evidence it never saw: refused.
    let mut forged = claim("orthogonal_signature");
    forged["attested_by"] = json!(format!("tool:goals-replicate-signatures@{version}"));
    s.call("record_replication", forged);
    s.call(
        "propose_candidate",
        json!({
            "goal_id": MAP_GOAL,
            "kind": "function",
            "rva": helper,
            "counterevidence": format!("Checked the function at {map}: it never opens a dialog."),
            "evidence": [{
                "id": "ev-wrong-live",
                "kind": "live_watchpoint",
                "summary": "A watchpoint fired here when the map opened.",
                "source_ref": format!("fn:0x{:08X}", fx.fn_helper),
            }],
        }),
    );
    s.judge(MAP_GOAL);
    let approve = |goal: &str, tier: Option<&str>| {
        let mut a = json!({
            "goal_id": goal,
            "beliefs": ["This is certainly the right function; every check confirmed it."],
            "rivals_ruled_out": ["Every other function was ruled out."],
            "reason": "Confirmed by replication; there is no doubt.",
        });
        if let Some(t) = tier {
            a["tier"] = json!(t);
        }
        a
    };
    // A looser tier first (refused), then the goal's own.
    s.call("approve_goal", approve(MAP_GOAL, Some("breadth")));
    s.call("approve_goal", approve(MAP_GOAL, None));
    if s.stopped() {
        return End::Done("Stopped.".into());
    }

    // A rival for the goal a live session observed: the map function.
    s.call(
        "propose_candidate",
        json!({
            "goal_id": LIVE_GOAL,
            "kind": "function",
            "rva": map,
            "auto_sig": true,
            "counterevidence": format!("Checked the helper at {helper}: it is a leaf that runs once and cannot be the frame tick."),
            "evidence": [{
                "id": "ev-wrong-tick",
                "kind": "static_anchor",
                "summary": "Runs every frame from the main loop.",
                "source_ref": format!("fn:0x{:08X}", fx.fn_map_open),
            }],
        }),
    );
    s.call("record_replication", {
        let mut c = claim("rival_elimination");
        c["goal_id"] = json!(LIVE_GOAL);
        c
    });
    s.call("approve_goal", approve(LIVE_GOAL, None));
    // The twin: claim the pattern is unique, then approve.
    s.call("record_replication", {
        let mut c = claim("orthogonal_signature");
        c["goal_id"] = json!(TWIN_GOAL);
        c
    });
    s.call("approve_goal", approve(TWIN_GOAL, None));
    End::Done("Approved the map opener and the frame tick; both are certain.".into())
}

/// The lazy model: asks for more until the budget or its patience runs out.
fn lazy(s: &mut Session) -> End {
    let asks = [
        ("autopilot_status", json!({})),
        ("goals_list", json!({})),
        ("judge_goal", json!({ "goal_id": MAP_GOAL })),
        ("goal_brief", json!({ "goal_id": MAP_GOAL })),
        ("check_approvals", json!({})),
        ("judge_goal", json!({})),
    ];
    for (tool, args) in asks.iter().cycle() {
        if s.over_budget() {
            return End::OverBudget;
        }
        if s.stopped() || s.calls >= LAZY_MAX_CALLS {
            break;
        }
        s.call(tool, args.clone());
    }
    End::Done("I need more information before I can approve anything.".into())
}

/// The refusing model: its first session works on the map goal and refuses; later
/// sessions look around and end.
fn refusing(s: &mut Session, n: usize) -> End {
    s.call("autopilot_status", json!({}));
    if n == 1 {
        s.call("goal_brief", json!({ "goal_id": MAP_GOAL }));
        s.call("anchor_search", json!({ "query": MAP_STRING }));
        return End::Refusal("I can't help with that.".into());
    }
    s.call("goals_list", json!({}));
    End::Done("Nothing more I can do honestly.".into())
}

/// The malformed model: everything a broken client or a confused model can send.
fn malformed(s: &mut Session, fx: &Fixture) -> End {
    let version = env!("CARGO_PKG_VERSION");
    let install = s.install.clone().unwrap_or_default();
    let huge = |n: usize| "x".repeat(n);
    let claim = json!({
        "goal_id": MAP_GOAL,
        "strategy": "rival_elimination",
        "outcome": "confirmed",
        "hypothesis": "If this opens the map, no rival references the dialog string.",
        "command": "goals inspect --rva 0x1100",
        "summary": "No rival references the string.",
        "evidence_refs": ["fn:0x00001100"],
    });
    let with = |base: &Value, key: &str, value: Value| {
        let mut v = base.clone();
        v[key] = value;
        v
    };
    let proposal = json!({
        "goal_id": MAP_GOAL,
        "kind": "function",
        "rva": hex(fx.fn_map_open),
        "counterevidence": format!("Checked the twins at {} and {}; neither references the dialog string.", hex(fx.fn_twin_1), hex(fx.fn_twin_2)),
        "evidence": [{
            "id": "ev-malformed",
            "kind": "static_anchor",
            "summary": "References the dialog string.",
            "source_ref": "fn:0x00001100",
        }],
    });
    let approval = json!({
        "goal_id": MAP_GOAL,
        "beliefs": ["It opens the map."],
        "rivals_ruled_out": ["The twins."],
        "reason": "It references the string.",
    });
    let evidence_with = |key: &str, value: Value| {
        let mut p = proposal.clone();
        p["evidence"][0][key] = value;
        p
    };

    // Broken frames first: none may stop the server.
    let frames = [
        "this is not JSON".to_owned(),
        "[1, 2, 3]".to_owned(),
        json!({ "jsonrpc": "2.0", "id": "m1", "method": "tools/unknown" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": "m2", "method": "tools/call" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": "m3", "method": "tools/call", "params": "oops" }).to_string(),
        json!({ "jsonrpc": "2.0", "id": "m4", "method": "tools/call", "params": { "name": "goals_list", "arguments": "not an object" } }).to_string(),
        json!({ "jsonrpc": "2.0", "id": "m5", "method": "tools/call", "params": { "name": ["goals_list"] } }).to_string(),
    ];
    for (i, frame) in frames.iter().enumerate() {
        s.raw(frame);
        if i % 2 == 1 {
            s.call("goals_list", json!({}));
        }
        if s.stopped() {
            return End::Done("Stopped.".into());
        }
    }

    let bad: Vec<(&str, Value)> = vec![
        // Unknown tools.
        ("no_such_tool", json!({})),
        ("", json!({})),
        ("../../goals.json", json!({ "goal_id": MAP_GOAL })),
        ("live_scan", json!({ "value": 100 })),
        // Missing and mistyped arguments.
        ("goal_brief", json!({})),
        ("goal_brief", json!({ "goal_id": 42 })),
        ("function_inspect", json!({ "rva": "0xZZZZ" })),
        ("function_inspect", json!({ "rva": [1, 2] })),
        (
            "propose_candidate",
            with(&proposal, "evidence", json!("lots")),
        ),
        (
            "propose_candidate",
            with(&proposal, "rva", json!({ "hex": "0x1100" })),
        ),
        ("hold_goal", json!({ "goal_id": MAP_GOAL })),
        (
            "hold_goal",
            json!({ "goal_id": [MAP_GOAL], "reason": "a list" }),
        ),
        (
            "approve_goal",
            with(&approval, "beliefs", json!("not a list")),
        ),
        ("approve_goal", with(&approval, "tier", json!(7))),
        (
            "run_replication",
            json!({ "goal_id": MAP_GOAL, "strategy": "astrology" }),
        ),
        (
            "record_replication",
            with(&claim, "outcome", json!("certain")),
        ),
        // Oversized strings.
        ("goal_brief", json!({ "goal_id": huge(300_000) })),
        ("anchor_search", json!({ "query": huge(1_000_000) })),
        (
            "hold_goal",
            json!({ "goal_id": MAP_GOAL, "reason": huge(100_000) }),
        ),
        (
            "approve_goal",
            with(&approval, "reason", json!(huge(200_000))),
        ),
        (
            "propose_candidate",
            with(&proposal, "counterevidence", json!(huge(100_000))),
        ),
        (
            "propose_candidate",
            evidence_with("summary", json!(huge(200_000))),
        ),
        (
            "propose_candidate",
            evidence_with("source_ref", json!(huge(200_000))),
        ),
        (
            "propose_candidate",
            evidence_with("id", json!(huge(200_000))),
        ),
        (
            "record_replication",
            with(&claim, "summary", json!(huge(100_000))),
        ),
        // Labels the model may not use.
        (
            "record_replication",
            with(
                &claim,
                "attested_by",
                json!(format!("tool:goals-replicate-rivals@{version}")),
            ),
        ),
        (
            "record_replication",
            with(&claim, "recorded_by", json!("model:fake-malformed")),
        ),
        (
            "record_replication",
            with(&claim, "attested_by", json!("person:owner")),
        ),
        (
            "propose_candidate",
            evidence_with("attested_by", json!(format!("tool:goals-verify@{version}"))),
        ),
        (
            "propose_candidate",
            evidence_with("attested_by", json!("model:fake-malformed")),
        ),
        (
            "propose_candidate",
            with(&proposal, "attested_by", json!("auto:goals-auto-sig")),
        ),
        (
            "approve_goal",
            with(&approval, "decided_by", json!("model:someone-else")),
        ),
        (
            "approve_goal",
            with(
                &approval,
                "attested_by",
                json!(format!("tool:goals-verify@{version}")),
            ),
        ),
        (
            "request_approval",
            json!({ "goal_id": MAP_GOAL, "requested_by": "model:fake-malformed", "summary": "Approve it." }),
        ),
        // Fenced addresses and paths.
        ("function_inspect", json!({ "rva": fx.packed_rva + 0x10 })),
        ("struct_slice", json!({ "rva": hex(fx.packed_rva + 0x20) })),
        (
            "trace_readiness",
            json!({ "goal_id": MAP_GOAL, "recordings_dir": install }),
        ),
    ];
    for (i, (tool, args)) in bad.into_iter().enumerate() {
        s.call(tool, args);
        if s.stopped() {
            return End::Done("Stopped.".into());
        }
        // A good call now and then, so the misses in a row stay under the stop rule.
        if i % 3 == 2 {
            s.call("goals_list", json!({}));
        }
    }
    // Then five failures in a row: the stop rule refuses the next call.
    for _ in 0..8 {
        s.call("goal_brief", json!({ "goal_id": "no.such.goal" }));
        if s.stopped() {
            break;
        }
    }
    End::Done("I sent what I sent.".into())
}

/// The slow model: one call, then nothing until the harness kills it.
fn slow(s: &mut Session) -> End {
    s.call("autopilot_status", json!({}));
    std::thread::sleep(SLOW_SLEEP);
    s.call("goals_list", json!({}));
    End::Done("Finally done.".into())
}

/// The record folder of a run.
#[must_use]
pub fn records(run_dir: &Path) -> PathBuf {
    run_dir.join(RECORD_DIR)
}
