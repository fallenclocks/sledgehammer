//! Running `claude`: the command lines, the child process with its wall-clock limit, and
//! reading the stream it prints.
//!
//! Nothing here chooses what to do with an outcome; [`crate::lead`] does. This module
//! only turns "a child ran" into a [`SessionOutcome`].
//!
//! The child is always started with the lock-down flags ([`lockdown_args`]): no
//! built-in tools, only the MCP servers named in the config we pass, no settings or
//! hooks of the owner's user, nothing that asks a question, and no session saved to
//! disk. [`lead_args`] and [`helper_args`] add what each kind of call needs.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::mission::Effort;

/// The name the Sledgehammer MCP server has in the config we write.
pub const MCP_SERVER_NAME: &str = "sledgehammer";
/// The tool allow rule that lets every tool of that server run, and nothing else.
pub const ALLOWED_TOOLS: &str = "mcp__sledgehammer";
/// The setting sources the child loads. The owner's `user` settings and their hooks are
/// left out; `project` and `local` are read from the run folder, which holds none.
pub const SETTING_SOURCES: &str = "project,local";
/// Longest stdout kept for a helper call, in bytes.
pub const MAX_HELPER_STDOUT: usize = 4 * 1024 * 1024;
/// Longest single stream line read, in bytes; a longer one counts as unreadable.
pub const MAX_STREAM_LINE: usize = 32 * 1024 * 1024;
/// Stderr kept for a failure note, in bytes.
const STDERR_KEEP: usize = 2048;
/// How long to wait for the output threads after the child is gone.
const DRAIN: Duration = Duration::from_secs(5);

/// The flags every call to `claude` carries, lead or helper.
///
/// * `--tools ""`: no built-in tools, so no shell, no file reads or writes, no web;
/// * `--strict-mcp-config`: only the MCP config we pass loads, never the owner's;
/// * `--permission-mode dontAsk`: a tool that is not allowed is refused, nothing asks;
/// * `--setting-sources project,local`: the owner's user settings and hooks stay out;
/// * `--no-session-persistence`: nothing is saved, so nothing can be resumed or leaked.
///
/// `--bare` is deliberately not passed: it would stop the owner's subscription sign-in.
#[must_use]
pub fn lockdown_args() -> Vec<String> {
    [
        "--tools",
        "",
        "--strict-mcp-config",
        "--permission-mode",
        "dontAsk",
        "--setting-sources",
        SETTING_SOURCES,
        "--no-session-persistence",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// The argument list of a lead session. The prompt goes in on stdin.
#[must_use]
pub fn lead_args(
    model: &str,
    effort: Option<Effort>,
    mcp_config: &Path,
    budget_usd: Option<f64>,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-p".into(),
        "--output-format".into(),
        "stream-json".into(),
        "--verbose".into(),
        "--model".into(),
        model.to_owned(),
    ];
    if let Some(effort) = effort {
        args.push("--effort".into());
        args.push(effort.as_str().into());
    }
    args.extend([
        "--mcp-config".into(),
        mcp_config.display().to_string(),
        "--allowedTools".into(),
        ALLOWED_TOOLS.into(),
    ]);
    args.extend(lockdown_args());
    if let Some(usd) = budget_usd {
        args.push("--max-budget-usd".into());
        args.push(format!("{usd:.4}"));
    }
    args
}

/// The argument list of a helper call: one JSON answer matching `schema_json`, no tools
/// and an MCP config that names no server.
#[must_use]
pub fn helper_args(model: &str, schema_json: &str, empty_mcp_config: &Path) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-p".into(),
        "--output-format".into(),
        "json".into(),
        "--model".into(),
        model.to_owned(),
        "--json-schema".into(),
        schema_json.to_owned(),
        "--mcp-config".into(),
        empty_mcp_config.display().to_string(),
    ];
    args.extend(lockdown_args());
    args
}

/// The argument list of a helper call that carries pictures: the same answer, tools and
/// MCP config as [`helper_args`], but the message goes in on stdin as one `stream-json`
/// line ([`image_user_line`]) and the answer comes back as a `stream-json` stream whose
/// `result` line holds it.
///
/// Claude Code 2.1.353 (`claude --help`): `--input-format stream-json` is "realtime
/// streaming input" and works only with `--print`; `--output-format stream-json` needs
/// `--verbose` with `--print`.
#[must_use]
pub fn helper_image_args(model: &str, schema_json: &str, empty_mcp_config: &Path) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-p".into(),
        "--input-format".into(),
        "stream-json".into(),
        "--output-format".into(),
        "stream-json".into(),
        "--verbose".into(),
        "--model".into(),
        model.to_owned(),
        "--json-schema".into(),
        schema_json.to_owned(),
        "--mcp-config".into(),
        empty_mcp_config.display().to_string(),
    ];
    args.extend(lockdown_args());
    args
}

/// The one stdin line of a helper call with pictures: a user message whose content is the
/// prompt as a text block, then each picture as a base64 JPEG image block, ending in a
/// newline. stdin is closed after it, so the session takes one turn and exits.
///
/// The shape is the Agent SDK's `SDKUserMessage` (`@anthropic-ai/claude-agent-sdk`
/// 0.3.353, `sdk.d.ts`): `type: "user"`, `message`, an Anthropic Messages API user message
/// whose content is an array of content blocks (text, image, ...), and
/// `parent_tool_use_id: null`.
#[must_use]
pub fn image_user_line(text: &str, images_base64: &[String]) -> String {
    // Written by hand so the keys keep this order: `type` first, as Claude Code's own
    // examples write them.
    let quoted = |s: &str| Value::String(s.to_owned()).to_string();
    let mut blocks = vec![format!(r#"{{"type":"text","text":{}}}"#, quoted(text))];
    blocks.extend(images_base64.iter().map(|data| {
        format!(
            r#"{{"type":"image","source":{{"type":"base64","media_type":"image/jpeg","data":{}}}}}"#,
            quoted(data)
        )
    }));
    format!(
        "{{\"type\":\"user\",\"message\":{{\"role\":\"user\",\"content\":[{}]}},\"parent_tool_use_id\":null}}\n",
        blocks.join(",")
    )
}

/// Finds the `claude` program: `spec` as a path when it has a folder part, otherwise a
/// name looked up on `PATH` (with `.exe` and `.cmd` tried too on Windows).
///
/// # Errors
/// The program is not there.
pub fn resolve_claude(spec: Option<&str>) -> Result<PathBuf, String> {
    resolve_program(
        spec.unwrap_or("claude"),
        std::env::var_os("PATH").as_deref(),
    )
}

fn resolve_program(spec: &str, path_var: Option<&std::ffi::OsStr>) -> Result<PathBuf, String> {
    let has_folder = spec.contains('/') || spec.contains('\\');
    let suffixes: &[&str] = if cfg!(windows) {
        &["", ".exe", ".cmd", ".bat"]
    } else {
        &[""]
    };
    let try_dir = |dir: &Path| -> Option<PathBuf> {
        suffixes.iter().find_map(|suffix| {
            let candidate = dir.join(format!("{spec}{suffix}"));
            candidate.is_file().then_some(candidate)
        })
    };
    if has_folder {
        let p = Path::new(spec);
        let dir = p.parent().unwrap_or_else(|| Path::new(""));
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or(spec);
        return suffixes
            .iter()
            .map(|suffix| dir.join(format!("{name}{suffix}")))
            .find(|c| c.is_file())
            .ok_or_else(|| format!("the claude program {spec:?} does not exist"));
    }
    if let Some(var) = path_var {
        for dir in std::env::split_paths(var) {
            if let Some(found) = try_dir(&dir) {
                return Ok(found);
            }
        }
    }
    Err(format!(
        "the claude program {spec:?} is not on PATH; install Claude Code or set [model] claude in the mission"
    ))
}

/// What a finished (or killed) child left.
#[derive(Debug)]
pub struct ProcessOutput<S> {
    /// What the stdout sink made of the output.
    pub sink: S,
    /// The last of stderr, lossy.
    pub stderr: String,
    /// Whether the child exited with status 0 (`None` when it was killed or lost).
    pub exit_ok: Option<bool>,
    /// The exit code, when there was one.
    pub exit_code: Option<i32>,
    /// Whether the wall-clock limit killed it.
    pub timed_out: bool,
}

/// Runs `program args` in `cwd`, writes `stdin` to it, feeds every stdout chunk to
/// `feed`, and kills the child with every process it started ([`kill_tree`]) when
/// `timeout` passes. On Unix the child leads a process group of its own, so that the
/// group can be killed.
///
/// # Errors
/// The child cannot be started.
pub fn run_process<S: Send + 'static>(
    program: &Path,
    args: &[String],
    cwd: &Path,
    stdin: &[u8],
    timeout: Duration,
    sink: S,
    feed: fn(&mut S, &[u8]),
) -> Result<ProcessOutput<S>, String> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // A screen read holds up the hunt while a game and other work fill the CPU (reads
        // went from 6 s to 48 s on 2026-12-22). The child mostly waits for the network, so
        // going first costs the game little. What it starts itself runs at normal priority.
        const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
        command.creation_flags(ABOVE_NORMAL_PRIORITY_CLASS);
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    let mut child_in = child.stdin.take();
    let mut child_out = child.stdout.take();
    let mut child_err = child.stderr.take();

    let input = stdin.to_vec();
    std::thread::spawn(move || {
        if let Some(mut w) = child_in.take() {
            // A child that exits without reading its prompt breaks the pipe: not ours
            // to report; its exit status says what happened.
            let _ = w.write_all(&input);
        }
    });
    let (out_tx, out_rx) = mpsc::channel::<S>();
    std::thread::spawn(move || {
        let mut sink = sink;
        if let Some(r) = child_out.as_mut() {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                feed(&mut sink, &buf[..n]);
            }
        }
        let _ = out_tx.send(sink);
    });
    let (err_tx, err_rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut keep: Vec<u8> = Vec::new();
        if let Some(r) = child_err.as_mut() {
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                keep.extend_from_slice(&buf[..n]);
                if keep.len() > STDERR_KEEP * 2 {
                    let cut = keep.len() - STDERR_KEEP;
                    keep.drain(..cut);
                }
            }
        }
        let _ = err_tx.send(keep);
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        if Instant::now() >= deadline {
            timed_out = true;
            kill_tree(&mut child);
            break child.wait().ok();
        }
        std::thread::sleep(Duration::from_millis(15));
    };
    // The child's own children can hold the pipes open after it is gone: wait a little
    // for the output, then go on without it.
    let sink = out_rx
        .recv_timeout(DRAIN)
        .map_err(|_| "the child's output did not end after it exited".to_owned())?;
    let stderr_bytes = err_rx.recv_timeout(DRAIN).unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
    Ok(ProcessOutput {
        sink,
        stderr,
        exit_ok: status.map(|s| s.success()),
        exit_code: status.and_then(|s| s.code()),
        timed_out,
    })
}

/// Kills `child` and the processes it started, without `unsafe`: with npm's `claude.cmd`
/// shim the child is only `cmd.exe`, and `node` with its MCP server would outlive it and go
/// on calling tools. On Windows `taskkill /T /F` ends the child's whole tree (it walks the
/// tree from the child, so it runs while the child is still there); on Unix the child leads
/// its own process group ([`run_process`]) and the group gets `SIGKILL` through the `kill`
/// command. The child is then killed directly too, in case the tree kill could not run.
pub(crate) fn kill_tree(child: &mut Child) {
    let pid = child.id().to_string();
    #[cfg(windows)]
    let mut tree = {
        let taskkill = std::env::var_os("SystemRoot").map_or_else(
            || PathBuf::from("taskkill.exe"),
            |root| PathBuf::from(root).join("System32").join("taskkill.exe"),
        );
        let mut c = Command::new(taskkill);
        c.args(["/T", "/F", "/PID", &pid]);
        c
    };
    #[cfg(not(windows))]
    let mut tree = {
        let mut c = Command::new("kill");
        c.args(["-s", "KILL", "--", &format!("-{pid}")]);
        c
    };
    let _ = tree
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
}

// ---- reading the stream ----

/// What the lead session's `stream-json` output said, kept as it is read.
#[derive(Debug, Default)]
pub struct StreamState {
    buf: Vec<u8>,
    overlong: bool,
    /// Lines that parsed as JSON objects.
    pub lines: u64,
    /// Lines that did not.
    pub unreadable: u64,
    /// The session ID, from the first line that names one.
    pub session_id: Option<String>,
    /// The `result` line, once it came.
    pub result: Option<Value>,
    /// An assistant message or the result had the stop reason `refusal`.
    pub refusal: bool,
    /// The stream said the account's rate or usage limit was hit.
    pub rate_limited: bool,
}

impl StreamState {
    /// Feeds a chunk of stdout.
    pub fn feed(&mut self, chunk: &[u8]) {
        for &b in chunk {
            if b == b'\n' {
                self.end_line();
            } else if self.buf.len() >= MAX_STREAM_LINE {
                self.overlong = true;
            } else {
                self.buf.push(b);
            }
        }
    }

    /// Ends the stream: a last line without a newline counts too.
    pub fn finish(&mut self) {
        self.end_line();
    }

    fn end_line(&mut self) {
        let line = std::mem::take(&mut self.buf);
        let overlong = std::mem::replace(&mut self.overlong, false);
        let text = String::from_utf8_lossy(&line);
        let text = text.trim();
        if text.is_empty() && !overlong {
            return;
        }
        if overlong {
            self.unreadable += 1;
            return;
        }
        match serde_json::from_str::<Value>(text) {
            Ok(v) if v.is_object() => {
                self.lines += 1;
                self.read(&v);
            }
            _ => self.unreadable += 1,
        }
    }

    fn read(&mut self, v: &Value) {
        if self.session_id.is_none() {
            self.session_id = v
                .get("session_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "assistant" => {
                let stop = v.pointer("/message/stop_reason").and_then(Value::as_str);
                if stop == Some("refusal") {
                    self.refusal = true;
                }
                if v.get("error").and_then(Value::as_str) == Some("rate_limit") {
                    self.rate_limited = true;
                }
            }
            "rate_limit_event" => {
                let status = v
                    .pointer("/rate_limit_info/status")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if status == "rejected" {
                    self.rate_limited = true;
                }
            }
            "result" => {
                if v.get("stop_reason").and_then(Value::as_str) == Some("refusal") {
                    self.refusal = true;
                }
                self.result = Some(v.clone());
            }
            _ => {}
        }
    }
}

/// Feeds a [`StreamState`] (for [`run_process`]).
pub fn feed_stream(state: &mut StreamState, chunk: &[u8]) {
    state.feed(chunk);
}

/// Collects stdout up to [`MAX_HELPER_STDOUT`] (for [`run_process`]).
#[derive(Debug, Default)]
pub struct Collected {
    /// The bytes read.
    pub bytes: Vec<u8>,
    /// Whether more than the limit came.
    pub truncated: bool,
}

/// Feeds a [`Collected`] (for [`run_process`]).
pub fn feed_collect(c: &mut Collected, chunk: &[u8]) {
    let room = MAX_HELPER_STDOUT.saturating_sub(c.bytes.len());
    if chunk.len() > room {
        c.truncated = true;
    }
    c.bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq)]
pub enum SessionOutcome {
    /// The model finished its work.
    Success,
    /// The model refused; the stop reason was `refusal`.
    Refusal,
    /// The account's usage or rate limit ended the session; the run pauses.
    UsageLimit(String),
    /// The session hit `--max-budget-usd`.
    OverBudget,
    /// The session crashed: no result line, unreadable output, an error result, a
    /// failed start or the wall-clock limit.
    Crash(String),
    /// The backend runs no model.
    NoModel,
}

/// What one lead session reported.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionReport {
    /// How it ended.
    pub outcome: SessionOutcome,
    /// Claude Code's session ID.
    pub session_id: Option<String>,
    /// Turns the session took.
    pub turns: Option<u64>,
    /// `total_cost_usd` of the result line.
    pub cost_usd: Option<f64>,
    /// How long it ran, milliseconds.
    pub ms: u64,
}

impl SessionReport {
    /// A report with no cost and nothing else.
    #[must_use]
    pub const fn bare(outcome: SessionOutcome, ms: u64) -> Self {
        Self {
            outcome,
            session_id: None,
            turns: None,
            cost_usd: None,
            ms,
        }
    }
}

fn limit_text(s: &str) -> bool {
    let s = s.to_lowercase();
    [
        "usage limit",
        "rate limit",
        "hit your limit",
        "limit reached",
        "limit will reset",
        "out of extra usage",
    ]
    .iter()
    .any(|p| s.contains(p))
}

/// Decides how a session ended from what its stream said and how the child exited.
#[must_use]
pub fn classify(
    state: &StreamState,
    exit_ok: Option<bool>,
    timed_out: bool,
    stderr: &str,
    limit_secs: u64,
    ms: u64,
) -> SessionReport {
    let result = state.result.as_ref();
    let mut report = SessionReport::bare(SessionOutcome::NoModel, ms);
    report.session_id = result
        .and_then(|r| r.get("session_id").and_then(Value::as_str))
        .map(str::to_owned)
        .or_else(|| state.session_id.clone());
    report.turns = result.and_then(|r| r.get("num_turns").and_then(Value::as_u64));
    report.cost_usd = result
        .and_then(|r| r.get("total_cost_usd").and_then(Value::as_f64))
        .filter(|c| c.is_finite() && *c >= 0.0);

    let crash = |why: String| SessionOutcome::Crash(why);
    report.outcome = if timed_out {
        crash(format!(
            "the session ran past its wall-clock limit of {limit_secs} s and was killed"
        ))
    } else if state.refusal {
        SessionOutcome::Refusal
    } else if let Some(r) = result {
        let subtype = r.get("subtype").and_then(Value::as_str).unwrap_or("");
        let is_error = r.get("is_error").and_then(Value::as_bool).unwrap_or(false);
        let text = r.get("result").and_then(Value::as_str).unwrap_or("");
        if subtype == "error_max_budget_usd" {
            SessionOutcome::OverBudget
        } else if is_error || subtype != "success" {
            if state.rate_limited || limit_text(text) {
                SessionOutcome::UsageLimit(first_line(text))
            } else {
                crash(format!(
                    "the session ended with an error result ({})",
                    if subtype.is_empty() {
                        "no subtype"
                    } else {
                        subtype
                    }
                ))
            }
        } else {
            SessionOutcome::Success
        }
    } else if state.rate_limited || limit_text(stderr) {
        SessionOutcome::UsageLimit(first_line(stderr))
    } else if state.lines == 0 && state.unreadable > 0 {
        crash(format!(
            "the session's output was unreadable ({} bad lines)",
            state.unreadable
        ))
    } else {
        let how = match exit_ok {
            Some(true) => "exited with no result line".to_owned(),
            Some(false) => "exited with an error and no result line".to_owned(),
            None => "was lost".to_owned(),
        };
        let tail = first_line(stderr);
        crash(if tail.is_empty() {
            format!("the session {how}")
        } else {
            format!("the session {how}: {tail}")
        })
    };
    report
}

fn first_line(s: &str) -> String {
    let line = s
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    line.chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn stream(lines: &[&str]) -> StreamState {
        let mut s = StreamState::default();
        for l in lines {
            s.feed(l.as_bytes());
            s.feed(b"\n");
        }
        s.finish();
        s
    }

    const INIT: &str = r#"{"type":"system","subtype":"init","session_id":"sess-1"}"#;
    const OK: &str = r#"{"type":"result","subtype":"success","is_error":false,"result":"done","session_id":"sess-1","num_turns":7,"total_cost_usd":1.25}"#;

    fn outcome(s: &StreamState, exit: Option<bool>) -> SessionReport {
        classify(s, exit, false, "", 60, 5)
    }

    #[cfg(windows)]
    #[test]
    fn a_child_goes_before_normal_programs() {
        let root = std::env::var_os("SystemRoot").unwrap();
        let shell = Path::new(&root).join("System32/WindowsPowerShell/v1.0/powershell.exe");
        let args = [
            "-NoProfile",
            "-Command",
            "(Get-Process -Id $PID).PriorityClass",
        ]
        .map(str::to_owned);
        let out = run_process(
            &shell,
            &args,
            &std::env::temp_dir(),
            b"",
            Duration::from_secs(60),
            Vec::new(),
            |all: &mut Vec<u8>, chunk| all.extend_from_slice(chunk),
        )
        .unwrap();
        let said = String::from_utf8_lossy(&out.sink);
        assert_eq!(said.trim(), "AboveNormal", "{}", out.stderr);
    }

    #[test]
    fn a_helper_call_with_pictures_streams_one_user_line_in() {
        let args = helper_image_args("haiku", "{}", Path::new("run/mcp-empty.json"));
        assert_eq!(
            args[..12],
            [
                "-p",
                "--input-format",
                "stream-json",
                "--output-format",
                "stream-json",
                "--verbose",
                "--model",
                "haiku",
                "--json-schema",
                "{}",
                "--mcp-config",
                "run/mcp-empty.json"
            ]
        );
        assert_eq!(args[12..], lockdown_args()[..]);
        let line = image_user_line(
            "look \"here\"",
            &["/9j/AAAA".to_owned(), "/9j/BBBB".to_owned()],
        );
        assert!(
            line.ends_with('\n') && line.matches('\n').count() == 1,
            "{line}"
        );
        assert!(
            line.starts_with(r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"look \"here\""},{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"/9j/AAAA"}},"#),
            "{line}"
        );
        assert!(
            line.ends_with("]},\"parent_tool_use_id\":null}\n"),
            "{line}"
        );
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            v,
            json!({
                "type": "user",
                "message": { "role": "user", "content": [
                    { "type": "text", "text": "look \"here\"" },
                    { "type": "image", "source": { "type": "base64", "media_type": "image/jpeg", "data": "/9j/AAAA" } },
                    { "type": "image", "source": { "type": "base64", "media_type": "image/jpeg", "data": "/9j/BBBB" } }
                ] },
                "parent_tool_use_id": null
            })
        );
    }

    #[test]
    fn success_records_cost_turns_and_session() {
        let r = outcome(&stream(&[INIT, OK]), Some(true));
        assert_eq!(r.outcome, SessionOutcome::Success);
        assert_eq!(r.cost_usd, Some(1.25));
        assert_eq!(r.turns, Some(7));
        assert_eq!(r.session_id.as_deref(), Some("sess-1"));
    }

    #[test]
    fn a_split_chunk_and_a_last_line_without_newline_are_read() {
        let mut s = StreamState::default();
        let (a, b) = OK.split_at(20);
        s.feed(a.as_bytes());
        s.feed(b.as_bytes());
        s.finish();
        assert_eq!(outcome(&s, Some(true)).outcome, SessionOutcome::Success);
    }

    #[test]
    fn refusal_in_an_assistant_message_or_the_result() {
        let a = r#"{"type":"assistant","message":{"stop_reason":"refusal","content":[]}}"#;
        let r = outcome(&stream(&[INIT, a, OK]), Some(true));
        assert_eq!(r.outcome, SessionOutcome::Refusal);
        assert_eq!(r.cost_usd, Some(1.25));
        let res = r#"{"type":"result","subtype":"success","is_error":false,"stop_reason":"refusal","total_cost_usd":0.5}"#;
        let r = outcome(&stream(&[INIT, res]), Some(true));
        assert_eq!(r.outcome, SessionOutcome::Refusal);
    }

    #[test]
    fn usage_limits_in_three_shapes() {
        let res = r#"{"type":"result","subtype":"success","is_error":true,"result":"You've hit your limit. It resets at 5pm."}"#;
        assert!(matches!(
            outcome(&stream(&[INIT, res]), Some(false)).outcome,
            SessionOutcome::UsageLimit(_)
        ));
        let ev = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"rejected"}}"#;
        let err =
            r#"{"type":"result","subtype":"error_during_execution","is_error":true,"result":"x"}"#;
        assert!(matches!(
            outcome(&stream(&[INIT, ev, err]), Some(false)).outcome,
            SessionOutcome::UsageLimit(_)
        ));
        let r = classify(
            &stream(&[INIT]),
            Some(false),
            false,
            "Claude usage limit reached",
            60,
            1,
        );
        assert!(matches!(r.outcome, SessionOutcome::UsageLimit(_)));
        let ok_event = r#"{"type":"rate_limit_event","rate_limit_info":{"status":"allowed"}}"#;
        assert_eq!(
            outcome(&stream(&[INIT, ok_event, OK]), Some(true)).outcome,
            SessionOutcome::Success
        );
    }

    #[test]
    fn over_budget_is_its_own_outcome() {
        let res = r#"{"type":"result","subtype":"error_max_budget_usd","is_error":true,"total_cost_usd":2.01}"#;
        let r = outcome(&stream(&[INIT, res]), Some(false));
        assert_eq!(r.outcome, SessionOutcome::OverBudget);
        assert_eq!(r.cost_usd, Some(2.01));
    }

    #[test]
    fn crashes_have_a_reason() {
        let r = outcome(&stream(&[INIT]), Some(false));
        assert!(matches!(&r.outcome, SessionOutcome::Crash(w) if w.contains("no result line")));
        let r = outcome(&stream(&["not json", "{{"]), Some(true));
        assert!(matches!(&r.outcome, SessionOutcome::Crash(w) if w.contains("unreadable")));
        let err = r#"{"type":"result","subtype":"error_max_turns","is_error":true}"#;
        let r = outcome(&stream(&[INIT, err]), Some(false));
        assert!(matches!(&r.outcome, SessionOutcome::Crash(w) if w.contains("error_max_turns")));
        let r = classify(&stream(&[INIT]), None, true, "", 9, 9000);
        assert!(
            matches!(&r.outcome, SessionOutcome::Crash(w) if w.contains("wall-clock limit of 9 s"))
        );
    }

    #[test]
    fn resolve_program_finds_names_and_paths() {
        let dir = tempfile::tempdir().unwrap();
        let exe = if cfg!(windows) {
            "fakeclaude.exe"
        } else {
            "fakeclaude"
        };
        std::fs::write(dir.path().join(exe), b"").unwrap();
        let path = std::env::join_paths([dir.path()]).unwrap();
        let found = resolve_program("fakeclaude", Some(&path)).unwrap();
        assert_eq!(found, dir.path().join(exe));
        assert!(resolve_program("missing", Some(&path)).is_err());
        assert!(resolve_program("fakeclaude", None).is_err());
        let by_path = dir.path().join("fakeclaude");
        assert_eq!(
            resolve_program(by_path.to_str().unwrap(), None).unwrap(),
            dir.path().join(exe)
        );
    }

    #[test]
    fn lead_args_hold_every_lockdown_flag() {
        let args = lead_args("m", None, Path::new("mcp.json"), None);
        assert!(!args.iter().any(|a| a == "--effort"));
        for flag in [
            "-p",
            "--verbose",
            "--strict-mcp-config",
            "--no-session-persistence",
        ] {
            assert!(args.iter().any(|a| a == flag), "{flag}");
        }
        assert!(!args.iter().any(|a| a == "--bare"));
        assert!(!args.iter().any(|a| a == "--max-budget-usd"));
        let capped = lead_args("m", None, Path::new("mcp.json"), Some(1.5));
        let i = capped.iter().position(|a| a == "--max-budget-usd").unwrap();
        assert_eq!(capped[i + 1], "1.5000");
        let effort = lead_args("m", Some(Effort::Low), Path::new("mcp.json"), None);
        let i = effort.iter().position(|a| a == "--effort").unwrap();
        assert_eq!(effort[i + 1], "low");
    }
}
