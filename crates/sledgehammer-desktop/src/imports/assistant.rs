use super::{text, validate, Project, Request, Results, Scope, SCHEMA};
use crate::data::assistant_scope;
use serde_json::{json, Value};
use sledgehammer_discover::{
    activity::{self, Client, Outcome, Session, Tool},
    naming::file_sha256,
};
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
pub(super) fn load(q: &Request, p: &Project, scope: Option<&Scope>) -> Result<Results, String> {
    let client = q.input.as_str();
    if !(matches!(client, "codex" | "claude" | "antigravity")
        || (client == "local-check" && q.options.desktop_activity))
    {
        return Err("Select codex, claude or antigravity".into());
    }
    let exe = std::env::current_exe()
        .map_err(|_| INVALID)?
        .with_file_name(format!("sledgehammer-mcp{}", std::env::consts::EXE_SUFFIX));
    let root = std::path::absolute(&q.root).map_err(|_| INVALID)?;
    let run = |args: &[&str], input: Option<&str>| {
        let mut command = Command::new(&exe);
        command.arg("--assistant-project").arg(&root).args(args);
        assistant_scope(scope)?;
        let output = invoke(command, input)?;
        assistant_scope(scope)?;
        Ok::<_, String>(output)
    };
    let info: Value = serde_json::from_str(&run(&["--describe"], None)?).map_err(|_| INVALID)?;
    let pin = validate(&info, p)?;
    let mut args = vec!["--pin", pin];
    if q.options.desktop_activity {
        args.extend(["--desktop-activity", client]);
    }
    if client == "local-check" {
        let scope = scope.ok_or("Reload the saved project before checking activity.")?;
        let before = activity::read(scope).map_err(|_| STORAGE)?;
        let started = activity::now_ms();
        let reply = run(&args, Some(REQUESTS))?;
        let id = verify(&reply, &info)?;
        let sessions = activity::read(scope).map_err(|_| STORAGE)?;
        verify_session(&sessions, &id, &before, started)?;
        return Ok(Results {
            headline: "Local check passed".into(),
            note: concat!(
                "Desktop verified the local MCP evidence request and its activity record. ",
                "No external client or provider was contacted."
            )
            .into(),
            ..Default::default()
        });
    }
    let args_json = json!(["--assistant-project", root]);
    let mut expected_args = args_json.as_array().unwrap().clone();
    expected_args.extend(args.iter().map(|v| json!(v)));
    args.extend(["--client-config", client]);
    let config = run(&args, None)?;
    let args = Value::Array(expected_args);
    let expected = if client == "codex" {
        format!(
            "[mcp_servers.sledgehammer_research]\ncommand = {}\nargs = {args}",
            json!(exe)
        )
    } else if client == "antigravity" {
        json!({"mcpServers":{"sledgehammer_research":{"command":exe,"args":args}}}).to_string()
    } else {
        json!({"mcpServers":{"sledgehammer_research":{"type":"stdio","command":exe,"args":args}}})
            .to_string()
    };
    if config.trim() != expected {
        return Err("Unexpected assistant configuration".into());
    }
    let version = text(&info, "version")?;
    let mode = text(&info, "mode")?;
    let source = text(&info, "sourceRevision")?;
    Ok(Results {
        headline: format!("{client}   ·   Read-only project access"),
        note: format!(
            "sledgehammer-mcp {version}   ·   {mode}\n\
            Source revision   {source}\n\
            Schema digest   {SCHEMA}\n\
            Allowed tools   explain_evidence and next_experiment\n\
            Project pin   {pin}\n\
            Review the local paths before copying. Refresh after a project change."
        ),
        rows: vec![("Client configuration".into(), config)],
        total: 1,
        ..Default::default()
    })
}

const INVALID: &str =
    "Unexpected MCP response. Install matching Desktop and MCP builds and reload the project.";
const UNAVAILABLE: &str = concat!(
    "The helper returned no activity ID. Wait for other checks to finish, then retry. ",
    "If this persists, check local storage permissions and install matching builds."
);
const STORAGE: &str =
    "Cannot read local activity. Check your activity directory permissions and retry.";
const REQUESTS: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"sledgehammer-desktop","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"explain_evidence","arguments":{"limit":1}}}
"#;

fn verify_session(
    sessions: &[Session],
    id: &str,
    before: &[Session],
    started: u64,
) -> Result<(), String> {
    let mut matches = sessions.iter().filter(|s| s.id == id);
    let session = matches
        .next()
        .ok_or("The activity record is missing. Check local storage permissions and retry.")?;
    if matches.next().is_some() || !fresh(session, id, before, started) {
        return Err(
            "Expected a unique, newly completed evidence check. Reload the project and retry."
                .into(),
        );
    }
    Ok(())
}

fn fresh(s: &Session, id: &str, before: &[Session], started: u64) -> bool {
    s.id == id
        && s.client == Client::LocalCheck
        && s.closed
        && s.active.is_none()
        && !before.iter().any(|old| old.id == s.id)
        && s.recent.first().is_some_and(|c| {
            c.finished_ms >= started
                && c.tool == Tool::ExplainEvidence
                && c.outcome == Outcome::Succeeded
        })
}

fn activity_id(init: &Value) -> Result<String, String> {
    let id = init["_meta"]
        .get("sledgehammerActivityId")
        .ok_or(UNAVAILABLE)?;
    id.as_str()
        .filter(|s| {
            s.len() == 16
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        })
        .map(str::to_owned)
        .ok_or_else(|| INVALID.into())
}

fn verify(reply: &str, info: &Value) -> Result<String, String> {
    let mut lines = reply.lines();
    let mut response = |id: u64| -> Result<Value, String> {
        let mut msg: Value =
            serde_json::from_str(lines.next().ok_or(INVALID)?).map_err(|_| INVALID)?;
        if msg["jsonrpc"] != "2.0"
            || msg["id"] != id
            || msg.get("error").is_some()
            || !msg["result"].is_object()
            || msg["result"].get("isError").is_some_and(|v| v != false)
        {
            return Err(INVALID.into());
        }
        Ok(msg["result"].take())
    };
    let init = response(1)?;
    let list = response(2)?;
    let result = response(3)?;
    let data = &result["structuredContent"];
    if lines.next().is_some()
        || init["protocolVersion"] != "2025-06-18"
        || init["serverInfo"] != *info
        || file_sha256(list["tools"].to_string().as_bytes()) != SCHEMA
        || ["build", "revision", "pin", "import_sha256"]
            .iter()
            .any(|key| data[key] != info[key])
        || !data["subjects"].as_array().is_some_and(|a| a.len() <= 1)
    {
        return Err(INVALID.into());
    }
    activity_id(&init)
}

fn invoke(mut cmd: Command, input: Option<&str>) -> Result<String, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let cap = if input.is_some() { 1 << 20 } else { 65536 };
    let mut child = cmd
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Install the matching sledgehammer-mcp next to Desktop.")?;
    let stdout = child.stdout.take().expect("piped stdout");
    let reader = thread::spawn(move || {
        let mut out = String::new();
        stdout.take(cap + 1).read_to_string(&mut out).map(|_| out)
    });
    let writer = input.map(|text| {
        let mut stdin = child.stdin.take().expect("piped stdin");
        let message = text.to_owned();
        thread::spawn(move || stdin.write_all(message.as_bytes()))
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                return Err(
                    "MCP refused this snapshot. Check the installation and reload the project."
                        .into(),
                )
            }
            Ok(Some(_))
                if reader.is_finished()
                    && writer.as_ref().is_none_or(thread::JoinHandle::is_finished) =>
            {
                break
            }
            Ok(_) if start.elapsed() < Duration::from_secs(60) => {
                thread::sleep(Duration::from_millis(25))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(
                    "MCP did not respond in time. Check the installation and retry.".into(),
                );
            }
        }
    }
    if let Some(writer) = writer {
        writer.join().ok().and_then(Result::ok).ok_or(INVALID)?;
    }
    reader
        .join()
        .ok()
        .and_then(Result::ok)
        .filter(|out| out.len() <= cap as usize)
        .ok_or_else(|| INVALID.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn requires_new_successful_local_session() {
        let mut session = Session {
            id: "1".repeat(16),
            client: Client::LocalCheck,
            closed: true,
            active: None,
            updated_ms: 10,
            recent: vec![activity::Completion {
                tool: Tool::ExplainEvidence,
                outcome: Outcome::Succeeded,
                finished_ms: 10,
                elapsed_ms: 2,
            }],
        };
        assert!(fresh(&session, &session.id, &[], 8));
        assert!(verify_session(&[session.clone(), session.clone()], &session.id, &[], 8).is_err());
        assert!(verify_session(&[], &session.id, &[], 8).is_err());
        session.closed = false;
        assert!(!fresh(&session, &session.id, &[], 8));
        session.closed = true;
        assert!(!fresh(
            &session,
            &session.id,
            std::slice::from_ref(&session),
            8
        ));
        assert!(!fresh(&session, &session.id, &[], 11));
        assert!(!fresh(&session, "2222222222222222", &[], 8));
        session.client = Client::Claude;
        assert!(!fresh(&session, &session.id, &[], 8));
        session.client = Client::LocalCheck;
        session.recent[0].outcome = Outcome::Refused;
        assert!(!fresh(&session, &session.id, &[], 8));
    }

    #[test]
    fn validates_session_metadata() {
        let metadata = |id: &str| json!({"_meta":{"sledgehammerActivityId":id}});
        assert_eq!(activity_id(&json!({})).unwrap_err(), UNAVAILABLE);
        for id in [
            "",
            "ab",
            "AAAAAAAAAAAAAAAA",
            "aaaaaaaaaaaaaaaaa",
            "g000000000000000",
        ] {
            assert_eq!(activity_id(&metadata(id)).unwrap_err(), INVALID);
        }
        let id = "0123456789abcdef";
        assert_eq!(activity_id(&metadata(id)).unwrap(), id);
    }

    #[test]
    fn rejects_invalid_rpc_without_echoing_output() {
        for invalid in [
            "private text",
            r#"{"jsonrpc":"2.0","id":1,"result":{"isError":true}}"#,
            r#"{"jsonrpc":"2.0","id":2,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"message":"private"}}"#,
        ] {
            assert_eq!(verify(invalid, &Value::Null).unwrap_err(), INVALID);
        }
    }
}
