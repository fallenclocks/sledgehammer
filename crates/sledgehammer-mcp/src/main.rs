//! `sledgehammer-mcp <game.exe> [--names <names.json>] [--harvest <harvest.json>]
//! [--trace <file.shtrace>]...`: an MCP server on stdio.
//!
//! `--harvest` loads a harvest taken inside the running game (the self-test `record`
//! scenario writes one) in place of a harvest of the EXE file, for EXEs whose code is
//! protected on disk.
//!
//! Point an MCP client (Claude Code, Claude Desktop, any MCP host) at this command. The
//! name book is loaded from and saved to `--names` after every accepted proposal.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{json, Value};
use sledgehammer_mcp::Session;

const USAGE: &str =
    "usage: sledgehammer-mcp <game.exe> [--names <names.json>] [--harvest <harvest.json>] [--trace <file.shtrace>]...";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut exe = None;
    let mut names = None;
    let mut traces = Vec::new();
    let mut harvest = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--names" => names = it.next().map(PathBuf::from),
            "--harvest" => harvest = it.next().cloned(),
            "--trace" => {
                if let Some(t) = it.next() {
                    traces.push(t.clone());
                }
            }
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ if exe.is_none() && !a.starts_with("--") => exe = Some(a.clone()),
            _ => {
                eprintln!("error: unexpected argument {a}\n{USAGE}");
                return ExitCode::from(1);
            }
        }
    }
    let Some(exe) = exe else {
        eprintln!("{USAGE}");
        return ExitCode::from(1);
    };
    let bytes = match std::fs::read(&exe) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: {exe}: {e}");
            return ExitCode::from(1);
        }
    };
    let mut session = match Session::open(&bytes, names) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(path) = &harvest {
        let loaded = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                serde_json::from_slice::<sledgehammer_discover::live::Harvest>(&b)
                    .map_err(|e| format!("not a harvest file: {e}"))
            })
            .and_then(|h| session.use_harvest(h));
        if let Err(e) = loaded {
            eprintln!("error: {path}: {e}");
            return ExitCode::from(1);
        }
    }
    for path in &traces {
        let loaded = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| sledgehammer_trace::Trace::read(&b).map_err(|e| e.to_string()))
            .and_then(|t| session.add_trace(path, t));
        if let Err(e) = loaded {
            eprintln!("error: {path}: {e}");
            return ExitCode::from(1);
        }
    }
    eprintln!(
        "sledgehammer-mcp: ready, {} functions named by rules",
        session.names().names.len()
    );

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => session.handle(&msg),
            Err(e) => Some(json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            })),
        };
        if let Some(reply) = reply {
            if writeln!(stdout, "{reply}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                break;
            }
        }
    }
    ExitCode::SUCCESS
}
