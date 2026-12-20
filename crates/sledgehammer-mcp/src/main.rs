//! `sledgehammer-mcp <game.exe> [--names <names.json>] [--recordings <dir>]
//! [--harvest <harvest.json>] [--trace <file.shtrace>]... [--live-pipe <name>] [--project <dir>]
//! [--free-play] [--directions <directions.json>]`: an MCP server on stdio.
//!
//! `--recordings` (normally the self-test bundle's `local\selftest`) loads every trace
//! and in-game harvest of this EXE build found under the folder at startup and merges
//! the harvests; files of other builds are skipped and listed in `overview`.
//!
//! `--harvest` loads a harvest taken inside the running game (the self-test `record`
//! scenario writes one) in place of a harvest of the EXE file, for EXEs whose code is
//! protected on disk.
//!
//! `--live-pipe` names the recorder's live-link pipe, if not the default
//! `sledgehammer-live` (the `live_*` tools).
//!
//! `--pack <pack.json>` (repeatable) names engine packs. When one recognises the EXE
//! and its hazards refuse discovery probes in that game (or the pack does not list the
//! title), every `live_*` tool is refused with the reason. `--title <id>` names the
//! title when the EXE's file name does not; `--install <dir>` adds the game folder's
//! files to the recognition signals.
//!
//! `--free-play` lets the model send play scripts of its own into the game
//! (`live_play`) during an AI session, which only the developer can start
//! (`Record-<game>.cmd -AiSession`). Without it the model can look
//! (`live_screenshot`), read the growing trace (`live_trace`) and end the session
//! (`live_end`), and sends no input.
//!
//! `--directions <directions.json>` binds the run directions of this game (see
//! `sledgehammer_discover::run_directions`) and adds the `session_*` tools: in an AI
//! session the model then sends only the actions the directions list, one at a time,
//! each from the state it last confirmed on a picture, and every action is written
//! to a private journal under `.sledgehammer-local\`. Directions that name an engine
//! pack need that pack with `--pack`; a game whose pack refuses discovery probes
//! gets no session, and the server does not start.
//!
//! `--project` attaches a discovery project of the same build (from
//! `sledgehammer-discover run`) and adds the paged evidence tools.
//!
//! Point an MCP client (Claude Code, Claude Desktop, any MCP host) at this command. The
//! name book is loaded from and saved to `--names` after every accepted proposal.

mod activity;

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{json, Value};
use sledgehammer_mcp::Session;

const USAGE: &str =
    "usage: sledgehammer-mcp <game.exe> [--names <names.json>] [--recordings <dir>] [--harvest <harvest.json>] [--trace <file.shtrace>]... [--live-pipe <name>] [--project <dir>] [--pack <pack.json>]... [--title <id>] [--install <dir>] [--free-play] [--directions <directions.json>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|v| v == "--game-dir") {
        return match sledgehammer_mcp::game::GameServer::launch(&args) {
            Ok(Some(mut server)) => serve(|msg| server.handle(msg).into_iter().collect()),
            Ok(None) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if args.first().is_some_and(|v| v == "--research-only") {
        return match activity::research(&args[1..]) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        };
    }
    if args.first().is_some_and(|v| v == "--assistant-project") {
        return match sledgehammer_mcp::assistant::launch(&args[1..]) {
            Ok(Some(server)) => activity::assistant(server),
            Ok(None) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }
    if args.first().is_some_and(|v| v == "--goals-project") {
        return match sledgehammer_mcp::goals_server::launch(&args[1..]) {
            Ok(Some(server)) => activity::goals(server),
            Ok(None) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let mut exe = None;
    let mut names = None;
    let mut traces = Vec::new();
    let mut harvest = None;
    let mut recordings: Option<PathBuf> = None;
    let mut live_pipe: Option<String> = None;
    let mut project: Option<PathBuf> = None;
    let mut packs: Vec<String> = Vec::new();
    let mut title: Option<String> = None;
    let mut install: Option<PathBuf> = None;
    let mut free_play = false;
    let mut directions: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--names" => names = it.next().map(PathBuf::from),
            "--harvest" => harvest = it.next().cloned(),
            "--recordings" => recordings = it.next().map(PathBuf::from),
            "--live-pipe" => live_pipe = it.next().cloned(),
            "--project" => project = it.next().map(PathBuf::from),
            "--pack" => {
                if let Some(p) = it.next() {
                    packs.push(p.clone());
                }
            }
            "--title" => title = it.next().cloned(),
            "--install" => install = it.next().map(PathBuf::from),
            "--free-play" => free_play = true,
            "--directions" => {
                // Never a server that quietly has no directions: with --free-play it
                // would let the model write its own input.
                let Some(path) = it.next() else {
                    eprintln!("error: --directions needs the path of a directions file\n{USAGE}");
                    return ExitCode::from(1);
                };
                directions = Some(path.clone());
            }
            "--trace" => {
                if let Some(t) = it.next() {
                    traces.push(t.clone());
                }
            }
            "-h" | "--help" => {
                eprintln!("{USAGE}");
                eprintln!("       {}", sledgehammer_mcp::game::USAGE);
                eprintln!("       sledgehammer-mcp --goals-project <dir> [--exe <game.exe>] [--redact] [--live [--live-pipe <name>] [--free-play]] [--pack <pack.json>]... [--directions <directions.json>] [--title <id>] [--install <dir>] [--autopilot <run-dir>] [--desktop-activity codex|claude|antigravity|local-check] [--describe | --client-config codex|claude|antigravity]");
                eprintln!("       sledgehammer-mcp --assistant-project <dir> [--pin <digest> [--desktop-activity codex|claude|antigravity|local-check]] [--describe | --client-config codex|claude|antigravity]");
                eprintln!("       sledgehammer-mcp --research-only [--desktop-activity codex|claude|antigravity] --project <dir> [--recordings <dir> (--differential|--comparison) <plan.json>] [--patch-report <report.json>] [--struct-diff <diff.json>] [--object-graph <graph.json>]");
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
    if let Some(dir) = project {
        if let Err(e) = session.attach_project(dir, bytes.clone()) {
            eprintln!("error: --project: {e}");
            return ExitCode::from(1);
        }
    }
    if let Some(name) = live_pipe {
        session.set_live_link(sledgehammer_mcp::pipe_link(name));
    }
    if free_play {
        session.allow_free_play();
    }
    let mut loaded = Vec::new();
    for p in &packs {
        match std::fs::read(p)
            .map_err(|e| e.to_string())
            .and_then(|b| sledgehammer_discover::engine_pack::Pack::parse(&b))
        {
            Ok(pack) => loaded.push(pack),
            Err(e) => {
                eprintln!("error: --pack {p}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    let exe_name = std::path::Path::new(&exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    if !loaded.is_empty() {
        if let Err(e) =
            session.apply_pack_hazards(&loaded, &exe_name, title.as_deref(), install.as_deref())
        {
            eprintln!("error: --pack: {e}");
            return ExitCode::from(1);
        }
        if let Some(why) = session.probes_refused() {
            let why = why.to_owned();
            session.add_note(why);
        }
    }
    // After the packs: their hazards decide whether a session may run at all.
    if let Some(path) = &directions {
        match std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| session.direct(&b, &exe_name, &loaded))
        {
            Ok(warnings) => {
                for w in warnings {
                    eprintln!("sledgehammer-mcp: --directions: {w}");
                    session.add_note(w);
                }
            }
            Err(e) => {
                eprintln!("error: --directions {path}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    // Harvests: the one given, then every one under --recordings, merged.
    let mut merged: Option<sledgehammer_discover::live::Harvest> = None;
    if let Some(path) = &harvest {
        let loaded = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|b| {
                serde_json::from_slice::<sledgehammer_discover::live::Harvest>(&b)
                    .map_err(|e| format!("not a harvest file: {e}"))
            })
            .and_then(|h| h.check(session.exe_sha256()).map(|()| h));
        match loaded {
            Ok(h) => merged = Some(h),
            Err(e) => {
                eprintln!("error: {path}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Some(dir) = &recordings {
        let found = sledgehammer_mcp::scan_recordings(dir, session.exe_sha256());
        eprintln!(
            "sledgehammer-mcp: {}: {} trace(s), {} harvest file(s), {} skipped",
            dir.display(),
            found.traces.len(),
            found.harvest_files,
            found.skipped.len()
        );
        for note in found.skipped {
            session.add_note(note);
        }
        if let Some(h) = found.harvest {
            match &mut merged {
                Some(m) => {
                    if let Err(e) = m.merge(h) {
                        eprintln!("error: {e}");
                        return ExitCode::from(1);
                    }
                }
                None => merged = Some(h),
            }
        }
        for (label, t) in found.traces {
            if let Err(e) = session.add_trace(&label, t) {
                session.add_note(e);
            }
        }
    }
    if let Some(h) = merged {
        if let Err(e) = session.use_harvest(h) {
            eprintln!("error: {e}");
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

    serve(|m| {
        let mut out: Vec<Value> = session.handle(m).into_iter().collect();
        out.extend(session.take_notifications());
        out
    })
}

/// Reads one JSON-RPC message per line and writes what `handle` answers: the reply,
/// if the message was a request, then any notifications it caused.
fn serve(mut handle: impl FnMut(&Value) -> Vec<Value>) -> ExitCode {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let replies = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&msg),
            Err(e) => vec![json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": { "code": -32700, "message": format!("parse error: {e}") }
            })],
        };
        for reply in replies {
            if writeln!(stdout, "{reply}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                return ExitCode::SUCCESS;
            }
        }
    }
    ExitCode::SUCCESS
}
