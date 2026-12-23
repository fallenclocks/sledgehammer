//! CLI handler for `sledgehammer-discover goals watch <marked|status|scan|candidates|write|arm|hits|stop|promote>`.

use std::path::PathBuf;
use std::process::ExitCode;

use serde::Serialize;
use sledgehammer_discover::{
    goals_ops::{GoalWorkspace, GoalWorkspaceConfig},
    live_watch::{WatchClient, WatchPromoteParams, WatchScanParams},
    watch_promote::{WatchKind, WatchValueType},
};

const WATCH_USAGE: &str = "\
Usage: sledgehammer-discover goals watch <action> --project <dir> [options]

Guided live memory scan, hardware watchpoints (`FieldInsn` promotion), and automatic
sibling `struct_slice` fan-out over `sledgehammer-recorder`'s named pipe (hazard-gated).

Actions:
  marked      Do it all from a save file edited to hold unmistakable numbers: search, watch,
              promote (`goals watch marked --help`)
  status      Verify live pipe connection and build SHA-256 match
  scan        Start (`--type u8|i16|i32|i64|f32|f64`) or narrow a memory scan
                --op exact|range|any|changed|unchanged|increased|decreased|increased_by|decreased_by
                [--value N | --min A --max B] [--tolerance T]
  candidates  List remaining candidate addresses and live values [--offset N] [--limit N]
  write       Test-write one address to confirm on-screen change: --addr 0x... --value N [--type T]
  arm         Arm 1-4 hardware watchpoints: --addrs 0x...,0x... [--kind write|access] [--type T]
  hits        Read & record watchpoint hits with decoded instructions and callers
  stop        Disarm active hardware watchpoints
  promote     Verify recorded hit on `--exe`, synthesize `FieldInsn`, mark `ObservedLive`,
              log live replication, and fan out sibling struct fields:
                --goal <id> --insn-rva 0x... --exe <game.exe> [--owner <Class>] [--type T] [--out <file.json>]

Common options:
  --project <dir>       Private Sledgehammer project directory (required)
  --exe <game.exe>      Game executable matching project build (required for `promote` and pack hazard checks)
  --pipe <name>         Named pipe name (default: sledgehammer-live)
  --pack <pack.json>    Engine pack for fail-closed hazard gating (repeatable)
  --title <id>          Explicit title ID for engine-pack hazard matching
  --install <dir>       Game install folder for engine-pack recognition clues
  --redact              Mask RTTI class names and labels in output
  --json                Emit pure JSON output";

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

fn parse_u64_addr(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex address '{raw}'"))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid address '{raw}'"))
    }
}

fn parse_u32_rva(raw: &str) -> Result<u32, String> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|_| format!("invalid hex RVA '{raw}'"))
    } else {
        s.parse::<u32>().map_err(|_| format!("invalid RVA '{raw}'"))
    }
}

pub(crate) fn run_goals_watch(rest: &[String]) -> Result<ExitCode, String> {
    let Some((action, args)) = rest.split_first() else {
        println!("{WATCH_USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    let help = args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"));
    if action == "marked" {
        if help {
            println!("{}", super::marked_cli::MARKED_USAGE);
            return Ok(ExitCode::SUCCESS);
        }
        return super::marked_cli::run_marked(args);
    }
    if help || matches!(action.as_str(), "-h" | "--help" | "help") {
        println!("{WATCH_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut project_dir: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut pipe_name: Option<String> = None;
    let mut packs: Vec<PathBuf> = Vec::new();
    let mut title: Option<String> = None;
    let mut install: Option<PathBuf> = None;
    let mut redact = false;
    let mut value_type: Option<WatchValueType> = None;
    let mut op: Option<String> = None;
    let mut value: Option<f64> = None;
    let mut min_val: Option<f64> = None;
    let mut max_val: Option<f64> = None;
    let mut tolerance: Option<f64> = None;
    let mut offset: usize = 0;
    let mut limit: usize = 40;
    let mut addr: Option<u64> = None;
    let mut addrs: Vec<u64> = Vec::new();
    let mut watch_kind = WatchKind::Write;
    let mut goal_id: Option<String> = None;
    let mut insn_rva: Option<u32> = None;
    let mut owner_override: Option<String> = None;
    let mut out_filename: Option<String> = None;
    let mut _json_flag = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("goals watch: --project needs a directory path")?,
                ));
            }
            "--exe" => {
                i += 1;
                exe_path = Some(PathBuf::from(
                    args.get(i).ok_or("goals watch: --exe needs a file path")?,
                ));
            }
            "--pipe" => {
                i += 1;
                pipe_name = Some(
                    args.get(i)
                        .ok_or("goals watch: --pipe needs a pipe name")?
                        .clone(),
                );
            }
            "--pack" => {
                i += 1;
                packs.push(PathBuf::from(
                    args.get(i).ok_or("goals watch: --pack needs a file path")?,
                ));
            }
            "--title" => {
                i += 1;
                title = Some(
                    args.get(i)
                        .ok_or("goals watch: --title needs a title ID")?
                        .clone(),
                );
            }
            "--install" => {
                i += 1;
                install = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("goals watch: --install needs a directory path")?,
                ));
            }
            "--redact" => redact = true,
            "--type" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --type needs u8|i16|i32|i64|f32|f64")?;
                value_type = Some(WatchValueType::parse(raw)?);
            }
            "--op" => {
                i += 1;
                op = Some(
                    args.get(i)
                        .ok_or("goals watch: --op needs a scan filter")?
                        .clone(),
                );
            }
            "--value" => {
                i += 1;
                let raw = args.get(i).ok_or("goals watch: --value needs a number")?;
                value = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --value '{raw}'"))?,
                );
            }
            "--min" => {
                i += 1;
                let raw = args.get(i).ok_or("goals watch: --min needs a number")?;
                min_val = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --min '{raw}'"))?,
                );
            }
            "--max" => {
                i += 1;
                let raw = args.get(i).ok_or("goals watch: --max needs a number")?;
                max_val = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --max '{raw}'"))?,
                );
            }
            "--tolerance" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --tolerance needs a number")?;
                tolerance = Some(
                    raw.parse::<f64>()
                        .map_err(|_| format!("invalid --tolerance '{raw}'"))?,
                );
            }
            "--offset" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --offset needs an integer")?;
                offset = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --offset '{raw}'"))?;
            }
            "--limit" => {
                i += 1;
                let raw = args.get(i).ok_or("goals watch: --limit needs an integer")?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit '{raw}'"))?;
            }
            "--addr" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --addr needs a hex address")?;
                let parsed = parse_u64_addr(raw)?;
                addr = Some(parsed);
                addrs.push(parsed);
            }
            "--addrs" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --addrs needs comma-separated hex addresses")?;
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    addrs.push(parse_u64_addr(part)?);
                }
            }
            "--kind" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --kind needs write or access")?;
                watch_kind = match raw.trim().to_ascii_lowercase().as_str() {
                    "write" => WatchKind::Write,
                    "access" => WatchKind::Access,
                    other => {
                        return Err(format!(
                            "goals watch: unknown --kind '{other}' (expected write or access)"
                        ))
                    }
                };
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(
                    args.get(i)
                        .ok_or("goals watch: --goal needs a goal ID")?
                        .clone(),
                );
            }
            "--insn-rva" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or("goals watch: --insn-rva needs a hex RVA")?;
                insn_rva = Some(parse_u32_rva(raw)?);
            }
            "--owner" => {
                i += 1;
                owner_override = Some(
                    args.get(i)
                        .ok_or("goals watch: --owner needs a class name")?
                        .clone(),
                );
            }
            "--out" => {
                i += 1;
                out_filename = Some(
                    args.get(i)
                        .ok_or("goals watch: --out needs a .json filename inside <project>/live/")?
                        .clone(),
                );
            }
            "--json" => _json_flag = true,
            other => return Err(format!("goals watch {action}: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals watch: requires --project <dir>")?;
    let mut cfg = GoalWorkspaceConfig::offline(project_dir);
    cfg.exe_path = exe_path;
    cfg.redact = redact;
    cfg.packs = packs;
    cfg.title = title;
    cfg.install = install;
    let mut ws = GoalWorkspace::open(cfg)?;
    let mut client = WatchClient::open(&mut ws, pipe_name)?;

    let out = match action.as_str() {
        "status" => client.status()?,
        "scan" => {
            let op = op.ok_or("goals watch scan: requires --op <filter>")?;
            let range = match (min_val, max_val) {
                (Some(lo), Some(hi)) => Some((lo, hi)),
                (None, None) => None,
                _ => return Err("goals watch scan: pass both --min and --max for --op range".into()),
            };
            client.scan(&WatchScanParams {
                value_type,
                op,
                value,
                range,
                tolerance,
            })?
        }
        "candidates" => client.candidates(offset, limit)?,
        "write" => {
            let target_addr = addr.ok_or("goals watch write: requires --addr <0x...>")?;
            let val = value.ok_or("goals watch write: requires --value <number>")?;
            client.write(target_addr, val, value_type)?
        }
        "arm" => client.arm(&addrs, watch_kind, value_type)?,
        "hits" => client.hits()?,
        "stop" | "unwatch" => client.stop()?,
        "promote" => {
            let gid = goal_id.ok_or("goals watch promote: requires --goal <id>")?;
            let insn = insn_rva.ok_or("goals watch promote: requires --insn-rva <0x...>")?;
            client.promote(&WatchPromoteParams {
                goal_id: gid,
                insn_rva: insn,
                owner_override,
                value_type_override: value_type,
                out_filename,
            })?
        }
        other => {
            return Err(format!(
                "goals watch: unknown action '{other}' (expected marked, status, scan, candidates, write, arm, hits, stop, or promote)"
            ))
        }
    };

    print_json(&out)?;
    Ok(ExitCode::SUCCESS)
}
