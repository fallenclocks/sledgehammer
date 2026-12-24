//! CLI handler for `sledgehammer-discover types`.

use std::path::PathBuf;
use std::process::ExitCode;

use super::frozen_cli::Game;

const TYPES_USAGE: &str = "\
Usage: sledgehammer-discover types (--process <game.exe> | --pid N) [options]

Takes one copy of a running game's memory and finds the game's own list of types in it, as
many engines keep one for scripts and saves: every type with its name, its size, and the
name, place and kind of each field. Then it calls the simple functions that types list for
scripts, such as \"get armor\", in the copy, and tells which member each one returns. No
layout is given; every part is found by its structure. The game itself is only read, and no
memory is written to disk. Windows only.

Load a save first, so that the game has objects of its types.

Options:
  --process <game.exe>  The running game, by the name of its program file
  --pid <N>             The same by process ID
  --copy <how>          auto (default), clone (the game plays on), or pause (the game stands
                        still for the copy)
  --find <text>         Show the types, fields and functions with this in their name
                        (repeatable)
  --address <hex>       Show what this address of the running game is part of (repeatable)
  --out <report.json>   Write the report (sledgehammer.frozen-types/1); keep it private
  --json                Print the report instead of a summary";

/// What the command line asked for.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Default)]
struct Request {
    game: Game,
    find: Vec<String>,
    addresses: Vec<u64>,
    out: Option<PathBuf>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut request = Request::default();
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        if flag == "--json" {
            request.json = true;
            continue;
        }
        if !flag.starts_with("--") {
            return Err(format!("unexpected '{flag}'"));
        }
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        if request.game.option(flag, value)? {
            continue;
        }
        match flag.as_str() {
            "--find" if !value.is_empty() => request.find.push(value.clone()),
            "--address" => request.addresses.push(address(value)?),
            "--out" => request.out = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    request.game.check()?;
    Ok(request)
}

fn address(text: &str) -> Result<u64, String> {
    let digits = text.strip_prefix("0x").or(text.strip_prefix("0X"));
    u64::from_str_radix(digits.unwrap_or(text), 16)
        .map_err(|_| format!("--address needs a hexadecimal number, not '{text}'"))
}

pub(crate) fn run_types(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{TYPES_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(|request| find(&request))
        .map_err(|e| format!("types: {e}"))
}

#[cfg(not(windows))]
fn find(_: &Request) -> Result<ExitCode, String> {
    Err("reading a running game needs Windows".into())
}

#[cfg(windows)]
fn find(request: &Request) -> Result<ExitCode, String> {
    use sledgehammer_discover::{frozen_types, naming::file_sha256};
    use sledgehammer_emu::frozen::{types, World};

    let (copy, copied_by) = request.game.take()?;
    let world = World::new(&copy)?;
    let list = types::find(&world, &|line| eprintln!("{line}"))?;
    let exe = std::fs::read(copy.exe()).map_err(|e| format!("reading the program file: {e}"))?;
    let build = file_sha256(&exe);
    let report = frozen_types::report(world.base, &build, copied_by, &list, &request.addresses);
    // Printed first: a bad path must not cost the result.
    if request.json {
        super::print(&report)?;
    } else {
        print!("{}", frozen_types::summary(&report, &request.find));
    }
    if let Some(path) = &request.out {
        let text = serde_json::to_string(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn a_request_names_one_process() {
        let request = parse(&args(
            "--process game.exe --copy pause --find health --find ammo --address 0x1F0",
        ))
        .unwrap();
        assert_eq!(request.find, ["health", "ammo"]);
        assert_eq!(request.addresses, [0x1F0]);
        for bad in [
            "--json",
            "--find health",
            "--process game.exe --pid 4",
            "--pid four",
            "--pid 4 --copy disk",
            "--pid 4 --address here",
            "--pid 4 --number health=87",
            "--pid 4 stray",
            "--pid 4 --out",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
