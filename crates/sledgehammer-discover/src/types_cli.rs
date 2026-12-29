//! CLI handler for `sledgehammer-discover types`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use sledgehammer_discover::frozen_types::FrozenTypes;
use sledgehammer_discover::member_lists;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::program_types;
use sledgehammer_index::type_list;
use sledgehammer_scan::pe::PeImage;

use super::frozen_cli::Game;

const TYPES_USAGE: &str = "\
Usage: sledgehammer-discover types <program.exe or .dll> [options]
       sledgehammer-discover types (--process <game.exe> | --pid N) [--data-only] [options]

Finds the game's own list of types, as many engines keep one for scripts and saves: every
type with its name and its size, and the name, place and kind of each field.

With a program file it reads the lists that lie in the file as tables, or that its code
builds at start-up. No game runs, and any system will do. Each place is marked as sure or as
a lead, and the functions that the same tables name are listed too.

With --process or --pid it takes one copy of a running game's memory and finds the list
in it. Then it calls the simple functions that types list for scripts, such as \"get armor\",
in the copy, and tells which member each one returns. The game itself is only read, and no
memory is written to disk. Windows only. Load a save first, so that the game has objects of
its types.

With --data-only it copies the game's data once, looks at none of its code, and finds the
list as names with places. The main menu is enough. This also works for a game whose code
is scrambled. Windows only. With a program file it looks only at the lists that stand
ready in the file's data, on any system and with no game running.

Some games keep no names, only a hash of each. Then a name is given when a text of the game
or of --names has that hash, and else as # and the hash, which stays the same after a patch.

No layout is given; every part is found by its structure.

Options:
  --counts              For a program file or --data-only: print only how much was found,
                        without any name
  --data-only           For a running game: read data and no code
  --names <words.txt>   For --data-only: more texts that a hash can stand for, one a line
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
    /// The program file, when no running game is asked for.
    program: Option<PathBuf>,
    counts: bool,
    data_only: bool,
    /// A file with texts that can be names, one in each line.
    names: Option<PathBuf>,
    game: Game,
    find: Vec<String>,
    addresses: Vec<u64>,
    out: Option<PathBuf>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut request = Request::default();
    let mut args = args.iter();
    let mut of_a_game = false;
    let mut of_a_copy = None;
    while let Some(flag) = args.next() {
        if flag == "--json" {
            request.json = true;
            continue;
        }
        if flag == "--counts" {
            request.counts = true;
            continue;
        }
        if flag == "--data-only" {
            request.data_only = true;
            continue;
        }
        if !flag.starts_with("--") {
            if request.program.replace(PathBuf::from(flag)).is_some() {
                return Err(format!("unexpected '{flag}'"));
            }
            continue;
        }
        let value = args.next().ok_or(format!("{flag} needs a value"))?;
        if request.game.option(flag, value)? {
            of_a_game = true;
            if flag == "--copy" {
                of_a_copy = Some("--copy");
            }
            continue;
        }
        match flag.as_str() {
            "--find" if !value.is_empty() => request.find.push(value.clone()),
            "--address" => {
                of_a_game = true;
                of_a_copy = Some("--address");
                request.addresses.push(address(value)?);
            }
            "--names" => request.names = Some(PathBuf::from(value)),
            "--out" => request.out = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if request.counts && request.json {
        return Err("--counts and --json exclude each other".into());
    }
    if request.program.is_some() {
        if of_a_game {
            return Err("give a program file or a running game, not both".into());
        }
    } else if request.counts && !request.data_only {
        return Err("--counts needs a program file or --data-only".into());
    } else {
        request.game.check()?;
    }
    if request.names.is_some() && !request.data_only {
        return Err("--names needs --data-only".into());
    }
    if let (true, Some(flag)) = (request.data_only, of_a_copy) {
        return Err(format!("--data-only and {flag} exclude each other"));
    }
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
        .and_then(|request| match &request.program {
            Some(program) if request.data_only => read_data_of_file(program, &request),
            Some(program) => read(program, &request),
            None if request.data_only => read_data(&request),
            None => find(&request),
        })
        .map_err(|e| format!("types: {e}"))
}

/// Reads the lists in a program file.
fn read(program: &Path, request: &Request) -> Result<ExitCode, String> {
    let start = Instant::now();
    let bytes = std::fs::read(program).map_err(|e| format!("{}: {e}", program.display()))?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    let found = type_list::read(&image, &|line| {
        eprintln!("{:6.1} s  {line}", start.elapsed().as_secs_f32());
    });
    let report = program_types::report(&file_sha256(&bytes), found);
    let nothing = report.types.is_empty() && report.values.is_empty();
    if nothing && report.functions.is_empty() {
        return Err("no list of types found in this program".into());
    }
    if request.json {
        super::print(&report)?;
    } else if request.counts {
        print!("{}", program_types::counts(&report));
    } else {
        print!("{}", program_types::summary(&report, &request.find));
    }
    write(&report, request.out.as_deref())
}

/// Reads the lists that stand in a program file with names or their hashes.
fn read_data_of_file(program: &Path, request: &Request) -> Result<ExitCode, String> {
    let start = Instant::now();
    let tell = |line: String| eprintln!("{:6.1} s  {line}", start.elapsed().as_secs_f32());
    let file = std::fs::read(program).map_err(|e| format!("{}: {e}", program.display()))?;
    let image = PeImage::from_file_bytes(&file).map_err(|e| e.to_string())?;
    let report =
        member_lists::read_file(&image, Some(&words(request)?), &file_sha256(&file), &tell)
            .ok_or("no list of types stands ready in this program; look in the running game")?;
    show_data(&report, request)
}

/// The texts of `--names`.
fn words(request: &Request) -> Result<Vec<String>, String> {
    let Some(path) = &request.names else {
        return Ok(Vec::new());
    };
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.lines().map(str::to_owned).collect())
}

fn show_data(report: &FrozenTypes, request: &Request) -> Result<ExitCode, String> {
    if request.json {
        super::print(report)?;
    } else if request.counts {
        print!("{}", member_lists::counts(report));
    } else {
        print!("{}", program_types::summary(report, &request.find));
    }
    write(report, request.out.as_deref())
}

fn write(report: &FrozenTypes, out: Option<&Path>) -> Result<ExitCode, String> {
    if let Some(path) = out {
        let text = serde_json::to_string(report).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(windows))]
fn read_data(_: &Request) -> Result<ExitCode, String> {
    Err("reading a running game needs Windows".into())
}

/// Reads the list from a running game's data.
#[cfg(windows)]
fn read_data(request: &Request) -> Result<ExitCode, String> {
    use sledgehammer_emu::process::GameData;

    let start = Instant::now();
    let tell = |line: String| eprintln!("{:6.1} s  {line}", start.elapsed().as_secs_f32());
    let data = GameData::take(request.game.find()?).map_err(|e| e.to_string())?;
    let all: usize = data.parts.iter().map(|p| p.bytes.len()).sum();
    tell(format!(
        "{} MB of data copied, {} MB of them could not be read; the game can be closed now",
        all >> 20,
        data.unread >> 20
    ));
    let file = std::fs::read(&data.exe).map_err(|e| format!("reading the program file: {e}"))?;
    let image = PeImage::from_file_bytes(&file).map_err(|e| e.to_string())?;
    let words = words(request)?;
    let report = member_lists::read(&data, &image, Some(&words), &file_sha256(&file), &tell)
        .ok_or("no list of types found in this game's data")?;
    show_data(&report, request)
}

#[cfg(not(windows))]
fn find(_: &Request) -> Result<ExitCode, String> {
    Err("reading a running game needs Windows".into())
}

#[cfg(windows)]
fn find(request: &Request) -> Result<ExitCode, String> {
    use sledgehammer_discover::frozen_types;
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
    write(&report, request.out.as_deref())
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn a_request_can_name_a_program_file() {
        let request = parse(&args("game.exe --find health --counts --out list.json")).unwrap();
        assert_eq!(request.program, Some("game.exe".into()));
        assert_eq!(request.out, Some("list.json".into()));
        assert!(request.counts);
        let request = parse(&args("game.exe --data-only --names words.txt")).unwrap();
        assert!(request.data_only);
        assert_eq!(request.names, Some("words.txt".into()));
    }

    #[test]
    fn a_request_names_one_process() {
        let request = parse(&args(
            "--process game.exe --copy pause --find health --find ammo --address 0x1F0",
        ))
        .unwrap();
        assert_eq!(request.find, ["health", "ammo"]);
        assert_eq!(request.addresses, [0x1F0]);
        let request = parse(&args("--process game.exe --data-only --counts")).unwrap();
        assert!(request.data_only && request.counts);
        for bad in [
            "--json",
            "--find health",
            "--process game.exe --pid 4",
            "--pid four",
            "--pid 4 --copy disk",
            "--pid 4 --address here",
            "--pid 4 --number health=87",
            "--pid 4 stray",
            "--pid 4 --counts",
            "game.exe --pid 4",
            "game.exe --address 1F0",
            "game.exe other.exe",
            "game.exe --counts --json",
            "--counts",
            "--pid 4 --out",
            "--data-only",
            "game.exe --names words.txt",
            "--pid 4 --data-only --copy pause",
            "--pid 4 --data-only --address 1F0",
            "--pid 4 --data-only --counts --json",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
