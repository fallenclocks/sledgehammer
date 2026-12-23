//! CLI handler for `sledgehammer-discover frozen`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use sledgehammer_emu::frozen::hunt::Limits;
use sledgehammer_emu::frozen::survey::Number;

const FROZEN_USAGE: &str = "\
Usage: sledgehammer-discover frozen (--process <game.exe> | --pid N) --number <name>=<value> ...

Takes one copy of a running game's memory, calls every function of the game in that copy,
and lists the ones that add to the numbers on the screen, subtract from them or set them.
The game itself is only read, and no memory is written to disk. Windows only.

Pause the game on a screen that shows its numbers and pass each one as it is shown. Two or
more numbers that belong to the player find the player; unusual ones (87, not 100) and a
health below its maximum work best.

Options:
  --process <game.exe>  The running game, by the name of its program file
  --pid <N>             The same by process ID
  --number <name=value> A whole number from the screen, such as health=87 (repeatable)
  --copy <how>          auto (default), clone (the game plays on), or pause (the game stands
                        still for the copy)
  --minutes <N>         Stop after about this long and report what was tried (default 30)
  --out <report.json>   Write the report (sledgehammer.frozen-hunt/1); keep it private
  --json                Print the report instead of a summary";

/// What the command line asked for.
#[cfg_attr(not(windows), allow(dead_code))]
struct Request {
    process: Option<String>,
    pid: Option<u32>,
    numbers: Vec<Number>,
    copy: String,
    limits: Limits,
    out: Option<PathBuf>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut request = Request {
        process: None,
        pid: None,
        numbers: Vec::new(),
        copy: "auto".into(),
        limits: Limits::default(),
        out: None,
        json: false,
    };
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        if flag == "--json" {
            request.json = true;
            continue;
        }
        let mut value = || args.next().ok_or(format!("frozen: {flag} needs a value"));
        match flag.as_str() {
            "--process" => request.process = Some(value()?.clone()),
            "--pid" => {
                request.pid = Some(
                    value()?
                        .parse()
                        .map_err(|_| "frozen: --pid needs a number")?,
                );
            }
            "--number" => request.numbers.push(number(value()?)?),
            "--copy" => {
                request.copy.clone_from(value()?);
                if !matches!(request.copy.as_str(), "auto" | "clone" | "pause") {
                    return Err("frozen: --copy is auto, clone or pause".into());
                }
            }
            "--minutes" => {
                let minutes: u64 = value()?
                    .parse()
                    .ok()
                    .filter(|m| (1..=600).contains(m))
                    .ok_or("frozen: --minutes needs a number from 1 to 600")?;
                request.limits.time = Duration::from_secs(minutes * 60);
            }
            "--out" => request.out = Some(PathBuf::from(value()?)),
            other => return Err(format!("frozen: unknown option '{other}'")),
        }
    }
    if request.process.is_some() == request.pid.is_some() {
        return Err("frozen: pass either --process or --pid".into());
    }
    if request.numbers.is_empty() {
        return Err("frozen: pass at least one --number from the screen".into());
    }
    Ok(request)
}

fn number(text: &str) -> Result<Number, String> {
    let (name, value) = text
        .split_once('=')
        .filter(|(name, _)| !name.is_empty())
        .ok_or_else(|| format!("frozen: '{text}' is not name=value"))?;
    let value: String = value.chars().filter(|c| !matches!(c, ',' | ' ')).collect();
    let value = value
        .parse()
        .ok()
        .filter(|v| (1..=i32::MAX as u32).contains(v))
        .ok_or_else(|| format!("frozen: '{text}' needs a whole number above 0"))?;
    Ok(Number {
        name: name.into(),
        value,
    })
}

pub(crate) fn run_frozen(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{FROZEN_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    hunt(&parse(args)?)
}

#[cfg(not(windows))]
fn hunt(_: &Request) -> Result<ExitCode, String> {
    Err("frozen: reading a running game needs Windows".into())
}

#[cfg(windows)]
fn hunt(request: &Request) -> Result<ExitCode, String> {
    use sledgehammer_discover::{frozen, naming::file_sha256};
    use sledgehammer_emu::frozen::{hunt::hunt, survey::survey, World};
    use sledgehammer_emu::process::{find, Copying, FrozenProcess};

    let pid = match (&request.process, request.pid) {
        (Some(name), _) => match find(name)?.as_slice() {
            [pid] => *pid,
            [] => return Err(format!("frozen: {name} is not running")),
            many => {
                return Err(format!(
                    "frozen: {} processes are called {name}; pass one of {many:?} as --pid",
                    many.len()
                ))
            }
        },
        (None, pid) => pid.ok_or("frozen: no process")?,
    };
    let how = match request.copy.as_str() {
        "clone" => Some(Copying::Clone),
        "pause" => Some(Copying::Pause),
        _ => None,
    };
    let copy = FrozenProcess::take(pid, how).map_err(|e| format!("frozen: {e}"))?;
    let copied_by = match copy.copying() {
        Copying::Clone => "clone",
        Copying::Pause => "pause",
    };
    if let Some(why) = &copy.no_clone {
        eprintln!("{why}, so the game stood still while its memory was copied");
    }
    eprintln!("copy taken; the game is free again");
    let world = World::new(&copy).map_err(|e| format!("frozen: {e}"))?;
    let found = survey(&world, &request.numbers);
    for (n, places) in request.numbers.iter().zip(&found.places) {
        eprintln!("{} {}: in {places} places", n.name, n.value);
    }
    if found.cells.is_empty() {
        return Err(
            "frozen: these numbers do not lead to the player. Check that they are on the screen \
             now, and add more of them"
                .into(),
        );
    }
    let result = hunt(&world, &found, &request.limits, &|line| eprintln!("{line}"));
    let exe = std::fs::read(copy.exe()).map_err(|e| format!("reading the program file: {e}"))?;
    let build = file_sha256(&exe);
    let report = frozen::report(&world, &build, copied_by, &request.numbers, &found, &result);
    eprintln!(
        "{} MB of the game's memory were needed",
        (found.bytes.max(world.bytes_read())) >> 20
    );
    // Printed first: a bad path must not cost the result of a long search.
    if request.json {
        super::print(&report)?;
    } else {
        print!("{}", frozen::summary(&report));
    }
    if let Some(path) = &request.out {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::{number, parse};

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn numbers_are_read_as_the_screen_shows_them() {
        let gold = number("gold=1,743").unwrap();
        assert_eq!((gold.name.as_str(), gold.value), ("gold", 1743));
        for bad in ["gold", "=5", "gold=", "gold=0", "gold=1.5", "gold=-3"] {
            assert!(number(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_request_names_one_process_and_at_least_one_number() {
        assert!(parse(&args("--process game.exe --number health=87")).is_ok());
        for bad in [
            "--process game.exe",
            "--number health=87",
            "--process game.exe --pid 4 --number health=87",
            "--pid 4 --number health=87 --copy disk",
            "--pid 4 --number health=87 --minutes 0",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
