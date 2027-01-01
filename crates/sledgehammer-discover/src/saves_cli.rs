//! CLI handler for `sledgehammer-discover saves`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use sledgehammer_discover::library::numbers::Shown;

use super::frozen_cli::Game;

const SAVES_USAGE: &str = "\
Usage: sledgehammer-discover saves (--process <game.exe> | --pid N) [options]

Finds the functions that save the game and load it. It takes one copy of a running game's
memory and calls every function in it that can open a file. What such a function writes stays
in the copy, so no save on the disk is ever changed. The game itself is only read. Windows only.

Load a save first. Pass a number of the player as the screen shows it, best an unusual one such
as 743. The function that saves is then the one whose file changes with that number, and the one
that loads is the one that brings it back.

Options:
  --process <game.exe>  The running game, by the name of its program file
  --pid <N>             The same by process ID
  --shown <name=number> What the screen shows right now, such as gold=743 or gold=41.25
                        (repeatable). Numbers below 50 prove nothing
  --place <name=address>
                        An address that changed with this number, in hex (repeatable). Tells
                        whether the save is written from there, also for a small number
  --copy <how>          auto (default), clone (the game plays on), or pause (the game stands
                        still for the copy)
  --minutes <N>         Stop trying functions after about this long (default 10)
  --out <report.json>   Write the report (sledgehammer.saves/1); keep it private
  --json                Print the report instead of a summary";

#[cfg_attr(not(windows), allow(dead_code))]
struct Request {
    game: Game,
    shown: Vec<(String, Shown)>,
    places: Vec<(String, u64)>,
    minutes: u64,
    out: Option<PathBuf>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut request = Request {
        game: Game::default(),
        shown: Vec::new(),
        places: Vec::new(),
        minutes: 10,
        out: None,
        json: false,
    };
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
            "--shown" => {
                let shown = value.split_once('=').filter(|(name, _)| !name.is_empty());
                let shown = shown.and_then(|(name, n)| Some((name.to_owned(), Shown::parse(n)?)));
                request
                    .shown
                    .push(shown.ok_or("--shown needs <name>=<number>")?);
            }
            "--place" => {
                let place = value.split_once('=').and_then(|(name, at)| {
                    let at = u64::from_str_radix(at.trim_start_matches("0x"), 16).ok()?;
                    Some((name.to_owned(), at))
                });
                request
                    .places
                    .push(place.ok_or("--place needs <name>=<address in hex>")?);
            }
            "--minutes" => {
                request.minutes = (value.parse().ok())
                    .filter(|m| (1..=600).contains(m))
                    .ok_or("--minutes needs a number from 1 to 600")?;
            }
            "--out" => request.out = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    request.game.check()?;
    let known = |(name, _): &(String, u64)| request.shown.iter().any(|(n, _)| n == name);
    if !request.places.iter().all(known) {
        return Err("--place needs a --shown with the same name".into());
    }
    Ok(request)
}

pub(crate) fn run_saves(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{SAVES_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(|request| look(&request))
        .map_err(|e| format!("saves: {e}"))
}

#[cfg(not(windows))]
fn look(request: &Request) -> Result<ExitCode, String> {
    let _ = Duration::from_secs(request.minutes);
    Err("reading a running game needs Windows".into())
}

#[cfg(windows)]
fn look(request: &Request) -> Result<ExitCode, String> {
    use sledgehammer_discover::{naming::file_sha256, saves};
    use sledgehammer_emu::frozen::saves::{hunt, Limits};
    use sledgehammer_emu::frozen::{survey::survey, World};

    let (copy, _) = request.game.take()?;
    let world = World::new(&copy)?;
    let objects = survey(&world, &[]);
    let limits = Limits {
        time: Duration::from_secs(request.minutes * 60),
        ..Limits::default()
    };
    let sought = saves::sought(&request.shown);
    let places: Vec<(usize, u64)> = (request.places.iter())
        .filter_map(|(name, at)| {
            let number = request.shown.iter().position(|(n, _)| n == name)?;
            Some((number, *at))
        })
        .collect();
    let found = hunt(
        &world,
        &saves::RealDisk,
        (&sought, &places),
        &objects.classes,
        &limits,
        &|line| eprintln!("{line}"),
    );
    let exe = std::fs::read(copy.exe()).map_err(|e| format!("reading the program file: {e}"))?;
    let report = saves::report(&world, &file_sha256(&exe), &request.shown, &found);
    if let Some(path) = &request.out {
        super::write_pretty_json_atomic(path, &report)?;
    }
    if request.json {
        super::print(&report)?;
    } else {
        print!("{}", saves::summary(&report));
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
    fn a_request_names_one_process_and_may_have_numbers() {
        let request = parse(&args("--pid 4 --shown gold=1,743 --shown cash=41.25")).unwrap();
        assert_eq!(request.shown.len(), 2);
        assert!(parse(&args("--process game.exe")).is_ok());
        for bad in [
            "--shown gold=743",
            "--pid 4 --process game.exe",
            "--pid 4 --shown gold",
            "--pid 4 --shown =5",
            "--pid 4 --minutes 0",
            "--pid 4 --place gold=10",
            "--pid 4 --shown gold=743 --place gold=here",
            "--pid 4 --wat 1",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
