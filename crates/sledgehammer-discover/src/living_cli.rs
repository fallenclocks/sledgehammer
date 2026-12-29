//! CLI handler for `sledgehammer-discover living-world`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sledgehammer_diff::match_builds::match_builds;
use sledgehammer_discover::living::carry::carry_told;
use sledgehammer_discover::living::code::{chosen, code, Code, FromFile};
use sledgehammer_discover::living::map::{Map, LIVING_WORLD_SCHEMA};
use sledgehammer_discover::living::names::Names;
use sledgehammer_discover::living::review::{review, Decisions};
use sledgehammer_discover::living::tables::{add_seen, pair, Pairs};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_emu::frozen::effects::Effects;
use sledgehammer_index::classes::Classes;
use sledgehammer_scan::{PeImage, Rva};

use super::frozen_cli::Game;

const LIVING_USAGE: &str = "\
Usage: sledgehammer-discover living-world (--process <game.exe> | --pid N) [options]
       sledgehammer-discover living-world show <map.json> [--kind N] [--code <code.json>]
       sledgehammer-discover living-world code <map.json> <game.exe> [--out <code.json>]
       sledgehammer-discover living-world carry <old.json> <new.json> [--out <carry.json>]
                   [--old-exe <game.exe> --new-exe <game.exe>]
                   [--names <names.json> --names-out <names-new.json>]
                   [--decided <decisions.json>]
       sledgehammer-discover living-world review <old.json> <new.json> [--names <names.json>]
                   [--old-exe <game.exe> --new-exe <game.exe>] [--decided <decisions.json>]
                   [--out <page.txt>]
       sledgehammer-discover living-world ids <map.json> <names.json> <game.exe>
                   [--game <name>] [--out <ids.json>]

Looks at a running game's memory a few times, some seconds apart, and works out what its world
is made of: the kinds of things, what each of their values does, and who belongs to whom.
Nobody has to play; load a save with people around, and let time run. The game itself is only
read, and no memory is written to disk. Windows only.

With --code it also finds the functions of the game that change those values and ties: it calls
every function on the things of the map, in the copy, and reads the program file.

`show` prints a map, or one kind of it, and with --code the functions behind it. `code` finds
functions for a map that is already there, from the program file alone. `carry` finds the kinds
of an old map again in the map of another version of the game. `review` shows
what `carry` is not sure about, old and new side by side with what else it could be. `ids` makes IDs for an address
library out of values that you gave names to. These read files only.

Options:
  --process <game.exe>  The running game, by the name of its program file
  --pid <N>             The same by process ID
  --copies <N>          How many times to look, 1 to 5 (default 3)
  --gap <seconds>       Time between two looks, 1 to 60 (default 5)
  --copy <how>          clone (the game plays on), live (no copy: the running game is read,
                        which needs the least memory), pause (the game stands still for each
                        copy, and all of them are held in memory), or auto (default: clone, and
                        live where Windows makes no copy)
  --data-only           For a game whose code is scrambled: read its data while it runs, and
                        never its code. Goes without --copy and --code
  --label <way>         Also keep the game's own label for each class, to judge a carry by:
                        bytes in hex from an object to the next address, and so on, and last to
                        the label, such as 30,18
  --no-names            Leave out class names from the program file and texts from memory
  --counts              Print counts only, safe to share
  --code <code.json>    Find the functions too, and write them (sledgehammer.living-world-code/1).
                        Calling functions needs a copy, so with `live` only the file is read
  --about <text>        Look for the functions of classes with this in their name first, and
                        keep those that have few objects (repeatable)
  --minutes <N>         Stop calling functions after about this long (default 30)
  --old-exe <game.exe>  With --new-exe, for `carry` and `review`: the two program files, unpacked. Kinds with a
                        table are then found by the functions in it, which takes minutes
  --names <names.json>  With --names-out, for `carry`: also move the names of values
                        (sledgehammer.living-world-names/1) to the new version. For `review`:
                        only show kinds with a named value
  --decided <decisions.json>
                        For `carry` and `review`: your answers about kinds and values
                        (sledgehammer.living-world-decisions/1). They count as facts
  --game <name>         For `ids`: the game in the table (default fable)
  --out <file.json>     Write the map (sledgehammer.living-world/1) or what was carried
                        (sledgehammer.living-world-carry/1); keep both private";

/// What the command line asked for.
#[cfg_attr(not(windows), allow(dead_code))]
enum Request {
    Look {
        game: Game,
        data_only: bool,
        copies: u32,
        gap: u32,
        label: Vec<u32>,
        names: bool,
        counts: bool,
        out: Option<PathBuf>,
        code: Option<PathBuf>,
        minutes: u32,
        about: Vec<String>,
    },
    Show {
        map: PathBuf,
        kind: Option<usize>,
        code: Option<PathBuf>,
    },
    Code {
        map: PathBuf,
        exe: PathBuf,
        out: Option<PathBuf>,
        about: Vec<String>,
    },
    Carry {
        old: PathBuf,
        new: PathBuf,
        exes: Option<(PathBuf, PathBuf)>,
        names: Option<(PathBuf, PathBuf)>,
        decided: Option<PathBuf>,
        out: Option<PathBuf>,
    },
    Review {
        old: PathBuf,
        new: PathBuf,
        exes: Option<(PathBuf, PathBuf)>,
        names: Option<PathBuf>,
        decided: Option<PathBuf>,
        out: Option<PathBuf>,
    },
    Ids {
        map: PathBuf,
        names: PathBuf,
        exe: PathBuf,
        game: String,
        out: Option<PathBuf>,
    },
}

fn parse(args: &[String]) -> Result<Request, String> {
    let (command, rest) = match args.first().map(String::as_str) {
        Some(command @ ("show" | "carry" | "review" | "code" | "ids")) => (command, &args[1..]),
        _ => ("", args),
    };
    let mut game = Game::default();
    game.can_be_live = true;
    let mut files = Vec::new();
    let (mut copies, mut gap, mut kind) = (3, 5, None);
    let (mut names, mut counts, mut out) = (true, false, None);
    let mut label = Vec::new();
    let (mut data_only, mut copy_named) = (false, false);
    let (mut old_exe, mut new_exe, mut decided) = (None, None, None);
    let (mut names_in, mut names_out, mut title) = (None, None, "fable".to_owned());
    let (mut code, mut minutes, mut about) = (None, 30, Vec::new());
    let mut rest = rest.iter();
    while let Some(flag) = rest.next() {
        if !flag.starts_with("--") && !command.is_empty() {
            files.push(PathBuf::from(flag));
            continue;
        }
        match flag.as_str() {
            "--no-names" if command.is_empty() => {
                names = false;
                continue;
            }
            "--data-only" if command.is_empty() => {
                data_only = true;
                continue;
            }
            "--counts" if command.is_empty() => {
                counts = true;
                continue;
            }
            _ if !flag.starts_with("--") => return Err(format!("unexpected '{flag}'")),
            _ => {}
        }
        let value = rest.next().ok_or(format!("{flag} needs a value"))?;
        if command.is_empty() && game.option(flag, value)? {
            copy_named |= flag == "--copy";
            continue;
        }
        match (command, flag.as_str()) {
            ("", "--copies") => copies = within(flag, value, 5)?,
            ("", "--gap") => gap = within(flag, value, 60)?,
            ("", "--label") => {
                let step = |s: &str| u32::from_str_radix(s.trim_start_matches("0x"), 16);
                label = (value.split(',').map(step).collect::<Result<_, _>>())
                    .map_err(|_| "--label needs hex numbers with commas between them")?;
            }
            ("carry" | "review", "--old-exe") => old_exe = Some(PathBuf::from(value)),
            ("carry" | "review", "--new-exe") => new_exe = Some(PathBuf::from(value)),
            ("carry" | "review", "--decided") => decided = Some(PathBuf::from(value)),
            ("carry" | "review", "--names") => names_in = Some(PathBuf::from(value)),
            ("carry", "--names-out") => names_out = Some(PathBuf::from(value)),
            ("ids", "--game") => title.clone_from(value),
            ("show", "--kind") => {
                kind = Some(value.parse().map_err(|_| "--kind needs a number")?);
            }
            ("" | "show", "--code") => code = Some(PathBuf::from(value)),
            ("" | "code", "--about") if !value.is_empty() => about.push(value.clone()),
            ("", "--minutes") => minutes = within(flag, value, 600)?,
            ("" | "carry" | "review" | "code" | "ids", "--out") => out = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown option '{flag}'")),
        }
    }
    let mut files = files.into_iter();
    let request = match command {
        "show" => Request::Show {
            map: files.next().ok_or("pass the map to show")?,
            kind,
            code,
        },
        "code" => Request::Code {
            map: files.next().ok_or("pass the map and the program file")?,
            exe: files.next().ok_or("pass the program file as well")?,
            out,
            about,
        },
        "carry" => Request::Carry {
            old: files.next().ok_or("pass the old map and the new one")?,
            new: files.next().ok_or("pass the new map as well")?,
            exes: both(old_exe, new_exe, "--old-exe and --new-exe go together")?,
            names: both(names_in, names_out, "--names and --names-out go together")?,
            decided,
            out,
        },
        "review" => Request::Review {
            old: files.next().ok_or("pass the old map and the new one")?,
            new: files.next().ok_or("pass the new map as well")?,
            exes: both(old_exe, new_exe, "--old-exe and --new-exe go together")?,
            names: names_in,
            decided,
            out,
        },
        "ids" => Request::Ids {
            map: files
                .next()
                .ok_or("pass the map, the names and the program file")?,
            names: files
                .next()
                .ok_or("pass the names and the program file as well")?,
            exe: files.next().ok_or("pass the program file as well")?,
            game: title,
            out,
        },
        _ => {
            game.check()?;
            if data_only && (copy_named || code.is_some()) {
                return Err("--data-only goes without --copy and --code".into());
            }
            Request::Look {
                game,
                data_only,
                copies,
                gap,
                label,
                names,
                counts,
                out,
                code,
                minutes,
                about,
            }
        }
    };
    match files.next() {
        Some(more) => Err(format!("unexpected '{}'", more.display())),
        None => Ok(request),
    }
}

fn both<T>(one: Option<T>, other: Option<T>, else_say: &str) -> Result<Option<(T, T)>, String> {
    match (one, other) {
        (None, None) => Ok(None),
        (Some(one), Some(other)) => Ok(Some((one, other))),
        _ => Err(else_say.into()),
    }
}

fn within(flag: &str, value: &str, most: u32) -> Result<u32, String> {
    let number = value.parse().ok().filter(|n| (1..=most).contains(n));
    number.ok_or(format!("{flag} needs a number from 1 to {most}"))
}

pub(crate) fn run_living(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{LIVING_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(|request| run(&request))
        .map_err(|e| format!("living-world: {e}"))
}

fn run(request: &Request) -> Result<ExitCode, String> {
    match request {
        Request::Look { .. } => look(request)?,
        Request::Show { map, kind, code } => {
            let map = read(map)?;
            match kind {
                Some(k) => print!("{}", map.card(*k)?),
                None if code.is_none() => print!("{}", map.summary()),
                None => {}
            }
            if let Some(path) = code {
                let bad = |e: String| format!("{}: {e}", path.display());
                let bytes = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
                let code: Code = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
                code.check(&map).map_err(bad)?;
                print!("{}", code.summary(&map, *kind));
            }
        }
        Request::Code {
            map,
            exe,
            out,
            about,
        } => {
            let map = read(map)?;
            let bytes = program(&map, exe)?;
            let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
            let report = Classes::find(&image)?.report();
            let file = FromFile::new(&report);
            let found = code(
                &map,
                &chosen(&map, &[], about),
                &Effects::default(),
                Some(&file),
                0,
            );
            print!("{}", found.summary(&map, None));
            if let Some(path) = out {
                write(path, &found)?;
            }
        }
        Request::Carry {
            old,
            new,
            exes,
            names,
            decided,
            out,
        } => {
            let (old, new) = (read(old)?, read(new)?);
            let answers = read_answers(decided.as_deref(), &old, &new)?;
            let named = match names {
                Some((from, to)) => Some((read_names(from, &old)?, to)),
                None => None,
            };
            if let Some((names, _)) = &named {
                known(&answers, names)?;
            }
            let tables = tables(&old, &new, exes.as_ref())?;
            let carried = carry_told(&old, &new, &tables, &answers);
            print!("{}", carried.summary(&old, &new));
            if let Some(path) = out {
                write(path, &carried)?;
            }
            if let Some((names, path)) = named {
                let names = names.carry(&carried, &new, &answers);
                let values = || names.kinds.values().flat_map(|k| k.values.values());
                println!(
                    "{} named values found again, {} of them to be checked, and {} lost",
                    values().count(),
                    values().filter(|v| v.check).count(),
                    names.lost.len()
                );
                write_text(path, &names)?;
            }
        }
        Request::Review {
            old,
            new,
            exes,
            names,
            decided,
            out,
        } => {
            let (old, new) = (read(old)?, read(new)?);
            let answers = read_answers(decided.as_deref(), &old, &new)?;
            let names = match names {
                Some(path) => Some(read_names(path, &old)?),
                None => None,
            };
            if let Some(names) = &names {
                known(&answers, names)?;
            }
            let tables = tables(&old, &new, exes.as_ref())?;
            let page = review(&old, &new, &tables, &answers, names.as_ref());
            print!("{page}");
            if let Some(path) = out {
                std::fs::write(path, page).map_err(|e| format!("{}: {e}", path.display()))?;
            }
        }
        Request::Ids {
            map,
            names,
            exe,
            game,
            out,
        } => {
            let map = read(map)?;
            let names = read_names(names, &map)?;
            let bytes = program(&map, exe)?;
            let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
            let table = names.table(&map, &image, &Classes::find(&image)?, game);
            println!(
                "{} IDs, {} of them with one signature only and {} with none",
                table.json["ids"]
                    .as_object()
                    .map_or(0, serde_json::Map::len),
                table.single.len(),
                table.this_version.len()
            );
            for id in &table.single {
                println!("  {id}: one signature, so nothing checks it after an update");
            }
            for (id, width) in &table.too_wide {
                println!(
                    "  {id}: the code uses {width} byte(s) there, fewer than its type has. \
                     Look at it before a mod writes it"
                );
            }
            for (id, why) in &table.this_version {
                println!("  {id} is for this version of the game only: {why}");
            }
            for (id, why) in &table.left_out {
                println!("  {id} is left out: {why}");
            }
            if let Some(path) = out {
                write_text(path, &table.json)?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// The program of a map.
fn program(map: &Map, exe: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    if file_sha256(&bytes) != map.build {
        let exe = exe.display();
        return Err(format!(
            "{exe}: its map was made with another version of it"
        ));
    }
    Ok(bytes)
}

/// Which tables of the old program are which in the new one, by the functions in them.
fn same_tables(
    (old, old_exe): (&Map, &Path),
    (new, new_exe): (&Map, &Path),
) -> Result<Pairs, String> {
    let bytes = [program(old, old_exe)?, program(new, new_exe)?];
    let [one, other] = &bytes;
    let image = |bytes| PeImage::from_file_bytes(bytes).map_err(|e| e.to_string());
    let (one, other) = (image(one)?, image(other)?);
    let tables = |image: &PeImage<'_>, map: &Map| -> Result<_, String> {
        let report = Classes::find(image)?.report();
        let mut tables = FromFile::new(&report).tables();
        let size = u64::from(image.size_of_image());
        let seen = map.kinds.iter().filter_map(|k| k.table);
        let cut = add_seen(&mut tables, seen.filter(|&t| t < size), &|at| {
            let place = Rva(u32::try_from(at).ok()?);
            let function = image.pointed(image.read_u64(place)?)?;
            image.is_code(function.into()).then_some(function.into())
        });
        Ok((tables, cut))
    };
    let ((ours, our_cut), (theirs, their_cut)) = (tables(&one, old)?, tables(&other, new)?);
    let functions = match_builds(&one, &old.build, &other, &new.build)?;
    let functions: HashMap<u64, u64> = (functions.matches.iter())
        .filter_map(|m| Some((m.old_rva.into(), m.new_rva?.into())))
        .collect();
    let pairs = pair(&ours, &theirs, &functions, [&our_cut, &their_cut]);
    eprintln!(
        "{} functions and {} of {} tables found again in the program file",
        functions.len(),
        pairs.there.len(),
        ours.len()
    );
    Ok(pairs)
}

fn read(path: &Path) -> Result<Map, String> {
    let bad = |e: String| format!("{}: {e}", path.display());
    let bytes = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
    let mut map: Map = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    if map.schema != LIVING_WORLD_SCHEMA {
        return Err(bad(format!("not a {LIVING_WORLD_SCHEMA} file")));
    }
    map.check().map_err(bad)?;
    map.bring_up_to_date();
    Ok(map)
}

/// The answers in a file, or none.
fn read_answers(path: Option<&Path>, old: &Map, new: &Map) -> Result<Decisions, String> {
    let Some(path) = path else {
        return Ok(Decisions::default());
    };
    let bad = |e: String| format!("{}: {e}", path.display());
    let bytes = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
    let answers: Decisions = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    answers.check(old, new).map_err(bad)?;
    Ok(answers)
}

/// Refuses an answer about a value without a name, which would be a typing mistake.
fn known(answers: &Decisions, names: &Names) -> Result<(), String> {
    let mut ids = answers.values.keys();
    let has = |id: &&String| names.kinds.values().any(|k| k.values.contains_key(*id));
    match ids.find(|id| !has(id)) {
        Some(id) => Err(format!("an answer speaks of '{id}', which has no name")),
        None => Ok(()),
    }
}

/// The tables of two maps that the program files tell to be the same.
fn tables(old: &Map, new: &Map, exes: Option<&(PathBuf, PathBuf)>) -> Result<Pairs, String> {
    match exes {
        Some((one, other)) => same_tables((old, one), (new, other)),
        None => Ok(Pairs::default()),
    }
}

fn read_names(path: &Path, map: &Map) -> Result<Names, String> {
    let bad = |e: String| format!("{}: {e}", path.display());
    let bytes = std::fs::read(path).map_err(|e| bad(e.to_string()))?;
    let names: Names = serde_json::from_slice(&bytes).map_err(|e| bad(e.to_string()))?;
    names.check(map).map_err(bad)?;
    Ok(names)
}

/// Writes a file that people read and change.
fn write_text<T: serde::Serialize>(path: &Path, what: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(what).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

fn write<T: serde::Serialize>(path: &Path, what: &T) -> Result<(), String> {
    let text = serde_json::to_string(what).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(not(windows))]
fn look(_: &Request) -> Result<(), String> {
    Err("reading a running game needs Windows".into())
}

#[cfg(windows)]
fn look(request: &Request) -> Result<(), String> {
    use std::time::{Duration, Instant};

    use sledgehammer_discover::living::code::{classes as objects, groups};
    use sledgehammer_discover::living::map::{map_with_members, About};
    use sledgehammer_discover::living::{Looks, Moment};
    use sledgehammer_emu::frozen::{effects::effects, hunt::Limits, Source, World};
    use sledgehammer_emu::process::{Copying, FrozenProcess, Refusal, RunningData};
    use sledgehammer_index::type_list;
    use sledgehammer_scan::enumerate_classes;

    let Request::Look {
        game,
        data_only,
        copies,
        gap,
        label,
        names,
        counts,
        out,
        code: code_out,
        minutes,
        about,
    } = request
    else {
        return Ok(());
    };
    let start = Instant::now();
    let say = |line: &str| eprintln!("{:.0} s: {line}", start.elapsed().as_secs_f64());
    let wait = || std::thread::sleep(Duration::from_secs((*gap).into()));
    let pid = game.find()?;
    // Code that is scrambled stays closed, so nothing is copied that it could be read from.
    let data =
        (data_only.then(|| RunningData::open(pid)).transpose()).map_err(|e| e.to_string())?;
    let mut how = match data {
        Some(_) => Copying::Live,
        None => game.how().unwrap_or(Copying::Clone),
    };
    let (mut taken, mut moments) = (Vec::new(), Vec::new());
    while how != Copying::Live && taken.len() < *copies as usize {
        if !taken.is_empty() {
            wait();
        }
        match FrozenProcess::take(pid, Some(how)) {
            Ok(copy) => {
                moments.push(start.elapsed().as_secs_f64());
                taken.push(copy);
            }
            Err(Refusal::Failed(why)) if game.how().is_none() => {
                eprintln!("{why}, so the running game is read instead");
                how = Copying::Live;
            }
            Err(why) => return Err(why.to_string()),
        }
    }
    if how == Copying::Live {
        taken.clear();
        moments.clear();
        if data.is_none() {
            taken.push(FrozenProcess::take(pid, Some(how)).map_err(|e| e.to_string())?);
        }
        eprintln!("the game has to run until this is done");
    } else {
        eprintln!("copies taken; the game is no longer needed");
    }
    let first = moments.first().copied().unwrap_or_default();
    moments.iter_mut().for_each(|m| *m -= first);

    let mut sources: Vec<&dyn Source> = taken.iter().map(|copy| copy as _).collect();
    sources.extend(data.iter().map(|data| data as &dyn Source));
    let last = *sources.last().ok_or("no copy")?;
    let path = match (&data, taken.last()) {
        (Some(data), _) => data.exe.as_path(),
        (None, Some(copy)) => copy.exe(),
        (None, None) => return Err("no copy".into()),
    };
    let exe = std::fs::read(path).map_err(|e| format!("reading the program file: {e}"))?;
    let base = last.modules().first().copied().ok_or("no program")?;
    let mut classes: HashMap<u64, String> = HashMap::new();
    if *names {
        // A file that is scrambled as a whole says nothing before the game has started.
        let running = data.as_ref().map(|data| data.image(&exe));
        let image = match &running {
            Some(image) => PeImage::from_mapped(image, base),
            None => PeImage::from_file_bytes(&exe),
        }
        .map_err(|e| e.to_string())?;
        for class in enumerate_classes(&image, 1) {
            for table in &class.vtables {
                let name = match table.offset {
                    0 => class.name.clone(),
                    part => format!("{} +{part:#x}", class.name),
                };
                classes.insert(base + u64::from(table.rva.0), name);
            }
        }
    }
    // What the file tells of classes does not need the game.
    let report = PeImage::from_file_bytes(&exe)
        .map_err(|e| e.to_string())
        .and_then(|image| {
            let mut found = Classes::find(&image)?;
            if *names {
                found.name_by(&image, &type_list::read(&image, &|_| {}));
            }
            Ok(found.report())
        });
    let report = report.map_err(|e| say(&format!("nothing about classes from the file: {e}")));
    let file = report.as_ref().ok().map(FromFile::new);
    let sizes = file.as_ref().map(|f| f.sizes(base)).unwrap_or_default();
    if let Some(file) = file.as_ref().filter(|_| *names) {
        for (table, name) in file.names(base) {
            classes.entry(table).or_insert(name);
        }
    }
    say(&format!(
        "the file tells the size of {} classes",
        sizes.len()
    ));
    let game = About {
        build: file_sha256(&exe),
        copied_by: if *data_only { "data" } else { how.name() }.into(),
        moments,
        base,
        label: label.clone(),
        sizes,
        wanted: about.iter().map(|a| a.to_lowercase()).collect(),
    };
    let seen: Vec<Moment<'_>> = match &data {
        Some(data) => vec![Moment::with_images(data, &data.images)],
        None => sources.iter().map(|copy| Moment::new(*copy)).collect(),
    };
    let looks = match seen.as_slice() {
        [game] if how == Copying::Live => Looks::Running {
            game,
            times: *copies as usize,
            wait: &wait,
        },
        copies => Looks::Copies(copies),
    };
    let (mut found, members) =
        map_with_members(&looks, game, &|table| classes.get(&table).cloned(), &say)?;
    if !names {
        found = found.without_names();
    }
    // Printed first: a bad path must not cost the result.
    if *counts {
        print!("{}", found.counts());
    } else {
        print!("{}", found.summary());
    }
    if let Some(path) = out {
        write(path, &found)?;
    }
    let Some(path) = code_out else {
        return Ok(());
    };

    let chosen = chosen(&found, &members, about);
    // Functions are called in a moment that stands still, and a running game does not.
    let effects = if how == Copying::Live {
        say("no copy was made, so only the program file is asked; `--copy pause` makes one, which needs free memory for all that the game holds");
        Effects::default()
    } else {
        let hints = file
            .as_ref()
            .map_or_else(Vec::new, |f| f.hints(&found, &chosen, base));
        say(&format!(
            "calling the game's functions on things of {} kinds",
            chosen.len()
        ));
        let limits = Limits {
            time: Duration::from_secs(u64::from(*minutes) * 60),
            ..Limits::default()
        };
        effects(
            &World::new(last)?,
            &groups(&found, &chosen, &members),
            &objects(&found, &members, base),
            &hints,
            &limits,
            &say,
        )
    };
    let behind = code(&found, &chosen, &effects, file.as_ref(), base);
    say("done");
    if *counts {
        print!("{}", behind.counts());
    } else {
        print!("\n{}", behind.summary(&found, None));
    }
    write(path, &behind)
}

#[cfg(test)]
mod tests {
    use super::{parse, Request};

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn a_look_names_one_game_and_a_sensible_number_of_copies() {
        let good = parse(&args(
            "--process game.exe --copy live --copies 4 --gap 10 --label 30,0x18 --counts --code a.json --minutes 5 --about npc",
        ));
        let data = parse(&args("--pid 4 --data-only --copies 2 --out a.json"));
        assert!(matches!(
            data,
            Ok(Request::Look {
                data_only: true,
                copies: 2,
                ..
            })
        ));
        assert!(matches!(
            good,
            Ok(Request::Look {
                data_only: false,
                ref label,
                copies: 4,
                gap: 10,
                counts: true,
                names: true,
                code: Some(_),
                minutes: 5,
                ..
            }) if label == &[0x30, 0x18]
        ));
        for bad in [
            "--copies 3",
            "--process game.exe --pid 4",
            "--pid 4 --copies 0",
            "--pid 4 --copies 6",
            "--pid 4 --gap 61",
            "--pid 4 --copy still",
            "--pid 4 --kind 3",
            "--pid 4 --label 30,x",
            "--pid 4 map.json",
            "--pid 4 --data-only --copy live",
            "--pid 4 --data-only --code code.json",
            "show map.json --data-only",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn maps_are_shown_and_carried_from_files() {
        assert!(matches!(
            parse(&args("show map.json --kind 12")),
            Ok(Request::Show { kind: Some(12), .. })
        ));
        assert!(matches!(
            parse(&args("show map.json --code code.json")),
            Ok(Request::Show { code: Some(_), .. })
        ));
        assert!(matches!(
            parse(&args("code map.json game.exe --out code.json --about npc")),
            Ok(Request::Code { out: Some(_), .. })
        ));
        assert!(matches!(
            parse(&args("carry old.json new.json --out carry.json")),
            Ok(Request::Carry { out: Some(_), .. })
        ));
        assert!(matches!(
            parse(&args(
                "review old.json new.json --names n.json --decided d.json"
            )),
            Ok(Request::Review {
                names: Some(_),
                decided: Some(_),
                ..
            })
        ));
        for bad in [
            "show",
            "carry old.json",
            "carry old.json new.json --old-exe a.exe",
            "review old.json new.json --names-out n.json --names",
            "ids a.json b.json game.exe --decided d.json",
            "show a.json b.json",
            "show a.json --pid 4",
            "code map.json",
            "code map.json game.exe --code a.json",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
