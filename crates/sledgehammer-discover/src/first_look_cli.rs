//! CLI handler for `sledgehammer-discover first-look`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_discover::first_look::{
    look, user_folders, Code, FirstLook, Module, Options, SaveState,
};

use super::pack_cli;

const FIRST_LOOK_USAGE: &str = "\
Usage: sledgehammer-discover first-look <game folder> [options]

The first command for a game that nobody has mapped. It reads the game's files, starts
nothing, and answers: Can the code be read? Does the game have a database, a list of its own
types, names for its functions, a script system, a save that can be read? Then it lists what
to try, best first.

Options:
  --exe <path>          The main program, when the choice is not clear
  --save <path>         A save, or a folder with saves. Without it, the newest one is looked
                        for in the folders where games keep them, by the name of the game
  --no-save             Do not look for a save
  --pack <pack.json>    An engine pack besides those that Sledgehammer ships (repeatable)
  --minutes <N>         Begin no further program file after this time (default 5)
  --counts              Print no names and no paths, for a report that others may see
  --out <report.json>   Write the report (sledgehammer.first-look/1); keep it private
  --json                Print the report instead of a summary";

/// Program files that the summary lists.
const SHOWN: usize = 8;

struct Request {
    root: PathBuf,
    options: Options,
    out: Option<String>,
    counts: bool,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut root = None;
    let mut options = Options {
        exe: None,
        save: None,
        user_folders: user_folders(),
        packs: Vec::<Pack>::new(),
        time: Duration::from_secs(300),
    };
    let (mut out, mut counts, mut json) = (None, false, false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--json" => json = true,
            "--counts" => counts = true,
            "--no-save" => options.user_folders.clear(),
            "--exe" => options.exe = Some(PathBuf::from(value()?)),
            "--save" => options.save = Some(PathBuf::from(value()?)),
            "--pack" => options.packs.push(pack_cli::load(value()?)?),
            "--out" => out = Some(value()?.clone()),
            "--minutes" => {
                let minutes: u64 = value()?
                    .parse()
                    .map_err(|_| "--minutes needs a whole number")?;
                options.time = Duration::from_secs(minutes.min(24 * 60) * 60);
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option '{flag}'")),
            path if root.is_none() => root = Some(PathBuf::from(path)),
            other => return Err(format!("one game folder at a time, not also '{other}'")),
        }
    }
    if counts && json {
        return Err("--counts and --json exclude each other".into());
    }
    Ok(Request {
        root: root.ok_or("first-look needs the folder of a game")?,
        options,
        out,
        counts,
        json,
    })
}

pub(crate) fn run_first_look(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{FIRST_LOOK_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let request = parse(args).map_err(|e| format!("first-look: {e}"))?;
    let start = Instant::now();
    let found = look(&request.root, &request.options, &|line| {
        eprintln!("{:6.1} s  {line}", start.elapsed().as_secs_f32());
    })
    .map_err(|e| {
        // What follows the first line are names of files.
        let shown = if request.counts {
            e.lines().next().unwrap_or("").trim_end_matches(':')
        } else {
            &e
        };
        format!("first-look: {shown}")
    })?;
    if let Some(out) = &request.out {
        super::write_pretty_json_atomic(out, &found)?;
    }
    if request.json {
        super::print(&found)?;
    } else {
        print!("{}", summary(&found, request.counts));
    }
    if let Some(out) = &request.out {
        println!("\nreport: {out}");
    }
    Ok(ExitCode::SUCCESS)
}

/// The answers in words. `bare` leaves out names and paths.
fn summary(found: &FirstLook, bare: bool) -> String {
    let mut out = String::new();
    let mut say = |question: &str, answer: String| {
        let _ = writeln!(out, "{question:<16} {answer}");
    };
    let named = |path: &Path| {
        if bare {
            String::new()
        } else {
            format!(" ({})", path.display())
        }
    };
    let home = found.home_module();
    let place = if found.home == found.main {
        "the game's code is in the main program"
    } else {
        "the main program only starts the game, whose code is in a library"
    };
    say("Program", format!("{place}{}", named(&found.home)));
    say("Code", home.map_or_else(String::new, code));
    say(
        "Engine",
        if found.engines.is_empty() {
            "not recognised".into()
        } else {
            found.engines.join(", ")
        },
    );
    say("Database", database(found));
    say("Type list", types(found));
    say("Type maps", some_files(found.type_maps.len()));
    say("Function names", functions(found));
    say("Scripts", scripts(found));
    say("Save", save(found, bare));
    say("Open data files", counted(&found.text_files));
    say("Archives", counted(&found.archives));
    if !found.anti_cheat.is_empty() {
        say("Anti-cheat", format!("{} found", found.anti_cheat.len()));
    }
    let _ = writeln!(
        out,
        "\n{} program files read, {} left out, {:.0} seconds",
        found.modules.len(),
        found.modules_left_out,
        found.seconds
    );
    if !bare && found.modules.len() > 1 {
        for m in found.modules.iter().take(SHOWN) {
            let _ = writeln!(
                out,
                "  {:>7} functions, {:>6} types, {:>6} names  {}",
                m.functions,
                m.types,
                m.named_functions,
                m.path.display()
            );
        }
    }
    for (needs_game, title) in [
        (false, "\nTry first, with the game closed:"),
        (true, "\nThen, with the game running:"),
    ] {
        let mut steps = found
            .plan
            .iter()
            .filter(|s| s.needs_game == needs_game)
            .peekable();
        if steps.peek().is_none() {
            continue;
        }
        let _ = writeln!(out, "{title}");
        for (n, step) in steps.enumerate() {
            let _ = writeln!(out, "{:>3}. {}: {}", n + 1, step.what, step.why);
            if !bare {
                let _ = writeln!(out, "     {}", step.how);
            }
        }
    }
    let _ = writeln!(
        out,
        "\n\"None found\" means that the files do not show it. The running game can still have it."
    );
    out
}

fn code(m: &Module) -> String {
    let state = match m.code {
        Code::Readable => "readable".into(),
        Code::Partly { scrambled_percent } => {
            format!("readable only in part, {scrambled_percent}% of it is scrambled on disk")
        }
        Code::Scrambled => {
            "packed or encrypted on disk, so it cannot be read from the file".to_owned()
        }
        Code::TooSmall => "too small to tell".into(),
    };
    format!("{state}, {} functions", m.functions)
}

fn database(found: &FirstLook) -> String {
    let versions: Vec<&str> = found
        .modules
        .iter()
        .flat_map(|m| m.sqlite.iter().map(String::as_str))
        .collect();
    let library = if !versions.is_empty() {
        format!("SQLite {} in the program", versions.join(" and "))
    } else if found.modules.iter().any(|m| m.sqlite_without_list) {
        "SQLite in the program, without its list of functions".into()
    } else {
        "none found in the program".into()
    };
    format!("{library}, {} open database files", found.databases.len())
}

fn types(found: &FirstLook) -> String {
    let sum = |count: fn(&Module) -> usize| found.own().map(count).sum::<usize>();
    let types = match sum(|m| m.types) {
        0 => "none found".into(),
        n => format!(
            "{n} types, {} fields with a sure place, {} leads",
            sum(|m| m.sure_fields),
            sum(|m| m.lead_fields)
        ),
    };
    let unity = found.il2cpp.as_ref().map(|u| match u.types {
        Some(n) => format!("; {n} in the Unity metadata"),
        None => "; Unity metadata that cannot be read".into(),
    });
    format!("{types}{}", unity.unwrap_or_default())
}

fn functions(found: &FirstLook) -> String {
    let sum = |count: fn(&Module) -> usize| found.own().map(count).sum::<usize>();
    format!(
        "{} from tables, {} exported with their class, {} from logs, {} named classes, symbol \
         files for {} of {} files",
        sum(|m| m.named_functions),
        sum(|m| m.exports_with_types),
        sum(|m| m.self_names),
        sum(|m| m.rtti_classes),
        found.modules.iter().filter(|m| m.symbols).count(),
        found.modules.len(),
    )
}

fn some_files(count: usize) -> String {
    match count {
        0 => "none shipped".into(),
        n => format!("{n} shipped for people who write mods"),
    }
}

fn scripts(found: &FirstLook) -> String {
    let mut systems: Vec<&str> = found
        .modules
        .iter()
        .flat_map(|m| m.scripts.iter().copied())
        .collect();
    systems.sort_unstable();
    systems.dedup();
    let systems = if systems.is_empty() {
        "none that is known by its marks in the program".into()
    } else {
        systems.join(", ")
    };
    let files = counted(&found.script_files);
    format!("{systems}; script files: {files}")
}

fn save(found: &FirstLook, bare: bool) -> String {
    let Some(save) = &found.save else {
        return "none found. Save once in the game, or give one with --save".into();
    };
    let state = match save.look.state {
        SaveState::Open => "can be read",
        SaveState::Partly => "can be read in part",
        SaveState::Unpacks => "can be unpacked and read",
        SaveState::Packed => "is packed in a common way",
        SaveState::Closed => "cannot be read as it is",
    };
    let mut out = format!(
        "{state}: {}, {} names seen in it",
        save.look.kind, save.look.names
    );
    if save.guessed {
        out.push_str(", found by the name of the game");
    }
    if !bare {
        let _ = write!(out, " ({})", save.path.display());
    }
    out
}

fn counted(counts: &BTreeMap<String, usize>) -> String {
    if counts.is_empty() {
        return "none".into();
    }
    let all: Vec<String> = counts.iter().map(|(e, n)| format!("{n} .{e}")).collect();
    all.join(", ")
}
