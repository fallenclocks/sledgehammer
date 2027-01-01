//! CLI handler for `sledgehammer-discover library`.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use sledgehammer_discover::first_look::{look, user_folders, Options};
use sledgehammer_discover::frozen_types::{FrozenTypes, FROZEN_TYPES_SCHEMA};
use sledgehammer_discover::library::ids::{make, Made, Sources};
use sledgehammer_discover::library::join::{Known, NamedFunction};
use sledgehammer_discover::library::numbers::{Found, Numbers, Shown, Where};
use sledgehammer_discover::library::state::{
    report, Do, Now, Outcome, Played, State, NAMES_IN_DATA, NAMES_IN_PROGRAM, SAVES, STATE_SCHEMA,
    TYPES_IN_MEMORY, WORLD, WORLD_AGAIN,
};
use sledgehammer_discover::library::systems::{summary, Trust};
use sledgehammer_discover::library::traces::{self, Moved, Sizes, Traces};
use sledgehammer_discover::library::{Answers, Role, Wanted};
use sledgehammer_discover::living::map::{Map, LIVING_WORLD_SCHEMA};
use sledgehammer_discover::living::trace::{Does, Eyes};
use sledgehammer_discover::living::Moment;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::play::learn::{Learned, LEARNED_SCHEMA};
use sledgehammer_discover::program_types;
use sledgehammer_discover::saves::{FileFunction, SavesFound};
use sledgehammer_emu::frozen::Source;
use sledgehammer_index::classes::Classes;
use sledgehammer_index::{self_names, type_list};
use sledgehammer_scan::{CodeState, PeImage};

use super::{pack_cli, write_pretty_json_atomic};

mod reviewed;
mod systems;

const LIBRARY_USAGE: &str = "\
Usage: sledgehammer-discover library <game folder> --want <wanted.json> [options]

From an install folder to a table of IDs. Run it again and again: each time it does every
step that it can do now, writes down what came of it, and says what comes next. That is
something in the game, such as loading a save, or a decision about what a value means.

It starts no game and changes nothing in it. The framework's list of wanted IDs says what to
look for. Everything is written to a private folder:

  systems.md      which systems the game has, such as health, money or relationships, found
                  without a list of them (names of the game: private)
  candidates.md   what each wanted thing could be, best first (names of the game: private)
  answers.json    your decisions, with the reason for each (sledgehammer.library-answers/1)
  ids.json        the IDs, for the framework's table
  report.md       how far each ID can be trusted, and what is missing. No names of the game

Options:
  --want <wanted.json>  What the framework wants (sledgehammer.wanted/1)
  --offline             Use files and supplied reports only, even if the game is running
  --work <folder>       Where to write (default .sledgehammer-local/library/<program>-<build>)
  --exe <path>          The main program, when the choice is not clear
  --pack <pack.json>    An engine pack besides those that Sledgehammer ships (repeatable)
  --loaded              The game runs, a save is loaded, and time runs
  --pid <N>             The game's process, when several have its name
  --shown <id=number>   What the game's screen shows for an ID right now (repeatable), such as
                        417, 41.25 or 12:16. It is compared with what the game has at that
                        place. Without a place, it is looked for. What nobody asked for gets an
                        ID of its own: --shown skill_points=3
  --accept <system>     Take the values of a system from systems.md into the table, by its short
                        name (repeatable), or all that are at least likely
  --walks <thing>       Somebody lets this thing walk straight ahead right now, such as the player
  --stands <thing>      The same, and it stands still. Walk, stand and walk again: what does the
                        same is the thing, and the ways to it are looked for
  --copy <how>          How to read a game with readable code: auto, clone or pause, and for the
                        world also live. See `living-world --help`
  --played <learned.json>  Take in where `play` found the numbers of a session of normal play
                        (repeatable, see docs/PLAY.md)
  --evidence <evidence.json>  With --offline, --work and the original --played reports, make
                        a private read-only draft from reviewed labels without editing answers
  --forget <id>         Drop the numbers that were shown for an ID, or the walks of a thing
  --again <step>        Do a step again, such as world
  --types <list.json>   Take in a list of types that `types` wrote (repeatable)
  --world <map.json>    Take in a map that `living-world` wrote
  --json                Print what comes next as JSON (sledgehammer.library-next/1)";

/// Minutes for a step that reads names from the running game, and for one that maps its world.
const LONGEST: [u64; 2] = [10, 40];
/// What a refusal to look at a game says.
const REFUSALS: [&str; 2] = ["safety gate refused", "played online"];

struct Request {
    folder: PathBuf,
    want: PathBuf,
    work: Option<PathBuf>,
    options: Options,
    loaded: bool,
    offline: bool,
    pid: Option<u32>,
    shown: Vec<(String, String)>,
    again: Vec<String>,
    forget: Vec<String>,
    accept: Vec<String>,
    moves: Vec<(String, Does)>,
    types: Vec<PathBuf>,
    played: Vec<PathBuf>,
    evidence: Option<PathBuf>,
    world: Option<PathBuf>,
    copy: Option<String>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let (mut folder, mut want) = (None, None);
    let mut request = Request {
        folder: PathBuf::new(),
        want: PathBuf::new(),
        work: None,
        options: Options {
            exe: None,
            save: None,
            user_folders: user_folders(),
            packs: Vec::new(),
            time: Duration::from_secs(300),
        },
        loaded: false,
        offline: false,
        pid: None,
        shown: Vec::new(),
        again: Vec::new(),
        forget: Vec::new(),
        accept: Vec::new(),
        moves: Vec::new(),
        types: Vec::new(),
        played: Vec::new(),
        evidence: None,
        world: None,
        copy: None,
        json: false,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--json" => request.json = true,
            "--loaded" => request.loaded = true,
            "--want" => want = Some(PathBuf::from(value()?)),
            "--work" => request.work = Some(value()?.into()),
            "--exe" => request.options.exe = Some(value()?.into()),
            "--pack" => request.options.packs.push(pack_cli::load(value()?)?),
            "--offline" => request.offline = true,
            "--pid" => {
                let pid = value()?.parse().map_err(|_| "--pid needs a number")?;
                request.pid = Some(pid);
            }
            "--shown" => {
                let shown = value()?
                    .split_once('=')
                    .ok_or("--shown needs <id>=<number>")?;
                Shown::parse(shown.1).ok_or("--shown needs a number or a time behind the =")?;
                request.shown.push((shown.0.into(), shown.1.into()));
            }
            "--again" => request.again.push(value()?.clone()),
            "--types" => request.types.push(value()?.into()),
            "--played" => request.played.push(value()?.into()),
            "--evidence" => request.evidence = Some(value()?.into()),
            "--walks" => request.moves.push((value()?.clone(), Does::Walks)),
            "--stands" => request.moves.push((value()?.clone(), Does::Stands)),
            "--forget" => request.forget.push(value()?.clone()),
            "--accept" => request.accept.push(value()?.clone()),
            "--copy" => {
                let how = value()?;
                if !["auto", "clone", "pause", "live"].contains(&how.as_str()) {
                    return Err("--copy is auto, clone, pause or live".into());
                }
                request.copy = Some(how.clone());
            }
            "--world" => request.world = Some(value()?.into()),
            flag if flag.starts_with("--") => return Err(format!("unknown option '{flag}'")),
            path if folder.is_none() => folder = Some(PathBuf::from(path)),
            other => return Err(format!("one game folder at a time, not also '{other}'")),
        }
    }
    request.folder = folder.ok_or("it needs the folder of a game")?;
    request.want = want.ok_or("it needs --want, the framework's list of wanted IDs")?;
    if request.offline
        && (request.loaded
            || request.pid.is_some()
            || request.copy.is_some()
            || !request.moves.is_empty()
            || !request.shown.is_empty())
    {
        return Err(
            "--offline cannot be combined with live observations or process options".into(),
        );
    }
    if request.evidence.is_some()
        && (!request.offline
            || request.work.is_none()
            || request.played.is_empty()
            || !request.accept.is_empty()
            || !request.forget.is_empty())
    {
        return Err("--evidence needs --offline, separate --work and original --played reports. Do not combine with edits".into());
    }
    Ok(request)
}

pub(crate) fn run_library(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{LIBRARY_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(run)
        .map_err(|e| format!("library: {e}"))
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // PowerShell puts a mark in front of a text file.
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice(bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn write_json<T: serde::Serialize>(path: &Path, what: &T) -> Result<(), String> {
    write_pretty_json_atomic(path, what)
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    super::write_bytes_atomic(path, text.as_bytes())
}

/// The folder of one build, and what is known in it.
struct Work {
    folder: PathBuf,
    state: State,
}

impl Work {
    fn file(&self, name: &str) -> PathBuf {
        self.folder.join(name)
    }

    fn keep(&self) -> Result<(), String> {
        write_json(&self.file("state.json"), &self.state)
    }

    /// Runs a step here and writes down what came of it.
    fn step(
        &mut self,
        name: &'static str,
        job: impl FnOnce(&Self) -> Result<(bool, String), String>,
    ) -> Result<(), String> {
        eprintln!("{name} ...");
        let start = Instant::now();
        let ended = job(self);
        let seconds = start.elapsed().as_secs_f32();
        let (outcome, note) = match ended {
            Ok((true, note)) => (Outcome::Found, note),
            Ok((false, note)) => (Outcome::Nothing, note),
            Err(why) => (Outcome::Failed, why),
        };
        eprintln!("{name}: {note} ({seconds:.0} s)");
        self.state.ended(name, outcome, note, seconds);
        self.keep()
    }
}

fn run(mut request: Request) -> Result<ExitCode, String> {
    let own: Wanted = read_json(&request.want)?;
    own.check()?;
    let mut work = open(&request)?;
    let mut wanted = systems::wanted(&work, &own)?;
    systems::labels(&work, &own, &mut wanted, &mut request.shown)?;
    for step in &request.again {
        let known = work.state.steps.remove(step);
        known.ok_or(format!("no step '{step}' was done"))?;
        if step == WORLD {
            // Everything that counts the kinds of the old map is void.
            work.state.steps.remove(WORLD_AGAIN);
            work.state.starts.clear();
        }
    }
    for id in &request.forget {
        work.state.on_screen.remove(id);
        work.state.screen_bindings.remove(id);
        work.state.numbers.remove(id);
        for report in work.state.played.values_mut() {
            report.labels.remove(id);
        }
        work.state.walks.remove(id);
        let file = work.file(TRACES);
        if file.exists() {
            let mut traces: Traces = read_json(&file)?;
            traces.numbers.remove(id);
            traces.walkers.remove(id);
            write_compact(&file, &traces)?;
        }
    }
    let exe =
        std::fs::read(&work.state.exe).map_err(|e| format!("{}: {e}", work.state.exe.display()))?;
    if file_sha256(&exe) != work.state.build {
        return Err("the program file changed while this ran. Run it again".into());
    }
    let image = PeImage::from_file_bytes(&exe).map_err(|e| e.to_string())?;
    from_files(&mut work, &image)?;
    systems::from_file(&mut work, &image)?;
    take_in(&mut work, &request)?;
    let mut drafts = 0;
    let answers = if let Some(path) = &request.evidence {
        let mut answers = Answers::new(&work.state.build);
        drafts = reviewed::apply(path, &request, &mut work, &own, &mut answers)?;
        answers
    } else {
        take_played(&mut work, &wanted, &request.played)?;
        let answers_file = work.file("answers.json");
        if !answers_file.exists() {
            write_json(&answers_file, &Answers::new(&work.state.build))?;
        }
        systems::take(&work, &own, &request, &mut known(&work)?)?;
        read_json(&answers_file)?
    };
    let mut wanted = systems::wanted(&work, &own)?;
    if request.evidence.is_some() {
        // A reviewed field can establish a read, never permission to change an item.
        // Keep getter recipes and their supporting IDs, including pointer paths.
        for value in wanted.values.values_mut() {
            value.item = None;
        }
    }
    answers.check(&wanted, &work.state.build)?;

    let pid = match request.pid {
        Some(pid) => Some(pid),
        None if request.offline => None,
        None => running(&work.state.exe)?,
    };
    let now = Now {
        pid,
        loaded: request.loaded,
    };
    if request.loaded && pid.is_none() {
        return Err("--loaded was given, and the game does not run".into());
    }
    if !request.moves.is_empty() {
        // First of all: somebody lets it walk right now.
        let game = open_game(pid.ok_or("--walks and --stands need the running game")?)?;
        let sizes = known(&work)?.sizes();
        follow(&mut work, &wanted, &request.moves, &game, &sizes)?;
        eprintln!();
    }
    let mut made;
    let next = loop {
        let known = known(&work)?;
        made = put_together(&mut work, &wanted, &answers, &known, &image)?;
        let next = work.state.next(&wanted, &answers, &made, now);
        let Do::Run(step) = next.what else { break next };
        // Whoever moves something waits for what came of it, so the long steps come later.
        if !request.moves.is_empty() {
            break next;
        }
        if step == SAVES {
            let pid = pid.ok_or("the game does not run")?;
            find_saves(&mut work, pid, request.copy.as_deref(), &[], &[])?;
            continue;
        }
        with_game(
            &mut work,
            step,
            &wanted,
            pid.ok_or("the game does not run")?,
            request.copy.as_deref(),
        )?;
    };
    if !request.shown.is_empty() {
        let seen = known(&work)?;
        compare(
            &mut work,
            &made,
            &seen,
            (&wanted, &answers),
            &request.shown,
            &open_game(pid.ok_or("--shown needs the running game")?)?,
            &image,
        )?;
        let game = pid.ok_or("--shown needs the running game")?;
        let open = open_places(
            &work,
            &made,
            &seen,
            (&wanted, &answers),
            &request.shown,
            game,
        )?;
        let tied = open.tied && work.state.ties_tried < TIES;
        if tied || can_prove_saves(&work, &wanted, &answers, &request.shown) {
            match tied {
                true => work.state.ties_tried += 1,
                false => work.state.saves_tried += 1,
            }
            let copy = request.copy.as_deref();
            let found = find_saves(&mut work, game, copy, &request.shown, &open.places)?;
            if let Some(found) = found {
                let game = open_game(game)?;
                settle(&mut work, &made, &seen, (&wanted, &answers), &game, &found);
                work.keep()?;
            }
        }
        let known = known(&work)?;
        made = put_together(&mut work, &wanted, &answers, &known, &image)?;
    }
    let next = if request.shown.is_empty() {
        next
    } else {
        work.state.next(&wanted, &answers, &made, now)
    };
    let mut known = known(&work)?;
    let found = systems::name(&work, &wanted, &mut known, &made)?;
    let candidates = known.candidates(&wanted, &answers, &work.state.walks, &work.state.build);
    let next = next.asking_again(known.contradicted(&wanted, &answers));
    let next = next.sorted(&candidates, &wanted, &work.state.numbers, &work.state.walks);
    write_json(&work.file("candidates.json"), &candidates)?;
    write_text(
        &work.file("candidates.md"),
        &candidates.page(&wanted, &work.state.numbers, &work.state.walks),
    )?;
    if request.evidence.is_some()
        && answers
            .values
            .keys()
            .any(|id| !made.proofs.contains_key(id))
    {
        return Err("a reviewed route does not resolve in the selected image".into());
    }
    write_json(&work.file("ids.json"), &made.table)?;
    write_json(&work.file("proofs.json"), &made.proofs)?;
    let page = report(&work.state, &wanted, &made) + &summary(&found, &wanted);
    write_text(&work.file("report.md"), &page)?;
    if request.json {
        super::print(&serde_json::json!({
            "schema": "sledgehammer.library-next/1",
            "systems": found.systems.iter().filter(|s| s.trust < Trust::Hint).count(),
            "next": next,
            "work": work.folder,
            "ids": made.proofs.len(),
            "drafts": drafts,
            "imported_sessions": work.state.played.len(),
            "unmapped_labels": work.state.played.values().flat_map(|p| p.labels.values())
                .filter(|status| *status == "unmapped").count(),
            "types": known.types(),
            "screen_matches": screen_matches(&work.state),
            "steps": work.state.steps,
        }))?;
    } else {
        let short = page.lines().take_while(|l| !l.starts_with("## "));
        println!("{}", short.collect::<Vec<_>>().join("\n").trim_end());
        println!("\nNext: {}", next.text);
        for name in &next.about {
            println!("  {name}");
        }
        if !next.by_screen.is_empty() {
            println!("\nBy the screen, with --shown:");
        }
        for name in &next.by_screen {
            println!("  {name}");
        }
        for name in &next.by_moving {
            println!(
                "\nBy moving it: let {name} walk straight ahead and pass --walks {name}, then \
                 stand still and pass --stands {name}, then walk again"
            );
        }
        if !next.nothing.is_empty() {
            println!(
                "\nNothing speaks for any place of these yet. Leave them until the rest is done, \
                 and then put them under \"none\": {}",
                next.nothing.join(", ")
            );
        }
        for trouble in &next.trouble {
            println!("\n{trouble}");
        }
        println!("\nFiles: {}", work.folder.display());
    }
    Ok(ExitCode::SUCCESS)
}

/// A route and a mapped field can describe the same bytes. Count descriptions,
/// not independent observations, and keep their private locations out of stdout.
fn screen_matches(state: &State) -> serde_json::Value {
    let mut matches = serde_json::Map::new();
    for (id, numbers) in &state.numbers {
        let fields = numbers.places.iter().filter(|p| p.kind.is_some()).count();
        let paths = numbers.places.iter().filter(|p| p.steps.is_some()).count();
        matches.insert(
            id.clone(),
            serde_json::json!({
                "readings": numbers.shown.len(),
                "candidates": numbers.places.len(),
                "mapped_fields": fields,
                "paths": paths,
                "restarted": numbers.restarted,
                "ambiguous": numbers.ambiguous(),
                "uncertain": numbers.uncertain,
                "unique_match": numbers.sure().is_some(),
            }),
        );
    }
    matches.into()
}

/// Finds the folder for this build of the game. The first time, the game's files are looked at.
fn open(request: &Request) -> Result<Work, String> {
    let root = std::fs::canonicalize(&request.folder)
        .map_err(|e| format!("{}: {e}", request.folder.display()))?;
    if let Some(folder) = &request.work {
        let file = folder.join("state.json");
        if file.exists() {
            let state: State = read_json(&file)?;
            if state.schema != STATE_SCHEMA {
                return Err(format!("{}: not a {STATE_SCHEMA} file", file.display()));
            }
            if state.folder != root {
                return Err("--work is the folder of another game".into());
            }
            let bytes = std::fs::read(&state.exe).map_err(|e| e.to_string())?;
            if file_sha256(&bytes) != state.build {
                return Err(
                    "the game was updated since. Use another --work for the new version, and \
                     carry the names over with `living-world carry`"
                        .into(),
                );
            }
            return Ok(Work {
                folder: folder.clone(),
                state,
            });
        }
    }
    let start = Instant::now();
    let found = look(&root, &request.options, &|line| eprintln!("  {line}"))?;
    if !found.anti_cheat.is_empty() {
        return Err(
            "there is an anti-cheat in the game's folder. Stop here and find out about it with \
             the person who asked, before anything looks at the running game"
                .into(),
        );
    }
    let exe = root.join(&found.main);
    let bytes = std::fs::read(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let build = file_sha256(&bytes);
    let folder = request.work.clone().unwrap_or_else(|| {
        let name = exe.file_stem().unwrap_or_default().to_string_lossy();
        let name = format!("{name}-{}", &build[..12]);
        Path::new(".sledgehammer-local").join("library").join(name)
    });
    if folder.join("state.json").exists() && request.work.is_none() {
        let state: State = read_json(&folder.join("state.json"))?;
        if state.folder == root && state.build == build {
            return Ok(Work { folder, state });
        }
    }
    std::fs::create_dir_all(&folder).map_err(|e| format!("{}: {e}", folder.display()))?;
    let home = found.home_module();
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    let mut work = Work {
        folder,
        state: State {
            schema: STATE_SCHEMA.into(),
            folder: root,
            exe,
            build,
            scrambled: matches!(image.code_state(), CodeState::Unreadable { .. }),
            live_refused: found.live_refused.clone(),
            ..State::default()
        },
    };
    write_json(&work.file("first-look.json"), &found)?;
    let code = home.map_or("not found".into(), |m| {
        format!("{:?}", m.code).to_lowercase()
    });
    let elsewhere = if found.home == found.main {
        ""
    } else {
        ". The code is in a library, which this tool does not make IDs for yet"
    };
    let note = format!("code {code}{elsewhere}");
    let seconds = start.elapsed().as_secs_f32();
    work.state
        .ended("first-look", Outcome::Found, note, seconds);
    work.keep()?;
    Ok(work)
}

/// The steps that read files only.
fn from_files(work: &mut Work, image: &PeImage<'_>) -> Result<(), String> {
    if !work.state.is_over("types-in-file") {
        work.step("types-in-file", |work| {
            let found = type_list::read(image, &|_| {});
            let report = program_types::report(&work.state.build, found);
            let fields: usize = report.types.iter().map(|t| t.fields.len()).sum();
            write_json(&work.file("types-file.json"), &report)?;
            let types = report.types.len();
            let mut note = format!(
                "{types} types with {fields} fields, {} functions",
                report.functions.len()
            );
            for l in &report.libraries {
                let theirs = l.types.len() + l.unnamed;
                note += &format!("; left out {theirs} types of {}, a library", l.name);
            }
            Ok((fields > 0 || !report.functions.is_empty(), note))
        })?;
    }
    if !work.state.is_over(NAMES_IN_PROGRAM) {
        let to = work.file("names-program.json");
        let args = [
            "types".into(),
            work.state.exe.to_string_lossy().into_owned(),
            "--data-only".into(),
            "--out".into(),
            to.to_string_lossy().into_owned(),
        ];
        work.step(NAMES_IN_PROGRAM, |work| {
            // What an earlier try left is no result of this one.
            if to.exists() {
                std::fs::remove_file(&to).map_err(|e| format!("{}: {e}", to.display()))?;
            }
            let log = work.file(&format!("{NAMES_IN_PROGRAM}.log"));
            // It is a short cut. Whatever keeps it from working, the running game can tell more.
            if let Err(why) = child(&args, &log, LONGEST[0]) {
                return Ok((false, why.trim_start_matches("error: ").to_owned()));
            }
            let report: FrozenTypes = read_json(&to)?;
            let fields: usize = report.types.iter().map(|t| t.fields.len()).sum();
            let types = report.types.len();
            Ok((fields > 0, format!("{types} types with {fields} fields")))
        })?;
    }
    if !work.state.scrambled && !work.state.is_over("own-names") {
        work.step("own-names", |work| {
            let report = self_names::learn(image, &work.state.build);
            write_json(&work.file("own-names.json"), &report)?;
            let names = report.records().count();
            Ok((names > 0, format!("{names} functions say their own name")))
        })?;
    }
    Ok(())
}

/// Takes in reports that were made by hand.
fn take_in(work: &mut Work, request: &Request) -> Result<(), String> {
    for (i, path) in request.types.iter().enumerate() {
        let report: FrozenTypes = read_json(path)?;
        if report.schema != FROZEN_TYPES_SCHEMA || report.build != work.state.build {
            return Err(format!(
                "{}: no list of types of this build",
                path.display()
            ));
        }
        let to = if i == 0 {
            "types-memory.json".into()
        } else {
            format!("types-memory-{i}.json")
        };
        write_json(&work.file(&to), &report)?;
        let note = format!("{} types, taken in", report.types.len());
        work.state.ended(TYPES_IN_MEMORY, Outcome::Found, note, 0.0);
    }
    if let Some(path) = &request.world {
        let map = read_map(path, &work.state.build)?;
        let first = !work.state.found(WORLD);
        let (step, to) = if first {
            (WORLD, "world-1.json")
        } else {
            (WORLD_AGAIN, "world-2.json")
        };
        write_compact(&work.file(to), &map)?;
        let note = format!("{} kinds, taken in", map.kinds.len());
        work.state.ended(step, Outcome::Found, note, 0.0);
    }
    work.keep()
}

/// Takes in what sessions of normal play told about the wanted values.
fn take_played(work: &mut Work, wanted: &Wanted, all: &[PathBuf]) -> Result<(), String> {
    let mut reports = Vec::new();
    for path in all {
        let learned: Learned = read_json(path)?;
        if learned.schema != LEARNED_SCHEMA
            || learned.build != work.state.build
            || learned.start == 0
        {
            return Err(format!("{}: no session of this build", path.display()));
        }
        reports.push(learned);
    }
    reports.sort_by_key(|r| r.start);
    for learned in reports {
        let sha256 = file_sha256(&serde_json::to_vec(&learned).map_err(|e| e.to_string())?);
        let previous = work.state.played.get(&learned.start);
        if previous.is_some_and(|p| p.sha256 != sha256) {
            return Err("conflicting reports for one launch. Review the original recording".into());
        }
        let mut report = Played {
            sha256,
            ..Played::default()
        };
        for (id, value) in &learned.values {
            let status = if !wanted.values.contains_key(id) {
                eprintln!("{id}: unmapped. Retained for review in state.json");
                "unmapped"
            } else if let Some(status) = previous
                .and_then(|r| r.labels.get(id))
                .filter(|s| *s != "unmapped")
            {
                status
            } else if work
                .state
                .played
                .iter()
                .any(|(s, r)| *s > learned.start && r.labels.contains_key(id))
            {
                "superseded"
            } else {
                let mut numbers = value.numbers();
                if let Some(old) = work.state.numbers.get(id).and_then(Numbers::sure) {
                    numbers.uncertain |=
                        !value.held || !value.spots.iter().any(|new| reviewed::same(old, new));
                }
                let status = if numbers.places.is_empty() {
                    "no_route"
                } else if numbers.sure().is_some() {
                    "matched"
                } else {
                    "ambiguous"
                };
                eprintln!("{id}: {} ways, taken in", numbers.places.len());
                work.state.numbers.insert(id.clone(), numbers);
                status
            };
            report.labels.insert(id.clone(), status.to_owned());
        }
        work.state.played.insert(learned.start, report);
    }
    work.keep()
}

fn write_compact<T: serde::Serialize>(path: &Path, what: &T) -> Result<(), String> {
    let text = serde_json::to_string(what).map_err(|e| e.to_string())?;
    write_text(path, &text)
}

fn read_map(path: &Path, build: &str) -> Result<Map, String> {
    let map: Map = read_json(path)?;
    if map.schema != LIVING_WORLD_SCHEMA || map.build != build {
        return Err(format!("{}: no map of this build", path.display()));
    }
    map.check()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(map)
}

/// Everything that the files in the folder tell.
fn known(work: &Work) -> Result<Known, String> {
    let mut reports: Vec<FrozenTypes> = Vec::new();
    // What the running game says goes first: it knows more places.
    let mut files: Vec<PathBuf> =
        vec![work.file("types-memory.json"), work.file("names-data.json")];
    files.extend((1..9).map(|i| work.file(&format!("types-memory-{i}.json"))));
    files.push(work.file("names-program.json"));
    files.push(work.file("types-file.json"));
    for path in files.iter().filter(|p| p.exists()) {
        reports.push(read_json(path)?);
    }
    let map = match work.state.found(WORLD) {
        true => Some(read_map(&work.file("world-1.json"), &work.state.build)?),
        false => None,
    };
    let mut known = Known::new(reports, map);
    if work.state.found(WORLD_AGAIN) {
        let again = read_map(&work.file("world-2.json"), &work.state.build)?;
        known.again = Some(again.kinds.into_iter().flat_map(|k| k.ways).collect());
    }
    let own = work.file("own-names.json");
    if own.exists() {
        let report: self_names::Report = read_json(&own)?;
        known
            .functions
            .extend(report.records().map(|r| NamedFunction {
                name: r.name,
                rva: r.rva.0,
                from: "its own logs",
            }));
    }
    let saves = work.file(SAVES_FILE);
    if saves.exists() {
        known.saves = Some(read_json(&saves)?);
    }
    Ok(known)
}

/// What functions did with files in a copy of the game.
const SAVES_FILE: &str = "saves.json";

/// Whether the search for the save functions is worth doing with these numbers.
fn can_prove_saves(
    work: &Work,
    wanted: &Wanted,
    answers: &Answers,
    shown: &[(String, String)],
) -> bool {
    const TELLING: f64 = 50.0;
    const TRIES: u32 = 2;
    let open = |role| {
        let mut all = wanted.functions.iter();
        all.any(|(id, f)| f.role() == Some(role) && !answers.has(id))
    };
    let done: Option<SavesFound> = read_json(&work.file(SAVES_FILE)).ok();
    let proven = |all: &[FileFunction]| all.iter().any(|f| f.proven);
    let left = done.is_none_or(|d| {
        open(Role::Save) && !proven(&d.save) || open(Role::Load) && !proven(&d.load)
    });
    let telling = shown.iter().any(|(_, text)| match Shown::parse(text) {
        Some(Shown::Number(n) | Shown::Cents(n)) => n.abs() >= TELLING,
        _ => false,
    });
    left && telling
        && (open(Role::Save) || open(Role::Load))
        && !work.state.scrambled
        && work.state.live_refused.is_none()
        && work.state.saves_tried < TRIES
}

/// Lets functions save and load in a copy of the game.
fn find_saves(
    work: &mut Work,
    pid: u32,
    copy: Option<&str>,
    shown: &[(String, String)],
    places: &[(String, u64)],
) -> Result<Option<SavesFound>, String> {
    let new = work.file("saves-new.json");
    let mut args: Vec<String> = vec![SAVES.into(), "--pid".into(), pid.to_string()];
    for (id, number) in shown {
        args.extend(["--shown".into(), format!("{id}={number}")]);
    }
    for (id, at) in places {
        args.extend(["--place".into(), format!("{id}={at:#x}")]);
    }
    if let Some(copy) = copy.filter(|c| *c != "live") {
        args.extend(["--copy".into(), copy.into()]);
    }
    args.extend(["--out".into(), new.to_string_lossy().into_owned()]);
    let mut kept = None;
    work.step(SAVES, |work| {
        if new.exists() {
            std::fs::remove_file(&new).map_err(|e| format!("{}: {e}", new.display()))?;
        }
        child(&args, &work.file(&format!("{SAVES}.log")), LONGEST[1])?;
        let found: SavesFound = read_json(&new)?;
        let proven = |f: &SavesFound| f.save.iter().chain(&f.load).filter(|f| f.proven).count();
        let to = work.file(SAVES_FILE);
        let old: Option<SavesFound> = read_json(&to).ok();
        // A later try with other numbers takes away nothing that an earlier one proved.
        let mut best = old
            .filter(|old| proven(old) > proven(&found))
            .unwrap_or_else(|| found.clone());
        kept = Some(found);
        // Addresses are worth nothing in the next start.
        best.kept.clear();
        let _ = std::fs::remove_file(&new);
        write_json(&to, &best)?;
        let note = format!(
            "{} functions write a file and {} read the save, {} proven",
            best.save.len(),
            best.load.len(),
            proven(&best)
        );
        Ok((!best.save.is_empty(), note))
    })?;
    Ok(kept)
}

/// How often ties between places may cost a run of the save functions.
const TIES: u32 = 3;

/// Where the candidates of the numbers on the screen are in this start of the game.
#[derive(Default)]
struct OpenPlaces {
    places: Vec<(String, u64)>,
    /// Some number has several that nothing else tells apart.
    tied: bool,
}

/// The few places that changed with each number on the screen and have no answer yet.
fn open_places(
    work: &Work,
    made: &Made,
    known: &Known,
    (wanted, answers): (&Wanted, &Answers),
    shown: &[(String, String)],
    pid: u32,
) -> Result<OpenPlaces, String> {
    let state = &work.state;
    let mut open = OpenPlaces::default();
    if state.scrambled || state.live_refused.is_some() {
        return Ok(open);
    }
    let game = open_game(pid)?;
    let word = |at: u64| game.word(at);
    for (id, _) in shown.iter().filter(|(id, _)| !made.reads.contains_key(id)) {
        let (Some(value), Some(numbers)) = (wanted.values.get(id), state.numbers.get(id)) else {
            continue;
        };
        let roots = roots(known, answers, made, &value.of);
        let found = numbers.open(&plain(&roots, game.base, &word));
        open.tied |= !found.is_empty() && numbers.sure().is_none();
        open.places
            .extend(found.into_iter().map(|at| (id.clone(), at)));
    }
    Ok(open)
}

/// Marks the candidates that the save is written from.
fn settle(
    work: &mut Work,
    made: &Made,
    known: &Known,
    (wanted, answers): (&Wanted, &Answers),
    game: &Game,
    found: &SavesFound,
) {
    let word = |at: u64| game.word(at);
    for (id, numbers) in &mut work.state.numbers {
        let cells = found.kept_at(id);
        let Some(value) = wanted.values.get(id).filter(|_| !cells.is_empty()) else {
            continue;
        };
        let roots = roots(known, answers, made, &value.of);
        if numbers.saved_from(&plain(&roots, game.base, &word), &cells) > 0 {
            eprintln!(
                "{id}: the save is written from {}",
                numbers.places[0].answer()
            );
        }
    }
}

/// Where to look when only known places are read.
fn plain<'a>(
    roots: &'a [(usize, u64, Vec<u32>)],
    base: u64,
    word: &'a dyn Fn(u64) -> Option<[u8; 8]>,
) -> Where<'a> {
    Where {
        roots,
        program: &[],
        base,
        word,
        wait: None,
    }
}

fn screen_binding(wanted: &Wanted, answers: &Answers, made: &Made, id: &str) -> Option<String> {
    let value = wanted.values.get(id)?;
    let binding = (
        value,
        wanted.things.get(&value.of)?,
        answers.values.get(id)?,
        answers.things.get(&value.of),
        made.reads.get(id)?,
    );
    Some(file_sha256(&serde_json::to_vec(&binding).ok()?))
}

fn put_together(
    work: &mut Work,
    wanted: &Wanted,
    answers: &Answers,
    known: &Known,
    image: &PeImage<'_>,
) -> Result<Made, String> {
    let other = match work.state.found(WORLD_AGAIN) {
        true => vec![read_map(&work.file("world-2.json"), &work.state.build)?],
        false => Vec::new(),
    };
    let readable = !work.state.scrambled;
    // Working out the classes takes a while, and only fields with an answer need them.
    let needs = readable && !(answers.things.is_empty() && answers.values.is_empty());
    let classes = if needs {
        Classes::find(image).ok()
    } else {
        None
    };
    let assemble = |state: &State| {
        make(Sources {
            wanted,
            answers,
            known,
            image,
            classes: classes.as_ref(),
            readable,
            other_starts: &other,
            on_screen: &state.on_screen,
            numbers: &state.numbers,
            walks: &state.walks,
        })
    };
    let made = assemble(&work.state);
    // Replaying a label against a new owner, field, or path starts from zero.
    // Rebuild on invalidation so old observations cannot survive on pointer IDs.
    let bindings = &work.state.screen_bindings;
    let before = work.state.on_screen.len();
    work.state.on_screen.retain(|id, _| {
        screen_binding(wanted, answers, &made, id).is_some_and(|key| bindings.get(id) == Some(&key))
    });
    if before == work.state.on_screen.len() {
        return Ok(made);
    }
    work.keep()?;
    Ok(assemble(&work.state))
}

/// Runs a step that reads the running game, as a program of its own: whatever goes wrong
/// there, what was found so far stays.
fn with_game(
    work: &mut Work,
    step: &'static str,
    wanted: &Wanted,
    pid: u32,
    copy: Option<&str>,
) -> Result<(), String> {
    let data_only = step == NAMES_IN_DATA || work.state.scrambled;
    let names = matches!(step, NAMES_IN_DATA | TYPES_IN_MEMORY);
    let mut args = vec![if names { "types" } else { "living-world" }.to_owned()];
    args.extend(["--pid".to_owned(), pid.to_string()]);
    if !names {
        // The player and other single things are kept only when somebody asks for them.
        let words = wanted.things.values().flat_map(|t| &t.words);
        for word in words.filter(|w| !w.contains(' ')) {
            args.extend(["--about".to_owned(), word.clone()]);
        }
    }
    if data_only {
        args.push("--data-only".into());
    } else if let Some(copy) = copy.filter(|c| !names || *c != "live") {
        args.extend(["--copy".to_owned(), copy.to_owned()]);
    }
    let to = work.file(match step {
        NAMES_IN_DATA => "names-data.json",
        TYPES_IN_MEMORY => "types-memory.json",
        WORLD => "world-1.json",
        _ => "world-2.json",
    });
    args.extend(["--out".to_owned(), to.to_string_lossy().into_owned()]);
    work.step(step, |work| {
        // What an earlier try left is no result of this one.
        if to.exists() {
            std::fs::remove_file(&to).map_err(|e| format!("{}: {e}", to.display()))?;
        }
        let log = work.file(&format!("{step}.log"));
        let ended = child(&args, &log, LONGEST[usize::from(!names)]);
        if names {
            if let Err(why) = ended {
                // That there is no list is an answer, and no fault.
                return match why.contains("no list of types found") {
                    true => Ok((
                        false,
                        "the game keeps no list that can be read this way".into(),
                    )),
                    false => Err(why),
                };
            }
            let report: FrozenTypes = read_json(&to)?;
            let fields: usize = report.types.iter().map(|t| t.fields.len()).sum();
            let types = report.types.len();
            return Ok((fields > 0, format!("{types} types with {fields} fields")));
        }
        ended?;
        let map = read_map(&to, &work.state.build)?;
        let ways = map.kinds.iter().filter(|k| !k.ways.is_empty()).count();
        Ok((
            true,
            format!(
                "{} kinds of things, ways to {ways} of them",
                map.kinds.len()
            ),
        ))
    })?;
    // A refusal is final: nothing is tried in another way.
    let said = work.state.steps.get(step).map(|d| d.note.clone());
    if let Some(why) = said.filter(|why| REFUSALS.iter().any(|r| why.contains(r))) {
        work.state.live_refused = Some(why);
        work.keep()?;
    }
    if !names && work.state.found(step) {
        work.state.starts.push(pid);
        work.keep()?;
    }
    Ok(())
}

/// Runs this program with other arguments. What it says goes to a file. The last line of that
/// is the reason when it fails.
fn child(args: &[String], log: &Path, minutes: u64) -> Result<(), String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let file = std::fs::File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
    let copy = file.try_clone().map_err(|e| e.to_string())?;
    let mut child = Command::new(me)
        .args(args)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(copy)
        .spawn()
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break status;
        }
        if start.elapsed() > Duration::from_secs(minutes * 60) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("it was not done after {minutes} minutes"));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    if status.success() {
        return Ok(());
    }
    let said = std::fs::read(log).unwrap_or_default();
    let said = String::from_utf8_lossy(&said);
    let told = said.lines().rev().find(|l| l.starts_with("error: "));
    let last = told.or_else(|| said.lines().rev().find(|l| !l.trim().is_empty()));
    Err(last.unwrap_or("it ended without a word").trim().to_owned())
}

/// The process of the game, when it runs.
#[cfg(windows)]
fn running(exe: &Path) -> Result<Option<u32>, String> {
    let name = exe.file_name().unwrap_or_default().to_string_lossy();
    match sledgehammer_emu::process::find(&name)?.as_slice() {
        [] => Ok(None),
        [pid] => Ok(Some(*pid)),
        many => Err(format!(
            "{} processes are called {name}; pass one of {many:?} as --pid",
            many.len()
        )),
    }
}

#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn running(_: &Path) -> Result<Option<u32>, String> {
    Ok(None)
}

/// Reads the places of some IDs in the running game, and keeps those numbers that are what its
/// screen shows. A value without a place is looked for by its number.
fn compare(
    work: &mut Work,
    made: &Made,
    known: &Known,
    (wanted, answers): (&Wanted, &Answers),
    shown: &[(String, String)],
    game: &Game,
    image: &PeImage<'_>,
) -> Result<(), String> {
    let mut traces = traces(work, game.start)?;
    let (base, word) = (game.base, |at: u64| game.word(at));
    let moment = Moment::with_images(&*game.data, &game.images);
    for (id, text) in shown {
        let number = Shown::parse(text).ok_or("--shown needs a number or a time")?;
        let Some(place) = made.reads.get(id) else {
            let value = wanted
                .values
                .get(id)
                .ok_or(format!("nobody asked for '{id}'"))?;
            if !wanted.things[&value.of].one {
                eprintln!(
                    "{id}: there are many of '{}', so one number tells nothing",
                    value.of
                );
                continue;
            }
            let roots = roots(known, answers, made, &value.of);
            let numbers = work.state.numbers.entry(id.clone()).or_default();
            // Only the first number is looked for in all of the program's data.
            let program = match numbers.shown.is_empty() {
                true => own_data(image, base, &|at, into| game.data.read(at, into)),
                false => Vec::new(),
            };
            let looked = Cell::new(Instant::now());
            let at = Where {
                roots: &roots,
                program: &program,
                base,
                word: &word,
                wait: Some(&|| {
                    std::thread::sleep(CLOCK);
                    Some(looked.replace(Instant::now()).elapsed().as_secs_f64())
                }),
            };
            let by_way = numbers.places.iter().any(|p| p.steps.is_some());
            let new_start = by_way && !traces.numbers.contains_key(id);
            let mut found = numbers.look(known, &at, text);
            // The ways were found in an earlier start of the game.
            if new_start {
                if matches!(found, Ok(Found::Left(_) | Found::Same(_))) {
                    numbers.restarted = true;
                } else {
                    eprintln!(
                        "{id}: no way from the last start of the game holds, so this begins again"
                    );
                    *numbers = Numbers::default();
                    found = Ok(Found::Nowhere(0));
                }
            }
            if !matches!(number, Shown::Time(_)) && !numbers.restarted {
                let trace = traces.numbers.entry(id.clone()).or_default();
                let left = trace.look(&moment, text);
                match &left {
                    Err(why) => eprintln!("{id}: {why}"),
                    Ok(left) => eprintln!("{id}: in all of the game's memory, {}", says(*left)),
                }
                if left.is_ok() && traces::join(numbers, trace, &moment, base, &known.sizes()) > 0 {
                    found = Ok(Found::Left(numbers.places.len()));
                }
            }
            tell(id, numbers, found);
            continue;
        };
        let Some(has) = place.value(base, &word) else {
            eprintln!("{id}: the way to it does not hold right now");
            work.state.on_screen.remove(id);
            work.state.screen_bindings.remove(id);
            work.state.numbers.remove(id);
            continue;
        };
        let fits = |number: Shown| number.fits(has, place.divide, place.whole());
        if fits(number) {
            eprintln!("{id}: the game has {has} there, as its screen shows");
            let key = screen_binding(wanted, answers, made, id)
                .ok_or("screen reading has no bound value")?;
            work.state.screen_bindings.insert(id.clone(), key);
            let all = work.state.on_screen.entry(id.clone()).or_default();
            // One that says no more than an earlier one is no second proof.
            if !all.iter().filter_map(|s| Shown::parse(s)).any(fits) {
                all.push(text.clone());
            }
        } else {
            eprintln!("{id}: the game has {has} there, and its screen shows {text}: wrong place");
            // One that does not fit ends what fitted by chance.
            work.state.on_screen.remove(id);
            work.state.screen_bindings.remove(id);
            work.state.numbers.remove(id);
        }
    }
    write_compact(&work.file(TRACES), &traces)?;
    work.keep()
}

/// Things from which a value is looked for. Without an answer, every single thing could be the
/// one.
fn roots(known: &Known, answers: &Answers, made: &Made, of: &str) -> Vec<(usize, u64, Vec<u32>)> {
    let kind = answers.things.get(of).and_then(|a| a.kind);
    match kind.zip(made.roots.get(of)) {
        Some((kind, (global, steps))) => vec![(kind, *global, steps.clone())],
        None => known.alone(),
    }
}

/// How many places are left, in words.
fn says(found: Found) -> String {
    let some = |left| match left {
        1 => "1 place has".into(),
        n => format!("{n} places have"),
    };
    match found {
        Found::Nowhere(0) => "no place has this number".into(),
        Found::Nowhere(left) => format!(
            "none of the {left} places that are left has this number, so it was not counted"
        ),
        Found::Same(left) | Found::Left(left) => format!("{} it", some(left)),
    }
}

/// Says what came of a number, and what to do next.
fn tell(id: &str, numbers: &Numbers, found: Result<Found, String>) {
    let some = |left| match left {
        1 => "1 place has".into(),
        n => format!("{n} places have"),
    };
    let ways = numbers.places.iter().any(|p| p.steps.is_some());
    match found {
        Err(why) => eprintln!("{id}: {why}"),
        Ok(Found::Nowhere(0)) => {
            eprintln!("{id}: nothing that the map leads to has this number");
        }
        Ok(Found::Nowhere(left)) => eprintln!(
            "{id}: {left} places had every number before, and not this one, so it was not \
             counted. If an earlier one was wrong, begin again with --forget {id}"
        ),
        Ok(_) if numbers.sure().is_some() => eprintln!(
            "{id}: one matching field remains. Candidate: {}",
            numbers.places[0].answer()
        ),
        Ok(_) if numbers.ambiguous() && numbers.best().is_some() => eprintln!(
            "{id}: {} candidates still agree. Check whether they lead to the same field or \
             include a display copy. Keep the choice open until you can tell them apart.",
            numbers.places.len()
        ),
        Ok(Found::Same(left)) => eprintln!(
            "{id}: {} this number, which was passed before. Only another one tells more, so \
             change it in the game first",
            some(left)
        ),
        Ok(Found::Left(left)) if ways && !numbers.restarted => {
            eprintln!(
                "{id}: {left} ways lead to it, and some only by chance. End the game, start it \
                 again, load a save and pass the number then: the right ones still hold"
            );
        }
        Ok(Found::Left(left)) => {
            let (what, then) = match numbers.ran {
                true => (
                    " and ran on like this clock",
                    "Pass the time again when half an hour or more is over in the game",
                ),
                false => ("", "Change it in the game and pass the new one"),
            };
            eprintln!("{id}: {} this number{what}. {then}", some(left));
            if left <= 5 || numbers.ran {
                for spot in numbers.places.iter().take(5) {
                    eprintln!("  {}{}", spot.answer(), spot.hint());
                }
            }
        }
    }
}

/// Looks for a thing while somebody lets it walk or stand.
fn follow(
    work: &mut Work,
    wanted: &Wanted,
    moves: &[(String, Does)],
    game: &Game,
    sizes: &Sizes,
) -> Result<(), String> {
    let mut traces = traces(work, game.start)?;
    let moment = Moment::with_images(&*game.data, &game.images);
    for (name, does) in moves {
        let thing = (wanted.things.get(name)).ok_or(format!("nobody asked for '{name}'"))?;
        if !thing.one {
            return Err(format!("there are many of '{name}', and nobody moves them"));
        }
        let walk = work.state.walks.entry(name.clone()).or_default();
        walk.places = traces.walkers.remove(name).unwrap_or_default();
        let eyes = Eyes::running(&moment);
        let next = match does {
            Does::Walks => "Now let it stand still and pass --stands",
            Does::Stands => "Now let it walk again and pass --walks",
        };
        match walk.look(&eyes, game.base, game.start, *does, sizes) {
            Err(why) => eprintln!("{name}: {why}"),
            Ok(Moved::Nothing) => eprintln!(
                "{name}: nothing did this, so it was not counted. It has to go on for as long as \
                 this looks, without a turn or a stop"
            ),
            Ok(Moved::Places(all, spot)) => eprintln!(
                "{name}: {all} places did the same so far, {spot} of them at one spot. {next} {name}"
            ),
            Ok(Moved::Ways(ways)) => eprintln!(
                "{name}: {ways} ways lead to what moved, and some only by chance. End the game, \
                 start it again, load a save, and let it walk and stand again: the right ones \
                 still hold"
            ),
            Ok(Moved::Held(ways)) if !walk.restarted => eprintln!(
                "{name}: {ways} ways from the last start of the game hold so far. {next} {name}"
            ),
            Ok(Moved::Held(ways)) => eprintln!(
                "{name}: {ways} ways still hold after a restart. Answer: {}",
                walk.ways[0].answer()
            ),
        }
        if !walk.places.is_empty() {
            (traces.walkers).insert(name.clone(), std::mem::take(&mut walk.places));
        }
    }
    write_compact(&work.file(TRACES), &traces)?;
    work.keep()
}

/// Addresses in the running game. They are worth nothing in its next start.
const TRACES: &str = "traces.json";

fn traces(work: &Work, start: u64) -> Result<Traces, String> {
    let file = work.file(TRACES);
    let mut traces: Traces = match file.exists() {
        true => read_json(&file)?,
        false => Traces::default(),
    };
    traces.begin(start);
    Ok(traces)
}

/// How long to wait between two looks at a clock.
const CLOCK: std::time::Duration = std::time::Duration::from_secs(3);

/// The running game. Only its data is read, and only what is asked for.
struct Game {
    /// Tells this start of the game from others.
    start: u64,
    /// Where the program is.
    base: u64,
    data: Box<dyn Source>,
    /// Where the program and its libraries begin and end.
    images: Vec<(u64, u64)>,
}

impl Game {
    fn word(&self, at: u64) -> Option<[u8; 8]> {
        let mut bytes = [0; 8];
        self.data.read(at, &mut bytes).then_some(bytes)
    }
}

/// Reads bytes of the game.
type Reads<'a> = &'a dyn Fn(u64, &mut [u8]) -> bool;

/// What the program can change of its own data, each part with its place from the program's start.
fn own_data(image: &PeImage<'_>, base: u64, read: Reads<'_>) -> Vec<(u64, Vec<u8>)> {
    const WRITABLE: u32 = 0x8000_0000;
    const PIECE: usize = 0x1000;
    let sections = image.sections().iter();
    let own = sections.filter(|s| !s.is_executable() && s.characteristics & WRITABLE != 0);
    own.map(|s| {
        let from = u64::from(s.virtual_address);
        let mut bytes = vec![0; s.virtual_size as usize];
        for (i, piece) in bytes.chunks_mut(PIECE).enumerate() {
            // What cannot be read stays zero.
            if !read(base + from + (i * PIECE) as u64, piece) {
                piece.fill(0);
            }
        }
        (from, bytes)
    })
    .collect()
}

#[cfg(not(windows))]
fn open_game(_: u32) -> Result<Game, String> {
    Err("reading a running game needs Windows".into())
}

#[cfg(windows)]
fn open_game(pid: u32) -> Result<Game, String> {
    use sledgehammer_emu::process::RunningData;

    let game = RunningData::open(pid).map_err(|e| e.to_string())?;
    Ok(Game {
        start: game.started()?,
        base: *game.modules().first().ok_or("no program")?,
        images: game.images.clone(),
        data: Box::new(game),
    })
}

#[cfg(test)]
mod tests {
    use super::{parse, screen_matches, State};
    use serde_json::json;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn screen_summary_distinguishes_a_tie_from_an_unchecked_path() {
        let mut state = State::default();
        let search = serde_json::from_value(json!({
            "shown": ["80", "63", "51"],
            "places": [
                {"global": 1234, "steps": [16], "offset": 4, "type": "i32", "moved": true},
                {"kind": 5, "offset": 4, "type": "i32", "moved": true}
            ]
        }))
        .unwrap();
        state.numbers.insert("health".into(), search);
        assert_eq!(
            screen_matches(&state)["health"],
            json!({
                "readings": 3, "candidates": 2, "mapped_fields": 1, "paths": 1,
                "restarted": false, "ambiguous": true, "unique_match": false, "uncertain": false
            })
        );
        state.numbers.get_mut("health").unwrap().places.pop();
        let result = screen_matches(&state);
        assert_eq!(result["health"]["ambiguous"], false);
        assert_eq!(result["health"]["unique_match"], false);
        state.numbers.get_mut("health").unwrap().restarted = true;
        assert_eq!(screen_matches(&state)["health"]["unique_match"], true);
    }

    #[test]
    fn it_needs_a_folder_and_a_list() {
        let request = parse(&args(
            "game --want w.json --loaded --shown player.gold=250 --shown player.health=87.5",
        ))
        .unwrap();
        assert!(request.loaded);
        assert_eq!(request.shown.len(), 2);
        let request = parse(&args("game --want w.json --copy live")).unwrap();
        assert_eq!(request.copy.as_deref(), Some("live"));
        let request = parse(&args("game --want w.json --accept money --accept skills")).unwrap();
        assert_eq!(request.accept, ["money", "skills"]);
        for bad in [
            "game --want w.json --offline --loaded",
            "game --want w.json --offline --pid 42",
            "game --want w.json --offline --shown player.gold=42",
            "game --want w.json --offline --walks player",
            "game --want w.json --evidence ledger.json --played report.json",
            "game",
            "--want w.json",
            "game other --want w.json",
            "game --want w.json --shown player.gold",
            "game --want w.json --shown player.gold=many",
            "game --want w.json --shown player.gold=NaN",
            "game --want w.json --shown world.time=25:10",
            "game --want w.json --pid four",
            "game --want w.json --copy all",
            "game --want w.json --wat",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
