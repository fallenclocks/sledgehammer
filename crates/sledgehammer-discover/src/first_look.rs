//! The first look at a game that nobody has mapped: what its files offer, and what to try
//! first.
//!
//! [`look`] only reads files. It answers the questions that decide how a game is best opened
//! up (is the code readable, does the game keep a database, a list of its own types, a script
//! system, a save that can be read?) and [`plan`] puts Sledgehammer's methods in order for
//! this game. An answer says what was found. "Not found" never means that a game has no such
//! thing, only that its files do not show it.

mod folders;
mod module;
mod plan;
mod save;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use sledgehammer_index::engine_pack::identify::evaluate_hazards;
use sledgehammer_index::engine_pack::Pack;
use sledgehammer_index::inventory::{self, Entry, GameCandidate, Kind};
use sledgehammer_index::{catalog, il2cpp};
use sledgehammer_scan::PeImage;

pub use folders::user_folders;
pub use module::{Code, Module};
pub use plan::Step;
pub use save::{look_at, SaveLook, SaveState};

/// Schema identifier of the report.
pub const FIRST_LOOK_SCHEMA: &str = "sledgehammer.first-look/1";
/// A main program with this many functions is no mere starter.
const NO_STARTER: usize = 5_000;
/// Fewest functions of a library that can hold a game, and how many times those of the starter.
const GAME_LIBRARY: usize = 1_000;
const TIMES_STARTER: usize = 5;
/// How many times larger than the next one a program must be to be taken for the main one.
const TIMES_NEXT: u64 = 4;
/// Files whose first bytes are read in the search for databases.
const HEADERS_READ: usize = 100_000;
/// Most paths that one list of the report holds.
const LISTED: usize = 50;
/// The engine packs that Sledgehammer ships for real engines.
const PACKS: [&str; 3] = [
    include_str!("../../../packs/redengine4.json"),
    include_str!("../../../packs/unity-il2cpp.json"),
    include_str!("../../../packs/unreal.json"),
];

/// What to look at.
#[derive(Debug, Clone)]
pub struct Options {
    /// The main program, when the choice among several is not clear.
    pub exe: Option<PathBuf>,
    /// A save, or a folder with saves. Without it, one is looked for in `user_folders`.
    pub save: Option<PathBuf>,
    /// Folders of the user in which games keep saves. Empty means: do not look.
    pub user_folders: Vec<PathBuf>,
    /// Engine packs besides those that Sledgehammer ships.
    pub packs: Vec<Pack>,
    /// No further program file is begun after this time.
    pub time: Duration,
}

/// The save that was looked at.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Save {
    /// The file.
    pub path: PathBuf,
    /// Whether it was found by the name of the game. It can belong to something else.
    pub guessed: bool,
    /// What it looks like.
    #[serde(flatten)]
    pub look: SaveLook,
}

/// What the files of a game offer.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FirstLook {
    /// Always [`FIRST_LOOK_SCHEMA`].
    pub schema: &'static str,
    /// The folder of the game.
    pub root: PathBuf,
    /// The program that starts the game, below `root`.
    pub main: PathBuf,
    /// The file that seems to hold the game's own code. Often the same.
    pub home: PathBuf,
    /// Program files that were read, those with the most functions first.
    pub modules: Vec<Module>,
    /// Program files that were left out, because the time was up or they could not be read.
    pub modules_left_out: usize,
    /// Engine packs that recognise the game.
    pub engines: Vec<String>,
    /// Why Sledgehammer's tools refuse work in the running game, when a pack says so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_refused: Option<String>,
    /// Files or folders of an anti-cheat.
    pub anti_cheat: Vec<PathBuf>,
    /// Files that begin like an SQLite database.
    pub databases: Vec<PathBuf>,
    /// Maps of the game's types that lie in the folder, made for people who write mods.
    pub type_maps: Vec<PathBuf>,
    /// Script files that lie in the folder, by their ending. Some are compiled.
    pub script_files: BTreeMap<String, usize>,
    /// Data files that lie open as text, by their ending.
    pub text_files: BTreeMap<String, usize>,
    /// Large archives, by their ending. What is in them is not read here.
    pub archives: BTreeMap<String, usize>,
    /// Metadata of a Unity game, and whether it can be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub il2cpp: Option<Il2Cpp>,
    /// A save, when one was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save: Option<Save>,
    /// What to try, best first.
    pub plan: Vec<Step>,
    /// Seconds that all this took.
    pub seconds: f32,
}

/// The names of a Unity game, which lie in a file of their own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Il2Cpp {
    /// The file.
    pub path: PathBuf,
    /// Its types, or none when it cannot be read.
    pub types: Option<usize>,
}

impl FirstLook {
    /// The program files that are no widespread library: the game, its engine and its parts.
    pub fn own(&self) -> impl Iterator<Item = &Module> {
        self.modules.iter().filter(|m| !m.library)
    }

    /// The file that seems to hold the game's own code.
    #[must_use]
    pub fn home_module(&self) -> Option<&Module> {
        self.modules.iter().find(|m| m.path == self.home)
    }

    /// The file to ask about something: the one with the game's own code when it has at least
    /// `enough`, otherwise the one with the most.
    fn best(&self, enough: usize, count: impl Fn(&Module) -> usize) -> Option<&Module> {
        self.own()
            .filter(|m| count(m) >= enough)
            .max_by_key(|m| (m.path == self.home, count(m)))
    }
}

/// Looks at the game in the folder `root`. `tell` hears what is being done.
///
/// # Errors
/// The folder cannot be read, or it is not clear which program starts the game.
pub fn look(root: &Path, options: &Options, tell: &dyn Fn(String)) -> Result<FirstLook, String> {
    let start = Instant::now();
    let root = root
        .canonicalize()
        .map_err(|e| format!("{}: {e}", root.display()))?;
    if root.parent().is_none() {
        return Err("give the folder of one game, not a whole drive".into());
    }
    // `scan` leaves out an output folder. Name one that does not exist.
    let entries = inventory::scan(&root, &root.join(".sledgehammer-first-look-none"))?;
    tell(format!("{} files", entries.len()));
    let main = main_program(&root, &entries, options.exe.as_deref(), tell)?;
    let home = home(&root, &entries, &main);
    let (modules, modules_left_out) = modules(&root, &entries, &main, &home, options.time, tell);
    if !modules.iter().any(|m| m.path == main) {
        return Err(format!("{}: cannot be read", main.display()));
    }
    let mut found = FirstLook {
        schema: FIRST_LOOK_SCHEMA,
        engines: Vec::new(),
        live_refused: None,
        anti_cheat: anti_cheat(&entries),
        databases: databases(&root, &entries),
        type_maps: type_maps(&entries),
        script_files: endings(&entries, SCRIPTS),
        text_files: endings(&entries, TEXTS),
        archives: endings(&entries, ARCHIVES),
        il2cpp: il2cpp(&root, &entries),
        save: save(&root, &main, &home, options)?,
        plan: Vec::new(),
        seconds: 0.0,
        root,
        main,
        home,
        modules,
        modules_left_out,
    };
    tell("engine".into());
    engine(&mut found, &options.packs)?;
    found.plan = plan::plan(&found);
    found.seconds = start.elapsed().as_secs_f32();
    Ok(found)
}

fn main_program(
    root: &Path,
    entries: &[Entry],
    exe: Option<&Path>,
    tell: &dyn Fn(String),
) -> Result<PathBuf, String> {
    let mut choice = inventory::game_selection(root, entries, exe)?;
    if choice.selected.is_none() {
        if let Some((path, why)) = likely_program(root, &choice.candidates) {
            tell(format!("several programs, took {why}. --exe names another"));
            choice.selected = Some(path);
        }
    }
    choice.selected.ok_or_else(|| {
        let some: Vec<String> = choice
            .candidates
            .iter()
            .take(12)
            .map(|c| format!("  {}", c.path.display()))
            .collect();
        format!(
            "{}; choose one with --exe:\n{}",
            choice.reason,
            some.join("\n")
        )
    })
}

/// The one program among several that is called like the folder of the game, or that is far
/// larger than the others. Helpers do not count: an installer or a compiler of scripts can be
/// larger than the game.
fn likely_program(root: &Path, all: &[GameCandidate]) -> Option<(PathBuf, &'static str)> {
    let tools = ["tools", "tool", "redist", "installers", "support"];
    let mut some: Vec<_> = all
        .iter()
        .filter(|c| !c.reasons.iter().any(|r| r.contains("helper")))
        .filter(|c| !below(&c.path, &tools))
        .collect();
    let plain = |name: Option<&std::ffi::OsStr>| {
        name.map(|n| folders::plain(&n.to_string_lossy()))
            .unwrap_or_default()
    };
    let folder = plain(root.file_name());
    let mut named = some.iter().filter(|c| plain(c.path.file_stem()) == folder);
    if let (Some(one), None) = (named.next(), named.next()) {
        return Some((one.path.clone(), "the one that is called like the folder"));
    }
    some.sort_by_key(|c| std::cmp::Reverse(c.size));
    match some.as_slice() {
        [one] => Some((one.path.clone(), "the only one that is no helper")),
        [largest, next, ..] if largest.size >= next.size.saturating_mul(TIMES_NEXT) => {
            Some((largest.path.clone(), "the largest by far"))
        }
        _ => None,
    }
}

/// Whether a path below the folder of the game names one of these folders.
fn below(path: &Path, folders: &[&str]) -> bool {
    path.parent().is_some_and(|parent| {
        parent.components().any(|c| {
            let name = c.as_os_str().to_string_lossy().to_ascii_lowercase();
            folders.contains(&name.as_str())
        })
    })
}

/// The file with the game's own code, below `root`. A main program of a few hundred kilobytes only starts
/// the game, whose code then lies in the largest library outside the engine's folders.
#[must_use]
pub fn home(root: &Path, entries: &[Entry], main: &Path) -> PathBuf {
    let functions = |path: &Path| {
        let bytes = std::fs::read(root.join(path)).unwrap_or_default();
        PeImage::from_file_bytes(&bytes).map_or(0, |image| image.runtime_function_count())
    };
    let of_main = functions(main);
    if of_main >= NO_STARTER {
        return main.to_path_buf();
    }
    let foreign = [
        "engine",
        "thirdparty",
        "plugins",
        "redist",
        "redistributables",
    ];
    let largest = entries
        .iter()
        .filter(|e| e.kind == Kind::Dll && e.reason.is_none() && !below(&e.path, &foreign))
        .max_by_key(|e| e.size);
    let enough = GAME_LIBRARY.max(of_main * TIMES_STARTER);
    match largest {
        Some(library) if functions(&library.path) >= enough => library.path.clone(),
        _ => main.to_path_buf(),
    }
}

/// Reads the program files, the main ones first and then by size.
fn modules(
    root: &Path,
    entries: &[Entry],
    main: &Path,
    home: &Path,
    time: Duration,
    tell: &dyn Fn(String),
) -> (Vec<Module>, usize) {
    let start = Instant::now();
    let first = |e: &Entry| e.path == main || e.path == home;
    let mut files: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.reason.is_none())
        .filter(|e| e.kind == Kind::Dll || first(e))
        .collect();
    files.sort_by(|a, b| (first(b), b.size, &a.path).cmp(&(first(a), a.size, &b.path)));
    let mut out = Vec::new();
    let mut left_out = 0;
    for (n, file) in files.iter().enumerate() {
        if !first(file) && start.elapsed() > time {
            left_out += files.len() - n;
            break;
        }
        if first(file) || n % 25 == 0 {
            tell(format!("program file {} of {}", n + 1, files.len()));
        }
        match module::look(root, &file.path, first(file)) {
            Ok(module) => out.push(module),
            Err(_) => left_out += 1,
        }
    }
    out.sort_by(|a, b| (b.functions, &a.path).cmp(&(a.functions, &b.path)));
    (out, left_out)
}

const SCRIPTS: &[&str] = &[
    "lua",
    "luac",
    "nut",
    "as",
    "py",
    "js",
    "ws",
    "reds",
    "psc",
    "pex",
    "gsc",
    "csc",
    "gd",
    "wren",
    "cs",
    "wasm",
    "ink",
    "redscripts",
];
const TEXTS: &[&str] = &[
    "json", "xml", "csv", "yaml", "yml", "toml", "ini", "cfg", "txt",
];
const ARCHIVES: &[&str] = &[
    "pak", "ucas", "utoc", "zip", "rpf", "arc", "archive", "bundle", "ba2", "bsa", "pck", "assets",
    "forge", "big", "dat",
];

fn ending(path: &Path) -> String {
    path.extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn endings(entries: &[Entry], wanted: &[&str]) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for end in entries.iter().map(|e| ending(&e.path)) {
        if wanted.contains(&end.as_str()) {
            *out.entry(end).or_default() += 1;
        }
    }
    out
}

fn type_maps(entries: &[Entry]) -> Vec<PathBuf> {
    entries
        .iter()
        .map(|e| &e.path)
        .filter(|p| {
            let stem = p.file_stem().unwrap_or_default();
            ending(p) == "usmap" || (ending(p) == "zip" && stem.eq_ignore_ascii_case("headers"))
        })
        .take(LISTED)
        .cloned()
        .collect()
}

fn anti_cheat(entries: &[Entry]) -> Vec<PathBuf> {
    let known = |name: &str| {
        sledgehammer_gate::ANTI_CHEAT_FILES.contains(&name)
            || sledgehammer_gate::ANTI_CHEAT_MODULES.contains(&name)
    };
    let mut out = BTreeSet::new();
    for path in entries.iter().map(|e| &e.path) {
        // The folder is named once, not each file in it.
        let hit = path.ancestors().filter(|part| {
            part.file_name()
                .is_some_and(|n| known(&n.to_string_lossy().to_ascii_lowercase()))
        });
        out.extend(hit.last().map(Path::to_path_buf));
    }
    out.into_iter().take(LISTED).collect()
}

fn databases(root: &Path, entries: &[Entry]) -> Vec<PathBuf> {
    let mark = b"SQLite format 3\0";
    entries
        .iter()
        .filter(|e| e.size > 512 && !matches!(e.kind, Kind::Exe | Kind::Dll | Kind::Inaccessible))
        .take(HEADERS_READ)
        .filter(|e| {
            let mut start = [0u8; 16];
            inventory::open_file(root, &e.path)
                .and_then(|mut f: File| f.read_exact(&mut start))
                .is_ok_and(|()| &start == mark)
        })
        .map(|e| e.path.clone())
        .take(LISTED)
        .collect()
}

fn il2cpp(root: &Path, entries: &[Entry]) -> Option<Il2Cpp> {
    let file = entries.iter().find(|e| {
        e.path
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case("global-metadata.dat"))
    })?;
    let bytes = std::fs::read(root.join(&file.path)).ok()?;
    Some(Il2Cpp {
        path: file.path.clone(),
        types: il2cpp::parse_global_metadata(&bytes)
            .ok()
            .map(|report| report.types.len()),
    })
}

fn save(root: &Path, main: &Path, home: &Path, options: &Options) -> Result<Option<Save>, String> {
    let (path, guessed) = match &options.save {
        Some(given) if given.is_dir() => {
            let newest = folders::newest_in(given);
            let path = newest.ok_or_else(|| format!("{}: no save in it", given.display()))?;
            (path, false)
        }
        Some(given) => (given.clone(), false),
        None => match folders::newest_save(&options.user_folders, &names(root, main, home)) {
            Some(path) => (path, true),
            None => return Ok(None),
        },
    };
    let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(Save {
        look: save::look_at(&bytes),
        path,
        guessed,
    }))
}

/// What a game's folder for saves can be called: like its install folder, its program, or the
/// project folder in which its program files stand.
fn names(root: &Path, main: &Path, home: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut add = |name: Option<&std::ffi::OsStr>| {
        if let Some(name) = name.and_then(|n| n.to_str()) {
            out.insert(folders::plain(name));
        }
    };
    add(root.file_name());
    for path in [main, home] {
        add(path.file_stem());
        add(path.iter().next().filter(|_| path.iter().count() > 1));
    }
    // Names that many programs have say nothing.
    let common = [
        "engine", "bin", "binaries", "win64", "x64", "game", "launcher", "build",
    ];
    out.retain(|n| n.len() > 2 && !common.contains(&n.as_str()));
    out
}

/// Asks the engine packs. The main program can be a small starter, so the texts and classes of
/// the file with the game's code count too.
fn engine(found: &mut FirstLook, more: &[Pack]) -> Result<(), String> {
    let mut packs = PACKS
        .iter()
        .map(|text| Pack::parse(text.as_bytes()))
        .collect::<Result<Vec<_>, _>>()?;
    packs.retain(|own| more.iter().all(|m| m.id != own.id));
    packs.extend(more.iter().cloned());
    let bytes = std::fs::read(found.root.join(&found.main)).map_err(|e| e.to_string())?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    let name = found.main.file_name().unwrap_or_default();
    let of_home = if found.home == found.main {
        None
    } else {
        let bytes = std::fs::read(found.root.join(&found.home)).map_err(|e| e.to_string())?;
        PeImage::from_file_bytes(&bytes)
            .ok()
            .map(|image| catalog::harvest(&image))
    };
    let (report, verdict) = evaluate_hazards(
        &bytes,
        &image,
        &catalog::harvest(&image),
        of_home.as_ref(),
        Some(&found.root),
        &packs,
        &name.to_string_lossy(),
        None,
    )?;
    found.engines = report.applies;
    found.live_refused = verdict.check_live_or_harvest().err();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choice(folder: &str, files: &[(&str, u64, &str)]) -> Option<String> {
        let all: Vec<GameCandidate> = files
            .iter()
            .map(|(path, size, reason)| GameCandidate {
                path: path.into(),
                size: *size,
                reasons: vec![(*reason).into()],
            })
            .collect();
        likely_program(Path::new(folder), &all).map(|(p, _)| p.to_string_lossy().into_owned())
    }

    #[test]
    fn a_helper_larger_than_the_game_is_not_taken() {
        let plain = "eligible x64 executable";
        let installer = [
            ("Setup.exe", 172, "likely launcher, helper or runtime"),
            ("MG9.exe", 90, plain),
            ("PlayMG9.exe", 2, plain),
        ];
        assert_eq!(choice("Some Long Title", &installer).unwrap(), "MG9.exe");
        let compiler = [
            ("engine/tools/cc.exe", 130, plain),
            ("bin/x64/MyGame2.exe", 88, plain),
            ("bin/x64/Reporter.exe", 40, plain),
        ];
        assert_eq!(
            choice("My Game 2", &compiler).unwrap(),
            "bin/x64/MyGame2.exe"
        );
        assert_eq!(choice("Other", &compiler), None);
    }
}
