//! Which method to try first on this game.

use std::path::Path;

use serde::Serialize;

use super::save::{SaveState, MANY_NAMES};
use super::{Code, FirstLook, Module};

/// Fewer sure fields than this are no list of the game's own types. Libraries bring small ones.
const REAL_TYPE_LIST: usize = 200;
/// Fewer named functions than this are not worth a step.
const REAL_FUNCTION_TABLE: usize = 50;
/// The same for functions that say their own name.
const REAL_SELF_NAMES: usize = 50;
/// The same for classes with names.
const REAL_CLASSES: usize = 100;

/// One method, and why it suits the game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    /// What to do, in a few words.
    pub what: String,
    /// What was found that speaks for it.
    pub why: String,
    /// The command, or the guide when there is no single command.
    pub how: String,
    /// Whether the game must run for it.
    pub needs_game: bool,
}

struct Plan(Vec<Step>);

impl Plan {
    fn files(&mut self, what: &str, why: String, how: String) {
        self.push(what, why, how, false);
    }

    fn game(&mut self, what: &str, why: String, how: String) {
        self.push(what, why, how, true);
    }

    fn push(&mut self, what: &str, why: String, how: String, needs_game: bool) {
        self.0.push(Step {
            what: what.into(),
            why,
            how,
            needs_game,
        });
    }
}

/// The methods that fit, best first: what the game itself names or keeps open, then what has to
/// be worked out from its code, then what needs the running game.
pub(super) fn plan(found: &FirstLook) -> Vec<Step> {
    let mut plan = Plan(Vec::new());
    let command = |name: &str, path: &Path, rest: &str| {
        format!(
            "sledgehammer-discover {name} \"{}\"{rest}",
            found.root.join(path).display()
        )
    };
    if !found.anti_cheat.is_empty() {
        plan.files(
            "Find out about the anti-cheat before anything is loaded into the game",
            format!(
                "{} in the game's folder",
                some(found.anti_cheat.len(), "sign of one")
            ),
            "docs/ARCHITECTURE.md, the safety gate".into(),
        );
    }
    if closed(found) {
        plan.files(
            "Leave the code alone and work from data, saves and what the game shows",
            "the program is packed or encrypted on disk, and Sledgehammer does not get around \
             that"
                .into(),
            "No command. The steps below need no code".into(),
        );
    }
    if let Some(percent) = partly(found) {
        plan.files(
            "Expect gaps in everything that comes from the code",
            format!(
                "{percent}% of it is scrambled on disk, and Sledgehammer does not get around that. \
                 Names, texts and tables in data are complete"
            ),
            "No command. A function that no step below shows can still be there".into(),
        );
    }
    data(found, &mut plan, &command);
    names(found, &mut plan, &command);
    code(found, &mut plan, &command);
    running(found, &mut plan);
    plan.0
}

fn closed(found: &FirstLook) -> bool {
    found
        .home_module()
        .is_some_and(|m| m.code == Code::Scrambled)
}

/// Percent of the game's code that is scrambled, when only a part is.
fn partly(found: &FirstLook) -> Option<u8> {
    match found.home_module()?.code {
        Code::Partly { scrambled_percent } => Some(scrambled_percent),
        _ => None,
    }
}

/// The file with SQLite in it, best one whose functions are known.
fn sqlite(found: &FirstLook) -> Option<&Module> {
    let all = || found.modules.iter();
    all()
        .find(|m| !m.sqlite.is_empty())
        .or_else(|| all().find(|m| m.sqlite_without_list))
}

fn data(found: &FirstLook, plan: &mut Plan, command: &dyn Fn(&str, &Path, &str) -> String) {
    if let Some(module) = sqlite(found).filter(|_| !found.databases.is_empty()) {
        plan.files(
            "Change the game through its database",
            format!(
                "SQLite is in the program, and {} in the folder",
                some(found.databases.len(), "open database")
            ),
            command("sqlite", &module.path, ""),
        );
    }
    let scripts: usize = found.script_files.values().sum();
    if scripts > 0 {
        plan.files(
            "Read the script files",
            format!(
                "{} ({})",
                some(scripts, "script file"),
                list(&found.script_files)
            ),
            "They say what the game's own functions are called, unless they belong to a library. \
             Compiled ones need a decompiler"
                .into(),
        );
    }
}

fn names(found: &FirstLook, plan: &mut Plan, command: &dyn Fn(&str, &Path, &str) -> String) {
    if let Some(map) = found.type_maps.first() {
        plan.files(
            "Read the map of its types that the game ships",
            format!(
                "{} for people who write mods",
                some(found.type_maps.len(), "file")
            ),
            format!("The file \"{}\"", found.root.join(map).display()),
        );
    }
    if let Some(unity) = &found.il2cpp {
        plan.files(
            "Read the names of the Unity game",
            unity.types.map_or_else(
                || "it has metadata, but that cannot be read. It may be scrambled".into(),
                |n| format!("its metadata names {}", some(n, "type")),
            ),
            format!(
                "sledgehammer-discover read-il2cpp --metadata \"{}\" --out il2cpp.json",
                found.root.join(&unity.path).display()
            ),
        );
    }
    if let Some(m) = found.best(REAL_TYPE_LIST, |m| m.sure_fields) {
        plan.files(
            "Look up types and fields by the game's own names",
            format!(
                "{} with {}{}",
                some(m.types, "named type"),
                some(m.sure_fields, "sure field"),
                also(found, m, |o| o.sure_fields >= REAL_TYPE_LIST),
            ),
            command("types", &m.path, " --find health --out types.json"),
        );
        if m.microsoft && m.code.opens() {
            plan.files(
                "Ask which code uses a field",
                "the list of types and readable code can be joined".into(),
                command("who-uses", &m.path, " --member \"<Type.field>\""),
            );
        }
    }
    if let Some(m) = found.best(REAL_FUNCTION_TABLE, |m| m.named_functions) {
        plan.files(
            "Look up functions by the names that tables give them",
            format!(
                "{} in tables{}",
                some(m.named_functions, "named function"),
                also(found, m, |o| o.named_functions >= REAL_FUNCTION_TABLE),
            ),
            command("types", &m.path, " --find save --out types.json"),
        );
    }
    if let Some(m) = found.best(REAL_FUNCTION_TABLE, |m| m.exports_with_types) {
        plan.files(
            "Look up functions among the exported names",
            format!(
                "{} with class and parameters{}",
                some(m.exports_with_types, "exported name"),
                also(found, m, |o| o.exports_with_types >= REAL_FUNCTION_TABLE),
            ),
            format!(
                "dumpbin /exports \"{}\"",
                found.root.join(&m.path).display()
            ),
        );
    }
    let scripts = found.modules.iter().find(|m| !m.scripts.is_empty());
    if let Some(m) = scripts {
        plan.files(
            "Find the functions that the game hands to its scripts",
            format!("marks of {}", m.scripts.join(" and ")),
            command("catalog", &m.path, " --out catalog.json"),
        );
    }
    if let Some(m) = found.best(REAL_SELF_NAMES, |m| m.self_names) {
        plan.files(
            "Take the names from assertions and logs",
            format!("{} say their own name", some(m.self_names, "function")),
            command("self-names", &m.path, " --book names.json"),
        );
    }
    if let Some(module) = sqlite(found).filter(|_| found.databases.is_empty()) {
        plan.files(
            "Find out what the game uses its SQLite for",
            "SQLite is there, but no open database lies in the folder. It can be packed, or \
             belong to a library"
                .into(),
            command("sqlite", &module.path, ""),
        );
    }
    if found.modules.iter().any(|m| m.symbols) {
        plan.files(
            "Keep the symbol files as an answer key",
            format!(
                "{} beside the program files name every function",
                some(found.modules.iter().filter(|m| m.symbols).count(), "file")
            ),
            "A debugger reads them. Other games rarely ship them, so do not build on them".into(),
        );
    }
}

fn code(found: &FirstLook, plan: &mut Plan, command: &dyn Fn(&str, &Path, &str) -> String) {
    let Some(home) = found.home_module() else {
        return;
    };
    if !home.code.opens() {
        return;
    }
    if home.rtti_classes >= REAL_CLASSES {
        plan.files(
            "Start from classes that keep their names",
            some(home.rtti_classes, "named class"),
            command("rtti", &home.path, " --limit 0"),
        );
    }
    if home.microsoft {
        plan.files(
            "Get a table of contents of the code",
            "Microsoft's linker made the program, so it can be cut back into its source files"
                .into(),
            command("pieces", &home.path, " --find save"),
        );
        plan.files(
            "Work out classes and members without names",
            match partly(found) {
                Some(percent) => format!(
                    "{}, {percent}% of their code scrambled",
                    some(home.functions, "function")
                ),
                None => format!("{} are readable", some(home.functions, "function")),
            },
            command("classes", &home.path, " --out classes.json"),
        );
    }
}

fn running(found: &FirstLook, plan: &mut Plan) {
    let process = found
        .main
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    if let Some(reason) = &found.live_refused {
        plan.files(
            "List the game in its engine pack before live work",
            reason.clone(),
            "packs/README.md. Pass your copy of the pack with --pack".into(),
        );
    }
    let closed = closed(found) || partly(found).is_some();
    let listed = found.own().any(|m| m.sure_fields >= REAL_TYPE_LIST);
    // Protected code stays closed, so no step here calls it.
    if !listed && closed {
        plan.game(
            "Read the names of the game's data at the main menu",
            "many engines list their types in memory at the start, and that needs no code".into(),
            format!("sledgehammer-discover types --process {process} --data-only --find health"),
        );
    }
    if !listed && !closed {
        plan.game(
            "Look for a list of types in memory",
            "the files show none, and many engines build theirs at the start".into(),
            format!("sledgehammer-discover types --process {process} --find health"),
        );
    }
    if let Some(save) = &found.save {
        let why = match save.look.state {
            SaveState::Open => Some("the values lie open in it"),
            SaveState::Partly => Some("only a part of its values lies open"),
            SaveState::Unpacks => Some("it unpacks"),
            SaveState::Packed => Some("it is packed in a common way"),
            SaveState::Closed => None,
        };
        if let Some(why) = why {
            let named = if save.look.names >= MANY_NAMES {
                ", and it names its values"
            } else {
                ""
            };
            plan.game(
                "Mark numbers in a copy of a save",
                format!("the save is {}: {why}{named}", save.look.kind),
                "docs/MARKED-SAVES.md, the command `goals watch marked`".into(),
            );
        }
    }
    if !closed {
        plan.game(
            "Call the game's functions in a frozen copy",
            "it needs nothing but two or three numbers from the screen".into(),
            format!("sledgehammer-discover frozen --process {process} --number \"health=<n>\""),
        );
    }
}

fn some(count: usize, what: &str) -> String {
    let ending = match (count, what.ends_with('s')) {
        (1, _) => "",
        (_, true) => "es",
        _ => "s",
    };
    // "sign of one" gets its ending on the first word.
    match what.split_once(" of ") {
        Some((first, rest)) => format!("{count} {first}{ending} of {rest}"),
        None => format!("{count} {what}{ending}"),
    }
}

/// Says that other files have the same.
fn also(found: &FirstLook, best: &Module, has: impl Fn(&Module) -> bool) -> String {
    let more = found.own().filter(|m| m.path != best.path && has(m));
    let mut out = match more.count() {
        0 => String::new(),
        n => format!(", and {} like it", some(n, "more file")),
    };
    if best.path != found.home {
        out.push_str(". They are not in the file with the game's code, so they can be a library's");
    }
    out
}

fn list(counts: &std::collections::BTreeMap<String, usize>) -> String {
    let all: Vec<String> = counts.iter().map(|(e, n)| format!("{n} .{e}")).collect();
    all.join(", ")
}
