//! The systems for a reader: one page with the game's names, which is private, and a table
//! without them.

use std::fmt::Write as _;

use super::{Road, System, Systems, Trust, Value};
use crate::library::Wanted;

/// Things and values that are written out for one system.
const TOLD: usize = 8;

fn says(trust: Trust) -> &'static str {
    match trust {
        Trust::Proven => "proven",
        Trust::Sure => "sure",
        Trust::Likely => "likely",
        Trust::Hint => "a hint only",
    }
}

fn place(system: &System) -> &'static str {
    match (system.is_live(), system.has_places()) {
        (true, true) => "seen in memory, places known",
        (true, false) => "seen in memory",
        (false, true) => "places known",
        (false, false) => "names only",
    }
}

fn value(v: &Value) -> String {
    let at = v.offset.map_or(String::new(), |o| format!(" at +0x{o:X}"));
    let kind = v
        .value
        .map(|t| format!(", {t:?}").to_lowercase())
        .unwrap_or_default();
    let lead = if v.lead { ", only a lead" } else { "" };
    format!("`{}.{}`{at}{kind}{lead}", v.class, v.field)
}

fn row(out: &mut String, what: &str, all: &[String], count: usize) {
    if all.is_empty() {
        return;
    }
    let told = all
        .iter()
        .take(TOLD)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let more = count.saturating_sub(TOLD.min(all.len()));
    let more = if more > 0 {
        format!(", and {more} more")
    } else {
        String::new()
    };
    let _ = writeln!(out, "- {what}: {told}{more}");
}

fn one(out: &mut String, s: &System) {
    let _ = writeln!(out, "### {} (`{}`)\n", s.name, s.id);
    let _ = writeln!(
        out,
        "**{}**, {}.{}\n",
        says(s.trust),
        place(s),
        match s.about.as_str() {
            "" => String::new(),
            about => format!(" {about}"),
        }
    );
    let things: Vec<String> = (s.things.iter())
        .map(|t| {
            let name = match (&t.class, t.kind) {
                (Some(class), Some(k)) => format!("`{class}` (#{k}, {} in memory)", t.members),
                (Some(class), None) => format!("`{class}`"),
                (None, Some(k)) => format!("#{k} ({} in memory)", t.members),
                (None, None) => "something".into(),
            };
            let screen = if t.shown { " (only shows it)" } else { "" };
            let why = t.why.as_ref().map(|w| format!(": {w}")).unwrap_or_default();
            name + screen + &why
        })
        .collect();
    row(out, "Things", &things, s.all_things);
    row(
        out,
        "Values",
        &s.values.iter().map(value).collect::<Vec<_>>(),
        s.all_values,
    );
    let code = |all: &[String]| all.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>();
    row(
        out,
        "Matched on screen",
        &code(&s.observed_values),
        s.observed_values.len(),
    );
    row(out, "Functions", &code(&s.functions), s.all_functions);
    row(out, "Choices", &code(&s.choices), s.choices.len());
    if s.texts > 0 {
        let _ = writeln!(out, "- Texts of the program that speak of it: {}", s.texts);
    }
    row(out, "Leads to", &s.near, s.near.len());
    let open = s.open();
    if !open.is_empty() {
        let _ = writeln!(out, "- Still open: {}", open.join("; "));
    }
    out.push('\n');
}

/// The page with everything. It holds names of the game: keep it private.
#[must_use]
pub fn page(systems: &Systems) -> String {
    let mut out = String::from(
        "# The systems of this game\n\n\
         Found by the game's own names and by what its data does. Nobody said what to look for. \
         **Names of the game: keep this private.**\n\n\
         *Matched on screen* lists individual values only. *Sure*: several \
         names say so. *Likely*: a clear name with another sign, or several weak ones. *A hint only*: look \
         before you rely on it. To take a system's values into the table, run `library` with \
         `--accept` and its short name.\n\n",
    );
    let parts = [
        ("Systems that many games have", false),
        ("Systems by the game's own words", true),
    ];
    for (title, own) in parts {
        let _ = writeln!(out, "## {title}\n");
        let mut none = true;
        for system in systems
            .systems
            .iter()
            .filter(|s| (s.from == Road::OwnWord) == own)
        {
            one(&mut out, system);
            none = false;
        }
        if none {
            out.push_str("None.\n\n");
        }
    }
    out.push_str("## Found, and not identified\n\n");
    if systems.unknown.is_empty() {
        out.push_str("Nothing in the world is left without an idea, or no map was made yet.\n\n");
    }
    for u in &systems.unknown {
        let class = u
            .class
            .as_ref()
            .map(|c| format!(" `{c}`"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "- #{}{class}, {} of them: {}",
            u.kind, u.members, u.looks
        );
    }
    out.push_str("\n## Nothing speaks for these\n\n");
    out.push_str(
        "The game may not have them, call them by a word that is not on the list, or have them \
         in a part that was not loaded.\n\n",
    );
    let _ = writeln!(out, "{}", systems.nothing.join(", "));
    out
}

/// The table for the report, without a name of the game.
#[must_use]
pub fn summary(systems: &Systems, wanted: &Wanted) -> String {
    let mut out = String::from("\n## Systems of the game\n\n");
    if systems.classes[0] == 0 && systems.systems.is_empty() {
        out.push_str("Nothing in the game has a name yet, and no map of its world is there.\n");
        return out;
    }
    let own = systems
        .systems
        .iter()
        .filter(|s| s.from == Road::OwnWord)
        .count();
    let _ = writeln!(
        out,
        "Found without being told what to look for, from {} names of classes and the map of the \
         world. A name is no proof. `systems.md` has the details and stays private.\n",
        systems.classes[0]
    );
    out.push_str("| System | How sure | Where | Classes and kinds | Values |\n| --- | --- | --- | --- | --- |\n");
    for s in systems.systems.iter().filter(|s| s.from != Road::OwnWord) {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            s.name,
            says(s.trust),
            place(s),
            s.all_things,
            s.all_values
        );
    }
    let _ = writeln!(
        out,
        "\n- Systems that only this game's own words name: {own}\n\
         - Kinds of the world that nothing identifies: {}\n\
         - Nothing speaks for: {}",
        systems.unknown.len(),
        systems.nothing.join(", ")
    );
    if !wanted.systems.is_empty() {
        let found = |id: &str| systems.systems.iter().find(|s| s.id == id);
        let (there, missing): (Vec<&String>, Vec<&String>) = wanted
            .systems
            .keys()
            .partition(|id| found(id).is_some_and(|s| s.trust < Trust::Hint));
        let _ = writeln!(
            out,
            "\nOf the {} systems that the framework expects, {} are at least likely here.",
            wanted.systems.len(),
            there.len()
        );
        for id in missing {
            let _ = writeln!(
                out,
                "- `{id}`: {}",
                found(id).map_or("nothing speaks for it", |_| "a hint only")
            );
        }
    }
    out
}
