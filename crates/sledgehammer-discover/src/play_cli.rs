//! CLI handler for `sledgehammer-discover play`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use sledgehammer_discover::library::traces::Sizes;
use sledgehammer_discover::living::code::FromFile;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::play::learn::{
    learn, Happened, Learned, Spotted, Value, LEARNED_SCHEMA,
};
use sledgehammer_discover::play::lists::{Entry, List};
use sledgehammer_discover::play::{files, Mark, MarkedBy, Note, Session, PLAY_SCHEMA};
use sledgehammer_index::classes::Classes;
use sledgehammer_index::type_list;
use sledgehammer_scan::PeImage;
use sledgehammer_trace::companion::VisualRecord;
use sledgehammer_trace::narration::parse_transcript;

use super::write_pretty_json_atomic;

const PLAY_USAGE: &str = "\
Usage: sledgehammer-discover play <folder of a session> [options]

Works out which values went along with what happened while somebody played. The session comes
from `sledgehammer-play`. The game does not have to run.

Without notes.jsonl it writes moments.md: what was marked and said, and the pictures around it.
Look at those, and write what they show into notes.jsonl, one line for each:

  {\"t_ms\": 81200, \"id\": \"player.gold\", \"shows\": \"450\"}
  {\"t_ms\": 95000, \"until_ms\": 101000, \"id\": \"player.gold\", \"by\": -50}
  {\"t_ms\": 95000, \"until_ms\": 101000, \"what\": \"villager gets angry\"}

With notes it writes learned.json and learned.md: where each value is, and what changed
whenever something happened.

Options:
  --notes <notes.jsonl>     The notes, when they are elsewhere
  --earlier <learned.json>  What a session of an earlier start of the game left. The ways that
                            lead to the right place in both are kept
  --exe <path>              The program file, when it is no longer where it was";

/// Pictures that are named for a moment, before it and after it.
const PICTURES: [usize; 2] = [2, 3];

struct Request {
    folder: PathBuf,
    notes: Option<PathBuf>,
    earlier: Option<PathBuf>,
    exe: Option<PathBuf>,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut folder = None;
    let mut request = Request {
        folder: PathBuf::new(),
        notes: None,
        earlier: None,
        exe: None,
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        match arg.as_str() {
            "--notes" => request.notes = Some(value()?.into()),
            "--earlier" => request.earlier = Some(value()?.into()),
            "--exe" => request.exe = Some(value()?.into()),
            flag if flag.starts_with("--") => return Err(format!("unknown option '{flag}'")),
            path if folder.is_none() => folder = Some(PathBuf::from(path)),
            other => return Err(format!("one session at a time, not also '{other}'")),
        }
    }
    request.folder = folder.ok_or("it needs the folder of a session")?;
    Ok(request)
}

pub(crate) fn run_play(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{PLAY_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(|request| run(&request))
        .map_err(|e| format!("play: {e}"))
}

fn text(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(text.trim_start_matches('\u{feff}').to_owned())
}

/// Reads a file with a value on each line.
fn lines<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let text = text(path)?;
    let lines = text.lines().enumerate().filter(|l| !l.1.trim().is_empty());
    lines
        .map(|(i, line)| {
            serde_json::from_str(line)
                .map_err(|e| format!("{}, line {}: {e}", path.display(), i + 1))
        })
        .collect()
}

fn run(request: &Request) -> Result<ExitCode, String> {
    let file = |name: &str| request.folder.join(name);
    let of = |path: &Path, e: serde_json::Error| format!("{}: {e}", path.display());
    let path = file(files::SESSION);
    let session: Session = serde_json::from_str(&text(&path)?).map_err(|e| of(&path, e))?;
    if session.schema != PLAY_SCHEMA {
        return Err(format!("{}: not a {PLAY_SCHEMA} file", path.display()));
    }
    write_moments(&request.folder, &session)?;
    let notes_file = request.notes.clone().unwrap_or(file(files::NOTES));
    if !notes_file.exists() {
        println!(
            "Next: read {}, look at the pictures it names, and write what they show into {}. \
             Then run this again.",
            file("moments.md").display(),
            notes_file.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let notes: Vec<Note> = lines(&notes_file)?;
    if session.memory_ms.is_none() {
        return Err(
            "the recorder was ended by force before it saved the game's memory, so no \
                    place can be found"
                .into(),
        );
    }
    let earlier: Option<Learned> = match &request.earlier {
        Some(path) => Some(serde_json::from_str(&text(path)?).map_err(|e| of(path, e))?),
        None => None,
    };
    if earlier.as_ref().is_some_and(|e| e.schema != LEARNED_SCHEMA) {
        return Err(format!("--earlier is not a {LEARNED_SCHEMA} file"));
    }
    let exe = request.exe.clone().unwrap_or(session.exe.clone().into());
    let (sizes, names) = if exe.as_os_str().is_empty() {
        // Standalone synthetic recordings have no program file to inspect.
        Default::default()
    } else {
        classes(&exe, &session.build).unwrap_or_else(|why| {
            eprintln!("nothing about classes from the program file: {why}");
            Default::default()
        })
    };
    let say = |line: &str| eprintln!("{line}");
    let learned = learn(
        &request.folder,
        &session,
        &notes,
        earlier.as_ref(),
        &sizes,
        &say,
    )?;
    write_pretty_json_atomic(&file("learned.json").to_string_lossy(), &learned)?;
    let page = page(&learned, &session, &names, &pictures(&request.folder)?);
    std::fs::write(file("learned.md"), &page).map_err(|e| e.to_string())?;
    println!("{page}");
    let open = |v: &Value| !v.held && !v.fits_again && !v.spots.is_empty();
    if earlier.is_some() && learned.values.values().any(open) {
        println!(
            "Some ways are new. To try them in the earlier start as well, run `play` on that \
             session with --earlier {}",
            file("learned.json").display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// How large the objects of each class are, and what it is called.
type InFile = (Sizes, HashMap<u64, String>);

fn classes(exe: &Path, build: &str) -> Result<InFile, String> {
    let bytes = std::fs::read(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    if file_sha256(&bytes) != build {
        return Err("it is another version than the one that was played".into());
    }
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    let mut found = Classes::find(&image)?;
    found.name_by(&image, &type_list::read(&image, &|_| {}));
    let report = found.report();
    let file = FromFile::new(&report);
    let sizes = file.sizes(0).into_iter();
    let sizes = sizes.filter_map(|(table, size)| Some((table, u32::try_from(size).ok()?)));
    Ok((sizes.collect(), file.names(0)))
}

/// The pictures of a session, each with its time.
fn pictures(folder: &Path) -> Result<Vec<(u32, String)>, String> {
    let path = folder.join("visual.jsonl");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let all: Vec<VisualRecord> = lines(&path)?;
    let mut out: Vec<(u32, String)> = (all.into_iter())
        .filter_map(|record| match record {
            VisualRecord::Frame {
                captured_ms, file, ..
            } => Some((u32::try_from(captured_ms).ok()?, file)),
            VisualRecord::Gap { .. } => None,
        })
        .collect();
    out.sort_unstable();
    Ok(out)
}

fn clock(ms: u32) -> String {
    format!("{:02}:{:02}", ms / 60_000, ms / 1000 % 60)
}

/// Writes what was marked and said, with the pictures around it.
fn write_moments(folder: &Path, session: &Session) -> Result<(), String> {
    let pictures = pictures(folder)?;
    let mut moments: Vec<(u32, String)> = Vec::new();
    let marks = folder.join(files::MARKS);
    if marks.exists() {
        let marks: Vec<Mark> = lines(&marks)?;
        moments.extend(marks.into_iter().map(|m| {
            let what = match (m.by, m.value) {
                (_, Some((id, old, new))) => format!("{id} went from {old} to {new}"),
                (MarkedBy::Voice, _) => "somebody began to speak".into(),
                _ => "marked with the key".into(),
            };
            (m.t_ms, what)
        }));
    }
    let said = folder.join(files::SAID);
    let voice = folder.join(files::VOICE);
    if said.exists() {
        let from = text(&voice.with_extension("audio-sync.json")).ok();
        let from = from.and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        let from = from.and_then(|v| v["trace_start_ms"].as_u64()).unwrap_or(0);
        let all = parse_transcript(&text(&said)?, from, 0)?;
        moments.extend(all.segments.into_iter().filter_map(|s| {
            Some((
                u32::try_from(s.start_ms).ok()?,
                format!("said: \"{}\"", s.text),
            ))
        }));
    }
    moments.sort();
    let mut page = format!(
        "# Moments of this session\n\n{} long. Changes count from {} on.\n\n",
        clock(session.ms),
        clock(session.from_ms)
    );
    if folder.join("sheets.jsonl").exists() {
        page.push_str(
            "Look at the pictures in `sheets/` first. Each has the time of its picture, and \
             `sheets.jsonl` names the file. Then open the few that show a number or something \
             that happens, and write that into `notes.jsonl`.\n\n",
        );
    }
    if voice.exists() && !said.exists() {
        page.push_str(
            "The voice is in `voice.wav`. `scripts/selftest/transcribe.py` turns it into \
             `voice.srt` on this PC. Then run this again.\n\n",
        );
    }
    for (t, what) in &moments {
        let _ = writeln!(page, "- **{}** (`t_ms` {t}): {what}", clock(*t));
        let past = pictures.partition_point(|p| p.0 < *t);
        let from = past.saturating_sub(PICTURES[0]);
        for (at, file) in pictures[from..].iter().take(PICTURES[0] + PICTURES[1]) {
            let _ = writeln!(page, "  - {} `{file}`", clock(*at));
        }
    }
    if moments.is_empty() {
        page.push_str("Nothing was marked or said, so the pictures have to tell.\n");
    }
    std::fs::write(folder.join("moments.md"), page).map_err(|e| e.to_string())
}

/// What was learned, for a reader.
fn page(
    learned: &Learned,
    session: &Session,
    names: &HashMap<u64, String>,
    pictures: &[(u32, String)],
) -> String {
    let mut out = String::from("# What this session tells\n");
    let picture = |t: u32| {
        let past = pictures.partition_point(|p| p.0 <= t);
        let file = past.checked_sub(1).map(|i| &pictures[i].1);
        file.map_or_else(|| clock(t), |file| format!("{} (`{file}`)", clock(t)))
    };
    for (id, value) in &learned.values {
        let _ = writeln!(out, "\n## {id}\n");
        let told = value.shown.len() + value.steps;
        match value.places {
            0 if value.shown.iter().all(|s| s == "0") && value.steps == 0 => {
                let _ = writeln!(
                    out,
                    "The screen only ever showed 0, and nearly all of the memory is 0. One other \
                     number is needed."
                );
            }
            0 => {
                let _ = writeln!(
                    out,
                    "No place went along with all of its {} notes. One of them may be \
                     misread, or the game keeps the number scrambled.",
                    value.notes
                );
            }
            n => {
                let _ = writeln!(
                    out,
                    "{n} places in memory fit its {} notes best. How sure it is that one of them is \
                     right: {:.0} of 100.",
                    value.notes,
                    value.sure * 100.0
                );
            }
        }
        if value.passed > 0 {
            let _ = writeln!(
                out,
                "\nThe first of them had the very number {} times. {} times it only went past it \
                 between two looks, which says less.",
                value.notes.saturating_sub(value.passed + value.wrong.len()),
                value.passed
            );
        }
        for t in &value.wrong {
            let _ = writeln!(out, "\nThe note at {} does not fit. Look again.", clock(*t));
        }
        if told < 2 {
            let _ = writeln!(out, "\nIt needs another number to tell places apart.");
        }
        if value.held {
            out.push_str("\n**These ways are right in two starts of the game:**\n");
        } else if value.fits_again {
            out.push_str(
                "\nThese ways fit in two starts of the game, but the notes on this one are too few \
                 to prove it. Another number would:\n",
            );
        } else if !value.spots.is_empty() {
            out.push_str("\nWays, not yet tried in another start of the game:\n");
        }
        for spot in value.spots.iter().take(8) {
            let _ = writeln!(out, "- `{}`", spot.answer());
        }
        for list in &value.lists {
            entries(&mut out, list, names);
        }
        if value.places > 0 && value.spots.is_empty() && told >= 2 {
            out.push_str("\nNo way from the program leads to the first of them.\n");
        }
        if !value.look_at.is_empty() {
            let at: Vec<String> = value.look_at.iter().map(|t| picture(*t)).collect();
            let _ = writeln!(
                out,
                "\nThe places differ. What did the screen show at {}?",
                at.join(", or at ")
            );
        }
    }
    for one in &learned.happened {
        let _ = writeln!(out, "\n## {}\n", one.what);
        happened(&mut out, one, session, names);
    }
    out
}

/// The other things in a list that a value is in.
fn entries(out: &mut String, list: &List, names: &HashMap<u64, String>) {
    /// Entries of each sort that are told. All are in the other file.
    const TOLD: usize = 40;
    let mut sorts: Vec<(Option<u64>, Vec<&Entry>)> = Vec::new();
    for entry in &list.entries {
        match sorts.iter_mut().find(|s| s.0 == entry.table) {
            Some(sort) => sort.1.push(entry),
            None => sorts.push((entry.table, vec![entry])),
        }
    }
    let _ = writeln!(
        out,
        "\nA way to it, `\"global\": \"{:#x}\", \"steps\": {:?}`, goes over a list with {} entries. \
         Step {} chooses the entry. The others may be things of the same sort, such as all that \
         the player has. The number at the same place in each, by that step:\n",
        list.global,
        list.steps,
        list.entries.len(),
        list.which + 1
    );
    for (table, some) in sorts {
        let name = table.map(|t| {
            let name = names.get(&t).cloned();
            name.unwrap_or_else(|| format!("table {t:#x}"))
        });
        let numbers = some.iter().take(TOLD).map(|e| match e.number {
            Some(n) => format!("{}: {n}", e.step),
            None => format!("{}: none", e.step),
        });
        let numbers: Vec<String> = numbers.collect();
        let more = if some.len() > TOLD { ", ..." } else { "" };
        let _ = writeln!(
            out,
            "- {}, {} entries: {}{more}",
            name.unwrap_or_else(|| "no table".into()),
            some.len(),
            numbers.join(", ")
        );
    }
}

fn happened(out: &mut String, one: &Happened, session: &Session, names: &HashMap<u64, String>) {
    match &one.by {
        Some(by) if one.what.starts_with(by.as_str()) => {
            let _ = writeln!(
                out,
                "That was seen {} times in the value itself, so the times are exact.",
                one.times
            );
        }
        Some(by) => {
            let _ = writeln!(
                out,
                "Notes on it: {}. Nearly each time {by}, so that says exactly when.",
                one.times
            );
        }
        None => {
            let _ = writeln!(out, "Notes on it: {}.", one.times);
        }
    }
    let good = one.members.iter().filter(|m| m.score >= 3.0);
    let mut rows = String::new();
    for m in good.take(12) {
        let name = names.get(&m.table).cloned();
        let name = name.unwrap_or_else(|| format!("table {:#x}", m.table));
        let _ = writeln!(
            rows,
            "| {name} | {:#x} | {} of {} | {} | {} | {} to {} | {:.1} |",
            m.offset, m.along, one.times, m.other, m.things, m.example.0, m.example.1, m.score
        );
    }
    if rows.is_empty() {
        out.push_str("\nNo member of a sort of thing stands out.\n");
    } else {
        out.push_str(
            "\nMembers of things that went along, the best first:\n\n\
             | Thing | Offset | Along | Besides | Things | For example | Score |\n\
             | --- | --- | --- | --- | --- | --- | --- |\n",
        );
        out.push_str(&rows);
        let twice = one
            .members
            .iter()
            .filter(|m| m.score >= 3.0 && m.earlier.is_some());
        let twice = twice.count();
        if twice > 0 {
            let _ = writeln!(
                out,
                "\n{twice} of them went along in an earlier start of the game too, and their score \
                 is of both."
            );
        }
        let best = one.members[0].score;
        let alike = one
            .members
            .iter()
            .filter(|m| m.score >= best - 0.01)
            .count();
        if alike > 12 {
            let _ = writeln!(
                out,
                "\n{alike} members fit equally well, so none stands out yet. Note it each time that \
                 it happens, and in another start of the game."
            );
        }
    }
    let _ = writeln!(
        out,
        "\nSingle places: {} {}",
        one.alike,
        if one.alike > 25 {
            "fit equally well, so none stands out. Note it each time that it happens."
        } else {
            "at the top, and those close behind:"
        }
    );
    if one.alike <= 25 {
        // Far behind the best is only what changes all the time anyway.
        let best = one.places.first().map_or(0.0, |p| p.score);
        let near = |p: &&Spotted| p.score >= 3.0 && p.score >= best / 2.0;
        for p in one.places.iter().filter(near).take(12) {
            let way = p.spot.as_ref().map_or_else(
                || format!("address {:#x}, no way from the program", p.at),
                |s| s.answer(),
            );
            let _ = writeln!(
                out,
                "- `{way}`: {} of {}, {} besides, {} to {}",
                p.along, one.times, p.other, p.example.0, p.example.1
            );
        }
    }
    let _ = session;
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn it_needs_one_session() {
        let args = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
        let request = parse(&args("s --earlier old.json --exe g.exe")).unwrap();
        assert!(request.earlier.is_some() && request.notes.is_none());
        for bad in ["--notes n.jsonl", "a b", "a --wat", "a --notes"] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
