//! The part of `library` that names the systems of a game.

use sledgehammer_discover::library::ids::{Made, Trust as FieldTrust};
use sledgehammer_discover::library::join::Known;
use sledgehammer_discover::library::systems::vocabulary::{Usual, Vocabulary};
use sledgehammer_discover::library::systems::{
    accept, adopt, merge, page, worth, FileClues, System, Systems,
};
use sledgehammer_discover::library::{Answers, Wanted, WANTED_SCHEMA};
use sledgehammer_scan::PeImage;

use super::{read_json, write_json, write_text, Request, Work};

/// Entries that were added for this game: systems that somebody took, and labels of its screen.
const MORE: &str = "more.json";
/// What the program file alone tells: names of classes, lists of choices, and texts that speak
/// of a system.
const FROM_FILE: &str = "class-names.json";
/// The step that reads it.
const STEP: &str = "class-names";

fn vocabulary(wanted: &Wanted) -> Vocabulary {
    let own: Vec<Usual> = (wanted.systems.iter())
        .map(|(id, s)| Usual {
            id: id.clone(),
            name: id.replace('_', " "),
            about: s.about.clone(),
            words: s.words.clone(),
            weak: Vec::new(),
            texts: Vec::new(),
        })
        .collect();
    Vocabulary::with(&own)
}

/// Reads the names of classes from the program file. Most games keep some.
pub(super) fn from_file(work: &mut Work, image: &PeImage<'_>) -> Result<(), String> {
    if work.state.is_over(STEP) {
        return Ok(());
    }
    work.step(STEP, |work| {
        let file = FileClues::from_image(image);
        write_json(&work.file(FROM_FILE), &file)?;
        let (classes, texts) = file.counts();
        let note = format!("{classes} names of classes, {texts} texts that speak of a system");
        Ok((classes + texts > 0, note))
    })
}

/// Everything that is wanted: the framework's list, and what was added for this game.
pub(super) fn wanted(work: &Work, own: &Wanted) -> Result<Wanted, String> {
    let mut wanted = own.clone();
    merge(&mut wanted, &more(work, own)?);
    wanted.check()?;
    Ok(wanted)
}

fn more(work: &Work, own: &Wanted) -> Result<Wanted, String> {
    match work.file(MORE) {
        file if file.exists() => read_json(&file),
        _ => Ok(Wanted {
            schema: WANTED_SCHEMA.into(),
            game: own.game.clone(),
            ..Wanted::default()
        }),
    }
}

/// Makes an ID of every label that somebody read from the screen and nobody asked for.
pub(super) fn labels(
    work: &Work,
    own: &Wanted,
    wanted: &mut Wanted,
    shown: &mut [(String, String)],
) -> Result<(), String> {
    let list = vocabulary(own);
    let mut more = more(work, own)?;
    for (label, _) in shown {
        let id = adopt(label, &list, wanted, &mut more)?;
        if id != *label {
            eprintln!("'{label}' is called {id} from now on");
            *label = id;
        }
        merge(wanted, &more);
    }
    keep(work, &more)
}

fn keep(work: &Work, more: &Wanted) -> Result<(), String> {
    if more.things.is_empty() && more.values.is_empty() {
        return Ok(());
    }
    write_json(&work.file(MORE), more)
}

/// Finds the systems and writes them down.
pub(super) fn name(
    work: &Work,
    wanted: &Wanted,
    known: &mut Known,
    made: &Made,
) -> Result<Systems, String> {
    let file = work.file(FROM_FILE);
    let file: FileClues = match file.exists() {
        true => read_json(&file)?,
        false => FileClues::default(),
    };
    // Only actual value IDs, never helper paths or free text read from a screen.
    let proven: Vec<String> = wanted
        .values
        .keys()
        .filter(|id| {
            made.proofs
                .get(*id)
                .is_some_and(|proof| proof.trust() == FieldTrust::Proven)
        })
        .cloned()
        .collect();
    let systems = file.name(known, &vocabulary(wanted), &proven, &work.state.build);
    write_json(&work.file("systems.json"), &systems)?;
    write_text(&work.file("systems.md"), &page(&systems))?;
    Ok(systems)
}

/// Takes the systems that somebody asked for into the list of what is wanted, with the answers.
pub(super) fn take(
    work: &Work,
    own: &Wanted,
    request: &Request,
    known: &mut Known,
) -> Result<(), String> {
    if request.accept.is_empty() {
        return Ok(());
    }
    let mut wanted = wanted(work, own)?;
    let mut more = more(work, own)?;
    let mut answers: Answers = read_json(&work.file("answers.json"))?;
    // At selection time the answers have not been checked or assembled yet.
    let found = name(work, own, known, &Made::default())?;
    let all = request.accept.iter().any(|a| a == "all");
    let asked: Vec<&System> = match all {
        true => found.systems.iter().filter(|s| worth(s)).collect(),
        false => (request.accept.iter())
            .map(|id| {
                let system = found.systems.iter().find(|s| s.id == *id);
                system.ok_or(format!("no system '{id}' was found, see systems.md"))
            })
            .collect::<Result<_, _>>()?,
    };
    for system in asked {
        match accept(system, known, &wanted, &mut more, &mut answers) {
            Ok(taken) => {
                eprintln!("{}: {} values taken", system.id, taken.values.len());
                merge(&mut wanted, &more);
            }
            Err(why) if all => eprintln!("{why}"),
            Err(why) => return Err(why),
        }
    }
    wanted.check()?;
    answers.check(&wanted, &work.state.build)?;
    keep(work, &more)?;
    write_json(&work.file("answers.json"), &answers)
}
