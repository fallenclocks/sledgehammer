//! The part of `library` that names the systems of a game.

use std::collections::BTreeSet;

use sledgehammer_discover::frozen_types::ValuesSeen;
use sledgehammer_discover::library::join::Known;
use sledgehammer_discover::library::systems::vocabulary::{Usual, Vocabulary};
use sledgehammer_discover::library::systems::{
    accept, adopt, find, merge, page, worth, Also, System, Systems,
};
use sledgehammer_discover::library::{words_of, Answers, Wanted, WANTED_SCHEMA};
use sledgehammer_index::{type_list, type_names};
use sledgehammer_scan::PeImage;

use super::{read_json, write_json, write_text, Request, Work};

/// Entries that were added for this game: systems that somebody took, and labels of its screen.
const MORE: &str = "more.json";
/// What the program file alone tells: names of classes, lists of choices, and texts that speak
/// of a system.
const FROM_FILE: &str = "class-names.json";
/// The step that reads it.
const STEP: &str = "class-names";
/// Longest text of the program that can be a name.
const LONGEST: usize = 40;
/// Most words of such a text.
const WORDS: usize = 4;
/// Texts that are kept.
const TEXTS: usize = 20_000;

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FromFile {
    classes: Vec<String>,
    choices: Vec<ValuesSeen>,
    texts: Vec<String>,
}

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

/// Texts in the program's data that look like a name and speak of a system.
fn texts(image: &PeImage<'_>, list: &Vocabulary) -> Vec<String> {
    let mut out = BTreeSet::new();
    for (_, bytes) in image.data_sections() {
        for text in bytes.split(|&b| b == 0) {
            let name = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b' ' | b':' | b'.');
            if !(4..=LONGEST).contains(&text.len()) || !text.iter().all(name) {
                continue;
            }
            let text = String::from_utf8_lossy(text);
            let words = words_of(&text);
            if words.len() <= WORDS && list.hits(&words).iter().any(|h| h.strong) {
                out.insert(text.into_owned());
            }
            if out.len() >= TEXTS {
                return out.into_iter().collect();
            }
        }
    }
    out.into_iter().collect()
}

/// Reads the names of classes from the program file. Most games keep some.
pub(super) fn from_file(work: &mut Work, image: &PeImage<'_>) -> Result<(), String> {
    if work.state.is_over(STEP) {
        return Ok(());
    }
    work.step(STEP, |work| {
        let lists = type_list::read(image, &|_| {}).values;
        let found = type_names::read(image, &lists, &|_| {});
        let own = found.types.into_iter().map(|t| t.name);
        let listed = found
            .registered
            .into_iter()
            .map(|t| t.type_name.unwrap_or(t.name));
        let classes: BTreeSet<String> = own.chain(listed).collect();
        let choices = found.choices.into_iter().map(|c| ValuesSeen {
            name: c.name,
            ..ValuesSeen::default()
        });
        let file = FromFile {
            classes: classes.into_iter().collect(),
            choices: choices.filter(|c| c.name.is_some()).collect(),
            texts: texts(image, &Vocabulary::new()),
        };
        write_json(&work.file(FROM_FILE), &file)?;
        let (classes, texts) = (file.classes.len(), file.texts.len());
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
pub(super) fn name(work: &Work, wanted: &Wanted, known: &mut Known) -> Result<Systems, String> {
    let file = work.file(FROM_FILE);
    let file: FromFile = match file.exists() {
        true => read_json(&file)?,
        false => FromFile::default(),
    };
    known.class_names = file.classes;
    known.choices.extend(file.choices);
    let numbers = work
        .state
        .numbers
        .iter()
        .filter(|(_, n)| n.best().is_some());
    let proven: Vec<String> = (numbers.map(|(id, _)| id))
        .chain(work.state.on_screen.keys())
        .cloned()
        .collect();
    let also = Also {
        texts: &file.texts,
        proven: &proven,
    };
    let systems = find(known, &vocabulary(wanted), &also, &work.state.build);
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
    let found = name(work, own, known)?;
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
