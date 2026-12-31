//! From a system that was found to entries of the table.

use std::collections::{BTreeMap, BTreeSet};

use super::vocabulary::Vocabulary;
use super::{System, Trust, Value};
use crate::library::join::Known;
use crate::library::{words_of, Answers, Need, Thing, ThingAnswer, ValueAnswer, Wanted};
use crate::living::names::ValueType;

/// Classes of one system that are taken.
const CLASSES: usize = 4;
/// Values of one class that are taken.
const VALUES: usize = 12;

/// What came of taking a system.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Accepted {
    /// IDs of new things.
    pub things: Vec<String>,
    /// IDs of new values.
    pub values: Vec<String>,
}

/// Whether a table can have it. A pointer leads somewhere, and says nothing by itself.
fn takes(v: &Value) -> bool {
    v.offset.is_some() && !v.lead && v.value.is_some_and(|t| t != ValueType::Ptr)
}

fn snake(name: &str) -> String {
    words_of(name.rsplit("::").next().unwrap_or(name)).join("_")
}

/// Adds the values of a system to what is wanted, with the answer where each is. What the names
/// say was accepted by whoever asked for this. `more` gets the entries, and `wanted` is
/// everything that is wanted already.
///
/// # Errors
/// When nothing of the system has a known place.
pub fn accept(
    system: &System,
    known: &Known,
    wanted: &Wanted,
    more: &mut Wanted,
    answers: &mut Answers,
) -> Result<Accepted, String> {
    let good = |v: &&Value| takes(v);
    let mut classes: Vec<&str> = Vec::new();
    for v in system.values.iter().filter(good) {
        if !classes.contains(&v.class.as_str()) {
            classes.push(&v.class);
        }
    }
    let mut out = Accepted::default();
    for class in classes.into_iter().take(CLASSES) {
        let kind = known.kind_of(class);
        let (of, many) = match owner(known, wanted, answers, kind) {
            Some(of) => (of.to_owned(), wanted.things[of].list.is_some()),
            None => {
                let id = format!("{}.{}", system.id, snake(class));
                let members = known
                    .map
                    .as_ref()
                    .zip(kind)
                    .map(|(m, k)| m.kinds[k].members);
                let many = members.is_some_and(|m| m > 1);
                if !wanted.things.contains_key(&id) {
                    let thing = Thing {
                        about: format!("Part of: {}", system.name),
                        words: vec![words_of(class).join(" ")],
                        one: !many,
                        root: format!("world.{}", id.replace('.', "_")),
                        list: many.then(|| id.replace('.', "_")),
                        need: Need::Nice,
                        ..Thing::default()
                    };
                    more.things.insert(id.clone(), thing);
                    out.things.push(id.clone());
                }
                if kind.is_some() && !answers.has(&id) {
                    let why = format!("accepted as part of: {}", system.name);
                    let answer = ThingAnswer {
                        kind,
                        why,
                        ..ThingAnswer::default()
                    };
                    answers.things.insert(id.clone(), answer);
                }
                (id, many)
            }
        };
        let mut names: BTreeSet<String> = BTreeSet::new();
        for v in system
            .values
            .iter()
            .filter(good)
            .filter(|v| v.class == class)
            .take(VALUES)
        {
            let field = snake(&v.field);
            let id = format!("{}.{}.{field}", system.id, snake(class));
            if field.is_empty() || !names.insert(field.clone()) || wanted.values.contains_key(&id) {
                continue;
            }
            let value = crate::library::Value {
                about: format!("{}: {}", system.name, field.replace('_', " ")),
                of: of.clone(),
                words: vec![field.replace('_', " ")],
                need: Need::Nice,
                record: many.then(|| format!("{}_{field}", system.id)),
                ..crate::library::Value::default()
            };
            more.values.insert(id.clone(), value);
            if !answers.has(&id) {
                let answer = ValueAnswer {
                    class: Some(v.class.clone()),
                    field: Some(v.field.clone()),
                    why: "accepted: the game's own name for it".into(),
                    ..ValueAnswer::default()
                };
                answers.values.insert(id.clone(), answer);
            }
            out.values.push(id);
        }
    }
    match out.values.is_empty() {
        true => Err(format!(
            "no value of '{}' has a known place and type, or all are in the table already",
            system.id
        )),
        false => Ok(out),
    }
}

/// The thing with an answer that leads to a kind.
fn owner<'a>(
    known: &Known,
    wanted: &'a Wanted,
    answers: &Answers,
    kind: Option<usize>,
) -> Option<&'a str> {
    let kind = kind?;
    let of = |name: &String| answers.things.get(name)?.kind;
    let mut all = wanted.things.keys().filter_map(|name| {
        let path = known.path(of(name)?, kind)?;
        Some((path.len(), name.as_str()))
    });
    let first = all.next()?;
    Some(all.fold(first, |a, b| if b.0 < a.0 { b } else { a }).1)
}

/// Makes a value of a label that somebody read from the screen, such as `skill points`, and
/// returns its ID. A new label needs a named owner or one possible singleton.
///
/// # Errors
/// When the owner is unknown or ambiguous.
pub fn adopt(
    label: &str,
    list: &Vocabulary,
    wanted: &Wanted,
    more: &mut Wanted,
) -> Result<String, String> {
    if wanted.values.contains_key(label) {
        return Ok(label.into());
    }
    let words = words_of(label);
    if words.is_empty() {
        return Err(format!("'{label}' has no word"));
    }
    let mut one = wanted.things.iter().filter(|(_, t)| t.one);
    let of = if let Some((owner, field)) = label.split_once('.') {
        wanted.things.get_key_value(owner)
            .filter(|(_, thing)| thing.one && !words_of(field).is_empty())
            .map(|(name, _)| name)
    } else {
        let first = one.next();
        first.filter(|_| one.next().is_none()).map(|(name, _)| name)
    }.ok_or_else(|| format!("unknown or ambiguous owner for '{label}'. Use a requested ID or <single owner>.<label>"))?;
    let id = match label.contains('.') {
        true => label.to_owned(),
        false => format!("{of}.{}", words.join("_")),
    };
    let hits = list.hits(&words);
    let system = hits
        .iter()
        .find(|h| h.strong)
        .map(|h| &list.systems[h.system]);
    let of_system = system
        .map(|s| format!(" (part of: {})", s.name))
        .unwrap_or_default();
    let last = label.rsplit('.').next().unwrap_or(label);
    let value = crate::library::Value {
        about: format!(
            "What the screen calls '{}'{of_system}",
            words_of(last).join(" ")
        ),
        of: of.clone(),
        words: vec![words_of(last).join(" ")],
        need: Need::Nice,
        ..crate::library::Value::default()
    };
    if !wanted.values.contains_key(&id) {
        more.values.insert(id.clone(), value);
    }
    Ok(id)
}

/// Puts entries that were added for one game to those of the framework, whose own win.
pub fn merge(wanted: &mut Wanted, more: &Wanted) {
    fn add<T: Clone>(to: &mut BTreeMap<String, T>, from: &BTreeMap<String, T>) {
        for (id, entry) in from {
            to.entry(id.clone()).or_insert_with(|| entry.clone());
        }
    }
    add(&mut wanted.things, &more.things);
    add(&mut wanted.values, &more.values);
}

/// Systems that are worth taking: named, and with a place.
#[must_use]
pub fn worth(system: &System) -> bool {
    system.trust < Trust::Hint && system.values.iter().any(takes)
}
