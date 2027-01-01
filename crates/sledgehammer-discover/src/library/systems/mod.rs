//! Which systems a game has, and what each is called, without anybody saying what to look for.
//!
//! Three roads lead there, best first:
//!
//! 1. **The game's own names.** Classes, members, functions and choices with a name that speaks
//!    of a system that many games have, such as `RelationshipComponent`. What is left over and
//!    comes up again and again is a system too, by the game's own word.
//! 2. **What the data does.** Where nothing has a name: who is tied to whom as spouses are, what
//!    runs like a clock, whose texts are names of weapons. That gives a suggestion.
//! 3. **What is left.** Things of the world that neither tells anything about are listed, so that
//!    a gap can be seen.
//!
//! A name is no proof. Each system says what it rests on.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::join::{type_of, Known};
use super::{is_bundled, words_of};
use crate::frozen_types::FieldSeen;
use crate::living::names::ValueType;

mod accept;
mod behaviour;
mod file;
mod page;
#[cfg(test)]
mod tests;
pub mod vocabulary;

pub use accept::{accept, adopt, merge, worth, Accepted};
pub use file::FileClues;
pub use page::{page, summary};
use vocabulary::{singular, Hit, Part, Vocabulary};

/// Schema of [`Systems`].
pub const SYSTEMS_SCHEMA: &str = "sledgehammer.library-systems/1";
/// Things, values and functions that are told for one system.
const TOLD: usize = 40;
/// Systems by the game's own words that are told.
const OWN: usize = 60;
/// Classes that have to share a word before it names a system.
const SHARE: usize = 3;
/// Classes with a word of a known system that make it a system of its own.
const MANY: usize = 10;
/// Texts of the program that have to speak of a system before they count.
const TEXTS: usize = 8;

/// How far to trust that the game has this system, and that it is what it is called here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Legacy report only. New reports keep field evidence separate.
    Proven,
    /// Several of the game's own names say so.
    Sure,
    /// A clear name with another sign, or several weak ones.
    Likely,
    /// Something points that way. Look before you rely on it.
    Hint,
}

/// Where the name of a system comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Road {
    /// The game's names fit a system that many games have.
    Names,
    /// The game's own word for it. No list of this tool has it.
    OwnWord,
    /// What its data does. Nothing has a name.
    Behaviour,
}

/// A class or a kind of the map that belongs to a system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Thing {
    /// What the game calls it. None for a kind without a name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Its place in the map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<usize>,
    /// How many the running game had.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub members: usize,
    /// Places that are known in it, its parents' not counted.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub places: usize,
    /// It only shows the system on the screen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shown: bool,
    /// Why it belongs here, when its name does not say it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// A value of a system.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Value {
    /// The class that has it.
    pub class: String,
    /// Its name there.
    pub field: String,
    /// Bytes from the start of the object, when that is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Its type, when that is clear.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub value: Option<ValueType>,
    /// The words of its own name that speak of the system. Without them it is only part of a
    /// class that belongs there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
    /// Its place is only a lead.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lead: bool,
}

/// One system of the game.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct System {
    /// A short name for programs.
    pub id: String,
    /// What to call it.
    pub name: String,
    /// What it is, where that is known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub about: String,
    /// How far to trust it.
    pub trust: Trust,
    /// Individually checked roles whose names suggest this system. This is
    /// evidence about those exact roles only, independent of system confidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_values: Vec<String>,
    /// Where the name comes from.
    pub from: Road,
    /// Its classes and kinds, the most telling ones first.
    pub things: Vec<Thing>,
    /// How many there are.
    pub all_things: usize,
    /// Its values, the most telling ones first.
    pub values: Vec<Value>,
    /// How many there are.
    pub all_values: usize,
    /// Functions with a name of the game that speaks of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<String>,
    /// How many there are.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub all_functions: usize,
    /// Lists of choices that speak of it, such as the stages of a quest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    /// Texts of the program file that speak of it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub texts: usize,
    /// Other systems whose classes have or lead to its classes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub near: Vec<String>,
}

impl System {
    /// Whether the running game had things of it.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.things.iter().any(|t| t.kind.is_some())
    }

    /// Whether any place of it is known.
    #[must_use]
    pub fn has_places(&self) -> bool {
        self.values.iter().any(|v| v.offset.is_some())
    }

    /// What nobody has shown yet, for whoever wants to be surer.
    #[must_use]
    pub fn open(&self) -> Vec<&'static str> {
        let mut open = Vec::new();
        if self.from == Road::Behaviour {
            open.push("nothing in the game calls it this, so look at a member of it");
        }
        if !self.is_live() {
            open.push("no object of it was seen in the running game");
        }
        if !self.has_places() {
            open.push("the place of no value of it is known");
        }
        if self.observed_values.is_empty() {
            open.push("no individual value has a confirmed screen match");
        }
        open
    }
}

/// A kind of the world that nothing tells the meaning of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unknown {
    /// Its place in the map.
    pub kind: usize,
    /// What the game calls it, when that says nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// How many there are.
    pub members: usize,
    /// What it looks like.
    pub looks: String,
}

/// Everything that is known about the systems of one build. It holds names of the game: keep
/// it private.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Systems {
    /// Always [`SYSTEMS_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// The systems, the surest first.
    pub systems: Vec<System>,
    /// Kinds of the world that nothing tells the meaning of.
    pub unknown: Vec<Unknown>,
    /// Systems that many games have and nothing speaks for here, by their short names.
    pub nothing: Vec<String>,
    /// Classes with a name, and how many of them are the game's own by the look of it.
    pub classes: [usize; 2],
}

/// What [`find`] looks at besides what the library knows.
#[derive(Debug, Clone, Default)]
pub struct Also<'a> {
    /// Texts of the program file.
    pub texts: &'a [String],
    /// IDs with numbers that the screen showed and the game had at their place.
    pub proven: &'a [String],
}

/// A class, or a kind with only a name.
struct Class<'a> {
    name: &'a str,
    fields: &'a [FieldSeen],
    parent: Option<&'a str>,
    kind: Option<usize>,
    part: Part,
    hits: Vec<Hit>,
    words: Vec<String>,
}

/// What speaks for one system.
#[derive(Default)]
struct Evidence {
    /// Class, whether its own name is strong for it.
    classes: BTreeMap<usize, bool>,
    values: Vec<(i32, Value, usize)>,
    functions: BTreeSet<String>,
    choices: BTreeMap<String, bool>,
    texts: BTreeSet<String>,
    things: Vec<(Trust, Thing)>,
}

/// Finds the systems of a game.
#[must_use]
pub fn find(known: &Known, list: &Vocabulary, also: &Also<'_>, build: &str) -> Systems {
    let classes = classes(known, list);
    let mut all: Vec<Evidence> = list.systems.iter().map(|_| Evidence::default()).collect();
    for (c, class) in classes.iter().enumerate() {
        for hit in &class.hits {
            all[hit.system].classes.insert(c, hit.strong);
        }
        by_fields(known, list, &mut all, c, class);
    }
    for f in &known.functions {
        // `Player::GetGold` speaks of money by its last part. Its class is counted already.
        let mut parts = f.name.rsplit("::");
        let last = parts.next().unwrap_or(&f.name);
        let of_itself = parts.next() == Some(last) || last.starts_with('~');
        if of_itself || part_of(list, &f.name) != Part::Game {
            continue;
        }
        for hit in list.hits(&words_of(last)).iter().filter(|h| h.strong) {
            all[hit.system].functions.insert(f.name.clone());
        }
    }
    for choice in &known.choices {
        by_choices(list, &mut all, choice);
    }
    for text in also.texts {
        for hit in list.hits(&words_of(text)).iter().filter(|h| h.strong) {
            all[hit.system].texts.insert(text.to_lowercase());
        }
    }
    let seen = behaviour::look(known, list);
    for (system, trust, thing) in seen.found {
        if let Some(i) = list.find(system) {
            all[i].things.push((trust, thing));
        }
    }
    let mut observed: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    for id in also.proven {
        for hit in list.hits(&words_of(id)).iter().filter(|hit| hit.strong) {
            observed.entry(hit.system).or_default().insert(id.clone());
        }
    }

    let mut systems = Vec::new();
    let mut nothing = Vec::new();
    for (i, evidence) in all.iter().enumerate() {
        let values = observed
            .remove(&i)
            .unwrap_or_default()
            .into_iter()
            .collect();
        match system(&list.systems[i], evidence, &classes, values) {
            Some(system) => systems.push(system),
            None => nothing.push(list.systems[i].id.clone()),
        }
    }
    near(&mut systems, &classes, list);
    systems.sort_by_key(|s| (s.trust, std::cmp::Reverse(s.all_things + s.all_values)));
    let own = own_words(known, list, &classes, &systems);
    systems.extend(own);
    let in_a_system: HashSet<usize> = (systems.iter())
        .flat_map(|s| s.things.iter().filter_map(|t| t.kind))
        .chain(
            classes
                .iter()
                .filter(|c| !c.hits.is_empty())
                .filter_map(|c| c.kind),
        )
        .collect();
    for thing in systems.iter_mut().flat_map(|s| &mut s.things) {
        let kind = known.map.as_ref().zip(thing.kind).map(|(m, k)| &m.kinds[k]);
        thing.members = kind.map_or(0, |k| k.members);
    }
    let unknown = seen
        .rest
        .into_iter()
        .filter(|u| !in_a_system.contains(&u.kind))
        .collect();
    let game = classes.iter().filter(|c| c.part == Part::Game).count();
    Systems {
        schema: SYSTEMS_SCHEMA.into(),
        build: build.into(),
        systems,
        unknown,
        nothing,
        classes: [classes.len(), game],
    }
}

/// What a name is for. A library that the game carries is machinery, whatever its words say.
fn part_of(list: &Vocabulary, name: &str) -> Part {
    if is_bundled(name) {
        Part::Machinery
    } else {
        list.part(&words_of(name))
    }
}

/// Every class that has a name, once.
fn classes<'a>(known: &'a Known, list: &Vocabulary) -> Vec<Class<'a>> {
    let mut seen: HashSet<&str> = HashSet::new();
    let mut out = Vec::new();
    let mut add = |name: &'a str, fields: &'a [FieldSeen], parent: Option<&'a str>, kind| {
        if words_of(name).is_empty() || !seen.insert(name) {
            return;
        }
        // A list of things is no thing of its own: `Handler<Player>`.
        if name.contains(['<', '`', '$']) {
            return;
        }
        let last = words_of(name.rsplit("::").next().unwrap_or(name));
        out.push(Class {
            name,
            fields,
            parent,
            kind,
            part: part_of(list, name),
            hits: list.hits(&last),
            words: last,
        });
    };
    let kinds = known.map.as_ref().map_or(&[][..], |m| &m.kinds);
    // The largest kind of a name is the one.
    let (mut by_table, mut by_name) = (HashMap::new(), HashMap::new());
    let mut order: Vec<usize> = (0..kinds.len()).collect();
    order.sort_by_key(|&k| kinds[k].members);
    for k in order {
        by_table.extend(
            kinds[k]
                .table
                .and_then(|t| u32::try_from(t).ok())
                .map(|t| (t, k)),
        );
        by_name.extend(known.name_of(k).map(|name| (name, k)));
    }
    for t in &known.types {
        let kind = t.vtables.iter().find_map(|t| by_table.get(t));
        let kind = kind.or_else(|| by_name.get(t.name.as_str())).copied();
        add(&t.name, &t.fields, t.parent.as_deref(), kind);
    }
    for (k, kind) in kinds.iter().enumerate() {
        if let Some(name) = kind.name.as_deref() {
            add(name, &[], None, Some(k));
        }
    }
    for name in &known.class_names {
        add(name, &[], None, None);
    }
    out
}

/// What the members of a class speak of.
fn by_fields(known: &Known, list: &Vocabulary, all: &mut [Evidence], c: usize, class: &Class<'_>) {
    if class.part != Part::Game {
        return;
    }
    for f in class.fields.iter().filter(|f| !f.part) {
        let names = std::iter::once(&f.name).chain(&f.other_names);
        let mut hits: Vec<Hit> = names.flat_map(|n| list.hits(&words_of(n))).collect();
        hits.sort_by_key(|h| (h.system, !h.strong));
        hits.dedup_by_key(|h| h.system);
        let sure = f.offset.is_some() && !f.apart && f.grade.as_deref().is_none_or(|g| g == "sure");
        let seen = class
            .kind
            .zip(f.offset)
            .and_then(|(k, at)| known.seen(k, at));
        let value = |term: Option<String>| Value {
            class: class.name.into(),
            field: f.name.clone(),
            offset: f.offset.filter(|_| !f.apart),
            value: type_of(f, seen),
            term,
            lead: !sure,
        };
        let good = |v: &Value| i32::from(v.value.is_some()) * 2 + i32::from(sure);
        for own in &class.hits {
            let hit = hits.iter().find(|h| h.system == own.system);
            let value = value(hit.map(|h| h.term.clone()));
            let score = good(&value) + if own.strong { 6 } else { 2 };
            let score = score + if hit.is_some() { 6 } else { 0 };
            all[own.system].values.push((score, value, c));
        }
        let is_in = |h: &&Hit| class.hits.iter().any(|own| own.system == h.system);
        // A weak word, such as `cost`, counts only in a class that belongs to the system.
        for hit in hits.iter().filter(|h| h.strong && !is_in(h)) {
            let value = value(Some(hit.term.clone()));
            all[hit.system].values.push((good(&value) + 5, value, c));
        }
    }
}

/// What a list of choices speaks of: by its name, or by most of its choices.
fn by_choices(list: &Vocabulary, all: &mut [Evidence], choice: &crate::frozen_types::ValuesSeen) {
    let name = choice.name.as_deref().unwrap_or("");
    if name.is_empty() || part_of(list, name) != Part::Game {
        return;
    }
    let last = name.rsplit("::").next().unwrap_or(name);
    for hit in list.hits(&words_of(last)) {
        let old = all[hit.system].choices.entry(name.into()).or_default();
        *old |= hit.strong;
    }
}

/// Puts what speaks for a system together. None when that is too little.
fn system(
    known: &vocabulary::Usual,
    evidence: &Evidence,
    classes: &[Class<'_>],
    observed_values: Vec<String>,
) -> Option<System> {
    let part = |c: &usize| classes[*c].part;
    let strong: Vec<usize> = (evidence.classes.iter())
        .filter(|(c, strong)| **strong && part(c) == Part::Game)
        .map(|(c, _)| *c)
        .collect();
    let shown = evidence
        .classes
        .iter()
        .filter(|(c, s)| **s && part(c) == Part::Shown)
        .count();
    let weak = (evidence.classes.iter())
        .filter(|(c, s)| !**s && part(c) == Part::Game)
        .count();
    // `Government` by itself says more than `GovernmentButton`.
    let exact = (evidence.classes.iter())
        .any(|(c, strong)| !strong && part(c) == Part::Game && classes[*c].words.len() == 1);
    let having: BTreeSet<usize> = (evidence.values.iter())
        .filter(|(_, v, c)| v.term.is_some() && !strong.contains(c))
        .filter(|(_, _, c)| !evidence.classes.contains_key(c))
        .map(|v| v.2)
        .collect();
    let choices = evidence.choices.values().filter(|strong| **strong).count();
    let (functions, texts) = (evidence.functions.len(), evidence.texts.len());

    let named = strong.len() + choices;
    let pieces = named + having.len() + functions.min(3) + shown.min(2);
    let by_names = if named >= 1 && pieces >= 4 || having.len() >= 4 && pieces >= 6 {
        Some(Trust::Sure)
    } else if named >= 1 && pieces >= 2 || having.len() >= 2 || functions >= 3 {
        Some(Trust::Likely)
    } else if pieces >= 1 || weak >= 3 || exact || texts >= TEXTS {
        Some(Trust::Hint)
    } else {
        None
    };
    let by_behaviour = evidence.things.iter().map(|t| t.0).min();
    let from = match (by_names, by_behaviour) {
        (Some(a), Some(b)) if b < a => Road::Behaviour,
        (None, Some(_)) => Road::Behaviour,
        _ => Road::Names,
    };
    let trust = by_names
        .into_iter()
        .chain(by_behaviour)
        .min()
        .or_else(|| (!observed_values.is_empty()).then_some(Trust::Hint))?;

    let mut things: Vec<(i32, Thing)> = (evidence.classes.iter())
        .filter(|(c, _)| part(c) != Part::Machinery)
        .map(|(&c, &strong)| {
            let class = &classes[c];
            let shown = class.part == Part::Shown;
            let short = 8 - class.words.len().min(8) as i32;
            let score = short
                + if strong { 20 } else { 0 }
                + if class.kind.is_some() { 6 } else { 0 }
                + class.fields.len().min(8) as i32
                - if shown { 30 } else { 0 };
            (score, thing(class))
        })
        .collect();
    for c in having {
        things.push((class_score(&classes[c]) - 10, thing(&classes[c])));
    }
    for (_, seen) in &evidence.things {
        things.push((25, seen.clone()));
    }
    things.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.class.cmp(&b.1.class)));
    let mut values: Vec<&(i32, Value, usize)> = evidence.values.iter().collect();
    values.sort_by(|a, b| {
        let place = |v: &Value| (v.class.clone(), v.offset);
        b.0.cmp(&a.0).then_with(|| place(&a.1).cmp(&place(&b.1)))
    });
    Some(System {
        id: known.id.clone(),
        name: known.name.clone(),
        about: known.about.clone(),
        trust,
        observed_values,
        from,
        all_things: things.len(),
        things: things.into_iter().take(TOLD).map(|t| t.1).collect(),
        all_values: values.len(),
        values: values.into_iter().take(TOLD).map(|v| v.1.clone()).collect(),
        all_functions: functions,
        functions: evidence.functions.iter().take(TOLD).cloned().collect(),
        choices: evidence.choices.keys().take(TOLD).cloned().collect(),
        texts,
        near: Vec::new(),
    })
}

fn class_score(class: &Class<'_>) -> i32 {
    i32::from(class.kind.is_some()) * 6 + class.fields.len().min(8) as i32
}

fn thing(class: &Class<'_>) -> Thing {
    Thing {
        class: Some(class.name.into()),
        kind: class.kind,
        members: 0,
        places: class.fields.iter().filter(|f| f.offset.is_some()).count(),
        shown: class.part == Part::Shown,
        why: None,
    }
}

/// The classes that a class has or leads to, by the kinds of its members and its parent.
fn leads<'a>(class: &Class<'a>, places: &HashMap<String, usize>) -> Vec<usize> {
    let kinds = class
        .fields
        .iter()
        .map(|f| f.kind.as_str())
        .chain(class.parent);
    let mut out = Vec::new();
    for kind in kinds {
        let parts = kind.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'));
        for name in parts.filter(|p| p.len() > 3) {
            out.extend(places.get(plain(name)));
        }
    }
    out
}

/// A class name without what it is in.
fn plain(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

fn by_name(classes: &[Class<'_>]) -> HashMap<String, usize> {
    let all = classes.iter().enumerate();
    all.map(|(i, c)| (plain(c.name).to_owned(), i)).collect()
}

/// Which systems lead to which.
fn near(systems: &mut [System], classes: &[Class<'_>], list: &Vocabulary) {
    let names = by_name(classes);
    let strong = |c: usize| {
        let hits = classes[c].hits.iter().filter(|h| h.strong);
        hits.map(|h| h.system).collect::<Vec<_>>()
    };
    let mut ties: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for (c, class) in classes
        .iter()
        .enumerate()
        .filter(|(_, c)| c.part == Part::Game)
    {
        let from = strong(c);
        for to in leads(class, &names) {
            for (&a, b) in from
                .iter()
                .flat_map(|a| strong(to).into_iter().map(move |b| (a, b)))
            {
                if a != b {
                    *ties.entry((a, b)).or_default() += 1;
                }
            }
        }
    }
    for system in systems {
        let Some(own) = list.find(&system.id) else {
            continue;
        };
        let mut near: Vec<(usize, &str)> = (ties.iter())
            .filter(|((a, _), _)| *a == own)
            .map(|((_, b), n)| (*n, list.systems[*b].id.as_str()))
            .collect();
        near.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(b.1)));
        system.near = near.into_iter().take(6).map(|n| n.1.to_owned()).collect();
    }
}

/// Systems by the game's own words: what several of its classes share, and no list has.
fn own_words(
    known: &Known,
    list: &Vocabulary,
    classes: &[Class<'_>],
    systems: &[System],
) -> Vec<System> {
    let open: Vec<usize> = (0..classes.len())
        .filter(|&c| classes[c].part == Part::Game && !classes[c].hits.iter().any(|h| h.strong))
        .collect();
    // A library that the game uses has its own namespace and leads to nothing of the game.
    let names = by_name(classes);
    let of_game = |c: usize| classes[c].hits.iter().any(|h| h.strong);
    let mut near = vec![0_usize; classes.len()];
    for (c, class) in classes.iter().enumerate() {
        for to in leads(class, &names).into_iter().filter(|&to| to != c) {
            near[c] += usize::from(of_game(to));
            near[to] += usize::from(of_game(c));
        }
    }
    let mut of_word: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for &c in &open {
        let words: BTreeSet<String> = classes[c].words.iter().map(|w| singular(w)).collect();
        for word in words.into_iter().filter(|w| !list.is_common(w)) {
            of_word.entry(word).or_default().push(c);
        }
    }
    let in_world: HashSet<usize> = known.map.as_ref().map_or_else(HashSet::new, |m| {
        (m.world.iter().chain(&m.societies).chain(&m.world_objects))
            .copied()
            .collect()
    });
    let mut taken: HashSet<usize> = HashSet::new();
    let mut found: Vec<(i64, System)> = Vec::new();
    loop {
        let left = |all: &Vec<usize>| all.iter().filter(|c| !taken.contains(c)).count();
        let best = of_word
            .iter()
            .map(|(w, all)| (left(all), w))
            .max_by(|a, b| {
                // Of two words that share as much, the longer one tells more.
                (a.0, a.1.len()).cmp(&(b.0, b.1.len())).then(b.1.cmp(a.1))
            });
        let Some((count, word)) = best.filter(|b| b.0 >= SHARE) else {
            break;
        };
        let word = word.clone();
        let all = of_word.remove(&word).unwrap_or_default();
        let own: Vec<usize> = all.into_iter().filter(|c| !taken.contains(c)).collect();
        taken.extend(&own);
        // A few of them are told under the system that the word can also mean.
        let told = list.hits(std::slice::from_ref(&word)).into_iter().any(|h| {
            let id = &list.systems[h.system].id;
            systems.iter().any(|s| s.id == *id && s.trust < Trust::Hint)
        });
        if told && count < MANY {
            continue;
        }
        let ties: usize = own.iter().filter(|&&c| near[c] > 0).count();
        let live = own
            .iter()
            .filter_map(|&c| classes[c].kind)
            .collect::<Vec<_>>();
        let world = live.iter().filter(|k| in_world.contains(k)).count();
        // What leads to other systems of the game, or stands in its world, is no library.
        let score =
            (count.min(20) + 6 * ties.min(10) + 8 * world.min(5) + 2 * live.len().min(5)) as i64;
        let trust = if ties + world >= 2 {
            Trust::Likely
        } else {
            Trust::Hint
        };
        let mut own: Vec<&Class<'_>> = own.iter().map(|&c| &classes[c]).collect();
        own.sort_by_key(|c| (std::cmp::Reverse(class_score(c)), c.words.len(), c.name));
        let name = phrase(&word, &own, list);
        found.push((
            score,
            System {
                id: format!("own.{}", name.replace(' ', "_")),
                name: title(&name),
                about: String::new(),
                trust,
                from: Road::OwnWord,
                observed_values: Vec::new(),
                all_things: own.len(),
                things: own.iter().take(TOLD).map(|c| thing(c)).collect(),
                all_values: own.iter().map(|c| c.fields.len()).sum(),
                values: Vec::new(),
                functions: Vec::new(),
                all_functions: 0,
                choices: Vec::new(),
                texts: 0,
                near: Vec::new(),
            },
        ));
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
    found.into_iter().take(OWN).map(|f| f.1).collect()
}

/// The word with the one that nearly always stands before or behind it.
fn phrase(word: &str, classes: &[&Class<'_>], list: &Vocabulary) -> String {
    let mut beside: BTreeMap<String, usize> = BTreeMap::new();
    for class in classes {
        let words: Vec<String> = class.words.iter().map(|w| singular(w)).collect();
        if let Some(at) = words.iter().position(|w| w == word) {
            if let Some(next) = words.get(at + 1).filter(|w| !list.is_common(w)) {
                *beside.entry(format!("{word} {next}")).or_default() += 1;
            }
            if let Some(before) = at.checked_sub(1).map(|i| &words[i]) {
                if !list.is_common(before) {
                    *beside.entry(format!("{before} {word}")).or_default() += 1;
                }
            }
        }
    }
    let most = beside.into_iter().max_by_key(|b| b.1);
    match most {
        Some((both, n)) if n * 10 >= classes.len() * 7 => both,
        _ => word.to_owned(),
    }
}

fn title(name: &str) -> String {
    let mut letters = name.chars();
    let first = letters.next().map(|c| c.to_uppercase().collect::<String>());
    first.unwrap_or_default() + letters.as_str()
}
