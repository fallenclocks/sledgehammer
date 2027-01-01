//! From an install folder to a table of IDs.
//!
//! A framework says what it needs: the player, the people, the health, the function that saves.
//! That is the [`Wanted`] list. The steps of this tool bring together what the game itself names
//! and what its memory looks like while it runs. [`join`](mod@join) puts the two side by side and
//! lists for every wanted thing what it could be, best first. Somebody decides, a person or an
//! assistant, and writes the [`Answers`]. [`ids`](mod@ids) then makes the IDs, and says for each
//! one what it rests on.
//!
//! Nothing decides by itself what a value means. A place can be proven by a tool. That it is
//! the health is an answer, until the running game showed the same number at the same time.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::living::names::ValueType;

mod bundled;
pub mod ids;
pub mod join;
pub mod numbers;
pub mod state;
pub mod systems;
#[cfg(test)]
mod tests;
pub mod traces;
#[cfg(test)]
mod traces_tests;

pub use bundled::is_bundled;

/// Schema of [`Wanted`].
pub const WANTED_SCHEMA: &str = "sledgehammer.wanted/1";
/// Schema of [`Answers`].
pub const ANSWERS_SCHEMA: &str = "sledgehammer.library-answers/1";

/// What a framework wants to know about a game.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wanted {
    /// Always [`WANTED_SCHEMA`].
    pub schema: String,
    /// The game in the table, such as `fable`.
    pub game: String,
    /// Kinds of things, such as the player or the people.
    pub things: BTreeMap<String, Thing>,
    /// Values of them, by the ID they get.
    pub values: BTreeMap<String, Value>,
    /// Functions, by the ID they get.
    #[serde(default)]
    pub functions: BTreeMap<String, Function>,
    /// Systems that the framework expects, such as `relationships`. The command names the
    /// systems of a game by itself. This only says which of them to tell about when they are
    /// missing, and adds words to look for.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub systems: BTreeMap<String, Expected>,
}

/// A system that a framework expects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    /// What it is.
    pub about: String,
    /// Words of the game's names that speak of it, besides those that this tool knows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words: Vec<String>,
}

/// How much depends on it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Need {
    /// Nothing works without it.
    Must,
    /// Many mods need it.
    #[default]
    Should,
    /// Good to have.
    Nice,
}

/// A kind of thing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Thing {
    /// What it is, for whoever answers.
    pub about: String,
    /// Words that its class can be called by. A text with a space needs all of its words.
    pub words: Vec<String>,
    /// Words that speak against it.
    #[serde(default)]
    pub not: Vec<String>,
    /// There is only one, such as the player.
    #[serde(default)]
    pub one: bool,
    /// Whether they walk about, as people do and towns do not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moves: Option<bool>,
    /// The ID for the global that leads to it, or to what holds its list.
    pub root: String,
    /// For many: what the framework calls the list, such as `residents`.
    #[serde(default)]
    pub list: Option<String>,
    /// How much depends on it.
    #[serde(default)]
    pub need: Need,
}

/// A value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Value {
    /// What it is.
    pub about: String,
    /// Whose it is, as a name in [`Wanted::things`].
    pub of: String,
    /// Words that it can be called by.
    pub words: Vec<String>,
    /// Words that speak against it.
    #[serde(default)]
    pub not: Vec<String>,
    /// How much depends on it.
    #[serde(default)]
    pub need: Need,
    /// Function of the framework that reads it, such as `player.get_health`.
    #[serde(default)]
    pub reads: Option<String>,
    /// The item that it is the amount of, such as `fable:gold`.
    #[serde(default)]
    pub item: Option<String>,
    /// For a list: what a record calls it. `id` is the number that tells the records apart.
    #[serde(default)]
    pub record: Option<String>,
}

/// A function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Function {
    /// What it does.
    pub about: String,
    /// Words that it can be called by.
    pub words: Vec<String>,
    /// Words that speak against it.
    #[serde(default)]
    pub not: Vec<String>,
    /// How much depends on it.
    #[serde(default)]
    pub need: Need,
}

/// What a function does with the saves of a game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// It writes the save.
    Save,
    /// It reads it.
    Load,
    /// It runs when the world is there.
    Ready,
}

impl Function {
    /// What the words say that it does with saves, if anything.
    #[must_use]
    pub fn role(&self) -> Option<Role> {
        let has = |all: &[&str]| {
            let mut words = self.words.iter().flat_map(|w| w.split(' '));
            words.any(|w| all.contains(&w.to_lowercase().as_str()))
        };
        if has(&["loaded", "ready"]) {
            Some(Role::Ready)
        } else if has(&["load"]) {
            Some(Role::Load)
        } else {
            has(&["save"]).then_some(Role::Save)
        }
    }
}

impl Wanted {
    /// Whether the list makes sense.
    ///
    /// # Errors
    /// Says what does not.
    pub fn check(&self) -> Result<(), String> {
        if self.schema != WANTED_SCHEMA {
            return Err(format!("not a {WANTED_SCHEMA} file"));
        }
        for (id, value) in &self.values {
            let thing = self.things.get(&value.of);
            let thing = thing.ok_or(format!("{id} is of '{}', which is no thing", value.of))?;
            if value.record.is_some() && thing.list.is_none() {
                return Err(format!(
                    "{id} is in a record, and '{}' has no list",
                    value.of
                ));
            }
        }
        let mut roots = BTreeSet::new();
        for (name, thing) in &self.things {
            if !roots.insert(&thing.root) || self.values.contains_key(&thing.root) {
                return Err(format!("the root of '{name}' is there twice"));
            }
        }
        Ok(())
    }
}

/// What was decided, for one build of the game.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    /// Always [`ANSWERS_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// The things.
    #[serde(default)]
    pub things: BTreeMap<String, ThingAnswer>,
    /// The values.
    #[serde(default)]
    pub values: BTreeMap<String, ValueAnswer>,
    /// The functions, each with its address from the start of the program, in hex.
    #[serde(default)]
    pub functions: BTreeMap<String, FunctionAnswer>,
    /// What this game does not have, or what cannot be found, with the reason.
    #[serde(default)]
    pub none: BTreeMap<String, String>,
}

/// Which kind of the map a thing is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThingAnswer {
    /// Its place in the map.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<usize>,
    /// Or the global that leads to it, from the start of the program, in hex. For a thing that
    /// was found by moving it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<String>,
    /// With `global`: what to add before each further address is read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<u32>,
    /// Why.
    pub why: String,
}

/// Where a value is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueAnswer {
    /// The class that has it, by the game's own name.
    #[serde(default, rename = "class", skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Its name there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// Or the kind of the map that has it, where nothing has names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<usize>,
    /// Bytes from the start of the object, with `kind` or `steps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// Or where it is from the start of the program, in hex, for a value that is in no object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<String>,
    /// With these, the global holds an address: what to add before each further address is
    /// read. The value is `offset` behind the last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<Vec<u32>>,
    /// How much the game has for one that mods see, such as 100 for an amount in cents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divide: Option<u32>,
    /// The value is the hour, and the minute stands behind it as another whole number.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub minutes_behind: bool,
    /// Its type. Needed where the game's list does not tell it.
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub value: Option<ValueType>,
    /// How to read its bytes, for a text in a record, such as `std_string`.
    #[serde(default, rename = "as", skip_serializing_if = "Option::is_none")]
    pub read_as: Option<String>,
    /// Why.
    pub why: String,
}

/// Where a function starts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionAnswer {
    /// Address from the start of the program, in hex.
    pub rva: String,
    /// Why.
    pub why: String,
}

impl FunctionAnswer {
    /// The address as a number.
    #[must_use]
    pub fn at(&self) -> Option<u32> {
        let hex = self.rva.trim_start_matches("0x").trim_start_matches("0X");
        u32::from_str_radix(hex, 16).ok()
    }
}

impl Answers {
    /// Whether a value of this thing is in the program's own data, so that nobody needs a way to
    /// the thing.
    #[must_use]
    pub fn in_program(&self, wanted: &Wanted, thing: &str) -> bool {
        let mut own = wanted.values.iter().filter(|(_, v)| v.of == thing);
        own.any(|(id, _)| {
            let answer = self.values.get(id);
            answer.is_some_and(|a| a.global.is_some() && a.steps.is_none())
        })
    }

    /// An empty file for a build.
    #[must_use]
    pub fn new(build: &str) -> Self {
        Self {
            schema: ANSWERS_SCHEMA.into(),
            build: build.into(),
            ..Self::default()
        }
    }

    /// Whether the answers fit the build and only speak of what is wanted.
    ///
    /// # Errors
    /// Says what does not fit.
    pub fn check(&self, wanted: &Wanted, build: &str) -> Result<(), String> {
        if self.schema != ANSWERS_SCHEMA {
            return Err(format!("not a {ANSWERS_SCHEMA} file"));
        }
        if self.build != build {
            return Err("the answers belong to another version of the game".into());
        }
        for name in self.things.keys() {
            if !wanted.things.contains_key(name) {
                return Err(format!("nobody asked for a thing called '{name}'"));
            }
        }
        for name in self.values.keys() {
            if !wanted.values.contains_key(name) {
                return Err(format!("nobody asked for a value called '{name}'"));
            }
        }
        for name in self.functions.keys() {
            if !wanted.functions.contains_key(name) {
                return Err(format!("nobody asked for a function called '{name}'"));
            }
        }
        let asked = |n: &String| {
            wanted.things.contains_key(n)
                || wanted.values.contains_key(n)
                || wanted.functions.contains_key(n)
        };
        if let Some(name) = self.none.keys().find(|n| !asked(n)) {
            return Err(format!("nobody asked for '{name}'"));
        }
        let empty = |why: &str| why.trim().is_empty();
        let silent = (self.things.iter().map(|(n, a)| (n, &a.why)))
            .chain(self.values.iter().map(|(n, a)| (n, &a.why)))
            .chain(self.functions.iter().map(|(n, a)| (n, &a.why)))
            .chain(self.none.iter())
            .find(|(_, why)| empty(why));
        match silent {
            Some((name, _)) => Err(format!("the answer about '{name}' does not say why")),
            None => Ok(()),
        }
    }

    /// Whether there is an answer about this, a no included.
    #[must_use]
    pub fn has(&self, name: &str) -> bool {
        self.things.contains_key(name)
            || self.values.contains_key(name)
            || self.functions.contains_key(name)
            || self.none.contains_key(name)
    }
}

/// Whether this stands for a name that the game keeps only as a hash, such as `#1A2B3C4D`. It
/// is good for finding the same thing again after an update, and says nothing.
#[must_use]
pub fn is_hash(name: &str) -> bool {
    name.starts_with('#')
}

/// The words of a name: `m_fMaxHealth` has `max` and `health`. A hash has none.
#[must_use]
pub fn words_of(name: &str) -> Vec<String> {
    if is_hash(name) {
        return Vec::new();
    }
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let letters: Vec<char> = name.chars().collect();
    for (i, &c) in letters.iter().enumerate() {
        let lower = |i: usize| letters.get(i).is_some_and(|c| c.is_lowercase());
        let after_lower = i > 0 && !letters[i - 1].is_uppercase();
        // `HPMax` has `hp` and `max`; `maxHP` has `max` and `hp`.
        let starts = c.is_uppercase() && (after_lower || lower(i + 1));
        if !c.is_alphanumeric() || starts {
            words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
        }
        if c.is_alphanumeric() {
            word.extend(c.to_lowercase());
        }
    }
    words.extend((!word.is_empty()).then_some(word));
    // One letter in front, such as `m` for a member or `f` for a decimal, says nothing.
    words.retain(|w| w.len() > 1 || w.chars().all(char::is_numeric));
    words
}

/// How well a name fits one of `asked`: 0 for not at all, up to 40 when it has no other words.
/// Words in `not` make it worth much less.
#[must_use]
pub fn fits(name: &str, asked: &[String], not: &[String]) -> i32 {
    let words = words_of(name);
    let has = |asked: &str| {
        let plural = |w: &String| w.strip_suffix('s') == Some(asked);
        words.iter().any(|w| w == asked || plural(w))
    };
    let best = (asked.iter())
        .filter(|text| text.split(' ').all(has))
        .map(|text| {
            let more = words.len().saturating_sub(text.split(' ').count());
            (40 - 5 * more as i32).max(10)
        })
        .max();
    let Some(best) = best else { return 0 };
    if not.iter().any(|text| text.split(' ').all(has)) {
        return (best / 4).max(1);
    }
    best
}
