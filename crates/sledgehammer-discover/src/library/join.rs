//! What the game names, next to what its memory looks like: what each wanted thing could be.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use super::numbers::Numbers;
use super::traces::Walk;
use super::{fits, is_bundled, words_of, Answers, Need, Wanted};
use crate::frozen_types::{FieldSeen, FrozenTypes, TypeSeen, ValuesSeen};
use crate::living::map::{KindSeen, Map};
use crate::living::names::ValueType;
use crate::living::values::{Field, Role};
use crate::living::ways::Way;
use crate::saves::{FileFunction, SavesFound};

/// Schema of [`Candidates`].
pub const CANDIDATES_SCHEMA: &str = "sledgehammer.library-candidates/1";
/// Candidates that are told for one thing.
const TOLD: usize = 8;
/// Pointers from a thing to the part of it that has a value.
pub const FAR: usize = 3;
/// Parents that a type can have, one above the other.
const PARENTS: usize = 40;
/// Lead that a type needs over the next one to give a kind its name, in tenths. When the right
/// type is not in the list, one of many others is always the best.
const CLEAR: i32 = 25;
/// The same for a type that is called like the pointer that leads there.
const CLEAR_WITH_HINT: i32 = 10;
/// What a type needs to give a name at all, in tenths.
const ENOUGH: i32 = 30;
/// What it is worth that a type is called like the pointer that leads there.
const HINT: i32 = 40;
/// Words that are in too many names to tell anything.
const COMMON: [&str; 16] = [
    "base",
    "component",
    "controller",
    "count",
    "data",
    "entity",
    "info",
    "list",
    "manager",
    "module",
    "object",
    "parent",
    "settings",
    "state",
    "system",
    "type",
];
/// How often names are used to find more of them.
const ROUNDS: usize = 4;
/// Members whose pointer has to lead to the part.
const NEARLY_ALL: f64 = 0.9;
/// A kind walks about when a decimal of it changes in at least this part of its members.
const MOVES: f64 = 0.02;

/// What could be what. It holds names of the game: keep it private.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Candidates {
    /// Always [`CANDIDATES_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// For the things without an answer.
    pub things: BTreeMap<String, Vec<ThingCandidate>>,
    /// For the values without an answer.
    pub values: BTreeMap<String, Vec<ValueCandidate>>,
    /// For the functions without an answer.
    pub functions: BTreeMap<String, Vec<FunctionCandidate>>,
}

/// A kind that a thing could be.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThingCandidate {
    /// How much speaks for it. Only good for comparing.
    pub score: i32,
    /// What the game calls it.
    pub name: Option<String>,
    /// Its place in the map.
    pub kind: usize,
    /// How many there are.
    pub members: usize,
    /// Ways from the program that were found.
    pub ways: usize,
    /// What speaks for it.
    pub why: Vec<String>,
}

/// A place that a value could be at.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueCandidate {
    /// How much speaks for it. Only good for comparing.
    pub score: i32,
    /// The class that has it.
    pub class: String,
    /// Its name there.
    pub field: String,
    /// Bytes from the start of the object.
    pub offset: u32,
    /// Its type, when that is clear.
    #[serde(rename = "type")]
    pub value: Option<ValueType>,
    /// What speaks for it and against it.
    pub why: Vec<String>,
}

/// A function that could be meant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionCandidate {
    /// How much speaks for it. Only good for comparing.
    pub score: i32,
    /// What the game calls it.
    pub name: String,
    /// Address from the start of the program, in hex.
    pub rva: String,
    /// Where the name comes from.
    pub from: String,
}

/// A name that something in the program gives to a function.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NamedFunction {
    /// The name.
    pub name: String,
    /// Address from the start of the program.
    pub rva: u32,
    /// Where the name comes from.
    pub from: &'static str,
}

/// Everything that is known of a build.
#[derive(Default)]
pub struct Known {
    pub(super) types: Vec<TypeSeen>,
    by_name: HashMap<String, usize>,
    /// The map.
    pub map: Option<Map>,
    /// Functions with a name.
    pub functions: Vec<NamedFunction>,
    /// Lists of choices, such as the stages of a quest.
    pub choices: Vec<ValuesSeen>,
    /// Names of classes that nothing more is known of.
    pub class_names: Vec<String>,
    /// For kinds that the program gives no name: the type of the game's list whose places fit,
    /// when only one does.
    shapes: HashMap<usize, usize>,
    /// The ways of another map of the same build, when there is one.
    pub again: Option<Vec<Way>>,
    /// What functions did with files in a copy of the running game.
    pub saves: Option<SavesFound>,
}

/// How a name is compared: without the namespace, in small letters.
fn plain(name: &str) -> String {
    let last = name.rsplit("::").next().unwrap_or(name);
    let last = last
        .trim_start_matches("class ")
        .trim_start_matches("struct ");
    last.to_lowercase()
}

/// How sure the game's own list is about a place, larger is better.
fn grade(field: &FieldSeen) -> u8 {
    match field.grade.as_deref() {
        _ if field.offset.is_none() || field.apart || field.part => 0,
        Some("sure") => 3,
        None => 2,
        Some(_) => 1,
    }
}

impl Known {
    /// How large the objects with a table are.
    #[must_use]
    pub fn sizes(&self) -> HashMap<u64, u32> {
        let kinds = self.map.iter().flat_map(|m| &m.kinds);
        kinds
            .filter_map(|k| Some((k.table?, u32::try_from(k.size).ok()?)))
            .filter(|s| s.1 > 0)
            .collect()
    }

    /// Puts reports of one build together. Where two tell of the same type, the one that knows
    /// more places for sure wins, then the one with more leads, then the earlier one.
    #[must_use]
    pub fn new(reports: Vec<FrozenTypes>, map: Option<Map>) -> Self {
        let mut known = Self {
            map,
            ..Self::default()
        };
        // A copy of the game's memory can hold a library's list as well, without saying so.
        let theirs: HashSet<String> = (reports.iter())
            .flat_map(|r| &r.libraries)
            .flat_map(|l| l.types.iter().cloned())
            .collect();
        for report in reports {
            known.choices.extend(report.values);
            for f in report.functions {
                known.functions.push(NamedFunction {
                    name: f.name,
                    rva: f.rva,
                    from: "a table of the program",
                });
            }
            for t in report.types {
                if theirs.contains(&t.name) || is_bundled(&t.name) {
                    continue;
                }
                for f in &t.functions {
                    known.functions.extend(f.rva.map(|rva| NamedFunction {
                        name: format!("{}::{}", t.name, f.name),
                        rva,
                        from: "the game's list of script functions",
                    }));
                }
                if t.name.is_empty() {
                    continue;
                }
                // Places that the running game confirmed count before those that are only a lead.
                let places = |t: &TypeSeen| {
                    let of = |least| t.fields.iter().filter(|f| grade(f) >= least).count();
                    (of(2), of(1))
                };
                match known.by_name.get(&t.name) {
                    Some(&i) if places(&known.types[i]) >= places(&t) => {}
                    Some(&i) => known.types[i] = t,
                    None => {
                        known.by_name.insert(t.name.clone(), known.types.len());
                        known.types.push(t);
                    }
                }
            }
        }
        known.learn_shapes();
        known
    }

    /// Gives kinds without a name the type whose size and places are the same as what the
    /// memory shows. Two types that fit as well give none. What has a name then helps with
    /// what it leads to: behind `World.clock` is a `GameClock`, more than anything else.
    fn learn_shapes(&mut self) {
        let kinds = self.map.as_ref().map_or(&[][..], |m| &m.kinds);
        let open = kinds.iter().enumerate();
        let open: Vec<_> = open
            .filter(|(_, k)| k.name.is_none() && k.table.is_some())
            .collect();
        if open.is_empty() {
            return;
        }
        let places: Vec<Vec<u32>> = self.types.iter().map(|t| self.places(&t.name)).collect();
        let words: Vec<Vec<String>> = self.types.iter().map(|t| words_of(&t.name)).collect();
        let fits: Vec<(usize, Vec<(i32, usize)>)> = (open.into_iter())
            .map(|(k, kind)| {
                let all = self.types.iter().zip(&places).enumerate();
                let good = all.filter_map(|(t, (seen, places))| {
                    Some((same_shape(kind, places, seen.size)?, t))
                });
                (k, good.collect())
            })
            .collect();
        for _ in 0..ROUNDS {
            let hints = self.hints();
            let mut of_type: HashMap<usize, Vec<(i32, usize)>> = HashMap::new();
            for (k, fits) in &fits {
                let hint = hints.get(k);
                let told = |t: usize| hint.is_some_and(|h| words[t].iter().any(|w| h.contains(w)));
                let mut fits: Vec<(i32, usize)> = (fits.iter())
                    .map(|&(score, t)| (score + if told(t) { HINT } else { 0 }, t))
                    .filter(|f| f.0 >= ENOUGH)
                    .collect();
                fits.sort_unstable_by_key(|f| std::cmp::Reverse(*f));
                let hinted = fits.first().is_some_and(|f| told(f.1));
                let lead = if hinted { CLEAR_WITH_HINT } else { CLEAR };
                if let Some(best) = clear(&fits, lead) {
                    of_type.entry(best.1).or_default().push((best.0, *k));
                }
            }
            // One type has one table, so of two kinds only the better one is it.
            let before = self.shapes.len();
            let mut shapes = HashMap::new();
            for (t, mut kinds) in of_type {
                kinds.sort_unstable_by_key(|k| std::cmp::Reverse(*k));
                shapes.extend(clear(&kinds, CLEAR_WITH_HINT).map(|k| (k.1, t)));
            }
            self.shapes = shapes;
            if self.shapes.len() == before {
                return;
            }
        }
    }

    /// Words of the pointers and lists that lead to each kind, from the things with a name.
    fn hints(&self) -> HashMap<usize, HashSet<String>> {
        let kinds = self.map.as_ref().map_or(&[][..], |m| &m.kinds);
        let mut out: HashMap<usize, HashSet<String>> = HashMap::new();
        for (k, kind) in kinds.iter().enumerate() {
            if let Some((_, field)) = self.led_by(k) {
                out.entry(k).or_default().extend(hint_words(&field.name));
            }
            let Some(class) = self.name_of(k) else {
                continue;
            };
            for (_, f) in self.fields(class).iter().filter(|(_, f)| grade(f) > 1) {
                let seen = kind.fields.iter().find(|s| Some(s.offset) == f.offset);
                let to = seen.filter(|s| s.share >= NEARLY_ALL).and_then(|s| s.to);
                if let Some(to) = to {
                    out.entry(to).or_default().extend(hint_words(&f.name));
                }
            }
        }
        out
    }

    /// Where the fields of a type stand, its parents' included, in order.
    fn places(&self, class: &str) -> Vec<u32> {
        let fields = self.fields(class);
        let good = fields.iter().filter(|(_, f)| grade(f) > 1);
        let mut places: Vec<u32> = good.filter_map(|(_, f)| f.offset).collect();
        places.sort_unstable();
        places.dedup();
        places
    }

    /// What a kind is called: by the program, or by the shape of the game's own type.
    #[must_use]
    pub fn name_of(&self, kind: usize) -> Option<&str> {
        let named = self.map.as_ref()?.kinds.get(kind)?.name.as_deref();
        named.or_else(|| Some(self.types[*self.shapes.get(&kind)?].name.as_str()))
    }

    /// How many types the game names.
    #[must_use]
    pub fn types(&self) -> usize {
        self.types.len()
    }

    /// The type that is called so.
    #[must_use]
    pub fn class(&self, name: &str) -> Option<&TypeSeen> {
        self.by_name.get(name).map(|&i| &self.types[i])
    }

    /// The fields of a type with those of its parents, each with whose it is. In a class with one
    /// parent they are at the same place.
    #[must_use]
    pub fn fields(&self, class: &str) -> Vec<(&TypeSeen, &FieldSeen)> {
        let (mut out, mut seen) = (Vec::new(), HashSet::new());
        let mut at = self.class(class);
        while let Some(t) = at.filter(|t| seen.len() < PARENTS && seen.insert(&t.name)) {
            out.extend(t.fields.iter().map(|f| (t, f)));
            at = t.parent.as_deref().and_then(|p| self.class(p));
        }
        out
    }

    /// What the game calls the pointer or the list that leads to a kind, with the class that
    /// has it.
    fn led_by(&self, kind: usize) -> Option<(&str, &FieldSeen)> {
        let map = self.map.as_ref()?;
        map.kinds.get(kind)?.ways.iter().find_map(|way| {
            let last = way.steps.last()?;
            let holder = map.kinds.iter().position(|k| k.table == last.table)?;
            let class = self.name_of(holder)?;
            let fields = self.fields(class);
            let field = fields
                .iter()
                .find(|(_, f)| grade(f) > 1 && f.offset == Some(last.offset));
            Some((class, field?.1))
        })
    }

    /// Whether the object that has the list of the people also leads to this.
    fn is_beside_everyone(&self, kind: &KindSeen) -> bool {
        let Some(map) = &self.map else { return false };
        let holder = |k: &KindSeen| k.ways.first()?.steps.last()?.table;
        let of_all = map.societies.iter().chain(map.world.first());
        let mut of_all = of_all.filter_map(|&k| holder(&map.kinds[k]));
        holder(kind).is_some_and(|h| of_all.any(|o| o == h))
    }

    /// The single things that the program leads to, each with its global and the pointers from
    /// there.
    #[must_use]
    pub fn alone(&self) -> Vec<(usize, u64, Vec<u32>)> {
        let kinds = self.map.as_ref().map_or(&[][..], |m| &m.kinds);
        let all = kinds.iter().enumerate().filter(|(_, k)| k.members == 1);
        all.filter_map(|(i, k)| {
            let way = k.ways.iter().find(|w| w.list.is_none())?;
            let steps = way.steps.iter().map(|s| s.offset).collect();
            Some((i, way.global, steps))
        })
        .collect()
    }

    /// The kind of the map with the things of a type.
    #[must_use]
    pub fn kind_of(&self, class: &str) -> Option<usize> {
        let map = self.map.as_ref()?;
        let tables = self.class(class).map_or(&[][..], |t| &t.vtables);
        let by_table = map.kinds.iter().position(|k| {
            let table = k.table.and_then(|t| u32::try_from(t).ok());
            table.is_some_and(|t| tables.contains(&t))
        });
        let named = |same: &dyn Fn(&str) -> bool| {
            let all = map.kinds.iter().enumerate();
            let all = all.filter(|(_, k)| k.name.as_deref().is_some_and(same));
            all.max_by_key(|(_, k)| k.members).map(|(i, _)| i)
        };
        by_table
            .or_else(|| named(&|name| name == class))
            .or_else(|| named(&|name| plain(name) == plain(class)))
            .or_else(|| {
                let t = *self.by_name.get(class)?;
                let shape = self.shapes.iter().find(|(_, &of)| of == t);
                shape.map(|(&k, _)| k)
            })
    }

    /// The kinds that the things of a kind always lead to, itself first, each with the shortest
    /// way there.
    #[must_use]
    pub fn reach(&self, from: usize) -> Vec<(usize, Vec<u32>)> {
        let kinds = self.map.as_ref().map_or(&[][..], |m| &m.kinds);
        let mut out = vec![(from, Vec::new())];
        let mut seen = HashSet::from([from]);
        let mut at = 0;
        while let Some((k, path)) = out.get(at).cloned() {
            at += 1;
            let Some(kind) = kinds.get(k).filter(|_| path.len() < FAR) else {
                continue;
            };
            for f in kind.fields.iter().filter(|f| always_leads(kind, f)) {
                let Some(to) = f.to.filter(|&to| seen.insert(to)) else {
                    continue;
                };
                out.push((to, [path.as_slice(), &[f.offset]].concat()));
            }
        }
        out
    }

    /// The pointers that lead from the things of `from` to those of `to`, the shortest way, each
    /// with the kind that has it.
    #[must_use]
    pub fn path(&self, from: usize, to: usize) -> Option<Vec<(usize, u32)>> {
        let kinds = &self.map.as_ref()?.kinds;
        let (_, path) = self.reach(from).into_iter().find(|(k, _)| *k == to)?;
        let mut at = from;
        let step = |&offset: &u32| {
            let here = at;
            at = kinds[here].fields.iter().find(|f| f.offset == offset)?.to?;
            Some((here, offset))
        };
        path.iter().map(step).collect()
    }

    /// What the map saw at a place of a kind.
    #[must_use]
    pub fn seen(&self, kind: usize, offset: u32) -> Option<&Field> {
        let kind = self.map.as_ref()?.kinds.get(kind)?;
        kind.fields.iter().find(|f| f.offset == offset)
    }

    /// What could be what, for everything that is wanted and has no answer yet.
    #[must_use]
    pub fn candidates(
        &self,
        wanted: &Wanted,
        answers: &Answers,
        walks: &BTreeMap<String, Walk>,
        build: &str,
    ) -> Candidates {
        let open = |name: &String| !answers.has(name);
        let things = wanted.things.iter().filter(|(n, _)| open(n));
        let values = wanted.values.iter().filter(|(n, _)| open(n));
        let wrong = self.contradicted(wanted, answers);
        let functions = wanted.functions.iter();
        let functions = functions.filter(|(n, _)| open(n) || wrong.contains(n));
        Candidates {
            schema: CANDIDATES_SCHEMA.into(),
            build: build.into(),
            things: things
                .map(|(n, t)| (n.clone(), self.things(t, walks)))
                .collect(),
            values: values
                .map(|(n, v)| {
                    let whose = answers.things.get(&v.of).and_then(|a| a.kind);
                    (n.clone(), self.values(v, &wanted.things[&v.of], whose))
                })
                .collect(),
            functions: functions
                .map(|(n, f)| (n.clone(), self.functions(f)))
                .collect(),
        }
    }

    fn things(&self, thing: &super::Thing, walks: &BTreeMap<String, Walk>) -> Vec<ThingCandidate> {
        let Some(map) = &self.map else {
            return Vec::new();
        };
        // Who was let walk, such as the player, is often one of the people.
        let walked: Vec<u64> = (walks.values())
            .flat_map(|walk| {
                let first = walk.ways.iter().filter(|w| w.spot == 0);
                first.filter_map(|w| w.table).chain(walk.table)
            })
            .collect();
        let mut out = Vec::new();
        for (kind, k) in map.kinds.iter().enumerate() {
            let name = self.name_of(kind);
            let named = name
                .filter(|n| !is_bundled(n))
                .map_or(0, |n| fits(n, &thing.words, &thing.not));
            let led_by = self.led_by(kind);
            let led = led_by.map_or(0, |(_, f)| fits(&f.name, &thing.words, &thing.not));
            let society = map.societies.contains(&kind);
            let place = map.world.iter().position(|&w| w == kind);
            let (mut score, mut why) = (named, Vec::new());
            if named > 0 {
                why.push(match k.name {
                    Some(_) => "its name".to_owned(),
                    None => "its places look like the game's type with this name, a guess".into(),
                });
            }
            if let Some((class, field)) = led_by.filter(|_| led > 0) {
                score += led;
                why.push(format!("{class}.{} leads there", field.name));
            }
            let is_walker = k.table.is_some_and(|t| walked.contains(&t));
            let one_of_them = thing.moves == Some(true) && k.members >= 6 && is_walker;
            let beside = thing.one && k.members == 1 && self.is_beside_everyone(k);
            if beside {
                score += 10;
                why.push("what has the list of everyone leads to it".into());
            }
            if thing.one {
                if k.members > 1 {
                    score -= 15 + k.members.min(20) as i32;
                    why.push(format!("against it: there are {}", k.members));
                }
            } else {
                if society {
                    score += 25;
                    why.push("its members are tied to each other both ways".into());
                }
                if let Some(place) = place {
                    score += 15 - place.min(10) as i32;
                    why.push("it stands in the world".into());
                }
                if one_of_them {
                    score += 25;
                    why.push("one of them walked and stood when somebody moved it".into());
                }
                if k.members < 6 {
                    score -= 20;
                    why.push(format!("against it: there are only {}", k.members));
                }
            }
            if let Some(moves) = thing.moves.filter(|_| k.members >= 6) {
                let walks = (k.fields.iter()).any(|f| f.role == Role::Decimal && f.changes > MOVES);
                score += if walks == moves { 10 } else { -10 };
                why.push(match (walks, moves) {
                    (true, true) => "some of them move".into(),
                    (false, false) => "they stand still".into(),
                    (true, false) => "against it: some of them move".into(),
                    (false, true) => "against it: none of them moved".into(),
                });
            }
            if thing.moves == Some(false) && is_walker {
                score -= 25;
                why.push("against it: one of them walked when somebody moved it".into());
            }
            let holds = |w: &&Way| match &self.again {
                Some(again) => again.iter().any(|a| w.is_same(a)),
                None => true,
            };
            if let Some(way) = k.ways.iter().find(holds) {
                score += 15;
                why.push(way.line());
            } else if !k.ways.is_empty() {
                score -= 10;
                why.push(
                    "against it: the ways to it were gone when the game was mapped again".into(),
                );
            }
            if named + led == 0 && !beside {
                why.push("no name speaks for it".into());
            }
            let leads = named + led > 0
                || beside
                || (!thing.one && (society || one_of_them || place.is_some()));
            if score > 0 && leads {
                out.push(ThingCandidate {
                    score,
                    name: name.map(str::to_owned),
                    kind,
                    members: k.members,
                    ways: k.ways.len(),
                    why,
                });
            }
        }
        out.sort_by_key(|c| (-c.score, c.kind));
        out.truncate(TOLD);
        out
    }

    /// `whose` is the kind of the thing that has the value, when it is known.
    fn values(
        &self,
        value: &super::Value,
        thing: &super::Thing,
        whose: Option<usize>,
    ) -> Vec<ValueCandidate> {
        let mut out = Vec::new();
        for t in &self.types {
            let class = fits(&t.name, &thing.words, &thing.not);
            let kind = self.kind_of(&t.name);
            let path = whose.zip(kind).and_then(|(from, to)| self.path(from, to));
            for f in t.fields.iter().filter(|f| grade(f) > 0) {
                let Some(offset) = f.offset else { continue };
                let names = std::iter::once(&f.name).chain(&f.other_names);
                let named = names.map(|n| fits(n, &value.words, &value.not)).max();
                // `Health.current` is as good as `Player.health`.
                let named = named.unwrap_or(0).max(whole(t, f, value));
                if named == 0 {
                    continue;
                }
                let mut why = Vec::new();
                let mut score = named + i32::from(grade(f)) * 3;
                if class > 0 {
                    score += 15;
                    why.push("the class fits".into());
                }
                match path.as_deref() {
                    Some([]) => {
                        score += 25;
                        why.push("it is in the thing itself".into());
                    }
                    Some(path) => {
                        score += 22 - 4 * path.len() as i32;
                        why.push(format!("the thing leads there: {}", steps(path)));
                    }
                    None if whose.is_some() && kind.is_some() => {
                        score -= 10;
                        why.push("against it: no way from the thing was found".into());
                    }
                    None => {}
                }
                if let Some(doubt) = &f.doubt {
                    why.push(format!("against it: its place is only a lead, {doubt}"));
                }
                let seen = kind.and_then(|k| self.seen(k, offset));
                if let Some(seen) = seen {
                    why.push(looks(seen));
                    if matches!(seen.role, Role::Number | Role::Decimal | Role::State) {
                        score += 5;
                    }
                }
                out.push(ValueCandidate {
                    score,
                    class: t.name.clone(),
                    field: f.name.clone(),
                    offset,
                    value: type_of(f, seen),
                    why,
                });
            }
        }
        out.sort_by(|a, b| (-a.score, &a.class, a.offset).cmp(&(-b.score, &b.class, b.offset)));
        out.truncate(TOLD);
        out
    }

    fn functions(&self, function: &super::Function) -> Vec<FunctionCandidate> {
        let own = self.functions.iter().filter(|f| !is_bundled(&f.name));
        let found = own.filter_map(|f| {
            let score = fits(&f.name, &function.words, &function.not);
            (score > 0).then(|| FunctionCandidate {
                score,
                name: f.name.clone(),
                rva: format!("0x{:X}", f.rva),
                from: f.from.into(),
            })
        });
        let mut out: Vec<_> = found.collect();
        for (rva, score, from) in self.with_saves(function) {
            let rva = format!("0x{rva:X}");
            // A name for the same function makes both stronger.
            let named = out.iter().position(|c| c.rva == rva).map(|i| out.remove(i));
            out.push(match named {
                Some(named) => FunctionCandidate {
                    score: score + named.score,
                    from: format!("{}, and {from}", named.from),
                    ..named
                },
                None => FunctionCandidate {
                    score,
                    name: "no name".into(),
                    rva,
                    from,
                },
            });
        }
        out.sort_by(|a, b| (-a.score, &a.rva, &a.name).cmp(&(-b.score, &b.rva, &b.name)));
        out.dedup_by(|a, b| a.rva == b.rva);
        out.truncate(TOLD);
        out
    }

    /// The function that did this in a copy of the game, when it is proven to be another one
    /// than the answer says.
    pub(super) fn contradicts(&self, function: &super::Function, answer: u32) -> Option<u32> {
        let saves = self.saves.as_ref()?;
        let all = match function.role()? {
            super::Role::Save => &saves.save,
            super::Role::Load => &saves.load,
            super::Role::Ready => return None,
        };
        let proven = all.iter().find(|f| f.proven)?.rva;
        (proven != answer).then_some(proven)
    }

    /// The IDs whose answer the copy contradicts.
    #[must_use]
    pub fn contradicted(&self, wanted: &Wanted, answers: &Answers) -> Vec<String> {
        let all = wanted.functions.iter().filter(|(name, function)| {
            let answer = answers.functions.get(*name).and_then(|a| a.at());
            answer.is_some_and(|rva| self.contradicts(function, rva).is_some())
        });
        all.map(|(name, _)| name.clone()).collect()
    }

    /// What a function did with the save in a copy of the game, when it is proven there.
    pub(super) fn did_in_copy(&self, function: &super::Function, rva: u32) -> Option<String> {
        let saves = self.saves.as_ref()?;
        let role = function.role()?;
        let all = match role {
            super::Role::Save => &saves.save,
            super::Role::Load => &saves.load,
            super::Role::Ready => return None,
        };
        let found = all.iter().find(|f| f.proven && f.rva == rva)?;
        Some(found.did(role == super::Role::Save))
    }

    /// Functions that did something with the save in a copy of the game: address, how much
    /// speaks for it, and what it did.
    fn with_saves(&self, function: &super::Function) -> Vec<(u32, i32, String)> {
        /// More than any name can give.
        const PROVEN: i32 = 70;
        /// Less than a good name.
        const LEAD: i32 = 30;
        let (Some(saves), Some(role)) = (&self.saves, function.role()) else {
            return Vec::new();
        };
        let lead = |i: usize| LEAD - i as i32;
        let files = |all: &[FileFunction]| {
            let all = all.iter().take(TOLD).enumerate();
            all.map(|(i, f)| {
                let score = if f.proven { PROVEN } else { lead(i) };
                (f.rva, score, f.did(role == super::Role::Save))
            })
            .collect()
        };
        match role {
            super::Role::Save => files(&saves.save),
            super::Role::Load => files(&saves.load),
            super::Role::Ready => (saves.ready.iter().take(TOLD).enumerate())
                .map(|(i, r)| {
                    let why = match r.itself {
                        true => "it loads the save, and the world may be there when it returns",
                        false => "called beside the function that loads the save",
                    };
                    (r.rva, lead(i), why.into())
                })
                .collect(),
        }
    }
}

/// The best one, when the next is far enough behind. `all` is sorted.
fn clear(all: &[(i32, usize)], lead: i32) -> Option<(i32, usize)> {
    let best = *all.first()?;
    let next = all.get(1).map_or(ENOUGH, |next| next.0);
    (next + lead <= best.0).then_some(best)
}

/// Words that can also be in the name of a type.
fn hint_words(field: &str) -> impl Iterator<Item = String> {
    let words = words_of(field)
        .into_iter()
        .map(|w| match w.strip_suffix('s') {
            Some(one) if one.len() > 3 => one.to_owned(),
            _ => w,
        });
    words.filter(|w| w.len() > 3 && !COMMON.contains(&w.as_str()))
}

/// How well the places of a type fit what a kind shows, in tenths. None when something in the
/// kind speaks against the type, or too little for it.
fn same_shape(kind: &KindSeen, places: &[u32], size: u32) -> Option<i32> {
    let alone = kind.members < 6;
    // What the memory gives an object is a little more than it asked for. Where a single thing
    // ends is only known when something points at the next one.
    let room = kind.size as u64;
    if places.len() < 2 || size == 0 || room < size.into() || !alone && room > u64::from(size) + 24
    {
        return None;
    }
    // Most of a type can be zero right now, which says little.
    let mut score = -(places.len() as i32) * 3;
    for f in kind.fields.iter().filter(|f| f.offset < size) {
        if matches!(f.role, Role::Table | Role::Leftover) {
            continue;
        }
        let i = places.partition_point(|&p| p <= f.offset);
        let end = places.get(i).copied().unwrap_or(size);
        let Some(&start) = i.checked_sub(1).map(|i| &places[i]) else {
            continue; // in front of the first place, such as what a parent has
        };
        let eight = f.width >= 8 && f.role != Role::Number;
        // An address does not reach into the next place, and in the middle of something it
        // needs something large, such as a list or a text.
        if eight && (f.offset + 8 > end || start != f.offset && end - start < 16) {
            return None;
        }
        let zero = f.range == Some((0.0, 0.0));
        score += match (start == f.offset, f.role) {
            // Such bits are seldom a member. More often the next block of memory begins here.
            (_, Role::Packed | Role::Pair) => -10,
            (true, _) if eight => 33,
            (true, Role::Decimal) => 18,
            (true, _) if !zero => 13,
            (true, _) => 2,
            // Behind a small value stands what was in the memory before.
            (false, _) if !zero && !eight && end - start <= 8 => -10,
            _ => 0,
        };
    }
    (score + HINT >= ENOUGH).then_some(score)
}

/// How well the class and the field together fit what neither does alone.
fn whole(t: &TypeSeen, f: &FieldSeen, value: &super::Value) -> i32 {
    let common = ["current", "cur", "value", "amount", "now", "count"];
    let words = words_of(&f.name);
    if words.len() > 2 || !words.iter().any(|w| common.contains(&w.as_str())) {
        return 0;
    }
    fits(&format!("{} {}", t.name, f.name), &value.words, &value.not)
}

/// Whether a pointer is there in nearly all things of its kind, and leads to one kind only.
fn always_leads(kind: &KindSeen, f: &Field) -> bool {
    let all = kind.members.min(1500) as f64;
    let filled = f.filled.map_or(1.0, |n| n as f64 / all.max(1.0));
    f.role == Role::Pointer && f.share >= NEARLY_ALL && filled >= NEARLY_ALL
}

fn steps(path: &[(usize, u32)]) -> String {
    let all: Vec<String> = path.iter().map(|p| format!("+{:#x}", p.1)).collect();
    all.join(" > ")
}

/// What the map saw, in a few words.
fn looks(f: &Field) -> String {
    let mut out = format!("in memory {:?}", f.role).to_lowercase();
    if let Some((low, high)) = f.range {
        let _ = write!(out, " from {low} to {high}");
    }
    if f.changes > 0.0 {
        out.push_str(", it changed");
    }
    out
}

/// The type of a value: what the game calls it, and where that is not clear, what the memory
/// looks like.
#[must_use]
pub fn type_of(field: &FieldSeen, seen: Option<&Field>) -> Option<ValueType> {
    let kind = field.kind.to_lowercase();
    let words = words_of(&field.kind);
    let has = |all: &[&str]| {
        all.contains(&kind.as_str()) || words.iter().any(|w| all.contains(&w.as_str()))
    };
    let told = if kind.contains('*') || has(&["ptr", "pointer", "handle"]) {
        // A handle is often more than a pointer.
        (kind.contains('*') || kind.ends_with("ptr")).then_some(ValueType::Ptr)
    } else if kind.contains(['<', '[']) {
        None
    } else if has(&["float", "f32", "float32", "single"]) {
        Some(ValueType::F32)
    } else if has(&["double", "f64", "float64"]) {
        Some(ValueType::F64)
    } else if has(&["bool", "boolean"]) {
        Some(ValueType::Bool)
    } else {
        whole_number(&kind)
    };
    let looks = || {
        let seen = seen?;
        Some(match (seen.role, seen.width) {
            (Role::Decimal, 4) => ValueType::F32,
            (Role::Decimal, 8) => ValueType::F64,
            (Role::Pointer, 8) => ValueType::Ptr,
            (Role::Number | Role::State | Role::Id | Role::IdOf, width) => {
                let below = seen.range.is_some_and(|r| r.0 < 0.0);
                match (width, below) {
                    (1, true) => ValueType::I8,
                    (1, false) => ValueType::U8,
                    (2, true) => ValueType::I16,
                    (2, false) => ValueType::U16,
                    (4, true) => ValueType::I32,
                    (4, false) => ValueType::U32,
                    (8, true) => ValueType::I64,
                    (8, false) => ValueType::U64,
                    _ => return None,
                }
            }
            _ => return None,
        })
    };
    told.or_else(looks)
}

fn whole_number(kind: &str) -> Option<ValueType> {
    let name: String = kind.chars().filter(char::is_ascii_alphanumeric).collect();
    let name = name.trim_end_matches('t');
    Some(match name {
        "in" | "int32" | "i32" | "s32" | "long" => ValueType::I32,
        "uint" | "uin" | "uint32" | "u32" | "unsignedin" | "dword" => ValueType::U32,
        "int64" | "i64" | "s64" | "longlong" => ValueType::I64,
        "uint64" | "u64" | "qword" => ValueType::U64,
        "int16" | "i16" | "s16" | "shor" => ValueType::I16,
        "uint16" | "u16" | "word" | "ushor" => ValueType::U16,
        "int8" | "i8" | "s8" => ValueType::I8,
        "uint8" | "u8" | "byte" | "uchar" | "unsignedchar" => ValueType::U8,
        _ => return None,
    })
}

impl Candidates {
    /// A page to read, with what matters most first. Everything without an answer is on it.
    #[must_use]
    pub fn page(
        &self,
        wanted: &Wanted,
        numbers: &BTreeMap<String, Numbers>,
        walks: &BTreeMap<String, Walk>,
    ) -> String {
        let mut out = String::from(
            "What each wanted thing could be, best first. The order is only a guess: decide by \
             what the names and values mean.\n",
        );
        for need in [Need::Must, Need::Should, Need::Nice] {
            let _ = writeln!(
                out,
                "\n## {}\n",
                match need {
                    Need::Must => "Nothing works without these",
                    Need::Should => "Many mods need these",
                    Need::Nice => "Good to have",
                }
            );
            for (name, all) in &self.things {
                let thing = &wanted.things[name];
                if thing.need != need {
                    continue;
                }
                let _ = writeln!(out, "Thing `{name}`: {}", thing.about);
                for c in all {
                    let called = c.name.as_deref().unwrap_or("no name");
                    let (kind, members, why) = (c.kind, c.members, c.why.join("; "));
                    let _ = writeln!(
                        out,
                        "  {:>3}  kind {kind}, {called}, {members} of them: {why}",
                        c.score
                    );
                }
                none(&mut out, all.is_empty());
                if let Some(walk) = walks.get(name).filter(|w| !w.ways.is_empty()) {
                    let _ = writeln!(
                        out,
                        "       {} ways lead to what walked and stood{}:",
                        walk.ways.len(),
                        match walk.restarted {
                            true => ", also after a restart",
                            false => ". Some only by chance: try them after a restart of the game",
                        }
                    );
                    let mut told: BTreeMap<usize, usize> = BTreeMap::new();
                    for way in &walk.ways {
                        let of_spot = told.entry(way.spot).or_default();
                        *of_spot += 1;
                        if *of_spot > TOLD {
                            continue;
                        }
                        let copies = match way.copies {
                            1 => String::new(),
                            n => format!(" and {} more times", n - 1),
                        };
                        let at = way.path.offset;
                        let answer = way.answer();
                        let spot = match way.spot {
                            0 => "",
                            _ => ", at another spot",
                        };
                        let _ = writeln!(
                            out,
                            "       {answer} (its position at +{at:#x}{copies}{spot})"
                        );
                    }
                }
                for (id, found) in numbers {
                    let led = found.led_by();
                    if led.is_empty() || wanted.values.get(id).is_none_or(|v| v.of != *name) {
                        continue;
                    }
                    let kinds: Vec<_> = led.iter().take(TOLD).map(usize::to_string).collect();
                    let _ = writeln!(
                        out,
                        "       leads to what the screen showed for `{id}`: kind {}",
                        kinds.join(", or ")
                    );
                }
            }
            for (name, all) in &self.values {
                let value = &wanted.values[name];
                if value.need != need {
                    continue;
                }
                let _ = writeln!(out, "Value `{name}`, of `{}`: {}", value.of, value.about);
                for c in all {
                    let kind = c
                        .value
                        .map_or("type not known".into(), |v| format!("{v:?}").to_lowercase());
                    let (class, field, why) = (&c.class, &c.field, c.why.join("; "));
                    let _ = writeln!(
                        out,
                        "  {:>3}  {class}.{field} at +{:#x}, {kind}: {why}",
                        c.score, c.offset
                    );
                }
                none(&mut out, all.is_empty());
                let Some(found) = numbers.get(name).filter(|n| !n.shown.is_empty()) else {
                    continue;
                };
                let _ = writeln!(
                    out,
                    "       had what the screen showed ({}){}:",
                    found.shown.join(", "),
                    match found.places.iter().any(|p| p.moved) {
                        true if !found.restarted
                            && found.places.iter().any(|p| p.steps.is_some()) =>
                        {
                            ". Some ways hold only by chance: try them after a restart of the game"
                        }
                        true => "",
                        false => ". It has to change in the game and be passed again",
                    }
                );
                if found.ambiguous() {
                    let _ = writeln!(
                        out,
                        "       {} candidates still agree. Check for different routes to one field \
                         or a display copy before choosing.",
                        found.places.len()
                    );
                }
                for spot in found.places.iter().take(TOLD) {
                    if spot.steps.is_some() {
                        let _ = writeln!(out, "       by a way: {}", spot.answer());
                        continue;
                    }
                    if spot.global.is_some() {
                        let (answer, hint) = (spot.answer(), spot.hint());
                        let _ = writeln!(out, "       in the program's own data: {answer}{hint}");
                        continue;
                    }
                    let from = spot.from.iter().map(|(thing, path)| {
                        let path = path.iter().map(|o| format!(" > +{o:#x}"));
                        format!("kind {thing}{}", path.collect::<String>())
                    });
                    let from = from.collect::<Vec<_>>().join(", or ");
                    let _ = writeln!(
                        out,
                        "       {} (+{:#x}). From {from}",
                        spot.answer(),
                        spot.offset
                    );
                }
                if let Some(more) = found.places.len().checked_sub(TOLD + 1) {
                    let _ = writeln!(out, "       and {} more", more + 1);
                }
            }
            for (name, all) in &self.functions {
                let function = &wanted.functions[name];
                if function.need != need {
                    continue;
                }
                let _ = writeln!(out, "Function `{name}`: {}", function.about);
                for c in all {
                    let _ = writeln!(
                        out,
                        "  {:>3}  {} at {}, from {}",
                        c.score, c.name, c.rva, c.from
                    );
                }
                none(&mut out, all.is_empty());
            }
        }
        out
    }
}

fn none(out: &mut String, is: bool) {
    if is {
        out.push_str("       nothing with a fitting name\n");
    }
}
