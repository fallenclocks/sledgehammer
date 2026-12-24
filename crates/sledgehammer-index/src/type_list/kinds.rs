//! Names for the kinds that members of a list from code have.
//!
//! A kind is asked for by a small function of its own, just before the member is handed over.
//! What that function gives is a type of the same list, or an object whose class table answers
//! with a name, or an object that a maker builds around another kind, such as an array of it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::code::{argument, Code, List, Reader, Role, Same};
use crate::values::{Call, Facts, Node, Place, Value, FOLLOWED};

/// Calls behind each other from the member to its kind.
const LONGEST: usize = 4;
/// Entries of a class table that are looked at.
const SLOTS: u32 = 40;
/// Instructions of a function that only gives a kind.
const SMALL: u32 = 40;
/// Instructions of a function whose callees are looked at for a word.
const READABLE: u32 = 600;
/// Makers around each other.
const NESTED: u32 = 5;

/// Where the function that tells a member's kind stands in one way to hand members over.
#[derive(Default)]
pub(super) struct Paths {
    pub functions: BTreeSet<Code>,
    /// Function and call of a member -> function of its kind.
    pub of: HashMap<(Code, u32), Code>,
}

/// The call that a value is the result of.
fn result_of(f: &Facts, place: Option<Place>) -> Option<&Call> {
    match f.values[place?.0 as usize] {
        Value::Result(call) => f.calls.get(call as usize),
        _ => None,
    }
}

impl Paths {
    /// Walks back from every member through results of calls. The place whose function differs
    /// most between members, and comes back in many lists, tells the kind.
    pub fn find(reader: &Reader<'_>, lists: &[List]) -> Self {
        let mut seen: BTreeMap<Vec<u8>, HashMap<Code, usize>> = BTreeMap::new();
        let mut at: HashMap<(Code, u32), HashMap<Vec<u8>, Code>> = HashMap::new();
        for list in lists {
            let f = reader.facts(list.code);
            for e in &list.entries {
                let Ok(call) = f.calls.binary_search_by_key(&e.at, |c| c.at) else {
                    continue;
                };
                let mut work = vec![(Vec::new(), &f.calls[call])];
                while let Some((path, call)) = work.pop() {
                    if path.len() == LONGEST {
                        continue;
                    }
                    for n in 0..FOLLOWED {
                        let Some(from) = result_of(f, f.argument(call, n)) else {
                            continue;
                        };
                        if from.at >= call.at {
                            continue;
                        }
                        let mut path: Vec<u8> = path.clone();
                        path.push(n as u8);
                        if let Some(to) = reader.target(from).and_then(|t| reader.at(t)) {
                            *seen.entry(path.clone()).or_default().entry(to).or_default() += 1;
                            let known = at.entry((list.code, e.at)).or_default();
                            known.entry(path.clone()).or_insert(to);
                        }
                        work.push((path, from));
                    }
                }
            }
        }
        let score = |functions: &HashMap<Code, usize>| {
            let again: usize = functions.values().filter(|n| **n > 1).sum();
            again as f64 * (functions.len() as f64 / 20.0).min(1.0)
        };
        let best = seen.iter().map(|(path, f)| (score(f), path));
        let best = best.max_by(|a, b| a.0.total_cmp(&b.0));
        let Some((_, path)) = best.filter(|b| b.0 >= 20.0) else {
            return Paths::default();
        };
        // The whole way, or a shorter one where the lookup is inside the called function.
        let ways: Vec<&[u8]> = (1..=path.len()).rev().map(|n| &path[..n]).collect();
        let mut this = Paths::default();
        for way in &ways {
            this.functions
                .extend(seen.get(*way).into_iter().flatten().map(|f| *f.0));
        }
        for list in lists {
            let f = reader.facts(list.code);
            let mut before = 0;
            for e in &list.entries {
                let known = at.get(&(list.code, e.at));
                let direct = known.and_then(|k| ways.iter().find_map(|w| k.get(*w).copied()));
                let kind = direct.or_else(|| {
                    let between = f.calls.iter().filter(|c| c.at > before && c.at < e.at);
                    let kinds = between.filter_map(|c| reader.at(reader.target(c)?));
                    kinds.rev().find(|k| this.functions.contains(k))
                });
                if let Some(kind) = kind {
                    this.of.insert((list.code, e.at), kind);
                }
                before = e.at;
            }
        }
        this
    }
}

/// What is known about the names of kinds.
#[derive(Default)]
pub(super) struct Kinds {
    names: HashMap<Same, String>,
    /// Kinds around another kind.
    made: HashMap<Same, String>,
    /// Class table of the object that a maker builds -> the maker's name.
    makers: HashMap<u32, String>,
}

impl Kinds {
    pub fn name(
        reader: &Reader<'_>,
        functions: BTreeSet<Code>,
        role: Option<Role>,
        fresh: &HashMap<Code, (Place, String)>,
    ) -> Self {
        let mut this = Kinds::default();
        for record in reader.records.values() {
            if let (Some(kind), Some(name)) = (record.kind, &record.name) {
                this.names.entry(kind).or_insert_with(|| name.text.clone());
            }
        }
        if let Some(role) = role {
            this.objects(reader, &functions, role, fresh);
        }
        this.plain(reader, &functions);
        this.around(reader, &functions);
        this
    }

    /// Kinds whose function gives an object with a class table, and asks for no other kind.
    fn plain(&mut self, reader: &Reader<'_>, functions: &BTreeSet<Code>) {
        let mut words: BTreeMap<Same, BTreeMap<u32, BTreeSet<String>>> = BTreeMap::new();
        for &g in functions {
            let same = reader.same_made(g, 0);
            let around = callees(reader, g)
                .iter()
                .any(|q| *q != g && functions.contains(q));
            if around || self.names.contains_key(&same) {
                continue;
            }
            let f = reader.facts(g);
            let objects = f.values.iter().filter_map(|v| match v {
                Value::Constant(c) => reader.image.pointer(u32::try_from(*c).ok()?),
                _ => None,
            });
            let mut tables: BTreeSet<u32> = objects.chain(tables(reader, g)).collect();
            tables.retain(|&t| {
                reader
                    .image
                    .pointer(t)
                    .is_some_and(|c| reader.image.is_code(c))
            });
            if let (1, Some(&table)) = (tables.len(), tables.first()) {
                words.insert(same, slot_words(reader, table));
            }
        }
        self.by_slot(&words);
    }

    /// Names kinds by the place in their class tables where most of them have one word,
    /// different from the others.
    fn by_slot(&mut self, words: &BTreeMap<Same, BTreeMap<u32, BTreeSet<String>>>) {
        let mut slots: BTreeMap<u32, HashSet<&String>> = BTreeMap::new();
        for (&slot, words) in words.values().flatten() {
            if let (1, Some(word)) = (words.len(), words.first()) {
                slots.entry(slot).or_default().insert(word);
            }
        }
        let different =
            |(slot, words): &(&u32, &HashSet<&String>)| (words.len(), std::cmp::Reverse(**slot));
        let best = slots.iter().max_by_key(different);
        let Some((slot, _)) = best.filter(|(_, w)| w.len() > 1) else {
            return;
        };
        for (&kind, words) in words {
            if let Some(one) = words.get(slot).filter(|w| w.len() == 1) {
                self.names.extend(one.first().map(|w| (kind, w.clone())));
            }
        }
    }

    /// Objects with a class table that are made known in the same way as the records.
    fn objects(
        &mut self,
        reader: &Reader<'_>,
        functions: &BTreeSet<Code>,
        role: Role,
        fresh: &HashMap<Code, (Place, String)>,
    ) {
        let mut places: BTreeSet<Code> = BTreeSet::new();
        for &g in functions {
            if !self.names.contains_key(&reader.same_made(g, 0)) {
                let callers = reader.callers.get(&reader.facts(g).start);
                places.extend(callers.into_iter().flatten());
            }
        }
        let mut words: BTreeMap<Same, BTreeMap<u32, BTreeSet<String>>> = BTreeMap::new();
        let mut from: BTreeMap<Same, Code> = BTreeMap::new();
        for code in places {
            let f = reader.facts(code);
            for call in f.calls.iter().filter(|c| reader.goes_to(c) == Some(role.0)) {
                let object = f.argument(call, role.1);
                if result_of(f, object).is_none() {
                    continue;
                }
                let kind = reader.same(code, f.argument(call, role.2), 0);
                let Some(kind) = kind.filter(|k| !self.names.contains_key(k)) else {
                    continue;
                };
                let node = object.map(|o| o.0);
                words
                    .entry(kind)
                    .or_insert_with(|| table_words(reader, code, node));
                from.insert(kind, code);
            }
        }
        self.by_slot(&words);
        // Or their function takes up one name itself.
        for (kind, code) in from {
            let words: BTreeSet<&String> = reader.words[code as usize]
                .iter()
                .map(|w| &w.text)
                .collect();
            if let (1, Some(word)) = (words.len(), words.first()) {
                self.names.entry(kind).or_insert_with(|| (*word).clone());
            }
        }
        // The object of a list of values is a kind too.
        for (&code, (object, name)) in fresh {
            let f = reader.facts(code);
            for call in f.calls.iter().filter(|c| reader.goes_to(c) == Some(role.0)) {
                if f.argument(call, role.1) == Some(*object) {
                    if let Some(kind) = reader.same(code, f.argument(call, role.2), 0) {
                        self.names.insert(kind, name.clone());
                    }
                }
            }
        }
    }

    /// Functions that ask for another kind and build an object around it. The class table of
    /// that object stands for the maker.
    fn around(&mut self, reader: &Reader<'_>, functions: &BTreeSet<Code>) {
        let mut inner: BTreeMap<Same, (Same, Option<u32>)> = BTreeMap::new();
        let mut by: BTreeMap<u32, BTreeSet<Code>> = BTreeMap::new();
        let unnamed = |g: &Code| !self.names.contains_key(&reader.same_made(*g, 0));
        let mut work: Vec<Code> = functions.iter().copied().filter(unnamed).collect();
        let mut seen: HashSet<Code> = work.iter().copied().collect();
        while let Some(g) = work.pop() {
            let own = reader.same_made(g, 0);
            let called = callees(reader, g);
            let asks = |q: &&Code| {
                let same = reader.same_made(**q, 0);
                let small = matches!(same, Same::Global(_)) && reader.facts(**q).size < SMALL;
                same != own && (self.names.contains_key(&same) || functions.contains(*q) || small)
            };
            let Some(&of) = called.iter().rfind(asks) else {
                continue;
            };
            let others = || called.iter().copied().filter(|&q| q != of);
            let table = std::iter::once(g)
                .chain(others())
                .find_map(|q| tables(reader, q).next());
            if let Some(table) = table {
                let builder = others().find(|&q| tables(reader, q).any(|t| t == table));
                by.entry(table).or_default().insert(builder.unwrap_or(g));
            }
            inner.insert(own, (reader.same_made(of, 0), table));
            if seen.insert(of) {
                work.push(of);
            }
        }
        let near: BTreeMap<u32, BTreeMap<String, u32>> = by
            .iter()
            .map(|(&table, from)| (table, reach(reader, from)))
            .collect();
        for (&table, words) in &near {
            // The nearest word that the other makers do not come to as soon.
            let shared = |word: &String, calls: u32| {
                let others = near.iter().filter(|(t, _)| **t != table);
                others
                    .filter(|(_, w)| w.get(word).is_some_and(|c| *c <= calls))
                    .count()
            };
            let best = words
                .iter()
                .map(|(word, &calls)| (calls, shared(word, calls), word))
                .min();
            if let Some((_, shared, word)) = best {
                if 4 * shared <= near.len() {
                    self.makers
                        .insert(table, word.trim_end_matches(':').to_owned());
                }
            }
        }
        for &kind in inner.keys() {
            if let Some(name) = self.full(&inner, kind, 0) {
                self.made.insert(kind, name);
            }
        }
    }

    fn full(
        &self,
        inner: &BTreeMap<Same, (Same, Option<u32>)>,
        kind: Same,
        depth: u32,
    ) -> Option<String> {
        if let Some(name) = self.names.get(&kind) {
            return Some(name.clone());
        }
        let &(of, table) = inner.get(&kind).filter(|_| depth < NESTED)?;
        let of = self.full(inner, of, depth + 1)?;
        let maker = table.and_then(|t| self.makers.get(&t).cloned());
        let maker = maker.unwrap_or_else(|| format!("maker_{:x}", table.unwrap_or(0)));
        Some(format!("{maker}:{of}"))
    }

    fn known(&self, kind: Same) -> Option<&String> {
        self.names.get(&kind).or_else(|| self.made.get(&kind))
    }

    /// The kind of the member that the call at `at` hands over. `before` is the call of the
    /// member before it.
    pub fn of(
        &self,
        reader: &Reader<'_>,
        code: Code,
        before: u32,
        at: u32,
        function: Option<&Code>,
    ) -> Option<String> {
        if let Some(&function) = function {
            let same = reader.same_made(function, 0);
            return Some(self.known(same).cloned().unwrap_or_else(|| match same {
                Same::Global(global) => format!("#{global:x}"),
                Same::Made(code) => format!("#{:x}", reader.facts(code).start),
            }));
        }
        // A maker that was written out in place, with the inner kind beside it.
        let f = reader.facts(code);
        argument(f, at, 0)?;
        let between = f.calls.iter().filter(|c| c.at > before && c.at < at);
        let called: Vec<Code> = between
            .filter_map(|c| reader.at(reader.target(c)?))
            .collect();
        let inner: BTreeSet<&String> = called
            .iter()
            .filter_map(|&q| self.known(reader.same_made(q, 0)))
            .collect();
        let in_place = f
            .stores
            .iter()
            .filter(|s| s.at > before && s.at < at)
            .filter_map(|s| table(reader, f, s.what));
        let makers: Vec<&String> = called
            .iter()
            .flat_map(|&q| tables(reader, q))
            .chain(in_place)
            .filter_map(|t| self.makers.get(&t))
            .collect();
        if inner.len() != 1 || !(1..=2).contains(&makers.len()) {
            return None;
        }
        let parts = makers.into_iter().rev().chain(inner);
        Some(parts.cloned().collect::<Vec<_>>().join(":"))
    }
}

/// The functions that a function calls, in order.
fn callees(reader: &Reader<'_>, code: Code) -> Vec<Code> {
    let f = reader.facts(code);
    f.calls
        .iter()
        .filter_map(|c| reader.at(reader.target(c)?))
        .collect()
}

/// The class table that a value is the address of.
fn table(reader: &Reader<'_>, f: &Facts, what: Place) -> Option<u32> {
    let at = u32::try_from(f.constant(Some(what))?).ok()?;
    reader
        .image
        .is_code(reader.image.pointer(at)?)
        .then_some(at)
}

/// The class tables that a function puts at the start of objects.
fn tables<'r>(reader: &'r Reader<'_>, code: Code) -> impl Iterator<Item = u32> + 'r {
    let f = reader.facts(code);
    let first = f.stores.iter().filter(|s| s.to.1 == 0);
    first.filter_map(|s| table(reader, f, s.what))
}

/// Slot in the class table of an object -> the words of the function there and of what it
/// calls.
fn table_words(
    reader: &Reader<'_>,
    code: Code,
    object: Option<Node>,
) -> BTreeMap<u32, BTreeSet<String>> {
    let f = reader.facts(code);
    let first = f
        .stores
        .iter()
        .filter(|s| s.to.1 == 0 && Some(s.to.0) == object);
    let tables = first.filter_map(|s| table(reader, f, s.what));
    tables.flat_map(|t| slot_words(reader, t)).collect()
}

/// Slot in a class table -> the words of the function there and of what it calls.
fn slot_words(reader: &Reader<'_>, table: u32) -> BTreeMap<u32, BTreeSet<String>> {
    let mut out = BTreeMap::new();
    for slot in 0..SLOTS {
        let entry = reader.image.pointer(table + 8 * slot);
        let Some(entry) = entry.filter(|&g| reader.image.is_code(g)) else {
            break;
        };
        let Some(g) = reader.at(entry) else { continue };
        let functions = std::iter::once(g).chain(callees(reader, g));
        let words = functions.flat_map(|g| &reader.words[g as usize]);
        let words: BTreeSet<String> = words.map(|w| w.text.clone()).collect();
        if !words.is_empty() {
            out.insert(slot, words);
        }
    }
    out
}

/// The words that some functions come to, with the number of calls it takes.
fn reach(reader: &Reader<'_>, from: &BTreeSet<Code>) -> BTreeMap<String, u32> {
    let mut out = BTreeMap::new();
    let mut now = from.clone();
    let mut seen = HashSet::new();
    for calls in 0..3 {
        let mut next = BTreeSet::new();
        for &code in &now {
            if !seen.insert(code) {
                continue;
            }
            for word in &reader.words[code as usize] {
                out.entry(word.text.clone()).or_insert(calls);
            }
            if reader.facts(code).size < READABLE {
                next.extend(callees(reader, code));
            }
        }
        now = next;
    }
    out
}
