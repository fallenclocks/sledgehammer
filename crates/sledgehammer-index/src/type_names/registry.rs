//! Types that a program makes known to itself at start-up.
//!
//! An engine that keeps a list of its types fills it with one small function for each type:
//! `add(list(), "Name", &hash, type_of<X>(), false)`. The same function takes all of them, the
//! text differs each time, and so does the function that gives the type. That last one stands
//! for the type everywhere else, too: whatever else calls it works on the same type. So the
//! function that builds the type, whose class tables hold the full name from the source code,
//! ties that name to the one on the list.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::type_name::{Arg, Part, Path, Type, TypeName};

use super::objects;
use crate::initializers::{find_initializer_tables, read_text};
use crate::values::{Call, Facts, Place, Target, Value, FOLLOWED};

/// Calls of one function before it counts as the one that takes types.
const FEWEST: usize = 16;
/// Fewest different numbers that members or choices need before they count as such.
const NUMBERS: usize = 4;
/// Of 10 names or types handed over, how many must differ from all the others.
const DIFFER: usize = 9;

/// The functions of a program, with what stands for a jump to another one.
pub(super) struct Code<'a> {
    pub image: &'a PeImage<'a>,
    pub facts: &'a [Facts],
    alias: HashMap<u32, u32>,
    /// Functions that run before the program's own start.
    first: HashSet<u32>,
}

/// A type on the list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub name: String,
    /// The call that hands it over.
    pub at: u32,
}

/// The type that each function builds.
pub(super) type Builders<'a> = BTreeMap<u32, &'a TypeName>;

/// A member that is made known with its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Property {
    /// The function that makes it known.
    pub function: u32,
    pub name: String,
    pub offset: u32,
    /// The function that gives the member's type.
    pub of: Option<u32>,
    pub at: u32,
}

/// The number that an instruction meant when it wrote only four bytes.
fn signed(number: i64) -> i64 {
    u32::try_from(number).map_or(number, |n| i64::from(n as i32))
}

/// Most of `all` are there only once.
fn differ<T: Eq + std::hash::Hash>(all: impl Iterator<Item = T>) -> bool {
    let (mut seen, mut count) = (HashSet::new(), 0);
    for one in all {
        seen.insert(one);
        count += 1;
    }
    seen.len() * 10 >= count * DIFFER
}

impl<'a> Code<'a> {
    pub fn new(image: &'a PeImage<'a>, facts: &'a [Facts]) -> Self {
        let jumps = facts.iter().filter(|f| f.size == 1 && f.calls.len() == 1);
        let alias = jumps
            .filter_map(|f| match f.calls[0].target {
                Target::Direct(to) if to != f.start => Some((f.start, to)),
                _ => None,
            })
            .collect();
        Code {
            image,
            facts,
            alias,
            first: find_initializer_tables(image)
                .into_iter()
                .flat_map(|t| t.initializers)
                .collect(),
        }
    }

    fn target(&self, call: &Call) -> Option<u32> {
        let Target::Direct(to) = call.target else {
            return None;
        };
        Some(self.alias.get(&to).copied().unwrap_or(to))
    }

    /// The function whose result a place is.
    fn result(&self, f: &Facts, place: Option<Place>) -> Option<u32> {
        match f.values[place.filter(|p| p.1 == 0)?.0 as usize] {
            Value::Result(call) => self.target(&f.calls[call as usize]),
            _ => None,
        }
    }

    fn text(&self, f: &Facts, place: Option<Place>) -> Option<String> {
        let at = u32::try_from(f.constant(place)?).ok()?;
        let text = read_text(self.image, at)?;
        let start = text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        start.then_some(text)
    }

    /// The types on the list, by the function that gives each.
    pub fn registered(&self) -> BTreeMap<u32, Entry> {
        type Way = (u32, usize, usize);
        let mut ways: BTreeMap<Way, Vec<(u32, Entry)>> = BTreeMap::new();
        for f in self.facts.iter().filter(|f| self.first.contains(&f.start)) {
            for call in &f.calls {
                let Some(to) = self.target(call) else {
                    continue;
                };
                let argument = |n| f.argument(call, n);
                // A second text would leave open which of them is the name.
                let mut texts = (0..FOLLOWED).filter_map(|n| Some((n, self.text(f, argument(n))?)));
                let (Some((n, name)), None) = (texts.next(), texts.next()) else {
                    continue;
                };
                for k in 0..FOLLOWED {
                    if let Some(gives) = self.result(f, argument(k)) {
                        let name = name.clone();
                        let entry = (gives, Entry { name, at: call.at });
                        ways.entry((to, n, k)).or_default().push(entry);
                    }
                }
            }
        }
        let mut found: BTreeMap<u32, Entry> = BTreeMap::new();
        let mut twice = BTreeSet::new();
        for entries in ways.into_values() {
            let names = entries.iter().map(|e| &e.1.name);
            if entries.len() < FEWEST || !differ(names) || !differ(entries.iter().map(|e| e.0)) {
                continue;
            }
            for (gives, entry) in entries {
                match found.get(&gives) {
                    Some(other) if other.name != entry.name => _ = twice.insert(gives),
                    _ => _ = found.entry(gives).or_insert(entry),
                }
            }
        }
        found.retain(|gives, _| !twice.contains(gives));
        found
    }

    /// The first type on the list that a function asks for, and whether it is the only one.
    pub fn asks_for(&self, f: &Facts, registered: &BTreeMap<u32, Entry>) -> Option<(u32, bool)> {
        let mut all = f
            .calls
            .iter()
            .filter_map(|c| self.target(c))
            .filter(|t| registered.contains_key(t));
        let first = all.next()?;
        Some((first, all.all(|t| t == first)))
    }

    /// The name in the source code of each type on the list, by the function that gives it, and
    /// the functions that build them. `tables` has the name of the class of each class table.
    pub fn built(
        &self,
        registered: &BTreeMap<u32, Entry>,
        tables: &HashMap<u32, &'a TypeName>,
    ) -> (BTreeMap<u32, &'a TypeName>, Builders<'a>) {
        // By the template that has the type as its argument: `(builder, gives, type)`.
        type Built<'a> = (u32, Option<u32>, &'a TypeName);
        let mut templates: HashMap<String, Vec<Built<'_>>> = HashMap::new();
        for f in self.facts {
            let mut seen = Vec::new();
            for (_, at) in &f.taken {
                let table = u32::try_from(*at).ok().and_then(|at| tables.get(&at));
                if let Some(found) = table.and_then(|name| subject(name)) {
                    if !seen.contains(&found) {
                        seen.push(found);
                    }
                }
            }
            if seen.is_empty() {
                continue;
            }
            // Without it the type is not on the list, but still known.
            let gives = self.asks_for(f, registered);
            for (template, name) in seen {
                let all = templates.entry(template).or_default();
                all.push((f.start, gives.map(|g| g.0), name));
            }
        }
        let mut templates: Vec<_> = templates.into_iter().collect();
        templates.sort_by_key(|(name, all)| (std::cmp::Reverse(all.len()), name.clone()));
        let mut found: BTreeMap<u32, &TypeName> = BTreeMap::new();
        let mut builders = Builders::new();
        for (_, all) in templates {
            let listed: Vec<(u32, &TypeName)> =
                all.iter().filter_map(|e| Some((e.1?, e.2))).collect();
            let known = listed.iter().filter_map(|e| Some((found.get(&e.0)?, e.1)));
            let (known, same) = known.fold((0, 0), |(known, same), (a, b)| {
                (known + 1, same + usize::from(*a == b))
            });
            if listed.len() < FEWEST
                || same * 10 < known * DIFFER
                || !differ(listed.iter().map(|e| e.0))
                || !differ(listed.iter().map(|e| e.1))
            {
                continue;
            }
            for (builder, gives, name) in all {
                let is = gives.map_or(name, |gives| *found.entry(gives).or_insert(name));
                if is == name {
                    builders.entry(builder).or_insert(name);
                }
            }
        }
        (found, builders)
    }

    /// Members that are made known one by one: an object is made, gets the name through one
    /// call and the place in one of its own members.
    pub fn properties(&self) -> Vec<Property> {
        struct Made {
            property: Property,
            numbers: BTreeMap<i64, u32>,
        }
        let mut ways: BTreeMap<(u32, usize), Vec<Made>> = BTreeMap::new();
        for f in self.facts {
            for call in &f.calls {
                let Some(to) = self.target(call) else {
                    continue;
                };
                let Some(name) = (0..FOLLOWED).find_map(|n| self.name(f, call, n)) else {
                    continue;
                };
                for n in 0..FOLLOWED {
                    let Some((object, 0)) = f.argument(call, n) else {
                        continue;
                    };
                    if !matches!(f.values[object as usize], Value::Result(_)) {
                        continue;
                    }
                    let here = f.numbers.iter().filter(|n| n.0 .0 == object);
                    let numbers: BTreeMap<_, _> = here.map(|n| (n.0 .1, n.1)).collect();
                    if numbers.is_empty() {
                        continue;
                    }
                    let of = (0..FOLLOWED).filter(|k| *k != n);
                    let of = of
                        .filter_map(|k| self.result(f, f.argument(call, k)))
                        .next();
                    let property = Property {
                        function: f.start,
                        name: name.clone(),
                        offset: 0,
                        of,
                        at: call.at,
                    };
                    let made = Made { property, numbers };
                    ways.entry((to, n)).or_default().push(made);
                }
            }
        }
        let mut found = Vec::new();
        for all in ways.into_values().filter(|all| all.len() >= FEWEST) {
            let mut places: BTreeMap<i64, (usize, HashSet<u32>)> = BTreeMap::new();
            for made in &all {
                for (&at, &number) in &made.numbers {
                    let place = places.entry(at).or_default();
                    place.0 += 1;
                    place.1.insert(number);
                }
            }
            // The place is what differs most. An object can hold it twice; then both agree.
            places.retain(|_, (count, _)| *count * 2 >= all.len());
            let most = places.values().map(|p| p.1.len()).max().unwrap_or(0);
            if most < NUMBERS {
                continue;
            }
            places.retain(|_, (_, numbers)| numbers.len() == most);
            found.extend(all.into_iter().filter_map(|made| {
                let mut offsets = places.keys().map(|at| made.numbers.get(at).copied());
                let offset = offsets.next()??;
                offsets.all(|o| o == Some(offset)).then_some(Property {
                    offset,
                    ..made.property
                })
            }));
        }
        found.sort_by_key(|p| p.at);
        found.dedup_by_key(|p| p.at);
        found
    }

    /// Choices with their values, by the function that hands them over. The same call takes a
    /// text and a number again and again, in functions that ask for a type on the list.
    pub fn choices(&self, registered: &BTreeMap<u32, Entry>) -> BTreeMap<u32, Vec<(String, i64)>> {
        type Lists = BTreeMap<u32, Vec<(String, i64)>>;
        let mut ways: BTreeMap<(u32, usize, usize), Lists> = BTreeMap::new();
        for f in self.facts.iter().filter(|f| self.first.contains(&f.start)) {
            if self.asks_for(f, registered).is_none() {
                continue;
            }
            for call in &f.calls {
                let Some(to) = self.target(call) else {
                    continue;
                };
                let mut texts =
                    (0..FOLLOWED).filter_map(|n| Some((n, self.text(f, f.argument(call, n))?)));
                let (Some((n, name)), None) = (texts.next(), texts.next()) else {
                    continue;
                };
                for k in (0..FOLLOWED).filter(|k| *k != n) {
                    if let Some(number) = f.constant(f.argument(call, k)) {
                        let lists = ways.entry((to, n, k)).or_default();
                        let list = lists.entry(f.start).or_default();
                        list.push((name.clone(), signed(number)));
                    }
                }
            }
        }
        // Every list counts through its own numbers; two names for one number are rare.
        let numbers = |list: &[(String, i64)]| {
            let all: HashSet<i64> = list.iter().map(|v| v.1).collect();
            all.len()
        };
        ways.retain(|_, lists| {
            let calls: usize = lists.values().map(Vec::len).sum();
            let different: usize = lists.values().map(|l| numbers(l)).sum();
            calls >= FEWEST && calls >= 2 * lists.len() && different * 10 >= calls * 8
        });
        let mut ways: Vec<Lists> = ways.into_values().collect();
        ways.sort_by_key(|lists| std::cmp::Reverse(lists.values().map(Vec::len).sum::<usize>()));
        let mut found = Lists::new();
        for (code, list) in ways.into_iter().flatten() {
            found.entry(code).or_insert(list);
        }
        found
    }

    /// The text that a call gets as argument `n`, itself or in a pair with its length.
    fn name(&self, f: &Facts, call: &Call, n: usize) -> Option<String> {
        let place = f.argument(call, n)?;
        if let Some(text) = self.text(f, Some(place)) {
            return Some(text);
        }
        let spot = |(node, offset): Place| match f.values[node as usize] {
            Value::Stack(s) => Some(s + offset),
            _ => None,
        };
        let at = spot(place)?;
        let mut before = f.stores.iter().filter(|s| s.at < call.at);
        let last = before.rfind(|s| spot(s.to) == Some(at))?;
        self.text(f, Some(last.what))
    }
}

/// The template that a class table belongs to, and the one type that it was made for. For the
/// class of a function object, what counts is the class that the function was written in.
fn subject(table: &TypeName) -> Option<(String, &TypeName)> {
    let mut path = &table.path;
    if let Some((Type::Named(object), ..)) = objects::signature(table) {
        path = &object.path;
        if let Some(method) = objects::method(path) {
            path = method;
            let (_, class) = path.0.split_last()?;
            return made_for(class);
        }
    }
    made_for(&path.0)
}

fn made_for(class: &[Part]) -> Option<(String, &TypeName)> {
    let (Part::Template(name, args), around) = class.split_last()? else {
        return None;
    };
    let [Arg::Type(Type::Named(of))] = args.as_slice() else {
        return None;
    };
    let around = Path(around.to_vec());
    Some((format!("{around}::{name}"), of))
}
