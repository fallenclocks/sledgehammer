//! Names for classes and members, from the program's own list of types.
//!
//! A list of types says "this type is so large and has this member there". It does not say
//! which code works on the type. The class pass knows the code, and no names. They meet in two
//! places:
//!
//! * The function that enters a type in the list hands over a way to make an object of it, and
//!   whoever makes one stores the class's table of virtual functions.
//! * A virtual function that gives the record of a type tells which type its objects have.
//!
//! A pair counts only when a type has one class and the class one type, and when the sizes and
//! the two places, where both are known, agree.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use sledgehammer_scan::pe::PeImage;

use super::spread::{Class, Typed};
use super::tables::Table;
use super::Classes;
use crate::type_list::{Grade, ProgramTypes, Source};
use crate::values::{Program, Target, Value};

/// Bytes from the start of a record to its pointer to the list of members.
const RECORD: u32 = 256;
/// Longest name of a type.
const LONGEST: usize = 256;

/// What came of naming the classes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Naming {
    /// Classes that got the name of a type.
    pub classes: usize,
    /// Members that got a name.
    pub members: usize,
    /// Pairs whose sizes are known on both sides and agree.
    pub same_size: usize,
    /// Pairs that were dropped because their sizes differ.
    pub other_size: usize,
    /// Pairs whose parents are a pair, too.
    pub same_parent: usize,
    /// Pairs whose parents went to classes where the class pass had not found that one derives
    /// from the other. It has learned that now.
    pub new_parent: usize,
    /// Pairs that a virtual function tells.
    pub told: usize,
    /// Pairs that making an object shows.
    pub made: usize,
    /// Pairs that both show.
    pub both: usize,
    /// Types that were dropped because the two show different classes.
    pub contradicted: usize,
}

/// Names from the program's list of types.
#[derive(Debug, Default)]
pub(super) struct Names {
    pub classes: BTreeMap<Table, String>,
    pub members: BTreeMap<(Table, i64), String>,
}

impl Names {
    /// The class and offset of `Type.member`. `chain` gives a class and those above it, since a
    /// type has the members of its parents, too.
    pub fn find(&self, text: &str, chain: impl Fn(Table) -> Vec<Table>) -> Vec<(Table, i64)> {
        let Some((class, member)) = text.rsplit_once('.') else {
            return Vec::new();
        };
        let named = self.classes.iter().filter(|c| c.1 == class);
        named
            .flat_map(|(&table, _)| {
                let places = chain(table).into_iter().map(|above| {
                    let members = self.members.range((above, i64::MIN)..=(above, i64::MAX));
                    let found = members.filter(|m| m.1 == member);
                    found.map(|m| (table, m.0 .1)).collect::<Vec<_>>()
                });
                places.into_iter().find(|p| !p.is_empty())
            })
            .flatten()
            .collect()
    }
}

impl Classes {
    /// Gives classes and members the names that the program's own list of types has for them.
    pub fn name_by(&mut self, image: &PeImage<'_>, list: &ProgramTypes) -> Naming {
        let mut naming = Naming::default();
        let made = self.pair(&Program::new(image), list);
        let told = self.told(list);
        (naming.made, naming.told) = (made.len(), told.len());
        let mut pairs = told.clone();
        for (n, table) in made {
            match told.get(&n) {
                None => {
                    pairs.insert(n, table);
                }
                Some(&other) if other == table => naming.both += 1,
                Some(_) => {
                    naming.contradicted += 1;
                    pairs.remove(&n);
                }
            }
        }
        let mut taken: BTreeMap<Table, Vec<usize>> = BTreeMap::new();
        for (&n, &table) in &pairs {
            taken.entry(table).or_default().push(n);
        }
        let mut sure: BTreeMap<usize, Table> = BTreeMap::new();
        for (table, types) in taken {
            let [n] = types[..] else { continue };
            let known = self.spread.sizes.get(&Class::Table(table));
            match (known, list.types[n].size) {
                (Some(&a), Some(b)) if a != i64::from(b) => {
                    naming.other_size += 1;
                    continue;
                }
                (Some(_), Some(_)) => naming.same_size += 1,
                _ => {}
            }
            sure.insert(n, table);
        }
        self.learn(list, &sure, &mut naming);
        for (&n, &table) in &sure {
            let t = &list.types[n];
            let Some(name) = &t.name else { continue };
            naming.classes += 1;
            self.list.classes.insert(table, name.clone());
            for m in t.members.iter().filter(|m| m.grade == Grade::Sure) {
                let Some(offset) = m.offset else { continue };
                naming.members += 1;
                let place = (table, i64::from(offset));
                self.list.members.insert(place, m.name.clone());
            }
        }
        naming
    }

    /// Takes over what the list says about parents and sizes. The class pass often finds only a
    /// class far above, and then does not see that a function of the parent works on a member
    /// that a function of the child uses, too.
    fn learn(&mut self, list: &ProgramTypes, sure: &BTreeMap<usize, Table>, naming: &mut Naming) {
        let mut by_name: HashMap<&str, Option<usize>> = HashMap::new();
        for (n, t) in list.types.iter().enumerate() {
            let Some(name) = t.name.as_deref() else {
                continue;
            };
            let known = by_name.entry(name).or_insert(Some(n));
            if *known != Some(n) {
                *known = None;
            }
        }
        let parent = |n: usize| {
            let name = list.types[n].parent.as_deref()?;
            by_name.get(name).copied().flatten()
        };
        let mut above = Vec::new();
        for (&n, &table) in sure {
            // The closest type above that has a class here.
            let mut seen = HashSet::from([n]);
            let mut at = parent(n);
            while let Some(p) = at.filter(|&p| seen.insert(p)) {
                if let Some(&found) = sure.get(&p) {
                    above.push((table, found));
                    break;
                }
                at = parent(p);
            }
        }
        let size = |(n, table): (&usize, &Table)| Some((*table, list.types[*n].size?.into()));
        let sizes: Vec<(Table, i64)> = sure.iter().filter_map(size).collect();
        naming.new_parent = self.spread.take_over(&above, &sizes);
        naming.same_parent = above.len() - naming.new_parent;
        self.settle();
    }

    /// The class that objects of each type get, by the position of the type.
    fn pair(&self, program: &Program<'_>, list: &ProgramTypes) -> BTreeMap<usize, Table> {
        let code = &self.spread.code;
        let entered = self.entered_by(program, list);
        // What each of these functions hands over: functions, and those in tables it stores.
        let mut makers: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
        let mut keepers: BTreeMap<usize, BTreeSet<Table>> = BTreeMap::new();
        for (n, functions) in &entered {
            let mut handed: BTreeSet<u32> = BTreeSet::new();
            for f in functions.iter().filter_map(|&f| code.get(f)) {
                let taken = f.taken.iter().filter_map(|t| u32::try_from(t.1).ok());
                handed.extend(taken.filter(|&t| code.get(t).is_some()));
                let keeps = keepers.entry(*n).or_default();
                let stored = self.spread.tables.stored.get(&f.start);
                keeps.extend(stored.into_iter().flatten().flat_map(|s| &s.1));
                for call in &f.calls {
                    if let Target::Direct(to) = call.target {
                        keeps.extend(self.spread.tables.builders.get(&to));
                    }
                }
                for table in keeps.iter() {
                    handed.extend(&self.spread.tables.entries[table]);
                }
            }
            for f in handed {
                makers.entry(code.resolve(f)).or_default().insert(*n);
            }
        }
        let mut votes: BTreeMap<usize, BTreeMap<Table, u32>> = BTreeMap::new();
        for (f, types) in &makers {
            let Some(&n) = types.first().filter(|_| types.len() == 1) else {
                continue;
            };
            for table in self.made_by(*f, &keepers[&n]) {
                *votes.entry(n).or_default().entry(table).or_default() += 1;
            }
        }
        votes
            .into_iter()
            .filter_map(|(n, tables)| {
                let most = *tables.values().max()?;
                let mut best = tables.iter().filter(|t| *t.1 == most);
                let table = *best.next()?.0;
                best.next().is_none().then_some((n, table))
            })
            .collect()
    }

    /// The class whose objects tell through a virtual function that they are of a type.
    fn told(&self, list: &ProgramTypes) -> BTreeMap<usize, Table> {
        let mut records: HashMap<i64, Option<usize>> = HashMap::new();
        for (n, t) in list.types.iter().enumerate() {
            let Some(record) = t.record else { continue };
            let entry = records.entry(record.into()).or_insert(Some(n));
            if *entry != Some(n) {
                *entry = None;
            }
        }
        // Variables that hold the address of a record.
        let mut holders: HashMap<i64, Option<usize>> = HashMap::new();
        for f in &self.spread.code.facts {
            for s in &f.stores {
                let to = f.constant(Some(s.to));
                let record = f.constant(Some(s.what)).and_then(|r| records.get(&r));
                if let (Some(to), Some(&n)) = (to, record) {
                    let entry = holders.entry(to).or_insert(n);
                    if *entry != n {
                        *entry = None;
                    }
                }
            }
        }
        let tables = &self.spread.tables;
        let mut votes: BTreeMap<usize, BTreeSet<Table>> = BTreeMap::new();
        for &function in tables.slots.keys() {
            let told = self.type_given(function, &records, &holders, 3);
            let (Some(n), false) = (told, tables.is_shared(function)) else {
                continue;
            };
            if let Some(table) = tables.introduces(function) {
                votes.entry(n).or_default().insert(table);
            }
        }
        let one = votes.into_iter().filter(|(_, tables)| tables.len() == 1);
        one.filter_map(|(n, tables)| Some((n, *tables.first()?)))
            .collect()
    }

    /// The type whose record a function gives back.
    fn type_given(
        &self,
        function: u32,
        records: &HashMap<i64, Option<usize>>,
        holders: &HashMap<i64, Option<usize>>,
        depth: u32,
    ) -> Option<usize> {
        let f = self.spread.code.get(function)?;
        let mut given = f.returns.iter().map(|place| {
            let (value, offset) = (*place)?;
            match f.values[value as usize] {
                Value::Constant(c) => *records.get(&(c + offset))?,
                Value::Load {
                    base,
                    offset: at,
                    width: 8,
                } if offset == 0 => {
                    let holder = f.constant(Some((base, at)))?;
                    *holders.get(&holder)?
                }
                Value::Result(call) if offset == 0 && depth > 0 => {
                    let Target::Direct(to) = f.calls.get(call as usize)?.target else {
                        return None;
                    };
                    self.type_given(to, records, holders, depth - 1)
                }
                _ => None,
            }
        });
        let first = given.next()??;
        given.all(|g| g == Some(first)).then_some(first)
    }

    /// The functions that enter each type in the list: they take up its record or its name, or
    /// the record points to them.
    fn entered_by(
        &self,
        program: &Program<'_>,
        list: &ProgramTypes,
    ) -> BTreeMap<usize, BTreeSet<u32>> {
        let facts = &self.spread.code.facts;
        let taken: BTreeSet<u32> = facts
            .iter()
            .flat_map(|f| &f.taken)
            .filter_map(|t| u32::try_from(t.1).ok())
            .collect();
        let mut records: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut names: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut entered: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
        for (n, t) in list.types.iter().enumerate() {
            if let Some(name) = t.name.as_deref() {
                names.entry(name).or_default().push(n);
                // The letter in front of a name is often left out.
                let mut letters = name.char_indices();
                if let (Some((_, 'A'..='Z')), Some((at, 'A'..='Z'))) =
                    (letters.next(), letters.next())
                {
                    names.entry(&name[at..]).or_default().push(n);
                }
            }
            if let Source::Code(f) = t.source {
                entered.entry(n).or_default().insert(f);
            }
            let Some(at) = t.record else { continue };
            let Some(&start) = taken.range(at.saturating_sub(RECORD)..=at).next_back() else {
                continue;
            };
            records.entry(start).or_default().push(n);
            let end = taken.range(at + 1..).next().copied().unwrap_or(u32::MAX);
            let end = end.min(at + RECORD);
            let first = program.code_pointers.partition_point(|p| p.0 < start);
            let inside = program.code_pointers[first..].iter();
            let inside = inside.take_while(|p| p.0 < end).map(|p| p.1);
            entered.entry(n).or_default().extend(inside);
        }
        let mut texts: HashMap<u32, Vec<usize>> = HashMap::new();
        for &at in taken
            .iter()
            .filter(|&&at| program.is_constant(i64::from(at)))
        {
            let found = [text(program, at), wide_text(program, at)];
            let found = found.iter().flatten().filter_map(|t| names.get(t.as_str()));
            let types: Vec<usize> = found.flatten().copied().collect();
            if !types.is_empty() {
                texts.insert(at, types);
            }
        }
        for f in facts {
            let mut seen = HashSet::new();
            for at in f.taken.iter().filter_map(|t| u32::try_from(t.1).ok()) {
                if !seen.insert(at) {
                    continue;
                }
                for list in [records.get(&at), texts.get(&at)].into_iter().flatten() {
                    for &n in list {
                        entered.entry(n).or_default().insert(f.start);
                    }
                }
            }
        }
        entered
    }

    /// The classes of objects that a function makes or takes apart, without the `keepers`: the
    /// objects that stand for the type itself.
    fn made_by(&self, function: u32, keepers: &BTreeSet<Table>) -> BTreeSet<Table> {
        let tables = &self.spread.tables;
        let Some(f) = self.spread.code.get(function) else {
            return BTreeSet::new();
        };
        let whole =
            |(to, at): (u32, i64)| at == 0 && !matches!(f.values[to as usize], Value::Stack(_));
        let mut made: BTreeMap<u32, (u32, Table)> = BTreeMap::new();
        let destroys = tables.destructors.contains(&function);
        for (to, stored) in tables.stored.get(&function).into_iter().flatten() {
            let last = if destroys {
                stored.first()
            } else {
                stored.last()
            };
            if let (true, Some(&table)) = (whole(*to), last) {
                made.insert(to.0, (u32::MAX, table));
            }
        }
        for call in &f.calls {
            let (Target::Direct(to), Some(object)) = (call.target, f.argument(call, 0)) else {
                continue;
            };
            if let (true, Some(&table)) = (whole(object), tables.builders.get(&to)) {
                made.entry(object.0).or_insert((call.at, table));
            }
        }
        let kept = |t: &Table| keepers.iter().any(|&k| tables.derives(k, *t));
        made.into_values()
            .map(|m| m.1)
            .filter(|t| !kept(t) && !tables.inside.contains_key(t))
            .collect()
    }

    /// Why nothing is known under a name.
    pub(super) fn unknown_name(&self, name: &str) -> String {
        let list = &self.list;
        if list.classes.is_empty() {
            return "the program has no list of its types that fits its classes, so members have \
                    no names here. Ask with an address"
                .into();
        }
        let Some((class, _)) = name.rsplit_once('.') else {
            return format!("'{name}' is no member. Write it as Type.member");
        };
        let Some(table) = list.classes.iter().find(|c| c.1 == class).map(|c| *c.0) else {
            return format!("no class was found for a type called '{class}'");
        };
        let members = list.members.range((table, i64::MIN)..=(table, i64::MAX));
        let members: Vec<&str> = members.map(|m| m.1.as_str()).collect();
        format!(
            "'{class}' has no member of that name with a sure place. It has {}",
            if members.is_empty() {
                "none".into()
            } else {
                members.join(", ")
            }
        )
    }

    /// Where the members with a name stand in a class.
    pub(super) fn named_places(&self, class: Class) -> impl Iterator<Item = Typed> + '_ {
        let table = match class {
            Class::Table(t) => Some(t),
            _ => None,
        };
        let members = table.map(|t| self.list.members.range((t, i64::MIN)..=(t, i64::MAX)));
        members.into_iter().flatten().map(move |m| (class, m.0 .1))
    }

    /// The name of the member at a place, from the program's list of types.
    pub(super) fn member_name(&self, (class, offset): Typed) -> Option<String> {
        let above = self.spread.chain(class).into_iter();
        let mut above = above.filter_map(|c| match c {
            Class::Table(t) => Some(t),
            _ => None,
        });
        above.find_map(|t| self.list.members.get(&(t, offset)).cloned())
    }
}

fn text(program: &Program<'_>, at: u32) -> Option<String> {
    let bytes = program.bytes(at, at.saturating_add(LONGEST as u32));
    let end = bytes.iter().position(|&b| b == 0).filter(|&n| n > 1)?;
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    Some(text.to_owned())
}

fn wide_text(program: &Program<'_>, at: u32) -> Option<String> {
    let bytes = program.bytes(at, at.saturating_add(2 * LONGEST as u32));
    let letters = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u16::from_le_bytes(*b));
    let text: Vec<u16> = letters.take_while(|&l| l != 0).collect();
    (text.len() > 1 && text.len() < LONGEST)
        .then(|| String::from_utf16(&text).ok())
        .flatten()
}
