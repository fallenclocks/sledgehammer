//! Names of types from a program that was built with type information, and what its own list of
//! types says about them.
//!
//! The compiler keeps the full name of every class whose type the program can ask for. In a
//! modern engine most of these are made by templates, and the classes that matter stand inside
//! them: a `Player` may never be asked for, but `Handler<Player>` is. So the names are taken
//! apart ([`TypeName`]), and every type in them counts.
//!
//! Four more things are read from the code, all by how they behave:
//!
//! * the **list** that the engine keeps, with the short name that its files and scripts use,
//! * its **choices**, with the names and numbers of their values,
//! * **members** that have a small function to read or write them,
//! * **functions** that hold a lambda, whose name tells the function it was written in.
//!
//! Nothing here runs the program. Code that cannot be read, because the file holds it in
//! another form, gives nothing.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rtti;
use sledgehammer_scan::type_name::{Tag, TypeName};

use crate::type_list::{Source, Values};
use crate::values::{self, Program};

mod objects;
mod records;
mod registry;
#[cfg(test)]
mod tests;

/// Schema of a written list of names.
pub const TYPE_NAMES_SCHEMA: &str = "sledgehammer.type-names/1";

/// Entries of a class table that are looked at.
const SLOTS: u32 = 8;

/// A type with a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedType {
    /// Its name with everything around it.
    pub name: String,
    /// What it was declared as.
    pub tag: Tag,
    /// Addresses of its class tables.
    pub tables: Vec<u32>,
    /// The program holds a record of the type itself, and not only of others that mention it.
    pub record: bool,
}

/// A type on the engine's own list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredType {
    /// Its name on the list.
    pub name: String,
    /// Its name in the source code.
    pub type_name: Option<String>,
    /// The function that gives the type's own object.
    pub gives: u32,
    /// The call that puts it on the list.
    pub at: u32,
}

/// Names with their numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Choices {
    /// The name on the engine's list.
    pub name: Option<String>,
    /// Name and number. A number of four bytes is read with its sign.
    pub values: Vec<(String, i64)>,
    /// The function that hands them over.
    pub code: u32,
}

/// A member of a type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedMember {
    /// The type that holds it.
    pub class: String,
    /// Where it stands in the object.
    pub offset: u32,
    /// Its name, when the program tells it.
    pub name: Option<String>,
    /// The type of its value, when the program tells it.
    pub of: Option<String>,
    /// Small functions that read it.
    pub reads: Vec<u32>,
    /// Small functions that write it.
    pub writes: Vec<u32>,
}

/// A function whose name is known.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MethodPart {
    /// The function in the source code, such as `game::Player::load`.
    pub method: String,
    /// A piece of it that has its own place in the program.
    pub code: u32,
}

/// Everything that is found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeNames {
    /// Records of types.
    pub records: usize,
    /// Records whose name was removed.
    pub nameless: usize,
    /// Types that a template made, or that stand inside a function. They are not listed.
    pub made: usize,
    /// Types with a plain name.
    pub types: Vec<NamedType>,
    /// The engine's own list.
    pub registered: Vec<RegisteredType>,
    /// Choices with their values.
    pub choices: Vec<Choices>,
    /// Members, by class and place.
    pub members: Vec<TypedMember>,
    /// Pieces of functions, by address.
    pub methods: Vec<MethodPart>,
}

/// Reads the names. `lists` are the choices that [`type_list::read`](crate::type_list::read)
/// finds in the same program.
#[must_use]
pub fn read(image: &PeImage<'_>, lists: &[Values], tell: &dyn Fn(String)) -> TypeNames {
    let records = records::read(image);
    tell(format!("{} records of types", records.len()));
    let mut found = TypeNames {
        records: records.len(),
        nameless: records.iter().filter(|r| r.removed).count(),
        ..TypeNames::default()
    };
    let names: HashMap<u32, &TypeName> = records
        .iter()
        .filter_map(|r| Some((r.at, r.name.as_ref()?)))
        .collect();
    let mut tables: HashMap<u32, &TypeName> = HashMap::new();
    for class in rtti::enumerate_classes(image, SLOTS) {
        if let Some(name) = names.get(&class.type_descriptor.0) {
            tables.extend(class.vtables.iter().map(|t| (t.rva.0, *name)));
        }
    }
    (found.types, found.made) = types(&names, &tables);
    tell(format!("{} types with a plain name", found.types.len()));

    let mut program = Program::new(image);
    let calls: Vec<(&TypeName, u32)> = tables
        .iter()
        .filter(|(_, name)| objects::signature(name).is_some())
        .filter_map(|(table, name)| Some((*name, program.code_pointer(table + objects::CALL)?)))
        .collect();
    program.add(calls.iter().map(|c| c.1));
    let facts = values::collect(&program, true);
    tell(format!("{} functions", facts.len()));
    let code = registry::Code::new(image, &facts);
    let registered = code.registered();
    let (built, builders) = code.built(&registered, &tables);
    tell(format!(
        "{} types on the engine's own list, {} with their name in the source code",
        registered.len(),
        built.len()
    ));
    found.registered = registered
        .iter()
        .map(|(&gives, entry)| RegisteredType {
            name: entry.name.clone(),
            type_name: built.get(&gives).map(ToString::to_string),
            gives,
            at: entry.at,
        })
        .collect();
    found
        .registered
        .sort_by(|a, b| (&a.name, a.at).cmp(&(&b.name, b.at)));

    let by_start: HashMap<u32, &values::Facts> = facts.iter().map(|f| (f.start, f)).collect();
    let mut choices = code.choices(&registered);
    for list in lists {
        if let Source::Code(start) = list.source {
            choices.entry(start).or_insert_with(|| {
                let signed = |n: u32| i64::from(n as i32);
                let values = list.values.iter();
                values.map(|(name, n)| (name.clone(), signed(*n))).collect()
            });
        }
    }
    let own_names: HashMap<Source, &String> = lists
        .iter()
        .filter_map(|list| Some((list.source, list.name.as_ref()?)))
        .collect();
    found.choices = choices
        .into_iter()
        .map(|(start, values)| {
            let f = by_start.get(&start);
            let gives = f.and_then(|f| code.asks_for(f, &registered));
            let name = gives.map(|(gives, _)| &registered[&gives].name);
            Choices {
                name: name
                    .or(own_names.get(&Source::Code(start)).copied())
                    .cloned(),
                values,
                code: start,
            }
        })
        .collect();
    found
        .choices
        .sort_by(|a, b| (&a.name, a.code).cmp(&(&b.name, b.code)));

    // What the program calls through objects that hold a function.
    let mut members: BTreeMap<(String, u32), TypedMember> = BTreeMap::new();
    let mut methods: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
    for (name, start) in calls {
        let Some((object, result, parameters)) = objects::signature(name) else {
            continue;
        };
        let member = by_start
            .get(&start)
            .and_then(|f| objects::member(f, result, parameters));
        if let Some(m) = member {
            let class = m.class.to_string();
            let known = members
                .entry((class.clone(), m.offset))
                .or_insert_with(|| TypedMember {
                    class,
                    offset: m.offset,
                    name: None,
                    of: Some(m.of.to_string()),
                    reads: Vec::new(),
                    writes: Vec::new(),
                });
            if m.writes {
                known.writes.push(start);
            } else {
                known.reads.push(start);
            }
        } else if let Some(method) = objects::written_in(object) {
            methods.entry(start).or_default().insert(method.to_string());
        }
    }
    for p in code.properties() {
        let Some(class) = builders.get(&p.function) else {
            continue;
        };
        let class = class.to_string();
        let of = p.of.and_then(|of| {
            let source = built.get(&of).map(ToString::to_string);
            source.or_else(|| Some(registered.get(&of)?.name.clone()))
        });
        let known = members
            .entry((class.clone(), p.offset))
            .or_insert_with(|| TypedMember {
                class,
                offset: p.offset,
                name: None,
                of,
                reads: Vec::new(),
                writes: Vec::new(),
            });
        known.name.get_or_insert(p.name);
    }
    found.members = members
        .into_values()
        .map(|mut m| {
            for list in [&mut m.reads, &mut m.writes] {
                list.sort_unstable();
                list.dedup();
            }
            m
        })
        .collect();
    // The linker keeps one copy of equal functions, which then belongs to no single one.
    found.methods = methods
        .into_iter()
        .filter(|(_, names)| names.len() == 1)
        .flat_map(|(code, names)| names.into_iter().map(move |method| (code, method)))
        .map(|(code, method)| MethodPart { method, code })
        .collect();
    tell(format!(
        "{} members, {} pieces of functions",
        found.members.len(),
        found.methods.len()
    ));
    found
}

/// Every type with a plain name, and the number of the others that have a record.
fn types(
    names: &HashMap<u32, &TypeName>,
    tables: &HashMap<u32, &TypeName>,
) -> (Vec<NamedType>, usize) {
    let mut all: HashMap<&TypeName, NamedType> = HashMap::new();
    let mut made = BTreeSet::new();
    for name in names.values() {
        if !name.path.is_plain() {
            made.insert(name.to_string());
        }
        name.visit(&mut |inside| {
            if !inside.path.is_plain() {
                return;
            }
            let entry = all.entry(inside).or_insert_with(|| NamedType {
                name: inside.to_string(),
                tag: inside.tag,
                tables: Vec::new(),
                record: false,
            });
            entry.record |= std::ptr::eq(inside, *name);
        });
    }
    for (&table, name) in tables {
        if let Some(entry) = all.get_mut(name) {
            entry.tables.push(table);
        }
    }
    let mut all: Vec<NamedType> = all.into_values().collect();
    for entry in &mut all {
        entry.tables.sort_unstable();
    }
    all.sort_by(|a, b| (&a.name, a.tag).cmp(&(&b.name, b.tag)));
    (all, made.len())
}
