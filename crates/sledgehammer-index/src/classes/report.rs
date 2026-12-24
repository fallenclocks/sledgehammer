//! The classes of a program as a list.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::cleanup::Object;
use super::facts::{Facts, Kind, Node, Use, Value};
use super::spread::{Class, Ground, Shape, Typed};
use super::tables::{most_common, Counter};
use super::users::offset;
use super::{Classes, Grade, Holds};

/// Schema of [`ClassesReport`].
pub const CLASSES_SCHEMA: &str = "sledgehammer.classes/1";

/// Every class that was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassesReport {
    /// [`CLASSES_SCHEMA`].
    pub schema: &'static str,
    /// Functions that were read.
    pub functions: usize,
    /// The classes, by their label.
    pub classes: Vec<ClassReport>,
}

/// One class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassReport {
    /// By its table of virtual functions, the function that destroys its objects, or a number.
    pub class: String,
    /// Its name, when the program has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How sure it is that this is one class.
    pub grade: Grade,
    /// Size of its objects in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<i64>,
    /// The class it is derived from.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Constructors and destructors.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub builders: Vec<String>,
    /// Its virtual functions, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub virtual_functions: Vec<String>,
    /// Its members, without those of its parents.
    pub members: Vec<MemberReport>,
}

/// One member of a class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberReport {
    /// The offset as a number.
    #[serde(skip)]
    pub at: i64,
    /// Offset in the object.
    pub offset: String,
    /// Width in bytes, when something reads or writes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u8>,
    /// What it holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holds: Option<Holds>,
    /// How sure it is that the class has this member.
    pub grade: Grade,
    /// The class of what it points to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub points_to: Option<String>,
    /// The class of the object that stands here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    /// The function that destroys the object that stands here, by the exception tables. This
    /// is a statement of the compiler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destroyed_by: Option<String>,
    /// Functions that read it.
    pub readers: usize,
    /// Functions that write it.
    pub writers: usize,
    /// The functions themselves.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<MemberUser>,
}

/// A function that uses a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberUser {
    /// Where it starts.
    pub function: String,
    /// `r`, `w` or `rw`.
    pub access: &'static str,
    /// How sure it is that the function works on this class.
    pub grade: Grade,
}

/// An address as people write it.
pub(super) fn hex(rva: u32) -> String {
    format!("0x{rva:X}")
}

impl MemberReport {
    fn empty(at: i64) -> Self {
        MemberReport {
            at,
            offset: offset(at),
            width: None,
            holds: None,
            grade: Grade::Likely,
            points_to: None,
            contains: None,
            destroyed_by: None,
            readers: 0,
            writers: 0,
            users: Vec::new(),
        }
    }

    /// What one function alone shows of an object.
    pub(super) fn of_function(f: &Facts, value: Node, shape: &Shape) -> Vec<Self> {
        let members = shape.iter().map(|(&at, ways)| {
            let uses = f.accesses.iter();
            let uses = uses.filter(|a| a.value == value && a.offset == at);
            let (mut reads, mut writes) = (false, false);
            for a in uses {
                reads |= a.direction != Use::Write;
                writes |= a.direction != Use::Read;
            }
            let way = ways.iter().next().copied();
            MemberReport {
                width: way.map(|w| w.0),
                holds: way.map(|w| w.1.into()),
                grade: Grade::Sure,
                readers: usize::from(reads),
                writers: usize::from(writes),
                ..Self::empty(at)
            }
        });
        members.collect()
    }
}

/// Everything known about one member.
#[derive(Default)]
struct Member {
    ways: Counter<(u8, Kind)>,
    /// `function -> (reads, writes, grade)`.
    users: BTreeMap<u32, (bool, bool, Option<Grade>)>,
}

impl Classes {
    /// Every class with its members.
    #[must_use]
    pub fn report(&self) -> ClassesReport {
        let mut classes: BTreeSet<Class> = BTreeSet::new();
        let tables = &self.spread.tables;
        classes.extend(
            tables
                .entries
                .keys()
                .map(|&t| Class::Table(tables.whole(t).0)),
        );
        classes.extend(self.uses.keys().map(|p| p.0));
        ClassesReport {
            schema: CLASSES_SCHEMA,
            functions: self.spread.code.facts.len(),
            classes: classes.into_iter().map(|c| self.class(c)).collect(),
        }
    }

    fn class(&self, class: Class) -> ClassReport {
        let tables = &self.spread.tables;
        let (mut builders, mut virtual_functions, mut parent) = (Vec::new(), Vec::new(), None);
        match class {
            Class::Table(t) => {
                let own = tables.builders.iter().filter(|b| *b.1 == t);
                builders.extend(own.map(|b| hex(*b.0)));
                let entries = tables.entries.get(&t).into_iter().flatten();
                virtual_functions.extend(entries.map(|&f| hex(f)));
                parent = tables
                    .parent
                    .get(&t)
                    .map(|&p| self.full_name(Class::Table(p)));
            }
            Class::Destructor(d) => builders.push(hex(d)),
            Class::Group(_) => {}
        }
        ClassReport {
            class: self.label(class),
            name: self.name(class),
            grade: match class {
                Class::Table(_) => Grade::Sure,
                Class::Destructor(_) => Grade::Likely,
                Class::Group(_) => Grade::Lead,
            },
            size: self.spread.sizes.get(&class).copied(),
            parent,
            builders,
            virtual_functions,
            members: self.members_of(class, true),
        }
    }

    /// The members of a class and its parents, by offset.
    pub(super) fn members(&self, class: Class) -> Vec<MemberReport> {
        let chain = self.spread.chain(class);
        let mut all: Vec<MemberReport> = chain
            .into_iter()
            .flat_map(|c| self.members_of(c, false))
            .collect();
        all.sort_by_key(|m| (m.at, m.grade));
        all.dedup_by_key(|m| m.at);
        all
    }

    fn members_of(&self, class: Class, with_users: bool) -> Vec<MemberReport> {
        let range = (class, i64::MIN)..=(class, i64::MAX);
        let places: BTreeSet<Typed> = (self.uses.range(range.clone()).map(|x| *x.0))
            .chain(self.spread.fields.range(range.clone()).map(|x| *x.0))
            .chain(self.spread.embedded.range(range.clone()).map(|x| *x.0))
            .chain(self.destroyed.range(range).map(|x| *x.0))
            .collect();
        let members = places
            .into_iter()
            .filter(|p| p.1 > 0 || !matches!(class, Class::Table(_)));
        members.map(|p| self.one_member(p, with_users)).collect()
    }

    fn one_member(&self, place: Typed, with_users: bool) -> MemberReport {
        let mut member = Member::default();
        for &(n, k) in self.uses.get(&place).into_iter().flatten() {
            let f = &self.spread.code.facts[n as usize];
            let access = &f.accesses[k as usize];
            *member.ways.entry((access.width, access.kind)).or_default() += 1;
            let grade = self.user_grade(n as usize, access.value, place.0);
            let user = member.users.entry(f.start).or_default();
            user.0 |= access.direction != Use::Write;
            user.1 |= access.direction != Use::Read;
            user.2 = Some(user.2.map_or(grade, |g| g.min(grade)));
        }
        let way = most_common(&member.ways).map(|x| x.0);
        let destroyed_by = self.destroyed.get(&place);
        let best = member.users.values().filter_map(|u| u.2).min();
        let statement = destroyed_by.map(|_| Grade::Sure);
        let users = member
            .users
            .iter()
            .map(|(&f, &(reads, writes, grade))| MemberUser {
                function: hex(f),
                access: match (reads, writes) {
                    (true, true) => "rw",
                    (false, true) => "w",
                    _ => "r",
                },
                grade: grade.unwrap_or(Grade::Lead),
            });
        MemberReport {
            width: way.map(|w| w.0),
            holds: way.map(|w| w.1.into()),
            grade: best
                .min(statement)
                .or(best)
                .or(statement)
                .unwrap_or(Grade::Lead),
            points_to: self.spread.fields.get(&place).map(|t| self.typed(*t)),
            contains: self.spread.embedded.get(&place).map(|&c| self.full_name(c)),
            destroyed_by: destroyed_by.map(|&d| hex(d)),
            readers: member.users.values().filter(|u| u.0).count(),
            writers: member.users.values().filter(|u| u.1).count(),
            users: if with_users {
                users.collect()
            } else {
                Vec::new()
            },
            ..MemberReport::empty(place.1)
        }
    }

    fn typed(&self, (class, at): Typed) -> String {
        match at {
            0 => self.full_name(class),
            _ => format!("{} at {}", self.full_name(class), offset(at)),
        }
    }

    /// How sure it is that a value points to an object of a class.
    fn user_grade(&self, n: usize, value: Node, class: Class) -> Grade {
        if self.anchored(self.kin.id(n, value), class) {
            return Grade::Sure;
        }
        let f = &self.spread.code.facts[n];
        let argument = match f.values[value as usize] {
            Value::Argument(a) => self.spread.arguments.get(&self.spread.key(f.start, a)),
            _ => None,
        };
        match argument.map(|a| a.ground) {
            Some(Ground::Own | Ground::Both | Ground::Used) => Grade::Likely,
            _ => Grade::Lead,
        }
    }

    /// What the exception tables say about members: where an object stands in a class, and
    /// the function that destroys it.
    pub(super) fn find_destroyed(&mut self) {
        let mut votes: BTreeMap<Typed, BTreeSet<u32>> = BTreeMap::new();
        for (&function, list) in &self.spread.cleanups {
            let Some(n) = self.spread.code.position(function) else {
                continue;
            };
            let values = &self.spread.code.facts[n].values;
            let first = values.iter().position(|v| *v == Value::Argument(0));
            let Some(class) = first.and_then(|v| self.anchors[self.kin.id(n, v as u32) as usize])
            else {
                continue;
            };
            for &(object, destructor) in list {
                if let Object::Member(at) = object {
                    let place = self.spread.owner((class, at));
                    votes.entry(place).or_default().insert(destructor);
                }
            }
        }
        let clear = votes.into_iter().filter(|v| v.1.len() == 1);
        self.destroyed = clear
            .filter_map(|(p, d)| Some((p, d.into_iter().next()?)))
            .collect();
    }
}
