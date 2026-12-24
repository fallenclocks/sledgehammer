//! The classes of a program as a list.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::cleanup::Object;
use super::spread::{Class, Shape, Typed};
use super::tables::{most_common, Counter};
use super::users::offset;
use super::{Classes, Grade, Holds};
use crate::values::{Facts, Kind, Node, Use, Value};

/// Schema of [`ClassesReport`].
pub const CLASSES_SCHEMA: &str = "sledgehammer.classes/1";

/// Every class that was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClassesReport {
    /// [`CLASSES_SCHEMA`].
    pub schema: &'static str,
    /// Functions that were read.
    pub functions: usize,
    /// What to know about the program before using the list.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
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
    /// A class above it. It can have others in between, whose tables the compiler left out of
    /// the constructors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derives_from: Option<String>,
    /// Constructors and destructors.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub builders: Vec<String>,
    /// Its virtual functions, in order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub virtual_functions: Vec<String>,
    /// Its members, without those of its parents.
    pub members: Vec<MemberReport>,
    /// Arguments that point to its objects.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<ArgumentReport>,
}

/// An argument of a function that points to objects of a class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArgumentReport {
    /// Where the function starts.
    pub function: String,
    /// 1 is the first.
    pub argument: u8,
    /// Where in the object it points, when that is not the start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<String>,
    /// How sure the class is.
    pub grade: Grade,
    /// The class may also be a parent of this one, one derived from it, or an object that has
    /// this one as its first member.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub or_relative: bool,
}

/// What a member points to or contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Linked {
    /// The class.
    pub class: String,
    /// How sure it is.
    pub grade: Grade,
}

/// One member of a class.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberReport {
    /// The offset as a number.
    #[serde(skip)]
    pub at: i64,
    /// Offset in the object.
    pub offset: String,
    /// Its name in the program's own list of types.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Width in bytes of the usual access, when something reads or writes it. The member itself
    /// can be wider, and one access can cover several members.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<u8>,
    /// What it holds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holds: Option<Holds>,
    /// How sure it is that the class, or one derived from it, has something here.
    pub grade: Grade,
    /// The class of what it points to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub points_to: Option<Linked>,
    /// The class of the object that stands here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contains: Option<Linked>,
    /// The function that destroys the object that stands here, by the exception tables. This
    /// is a statement of the compiler.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destroyed_by: Option<String>,
    /// Functions that read it, without the leads among them.
    pub readers: usize,
    /// Functions that write it, counted the same way.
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
            name: None,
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

/// A class that the program itself tells apart from others.
fn is_known(class: Class) -> bool {
    !matches!(class, Class::Group(_))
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
        let mut arguments = self.arguments();
        classes.extend(arguments.keys());
        ClassesReport {
            schema: CLASSES_SCHEMA,
            functions: self.spread.code.facts.len(),
            notes: self.notes.clone(),
            classes: classes
                .into_iter()
                .map(|c| self.class(c, &mut arguments))
                .collect(),
        }
    }

    /// The class of every argument, by class.
    fn arguments(&self) -> BTreeMap<Class, Vec<ArgumentReport>> {
        let mut all: BTreeMap<Class, Vec<ArgumentReport>> = BTreeMap::new();
        for (n, f) in self.spread.code.facts.iter().enumerate() {
            for (value, node) in f.values.iter().zip(0..) {
                let Value::Argument(argument) = *value else {
                    continue;
                };
                let Some((class, at)) = self.types[self.kin.id(n, node) as usize] else {
                    continue;
                };
                let (grade, or_relative) = self.class_grade(n, node, class);
                all.entry(class).or_default().push(ArgumentReport {
                    function: hex(f.start),
                    argument: argument + 1,
                    offset: (at != 0).then(|| offset(at)),
                    grade,
                    or_relative,
                });
            }
        }
        all
    }

    fn class(
        &self,
        class: Class,
        arguments: &mut BTreeMap<Class, Vec<ArgumentReport>>,
    ) -> ClassReport {
        let tables = &self.spread.tables;
        let (mut builders, mut virtual_functions, mut derives_from) =
            (Vec::new(), Vec::new(), None);
        match class {
            Class::Table(t) => {
                let own = tables.builders.iter().filter(|b| *b.1 == t);
                builders.extend(own.map(|b| hex(*b.0)));
                let entries = tables.entries.get(&t).into_iter().flatten();
                virtual_functions.extend(entries.map(|&f| hex(f)));
                derives_from = tables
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
            size: self.size(class),
            derives_from,
            builders,
            virtual_functions,
            members: self.members_of(class, true),
            arguments: arguments.remove(&class).unwrap_or_default(),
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
            .chain(self.named_places(class))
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
            let grade = self.user_grade(n as usize, access.value, place);
            let user = member.users.entry(f.start).or_default();
            user.0 |= access.direction != Use::Write;
            user.1 |= access.direction != Use::Read;
            user.2 = Some(user.2.map_or(grade, |g| g.min(grade)));
        }
        // A decimal number is often copied like a whole one, but never the other way round.
        let way = most_common(&member.ways).map(|(way, _)| match way {
            (width, Kind::Whole) if member.ways.contains_key(&(width, Kind::Decimal)) => {
                (width, Kind::Decimal)
            }
            _ => way,
        });
        let destroyed_by = self.destroyed.get(&place);
        let best = member.users.values().filter_map(|u| u.2).min();
        let statement = destroyed_by.map(|_| Grade::Sure);
        let counted = || member.users.values().filter(|u| u.2 < Some(Grade::Lead));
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
                grade: grade.unwrap_or(Grade::Likely),
            });
        MemberReport {
            name: self.member_name(place),
            width: way.map(|w| w.0),
            holds: way.map(|w| w.1.into()),
            grade: best
                .into_iter()
                .chain(statement)
                .min()
                .unwrap_or(Grade::Lead),
            points_to: self.points_to(place),
            contains: self.contains(place),
            destroyed_by: destroyed_by.map(|&d| hex(d)),
            readers: counted().filter(|u| u.0).count(),
            writers: counted().filter(|u| u.1).count(),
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

    /// The size of a class. For a class that is only known by its destructor the memory may
    /// belong to a larger object that starts with it, so its size is not shown.
    pub(super) fn size(&self, class: Class) -> Option<i64> {
        let known = matches!(class, Class::Table(_));
        self.spread.sizes.get(&class).copied().filter(|_| known)
    }

    /// How sure it is that a function uses this member of this class.
    pub(super) fn user_grade(&self, n: usize, value: Node, (class, at): Typed) -> Grade {
        let certain = self.anchored(self.kin.id(n, value), class);
        if certain && self.reach.get(&class).is_some_and(|&end| at < end) {
            Grade::Sure
        } else if certain || !matches!(class, Class::Table(_)) {
            Grade::Likely
        } else {
            // A guess that one function hands a class of its own to another: right in 7 of 10.
            Grade::Lead
        }
    }

    /// How sure it is that a value points to objects of a class, and whether it may be a
    /// relative of the class instead.
    pub(super) fn class_grade(&self, n: usize, value: Node, class: Class) -> (Grade, bool) {
        let certain = self.anchored(self.kin.id(n, value), class);
        match class {
            Class::Table(t) if certain => {
                let f = &self.spread.code.facts[n];
                let first = f.values[value as usize] == Value::Argument(0);
                (Grade::Sure, !(first && self.is_exact(f.start, t)))
            }
            Class::Destructor(_) if certain => (Grade::Sure, false),
            Class::Destructor(_) => (Grade::Likely, false),
            Class::Table(_) => (Grade::Likely, true),
            Class::Group(_) => (Grade::Lead, false),
        }
    }

    /// A function that cannot come from a parent: a constructor, or a virtual function that
    /// stands where the parent has another one.
    fn is_exact(&self, function: u32, table: u32) -> bool {
        let tables = &self.spread.tables;
        if tables.builders.get(&function) == Some(&table) {
            return !tables.destructors.contains(&function);
        }
        let slots = tables.slots.get(&function).into_iter().flatten();
        let mut own = slots.filter(|s| s.0 == table).peekable();
        let parent = tables.parent.get(&table);
        let parent = parent.and_then(|p| tables.entries.get(p));
        own.peek().is_some() && parent.is_some_and(|p| own.all(|s| (s.1 as usize) < p.len()))
    }

    /// The class behind a pointer member. Only for classes with a table or a destructor:
    /// among numbered groups it is wrong too often.
    fn points_to(&self, place: Typed) -> Option<Linked> {
        let class = self
            .spread
            .fields
            .get(&place)
            .filter(|_| is_known(place.0))?;
        Some(Linked {
            class: self.typed(*class),
            grade: Grade::Lead,
        })
    }

    /// The object that stands at a place, when its class has a table or a destructor.
    fn contains(&self, place: Typed) -> Option<Linked> {
        let &inner = self.spread.embedded.get(&place).filter(|c| is_known(**c))?;
        let inside = self.reach.get(&place.0).is_some_and(|&end| place.1 < end);
        let grade = match (place.0, inner) {
            (Class::Table(_), Class::Destructor(_)) if inside => Grade::Sure,
            (Class::Table(_), _) if inside => Grade::Likely,
            // The object is probably larger, and this class only its first member.
            (Class::Table(_), _) => return None,
            (Class::Destructor(_), _) => Grade::Likely,
            (Class::Group(_), Class::Destructor(_)) => Grade::Lead,
            (Class::Group(_), _) => return None,
        };
        Some(Linked {
            class: self.full_name(inner),
            grade,
        })
    }

    /// Finds how far the objects of each class go: to the end of their size, or as far as two
    /// functions of the class use them. One function alone may work on a larger object that
    /// starts with one of this class.
    pub(super) fn find_reach(&mut self) {
        let mut ends: BTreeMap<Class, BTreeMap<u32, i64>> = BTreeMap::new();
        for (&(class, at), uses) in &self.uses {
            for &(n, k) in uses {
                let access = &self.spread.code.facts[n as usize].accesses[k as usize];
                if self.anchored(self.kin.id(n as usize, access.value), class) {
                    let end = ends.entry(class).or_default().entry(n).or_default();
                    *end = (*end).max(at + i64::from(access.width));
                }
            }
        }
        for (class, functions) in ends {
            let mut all: Vec<i64> = functions.into_values().collect();
            all.sort_unstable();
            if let Some(&second) = all.iter().rev().nth(1) {
                self.reach.insert(class, second);
            }
        }
        for (&class, &size) in &self.spread.sizes {
            if matches!(class, Class::Table(_)) {
                self.reach.insert(class, size);
            }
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
