//! Who else reads or writes a member.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::groups::compare;
use super::kin::{shape, By, Reached};
use super::report::{hex, MemberReport};
use super::spread::{Class, Shape, Typed};
use super::{Classes, Grade, Holds};
use crate::values::{Access, Node, Use};

/// Schema of [`MemberUsers`].
pub const MEMBER_USERS_SCHEMA: &str = "sledgehammer.member-users/1";

/// Bytes at the start of an object that say little about its class: a function that reads
/// only these may work on the first member, or on a parent.
const START: i64 = 0x20;
/// From here on two classes rarely have the same member by chance.
const FAR: i64 = 0x40;
/// Members shown on each side.
const AROUND: usize = 6;
/// Places named when a question fits several.
const NAMED: usize = 12;

/// Which member a question is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// The one that the instruction at this address reads or writes. The address after it
    /// works too, since that is what a watchpoint reports.
    At(u32),
    /// The one that a function reads or writes at an offset from a pointer.
    Member {
        /// Where the function starts.
        function: u32,
        /// The offset, as the instruction has it.
        offset: i64,
    },
    /// `Type.member`, as the program's own list of types calls it. Only after
    /// [`Classes::name_by`].
    Named(String),
}

/// One function that uses the member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    /// Where the function starts.
    pub function: String,
    /// The first instruction of it that uses the member.
    pub at: String,
    /// The offset from the pointer that this function has.
    pub offset: String,
    /// It reads the member.
    pub reads: bool,
    /// It writes the member.
    pub writes: bool,
    /// How sure it is that this is the same member.
    pub grade: Grade,
    /// Where that comes from.
    pub why: &'static str,
}

/// The class of a member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Owner {
    /// The class, by its table, its destructor or a number.
    pub class: String,
    /// Its name, when the program has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How sure the class is.
    pub grade: Grade,
    /// The class may also be a parent of this one, one derived from it, or an object that has
    /// this one as its first member.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub or_relative: bool,
    /// Size of its objects in bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<i64>,
    /// Classes above it, the closest first. Others can stand in between.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub derives_from: Vec<String>,
}

/// The answer to a [`Question`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemberUsers {
    /// [`MEMBER_USERS_SCHEMA`].
    pub schema: &'static str,
    /// What to know about the program before using the answer.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// The function in question.
    pub function: String,
    /// The instruction in question.
    pub at: String,
    /// The class that the member belongs to, when it is known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
    /// Its name in the program's own list of types.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Offset of the member in the class. Without a class: from the function's pointer.
    pub offset: String,
    /// Its width in bytes.
    pub width: u8,
    /// What it holds.
    pub holds: Holds,
    /// The members next to it, itself included.
    pub around: Vec<MemberReport>,
    /// The other functions that use it, the best first.
    pub users: Vec<User>,
    /// Functions that use the same place of the same class, with nothing else to show that
    /// the class is right for them. Most of these are wrong, so they are only counted.
    pub left_out: usize,
}

/// An instruction that reads or writes a member of a class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberSite {
    /// Where its function starts.
    pub function: u32,
    /// The instruction.
    pub at: u32,
    /// How sure it is that the function works on this class.
    pub grade: Grade,
    /// The function has the class because of a fact. For a member that surely exists, that is
    /// enough. The grade also asks whether objects of the class reach that far.
    pub certain: bool,
    /// Bytes that it reads or writes.
    pub width: u8,
}

/// What speaks for a function that may use the same member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Evidence {
    /// The object is the same, or comes from the same place.
    pub linked: Option<Reached>,
    /// Both sides have the member at the same place of the same class. `None` when a side has
    /// no class.
    pub same_place: Option<bool>,
    /// The class is certain for the question, and for this function.
    pub certain: (bool, bool),
    /// The class has a table.
    pub table: bool,
    /// The two functions read the object in ways that cannot both be right.
    pub clash: bool,
    /// Both read another member far from the start alike.
    pub alike: bool,
    /// Where the last use of the object is in this function, and in the question's.
    pub ends: (i64, i64),
}

impl Evidence {
    /// The grade, and what it rests on. `None` when it is not worth a claim.
    pub fn grade(&self) -> Option<(Grade, &'static str)> {
        if let Some(reached) = self.linked {
            let why = match reached.by {
                By::Call => "the same object is handed to it",
                By::Global => "it takes its object from the same global",
                By::Field => "it takes its object from the same member of another class",
            };
            if reached.mixed {
                let why =
                    "the same object is handed to it, by code that has objects of several kinds";
                return Some((Grade::Lead, why));
            }
            if reached.shift != 0 {
                return Some((
                    Grade::Lead,
                    "it gets a pointer to a part of the same object",
                ));
            }
            let sure = self.same_place != Some(false) && self.ends.0 >= START && !self.clash;
            return Some((if sure { Grade::Sure } else { Grade::Likely }, why));
        }
        if self.same_place != Some(true) {
            return None;
        }
        if self.clash {
            let why = "both functions belong to the class, but use it in different ways";
            return (self.certain == (true, true)).then_some((Grade::Likely, why));
        }
        match self.certain {
            (true, true) => Some((Grade::Sure, "both functions belong to the class")),
            // For a class with a table this is the guess that one function handed a class of its
            // own to another. The list of classes calls it a lead as well.
            _ if self.alike && !self.table => Some((
                Grade::Likely,
                "same class, and it uses other members the same way",
            )),
            _ => None,
        }
    }
}

/// One use of the member by another function.
#[derive(Debug, Clone, Copy)]
pub(super) struct Found {
    pub access: Access,
    pub evidence: Evidence,
}

impl Classes {
    /// The instructions that use the member at `offset` of the class with the table at `table`,
    /// and that have this offset in them. The surest ones come first.
    #[must_use]
    pub fn member_sites(&self, table: u32, offset: i64) -> Vec<MemberSite> {
        let place = self.spread.owner((Class::Table(table), offset));
        let uses = self.uses.get(&place).into_iter().flatten();
        let mut sites: Vec<MemberSite> = uses
            .filter_map(|&(n, k)| {
                let f = &self.spread.code.facts[n as usize];
                let access = f.accesses[k as usize];
                (access.offset == offset).then(|| MemberSite {
                    function: f.start,
                    at: access.at,
                    grade: self.user_grade(n as usize, access.value, place),
                    certain: self.anchored(self.kin.id(n as usize, access.value), place.0),
                    width: access.width,
                })
            })
            .collect();
        sites.sort_by_key(|s| (s.grade, s.at));
        sites
    }

    /// Everyone else who uses a member.
    ///
    /// # Errors
    ///
    /// The reason in plain words, when the question names no member, or several.
    pub fn member(&self, question: &Question) -> Result<MemberUsers, String> {
        let (n, access) = match question {
            Question::At(at) => self.at(*at)?,
            Question::Member { function, offset } => self.in_function(*function, *offset)?,
            Question::Named(name) => self.named(name)?,
        };
        let f = &self.spread.code.facts[n];
        let place = self.place(n, &access);
        let mut users = Vec::new();
        let mut left_out = 0;
        for (function, found) in self.others(n, &access) {
            let best = |found: &[Found]| {
                let graded = found.iter().filter_map(|x| Some((x.evidence.grade()?, x)));
                graded
                    .min_by_key(|((grade, _), x)| (*grade, x.access.at))
                    .map(|(g, x)| (g, *x))
            };
            let Some(((grade, why), first)) = best(&found) else {
                left_out += 1;
                continue;
            };
            let same = found
                .iter()
                .filter(|x| x.evidence.grade() == Some((grade, why)));
            let ways: BTreeSet<Use> = same.map(|x| x.access.direction).collect();
            users.push(User {
                function: hex(self.spread.code.facts[function].start),
                at: hex(first.access.at),
                offset: offset(first.access.offset),
                reads: ways.iter().any(|w| *w != Use::Write),
                writes: ways.iter().any(|w| *w != Use::Read),
                grade,
                why,
            });
        }
        if let (Question::Named(_), Some(place)) = (question, place) {
            let own = f.accesses.iter();
            let own = own.filter(|a| a.value == access.value && a.offset == access.offset);
            let ways: BTreeSet<Use> = own.map(|a| a.direction).collect();
            users.push(User {
                function: hex(f.start),
                at: hex(access.at),
                offset: offset(access.offset),
                reads: ways.iter().any(|w| *w != Use::Write),
                writes: ways.iter().any(|w| *w != Use::Read),
                grade: self.user_grade(n, access.value, place),
                why: "it belongs to the class",
            });
        }
        users.sort_by_key(|u| (u.grade, !u.writes));
        Ok(MemberUsers {
            schema: MEMBER_USERS_SCHEMA,
            notes: self.notes.clone(),
            function: hex(f.start),
            at: hex(access.at),
            owner: place.map(|p| self.owner(n, &access, p)),
            name: place.and_then(|p| self.member_name(p)),
            offset: offset(place.map_or(access.offset, |p| p.1)),
            width: access.width,
            holds: access.kind.into(),
            around: self.around(n, &access, place),
            users,
            left_out,
        })
    }

    fn owner(&self, n: usize, access: &Access, (class, _): Typed) -> Owner {
        let above = self.spread.chain(class);
        let (grade, or_relative) = self.class_grade(n, access.value, class);
        Owner {
            class: self.label(class),
            name: self.name(class),
            grade,
            or_relative,
            size: self.size(class),
            derives_from: above
                .into_iter()
                .skip(1)
                .map(|c| self.full_name(c))
                .collect(),
        }
    }

    /// The label of a class, with its name.
    pub(super) fn full_name(&self, class: Class) -> String {
        match self.name(class) {
            Some(name) => format!("{} ({name})", self.label(class)),
            None => self.label(class),
        }
    }

    /// The members next to one, from everything known about the class. Without a class, those
    /// that the function itself uses.
    fn around(&self, n: usize, access: &Access, place: Option<Typed>) -> Vec<MemberReport> {
        let (members, at) = match place {
            Some((class, at)) => (self.members(class), at),
            None => {
                let f = &self.spread.code.facts[n];
                let shape = shape(f, access.value);
                (
                    MemberReport::of_function(f, access.value, &shape),
                    access.offset,
                )
            }
        };
        let here = members.partition_point(|m| m.at < at);
        let to = members.len().min(here + AROUND + 1);
        members[here.saturating_sub(AROUND)..to].to_vec()
    }

    /// The use that an instruction makes of an object.
    fn at(&self, at: u32) -> Result<(usize, Access), String> {
        let facts = &self.spread.code.facts;
        let pick = |fits: &dyn Fn(&Access) -> bool| {
            let all = facts
                .iter()
                .enumerate()
                .flat_map(|(n, f)| f.accesses.iter().map(move |a| (n, *a)));
            // A use of a known object, and a write, say the most.
            all.filter(|(_, a)| fits(a))
                .min_by_key(|(n, a)| (self.place(*n, a).is_none(), a.direction == Use::Read))
        };
        pick(&|a| a.at == at)
            .or_else(|| pick(&|a| a.at + u32::from(a.length) == at))
            .ok_or_else(|| {
                format!(
                    "no instruction at {0} or right before it reads or writes a member of an \
                     object. A variable of its own, a place on the stack, and a pointer that \
                     is calculated or loaded in a way the method cannot follow give nothing",
                    hex(at)
                )
            })
    }

    /// The use of a named member by the function that surely works on its class, a writer before
    /// a reader.
    fn named(&self, name: &str) -> Result<(usize, Access), String> {
        let places = self.list.find(name, |t| self.spread.tables.chain(t));
        if places.is_empty() {
            return Err(self.unknown_name(name));
        }
        let facts = &self.spread.code.facts;
        let uses = places.iter().flat_map(|&(table, at)| {
            let place = self.spread.owner((Class::Table(table), at));
            let uses = self.uses.get(&place).into_iter().flatten();
            uses.map(move |&(n, k)| (n as usize, facts[n as usize].accesses[k as usize], place))
        });
        let best = uses.min_by_key(|(n, a, place)| {
            let grade = self.user_grade(*n, a.value, *place);
            (grade, a.direction == Use::Read, a.at)
        });
        best.map(|(n, access, _)| (n, access)).ok_or_else(|| {
            let (table, at) = places[0];
            format!(
                "{name} stands at offset {} of {}, but no function was found that reads or \
                 writes it there",
                offset(at),
                self.label(Class::Table(table))
            )
        })
    }

    fn in_function(&self, function: u32, at: i64) -> Result<(usize, Access), String> {
        let n = self
            .spread
            .code
            .position(self.spread.code.resolve(function));
        let n = n.ok_or_else(|| format!("no function starts at {}", hex(function)))?;
        let f = &self.spread.code.facts[n];
        let mut objects: BTreeMap<Node, Access> = BTreeMap::new();
        for a in f.accesses.iter().filter(|a| a.offset == at) {
            let first = objects.entry(a.value).or_insert(*a);
            if first.direction == Use::Read && a.direction != Use::Read {
                *first = *a;
            }
        }
        let list = |all: Vec<String>| {
            let more = all.len().saturating_sub(NAMED);
            let rest = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            all[..all.len().min(NAMED)].join(", ") + &rest
        };
        match objects.len() {
            0 => {
                let used: BTreeSet<i64> = f.accesses.iter().map(|a| a.offset).collect();
                if used.is_empty() {
                    return Err(format!("{} uses no members of objects", hex(function)));
                }
                Err(format!(
                    "{} uses nothing at offset {}. It uses {}",
                    hex(function),
                    offset(at),
                    list(used.into_iter().map(offset).collect())
                ))
            }
            1 => Ok((n, *objects.values().next().expect("one"))),
            _ => Err(format!(
                "{} uses offset {} of several objects. Ask about one of the instructions: {}",
                hex(function),
                offset(at),
                list(objects.values().map(|a| hex(a.at)).collect())
            )),
        }
    }

    /// The class and offset that an access goes to.
    pub(super) fn place(&self, n: usize, access: &Access) -> Option<Typed> {
        let (class, _) = self.types[self.kin.id(n, access.value) as usize]?;
        // Only what passed the checks of the class pass counts.
        let at = self.types[self.kin.id(n, access.value) as usize]?.1 + access.offset;
        let place = self.spread.owner((class, at));
        let uses = self.uses.get(&place)?;
        let f = &self.spread.code.facts[n];
        let known = uses
            .iter()
            .any(|&(m, k)| m as usize == n && f.accesses[k as usize] == *access);
        known.then_some(place)
    }

    /// Every other function that may use the member, with what speaks for it.
    pub(super) fn others(&self, n: usize, access: &Access) -> BTreeMap<usize, Vec<Found>> {
        let facts = &self.spread.code.facts;
        let place = self.place(n, access);
        let id = self.kin.id(n, access.value);
        let base = |id: u32| self.types[id as usize].map(|t| t.1);
        let mine = shape(&self.spread.code.facts[n], access.value);
        let end = |shape: &Shape| shape.keys().next_back().copied().unwrap_or(0);
        let certain = |id: u32| place.is_some_and(|p| self.anchored(id, p.0));
        let table = place.is_some_and(|p| matches!(p.0, Class::Table(_)));

        let evidence = |m: usize, value: Node, linked: Option<Reached>, there: Option<Typed>| {
            let other = self.kin.id(m, value);
            let shape = shape(&facts[m], value);
            // Both counted from the same start of the object.
            let shift = match linked {
                Some(reached) => reached.shift,
                None => base(id).unwrap_or(0) - base(other).unwrap_or(0),
            };
            let moved: Shape = shape.into_iter().map(|(o, w)| (o - shift, w)).collect();
            let alike = moved.iter().any(|(o, ways)| {
                *o != access.offset
                    && o + base(id).unwrap_or(0) >= FAR
                    && mine.get(o).is_some_and(|w| !w.is_disjoint(ways))
            });
            Evidence {
                linked,
                same_place: place.zip(there).map(|(a, b)| a == b),
                certain: (certain(id), certain(other)),
                table,
                clash: compare(&mine, &moved).1 > 0,
                alike,
                ends: (end(&moved), end(&mine)),
            }
        };

        let mut others: BTreeMap<usize, Vec<Found>> = BTreeMap::new();
        for (other, reached) in self.kin.all(id) {
            let (m, value) = self.kin.value(other);
            if m == n {
                continue;
            }
            let at = access.offset + reached.shift;
            let uses = facts[m].accesses.iter();
            let mut uses = uses
                .filter(|a| a.value == value && a.offset == at)
                .peekable();
            let Some(first) = uses.peek() else { continue };
            let evidence = evidence(m, value, Some(reached), self.place(m, first));
            let list = others.entry(m).or_default();
            list.extend(uses.map(|&access| Found { access, evidence }));
        }
        let uses = place.and_then(|p| self.uses.get(&p));
        let mut last = None;
        for &(m, k) in uses.into_iter().flatten().filter(|u| u.0 as usize != n) {
            let access = facts[m as usize].accesses[k as usize];
            // Uses of one value stand next to each other.
            let evidence = match last {
                Some((key, evidence)) if key == (m, access.value) => evidence,
                _ => evidence(m as usize, access.value, None, place),
            };
            last = Some(((m, access.value), evidence));
            others
                .entry(m as usize)
                .or_default()
                .push(Found { access, evidence });
        }
        others
    }
}

/// An offset as people write it.
pub(super) fn offset(at: i64) -> String {
    if at < 0 {
        format!("-0x{:X}", at.unsigned_abs())
    } else {
        format!("0x{at:X}")
    }
}
