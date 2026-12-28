//! Which class every value of a program points to, without names or type information, and who
//! else uses a member of it.
//!
//! The pass reads what the compiler left behind: the tables of virtual functions, the
//! functions that store them (constructors and destructors), and the exception tables, which
//! name the destructor of every member. These give the first classes. From there each class
//! follows the object: to the functions that get it as an argument, to the members and
//! globals it is stored in, and to the results that hand it back. It is accepted only where
//! all sides agree and the function reads the object the way other functions read that class.
//!
//! [`Classes::member`] answers the question that comes after the first find in a game: who
//! else reads or writes this member? A shared class is not enough for a sure answer there. It
//! takes a fact on top: the function gets the very same object, or is one of the class's own.

mod cleanup;
mod groups;
mod kin;
mod named;
mod report;
mod spread;
mod tables;
#[cfg(test)]
mod tests;
mod users;

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use serde::Serialize;
use sledgehammer_scan::pe::{CodeState, PeImage};
use sledgehammer_scan::rtti;

pub use named::Naming;
pub use report::{
    ArgumentReport, ClassReport, ClassesReport, Linked, MemberReport, MemberUser, CLASSES_SCHEMA,
};
pub use users::{MemberSite, MemberUsers, Owner, Question, User, MEMBER_USERS_SCHEMA};

use crate::engine_pack::build_epoch::rich_entries;
use crate::values::{self, Kind, Value};
use kin::{Id, Kin, Spot};
use spread::{Class, Ground, Spread, Typed};

/// Rounds of forming classes for what has none.
const GROUPINGS: usize = 3;

/// In every program that the GNU tools for Windows link.
const GNU_MARK: &[u8] = b"Mingw-w64 runtime";
/// Programs with fewer functions get a note.
const SMALL: usize = 1000;

/// How sure an answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Grade {
    /// Right in at least 95 of 100 cases on programs that the method was not made with.
    Sure,
    /// Right more often than not. Check it before you build on it.
    Likely,
    /// Worth a look, nothing more.
    Lead,
}

impl fmt::Display for Grade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Grade::Sure => "sure",
            Grade::Likely => "likely",
            Grade::Lead => "lead",
        })
    }
}

/// How a member's value is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Holds {
    /// A whole number, a flag or a pointer.
    Whole,
    /// A decimal number.
    Decimal,
    /// Several values that are moved at once.
    Block,
}

impl Holds {
    /// In words, for a summary.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Holds::Whole => "a whole number or pointer",
            Holds::Decimal => "a decimal number",
            Holds::Block => "several values at once",
        }
    }
}

impl From<Kind> for Holds {
    fn from(kind: Kind) -> Self {
        match kind {
            Kind::Whole => Holds::Whole,
            Kind::Decimal => Holds::Decimal,
            Kind::Block => Holds::Block,
        }
    }
}

/// The classes of one program, and everything that points to their objects.
pub struct Classes {
    spread: Spread,
    kin: Kin,
    /// The class of each value, by its number in the whole program.
    types: Vec<Option<Typed>>,
    /// The class that a value holds because of a fact.
    anchors: Vec<Option<Class>>,
    /// `(function, access)` of every use of each member.
    uses: BTreeMap<Typed, Vec<(u32, u32)>>,
    /// The function that destroys the object at each place, by the exception tables.
    destroyed: BTreeMap<Typed, u32>,
    /// How far the objects of each class go for sure.
    reach: HashMap<Class, i64>,
    /// Classes that have a name in the program.
    names: HashMap<u32, String>,
    /// Names from the program's own list of types.
    list: named::Names,
    /// What to know about the program before using the answers.
    notes: Vec<String>,
}

impl fmt::Debug for Classes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Classes")
            .field("functions", &self.spread.code.facts.len())
            .field("members", &self.uses.len())
            .finish_non_exhaustive()
    }
}

impl Classes {
    /// Reads a program.
    ///
    /// # Errors
    ///
    /// The reason in plain words, when the program does not suit the method.
    pub fn find(image: &PeImage<'_>) -> Result<Self, String> {
        if let CodeState::Unreadable { plausible, sampled } = image.code_state() {
            return Err(format!(
                "the code cannot be read: only {plausible} of {sampled} functions looked at \
                 start like code"
            ));
        }
        let mut notes = Vec::new();
        let all = image.file_bytes().map(|file| vec![file]);
        // Of a copy of a loaded program, the constants hold the mark.
        let parts = all.unwrap_or_else(|| image.data_sections().map(|s| s.1).collect());
        let marked = |part: &&[u8]| part.windows(GNU_MARK.len()).any(|w| w == GNU_MARK);
        if parts.iter().any(marked) {
            return Err(
                "this program was built with GCC or MinGW. The method reads what \
                        Microsoft's compiler leaves behind and was only measured there"
                    .into(),
            );
        }
        if rich_entries(image.headers()).is_none() {
            notes.push(
                "the file has no mark of Microsoft's linker. If another compiler made it, \
                 the grades do not hold"
                    .to_owned(),
            );
        }
        let program = values::Program::new(image);
        let count = program.functions.len();
        if count == 0 {
            return Err("no functions found: this does not look like a 64-bit program".into());
        }
        if count < SMALL {
            notes.push(format!(
                "the program has only {count} functions, so little speaks for each class"
            ));
        }
        let cleanups = cleanup::read(&program);
        let code = tables::Code::new(&program);
        let tables = tables::Tables::find(&program, &code, &cleanups);
        let mut spread = Spread::new(program.layout.clone(), code, tables, &cleanups);
        spread.run();
        for _ in 0..GROUPINGS {
            spread.group();
            spread.run();
        }
        let names = rtti::enumerate_classes(image, 1)
            .into_iter()
            .filter(|c| !rtti::is_removed_name(&c.name))
            .flat_map(|c| {
                let primary = c.vtables.into_iter().filter(|v| v.offset == 0);
                primary.map(move |v| (v.rva.0, c.name.clone()))
            })
            .collect();
        if spread.tables.entries.is_empty() && cleanups.destructors.is_empty() {
            notes.push(
                "no class tables and no exception tables of C++ found. All classes here are \
                 only groups of functions that share an object"
                    .to_owned(),
            );
        }
        Ok(Self::finish(spread, names, notes))
    }

    /// Leaves out the names that the program gives its classes.
    pub fn forget_names(&mut self) {
        self.names.clear();
        self.list = named::Names::default();
    }

    fn finish(spread: Spread, names: HashMap<u32, String>, notes: Vec<String>) -> Self {
        let mut classes = Classes {
            spread,
            kin: Kin::default(),
            types: Vec::new(),
            anchors: Vec::new(),
            uses: BTreeMap::new(),
            destroyed: BTreeMap::new(),
            reach: HashMap::new(),
            names,
            list: named::Names::default(),
            notes,
        };
        classes.settle();
        classes
    }

    /// Works out everything that follows from the class of each value.
    fn settle(&mut self) {
        let spread = &self.spread;
        let facts = &spread.code.facts;
        let layout = &spread.layout;
        let mut kin = Kin::new(
            facts,
            |f| spread.code.position(f),
            |c| layout.is_variable(c),
        );
        self.types = (0..facts.len()).flat_map(|n| spread.types(n)).collect();
        let own = own_arguments(spread, &kin, &self.types);
        self.anchors = kin::anchors(&kin, &own, |c, above| spread.derives(c, above));
        find_fields(spread, &mut kin, &self.anchors);
        self.kin = kin;
        let mut uses: BTreeMap<Typed, Vec<(u32, u32)>> = BTreeMap::new();
        spread.accesses(|function, access, place| {
            let list = uses.entry(place).or_default();
            list.push((function as u32, access as u32));
        });
        self.uses = uses;
        self.reach.clear();
        self.find_destroyed();
        self.find_reach();
    }

    /// What a class is called in reports.
    fn label(&self, class: Class) -> String {
        match class {
            Class::Table(t) => format!("vtable 0x{t:X}"),
            Class::Destructor(d) => format!("destructor 0x{d:X}"),
            Class::Group(n) => format!("group {n}"),
        }
    }

    fn name(&self, class: Class) -> Option<String> {
        match class {
            Class::Table(t) => self
                .names
                .get(&t)
                .or_else(|| self.list.classes.get(&t))
                .cloned(),
            _ => None,
        }
    }

    /// The class that a value holds because of a fact is `class` or one derived from it.
    fn anchored(&self, id: Id, class: Class) -> bool {
        self.anchors[id as usize].is_some_and(|a| self.spread.derives(a, class))
    }
}

/// The first arguments whose class is known from the start, and not only by a function that
/// several classes share.
fn own_arguments(spread: &Spread, kin: &Kin, types: &[Option<Typed>]) -> Vec<(Id, Class)> {
    let facts = &spread.code.facts;
    let mut own: BTreeMap<u32, (Id, Class)> = BTreeMap::new();
    for (n, f) in facts.iter().enumerate() {
        let Some(at) = f.values.iter().position(|v| *v == Value::Argument(0)) else {
            continue;
        };
        let known = spread.arguments.get(&spread.key(f.start, 0));
        if let Some(known) = known {
            let shared = spread.tables.is_shared(f.start);
            if known.ground == Ground::Own && known.place.1 == 0 && !shared {
                own.insert(f.start, (kin.id(n, at as u32), known.place.0));
            }
        }
    }
    // Identical functions of several classes are kept only once. Their callers show it.
    let mut shared = Vec::new();
    for (n, f) in facts.iter().enumerate() {
        for call in &f.calls {
            let (values::Target::Direct(to), Some((value, offset))) =
                (call.target, f.argument(call, 0))
            else {
                continue;
            };
            let Some(&(_, class)) = own.get(&to) else {
                continue;
            };
            let Some((given, at)) = types[kin.id(n, value) as usize] else {
                continue;
            };
            let inside = at + offset != 0
                || spread.derives(given, class)
                || spread.derives(class, given)
                || spread.embedded.contains_key(&(given, 0));
            if !inside {
                shared.push(to);
            }
        }
    }
    for f in shared {
        own.remove(&f);
    }
    own.into_values().collect()
}

/// Links values that come from, or go to, the same member of objects whose class is certain.
fn find_fields(spread: &Spread, kin: &mut Kin, anchors: &[Option<Class>]) {
    let mut found = Vec::new();
    for (n, f) in spread.code.facts.iter().enumerate() {
        let certain = |v: u32| anchors[kin.id(n, v) as usize];
        for (value, node) in f.values.iter().zip(0..) {
            if let Value::Load {
                base,
                offset,
                width: 8,
            } = *value
            {
                if let Some(class) = certain(base) {
                    let place = spread.owner((class, offset));
                    found.push((kin.id(n, node), Spot::Field(place)));
                }
            }
        }
        for s in f.stores.iter().filter(|s| s.width == 8 && s.what.1 == 0) {
            let kept = matches!(
                f.values[s.what.0 as usize],
                Value::Argument(_) | Value::Result(_) | Value::Load { width: 8, .. }
            );
            if let (Some(class), true) = (certain(s.to.0), kept) {
                let place = spread.owner((class, s.to.1));
                found.push((kin.id(n, s.what.0), Spot::Field(place)));
            }
        }
    }
    for (id, spot) in found {
        kin.put(id, spot);
    }
}
