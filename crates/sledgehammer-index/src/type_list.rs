//! A game's own list of its types, read from its program file.
//!
//! A game that keeps such a list, for scripts, saves or an editor, has to build it from
//! something in its program. There are two ways, and both are found here without starting the
//! game and without knowing the layout:
//!
//! * **Tables** that a compiler laid down in data: rows of equal size, or lists of pointers to
//!   records. Every entry holds a name.
//! * **Code** that hands over one member after the other at start-up: calls of one function
//!   with a rising number and a new name, or the hash of one, each time.
//!
//! Each part of an entry is found by how it behaves. The place of a member is the number that
//! rises inside lists and starts again in the next one. The size of a type is the number that
//! is never smaller than its last place. What does not fit is marked.

use std::collections::{HashMap, HashSet};

use sledgehammer_scan::pe::PeImage;

use crate::values::{self, Program};

mod beside;
mod bundled;
mod code;
mod data;
mod group;
mod image;
mod kinds;
mod owners;

/// How sure an answer is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Grade {
    /// May be wrong.
    Lead,
    /// Passed every check: the numbers of its list rise and stay inside the size of the type,
    /// and the lists that are read in the same way agree.
    Sure,
}

/// Why an answer is only a lead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Doubt {
    /// The place lies outside the type.
    Outside,
    /// The place breaks the rising order of its list.
    Order,
    /// Another member claims the same place.
    Shared,
    /// Nothing but the order of the numbers says that they are places.
    Unconfirmed,
    /// The name is cut, or the name of the type may be that of the record beside it.
    Name,
}

/// What a type was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// A table in data that starts at this address.
    Data(u32),
    /// The function that starts at this address.
    Code(u32),
}

/// One member of a type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its name.
    pub name: String,
    /// Other texts that stand for the same member.
    pub other_names: Vec<String>,
    /// Where it stands in the object; `None` when the list does not tell.
    pub offset: Option<u32>,
    /// Its bit there.
    pub bit: Option<u8>,
    /// Its kind: a name, or a number of the game's own.
    pub kind: Option<String>,
    /// How sure the offset is.
    pub grade: Grade,
    /// Why it is not sure.
    pub doubt: Option<Doubt>,
    /// The entry describes a part of its neighbour, such as the elements of a list.
    pub part: bool,
    /// Address of the entry, or of the call that hands it over.
    pub at: u32,
}

/// One type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramType {
    /// Its name; `None` when nothing near its list says it.
    pub name: Option<String>,
    /// The type it extends.
    pub parent: Option<String>,
    /// Address of that type's record.
    pub parent_record: Option<u32>,
    /// Bytes of an object.
    pub size: Option<u32>,
    /// Its own members, in the order of the list.
    pub members: Vec<Member>,
    /// Address of the record that owns the list, or that the code fills.
    pub record: Option<u32>,
    /// What it was read from.
    pub source: Source,
}

/// Names with numbers that are no places, such as the choices of a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Values {
    /// The name of the list.
    pub name: Option<String>,
    /// Name and number.
    pub values: Vec<(String, u32)>,
    /// What it was read from.
    pub source: Source,
}

/// A function that a list names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedFunction {
    /// Its name.
    pub name: String,
    /// Where its code starts.
    pub code: u32,
    /// The row that names it.
    pub at: u32,
}

/// Types of a public library that the program carries. They say nothing about the game.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LibraryTypes {
    /// What the library is called.
    pub library: &'static str,
    /// Its types.
    pub types: Vec<ProgramType>,
}

/// Everything that a program's lists say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProgramTypes {
    /// By name. Those of a library that the program carries are left out.
    pub types: Vec<ProgramType>,
    /// The types of such libraries.
    pub libraries: Vec<LibraryTypes>,
    /// Lists of choices.
    pub values: Vec<Values>,
    /// Functions, by address.
    pub functions: Vec<NamedFunction>,
    /// The tables that name them.
    pub function_tables: Vec<FunctionTable>,
}

/// A table of rows with a name and a function each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FunctionTable {
    /// Address of the first row.
    pub start: u32,
    /// Bytes of a row.
    pub step: u32,
    /// Where in a row the pointer to the name stands.
    pub name: u32,
    /// Where in a row the pointer to the function stands.
    pub target: u32,
    /// Number of rows.
    pub rows: usize,
    /// A pointer in data leads to the table.
    pub pointed: bool,
}

/// Only what the tables in data say, without the code: the functions that they name, and the
/// members of types.
#[must_use]
pub fn read_tables(program: &PeImage<'_>) -> ProgramTypes {
    let image = image::Image::new(program);
    let mut found = data::read(&image, &|_| {});
    bundled::set_apart(&image, &mut found);
    found
}

/// Reads the lists of a program. Gives nothing for a program that has none.
#[must_use]
pub fn read(program: &PeImage<'_>, tell: &dyn Fn(String)) -> ProgramTypes {
    let image = image::Image::new(program);
    tell(format!("{} pointers in data", image.pointers.len()));
    let mut found = data::read(&image, tell);
    let functions = values::collect(&Program::new(program), false);
    tell(format!("{} functions", functions.len()));
    let (names, sizes) = beside::read(&image, &functions, &mut found.types);
    if names > 0 {
        tell(format!(
            "{names} names and {sizes} sizes in rows beside functions"
        ));
    }
    let from_code = code::read(&image, &functions, tell);
    found.types.extend(from_code.types);
    found.values.extend(from_code.values);
    let names: HashMap<u32, String> = found
        .types
        .iter()
        .filter_map(|t| Some((t.record?, t.name.clone()?)))
        .collect();
    for t in found.types.iter_mut().filter(|t| t.parent.is_none()) {
        t.parent = t.parent_record.and_then(|r| names.get(&r).cloned());
    }
    let mut seen = HashSet::new();
    found.functions.sort();
    found
        .functions
        .retain(|f| seen.insert((f.code, f.name.clone())));
    let mut seen = HashSet::new();
    found.types.retain(|t| seen.insert((t.source, t.record)));
    found
        .types
        .sort_by(|a, b| (&a.name, a.source).cmp(&(&b.name, b.source)));
    bundled::set_apart(&image, &mut found);
    for theirs in &found.libraries {
        tell(format!(
            "{} types of a library in the program, {}, left out",
            theirs.types.len(),
            theirs.library
        ));
    }
    found
}

#[cfg(test)]
mod tests;
