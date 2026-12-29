//! A game's own list of its types and their members, read as plain data.
//!
//! Many engines build such a list when they start. It says what every member is called and where
//! it stands in an object. It is data, so it can be read when the game's code is scrambled, and
//! it is complete at the main menu. Nothing is run here, and code is not even looked at.
//!
//! No layout is given. A list is recognised by what it has to look like: names at equal
//! distances, or records with a name; beside each name a number that can be a place; an owner
//! that points to the list and knows its length; and near the owner a name, and a size that is
//! never smaller than the last place.

mod find;
mod getters;
mod held;
mod report;
mod slots;
#[cfg(test)]
mod tests;

use sledgehammer_scan::pe::PeImage;

pub use held::{Held, Part};
pub use report::{counts, report};

/// Where everything stands in the game's own records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// How a list holds its entries.
    pub form: String,
    /// Where the name stands in an entry.
    pub name: u64,
    /// Where the place stands, from the name or the start of the record.
    pub place: i64,
    /// How the owner tells the length of the list.
    pub length: String,
    /// Where the type's name stands, from the pointer that leads to the list.
    pub type_name: i64,
    /// Where its size stands, from there.
    pub type_size: i64,
    /// Where a record points to the kind of its value, and where the kind has its name.
    pub kind: Option<(i64, i64)>,
}

/// One member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// Its name; empty when only its hash is known.
    pub name: String,
    /// Where it stands in the object.
    pub place: Option<u32>,
    /// RVA of the small function that told the place, when the list itself does not.
    pub getter: Option<u32>,
    /// The kind of its value.
    pub kind: Option<String>,
    /// Bytes of the value; 0 when not known.
    pub kind_size: u32,
}

/// One type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Type {
    /// Its name.
    pub name: String,
    /// Bytes of an object; 0 when not known.
    pub size: u32,
    /// Its members.
    pub members: Vec<Member>,
}

/// The types that one kind of list holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// How the lists are built.
    pub layout: Layout,
    /// The types.
    pub types: Vec<Type>,
    /// How many of them have two or more members that all fit into them.
    pub good: usize,
    /// Addresses of the entries, to see when two layouts read the same ones.
    entries: Vec<u64>,
}

/// The program file, as it is on disk, and where it was loaded.
#[derive(Clone, Copy)]
pub struct Program<'b> {
    /// Address of its first byte in memory.
    pub base: u64,
    /// The file.
    pub image: &'b PeImage<'b>,
}

/// Finds the lists in `held`. With the program file, places that only a small function tells
/// are read from there, as far as the file holds it in the open. `tell` gets a line for every
/// step, with counts and no names.
#[must_use]
pub fn find(
    held: &Held<'_>,
    program: Option<Program<'_>>,
    tell: &dyn Fn(String),
) -> Vec<Found> {
    let slots = slots::Slots::new(held);
    tell("names and pointers marked".into());
    find::Finder::new(slots, program).find(tell)
}
