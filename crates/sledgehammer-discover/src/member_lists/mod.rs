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
mod hashed;
mod held;
mod report;
mod slots;
#[cfg(test)]
mod tests;
mod words;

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
    /// Where its size stands, from there; 0 when nothing tells it.
    pub type_size: i64,
    /// Where a record points to the kind of its value, and where the kind has its name.
    pub kind: Option<(i64, i64)>,
}

impl Layout {
    /// Whether only an empty entry tells where a list ends. Many other things look like that.
    fn is_weak(&self) -> bool {
        self.length == "Empty"
    }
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

/// The program, and where it was loaded.
#[derive(Clone, Copy)]
pub struct Program<'b> {
    /// Address of its first byte in memory.
    pub base: u64,
    /// The file as it is on disk, or a copy of it as the running game sees it.
    pub image: &'b PeImage<'b>,
}

/// Finds the lists in `held`. With the program, places that only a small function tells
/// are read from there, as far as it holds the function in the open. `tell` gets a line for every
/// step, with counts and no names. Long passes also report progress from their worker threads.
///
/// When there is no list with names, or only one whose end is told by an empty entry, lists that keep hashes in their place are looked for, unless `words`
/// is `None`: this takes several times as long. `words` are further texts that such a hash can
/// stand for. A name that stays unknown is given as `#` and
/// its hash, which is the same in every version of the program.
#[must_use]
pub fn find(
    held: &Held<'_>,
    program: Option<Program<'_>>,
    words: Option<&[String]>,
    tell: &(dyn Fn(String) + Sync),
) -> Vec<Found> {
    let slots = slots::Slots::new(held);
    tell("names and pointers marked".into());
    let found = find::Finder::new(slots, program).find(tell);
    match words {
        // A weak find must not hide a better one, and the smaller of the two is mostly a mistake.
        Some(words) if found.iter().all(|f| f.layout.is_weak()) => {
            let good = found.iter().map(|f| f.good).max().unwrap_or(0);
            match hashed::Hashed::new(held).find(words, tell) {
                Some(hashed) if hashed.good > good => vec![hashed],
                _ => found,
            }
        }
        _ => found,
    }
}

/// Finds the lists that stand ready in the program file itself, so no game has to run. What the
/// game puts together only when it starts is not in there.
#[must_use]
pub fn read_file(
    image: &PeImage<'_>,
    words: Option<&[String]>,
    build: &str,
    tell: &(dyn Fn(String) + Sync),
) -> Option<crate::frozen_types::FrozenTypes> {
    let parts = (image.data_sections())
        .filter(|(s, _)| s.virtual_address.is_multiple_of(4096))
        .map(|(s, bytes)| Part {
            start: image.preferred_image_base() + u64::from(s.virtual_address),
            bytes,
            program: true,
        });
    let held = Held::new(parts.collect());
    let program = Program {
        base: image.preferred_image_base(),
        image,
    };
    told(find(&held, Some(program), words, tell), build, tell)
}

/// Finds the lists in the copied `data` of a game. `image` is the program, on disk or as the
/// running game sees it, and `build` the SHA-256 of its file. Gives nothing when there is no list.
#[cfg(windows)]
#[must_use]
pub fn read(
    data: &sledgehammer_emu::process::GameData,
    image: &PeImage<'_>,
    words: Option<&[String]>,
    build: &str,
    tell: &(dyn Fn(String) + Sync),
) -> Option<crate::frozen_types::FrozenTypes> {
    let parts = data.parts.iter().map(|p| Part {
        start: p.start,
        bytes: &p.bytes,
        program: p.program,
    });
    let held = Held::new(parts.collect());
    let program = Program {
        base: data.base,
        image,
    };
    told(find(&held, Some(program), words, tell), build, tell)
}

fn told(
    found: Vec<Found>,
    build: &str,
    tell: &dyn Fn(String),
) -> Option<crate::frozen_types::FrozenTypes> {
    for f in &found {
        tell(format!("{} types, {:?}", f.types.len(), f.layout));
    }
    if !found.is_empty() && found.iter().all(|f| f.types.iter().all(|t| t.size == 0)) {
        tell("no size confirms these places, so take each one as a lead".into());
    }
    (!found.is_empty()).then(|| report(build, found))
}
