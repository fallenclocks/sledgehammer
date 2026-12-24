//! The names that a game gives to the parts of its own objects.
//!
//! Many engines keep a list of their types in memory, for scripts, saves and editors: every
//! type with its name, its parent and its fields, and often the functions that scripts may
//! call. Where the parts of such a list stand differs from engine to engine. [`find`] is
//! told nothing about that. It finds each part by what only that part can be:
//!
//! - An empty object that is asked for its type answers with the type's record, since the
//!   answer depends on its class alone.
//! - The fields of a type are the list whose elements all point back to it.
//! - A name is a pointer to a text, or the number that is the hash of a text in memory.
//! - A field's offset is the number that differs from field to field within a type, and a
//!   type's size is the one that all its fields fit in.
//! - A function's native code answers with as many bytes as its result has.
//!
//! Then it calls the functions that take nothing and return something ("get armor") on
//! real objects in the frozen moment, changes one cell after another that the function
//! read, and calls it again. The cell whose change comes back as the answer is the member
//! that the function is named after, listed or not.

mod ask;
mod functions;
mod getters;
mod memory;
mod records;

use std::collections::BTreeMap;

use super::world::World;
pub use memory::Shape;

/// A game's own list of types.
#[derive(Debug, Default)]
pub struct TypeList {
    /// Every type, by the address of its record.
    pub types: BTreeMap<u64, Type>,
    /// Kinds of value that are no types with fields, such as numbers, texts and lists, by
    /// the address of their record.
    pub kinds: BTreeMap<u64, Kind>,
    /// The type of the objects with a class table, by the table's address.
    pub tables: BTreeMap<u64, u64>,
    /// The functions that types list, in the order of their types.
    pub functions: Vec<Function>,
    /// Every place in memory that looks like an object of a known type, with the type,
    /// sorted by address. A freed object may still be among them.
    pub objects: Vec<(u64, u64)>,
    /// How the game's records are laid out.
    pub layout: Layout,
}

/// One type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Type {
    /// Its name.
    pub name: String,
    /// Another name it has, when the records hold two and they differ.
    pub other_name: Option<String>,
    /// The type it extends.
    pub parent: Option<u64>,
    /// Bytes of an object; 0 when not known.
    pub size: u32,
    /// Its own fields, without those of its parents.
    pub fields: Vec<Field>,
}

/// One field of a type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Field {
    /// Its name; empty when the text was not in memory.
    pub name: String,
    /// Where its value stands in the object.
    pub offset: u32,
    /// What it holds: an address in [`TypeList::types`] or [`TypeList::kinds`].
    pub kind: u64,
    /// The value stands in a block of its own and `offset` counts from there. Classes that
    /// a script made keep their fields like that.
    pub apart: bool,
}

/// A kind of value without fields of its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Kind {
    /// Its name; empty when not known.
    pub name: String,
    /// Bytes of a value; 0 when not known.
    pub size: u32,
    /// What a list holds or a reference points to.
    pub inner: Option<u64>,
}

/// One function on a type's list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Function {
    /// The type that lists it.
    pub owner: u64,
    /// Which of the type's lists it stands in: a place in [`Layout::functions`].
    pub list: usize,
    /// Its name.
    pub name: String,
    /// What it returns.
    pub result: Option<u64>,
    /// What it takes: names and kinds.
    pub parameters: Vec<(String, u64)>,
    /// Address of its native code; none for a function written in a script.
    pub code: Option<u64>,
    /// The member that its answer comes from.
    pub member: Option<Member>,
}

/// A member of an object that a function was seen to return.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Member {
    /// Offsets of the pointers that lead to it, the first one in the object. None when the
    /// member is part of the object itself.
    pub through: Vec<u32>,
    /// Its offset, in the object or in what the last pointer leads to.
    pub offset: u32,
    /// Its length in bytes, as far as the function showed it.
    pub len: u32,
    /// The answer is the member as it stands, and not something worked out from it.
    pub exact: bool,
    /// Objects that this was seen on.
    pub objects: usize,
}

/// Where the parts of the records stand, in bytes from the start of each.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Layout {
    /// Which virtual function of an object tells its type, counted from 0.
    pub type_function: usize,
    /// Which one tells the type of objects of classes that a script made.
    pub exact_type_function: Option<usize>,
    /// How the game keeps a list of pointers.
    pub list: Shape,
    /// In a type: its parent.
    pub parent: Option<u64>,
    /// In a type: its name.
    pub type_name: u64,
    /// In a type: a second name.
    pub other_name: Option<u64>,
    /// In a type: the size of its objects.
    pub size: Option<u64>,
    /// In a type: the list of its fields.
    pub fields: u64,
    /// In a field: the type it belongs to.
    pub field_owner: u64,
    /// In a field: the kind of its value.
    pub field_kind: u64,
    /// In a field: its name.
    pub field_name: u64,
    /// In a field: the offset of its value.
    pub field_offset: u64,
    /// In a field: the bit that says that the value stands in a block of its own.
    pub field_apart: Option<u64>,
    /// In a type: the lists of its functions.
    pub functions: Vec<u64>,
    /// In a function: the type it belongs to.
    pub function_owner: u64,
    /// In a function: its name.
    pub function_name: u64,
    /// In a function: the field that describes the result.
    pub function_result: Option<u64>,
    /// In a function: the list of its parameters.
    pub function_parameters: Option<u64>,
    /// How a function leads to its native code.
    pub function_code: Option<Code>,
}

/// How the record of a function leads to native code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Code {
    /// The record holds the address, at this offset.
    Address(u64),
    /// The record holds a number, at this offset, which counts through a table of
    /// addresses. Each list of functions has its own; 0 where none was found.
    Number(u64, Vec<u64>),
}

/// What a place in memory is part of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The object.
    pub object: u64,
    /// The type of the object.
    pub of: u64,
    /// Bytes into the object.
    pub offset: u32,
    /// The name of the field, or fields within fields, that holds it, such as
    /// `position.x`. A member that only a function names has the function's name and `()`.
    pub name: Option<String>,
    /// What the field holds, when the name is that of a field.
    pub kind: Option<u64>,
}

/// Finds the game's list of types, and names what it can.
///
/// `progress` hears a line now and then.
///
/// # Errors
/// When the game keeps no such list, or not in a way that this can read.
pub fn find(world: &World<'_>, progress: &dyn Fn(&str)) -> Result<TypeList, String> {
    let mut names = memory::Names::default();
    let (mut list, slots) = records::find(world, &mut names, progress)?;
    functions::find(world, &mut list, &slots, &mut names, progress);
    getters::find(world, &mut list, progress);
    Ok(list)
}

impl TypeList {
    /// The type at `of` and everything it extends, itself first.
    #[must_use]
    pub fn line(&self, of: u64) -> Vec<u64> {
        let mut out = Vec::new();
        let mut next = Some(of);
        while let Some(at) = next.filter(|at| !out.contains(at)) {
            let Some(found) = self.types.get(&at) else {
                break;
            };
            out.push(at);
            next = found.parent;
        }
        out
    }

    /// The name of a type or a kind of value; empty when not known.
    #[must_use]
    pub fn name(&self, kind: u64) -> &str {
        let of_type = self.types.get(&kind).map(|t| t.name.as_str());
        of_type
            .or_else(|| self.kinds.get(&kind).map(|k| k.name.as_str()))
            .unwrap_or_default()
    }

    /// Bytes that a value of this kind takes; 0 when not known.
    #[must_use]
    pub fn size(&self, kind: u64) -> u32 {
        let of_type = self.types.get(&kind).map(|t| t.size);
        of_type
            .or_else(|| self.kinds.get(&kind).map(|k| k.size))
            .unwrap_or_default()
    }

    /// What `address` is part of: the closest object that starts at or before it and
    /// reaches past it.
    #[must_use]
    pub fn place(&self, address: u64) -> Option<Place> {
        /// Objects before the address that are looked at. Large ones hold others.
        const NEAR: usize = 4096;
        let after = self.objects.partition_point(|o| o.0 <= address);
        self.objects[..after]
            .iter()
            .rev()
            .take(NEAR)
            .find(|(at, of)| address - at < u64::from(self.size(*of)))
            .map(|&(object, of)| {
                let offset = (address - object) as u32;
                let field = self.field_at(of, offset);
                let name = match &field {
                    Some((name, _)) => Some(name.clone()),
                    None => self.function_at(of, offset),
                };
                Place {
                    object,
                    of,
                    offset,
                    name,
                    kind: field.map(|f| f.1),
                }
            })
    }

    /// The field at `offset` in an object of the type `of`, by name and kind.
    fn field_at(&self, of: u64, offset: u32) -> Option<(String, u64)> {
        let (field, rest) = self
            .line(of)
            .iter()
            .flat_map(|t| &self.types[t].fields)
            .filter(|f| !f.apart && !f.name.is_empty())
            .find_map(|f| {
                let rest = offset.checked_sub(f.offset)?;
                (rest < self.size(f.kind).max(1)).then_some((f, rest))
            })?;
        Some(match self.field_at(field.kind, rest) {
            Some((inner, kind)) => (format!("{}.{inner}", field.name), kind),
            None => (field.name.clone(), field.kind),
        })
    }

    /// The function that names the member at `offset` in an object of the type `of`.
    fn function_at(&self, of: u64, offset: u32) -> Option<String> {
        let line = self.line(of);
        self.functions
            .iter()
            .filter(|f| line.contains(&f.owner))
            .filter_map(|f| Some((f, f.member.as_ref()?)))
            .filter(|(_, m)| m.through.is_empty())
            .filter(|(_, m)| (m.offset..m.offset + m.len).contains(&offset))
            // Of several names, the shortest says the least that is not about the member.
            .max_by_key(|(f, m)| (m.exact, std::cmp::Reverse(f.name.len())))
            .map(|(f, _)| format!("{}()", f.name))
    }
}
