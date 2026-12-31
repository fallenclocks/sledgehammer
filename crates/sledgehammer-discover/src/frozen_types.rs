//! The report of a game's own list of types (`sledgehammer.frozen-types/1`): what the game
//! calls the parts of its objects, found in a frozen copy of it, or in its program file (see
//! [`program_types`](crate::program_types)).
//!
//! It holds the names that the game gives to its types, fields and functions, and where they
//! are in one build. It holds no values. The names come from the game itself, but which name
//! belongs to which place is worked out here: look at a value in the running game before
//! relying on it.

use std::collections::HashMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sledgehammer_emu::frozen::types::{Code, Function, Member, Shape, TypeList};

/// Schema of [`FrozenTypes`].
pub const FROZEN_TYPES_SCHEMA: &str = "sledgehammer.frozen-types/1";

/// A game's list of types. Names and places of one build: keep it private.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrozenTypes {
    /// Always [`FROZEN_TYPES_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file.
    pub build: String,
    /// `clone` when the game played on, `pause` when it stood still for the copy, `data` when
    /// only its data was read, and `file` when the program file was read and no game.
    pub copied_by: String,
    /// Where the game's records keep what, for reading them in the running game.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<LayoutSeen>,
    /// Every type, by name.
    pub types: Vec<TypeSeen>,
    /// The addresses that were asked about.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<PlaceSeen>,
    /// Functions that a table in the program file names, by address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<NamedCode>,
    /// Names with numbers that are no places, such as the choices of a setting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<ValuesSeen>,
    /// Public libraries that the program carries and that have a list of types, too. Their
    /// types are not among `types`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub libraries: Vec<LibrarySeen>,
}

/// A public library in the program, and what was left out because of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibrarySeen {
    /// What it is called.
    pub name: String,
    /// The names of its types.
    pub types: Vec<String>,
    /// How many of its types have no name.
    #[serde(default)]
    pub unnamed: usize,
    /// How many fields its types have.
    pub fields: usize,
}

/// Where in the program file something was read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadFrom {
    /// `data` for a table that the compiler laid down, `code` for a function that hands over
    /// the parts one by one.
    pub from: String,
    /// RVA of the table or the function.
    pub rva: u32,
    /// RVA of the record that owns the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<u32>,
}

/// A function that a table names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedCode {
    /// Its name.
    pub name: String,
    /// RVA of its code.
    pub rva: u32,
    /// RVA of the row that names it.
    pub at: u32,
}

/// A list of names with numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValuesSeen {
    /// Its name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The names, each with its number.
    pub values: Vec<(String, u32)>,
    /// Where it was read.
    pub read_from: ReadFrom,
}

/// Where the parts of the game's records stand, in bytes from the start of each record.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutSeen {
    /// The virtual function of an object that tells its type, counted from 0.
    pub type_function: usize,
    /// The one that tells the type of objects of classes that a script made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_type_function: Option<usize>,
    /// How the game keeps a list: `room_count`, `count_room` or `ends`.
    pub list: String,
    /// In a type: its name.
    pub type_name: u64,
    /// In a type: a second name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_other_name: Option<u64>,
    /// In a type: the type it extends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_parent: Option<u64>,
    /// In a type: the size of its objects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_size: Option<u64>,
    /// In a type: the list of its fields.
    pub type_fields: u64,
    /// In a type: the lists of its functions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub type_functions: Vec<u64>,
    /// In a field: its type, its name, the kind of its value and the offset of it.
    pub field_owner: u64,
    /// In a field: its name.
    pub field_name: u64,
    /// In a field: the kind of its value.
    pub field_kind: u64,
    /// In a field: the offset of its value.
    pub field_offset: u64,
    /// In a field: the bit, counted from the record's start, of a value in a block of its
    /// own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_apart: Option<u64>,
    /// In a function: what stands where, when types list functions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<FunctionLayout>,
}

/// Where the parts of a function's record stand.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionLayout {
    /// Its type.
    pub owner: u64,
    /// Its name.
    pub name: u64,
    /// The field that describes its result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<u64>,
    /// The list of its parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<u64>,
    /// The address of its native code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u64>,
    /// Its number in a table of native code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u64>,
    /// RVAs of those tables, one for each list of functions; 0 where none was found.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tables: Vec<u32>,
}

/// One type.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeSeen {
    /// Its name; empty when it was read from the program file and nothing near its list says
    /// it.
    pub name: String,
    /// Another name of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_name: Option<String>,
    /// The type it extends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Bytes of an object; 0 when not known.
    pub size: u32,
    /// RVAs of the virtual tables of its objects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtables: Vec<u32>,
    /// Places in memory that look like an object of exactly this type.
    pub objects: usize,
    /// Its own fields, without its parents'.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<FieldSeen>,
    /// The functions it lists.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FunctionSeen>,
    /// Where in the program file it was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_from: Option<ReadFrom>,
}

/// One field.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSeen {
    /// Its name; empty when the game's memory did not hold it.
    pub name: String,
    /// Other texts that stand for the same field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_names: Vec<String>,
    /// Where in the object its value is; none when a list in the program file does not tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// The bit there that holds its value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit: Option<u8>,
    /// The kind of its value, as the game calls it. In a program file it may only be a number
    /// that tells kinds apart, or `#` and the address of what tells it.
    pub kind: String,
    /// Bytes of the value; 0 when not known.
    pub size: u32,
    /// The value is in a block of its own, and `offset` counts from there.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub apart: bool,
    /// In a program file or a game's data: how sure the offset is, `sure` or `lead`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<String>,
    /// Why it is only a lead: `outside` the type, out of `order`, `shared` with another field,
    /// `unconfirmed` because the size of the type is not known, or the `name` of the field or its
    /// type is not certain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doubt: Option<String>,
    /// The entry describes a part of the field beside it, such as the elements of a list.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub part: bool,
    /// RVA of the entry, of the call that hands the field over, or in a game's data of the
    /// small function that told the place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u32>,
}

/// One function that a type lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSeen {
    /// Its name.
    pub name: String,
    /// Which of the type's lists it is on, as a place in [`LayoutSeen::type_functions`].
    pub list: usize,
    /// What it takes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<ParameterSeen>,
    /// The kind of its result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// RVA of its native code. It takes the object, a script frame and a place for the
    /// result, and not its parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    /// The member that it returns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns: Option<MemberSeen>,
}

/// One parameter of a function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParameterSeen {
    /// Its name; empty when not known.
    pub name: String,
    /// The kind of its value.
    pub kind: String,
}

/// A member that a function returned.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSeen {
    /// Offsets of the pointers that lead to it, the first one in the object.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub through: Vec<u32>,
    /// Its offset, in the object or in what the last pointer leads to.
    pub offset: u32,
    /// Its length.
    pub len: u32,
    /// The function returned the member as it is. Otherwise it worked its answer out from
    /// the member.
    pub exact: bool,
    /// Objects on which this was seen.
    pub objects: usize,
}

/// What an address of the running game is part of.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaceSeen {
    /// The address asked about. It means nothing once the game has ended.
    pub address: u64,
    /// The type of the object there; none when no known object covers the address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<String>,
    /// Bytes into that object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    /// The field there, or the function that returns the member, with `()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The kind of the field's value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Turns the list of types that [`find`](sledgehammer_emu::frozen::types::find) found into a
/// report, and looks up `addresses` in it. `base` is where the program was loaded.
#[must_use]
pub fn report(
    base: u64,
    build: &str,
    copied_by: &str,
    list: &TypeList,
    addresses: &[u64],
) -> FrozenTypes {
    let rva = |at: u64| at.wrapping_sub(base) as u32;
    let name = |kind: u64| list.name(kind).to_owned();
    let function = |f: &Function| FunctionSeen {
        name: f.name.clone(),
        list: f.list,
        parameters: f
            .parameters
            .iter()
            .map(|(parameter, kind)| ParameterSeen {
                name: parameter.clone(),
                kind: name(*kind),
            })
            .collect(),
        result: f.result.map(name),
        rva: f.code.map(rva),
        returns: f.member.as_ref().map(member),
    };
    let mut types: Vec<TypeSeen> = list
        .types
        .values()
        .map(|t| TypeSeen {
            name: t.name.clone(),
            other_name: t.other_name.clone(),
            parent: t.parent.map(name),
            size: t.size,
            vtables: Vec::new(),
            objects: 0,
            fields: t
                .fields
                .iter()
                .map(|f| FieldSeen {
                    name: f.name.clone(),
                    offset: Some(f.offset),
                    kind: name(f.kind),
                    size: list.size(f.kind),
                    apart: f.apart,
                    ..FieldSeen::default()
                })
                .collect(),
            functions: Vec::new(),
            read_from: None,
        })
        .collect();
    let places: HashMap<u64, usize> = list.types.keys().copied().zip(0..).collect();
    for (table, of) in &list.tables {
        types[places[of]].vtables.push(rva(*table));
    }
    for (_, of) in &list.objects {
        types[places[of]].objects += 1;
    }
    for f in &list.functions {
        types[places[&f.owner]].functions.push(function(f));
    }
    types.sort_by(|a, b| (&a.name, &a.vtables).cmp(&(&b.name, &b.vtables)));
    FrozenTypes {
        schema: FROZEN_TYPES_SCHEMA.into(),
        build: build.into(),
        copied_by: copied_by.into(),
        layout: Some(layout(list, &rva)),
        types,
        places: addresses
            .iter()
            .map(|&address| {
                let found = list.place(address);
                PlaceSeen {
                    address,
                    of: found.as_ref().map(|p| name(p.of)),
                    offset: found.as_ref().map(|p| p.offset),
                    kind: found.as_ref().and_then(|p| p.kind).map(name),
                    name: found.and_then(|p| p.name),
                }
            })
            .collect(),
        functions: Vec::new(),
        values: Vec::new(),
        libraries: Vec::new(),
    }
}

fn member(m: &Member) -> MemberSeen {
    MemberSeen {
        through: m.through.clone(),
        offset: m.offset,
        len: m.len,
        exact: m.exact,
        objects: m.objects,
    }
}

fn layout(list: &TypeList, rva: &dyn Fn(u64) -> u32) -> LayoutSeen {
    let l = &list.layout;
    let (code, number, tables) = match &l.function_code {
        Some(Code::Address(at)) => (Some(*at), None, Vec::new()),
        Some(Code::Number(at, tables)) => (None, Some(*at), tables.clone()),
        None => (None, None, Vec::new()),
    };
    LayoutSeen {
        type_function: l.type_function,
        exact_type_function: l.exact_type_function,
        list: match l.list {
            Shape::RoomCount => "room_count",
            Shape::CountRoom => "count_room",
            Shape::Ends => "ends",
        }
        .into(),
        type_name: l.type_name,
        type_other_name: l.other_name,
        type_parent: l.parent,
        type_size: l.size,
        type_fields: l.fields,
        type_functions: l.functions.clone(),
        field_owner: l.field_owner,
        field_name: l.field_name,
        field_kind: l.field_kind,
        field_offset: l.field_offset,
        field_apart: l.field_apart,
        function: (!list.functions.is_empty()).then(|| FunctionLayout {
            owner: l.function_owner,
            name: l.function_name,
            result: l.function_result,
            parameters: l.function_parameters,
            code,
            number,
            tables: tables
                .into_iter()
                .map(|table| if table == 0 { 0 } else { rva(table) })
                .collect(),
        }),
    }
}

/// Lines shown for one text that was searched for.
const SHOWN: usize = 40;

/// The report in words, for the person at the PC, with everything whose name holds one of
/// the texts in `find`.
#[must_use]
pub fn summary(report: &FrozenTypes, find: &[String]) -> String {
    let mut out = String::new();
    let types = &report.types;
    let fields: usize = types.iter().map(|t| t.fields.len()).sum();
    let unnamed = types
        .iter()
        .flat_map(|t| &t.fields)
        .filter(|f| f.name.is_empty())
        .count();
    let objects: usize = types.iter().map(|t| t.objects).sum();
    let _ = writeln!(
        out,
        "{} types with {fields} fields ({unnamed} without a name), {objects} objects",
        types.len()
    );
    let functions = || types.iter().flat_map(|t| &t.functions);
    let members = || functions().filter_map(|f| f.returns.as_ref());
    let _ = writeln!(
        out,
        "{} functions, {} with native code; {} return a member as it is, {} work something out \
         from one",
        functions().count(),
        functions().filter(|f| f.rva.is_some()).count(),
        members().filter(|m| m.exact).count(),
        members().filter(|m| !m.exact).count(),
    );
    for place in &report.places {
        let _ = write!(out, "\n0x{:X} is ", place.address);
        let _ = match (&place.of, place.offset, &place.name) {
            (Some(of), Some(offset), Some(name)) => {
                let kind = place.kind.as_deref().map(|k| format!(", {k}"));
                writeln!(
                    out,
                    "{of} +0x{offset:X}: {name}{}",
                    kind.unwrap_or_default()
                )
            }
            (Some(of), Some(offset), None) => {
                writeln!(out, "{of} +0x{offset:X}, which has no name")
            }
            _ => writeln!(out, "in no object of a known type"),
        };
    }
    for text in find {
        show(&mut out, text, &matching(types, text));
    }
    let _ = writeln!(
        out,
        "\nThe names are the game's own. Which place each belongs to was worked out in a frozen \
         copy: look at a value in the running game before you rely on it."
    );
    out
}

/// Writes the lines that were found for one text.
pub(crate) fn show(out: &mut String, text: &str, found: &[String]) {
    let _ = writeln!(out, "\n\"{text}\": {}", found.len());
    for line in found.iter().take(SHOWN) {
        let _ = writeln!(out, "  {line}");
    }
    if found.len() > SHOWN {
        let _ = writeln!(out, "  and {} more in the report", found.len() - SHOWN);
    }
}

/// A line for every type, field and function whose name holds `text`, in any case.
fn matching(types: &[TypeSeen], text: &str) -> Vec<String> {
    let text = text.to_ascii_lowercase();
    let holds = |name: &str| name.to_ascii_lowercase().contains(&text);
    let mut out = Vec::new();
    for t in types {
        if holds(&t.name) || t.other_name.as_deref().is_some_and(holds) {
            let parent = t.parent.as_deref().map(|p| format!(" extends {p}"));
            out.push(format!(
                "{}{}, 0x{:X} bytes, {} objects",
                t.name,
                parent.unwrap_or_default(),
                t.size,
                t.objects
            ));
        }
        for f in t.fields.iter().filter(|f| holds(&f.name)) {
            let apart = if f.apart { " of its own block" } else { "" };
            out.push(format!(
                "{} +0x{:X}{apart}: {}, {}",
                t.name,
                f.offset.unwrap_or(0),
                f.name,
                f.kind
            ));
        }
        for f in t.functions.iter().filter(|f| holds(&f.name)) {
            out.push(function_line(t, f));
        }
    }
    out
}

fn function_line(t: &TypeSeen, f: &FunctionSeen) -> String {
    let takes: Vec<&str> = f.parameters.iter().map(|p| p.kind.as_str()).collect();
    let mut line = format!("{}.{}({})", t.name, f.name, takes.join(", "));
    if let Some(result) = &f.result {
        let _ = write!(line, " -> {result}");
    }
    if let Some(rva) = f.rva {
        let _ = write!(line, ", code at 0x{rva:X}");
    }
    if let Some(member) = &f.returns {
        let how = if member.exact {
            "returns"
        } else {
            "works its answer out from"
        };
        let _ = write!(line, ", {how} ");
        for pointer in &member.through {
            let _ = write!(line, "+0x{pointer:X} -> ");
        }
        let _ = write!(line, "+0x{:X}", member.offset);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_emu::frozen::types::{Field, Kind, Layout, Type};

    const BASE: u64 = 0x1_4000_0000;
    const THING: u64 = 0x2_0000_1000;
    const FIGHTER: u64 = 0x2_0000_2000;
    const WHOLE: u64 = 0x2_0000_3000;
    const OBJECT: u64 = 0x2_0000_8000;

    /// Two types, one object, and a function that returns a member which is on no list of
    /// fields.
    fn list() -> TypeList {
        let field = |name: &str, offset| Field {
            name: name.into(),
            offset,
            kind: WHOLE,
            apart: false,
        };
        let thing = Type {
            name: "Thing".into(),
            size: 0x10,
            fields: vec![field("serial", 8)],
            ..Type::default()
        };
        let fighter = Type {
            name: "Fighter".into(),
            other_name: Some("fighter_script".into()),
            parent: Some(THING),
            size: 0x40,
            fields: vec![field("health", 0x18), field("", 0x1C)],
        };
        let whole = Kind {
            name: "Uint32".into(),
            size: 4,
            inner: None,
        };
        let get = Function {
            owner: FIGHTER,
            list: 0,
            name: "GetArmor".into(),
            result: Some(WHOLE),
            parameters: Vec::new(),
            code: Some(BASE + 0x1480),
            member: Some(Member {
                through: vec![0x38],
                offset: 0x18,
                len: 4,
                exact: true,
                objects: 6,
            }),
        };
        let set = Function {
            name: "SetArmor".into(),
            result: None,
            parameters: vec![("amount".into(), WHOLE)],
            code: None,
            member: None,
            ..get.clone()
        };
        TypeList {
            types: [(THING, thing), (FIGHTER, fighter)].into(),
            kinds: [(WHOLE, whole)].into(),
            tables: [(BASE + 0x11040, FIGHTER)].into(),
            functions: vec![get, set],
            objects: vec![(OBJECT, FIGHTER)],
            layout: Layout {
                functions: vec![0x48],
                function_code: Some(Code::Number(8, vec![BASE + 0x21000])),
                ..Layout::default()
            },
        }
    }

    #[test]
    fn a_report_names_types_fields_functions_and_addresses() {
        let report = report(
            BASE,
            "abc",
            "clone",
            &list(),
            &[OBJECT + 0x18, OBJECT + 0x40],
        );
        let [fighter, thing] = &report.types[..] else {
            panic!("two types, by name");
        };
        assert_eq!((thing.name.as_str(), thing.objects), ("Thing", 0));
        assert_eq!(fighter.parent.as_deref(), Some("Thing"));
        assert_eq!((&fighter.vtables[..], fighter.objects), (&[0x11040][..], 1));
        assert_eq!(fighter.fields[0].kind, "Uint32");
        let get = &fighter.functions[0];
        assert_eq!(get.rva, Some(0x1480));
        assert_eq!(get.returns.as_ref().map(|m| m.offset), Some(0x18));
        let function = report.layout.as_ref().unwrap().function.as_ref().unwrap();
        assert_eq!(
            (function.number, &function.tables[..]),
            (Some(8), &[0x21000][..])
        );
        assert_eq!(
            report.places,
            [
                PlaceSeen {
                    address: OBJECT + 0x18,
                    of: Some("Fighter".into()),
                    offset: Some(0x18),
                    name: Some("health".into()),
                    kind: Some("Uint32".into()),
                },
                PlaceSeen {
                    address: OBJECT + 0x40,
                    ..PlaceSeen::default()
                },
            ]
        );
        let text = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<FrozenTypes>(&text).unwrap(), report);
    }

    #[test]
    fn the_summary_shows_what_was_searched_for() {
        let report = report(BASE, "abc", "clone", &list(), &[OBJECT + 0x18, 4]);
        let find = ["ARMOR", "script", "heal", "nothing"].map(String::from);
        let text = summary(&report, &find);
        for line in [
            "2 types with 3 fields (1 without a name), 1 objects",
            "0x200008018 is Fighter +0x18: health, Uint32",
            "0x4 is in no object of a known type",
            "  Fighter.GetArmor() -> Uint32, code at 0x1480, returns +0x38 -> +0x18",
            "  Fighter.SetArmor(Uint32)",
            "  Fighter extends Thing, 0x40 bytes, 1 objects",
            "  Fighter +0x18: health, Uint32",
            "\"nothing\": 0",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }
}
