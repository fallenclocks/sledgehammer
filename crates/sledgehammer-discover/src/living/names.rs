//! Names that a person gave to values of a map, for an address library.
//!
//! The file says which kind is a resident and where in it the name, the home or the opinion
//! stands. It moves to the next version of the game with what [`super::carry`] found, and
//! becomes IDs of a table with the code that uses each value.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sledgehammer_index::classes::{Classes, MemberSite};
use sledgehammer_index::discover::{decorate_type_name, propose_field_signature};
use sledgehammer_scan::{PeImage, Rva, Signature};

use super::carry::Carried;
use super::map::Map;
use super::review::Decisions;

/// Schema of [`Names`].
pub const NAMES_SCHEMA: &str = "sledgehammer.living-world-names/1";
/// Signatures of one value. Each is in another function.
const SIGNATURES: usize = 3;
/// Places in the code that are tried for them.
const TRIED: usize = 60;

/// What is named in a map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Names {
    /// Always [`NAMES_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the program file of the map.
    pub build: String,
    /// The kinds, by the name of the type.
    pub kinds: BTreeMap<String, NamedKind>,
    /// IDs that were not found in this version.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub lost: BTreeSet<String>,
}

/// A kind with a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedKind {
    /// Its place in the map.
    pub kind: usize,
    /// Its values by their ID, such as `resident.opinion`.
    pub values: BTreeMap<String, NamedValue>,
}

/// A value with a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedValue {
    /// Bytes from the start of the object.
    pub offset: u32,
    /// What it is.
    #[serde(rename = "type")]
    pub value: ValueType,
    /// A few words for people who make mods.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// It was found again in this version, but not surely. Look at it, then take this out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub check: bool,
}

/// The type of a value, as address libraries call it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(missing_docs)]
pub enum ValueType {
    I8,
    U8,
    I16,
    U16,
    I32,
    U32,
    I64,
    U64,
    F32,
    F64,
    Bool,
    Ptr,
}

impl ValueType {
    /// Its size in bytes.
    pub(crate) const fn size(self) -> u8 {
        match self {
            Self::I8 | Self::U8 | Self::Bool => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 | Self::Ptr => 8,
        }
    }
}

impl Names {
    /// Whether the names fit the map.
    ///
    /// # Errors
    /// Says which one does not.
    pub fn check(&self, map: &Map) -> Result<(), String> {
        if self.schema != NAMES_SCHEMA {
            return Err(format!("not a {NAMES_SCHEMA} file"));
        }
        if self.build != map.build {
            return Err("the names belong to another version than the map".into());
        }
        let mut seen = BTreeSet::new();
        for (name, named) in &self.kinds {
            let kind = map.kinds.get(named.kind);
            let kind = kind.ok_or(format!("{name}: the map has no kind {}", named.kind))?;
            for (id, value) in &named.values {
                if !seen.insert(id) {
                    return Err(format!("{id} is there twice"));
                }
                if value.offset as usize >= kind.size {
                    return Err(format!("{id} is outside of {name}"));
                }
            }
        }
        Ok(())
    }

    /// The names in the next version, where `carried` found their values or `answers` tells
    /// their place.
    #[must_use]
    pub fn carry(&self, carried: &Carried, new: &Map, answers: &Decisions) -> Self {
        let mut out = Self {
            schema: NAMES_SCHEMA.into(),
            build: new.build.clone(),
            kinds: BTreeMap::new(),
            lost: self.lost.clone(),
        };
        for (name, named) in &self.kinds {
            let moved = carried.kinds.iter().find(|m| m.from == named.kind);
            let mut values = BTreeMap::new();
            for (id, value) in &named.values {
                let field = moved.and_then(|m| m.fields.iter().find(|f| f.from == value.offset));
                if let (Some(_), Some(&offset)) = (moved, answers.values.get(id)) {
                    let value = NamedValue {
                        offset,
                        ..value.clone()
                    };
                    values.insert(id.clone(), value);
                    continue;
                }
                let (Some(moved), Some(field)) = (moved, field) else {
                    out.lost.insert(id.clone());
                    continue;
                };
                let value = NamedValue {
                    offset: field.to,
                    check: value.check || !moved.sure || !moved.kept(field),
                    ..value.clone()
                };
                values.insert(id.clone(), value);
            }
            if let Some(moved) = moved {
                let kind = moved.to;
                out.kinds.insert(name.clone(), NamedKind { kind, values });
            }
        }
        out
    }

    /// The IDs of all values, for the address library of `game`, with what to know about them.
    #[must_use]
    pub fn table(&self, map: &Map, image: &PeImage<'_>, classes: &Classes, game: &str) -> Table {
        let mut table = Table::default();
        let (mut ids, mut offsets) = (BTreeMap::new(), BTreeMap::new());
        for (name, named) in &self.kinds {
            let kind = &map.kinds[named.kind];
            for (id, value) in &named.values {
                if value.check {
                    let why = "found again, but not surely: look at it first";
                    table.left_out.insert(id.clone(), why.into());
                    continue;
                }
                let class = kind.table.and_then(|t| u32::try_from(t).ok());
                let sites = class.map(|c| classes.member_sites(c, value.offset.into()));
                if let Some(width) = narrower(sites.as_deref().unwrap_or_default(), value.value) {
                    table.too_wide.insert(id.clone(), width);
                }
                let found = sites
                    .ok_or("its kind has no class in the program")
                    .and_then(|sites| signatures(image, &sites, value.offset));
                let signatures = found.unwrap_or_else(|why| {
                    table.this_version.insert(id.clone(), why.into());
                    Vec::new()
                });
                if signatures.len() == 1 {
                    table.single.insert(id.clone());
                }
                let entry = Entry {
                    kind: "field_offset",
                    description: value.description.clone(),
                    signatures,
                    field: Owner {
                        owner: decorate_type_name(name),
                        value: value.value,
                    },
                };
                ids.insert(id.clone(), entry);
                offsets.insert(id.clone(), format!("0x{:X}", value.offset));
            }
        }
        table.json = serde_json::json!({
            "format": 1,
            "game": game,
            "table_version": 1,
            "ids": ids,
            "builds": { (self.build.clone()): { "exe_version": "", "offsets": offsets } },
        });
        table
    }
}

/// IDs for an address library.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Table {
    /// The table, in the format of FableExt.
    pub json: serde_json::Value,
    /// IDs with one signature only. Nothing tells when an update leads it astray.
    pub single: BTreeSet<String>,
    /// IDs without a signature, with the reason. The offset is right for this version of the
    /// game. Only [`Names::carry`] can find it in another one.
    pub this_version: BTreeMap<String, String>,
    /// IDs whose type is larger than what the code uses there, in bytes. To write one would
    /// also change what stands next to it.
    pub too_wide: BTreeMap<String, u8>,
    /// IDs that are not in it, with the reason.
    pub left_out: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct Entry {
    kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    signatures: Vec<Signature>,
    field: Owner,
}

#[derive(Serialize)]
struct Owner {
    owner: String,
    #[serde(rename = "type")]
    value: ValueType,
}

/// The most bytes that code surely uses of a value, when its type has more.
fn narrower(sites: &[MemberSite], value: ValueType) -> Option<u8> {
    let sure = sites.iter().filter(|s| s.certain);
    let widest = sure.map(|s| s.width).max()?;
    (widest < value.size()).then_some(widest)
}

/// Signatures for the member at `offset` of the class with this table of functions, each in
/// another function. None when no code surely uses it.
pub(crate) fn field_signatures(
    image: &PeImage<'_>,
    classes: &Classes,
    table: u32,
    offset: u32,
) -> Vec<Signature> {
    let sites = classes.member_sites(table, offset.into());
    signatures(image, &sites, offset).unwrap_or_default()
}

/// Signatures of those `sites` that surely use the member at `offset` of a class.
fn signatures(
    image: &PeImage<'_>,
    sites: &[MemberSite],
    offset: u32,
) -> Result<Vec<Signature>, &'static str> {
    // The map shows that the class has this member, so the grade is not needed for that.
    let sure: Vec<_> = sites.iter().filter(|s| s.certain).collect();
    if sure.is_empty() {
        return Err(if sites.is_empty() {
            "no code was found that uses it"
        } else {
            "code that may use it was found, but not surely"
        });
    }
    let (mut found, mut functions) = (Vec::new(), BTreeSet::new());
    for site in sure.into_iter().take(TRIED) {
        if functions.contains(&site.function) {
            continue;
        }
        match propose_field_signature(image, Rva(site.at), offset) {
            Ok(signature) if !found.contains(&signature) => {
                functions.insert(site.function);
                found.push(signature);
                if found.len() == SIGNATURES {
                    break;
                }
            }
            // The reason can hold bytes of the game.
            Ok(_) | Err(_) => {}
        }
    }
    if found.is_empty() {
        return Err("no instruction that uses it can be told from others for sure");
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use sledgehammer_index::classes::Grade;

    use super::*;

    #[test]
    fn a_type_larger_than_what_the_code_uses_is_told() {
        let site = |width, certain| MemberSite {
            function: 0x1000,
            at: 0x1010,
            grade: Grade::Sure,
            certain,
            width,
        };
        let sites = [site(1, true), site(8, false)];
        assert_eq!(narrower(&sites, ValueType::I32), Some(1));
        assert_eq!(narrower(&sites, ValueType::Bool), None);
        assert_eq!(narrower(&[site(8, true)], ValueType::I32), None);
        assert_eq!(narrower(&[site(1, false)], ValueType::I32), None);
    }
}
