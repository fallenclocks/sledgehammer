//! The lists as a report with the schema of [`frozen_types`](crate::frozen_types).

use std::collections::HashMap;
use std::fmt::Write as _;

use super::{Found, Type};
use crate::frozen_types::{FieldSeen, FrozenTypes, TypeSeen, FROZEN_TYPES_SCHEMA};

/// Turns what [`find`](super::find) found into a report.
#[must_use]
pub fn report(build: &str, found: Vec<Found>) -> FrozenTypes {
    let mut types: Vec<TypeSeen> = found.into_iter().flat_map(|f| f.types).map(seen).collect();
    types.sort_by(|a, b| (&a.name, a.size).cmp(&(&b.name, b.size)));
    FrozenTypes {
        schema: FROZEN_TYPES_SCHEMA.into(),
        build: build.into(),
        copied_by: "data".into(),
        layout: None,
        types,
        places: Vec::new(),
        functions: Vec::new(),
        values: Vec::new(),
        libraries: Vec::new(),
    }
}

fn seen(t: Type) -> TypeSeen {
    let mut at: HashMap<u32, usize> = HashMap::new();
    for place in t.members.iter().filter_map(|m| m.place) {
        *at.entry(place).or_default() += 1;
    }
    let mut fields: Vec<FieldSeen> = (t.members.into_iter())
        .map(|m| {
            let doubt = match m.place {
                Some(place) if t.size == 0 => Some((place, "unconfirmed")),
                Some(place) if place >= t.size => Some((place, "outside")),
                Some(place) if at[&place] > 1 => Some((place, "shared")),
                _ => None,
            };
            let sure = m.place.is_some() && doubt.is_none();
            FieldSeen {
                name: m.name,
                offset: m.place,
                kind: m.kind.unwrap_or_default(),
                size: m.kind_size,
                grade: Some(if sure { "sure" } else { "lead" }.into()),
                doubt: doubt.map(|d| d.1.into()),
                at: m.getter,
                ..FieldSeen::default()
            }
        })
        .collect();
    fields.sort_by(|a, b| {
        let key = |f: &FieldSeen| (f.offset.is_none(), f.offset);
        key(a).cmp(&key(b)).then_with(|| a.name.cmp(&b.name))
    });
    TypeSeen {
        name: t.name,
        size: t.size,
        fields,
        ..TypeSeen::default()
    }
}

/// How much was found, without a single name: a line for each number.
#[must_use]
pub fn counts(report: &FrozenTypes) -> String {
    let fields = || report.types.iter().flat_map(|t| &t.fields);
    let doubt = |d: &str| fields().filter(|f| f.doubt.as_deref() == Some(d)).count();
    let placed = || fields().filter(|f| f.offset.is_some());
    let mut out = String::new();
    for (what, count) in [
        ("types", report.types.len()),
        (
            "types with a size",
            report.types.iter().filter(|t| t.size > 0).count(),
        ),
        ("fields", fields().count()),
        ("fields with a place", placed().count()),
        (
            "fields with a name and a sure place",
            fields()
                .filter(|f| is_known(&f.name) && f.grade.as_deref() == Some("sure"))
                .count(),
        ),
        (
            "places that a small function told",
            fields().filter(|f| f.at.is_some()).count(),
        ),
        ("leads outside the type", doubt("outside")),
        ("leads that share a place", doubt("shared")),
        ("leads without a size", doubt("unconfirmed")),
        (
            "fields without a place",
            fields().filter(|f| f.offset.is_none()).count(),
        ),
        (
            "fields without a name",
            fields().filter(|f| !is_known(&f.name)).count(),
        ),
        (
            "types without a name",
            report.types.iter().filter(|t| !is_known(&t.name)).count(),
        ),
        (
            "fields with a kind",
            fields().filter(|f| !f.kind.is_empty()).count(),
        ),
    ] {
        let _ = writeln!(out, "{what}: {count}");
    }
    out
}

/// Whether a name was found, and not only its hash.
fn is_known(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('#')
}
