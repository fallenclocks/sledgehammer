//! The report of the lists of types in a program file. It has the schema of
//! [`frozen_types`](crate::frozen_types), and says for each type where it was read and for
//! each field how sure its place is.

use std::fmt::Write as _;

use sledgehammer_index::type_list::{Doubt, Grade, Member, ProgramTypes, Source};

use crate::frozen_types::{
    show, FieldSeen, FrozenTypes, LibrarySeen, NamedCode, ReadFrom, TypeSeen, ValuesSeen,
    FROZEN_TYPES_SCHEMA,
};

/// Read the same file-only report for the folder workflow and the types CLI.
#[must_use]
pub fn from_image(
    image: &sledgehammer_scan::PeImage<'_>,
    build: &str,
    tell: &dyn Fn(String),
) -> FrozenTypes {
    report(build, sledgehammer_index::type_list::read(image, tell))
}

/// Turns what [`read`](sledgehammer_index::type_list::read) found into a report.
#[must_use]
pub fn report(build: &str, found: ProgramTypes) -> FrozenTypes {
    let types = found.types.into_iter().map(|t| TypeSeen {
        name: t.name.unwrap_or_default(),
        parent: t.parent,
        size: t.size.unwrap_or(0),
        fields: t.members.into_iter().map(field).collect(),
        read_from: Some(read_from(t.source, t.record)),
        ..TypeSeen::default()
    });
    let functions = found.functions.into_iter().map(|f| NamedCode {
        name: f.name,
        rva: f.code,
        at: f.at,
    });
    let values = found.values.into_iter().map(|v| ValuesSeen {
        name: v.name,
        values: v.values,
        read_from: read_from(v.source, None),
    });
    let libraries = found.libraries.into_iter().map(|l| LibrarySeen {
        name: l.library.into(),
        unnamed: l.types.iter().filter(|t| t.name.is_none()).count(),
        fields: l.types.iter().map(|t| t.members.len()).sum(),
        types: l.types.into_iter().filter_map(|t| t.name).collect(),
    });
    FrozenTypes {
        libraries: libraries.collect(),
        schema: FROZEN_TYPES_SCHEMA.into(),
        build: build.into(),
        copied_by: "file".into(),
        layout: None,
        types: types.collect(),
        places: Vec::new(),
        functions: functions.collect(),
        values: values.collect(),
    }
}

fn read_from(source: Source, record: Option<u32>) -> ReadFrom {
    let (from, rva) = match source {
        Source::Data(at) => ("data", at),
        Source::Code(at) => ("code", at),
    };
    ReadFrom {
        from: from.into(),
        rva,
        record,
    }
}

fn field(m: Member) -> FieldSeen {
    let grade = match m.grade {
        Grade::Sure => "sure",
        Grade::Lead => "lead",
    };
    let doubt = m.doubt.map(|doubt| match doubt {
        Doubt::Outside => "outside",
        Doubt::Order => "order",
        Doubt::Shared => "shared",
        Doubt::Unconfirmed => "unconfirmed",
        Doubt::Name => "name",
    });
    FieldSeen {
        name: m.name,
        other_names: m.other_names,
        offset: m.offset,
        bit: m.bit,
        kind: m.kind.unwrap_or_default(),
        grade: Some(grade.into()),
        doubt: doubt.map(Into::into),
        part: m.part,
        at: Some(m.at),
        ..FieldSeen::default()
    }
}

/// How much was found, without a single name: a line for each number.
#[must_use]
pub fn counts(report: &FrozenTypes) -> String {
    let mut out = String::new();
    for from in ["data", "code"] {
        let here = |r: &ReadFrom| r.from == from;
        let types: Vec<&TypeSeen> = report
            .types
            .iter()
            .filter(|t| t.read_from.as_ref().is_some_and(here))
            .collect();
        let fields = || types.iter().flat_map(|t| &t.fields);
        let doubt = |d: &str| fields().filter(|f| f.doubt.as_deref() == Some(d)).count();
        let values: Vec<&ValuesSeen> = report
            .values
            .iter()
            .filter(|v| here(&v.read_from))
            .collect();
        for (what, count) in [
            ("types", types.len()),
            (
                "types with a name",
                types.iter().filter(|t| !t.name.is_empty()).count(),
            ),
            (
                "types with a size",
                types.iter().filter(|t| t.size > 0).count(),
            ),
            (
                "types with a parent",
                types.iter().filter(|t| t.parent.is_some()).count(),
            ),
            (
                "types with fields",
                types.iter().filter(|t| !t.fields.is_empty()).count(),
            ),
            ("fields", fields().count()),
            (
                "fields with a sure place",
                fields().filter(|f| is_sure(f)).count(),
            ),
            ("leads without a size", doubt("unconfirmed")),
            ("leads outside the type", doubt("outside")),
            ("leads out of order", doubt("order")),
            ("leads that share a place", doubt("shared")),
            ("leads with a doubtful name", doubt("name")),
            ("parts of a field", fields().filter(|f| f.part).count()),
            (
                "fields without a place",
                fields().filter(|f| f.offset.is_none()).count(),
            ),
            (
                "fields with a bit",
                fields().filter(|f| f.bit.is_some()).count(),
            ),
            (
                "fields with a kind",
                fields().filter(|f| !f.kind.is_empty()).count(),
            ),
            (
                "fields with other names",
                fields().filter(|f| !f.other_names.is_empty()).count(),
            ),
            ("lists of values", values.len()),
            ("values", values.iter().map(|v| v.values.len()).sum()),
        ] {
            let _ = writeln!(out, "{from}: {what}: {count}");
        }
    }
    let _ = writeln!(out, "data: named functions: {}", report.functions.len());
    for l in &report.libraries {
        let types = l.types.len() + l.unnamed;
        let _ = writeln!(out, "left out, of {}: types: {types}", l.name);
        let _ = writeln!(out, "left out, of {}: fields: {}", l.name, l.fields);
    }
    out
}

fn is_sure(f: &FieldSeen) -> bool {
    f.grade.as_deref() == Some("sure")
}

/// The report in words, with everything whose name holds one of the texts in `find`.
#[must_use]
pub fn summary(report: &FrozenTypes, find: &[String]) -> String {
    let mut out = String::new();
    let fields = || report.types.iter().flat_map(|t| &t.fields);
    let _ = writeln!(
        out,
        "{} types with {} fields, {} of them with a sure place; {} named functions, {} lists of \
         values",
        report.types.len(),
        fields().count(),
        fields().filter(|f| is_sure(f)).count(),
        report.functions.len(),
        report.values.len(),
    );
    for l in &report.libraries {
        let _ = writeln!(
            out,
            "Left out: {} types with {} fields of {}, a library that the program carries",
            l.types.len() + l.unnamed,
            l.fields,
            l.name,
        );
    }
    for text in find {
        show(&mut out, text, &matching(report, text));
    }
    let _ = writeln!(
        out,
        "\nThe names are the game's own. Which place each belongs to was worked out from the \
         {}: look at a value in the running game before you rely on it.",
        match report.copied_by.as_str() {
            "data" => "game's data",
            _ => "program file",
        }
    );
    out
}

/// A line for every type, field, value and function whose name holds `text`, in any case.
fn matching(report: &FrozenTypes, text: &str) -> Vec<String> {
    let text = text.to_ascii_lowercase();
    let holds = |name: &str| name.to_ascii_lowercase().contains(&text);
    let mut out = Vec::new();
    for t in &report.types {
        let name = if t.name.is_empty() {
            "a type without a name"
        } else {
            &t.name
        };
        if holds(&t.name) {
            let mut line = name.to_owned();
            if let Some(parent) = &t.parent {
                let _ = write!(line, " extends {parent}");
            }
            match t.size {
                0 => line.push_str(", size not known"),
                size => _ = write!(line, ", 0x{size:X} bytes"),
            }
            out.push(line);
        }
        for f in &t.fields {
            if !holds(&f.name) && !f.other_names.iter().any(|n| holds(n)) {
                continue;
            }
            let mut line = name.to_owned();
            match f.offset {
                Some(offset) => _ = write!(line, " +0x{offset:X}"),
                None => line.push_str(" at a place that is not known"),
            }
            if let Some(bit) = f.bit {
                let _ = write!(line, " bit {bit}");
            }
            let _ = write!(line, ": {}", f.name);
            if !f.other_names.is_empty() {
                let _ = write!(line, " ({})", f.other_names.join(", "));
            }
            if !f.kind.is_empty() {
                let _ = write!(line, ", kind {}", f.kind);
            }
            match (&f.doubt, f.part) {
                (_, true) => line.push_str(", part of the field beside it"),
                (Some(doubt), _) => _ = write!(line, ", only a lead: {doubt}"),
                (None, _) if !is_sure(f) => line.push_str(", only a lead"),
                _ => {}
            }
            out.push(line);
        }
    }
    for list in &report.values {
        let name = list.name.as_deref().unwrap_or("a list of values");
        for (value, number) in list.values.iter().filter(|v| holds(&v.0)) {
            out.push(format!("{name}: {value} = {number}"));
        }
    }
    for f in report.functions.iter().filter(|f| holds(&f.name)) {
        out.push(format!("{}(), code at 0x{:X}", f.name, f.rva));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_index::type_list::{LibraryTypes, NamedFunction, ProgramType, Values};

    fn found() -> ProgramTypes {
        let member = |name: &str, offset, doubt: Option<Doubt>| Member {
            name: name.into(),
            other_names: vec![format!("m_{name}")],
            offset,
            bit: None,
            kind: Some("7".into()),
            grade: if doubt.is_none() && offset.is_some() {
                Grade::Sure
            } else {
                Grade::Lead
            },
            doubt,
            part: offset.is_none(),
            at: 0x3000,
        };
        ProgramTypes {
            types: vec![ProgramType {
                name: Some("Fighter".into()),
                parent: Some("Thing".into()),
                parent_record: None,
                size: Some(0x40),
                members: vec![
                    member("health", Some(0x18), None),
                    member("armor", Some(0x50), Some(Doubt::Outside)),
                    member("healthParts", None, None),
                ],
                record: Some(0x5000),
                source: Source::Data(0x4000),
            }],
            values: vec![Values {
                name: Some("Difficulty".into()),
                values: vec![("Hard".into(), 2)],
                source: Source::Code(0x1000),
            }],
            functions: vec![NamedFunction {
                name: "HealAll".into(),
                code: 0x1200,
                at: 0x6000,
            }],
            function_tables: Vec::new(),
            libraries: Vec::new(),
        }
    }

    #[test]
    fn what_a_library_brought_is_counted_and_not_listed() {
        let mut found = found();
        let theirs = ProgramType {
            name: Some("CMS_Receipt".into()),
            ..found.types[0].clone()
        };
        let unnamed = ProgramType {
            name: None,
            ..theirs.clone()
        };
        found.libraries.push(LibraryTypes {
            library: "OpenSSL",
            types: vec![theirs, unnamed],
        });
        let report = report("abc", found);
        assert_eq!(report.types.len(), 1);
        assert_eq!(report.libraries[0].types, ["CMS_Receipt"]);
        let text = summary(&report, &["health".into()]);
        assert!(
            text.contains("\nLeft out: 2 types with 6 fields of OpenSSL,"),
            "{text}"
        );
        assert_eq!(text.matches("+0x18: health").count(), 1, "{text}");
        assert!(counts(&report).contains("left out, of OpenSSL: types: 2\n"));
    }

    #[test]
    fn a_report_says_where_and_how_sure() {
        let report = report("abc", found());
        let text = serde_json::to_string(&report).unwrap();
        assert_eq!(serde_json::from_str::<FrozenTypes>(&text).unwrap(), report);
        let read = report.types[0].read_from.as_ref().unwrap();
        assert_eq!(
            (read.from.as_str(), read.rva, read.record),
            ("data", 0x4000, Some(0x5000))
        );
        let grades: Vec<_> = report.types[0]
            .fields
            .iter()
            .map(|f| (f.grade.as_deref(), f.doubt.as_deref()))
            .collect();
        let lead = Some("lead");
        assert_eq!(
            grades,
            [(Some("sure"), None), (lead, Some("outside")), (lead, None)]
        );
        assert!(!text.contains("\"layout\""), "a file has no layout to show");
    }

    #[test]
    fn the_summary_marks_leads_and_parts() {
        let report = report("abc", found());
        let text = summary(&report, &["HEAL", "armor", "hard"].map(String::from));
        for line in [
            "1 types with 3 fields, 1 of them with a sure place; 1 named functions, 1 lists of values",
            "  Fighter +0x18: health (m_health), kind 7",
            "  Fighter +0x50: armor (m_armor), kind 7, only a lead: outside",
            "  Fighter at a place that is not known: healthParts (m_healthParts), kind 7, part of the field beside it",
            "  Difficulty: Hard = 2",
            "  HealAll(), code at 0x1200",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
    }

    #[test]
    fn counts_hold_no_names() {
        let text = counts(&report("abc", found()));
        for line in [
            "data: types: 1",
            "data: fields with a sure place: 1",
            "data: leads outside the type: 1",
            "data: named functions: 1",
            "code: values: 1",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        for name in [
            "Fighter",
            "Thing",
            "health",
            "armor",
            "Difficulty",
            "Hard",
            "HealAll",
        ] {
            assert!(!text.contains(name), "{name}\n{text}");
        }
    }
}
