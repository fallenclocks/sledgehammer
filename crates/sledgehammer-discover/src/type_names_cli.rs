//! CLI handler for `sledgehammer-discover type-names`.

use std::fmt::Write as _;
use std::process::ExitCode;
use std::time::Instant;

use serde::Serialize;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_index::type_list;
use sledgehammer_index::type_names::{self, TypeNames, TYPE_NAMES_SCHEMA};

use super::{image, read};

const USAGE: &str = "\
Usage: sledgehammer-discover type-names <game.exe or .dll> [options]

Lists the names of types that a program holds, also those that stand only inside the names of
others, as in Handler<Player>. Where the engine keeps a list of its own types, it adds the
short name on that list, choices with their values, members with a small function that reads or
writes them, and the source function that pieces of code come from. Reads the file only and
runs nothing. For programs built by Microsoft's compiler with type information.

Options:
  --find <text>         Show everything with this in its name (repeatable)
  --counts              Print only how much was found, without any name. With --find, how much
                        for each text
  --out <report.json>   Write the whole list (sledgehammer.type-names/1); keep it private
  --json                Print the list instead of a summary";

/// Lines shown for each text.
const SHOWN: usize = 40;

#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    program: String,
    find: Vec<String>,
    counts: bool,
    out: Option<String>,
    json: bool,
}

#[derive(Serialize)]
struct Report<'a> {
    schema: &'static str,
    build: String,
    #[serde(flatten)]
    names: &'a TypeNames,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut request = Request::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => request.json = true,
            "--counts" => request.counts = true,
            "--find" | "--out" => {
                let value = args.next().filter(|v| !v.is_empty());
                let value = value.ok_or(format!("{arg} needs a value"))?.clone();
                if arg == "--out" {
                    request.out = Some(value);
                } else {
                    request.find.push(value);
                }
            }
            other if other.starts_with("--") => return Err(format!("unknown option '{other}'")),
            program if request.program.is_empty() => program.clone_into(&mut request.program),
            other => return Err(format!("unexpected '{other}'")),
        }
    }
    if request.program.is_empty() {
        return Err("which program? Give the path of its .exe or .dll".into());
    }
    if request.counts && request.json {
        return Err("--counts and --json exclude each other".into());
    }
    Ok(request)
}

pub(crate) fn run_type_names(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    parse(args)
        .and_then(|request| run(&request))
        .map_err(|e| format!("type-names: {e}"))
}

fn run(request: &Request) -> Result<ExitCode, String> {
    let start = Instant::now();
    let tell = |line| eprintln!("{:6.1} s  {line}", start.elapsed().as_secs_f32());
    let bytes = read(&request.program)?;
    let img = image(&request.program, &bytes)?;
    let lists = type_list::read(&img, &|_| {});
    let names = type_names::read(&img, &lists.values, &tell);
    if names.records == 0 {
        return Err("this program holds no names of types".into());
    }
    let report = Report {
        schema: TYPE_NAMES_SCHEMA,
        build: file_sha256(&bytes),
        names: &names,
    };
    // Printed first: a bad path must not cost the result.
    if request.json {
        super::print(&report)?;
    } else {
        print!("{}", summary(&names, &request.find, request.counts));
    }
    if let Some(path) = &request.out {
        let text = serde_json::to_string(&report).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(ExitCode::SUCCESS)
}

/// How much there is, and what fits each text of `find`: the lines, or only their number.
fn summary(names: &TypeNames, find: &[String], counts: bool) -> String {
    let both = names.registered.iter().filter(|r| r.type_name.is_some());
    let values: usize = names.choices.iter().map(|c| c.values.len()).sum();
    let mut out = String::new();
    for (what, count) in [
        ("records of types", names.records),
        ("records whose name was removed", names.nameless),
        ("types made by templates or inside functions", names.made),
        ("types with a plain name", names.types.len()),
        (
            "of these, only inside other names",
            names.types.iter().filter(|t| !t.record).count(),
        ),
        ("types on the engine's own list", names.registered.len()),
        ("of these, with their name in the source code", both.count()),
        ("choices", names.choices.len()),
        (
            "of these, with a name",
            names.choices.iter().filter(|c| c.name.is_some()).count(),
        ),
        ("values of choices", values),
        ("members with their place", names.members.len()),
        (
            "of these, with a name",
            names.members.iter().filter(|m| m.name.is_some()).count(),
        ),
        ("pieces of named functions", names.methods.len()),
    ] {
        let _ = writeln!(out, "{what}: {count}");
    }
    for text in find {
        let found = matching(names, text);
        if counts {
            let of = found.iter().map(|(what, l)| format!("{what} {}", l.len()));
            let _ = writeln!(out, "\"{text}\": {}", of.collect::<Vec<_>>().join(", "));
            continue;
        }
        let _ = writeln!(out, "\n\"{text}\"");
        for (what, lines) in found.iter().filter(|f| !f.1.is_empty()) {
            let _ = writeln!(out, "  {what}: {}", lines.len());
            for line in lines.iter().take(SHOWN) {
                let _ = writeln!(out, "    {line}");
            }
            if lines.len() > SHOWN {
                let _ = writeln!(out, "    and {} more in the report", lines.len() - SHOWN);
            }
        }
    }
    out
}

/// A line for everything whose name holds `text`, in any case, by kind.
fn matching(names: &TypeNames, text: &str) -> [(&'static str, Vec<String>); 5] {
    let text = text.to_ascii_lowercase();
    let holds = |name: &str| name.to_ascii_lowercase().contains(&text);
    let held = |name: &Option<String>| name.as_deref().is_some_and(holds);
    let types = names.types.iter().filter(|t| holds(&t.name)).map(|t| {
        let mut line = t.name.clone();
        for table in &t.tables {
            let _ = write!(line, ", class table 0x{table:X}");
        }
        line
    });
    let registered = names.registered.iter();
    let registered = registered.filter(|r| holds(&r.name) || held(&r.type_name));
    let registered = registered.map(|r| match &r.type_name {
        Some(name) => format!("{} is {name}", r.name),
        None => r.name.clone(),
    });
    let mut choices = Vec::new();
    for c in &names.choices {
        let name = c.name.as_deref().unwrap_or("a choice without a name");
        let all = held(&c.name);
        for (value, number) in c.values.iter().filter(|v| all || holds(&v.0)) {
            choices.push(format!("{name}: {value} = {number}"));
        }
    }
    let members = names.members.iter();
    let members = members.filter(|m| holds(&m.class) || held(&m.name));
    let members = members.map(|m| {
        let name = m.name.as_deref().unwrap_or("a member without a name");
        let of = if m.of.is_empty() {
            "of an unknown type"
        } else {
            &m.of
        };
        format!("{} +0x{:X}: {name}, {of}", m.class, m.offset)
    });
    let methods = names.methods.iter().filter(|m| holds(&m.method));
    let methods = methods.map(|m| format!("{}, code at 0x{:X}", m.method, m.code));
    [
        ("types", types.collect()),
        ("on the engine's list", registered.collect()),
        ("values", choices),
        ("members", members.collect()),
        ("functions", methods.collect()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_index::type_names::{
        Choices, MethodPart, NamedType, RegisteredType, TypedMember,
    };
    use sledgehammer_scan::type_name::Tag;

    fn names() -> TypeNames {
        TypeNames {
            records: 9,
            nameless: 2,
            made: 6,
            types: vec![NamedType {
                name: "game::PlayerWallet".into(),
                tag: Tag::Class,
                tables: vec![0x5000],
                record: true,
            }],
            registered: vec![RegisteredType {
                name: "Wallet".into(),
                type_name: Some("game::PlayerWallet".into()),
                gives: 0x1000,
                at: 0x1100,
            }],
            choices: vec![Choices {
                name: Some("Coin".into()),
                values: vec![("Silver".into(), 1), ("Gold".into(), 2)],
                code: 0x1200,
            }],
            members: vec![TypedMember {
                class: "game::PlayerWallet".into(),
                offset: 0x18,
                name: None,
                of: "int".into(),
                reads: vec![0x1300],
                writes: Vec::new(),
            }],
            methods: vec![MethodPart {
                method: "game::Shop::pay".into(),
                code: 0x1400,
            }],
        }
    }

    #[test]
    fn everything_with_a_text_in_its_name_is_shown() {
        let find = ["WALLET", "gold", "pay"].map(String::from);
        let text = summary(&names(), &find, false);
        for line in [
            "types with a plain name: 1",
            "    game::PlayerWallet, class table 0x5000",
            "    Wallet is game::PlayerWallet",
            "    Coin: Gold = 2",
            "    game::PlayerWallet +0x18: a member without a name, int",
            "    game::Shop::pay, code at 0x1400",
        ] {
            assert!(text.lines().any(|l| l == line), "{line}\n{text}");
        }
        assert!(!text.contains("Silver"));
    }

    #[test]
    fn counts_hold_no_names() {
        let text = summary(&names(), &["wallet".into()], true);
        let line = "\"wallet\": types 1, on the engine's list 1, values 0, members 1, functions 0";
        assert!(text.lines().any(|l| l == line), "{text}");
        for name in ["Wallet", "Coin", "Silver", "Shop"] {
            assert!(!text.contains(name), "{name}\n{text}");
        }
    }

    #[test]
    fn a_report_reads_back() {
        let names = names();
        let report = Report {
            schema: TYPE_NAMES_SCHEMA,
            build: "abc".into(),
            names: &names,
        };
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.contains(r#""tag":"class""#));
        assert_eq!(serde_json::from_str::<TypeNames>(&text).unwrap(), names);
    }

    #[test]
    fn a_request_names_one_program() {
        let args = |line: &str| -> Vec<String> { line.split(' ').map(str::to_owned).collect() };
        let request = parse(&args(
            "game.exe --find gold --find money --counts --out a.json",
        ));
        let request = request.unwrap();
        assert_eq!(request.find, ["gold", "money"]);
        assert!(request.counts && request.out.is_some());
        for bad in [
            "--counts",
            "a.exe b.exe",
            "a.exe --find",
            "a.exe --counts --json",
            "a.exe --names",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
