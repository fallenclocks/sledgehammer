//! CLI handler for `sledgehammer-discover self-names`.

use std::process::ExitCode;

use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::self_names::{learn, Doubt, Grade, Report, SelfName};

use super::{image, offer_to_book, print, read, write_pretty_json_atomic};

const SELF_NAMES_USAGE: &str = "\
Usage: sledgehammer-discover self-names <game.exe> [options]

Reads the names that the program gives its own functions. Many programs keep some of their
assertions and logs, and these often hand over the name of the function they stand in, with
the source file and the line. The file is only read, nothing is run.

A name is sure (right at least 95 times in 100) or a lead. A lead means: the function is the
one named, or the compiler built the code of the one named into it. The report says why.

Options:
  --find <text>         Show the functions with this in their name, their source file or the
                        functions they contain (repeatable)
  --out <report.json>   Write everything (sledgehammer.self-names/1); keep it private
  --book <names.json>   Offer the sure names to the game's name book, which is made if it is
                        missing
  --json                Print the report instead of a summary";

/// Lines shown for one `--find`.
const SHOWN: usize = 50;

pub(crate) fn run_self_names(args: &[String]) -> Result<ExitCode, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{SELF_NAMES_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let (mut exe, mut out, mut book, mut find, mut json) = (None, None, None, Vec::new(), false);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--json" => {
                json = true;
                continue;
            }
            "--out" => &mut out,
            "--book" => &mut book,
            "--find" => {
                find.push(args.next().ok_or("--find needs a text")?);
                continue;
            }
            flag if flag.starts_with("--") => {
                return Err(format!("self-names: unknown option '{flag}'"));
            }
            path => {
                if exe.replace(path).is_some() {
                    return Err("self-names takes one program file".into());
                }
                continue;
            }
        };
        *slot = Some(args.next().ok_or(format!("{arg} needs a path"))?);
    }
    let exe = exe.ok_or("self-names needs a program file")?;
    let bytes = read(exe)?;
    let sha256 = file_sha256(&bytes);
    let report = learn(&image(exe, &bytes)?, &sha256);
    if let Some(out) = out {
        write_pretty_json_atomic(out, &report)?;
    }
    let taken = book
        .map(|path| offer_to_book(path, &sha256, report.records()))
        .transpose()?;
    if json {
        print(&report)?;
        return Ok(ExitCode::SUCCESS);
    }
    summary(&report);
    for text in find {
        found(&report, text);
    }
    if let Some(out) = out {
        println!("report: {out}");
    }
    if let (Some(book), Some(taken)) = (book, taken) {
        println!("book: {book} ({taken} names taken)");
    }
    Ok(ExitCode::SUCCESS)
}

fn summary(report: &Report) {
    let sure = |n: &&SelfName| n.grade == Grade::Sure;
    let files: std::collections::BTreeSet<&str> = report
        .names
        .iter()
        .filter_map(|n| n.file.as_deref())
        .collect();
    println!(
        "{} sure names and {} leads from {} source files ({} functions looked at)",
        report.names.iter().filter(sure).count(),
        report.names.iter().filter(|n| !sure(n)).count(),
        files.len(),
        report.functions_seen,
    );
    if let Some(note) = &report.note {
        println!("{note}");
    }
}

fn found(report: &Report, text: &str) {
    let text = text.to_lowercase();
    let has = |t: &str| t.to_lowercase().contains(&text);
    let hits: Vec<&SelfName> = report
        .names
        .iter()
        .filter(|n| {
            has(&n.name)
                || n.file.as_deref().is_some_and(has)
                || n.contains.iter().any(|c| has(&c.name))
        })
        .collect();
    println!("\n{text}: {} functions", hits.len());
    for name in hits.iter().take(SHOWN) {
        println!("  {}", line(name));
    }
    if hits.len() > SHOWN {
        println!("  and {} more, see --out", hits.len() - SHOWN);
    }
}

/// One function in one line.
fn line(name: &SelfName) -> String {
    let mut out = format!("{:#010X}  ", name.function.0);
    match name.doubt {
        None => out.push_str(&name.name),
        Some(doubt) => {
            out.push_str(&format!("is or contains {} ({})", name.name, reason(doubt)));
        }
    }
    if let Some(file) = &name.file {
        // Only the end of the path: the rest is the same for the whole program.
        out.push_str("  ");
        out.push_str(file.rsplit(['/', '\\']).next().unwrap_or(file));
        if let Some(line) = name.line {
            out.push_str(&format!(":{line}"));
        }
    }
    if !name.contains.is_empty() {
        let names: Vec<&str> = name.contains.iter().map(|c| c.name.as_str()).collect();
        out.push_str(&format!("  contains {}", names.join(", ")));
    }
    out
}

const fn reason(doubt: Doubt) -> &'static str {
    match doubt {
        Doubt::SaidElsewhere => "other functions say this name, too",
        Doubt::SeveralNames => "it says several names of its own",
        Doubt::Destructor => "destructors are often built into others",
        Doubt::Header => "functions in headers are often built into others",
        Doubt::OutOfOrder => "it does not stand where its file would have it",
        Doubt::OtherClasses => "its neighbours are of other classes",
        Doubt::PlainWord => "one plain word may be a topic",
        Doubt::FewNames => "too few names like this one",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_discover::self_names::Contained;
    use sledgehammer_scan::Rva;

    #[test]
    fn a_line_says_what_is_sure_and_what_is_not() {
        let mut name = SelfName {
            function: Rva(0x1200),
            name: "Unit::Heal".into(),
            grade: Grade::Sure,
            doubt: None,
            file: Some(r"C:\game\unit.cpp".into()),
            line: Some(12),
            contains: vec![Contained {
                name: "Clamp".into(),
                file: None,
                line: None,
            }],
        };
        assert_eq!(
            line(&name),
            "0x00001200  Unit::Heal  unit.cpp:12  contains Clamp"
        );
        name.grade = Grade::Lead;
        name.doubt = Some(Doubt::SaidElsewhere);
        name.contains.clear();
        assert_eq!(
            line(&name),
            "0x00001200  is or contains Unit::Heal (other functions say this name, too)  \
             unit.cpp:12"
        );
    }

    #[test]
    fn sure_names_are_added_to_a_book_that_may_not_exist_yet() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("names.json");
        let path = path.to_str().unwrap();
        let sha256 = "ab".repeat(32);
        let name = |rva| SelfName {
            function: Rva(rva),
            name: format!("Unit::Heal{rva}"),
            grade: Grade::Sure,
            doubt: None,
            file: None,
            line: None,
            contains: Vec::new(),
        };
        let offer =
            |names: &[SelfName]| offer_to_book(path, &sha256, names.iter().map(SelfName::record));
        assert_eq!(offer(&[name(1)]), Ok(1));
        assert_eq!(offer(&[name(1), name(2)]), Ok(1));
        assert_eq!(offer(&[]), Ok(0));
        let other = offer_to_book(path, &"cd".repeat(32), []);
        assert!(other.unwrap_err().contains("another EXE build"));
    }

    #[test]
    fn wrong_arguments_are_refused() {
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|&a| a.to_owned()).collect();
            run_self_names(&args).unwrap_err()
        };
        assert!(run(&["--json"]).contains("needs a program file"));
        assert!(run(&["a.exe", "b.exe"]).contains("one program file"));
        assert!(run(&["a.exe", "--out"]).contains("needs a path"));
        assert!(run(&["a.exe", "--nothing"]).contains("unknown option"));
    }
}
