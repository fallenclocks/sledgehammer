//! CLI handlers for `sledgehammer-discover classes` and `who-uses`.

use std::process::ExitCode;

use sledgehammer_index::classes::{
    ClassReport, Classes, ClassesReport, Grade, MemberReport, MemberUsers, Question,
};
use sledgehammer_index::type_list;

use super::{image, parse_rva_token, read};

const CLASSES_USAGE: &str = "\
Usage: sledgehammer-discover classes <game.exe> [options]

Lists the classes of a program that comes without type names: what they derive from, sizes, members
and functions, with a grade for every statement. Classes and members get names when the
program has its own list of types, as `types <game.exe>` reads it. Reads the file only and
runs nothing.

Options:
  --find <text>         Show one class, by its name or label, such as \"vtable 0x48DA80\"
                        (repeatable)
  --no-names            Leave out every name, for a report that others may see or a blind test
  --out <report.json>   Write the whole list (sledgehammer.classes/1); keep it private
  --json                Print the list instead of a summary";

const USERS_USAGE: &str = "\
Usage: sledgehammer-discover who-uses <game.exe> --at <rva> [options]
       sledgehammer-discover who-uses <game.exe> --function <rva> --offset <offset> [options]
       sledgehammer-discover who-uses <game.exe> --member <Type.member> [options]

Tells which functions read or write the same member of the same class as one instruction:
who else changes the health that this code changes? Also shows the class and the members
around. Reads the file only and runs nothing.

Options:
  --at <rva>            An instruction that reads or writes the member, or the one right
                        after it, as a watchpoint reports it (repeatable)
  --function <rva>      The start of a function that uses the member
  --offset <offset>     With --function: the offset in its instruction, such as 0x1A8
  --member <name>       A member by its name in the program's own list of types, such as
                        Character.health (repeatable)
  --out <report.json>   Write the answers (sledgehammer.member-users/1); keep it private
  --json                Print the answers instead of a summary";

/// What the command line asked for.
#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    game: String,
    find: Vec<String>,
    questions: Vec<Question>,
    out: Option<String>,
    json: bool,
    no_names: bool,
}

fn parse(args: &[String], users: bool) -> Result<Request, String> {
    let mut request = Request::default();
    let (mut function, mut offset) = (None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" {
            request.json = true;
            continue;
        }
        if arg == "--no-names" && !users {
            request.no_names = true;
            continue;
        }
        if !arg.starts_with("--") {
            if !request.game.is_empty() {
                return Err(format!("unexpected '{arg}'"));
            }
            request.game.clone_from(arg);
            continue;
        }
        let value = args.next().ok_or(format!("{arg} needs a value"))?;
        match arg.as_str() {
            "--out" => request.out = Some(value.clone()),
            "--find" if !users && !value.is_empty() => request.find.push(value.to_lowercase()),
            "--at" if users => request
                .questions
                .push(Question::At(parse_rva_token(value)?)),
            "--member" if users => request.questions.push(Question::Named(value.clone())),
            "--function" if users => function = Some(parse_rva_token(value)?),
            "--offset" if users => offset = Some(parse_offset(value)?),
            other => return Err(format!("unknown option '{other}'")),
        }
    }
    if request.game.is_empty() {
        return Err("which program? Give the path of its .exe or .dll".into());
    }
    match (function, offset) {
        (Some(function), Some(offset)) => {
            request
                .questions
                .push(Question::Member { function, offset });
        }
        (None, None) => {}
        _ => return Err("--function and --offset go together".into()),
    }
    if users && request.questions.is_empty() {
        return Err("which member? Give --at, --member, or --function with --offset".into());
    }
    Ok(request)
}

/// Numbers are read as everywhere else in this program: hexadecimal with `0x` only.
fn parse_offset(text: &str) -> Result<i64, String> {
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1, rest),
        None => (1, text),
    };
    let offset = parse_rva_token(digits)
        .map_err(|_| format!("--offset needs a number such as 0x1A8, not '{text}'"))?;
    Ok(sign * i64::from(offset))
}

/// The arguments of a request, or its usage text when that was asked for.
fn request(args: &[String], users: bool, usage: &str) -> Result<Option<Request>, String> {
    if args.is_empty() || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help")) {
        println!("{usage}");
        return Ok(None);
    }
    parse(args, users).map(Some)
}

fn find(request: &Request) -> Result<Classes, String> {
    let bytes = read(&request.game)?;
    let img = image(&request.game, &bytes)?;
    let mut classes = Classes::find(&img)?;
    if request.no_names {
        classes.forget_names();
        return Ok(classes);
    }
    let naming = classes.name_by(&img, &type_list::read(&img, &|_| {}));
    if naming.classes > 0 {
        eprintln!(
            "{} classes and {} of their members have a name in the program's own list of types. \
             Sizes agree for {} classes and differ for {}, which got no name. The list says for \
             {} classes what they derive from, and that was new for {}",
            naming.classes,
            naming.members,
            naming.same_size,
            naming.other_size,
            naming.same_parent + naming.new_parent,
            naming.new_parent
        );
    }
    Ok(classes)
}

/// Writes and prints a result. Printed first: a bad path must not cost the result.
fn show<T: serde::Serialize>(
    request: &Request,
    result: &T,
    summary: impl FnOnce() -> String,
) -> Result<ExitCode, String> {
    if request.json {
        super::print(result)?;
    } else {
        print!("{}", summary());
    }
    if let Some(path) = &request.out {
        let text = serde_json::to_string(result).map_err(|e| e.to_string())?;
        std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_classes(args: &[String]) -> Result<ExitCode, String> {
    let run = || {
        let Some(request) = request(args, false, CLASSES_USAGE)? else {
            return Ok(ExitCode::SUCCESS);
        };
        let report = find(&request)?.report();
        show(&request, &report, || list(&report, &request.find))
    };
    run().map_err(|e: String| format!("classes: {e}"))
}

pub(crate) fn run_who_uses(args: &[String]) -> Result<ExitCode, String> {
    let run = || {
        let Some(request) = request(args, true, USERS_USAGE)? else {
            return Ok(ExitCode::SUCCESS);
        };
        let classes = find(&request)?;
        let (mut answers, mut errors) = (Vec::new(), Vec::new());
        for question in &request.questions {
            match classes.member(question) {
                Ok(answer) => answers.push(answer),
                Err(error) => errors.push(error),
            }
        }
        if answers.is_empty() {
            return Err(errors.join("\n"));
        }
        let done = show(&request, &answers, || {
            answers.iter().map(answer).collect::<Vec<_>>().join("\n")
        })?;
        // One question without an answer must not cost the others.
        for error in &errors {
            eprintln!("who-uses: {error}");
        }
        Ok(if errors.is_empty() {
            done
        } else {
            ExitCode::FAILURE
        })
    };
    run().map_err(|e: String| format!("who-uses: {e}"))
}

/// Classes shown when none was asked for.
const SHOWN: usize = 20;

fn list(report: &ClassesReport, find: &[String]) -> String {
    let mut text = notes(&report.notes);
    let of = |grade| report.classes.iter().filter(move |c| c.grade == grade);
    text += &format!(
        "{} functions read. Classes: {} with a table of virtual functions, {} known by the \
         function that destroys their objects, {} more groups of functions that share an \
         object\n",
        report.functions,
        of(Grade::Sure).count(),
        of(Grade::Likely).count(),
        of(Grade::Lead).count(),
    );
    if find.is_empty() {
        let mut largest: Vec<&ClassReport> = report.classes.iter().collect();
        largest.sort_by_key(|c| std::cmp::Reverse(c.members.len()));
        text += "The largest:\n";
        for class in largest.into_iter().take(SHOWN) {
            text += &format!("  {}\n", heading(class));
        }
        text += "--find <label> shows one with its members, --out writes all\n";
        return text;
    }
    let fits = |class: &&ClassReport| {
        let name = class.name.as_deref().unwrap_or_default().to_lowercase();
        let label = class.class.to_lowercase();
        find.iter()
            .any(|f| label == *f || name.contains(f.as_str()))
    };
    let found: Vec<&ClassReport> = report.classes.iter().filter(fits).collect();
    if found.is_empty() {
        text += "No class with that name or label\n";
    }
    for class in found {
        text += &format!("\n{}\n", heading(class));
        if !class.builders.is_empty() {
            text += &format!("  built and destroyed by {}\n", class.builders.join(", "));
        }
        text += &members(&class.members, None);
    }
    text
}

fn heading(class: &ClassReport) -> String {
    let mut text = class.class.clone();
    if let Some(name) = &class.name {
        text += &format!(" ({name})");
    }
    if let Some(size) = class.size {
        text += &format!(", {size} bytes");
    }
    if let Some(above) = &class.derives_from {
        text += &format!(", derives from {above}");
    }
    let (members, arguments) = (class.members.len(), class.arguments.len());
    text + &format!(", members: {members}, arguments that point to it: {arguments}")
}

fn notes(notes: &[String]) -> String {
    notes.iter().map(|n| format!("Note: {n}\n")).collect()
}

fn members(list: &[MemberReport], here: Option<&str>) -> String {
    let mut text = String::new();
    for m in list {
        let mark = if here == Some(m.offset.as_str()) {
            ">"
        } else {
            " "
        };
        let holds = match (m.width, m.holds) {
            (Some(width), Some(holds)) => format!("{width} bytes, {}", holds.words()),
            _ => "not read or written by itself".into(),
        };
        let name = m.name.as_deref().map(|n| format!("{n}, "));
        text += &format!(
            " {mark}{:>7}  {}{holds}, {} read it, {} write it ({})",
            m.offset,
            name.unwrap_or_default(),
            m.readers,
            m.writers,
            m.grade
        );
        if let Some(inner) = &m.contains {
            text += &format!(
                "; an object of {} stands here ({})",
                inner.class, inner.grade
            );
        }
        if let Some(destructor) = &m.destroyed_by {
            text += &format!("; destroyed by {destructor}");
        }
        if let Some(target) = &m.points_to {
            text += &format!("; points to {} ({})", target.class, target.grade);
        }
        text.push('\n');
    }
    text
}

fn answer(answer: &MemberUsers) -> String {
    let mut text = notes(&answer.notes);
    text += &format!(
        "The instruction at {} in function {} uses offset {} ({} bytes, {})",
        answer.at,
        answer.function,
        answer.offset,
        answer.width,
        answer.holds.words()
    );
    match &answer.owner {
        Some(owner) => {
            let name = owner.name.as_deref().map(|n| format!(" ({n})"));
            text += &format!(" of {}{}", owner.class, name.unwrap_or_default());
            text += match owner.or_relative {
                true => ", or of its parent or a class derived from it",
                false => "",
            };
            text += &format!(" ({})\n", owner.grade);
        }
        None => text += " of a class that is not known\n",
    }
    if let Some(name) = &answer.name {
        text += &format!("The program's own list of types calls it {name}\n");
    }
    text += "Members around it:\n";
    text += &members(&answer.around, Some(&answer.offset));
    if answer.users.is_empty() {
        text += "No other function that surely or likely uses it was found\n";
    } else {
        text += &format!("Other functions that use it ({}):\n", answer.users.len());
    }
    for user in &answer.users {
        let how = match (user.reads, user.writes) {
            (true, true) => "reads and writes",
            (false, true) => "writes",
            _ => "reads",
        };
        text += &format!(
            "  {:<6} {:>10} {how} it at {} ({})\n",
            user.grade.to_string(),
            user.function,
            user.at,
            user.why
        );
    }
    if answer.left_out > 0 {
        text += &format!(
            "Not listed: functions that may work on this class and use this offset, but most \
             such guesses are wrong ({})\n",
            answer.left_out
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{parse, Question};

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn a_question_names_a_program_and_a_member() {
        let request = parse(
            &args("game.exe --at 0x1F0 --function 0x1000 --offset -0x8 --out a.json"),
            true,
        )
        .unwrap();
        assert_eq!(request.game, "game.exe");
        assert_eq!(request.out.as_deref(), Some("a.json"));
        let member = Question::Member {
            function: 0x1000,
            offset: -8,
        };
        assert_eq!(request.questions, [Question::At(0x1F0), member]);
        for bad in [
            "game.exe",
            "--at 0x1F0",
            "game.exe --at",
            "game.exe --at here",
            "game.exe --function 0x1000",
            "game.exe --offset 0x10",
            "game.exe --function 0x1000 --offset ten",
            "game.exe --function 0x1000 --offset 1A8",
            "game.exe other.exe --at 0x1F0",
            "game.exe --at 0x1F0 --find x",
        ] {
            assert!(parse(&args(bad), true).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_list_takes_names_and_no_question() {
        let request = parse(&args("game.exe --find Player --json"), false).unwrap();
        assert_eq!(request.find, ["player"]);
        assert!(request.json);
        for bad in [
            "--json",
            "game.exe --at 0x1F0",
            "game.exe --find",
            "game.exe --out",
        ] {
            assert!(parse(&args(bad), false).is_err(), "{bad}");
        }
    }
}
