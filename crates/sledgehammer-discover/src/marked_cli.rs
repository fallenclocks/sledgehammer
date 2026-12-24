//! CLI handler for `sledgehammer-discover goals watch marked`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use sledgehammer_discover::{
    goals_ops::{GoalWorkspace, GoalWorkspaceConfig},
    live_watch::{
        marked_save::{group_sentence, sentence, MarkedOutcome, MarkedParams, MARKED_SAVE_FILE},
        WatchClient, LIVE_DIR,
    },
    marked_save::{Mark, MAX_MARKS},
};

pub(crate) const MARKED_USAGE: &str = "\
Usage: sledgehammer-discover goals watch marked --project <dir> --mark <name>=<number> ... [options]

Finds the code that changes a number, from a save file that was edited to hold unmistakable
ones. Load that save in a live session, then run this: it searches the game's memory for the
marks once, works out what kind of object holds them, and watches it. Change a number by
playing, and the instruction that wrote it is reported.

Options:
  --mark <name=number[:type]>  A number the save holds, such as money=1217663 (repeatable, up to
                               16). More marks make a surer find. Types: u8|i16|i32|i64|f32|f64;
                               without one, 32-bit whole and both decimal types are looked for.
  --goal <name=goal-id>        Record the find for this mark as a goal, observed live. Needs
                               --exe. A goal that does not exist is added. (repeatable)
                               Approving it stays a separate step.
  --minutes <N>                How long to wait for each change (default 10)
  --exe <game.exe>             The game's program file
  --pipe <name>                Named pipe name (default: sledgehammer-live)
  --pack <pack.json>           Engine pack for fail-closed hazard gating (repeatable)
  --title <id>                 Explicit title ID for engine-pack hazard matching
  --install <dir>              Game install folder for engine-pack recognition clues
  --redact                     Mask class names in the output
  --json                       Print the outcome as JSON";

struct Request {
    workspace: GoalWorkspaceConfig,
    pipe: Option<String>,
    params: MarkedParams,
    json: bool,
}

fn parse(args: &[String]) -> Result<Request, String> {
    let mut project = None;
    let mut workspace = GoalWorkspaceConfig::offline(PathBuf::new());
    let mut pipe = None;
    let mut json = false;
    let mut params = MarkedParams {
        marks: Vec::new(),
        goals: std::collections::BTreeMap::new(),
        wait: Duration::from_secs(600),
        poll: Duration::from_millis(500),
    };
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--json" => json = true,
            "--redact" => workspace.redact = true,
            _ => {
                let value = args
                    .next()
                    .ok_or_else(|| format!("goals watch marked: {flag} needs a value"))?;
                match flag.as_str() {
                    "--project" => project = Some(PathBuf::from(value)),
                    "--exe" => workspace.exe_path = Some(PathBuf::from(value)),
                    "--pipe" => pipe = Some(value.clone()),
                    "--pack" => workspace.packs.push(PathBuf::from(value)),
                    "--title" => workspace.title = Some(value.clone()),
                    "--install" => workspace.install = Some(PathBuf::from(value)),
                    "--mark" => params.marks.push(Mark::parse(value)?),
                    "--goal" => {
                        let (mark, goal) = value
                            .split_once('=')
                            .ok_or_else(|| format!("'{value}' is not mark=goal-id"))?;
                        if params.goals.insert(mark.into(), goal.into()).is_some() {
                            return Err(format!("'{mark}' has two goals"));
                        }
                    }
                    "--minutes" => {
                        let minutes: u64 = value
                            .parse()
                            .ok()
                            .filter(|m| (1..=240).contains(m))
                            .ok_or("--minutes needs a number from 1 to 240")?;
                        params.wait = Duration::from_secs(minutes * 60);
                    }
                    other => return Err(format!("goals watch marked: unknown option '{other}'")),
                }
            }
        }
    }
    if params.marks.is_empty() || params.marks.len() > MAX_MARKS {
        return Err(format!("goals watch marked: pass 1 to {MAX_MARKS} --mark"));
    }
    workspace.project_dir = project.ok_or("goals watch marked: requires --project <dir>")?;
    Ok(Request {
        workspace,
        pipe,
        params,
        json,
    })
}

pub(crate) fn run_marked(args: &[String]) -> Result<ExitCode, String> {
    let request = parse(args)?;
    let mut workspace = GoalWorkspace::open(request.workspace)?;
    let file = workspace
        .project_dir()
        .join(LIVE_DIR)
        .join(MARKED_SAVE_FILE);
    let mut client = WatchClient::open(&mut workspace, request.pipe)?;
    let outcome = client.marked(&request.params, &mut |line| eprintln!("{line}"))?;
    if request.json {
        super::print(&outcome)?;
    } else {
        print!("{}", summary(&outcome));
        let file = file.display().to_string();
        println!("Saved in {}", file.strip_prefix(r"\\?\").unwrap_or(&file));
    }
    Ok(ExitCode::from(if outcome.finds.is_empty() { 2 } else { 0 }))
}

fn summary(outcome: &MarkedOutcome) -> String {
    let mut lines = Vec::new();
    // The rest are chance: any two numbers stand close together somewhere.
    if let Some(best) = outcome.search.groups.first() {
        lines.push(format!("In common: {}", group_sentence(best)));
    }
    for find in &outcome.finds {
        lines.push(format!("Found: {}", sentence(find)));
        lines.extend(find.others.iter().map(|w| {
            let function = w.fn_rva.as_deref().unwrap_or("an unknown function");
            format!("  {} in {function}: {}", w.insn_rva, w.text)
        }));
    }
    for n in &outcome.not_found {
        lines.push(format!("Not found: {}: {}", n.mark, n.why));
    }
    if let Some(why) = &outcome.stopped {
        lines.push(format!("Stopped early: {why}"));
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn args(line: &str) -> Vec<String> {
        line.split(' ').map(str::to_owned).collect()
    }

    #[test]
    fn marks_and_goals_are_read_from_the_command_line() {
        let r = parse(&args(
            "--project p --exe g.exe --mark money=1,217,663 --mark health=83.7:f32 \
             --goal money=rpg.money --minutes 3 --json",
        ))
        .unwrap();
        assert_eq!(r.params.marks.len(), 2);
        assert_eq!(r.params.goals["money"], "rpg.money");
        assert_eq!(r.params.wait.as_secs(), 180);
        assert!(r.json);
        for bad in [
            "--project p",
            "--mark money=5",
            "--project p --mark money",
            "--project p --mark money=5 --goal money",
            "--project p --mark money=5 --goal money=a --goal money=b",
            "--project p --mark money=5 --minutes 0",
            "--project p --mark money=5 --op exact",
            "--project p --mark",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
    }
}
