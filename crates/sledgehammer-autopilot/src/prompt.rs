//! The lead session's prompt: a short starting prompt, then a summary of where things
//! stand.
//!
//! The summary is built from the run journal and the goal catalogue, never from the
//! model's memory, so a session that starts after a crash, a pause or a refusal knows
//! exactly what the earlier ones did. The starting prompt is a constant: it is the same
//! text for every session of every run, and a refused session is followed by a session
//! with this same text, never a reworded one.
//!
//! The starting prompt is written in `prompts/lead.md`. The server crate's tests check
//! that it names every tool the server advertises in autopilot mode.

use std::fmt::Write as _;

use sledgehammer_discover::goals::{GoalCatalog, GoalStatus};

use crate::harness::PLAYBOOK_STEP;
use crate::journal::{Entry, Status, Summary, RUN_STAGE};
use crate::plan_follow::PlanStanding;

/// The starting prompt. The same for every session of every run. The text is prose in
/// `prompts/lead.md`, so it can be reviewed as such.
pub const STARTING_PROMPT: &str = include_str!("../prompts/lead.md");

/// Goals listed by ID in each part of the summary before it says "and N more".
const LIST_LIMIT: usize = 20;
/// Journal steps shown in "last steps".
const LAST_STEPS: usize = 8;
/// Longest hold reason or note shown, in characters.
const NOTE_CHARS: usize = 160;

/// What the summary is built from.
#[derive(Debug)]
pub struct Standing<'a> {
    /// The run's ID.
    pub run_id: &'a str,
    /// The goal catalogue, or why it could not be read.
    pub catalog: Result<&'a GoalCatalog, &'a str>,
    /// The journal summed up.
    pub summary: &'a Summary,
    /// Every journal line.
    pub entries: &'a [Entry],
    /// The owner's spending cap, US dollars; 0 means none.
    pub cap_usd: f64,
    /// Lead sessions that ended before this one.
    pub sessions_before: u32,
    /// Most lead sessions the run may start.
    pub max_sessions: u32,
    /// Where the run stands in its plan, when the goals could be read.
    pub plan: Option<&'a PlanStanding>,
}

fn short(s: &str) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > NOTE_CHARS {
        let mut cut: String = flat.chars().take(NOTE_CHARS - 1).collect();
        cut.push('…');
        cut
    } else {
        flat
    }
}

fn list(out: &mut String, title: &str, lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let _ = writeln!(out, "{title} ({}):", lines.len());
    for l in lines.iter().take(LIST_LIMIT) {
        let _ = writeln!(out, "- {l}");
    }
    if lines.len() > LIST_LIMIT {
        let _ = writeln!(out, "- and {} more", lines.len() - LIST_LIMIT);
    }
}

/// The "where things stand" part of the prompt.
#[must_use]
pub fn where_things_stand(s: &Standing<'_>) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "## Where things stand");
    let _ = writeln!(
        out,
        "(Built from the run journal and the goal catalogue, not from anyone's memory.)\n"
    );
    let _ = writeln!(
        out,
        "Run {}. This is lead session {} of at most {}.",
        s.run_id,
        s.sessions_before + 1,
        s.max_sessions
    );
    let spent = s.summary.cost_usd();
    if s.cap_usd > 0.0 {
        let _ = writeln!(
            out,
            "Spend so far: ${spent:.2} of the owner's ${:.2} cap (${:.2} left).",
            s.cap_usd,
            (s.cap_usd - spent).max(0.0)
        );
    } else {
        let _ = writeln!(out, "Spend so far: ${spent:.2}. The owner set no cap.");
    }
    let _ = writeln!(
        out,
        "Failed steps in a row: {}. Session crashes: {}. Hazards: {}.\n",
        s.summary.consecutive_misses,
        s.summary.crashes,
        if s.summary.hazards.is_empty() {
            "none".to_owned()
        } else {
            s.summary.hazards.join("; ")
        }
    );

    match s.catalog {
        Err(why) => {
            let _ = writeln!(
                out,
                "The goal catalogue could not be read ({}).\n",
                short(why)
            );
        }
        Ok(catalog) => {
            let count = |st: GoalStatus| catalog.goals.iter().filter(|g| g.status == st).count();
            let _ = writeln!(
                out,
                "Goals: {} in all: {} approved, {} held, {} observed live, {} with a lead, {} pending.\n",
                catalog.goals.len(),
                count(GoalStatus::Approved),
                count(GoalStatus::Held),
                count(GoalStatus::ObservedLive),
                count(GoalStatus::Lead),
                count(GoalStatus::Pending),
            );
            let held: Vec<String> = catalog
                .goals
                .iter()
                .filter(|g| g.status == GoalStatus::Held)
                .map(|g| {
                    format!(
                        "{}: {}",
                        g.id,
                        short(g.hold_reason.as_deref().unwrap_or("no reason recorded"))
                    )
                })
                .collect();
            list(&mut out, "Held goals, with the reason", &held);
            let open: Vec<String> = catalog
                .goals
                .iter()
                .filter(|g| !matches!(g.status, GoalStatus::Approved | GoalStatus::Held))
                .map(|g| format!("{} ({})", g.id, g.status.as_str()))
                .collect();
            list(&mut out, "Open goals", &open);
            let approved: Vec<String> = catalog
                .goals
                .iter()
                .filter(|g| g.status == GoalStatus::Approved)
                .map(|g| g.id.clone())
                .collect();
            list(&mut out, "Approved goals", &approved);
            out.push('\n');
        }
    }

    let _ = writeln!(out, "{}\n", first_pass_line(s.entries));
    if let Some(plan) = s.plan {
        let _ = writeln!(out, "{}", plan.prompt_lines());
    }

    let steps: Vec<&Entry> = s
        .entries
        .iter()
        .filter(|e| e.status != Status::Started && e.stage != RUN_STAGE)
        .collect();
    let _ = writeln!(out, "Last steps:");
    if steps.is_empty() {
        let _ = writeln!(out, "- none yet");
    }
    for e in steps.iter().rev().take(LAST_STEPS).rev() {
        let mut line = format!("- #{} {} {}", e.seq, e.stage, e.step);
        if let Some(t) = &e.tool {
            let _ = write!(line, " {t}");
        }
        if let Some(g) = &e.goal {
            let _ = write!(line, " [{g}]");
        }
        let _ = write!(line, " {}", e.status.as_str());
        if let Some(n) = &e.note {
            let _ = write!(line, ": {}", short(n));
        }
        let _ = writeln!(out, "{line}");
    }
    out
}

/// The line on the deterministic first pass, which runs before the first lead session
/// (its journal lines sit between the `S2` `playbook` line that starts it and the one that
/// ends it): whether it finished, and how its steps ended.
fn first_pass_line(entries: &[Entry]) -> String {
    let is_pass = |e: &&Entry| e.stage == "S2" && e.step == PLAYBOOK_STEP;
    let Some(start) = entries
        .iter()
        .filter(is_pass)
        .find(|e| e.status == Status::Started)
    else {
        return "First pass: it has not run in this run.".to_owned();
    };
    let end = entries
        .iter()
        .filter(is_pass)
        .find(|e| e.seq > start.seq && e.status != Status::Started);
    let last = end.map_or(u64::MAX, |e| e.seq);
    let count = |status: Status| {
        entries
            .iter()
            .filter(|e| e.seq > start.seq && e.seq < last && e.status == status)
            .count()
    };
    let steps = format!(
        "{} steps done, {} failed, {} refused",
        count(Status::Done),
        count(Status::Failed),
        count(Status::Refused)
    );
    match end {
        Some(e) if e.status == Status::Done => format!(
            "First pass: done before the first lead session ({steps}). It indexed the EXE, loaded the goal sources, then for every open goal signed and verified its candidate, ran the tool-run replications the judge suggested and judged it; goals without a candidate got the anchor suggestions `goal_brief` shows. Its answers are on the goals: do not run a check again unless the goal changed since."
        ),
        Some(e) => format!(
            "First pass: it ended {} ({steps}).",
            e.status.as_str()
        ),
        None => format!("First pass: it has not finished ({steps})."),
    }
}

/// The whole prompt: [`STARTING_PROMPT`], a blank line, the summary.
#[must_use]
pub fn compose(s: &Standing<'_>) -> String {
    format!("{STARTING_PROMPT}\n{}", where_things_stand(s))
}
