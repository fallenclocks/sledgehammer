//! The lead session's prompt: a short starting prompt, then a summary of where things
//! stand.
//!
//! The summary is built from the run journal and the goal catalogue, never from the
//! model's memory, so a session that starts after a crash, a pause or a refusal knows
//! exactly what the earlier ones did. The starting prompt is a constant: it is the same
//! text for every session of every run, and a refused session is followed by a session
//! with this same text, never a reworded one.
//!
//! The starting prompt here is a placeholder; the lead-model setup work order replaces
//! it with the real one.

use std::fmt::Write as _;

use sledgehammer_discover::goals::{GoalCatalog, GoalStatus};

use crate::journal::{Entry, Status, Summary, RUN_STAGE};

/// The placeholder starting prompt. The same for every session.
pub const STARTING_PROMPT: &str = "\
You are the lead model of a Sledgehammer Autopilot run on one single-player game. \
Your tools are the Sledgehammer MCP tools; you have no shell, no file access and no web.\n\
\n\
Work through the goal catalogue: check each goal with the tools, record what you find, \
approve only what the evidence supports, and hold a goal you cannot finish honestly, with \
the reason. Cheap deterministic work first; contract-tier goals and prerequisites first; \
live work batched per launch. You may ignore this order.\n\
\n\
Every tool call is journaled and fenced. When a tool says the run is paused or stopped, \
end your session. When you are done, or there is nothing more you can do honestly, end \
your session with a short account of what you did and what is left.\n";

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

/// The whole prompt: [`STARTING_PROMPT`], a blank line, the summary.
#[must_use]
pub fn compose(s: &Standing<'_>) -> String {
    format!("{STARTING_PROMPT}\n{}", where_things_stand(s))
}
