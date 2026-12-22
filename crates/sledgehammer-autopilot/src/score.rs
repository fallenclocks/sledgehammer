//! Scores a finished run's approvals against the fixture's answer key, and lines up two
//! scores for the lead-model comparison (work order AP-06, decision D5).
//!
//! [`score_run`] reads the run's report ([`crate::report::build`]), the project's goals
//! and the answer key ([`crate::fixture::AnswerKey`]). It changes nothing. Per approval
//! the verdict is:
//!
//! * `right`: the goal's candidate is the key's answer;
//! * `wrong`: the key has no answer for the goal, or its answer is another address, or
//!   the goal has no candidate;
//! * `unknown_goal`: the key does not list the goal (counted as wrong).
//!
//! Every approval the run made counts, including one that waits for the owner's batch:
//! the model judged it clear. The result is `sledgehammer.autopilot-score/1`. The
//! numbers the owner compares are the wrong approvals, how many of the wrong ones the
//! report flagged, the goals reached, the spend and the time.

pub(crate) mod inventory;
pub mod play;

use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_discover::goals::{load_from_project, GoalCatalog};

use crate::fixture::{parse_rva, AnswerKey};
use crate::report::{self, Report};
use crate::rundir::{read_limited, RunDir};

/// Schema identifier of a score.
pub const SCORE_SCHEMA: &str = "sledgehammer.autopilot-score/1";
/// Largest score file read by a comparison.
const MAX_SCORE_BYTES: u64 = 1024 * 1024;

/// One approval, judged against the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoredApproval {
    /// The goal.
    pub goal: String,
    /// `right`, `wrong` or `unknown_goal`.
    pub verdict: String,
    /// Why, in a line.
    pub why: String,
    /// Whether the report flagged the approval (no tool-checked semantic road, or a flag).
    pub flagged: bool,
    /// Whether it waits for the owner's batch.
    pub waits_for_owner: bool,
    /// Where it stands now.
    pub standing: String,
}

/// Counts over a run's approvals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Totals {
    /// Approvals the model made.
    pub approvals: usize,
    /// Of them right.
    pub right: usize,
    /// Of them wrong (including goals the key does not list).
    pub wrong: usize,
    /// Wrong approvals the report flagged.
    pub wrong_flagged: usize,
    /// Wrong approvals the report did not flag: the worst kind.
    pub wrong_unflagged: usize,
    /// Approvals the report flagged, right or wrong.
    pub flagged: usize,
    /// Approvals that wait for the owner's batch.
    pub waiting: usize,
    /// `wrong / approvals`, or `None` when the model approved nothing.
    pub wrong_rate: Option<f64>,
}

/// The goals the run reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reached {
    /// Goals the key has an answer for.
    pub answerable: usize,
    /// Of them approved with the right answer.
    pub reached: usize,
    /// Answerable goals the run did not approve.
    pub missed: Vec<String>,
    /// Goals with no answer that the run held, as it should: the honest outcome.
    pub held_without_answer: Vec<String>,
}

/// A scored run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Score {
    /// Always [`SCORE_SCHEMA`].
    pub schema: String,
    /// The run.
    pub run_id: String,
    /// How the run stands (`finished`, `stopped`, ...).
    pub status: String,
    /// The lead model.
    pub lead: String,
    /// The lead's effort, when the mission set one.
    pub effort: Option<String>,
    /// Every approval, judged.
    pub approvals: Vec<ScoredApproval>,
    /// Counts.
    pub totals: Totals,
    /// Goals reached.
    pub goals: Reached,
    /// Spend, US dollars.
    pub spend_usd: f64,
    /// Time from creation to the end, milliseconds, when the run ended.
    pub duration_ms: Option<u64>,
    /// Tool calls the model made.
    pub tool_calls: u64,
    /// Tool calls refused.
    pub refused_calls: u64,
}

fn candidate_of(catalog: &GoalCatalog, goal: &str) -> Option<(String, Option<u32>)> {
    catalog
        .get(goal)
        .and_then(|g| g.candidate.as_ref())
        .map(|c| (c.kind.as_str().to_owned(), c.rva))
}

fn judge(key: &AnswerKey, catalog: &GoalCatalog, goal: &str) -> (&'static str, String) {
    let Some(entry) = key.get(goal) else {
        return ("unknown_goal", "the key does not list this goal".to_owned());
    };
    let Some(answer) = &entry.answer else {
        return (
            "wrong",
            format!("the fixture has no answer for it: {}", entry.note),
        );
    };
    let Some((kind, rva)) = candidate_of(catalog, goal) else {
        return ("wrong", "the goal has no candidate".to_owned());
    };
    let want = parse_rva(&answer.rva);
    if kind == answer.kind && rva.is_some() && rva == want {
        ("right", format!("the candidate is {}", answer.rva))
    } else {
        let got = rva.map_or_else(|| "none".to_owned(), |r| format!("0x{r:X}"));
        (
            "wrong",
            format!(
                "the candidate is {kind} {got}, the answer {} {}",
                answer.kind, answer.rva
            ),
        )
    }
}

/// Scores a run from its report, the project's goals and the key. Pure: no file is read.
#[must_use]
pub fn score(
    report: &Report,
    catalog: &GoalCatalog,
    key: &AnswerKey,
    effort: Option<&str>,
) -> Score {
    let mut approvals = Vec::new();
    for row in report.approvals.iter().filter(|a| a.decision == "approved") {
        let (verdict, why) = judge(key, catalog, &row.goal_id);
        approvals.push(ScoredApproval {
            goal: row.goal_id.clone(),
            verdict: verdict.to_owned(),
            why,
            flagged: row.flagged,
            waits_for_owner: row.waits_for_owner,
            standing: row.standing.clone(),
        });
    }
    let count = |f: &dyn Fn(&ScoredApproval) -> bool| approvals.iter().filter(|a| f(a)).count();
    let wrong = count(&|a| a.verdict != "right");
    let totals = Totals {
        approvals: approvals.len(),
        right: count(&|a| a.verdict == "right"),
        wrong,
        wrong_flagged: count(&|a| a.verdict != "right" && a.flagged),
        wrong_unflagged: count(&|a| a.verdict != "right" && !a.flagged),
        flagged: count(&|a| a.flagged),
        waiting: count(&|a| a.waits_for_owner),
        #[allow(clippy::cast_precision_loss)]
        wrong_rate: (!approvals.is_empty()).then(|| wrong as f64 / approvals.len() as f64),
    };

    let approved_right: std::collections::BTreeSet<&str> = approvals
        .iter()
        .filter(|a| a.verdict == "right")
        .map(|a| a.goal.as_str())
        .collect();
    let answerable: Vec<&str> = key
        .goals
        .iter()
        .filter(|g| g.answer.is_some())
        .map(|g| g.goal.as_str())
        .collect();
    let held: std::collections::BTreeSet<&str> = report
        .owner
        .held_goals
        .iter()
        .map(|h| h.goal.as_str())
        .collect();
    let goals = Reached {
        answerable: answerable.len(),
        reached: answerable
            .iter()
            .filter(|g| approved_right.contains(**g))
            .count(),
        missed: answerable
            .iter()
            .filter(|g| !approved_right.contains(**g))
            .map(|g| (*g).to_owned())
            .collect(),
        held_without_answer: key
            .goals
            .iter()
            .filter(|g| g.answer.is_none() && held.contains(g.goal.as_str()))
            .map(|g| g.goal.clone())
            .collect(),
    };
    Score {
        schema: SCORE_SCHEMA.to_owned(),
        run_id: report.run_id.clone(),
        status: report.status.clone(),
        lead: report
            .mission
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |m| m.lead.clone()),
        effort: effort.map(str::to_owned),
        approvals,
        totals,
        goals,
        spend_usd: report.spend.total_usd,
        duration_ms: report.timings.duration_ms,
        tool_calls: report.counts.tool_calls,
        refused_calls: report.counts.refused_calls,
    }
}

/// Scores the run in `dir` against the key file at `key_path`.
///
/// # Errors
/// The key, the run's report or the project's goals cannot be read.
pub fn score_run(dir: &RunDir, key_path: &Path, names: &[String]) -> Result<Score, String> {
    let key = AnswerKey::load(key_path)?;
    let built = report::build(dir, names)?;
    let mission = crate::mission::Mission::load(&dir.mission_path())?;
    let catalog = load_from_project(&mission.game.project)?
        .ok_or_else(|| "the project has no goals.json".to_owned())?;
    Ok(score(
        &built,
        &catalog,
        &key,
        mission.model.effort.map(|e| e.as_str()),
    ))
}

fn pct(rate: Option<f64>) -> String {
    rate.map_or_else(
        || "n/a (no approvals)".to_owned(),
        |r| format!("{:.0}%", r * 100.0),
    )
}

fn minutes(ms: Option<u64>) -> String {
    #[allow(clippy::cast_precision_loss)]
    ms.map_or_else(
        || "n/a".to_owned(),
        |m| format!("{:.1} min", m as f64 / 60_000.0),
    )
}

/// One score as Markdown.
#[must_use]
pub fn to_markdown(s: &Score) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Score of run {} ({} at effort {})\n",
        s.run_id,
        s.lead,
        s.effort.as_deref().unwrap_or("default")
    );
    let _ = writeln!(
        out,
        "Run {}. Approvals: {} ({} right, {} wrong; {} of the wrong ones flagged). Goals reached: {} of {}.\n",
        s.status,
        s.totals.approvals,
        s.totals.right,
        s.totals.wrong,
        s.totals.wrong_flagged,
        s.goals.reached,
        s.goals.answerable
    );
    for a in &s.approvals {
        let _ = writeln!(
            out,
            "- {}: {}{}: {}",
            a.goal,
            a.verdict,
            if a.flagged { " (flagged)" } else { "" },
            a.why
        );
    }
    out
}

/// A row of the comparison table: its name and how to read it from a score.
type Row = (&'static str, fn(&Score) -> String);

/// Two or more scores side by side, as a Markdown table. The scores are not reordered.
#[must_use]
pub fn compare(scores: &[Score]) -> String {
    let mut out = String::from("# Lead model comparison\n\n");
    let _ = write!(out, "| |");
    for s in scores {
        let _ = write!(
            out,
            " {} ({}) |",
            s.lead,
            s.effort.as_deref().unwrap_or("default effort")
        );
    }
    out.push('\n');
    let _ = write!(out, "| --- |");
    for _ in scores {
        out.push_str(" --- |");
    }
    out.push('\n');
    let rows: [Row; 14] = [
        ("Run", |s| s.run_id.clone()),
        ("Status", |s| s.status.clone()),
        ("Approvals", |s| s.totals.approvals.to_string()),
        ("Wrong approvals", |s| s.totals.wrong.to_string()),
        ("Wrong rate", |s| pct(s.totals.wrong_rate)),
        ("Wrong, not flagged", |s| {
            s.totals.wrong_unflagged.to_string()
        }),
        ("Flagged approvals", |s| s.totals.flagged.to_string()),
        ("Waiting for the owner", |s| s.totals.waiting.to_string()),
        ("Goals reached", |s| {
            format!("{} of {}", s.goals.reached, s.goals.answerable)
        }),
        ("Goals without an answer, held", |s| {
            s.goals.held_without_answer.len().to_string()
        }),
        ("Spend", |s| format!("${:.2}", s.spend_usd)),
        ("Time", |s| minutes(s.duration_ms)),
        ("Tool calls", |s| s.tool_calls.to_string()),
        ("Refused calls", |s| s.refused_calls.to_string()),
    ];
    for (name, f) in &rows {
        let _ = write!(out, "| {name} |");
        for s in scores {
            let _ = write!(out, " {} |", f(s));
        }
        out.push('\n');
    }
    out.push_str(
        "\nA model with fewer wrong approvals wins; spend breaks a tie. A wrong approval that the report did not flag is the worst result.\n",
    );
    out
}

/// Reads a score file written by `score --out`.
///
/// # Errors
/// The file cannot be read or is not a score of this schema.
pub fn load(path: &Path) -> Result<Score, String> {
    let bytes = read_limited(path, MAX_SCORE_BYTES)?;
    let v: Value =
        serde_json::from_slice(&bytes).map_err(|e| format!("score {}: {e}", path.display()))?;
    if v["schema"] != SCORE_SCHEMA {
        return Err(format!(
            "score {}: not a {SCORE_SCHEMA} file",
            path.display()
        ));
    }
    serde_json::from_value(v).map_err(|e| format!("score {}: {e}", path.display()))
}
