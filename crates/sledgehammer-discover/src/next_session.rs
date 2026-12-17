//! Recommend the smallest useful next session, or none.
//!
//! [`recommend`] is pure: it reads what is already known and returns a reason, the
//! evidence gap, the proposed observation, competing explanations, a stop condition
//! and what the user would have to do. It never launches anything, and nothing here
//! can. Counts alone never establish why code is sparse (packaging, runtime
//! construction, optimization, missing reader support or protection), so no
//! recommendation claims a cause.

use serde::{Deserialize, Serialize};
use sledgehammer_index::fog::{FogClearance, FogReport};

/// Where the newest same-build evidence was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// No runtime evidence.
    None,
    /// Main menu only.
    Menu,
    /// A single-player save was loaded and a pass completed.
    World,
}

/// What is already known about one query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    /// Disk files and matching recordings already answer the query.
    pub supported: bool,
    /// A harvest of this build is on disk but has not been imported.
    pub unindexed_harvest: bool,
    /// A matching harvest has been imported.
    pub usable_harvest: bool,
    /// Native links on disk with independent support (registrations, routes).
    pub credible_links: usize,
    /// Stage of the newest matching runtime evidence.
    pub stage: Stage,
    /// The query concerns systems that only exist once a world is loaded, and none
    /// were found.
    pub world_systems_missing: bool,
    /// Roles that still fit the evidence.
    pub competing_roles: Vec<String>,
    /// Relevant new facts added by each same-build pass, oldest first.
    pub pass_gains: Vec<usize>,
    /// Material is unsupported or a safety gate refused, with the reason.
    pub blocked: Option<String>,
    /// What the evidence covers.
    pub covered: Vec<String>,
    /// What it does not.
    pub missing: Vec<String>,
}

/// Thresholds. Proposals, adjustable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// Fewer credible links than this count as few.
    pub few_links: usize,
    /// This many latest passes without a relevant fact count as stalled.
    pub stalled_passes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            few_links: 10,
            stalled_passes: 2,
        }
    }
}

/// The recommendation kind, one per row of the decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Analyze what exists after the game has closed. No new session.
    AnalyzeAfterExit,
    /// Import the local harvest first.
    ImportHarvest,
    /// One supported launch to the main menu.
    LaunchToMenu,
    /// Load a single-player save and wait for a completed pass.
    LoadSave,
    /// One short matched comparison.
    MatchedComparison,
    /// Stop asking for idle time; name a new action or leave it unresolved.
    StopIdle,
    /// Report what stays unknown; continue file and fixture work.
    ReportUnknown,
}

/// What the user would do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserAction {
    /// Nothing.
    None,
    /// Point the tool at files already on disk.
    PointAtFiles,
    /// Start the game once through the supported recorder and reach the menu.
    LaunchOnce,
    /// Launch, load a save and wait.
    LaunchAndLoad,
    /// Record two short matched sessions.
    TwoShortSessions,
    /// Perform one specific new action, or accept an unresolved result.
    NewActionOrAccept,
}

/// The recommendation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    /// Which row applied.
    pub kind: Kind,
    /// Why.
    pub reason: String,
    /// The missing evidence.
    pub gap: String,
    /// What to observe, if anything.
    pub observation: Option<String>,
    /// Explanations still standing, and the outcome that would favor each.
    pub competing: Vec<String>,
    /// When to stop.
    pub stop: String,
    /// What the user would do.
    pub user_action: UserAction,
    /// Coverage already gained.
    pub covered: Vec<String>,
    /// Coverage still missing.
    pub missing: Vec<String>,
}

/// Picks the smallest useful next step. Pure; launches nothing.
#[must_use]
pub fn recommend(k: &Known, p: &Policy) -> Recommendation {
    let r = |kind, reason: &str, gap: &str, obs: Option<&str>, stop: &str, user_action| {
        Recommendation {
            kind,
            reason: reason.into(),
            gap: gap.into(),
            observation: obs.map(str::to_owned),
            competing: Vec::new(),
            stop: stop.into(),
            user_action,
            covered: k.covered.clone(),
            missing: k.missing.clone(),
        }
    };
    if let Some(why) = &k.blocked {
        return r(
            Kind::ReportUnknown,
            &format!("unsupported or refused: {why}"),
            "the refused material stays unknown",
            None,
            "stop; continue independent file and fixture work",
            UserAction::None,
        );
    }
    if k.supported {
        return r(
            Kind::AnalyzeAfterExit,
            "files and matching recordings already support the query",
            "none for this query",
            None,
            "after the offline analysis",
            UserAction::None,
        );
    }
    if k.unindexed_harvest {
        return r(
            Kind::ImportHarvest,
            "a harvest of this build exists locally but is not imported",
            "the harvest's registrations and edges are not yet joined to disk records",
            None,
            "after the import, re-evaluate before asking for a session",
            UserAction::PointAtFiles,
        );
    }
    if k.competing_roles.len() >= 2 {
        let mut out = r(
            Kind::MatchedComparison,
            "two or more roles fit the evidence",
            "no observation separates the roles",
            Some("one short matched comparison: the action and a control that differs only in it"),
            "after one comparison; if neither role is favored, leave it unresolved",
            UserAction::TwoShortSessions,
        );
        out.competing = k
            .competing_roles
            .iter()
            .map(|role| format!("{role}: favored if its functions appear in the action trials and not in the control"))
            .collect();
        return out;
    }
    if k.credible_links < p.few_links && !k.usable_harvest {
        return r(
            Kind::LaunchToMenu,
            "few credible native links on disk and no usable matching harvest",
            "registrations, graph edges and classes built at runtime are unobserved",
            Some("one supported launch to the main menu; compare new registrations, edges, classes and links with file records"),
            "after one completed menu harvest",
            UserAction::LaunchOnce,
        );
    }
    if k.stage == Stage::Menu && k.world_systems_missing {
        return r(
            Kind::LoadSave,
            "menu evidence lacks the world systems the query needs",
            "systems that exist only after a save loads are unobserved",
            Some("load one single-player save and wait for a completed pass; record the stage"),
            "after one completed world pass",
            UserAction::LaunchAndLoad,
        );
    }
    let n = p.stalled_passes.max(1);
    if k.pass_gains.len() >= n
        && k.pass_gains[k.pass_gains.len() - n..]
            .iter()
            .all(|&g| g == 0)
    {
        return r(
            Kind::StopIdle,
            "recent same-build passes added no relevant facts",
            "idle time no longer reaches the missing system",
            Some("one specific new action that exercises the system, if one is known"),
            "now: no more idle passes",
            UserAction::NewActionOrAccept,
        );
    }
    r(
        Kind::AnalyzeAfterExit,
        "no session would add a named fact",
        "remaining gaps need a specific question",
        None,
        "leave unresolved until a specific action is known",
        UserAction::None,
    )
}

/// Like [`recommend`], consulting an offline [`FogReport`] (`sledgehammer.fog/1`, `S-09`)
/// so live sessions aim directly at static analysis stops (computed transfers and unresolved
/// indirect calls) and report seed reachability coverage.
#[must_use]
pub fn recommend_with_fog(k: &Known, p: &Policy, fog: Option<&FogReport>) -> Recommendation {
    let mut rec = recommend(k, p);
    let Some(report) = fog else {
        return rec;
    };
    rec.covered.push(report.coverage_line());
    if k.blocked.is_some() || k.supported || k.unindexed_harvest {
        return rec;
    }
    if let Some(entry) = report.first_actionable() {
        let desc = entry.describe();
        rec.missing.push(desc.clone());
        if rec.kind == Kind::AnalyzeAfterExit && rec.observation.is_none() {
            rec.kind = Kind::MatchedComparison;
            rec.reason = format!("static analysis stopped at fog ({desc})");
            rec.gap = format!(
                "{} function(s) behind fog across {} fog entries",
                report.coverage.behind_fog,
                report.entries.len()
            );
            rec.observation = Some(match entry.cleared_by() {
                FogClearance::EntryObservation => {
                    format!("capture a live entry observation covering {desc}")
                }
                FogClearance::TypedReceiver => {
                    format!("observe a concrete receiver type at {desc}")
                }
                FogClearance::None => format!("record boundaries around {desc}"),
            });
            rec.stop = "stop once the fog entry is observed or confirmed unreachable".to_owned();
            rec.user_action = UserAction::NewActionOrAccept;
        }
    }
    rec
}

#[cfg(test)]
mod fog_tests {
    use super::*;
    use sledgehammer_index::fog::{FogCoverage, FogEntry, FOG_SCHEMA};

    #[test]
    fn recommend_with_fog_names_actionable_fog_entry_and_coverage() {
        let known = Known {
            supported: false,
            unindexed_harvest: false,
            usable_harvest: true,
            credible_links: 20,
            stage: Stage::World,
            world_systems_missing: false,
            competing_roles: Vec::new(),
            pass_gains: vec![5],
            blocked: None,
            covered: vec!["static index".to_owned()],
            missing: Vec::new(),
        };
        let fog = FogReport {
            schema: FOG_SCHEMA.to_owned(),
            exe_sha256: "ab".repeat(32),
            coverage: FogCoverage {
                functions: 1000,
                reached_from_seeds: 200,
                behind_fog: 15,
            },
            entries: vec![FogEntry::ComputedTransfer {
                site_rva: 0x1060,
                function_rva: 0x1000,
                cleared_by: FogClearance::EntryObservation,
            }],
        };
        let rec = recommend_with_fog(&known, &Policy::default(), Some(&fog));
        assert!(rec.reason.contains("computed_transfer at 0x1060"));
        assert!(rec
            .observation
            .as_deref()
            .is_some_and(|o| o.contains("0x1060")));
        assert!(rec
            .covered
            .iter()
            .any(|c| c.contains("1000 functions, 200 reached from seeds, 15 behind fog")));
    }
}
