//! 1-Boot `directions.json` Patch-Day Canary Verification Pass (Wave 4D).
//!
//! After `sledgehammer-diff::patch` regenerates and auto-repairs an address table offline
//! on a new game build, [`build_patch_day_canary_plan`] pairs every `Moved`, `Repaired`, or
//! `Suspect` `Function` anchor with the game's already-saved Phase 1 `directions.json` and
//! packs them into schema-validated `sledgehammer.live-recipe/1` batch canary recipes
//! (`<= MAX_CANARY_STEPS` per boot). One short boot verifies every shifted/repaired function
//! live with zero LLM exploration.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sledgehammer_discover::patch::{PatchEntry, PatchReport, PatchStatus};
use sledgehammer_discover::run_directions::{Directions, Wish, ANY_STATE, UNKNOWN_STATE};
use sledgehammer_scan::TargetKind;

use crate::action_hunt::FnRva;
use crate::recipe::{
    CanaryMode, Recipe, SessionSpec, Step, DEFAULT_CANARY_REPEATS, DEFAULT_CANARY_WINDOW_MS,
    MAX_CANARIES, MAX_CANARY_COMPETING, MAX_CANARY_STEPS, RECIPE_SCHEMA,
};

/// Schema identifier written into patch-day verification plans.
pub const PATCH_VERIFY_SCHEMA: &str = "sledgehammer.patch-verify-plan/1";

/// One compiled patch-day verification plan containing ready-to-run `Recipe` batches.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatchVerifyPlan {
    /// [`PATCH_VERIFY_SCHEMA`].
    pub schema: String,
    /// New build SHA-256 from the [`PatchReport`].
    pub build: String,
    /// Number of `Moved` / `Repaired` / `Suspect` function anchors scheduled for live verification.
    pub total_targets: usize,
    /// Targets paired directly with a differential `directions.json` wish action.
    pub differential_targets: usize,
    /// Startup/registrar targets verified via Stage 0 -> Stage 1 boot canaries.
    pub boot_targets: usize,
    /// Continuous tick/frame/render targets verified via cadence canaries.
    pub cadence_targets: usize,
    /// Non-function or unchanged/unresolved anchors skipped by function canary replay.
    pub skipped_entries: usize,
    /// Schema-validated `sledgehammer.live-recipe/1` recipes (at most `MAX_CANARY_STEPS` each).
    pub recipes: Vec<Recipe>,
}

fn never_action_ids(d: &Directions) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for rule in &d.never {
        for word in rule.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))) {
            if d.action(word).is_some() {
                out.insert(word.to_owned());
            }
        }
    }
    out
}

fn find_matching_wish<'a>(entry_id: &str, d: &'a Directions) -> Option<&'a Wish> {
    let lower = entry_id.to_ascii_lowercase();
    d.wishes
        .iter()
        .find(|w| w.id.eq_ignore_ascii_case(entry_id))
        .or_else(|| {
            d.wishes.iter().find(|w| {
                w.action
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(entry_id))
            })
        })
        .or_else(|| {
            let tail = lower.rsplit('.').next()?;
            if tail.len() < 3 {
                return None;
            }
            d.wishes.iter().find(|w| {
                w.id.to_ascii_lowercase().ends_with(&format!(".{tail}"))
                    || w.action
                        .as_deref()
                        .is_some_and(|a| a.to_ascii_lowercase().ends_with(&format!(".{tail}")))
            })
        })
}

fn collect_rivals(entry: &PatchEntry, cand_rva: u32) -> Vec<FnRva> {
    let mut rivals = Vec::new();
    if let Some(rep) = &entry.repair {
        for c in &rep.candidates {
            let r = c.function.0;
            if r != 0 && r != cand_rva && !rivals.contains(&FnRva(r)) {
                rivals.push(FnRva(r));
                if rivals.len() == MAX_CANARIES - 1 {
                    break;
                }
            }
        }
    }
    rivals
}

fn build_step_for_entry(
    entry: &PatchEntry,
    d: &Directions,
    never: &BTreeSet<String>,
) -> Option<(String, Step, CanaryMode)> {
    let cand_rva = entry.new_rva?.0;
    if cand_rva == 0 {
        return None;
    }
    let rivals = collect_rivals(entry, cand_rva);

    // 1. Differential wish match from saved Phase 1 `directions.json`.
    if let Some(wish) = find_matching_wish(&entry.id, d) {
        if let Some(act_id) = wish.action.as_deref() {
            if let Some(act) = d.action(act_id) {
                if !never.contains(act_id) {
                    let screen = if act.from == ANY_STATE {
                        d.start.clone()
                    } else {
                        act.from.clone()
                    };
                    let competing: Vec<String> = wish
                        .competing
                        .iter()
                        .filter(|c| *c != act_id && d.action(c).is_some() && !never.contains(*c))
                        .take(MAX_CANARY_COMPETING)
                        .cloned()
                        .collect();
                    let expect_screen =
                        (act.to != UNKNOWN_STATE && act.to != screen).then(|| act.to.clone());
                    let after_action = expect_screen.as_deref().and_then(|to_state| {
                        d.actions
                            .iter()
                            .find(|a| {
                                a.from == to_state && a.to == screen && !never.contains(&a.id)
                            })
                            .map(|a| a.id.clone())
                    });
                    return Some((
                        screen,
                        Step::Canary {
                            goal_id: Some(entry.id.clone()),
                            candidate_rva: Some(FnRva(cand_rva)),
                            rivals,
                            mode: CanaryMode::Differential,
                            action: Some(act_id.to_owned()),
                            after_action,
                            competing,
                            expect_screen,
                            repeats: Some(DEFAULT_CANARY_REPEATS.min(2)),
                            window_ms: Some(DEFAULT_CANARY_WINDOW_MS),
                            min_hits: Some(1),
                            max_hits: None,
                        },
                        CanaryMode::Differential,
                    ));
                }
            }
        }
    }

    // 2. Startup / registrar functions -> boot canary.
    let lower = entry.id.to_ascii_lowercase();
    if lower.contains("registrar")
        || lower.contains("registry")
        || lower.contains("startup")
        || lower.ends_with(".init")
    {
        return Some((
            d.start.clone(),
            Step::Canary {
                goal_id: Some(entry.id.clone()),
                candidate_rva: Some(FnRva(cand_rva)),
                rivals,
                mode: CanaryMode::Boot,
                action: None,
                after_action: None,
                competing: Vec::new(),
                expect_screen: None,
                repeats: None,
                window_ms: None,
                min_hits: Some(1),
                max_hits: None,
            },
            CanaryMode::Boot,
        ));
    }

    // 3. Continuous frame / tick / render / update functions -> cadence canary.
    if lower.contains("tick")
        || lower.contains("frame")
        || lower.contains("present")
        || lower.contains("render")
        || lower.contains("update")
    {
        return Some((
            d.start.clone(),
            Step::Canary {
                goal_id: Some(entry.id.clone()),
                candidate_rva: Some(FnRva(cand_rva)),
                rivals,
                mode: CanaryMode::Cadence,
                action: None,
                after_action: None,
                competing: Vec::new(),
                expect_screen: None,
                repeats: None,
                window_ms: Some(1_000),
                min_hits: Some(5),
                max_hits: None,
            },
            CanaryMode::Cadence,
        ));
    }

    None
}

/// Builds a 1-boot (or minimal-boot when >16 targets) patch-day canary verification plan
/// pairing every `Moved`, `Repaired`, or `Suspect` function anchor in `report` with
/// `directions`. Every emitted [`Recipe`] is validated against [`Directions`] before returning.
///
/// # Errors
/// Returns an error if a synthesized recipe fails validation against `directions`.
pub fn build_patch_day_canary_plan(
    report: &PatchReport,
    directions: &Directions,
) -> Result<PatchVerifyPlan, String> {
    let never = never_action_ids(directions);
    let mut differential_targets = 0usize;
    let mut boot_targets = 0usize;
    let mut cadence_targets = 0usize;
    let mut skipped_entries = 0usize;

    // Group steps by required starting screen so each batch recipe runs cleanly in one boot.
    let mut by_screen: std::collections::BTreeMap<String, Vec<(String, Step)>> =
        std::collections::BTreeMap::new();

    for entry in &report.ids {
        let eligible = entry.kind == TargetKind::Function
            && matches!(
                entry.status,
                PatchStatus::Moved | PatchStatus::Repaired | PatchStatus::Suspect
            );
        if !eligible {
            skipped_entries += 1;
            continue;
        }
        let Some((screen, step, mode)) = build_step_for_entry(entry, directions, &never) else {
            skipped_entries += 1;
            continue;
        };
        match mode {
            CanaryMode::Differential => differential_targets += 1,
            CanaryMode::Boot => boot_targets += 1,
            CanaryMode::Cadence => cadence_targets += 1,
        }
        by_screen
            .entry(screen)
            .or_default()
            .push((entry.id.clone(), step));
    }

    let mut recipes = Vec::new();
    for (screen, items) in by_screen {
        for chunk in items.chunks(MAX_CANARY_STEPS) {
            let lead_goal = chunk
                .first()
                .map_or_else(|| "patch.verify".to_owned(), |(id, _)| id.clone());
            let steps: Vec<Step> = chunk.iter().map(|(_, s)| s.clone()).collect();
            let recipe = Recipe {
                schema: RECIPE_SCHEMA.to_owned(),
                goal: lead_goal,
                session: SessionSpec {
                    screen: screen.clone(),
                },
                steps,
            };
            recipe.check()?;
            recipe
                .check_with(directions)
                .map_err(|p| p.text().to_owned())?;
            recipes.push(recipe);
        }
    }

    let total_targets = differential_targets + boot_targets + cadence_targets;
    Ok(PatchVerifyPlan {
        schema: PATCH_VERIFY_SCHEMA.to_owned(),
        build: report.new_build.exe_sha256.clone(),
        total_targets,
        differential_targets,
        boot_targets,
        cadence_targets,
        skipped_entries,
        recipes,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use sledgehammer_discover::patch::PATCH_REPORT_SCHEMA;
    use sledgehammer_discover::regen::NewBuild;
    use sledgehammer_discover::repair::{Candidate, Confidence, Repair, Source};
    use sledgehammer_scan::Rva;

    use super::*;
    use crate::explore_ui::{build_draft_directions, ProbeObservation};

    #[test]
    fn builds_validated_single_boot_patch_day_canary_recipe_from_saved_directions() {
        let directions = build_draft_directions(
            "Sample RPG",
            "Sample.exe",
            "hud",
            500,
            &[
                ProbeObservation {
                    key: "M".into(),
                    changed_from_baseline: true,
                    delta_ratio: 0.45,
                    dhash_bits: Some(26),
                    screen_dhash: None,
                    toggled_by_same_key: true,
                    recovered_via_esc: false,
                    sub_tabs: Vec::new(),
                    canary_hits: Vec::new(),
                },
                ProbeObservation {
                    key: "I".into(),
                    changed_from_baseline: true,
                    delta_ratio: 0.40,
                    dhash_bits: Some(24),
                    screen_dhash: None,
                    toggled_by_same_key: true,
                    recovered_via_esc: false,
                    sub_tabs: Vec::new(),
                    canary_hits: Vec::new(),
                },
            ],
        )
        .unwrap();

        let report = PatchReport {
            schema: PATCH_REPORT_SCHEMA.to_owned(),
            new_build: NewBuild {
                exe_sha256: "a".repeat(64),
                exe_version: "2.0.1".into(),
                steam_build_id: Some(12345),
            },
            baseline: None,
            table_version_before: 1,
            table_version_after: 2,
            counts: BTreeMap::new(),
            needs_attention: 0,
            ids: vec![
                PatchEntry {
                    id: "ui.m.open".into(),
                    kind: TargetKind::Function,
                    status: PatchStatus::Repaired,
                    old_rva: Some(Rva(0x1000)),
                    new_rva: Some(Rva(0x1200)),
                    signature: Some(0),
                    checks: Vec::new(),
                    attempts: Vec::new(),
                    repair: Some(Repair {
                        confidence: Some(Confidence::High),
                        candidates: vec![
                            Candidate {
                                target: Rva(0x1200),
                                function: Rva(0x1200),
                                score: 94,
                                similarity: 90,
                                sources: BTreeSet::from([Source::Bytes]),
                                evidence: Vec::new(),
                                signatures: Vec::new(),
                                notes: Vec::new(),
                            },
                            Candidate {
                                target: Rva(0x1800),
                                function: Rva(0x1800),
                                score: 62,
                                similarity: 50,
                                sources: BTreeSet::from([Source::Cluster]),
                                evidence: Vec::new(),
                                signatures: Vec::new(),
                                notes: Vec::new(),
                            },
                        ],
                        notes: Vec::new(),
                    }),
                    applied: Some("auto".into()),
                    roads: None,
                },
                PatchEntry {
                    id: "core.frame_tick".into(),
                    kind: TargetKind::Function,
                    status: PatchStatus::Moved,
                    old_rva: Some(Rva(0x2000)),
                    new_rva: Some(Rva(0x2100)),
                    signature: Some(0),
                    checks: Vec::new(),
                    attempts: Vec::new(),
                    repair: None,
                    applied: None,
                    roads: None,
                },
                PatchEntry {
                    id: "core.registry_registrar".into(),
                    kind: TargetKind::Function,
                    status: PatchStatus::Moved,
                    old_rva: Some(Rva(0x3000)),
                    new_rva: Some(Rva(0x3100)),
                    signature: Some(0),
                    checks: Vec::new(),
                    attempts: Vec::new(),
                    repair: None,
                    applied: None,
                    roads: None,
                },
                PatchEntry {
                    id: "player.health".into(),
                    kind: TargetKind::FieldOffset,
                    status: PatchStatus::Unchanged,
                    old_rva: Some(Rva(0x130)),
                    new_rva: Some(Rva(0x130)),
                    signature: Some(0),
                    checks: Vec::new(),
                    attempts: Vec::new(),
                    repair: None,
                    applied: None,
                    roads: None,
                },
            ],
            road_counts: None,
        };

        let plan = build_patch_day_canary_plan(&report, &directions).unwrap();
        assert_eq!(plan.schema, PATCH_VERIFY_SCHEMA);
        assert_eq!(plan.total_targets, 3);
        assert_eq!(plan.differential_targets, 1);
        assert_eq!(plan.cadence_targets, 1);
        assert_eq!(plan.boot_targets, 1);
        assert_eq!(plan.skipped_entries, 1);
        assert_eq!(plan.recipes.len(), 1);
        assert_eq!(plan.recipes[0].steps.len(), 3);
        if let Step::Canary {
            mode,
            rivals,
            action,
            competing,
            ..
        } = &plan.recipes[0].steps[0]
        {
            assert_eq!(*mode, CanaryMode::Differential);
            assert_eq!(action.as_deref(), Some("ui.m.open"));
            assert_eq!(competing, &vec!["ui.i.open".to_owned()]);
            assert_eq!(rivals, &vec![FnRva(0x1800)]);
        } else {
            panic!("expected Canary step");
        }
    }
}
