//! 5-Phase Keystone Autonomous Playbook Scheduler (Wave 4D).
//!
//! Organizes a project's open goals into five progressive phases designed around **keystone
//! multipliers** (finding one parent object or singleton first unlocks 10-50 sibling leads
//! via `live_probe_diff`, locality `near` scans, `code_neighbors`, and `propagate_leads`):
//!
//! - **Phase 0 (`offline_intelligence`):** Static anchors, RTTI/UE5/IL2CPP reflection,
//!   `code_neighbors`, `propagate_leads`, and offline verification/replication.
//! - **Phase 1 (`boot_ui_hud_calibration`):** Save backups, boot, `explore_ui` (`dhash` +
//!   `input_bindings` + sub-tabs), `live_hud_watch` ROI calibration & zero-token scene cache,
//!   and UI/input/save-load goals.
//! - **Phase 2 (`safe_zone_batch_harvest`):** Safe-zone multi-stat `live_scan(batch)` sweeps
//!   (`<= 8` stats/pass), transform/camera/weapon/economy/progression keystones, and
//!   `live_probe_diff` sibling harvesting.
//! - **Phase 3 (`reactive_combat_world_loop`):** Native 30 Hz `live_react` combat & vitals
//!   loops (`hud_bar_drop`, `damage_flash`, `roi_changed`) plus bounded `live_steer` traversal
//!   for NPCs, quests, and world systems.
//! - **Phase 4 (`root_pointers_and_packaging`):** Static root pointer chains
//!   (`live_pointer_path`), fresh-restart verification, multi-witness signatures, and export.
//!
//! The first pass writes the plan; [`crate::plan_follow`] reads it back and says what the
//! run does next.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sledgehammer_discover::goals::{Goal, GoalCatalog, GoalStatus};
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_scan::TargetKind;

use crate::input_bindings::DiscoveredBinding;

/// Schema identifier written into `keystone-plan.json`.
pub const KEYSTONE_PLAN_SCHEMA: &str = "sledgehammer.keystone-plan/1";
/// File name written inside the Autopilot run directory alongside `first-pass.json`.
pub const KEYSTONE_PLAN_FILE: &str = "keystone-plan.json";
/// Maximum numeric stats grouped into one single-pass `live_scan(batch)` sweep.
pub const MAX_SCAN_BATCH_SIZE: usize = 8;
/// Maximum simultaneous hardware watchpoints (`DR0..DR3`) or passive canaries per pass.
pub const MAX_HARDWARE_BATCH_SIZE: usize = 4;

/// Progressive phase of the autonomous "Play & Map" playbook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookPhase {
    /// Phase 0: zero-live-time offline intelligence, reflection, and static lead verification.
    OfflineIntelligence,
    /// Phase 1: save backup, boot, `dhash` UI/sub-tab crawl, HUD ROI & scene-cache calibration.
    BootUiCalibration,
    /// Phase 2: safe-zone single-pass batch scans (`<= 8`) and keystone `live_probe_diff` fan-out.
    SafeZoneBatchHarvest,
    /// Phase 3: reactive 30 Hz `live_react` combat/vitals/quest capture and `live_steer` traversal.
    ReactiveCombatWorld,
    /// Phase 4: static root pointer paths (`live_pointer_path`), restart proof, and packaging.
    RootPointersPackaging,
}

impl PlaybookPhase {
    /// Numeric phase index `0..=4`.
    #[must_use]
    pub const fn index(self) -> u8 {
        match self {
            Self::OfflineIntelligence => 0,
            Self::BootUiCalibration => 1,
            Self::SafeZoneBatchHarvest => 2,
            Self::ReactiveCombatWorld => 3,
            Self::RootPointersPackaging => 4,
        }
    }

    /// Stable machine identifier.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::OfflineIntelligence => "offline_intelligence",
            Self::BootUiCalibration => "boot_ui_hud_calibration",
            Self::SafeZoneBatchHarvest => "safe_zone_batch_harvest",
            Self::ReactiveCombatWorld => "reactive_combat_world_loop",
            Self::RootPointersPackaging => "root_pointers_and_packaging",
        }
    }

    /// Short human-readable title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::OfflineIntelligence => "Phase 0: Offline Intelligence",
            Self::BootUiCalibration => "Phase 1: Boot, UI Graph & HUD Calibration",
            Self::SafeZoneBatchHarvest => "Phase 2: Safe-Zone Batch & Object Harvest",
            Self::ReactiveCombatWorld => "Phase 3: Reactive Combat, Quests & World Loop",
            Self::RootPointersPackaging => "Phase 4: Root Pointers, Restart Proof & Packaging",
        }
    }

    /// Concise goal of this phase.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::OfflineIntelligence => {
                "Pre-solve static anchors, RTTI/reflection leads, code neighbors, and offline replications before launching the game."
            }
            Self::BootUiCalibration => {
                "Back up saves, boot cleanly, crawl reversible menus and sub-tabs via dhash + input_bindings, register HUD ROIs, and cache screen states."
            }
            Self::SafeZoneBatchHarvest => {
                "Batch up to 8 safe-zone stats in one RAM sweep, watchpoint keystone objects, and fan out sibling fields with live_probe_diff + near scans."
            }
            Self::ReactiveCombatWorld => {
                "Run 30 Hz live_react triggers (hud_bar_drop, damage_flash, roi_changed) and bounded live_steer traversal to lock vitals, combat, NPCs, and quests."
            }
            Self::RootPointersPackaging => {
                "Anchor live heap objects back to static .data/.bss roots with live_pointer_path, confirm across a fresh restart, and synthesize multi-witness signatures."
            }
        }
    }

    /// Primary Sledgehammer tools used in this phase.
    #[must_use]
    pub fn recommended_tools(self) -> Vec<&'static str> {
        match self {
            Self::OfflineIntelligence => vec![
                "goal_brief",
                "anchor_search",
                "function_inspect",
                "struct_slice",
                "member_users",
                "propagate_leads",
                "verify_candidates",
                "run_replication",
            ],
            Self::BootUiCalibration => vec![
                "live_focus_game",
                "live_wait_settled",
                "live_hud_watch",
                "run_recipe",
            ],
            Self::SafeZoneBatchHarvest => vec![
                "live_scan",
                "live_watch",
                "live_hits",
                "live_probe_diff",
                "live_promote_watchpoint",
                "propagate_leads",
            ],
            Self::ReactiveCombatWorld => vec![
                "live_hud_watch",
                "live_react",
                "live_steer",
                "live_feed_burst",
                "live_probe_diff",
                "live_watch",
            ],
            Self::RootPointersPackaging => vec![
                "live_pointer_path",
                "verify_candidates",
                "judge_goal",
                "request_approval",
                "export_preview",
            ],
        }
    }

    /// The phases, in the order a run takes them.
    pub const ALL: [Self; 5] = [
        Self::OfflineIntelligence,
        Self::BootUiCalibration,
        Self::SafeZoneBatchHarvest,
        Self::ReactiveCombatWorld,
        Self::RootPointersPackaging,
    ];
}

/// One open goal scheduled into a [`PhasePlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledGoal {
    /// Goal identifier from `goals.json`.
    pub id: String,
    /// Target kind (`function`, `field_offset`, `global`, `vtable`, etc.).
    pub kind: String,
    /// Current lifecycle status (`pending`, `lead`, `observed_live`).
    pub status: String,
    /// `true` when solving this goal unlocks sibling fields/functions or downstream goals.
    pub is_keystone: bool,
    /// Prerequisite goal IDs declared on this goal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Number of other open goals that depend on this goal.
    pub unlock_count: usize,
    /// Assigned playbook phase.
    pub phase: PlaybookPhase,
    /// Recommended concrete discovery tactic for this goal.
    pub strategy: String,
}

/// Ordered work plan for one playbook phase (`0..=4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhasePlan {
    /// Numeric phase index `0..=4`.
    pub phase_index: u8,
    /// Stable phase identifier.
    pub id: String,
    /// Human-readable phase title.
    pub title: String,
    /// Short phase summary.
    pub summary: String,
    /// Primary tools recommended for this phase.
    pub recommended_tools: Vec<String>,
    /// Open goals assigned to this phase, sorted keystones-first.
    pub goals: Vec<ScheduledGoal>,
    /// Numeric field goals chunked into `<= 8`-slot batches for single-pass `live_scan(batch)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scan_batches: Vec<Vec<String>>,
    /// Function/watch goals chunked into `<= 4`-slot batches for `DR0..DR3` or `CanaryArm`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hardware_batches: Vec<Vec<String>>,
}

/// Complete 5-phase keystone execution plan generated deterministically for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeystonePlan {
    /// [`KEYSTONE_PLAN_SCHEMA`].
    pub schema: String,
    /// Main executable SHA-256 bound to this plan.
    pub build: String,
    /// Total open (`pending` + `lead` + `observed_live`) goals scheduled.
    pub total_open: usize,
    /// Number of open goals marked as subsystem keystones.
    pub keystone_count: usize,
    /// Number of offline input bindings discovered to seed UI/action play.
    pub discovered_bindings: usize,
    /// Ordered 5 phases (`0..=4`).
    pub phases: Vec<PhasePlan>,
}

impl KeystonePlan {
    /// Renders a concise, clean-room Markdown overview of the 5-phase plan.
    #[must_use]
    pub fn summary_markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Keystone Plan ({} open goals, {} keystones, {} seeded input bindings):",
            self.total_open, self.keystone_count, self.discovered_bindings
        );
        for p in &self.phases {
            let _ = writeln!(
                out,
                "- {} — {} goal(s), {} batch scan group(s), {} 4-slot hw batch(es)",
                p.title,
                p.goals.len(),
                p.scan_batches.len(),
                p.hardware_batches.len()
            );
        }
        out
    }
}

fn is_keystone_id(goal: &Goal, unlock_count: usize) -> bool {
    if unlock_count > 0 {
        return true;
    }
    let lower = goal.id.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "player",
        "local_player",
        "world",
        "game_instance",
        "weapon",
        "inventory",
        "camera",
        "ui_manager",
        "uimanager",
        "quest_system",
        "save_manager",
        "save_game",
        "entity",
        "actor",
        "stats",
        "component",
        "frame_tick",
        "singleton",
    ];
    KEYWORDS.iter().any(|k| lower.contains(k))
        || matches!(goal.kind, TargetKind::Data | TargetKind::Vtable)
}

fn classify_phase(goal: &Goal, directions: Option<&Directions>) -> (PlaybookPhase, &'static str) {
    if goal.status == GoalStatus::ObservedLive {
        return (
            PlaybookPhase::RootPointersPackaging,
            "anchor heap object via live_pointer_path, confirm across restart, and synthesize multi-witness signatures",
        );
    }

    // Existing offline Lead with static candidate -> verify & replicate offline first in Phase 0.
    if goal.status == GoalStatus::Lead
        && goal.candidate.is_some()
        && matches!(
            goal.kind,
            TargetKind::Function | TargetKind::Data | TargetKind::Vtable
        )
    {
        return (
            PlaybookPhase::OfflineIntelligence,
            "verify_candidates + run_replication + propagate_leads before spending live time",
        );
    }
    phase_in_game(goal, directions)
}

/// The phase whose play reaches `goal`, whatever its status: where a goal goes once its
/// offline work is over. [`PlaybookPhase::OfflineIntelligence`] when its ID names no kind
/// of play.
pub(crate) fn phase_in_game(
    goal: &Goal,
    directions: Option<&Directions>,
) -> (PlaybookPhase, &'static str) {
    let lower = goal.id.to_ascii_lowercase();
    let wish_matched = directions.is_some_and(|d| {
        d.wishes
            .iter()
            .any(|w| w.id.eq_ignore_ascii_case(&goal.id) || w.action.as_deref() == Some(&goal.id))
    });

    // Reactive combat / vitals / NPC / quest / traversal loop -> Phase 3.
    const COMBAT_WORLD_KEYS: &[&str] = &[
        "health",
        ".hp",
        "_hp",
        "stamina",
        "mana",
        "energy",
        "shield",
        "armor",
        "damage",
        "heal",
        "combat",
        "dodge",
        "parry",
        "enemy",
        "npc",
        "quest",
        "objective",
        "fast_travel",
        "weather",
        "time_of_day",
    ];
    if COMBAT_WORLD_KEYS.iter().any(|k| lower.contains(k)) {
        return (
            PlaybookPhase::ReactiveCombatWorld,
            "arm live_hud_watch + live_react (hud_bar_drop/damage_flash/roi_changed -> scan_next/probe_diff/pause_game) with live_steer",
        );
    }

    // UI / menu / input / save-load / pause / boot -> Phase 1.
    const UI_BOOT_KEYS: &[&str] = &[
        "ui.",
        "menu",
        "map",
        "journal",
        "pause",
        "save",
        "load",
        "input",
        "hud",
        "boot",
        "registrar",
        "registry",
        "frame_tick",
    ];
    if wish_matched || UI_BOOT_KEYS.iter().any(|k| lower.contains(k)) {
        return (
            PlaybookPhase::BootUiCalibration,
            "discover via dhash explore_ui + input_bindings + passive canaries during Phase 1 UI crawl",
        );
    }

    // Safe-zone numeric stats, transform, camera, weapon, economy, progression -> Phase 2.
    const SAFE_BATCH_KEYS: &[&str] = &[
        "ammo",
        "currency",
        "gold",
        "money",
        "eddies",
        "xp",
        "level",
        "skill",
        "attribute",
        "perk",
        "weight",
        "inventory",
        "item",
        "shop",
        "vendor",
        "camera",
        "fov",
        "pos",
        "coord",
        "transform",
        "weapon",
        "player",
    ];
    if goal.kind == TargetKind::FieldOffset || SAFE_BATCH_KEYS.iter().any(|k| lower.contains(k)) {
        return (
            PlaybookPhase::SafeZoneBatchHarvest,
            "seed via single-pass live_scan(batch), watchpoint keystone base, and fan out siblings via live_probe_diff + near scan",
        );
    }

    (
        PlaybookPhase::OfflineIntelligence,
        "triage offline via anchor_search, function_inspect (code_neighbors/related_functions), and propagate_leads",
    )
}

fn kind_label(kind: TargetKind) -> &'static str {
    kind.as_str()
}

/// Deterministically builds the 5-phase keystone execution plan from a project's open goals,
/// optional `directions.json`, and optional offline-discovered input bindings.
#[must_use]
pub fn build_keystone_plan(
    catalog: &GoalCatalog,
    directions: Option<&Directions>,
    bindings: &[DiscoveredBinding],
) -> KeystonePlan {
    let open_goals: Vec<&Goal> = catalog
        .goals
        .iter()
        .filter(|g| !matches!(g.status, GoalStatus::Approved | GoalStatus::Held))
        .collect();

    let mut unlock_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for g in &open_goals {
        for dep in &g.depends_on {
            *unlock_counts.entry(dep.as_str()).or_default() += 1;
        }
    }

    let mut by_phase: BTreeMap<PlaybookPhase, Vec<ScheduledGoal>> = BTreeMap::new();
    let mut keystone_count = 0usize;
    for goal in &open_goals {
        let unlocks = unlock_counts.get(goal.id.as_str()).copied().unwrap_or(0);
        let is_keystone = is_keystone_id(goal, unlocks);
        if is_keystone {
            keystone_count += 1;
        }
        let (phase, strategy) = classify_phase(goal, directions);
        by_phase.entry(phase).or_default().push(ScheduledGoal {
            id: goal.id.clone(),
            kind: kind_label(goal.kind).to_owned(),
            status: goal.status.as_str().to_owned(),
            is_keystone,
            depends_on: goal.depends_on.clone(),
            unlock_count: unlocks,
            phase,
            strategy: strategy.to_owned(),
        });
    }

    let mut phases = Vec::with_capacity(5);
    for phase in PlaybookPhase::ALL {
        let mut goals = by_phase.remove(&phase).unwrap_or_default();
        // Keystones first, then highest unlock fan-out, then fewest unmet prerequisites, then ID.
        goals.sort_by(|a, b| {
            b.is_keystone
                .cmp(&a.is_keystone)
                .then(b.unlock_count.cmp(&a.unlock_count))
                .then(a.depends_on.len().cmp(&b.depends_on.len()))
                .then(a.id.cmp(&b.id))
        });

        let field_ids: Vec<String> = goals
            .iter()
            .filter(|g| g.kind == "field_offset")
            .map(|g| g.id.clone())
            .collect();
        let scan_batches: Vec<Vec<String>> = field_ids
            .chunks(MAX_SCAN_BATCH_SIZE)
            .map(<[String]>::to_vec)
            .collect();

        let hw_ids: Vec<String> = goals
            .iter()
            .filter(|g| g.kind == "function" || g.kind == "field_offset")
            .map(|g| g.id.clone())
            .collect();
        let hardware_batches: Vec<Vec<String>> = hw_ids
            .chunks(MAX_HARDWARE_BATCH_SIZE)
            .map(<[String]>::to_vec)
            .collect();

        phases.push(PhasePlan {
            phase_index: phase.index(),
            id: phase.id().to_owned(),
            title: phase.title().to_owned(),
            summary: phase.summary().to_owned(),
            recommended_tools: phase
                .recommended_tools()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            goals,
            scan_batches,
            hardware_batches,
        });
    }

    KeystonePlan {
        schema: KEYSTONE_PLAN_SCHEMA.to_owned(),
        build: catalog.build.clone(),
        total_open: open_goals.len(),
        keystone_count,
        discovered_bindings: bindings.len(),
        phases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_discover::goals::{GoalCatalog, GoalSource, Playbook, GOALS_SCHEMA};

    fn mk_goal(id: &str, kind: TargetKind, status: GoalStatus, deps: &[&str]) -> Goal {
        Goal {
            id: id.to_owned(),
            title: id.to_owned(),
            description: String::new(),
            domain: "cap.game".to_owned(),
            kind,
            source: GoalSource::Custom,
            playbook: Playbook::ValueWatchpoint,
            status,
            depends_on: deps.iter().map(|s| (*s).to_owned()).collect(),
            candidate: None,
            evidence: Vec::new(),
            hold_reason: None,
            held_from_build: None,
            held_approval: None,
            approval: None,
        }
    }

    #[test]
    fn schedules_open_goals_into_five_phases_with_keystones_first_and_batches() {
        let catalog = GoalCatalog {
            schema: GOALS_SCHEMA.to_owned(),
            build: "deadbeef".repeat(8),
            project_revision: None,
            framework_id: None,
            enabled_packs: Vec::new(),
            goals: vec![
                mk_goal(
                    "ui.map.open",
                    TargetKind::Function,
                    GoalStatus::Pending,
                    &[],
                ),
                mk_goal(
                    "player.mag_ammo",
                    TargetKind::FieldOffset,
                    GoalStatus::Pending,
                    &["player.weapon"],
                ),
                mk_goal("player.weapon", TargetKind::Data, GoalStatus::Pending, &[]),
                mk_goal(
                    "player.currency",
                    TargetKind::FieldOffset,
                    GoalStatus::Pending,
                    &[],
                ),
                mk_goal(
                    "player.health",
                    TargetKind::FieldOffset,
                    GoalStatus::Pending,
                    &[],
                ),
                mk_goal(
                    "combat.take_damage",
                    TargetKind::Function,
                    GoalStatus::Pending,
                    &[],
                ),
                mk_goal(
                    "player.max_health",
                    TargetKind::FieldOffset,
                    GoalStatus::ObservedLive,
                    &[],
                ),
                mk_goal(
                    "already.done",
                    TargetKind::Function,
                    GoalStatus::Approved,
                    &[],
                ),
            ],
        };

        let plan = build_keystone_plan(&catalog, None, &[]);
        assert_eq!(plan.schema, KEYSTONE_PLAN_SCHEMA);
        assert_eq!(plan.total_open, 7);
        assert_eq!(plan.phases.len(), 5);

        // Phase 1 gets ui.map.open
        assert_eq!(plan.phases[1].goals.len(), 1);
        assert_eq!(plan.phases[1].goals[0].id, "ui.map.open");

        // Phase 2 gets player.weapon FIRST (keystone with unlock_count == 1), then ammo/currency
        let p2: Vec<&str> = plan.phases[2].goals.iter().map(|g| g.id.as_str()).collect();
        assert_eq!(p2[0], "player.weapon", "{p2:?}");
        assert!(plan.phases[2].goals[0].is_keystone);
        assert_eq!(plan.phases[2].goals[0].unlock_count, 1);
        assert_eq!(plan.phases[2].scan_batches.len(), 1);

        // Phase 3 gets player.health + combat.take_damage
        let p3: Vec<&str> = plan.phases[3].goals.iter().map(|g| g.id.as_str()).collect();
        assert!(p3.contains(&"player.health"), "{p3:?}");
        assert!(p3.contains(&"combat.take_damage"), "{p3:?}");

        // Phase 4 gets ObservedLive goals ready for live_pointer_path + restart verification
        assert_eq!(plan.phases[4].goals.len(), 1);
        assert_eq!(plan.phases[4].goals[0].id, "player.max_health");
        assert!(plan.summary_markdown().contains("7 open goals"));
    }
}
