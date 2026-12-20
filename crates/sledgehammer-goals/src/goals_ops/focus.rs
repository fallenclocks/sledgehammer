//! Local-only question classification and bounded structural inspection hints.
use super::*;
use crate::goals::{starter_pack_goals, StarterPackId};
use sledgehammer_index::catalog::ImportUseKind;

#[cfg(test)]
mod tests;

/// Validate before opening a workspace. Never echo rejected input.
///
/// # Errors
/// Rejects empty, oversized or control-bearing questions.
pub fn validate_focus_question(question: &str) -> Result<(), String> {
    if question.len() > 512
        || question.chars().any(char::is_control)
        || !question.chars().any(char::is_alphanumeric)
    {
        return Err("Enter a single-line goal ID or question of up to 512 bytes.".into());
    }
    Ok(())
}

// Only this closed vocabulary can select evidence. Never use free text as a search needle.
const ROLES: &[(&str, &[&str], &str)] = &[
    (
        "core.save_load",
        &["save", "saves", "saving", "autosave", "quicksave", "savegame", "savegames", "sav", "checkpoint"],
        "Trace the buffer passed to WriteFile back to state serialization. Exclude settings and logs.",
    ),
    (
        "core.asset_loader",
        &["asset", "assets", "archive", "archives", "texture", "textures", "mesh", "pak", "bundle", "dds", "content", "meshes", "bundles"],
        "Follow ReadFile output into resource decoding. Exclude save restoration and preferences.",
    ),
    (
        "rpg.health_damage",
        &["health", "hp", "damage", "heal", "healing", "immortality"],
        "Compare damage and healing paths. Identify the player field writer and exclude HUD-only readers.",
    ),
    (
        "core.camera_transform",
        &["camera", "cameras", "fieldofview", "fov", "viewmatrix", "projection"],
        "Follow the transform into view updates. Compare gameplay and cutscene cameras.",
    ),
    (
        "rpg.inventory_give",
        &["inventory", "inventories", "giveitem", "additem", "items", "item", "backpack"],
        "Trace an item grant into storage and exclude menu-only refreshes.",
    ),
    (
        "rpg.currency",
        &["currency", "currencies", "gold", "coin", "coins", "money", "credits", "wallet", "eddies"],
        "Compare purchase and reward writes to the same balance. Exclude price displays.",
    ),
    (
        "rpg.progression",
        &["xp", "experience", "progression", "levelup"],
        "Compare experience awards with level-up checks and exclude display formatting.",
    ),
    (
        "rpg.quest_state",
        &["quest", "quests", "objective", "objectives"],
        "Compare objective changes with quest log refreshes.",
    ),
    (
        "rpg.entity_spawn",
        &["spawn", "spawner", "spawning"],
        "Trace creation to world insertion and exclude previews.",
    ),
    (
        "core.local_player",
        &["localplayer"],
        "Compare the active player accessor against other entity lookups.",
    ),
    (
        "core.pause_menu",
        &["pause", "paused"],
        "Compare pause state changes against ordinary menu refreshes.",
    ),
    (
        "core.frame_tick",
        &["frame", "frames", "tick", "ticks", "present"],
        "Compare per-frame callers against initialization code.",
    ),
];

fn matches_terms(text: &str, terms: &[&str]) -> bool {
    // Recognize identifiers like PlayerHealth without matching "quest" inside "request".
    let matched = |word: &str| terms.iter().any(|term| word.eq_ignore_ascii_case(term));
    text.split(|c: char| !c.is_ascii_alphabetic()).any(|word| {
        let mut start = 0;
        for (index, pair) in word.as_bytes().windows(2).enumerate() {
            if pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase() {
                if matched(&word[start..=index]) {
                    return true;
                }
                start = index + 1;
            }
        }
        matched(word) || (start > 0 && matched(&word[start..]))
    })
}

fn question_role(question: &str) -> Option<&'static str> {
    let question = question
        .split_once('?')
        .map_or(question, |(first, _)| first);
    if matches_terms(
        question,
        &[
            "settings",
            "config",
            "preferences",
            "reports",
            "report",
            "logs",
            "log",
            "screenshot",
            "screenshots",
        ],
    ) {
        return None;
    }
    let words = question
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    if words.windows(3).any(|w| w == ["field", "of", "view"]) {
        return Some("core.camera_transform");
    }
    ROLES
        .iter()
        .find(|(_, terms, _)| matches_terms(question, terms))
        .map(|r| r.0)
        .or_else(|| {
            words
                .windows(2)
                .any(|w| w == ["local", "player"])
                .then_some("core.local_player")
        })
}

// Suggest structural filters only. No user-supplied query or unverified address is forwarded.
fn structural_search(question: &str, playbook: Playbook) -> Value {
    let categories: &[(ApiCategory, &[&str])] = &[
        (
            ApiCategory::Input,
            &[
                "input",
                "keyboard",
                "mouse",
                "controller",
                "gamepad",
                "buttons",
            ],
        ),
        (
            ApiCategory::Render,
            &[
                "render",
                "rendering",
                "graphics",
                "shader",
                "shaders",
                "display",
            ],
        ),
        (
            ApiCategory::Audio,
            &["audio", "sound", "sounds", "music", "volume"],
        ),
        (
            ApiCategory::FileIo,
            &[
                "file", "files", "disk", "settings", "config", "logs", "save", "assets",
            ],
        ),
    ];
    let mut args = json!({"limit": 6});
    if let Some((category, _)) = categories
        .iter()
        .find(|(_, terms)| matches_terms(question, terms))
    {
        args["api_category"] = json!(category.as_str());
    } else if matches!(playbook, Playbook::ValueWatchpoint)
        || matches_terms(question, &["state", "writes", "writer", "value"])
    {
        args["signal"] = json!(AnchorSignal::StringGlobalWrite);
    } else {
        args["signal"] = json!(AnchorSignal::RegistryTarget);
    }
    json!({"tool": "anchor_search", "args": args})
}

#[derive(Default)]
struct Support {
    text: bool,
    registry: bool,
    incidental: bool,
    api: bool,
    contrary: bool,
}

impl GoalWorkspace {
    /// Select or privately add a question. Never proposes, verifies or approves a binding.
    ///
    /// # Errors
    /// Returns a validation or catalog persistence error.
    pub fn focus_goal(&mut self, question_or_id: &str) -> Result<Value, String> {
        self.focus_goal_guarded(question_or_id, |_, _| Ok(()))
    }

    /// Resolve against a temporary catalog and check the selection before saving it.
    /// # Errors
    /// Returns a validation, guard or persistence error without installing rejected goals.
    pub fn focus_goal_guarded(
        &mut self,
        question_or_id: &str,
        guard: impl FnOnce(&GoalCatalog, &Goal) -> Result<(), String>,
    ) -> Result<Value, String> {
        validate_focus_question(question_or_id)?;
        self.reload_goals()?;
        let q = question_or_id.trim();
        let normalized = q
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let id = if let Some(existing) = self.catalog.get(q) {
            existing.id.clone()
        } else if let Some(starter) = StarterPackId::all()
            .iter()
            .flat_map(|p| starter_pack_goals(*p))
            .find(|g| g.id == normalized || g.title.eq_ignore_ascii_case(q))
        {
            starter.id
        } else if ["core.", "rpg.", "jackpot.", "custom."]
            .iter()
            .any(|p| normalized.starts_with(p))
        {
            return Err("Unknown goal ID.".into());
        } else {
            question_role(q).map_or_else(
                || format!("custom.focus.{}", &file_sha256(normalized.as_bytes())[..24]),
                str::to_owned,
            )
        };
        let created = self.catalog.get(&id).is_none();
        let mut staged = self.catalog.clone();
        if created {
            if let Some(pack) = StarterPackId::all()
                .iter()
                .find(|p| starter_pack_goals(**p).iter().any(|g| g.id == id))
            {
                staged.add_starter_pack(*pack);
            } else {
                staged.add_custom_goal(Some(&id), q, q, None, None)?;
            }
            if staged.get(&id).is_none() {
                return Err("Goal catalog is full.".into());
            }
        }
        guard(&self.catalog, staged.get(&id).ok_or("Goal unavailable.")?)?;
        if created {
            crate::goals::save_if_current(&self.project_dir, &staged, Some(&self.catalog))?;
            self.catalog = staged;
        }
        let goal = self.catalog.get(&id).ok_or("Goal unavailable.")?;
        let blocked = !self.catalog.assess(goal).blocked_by.is_empty();
        let mut ranked = if blocked || goal.status == GoalStatus::Held {
            Vec::new()
        } else {
            self.focus_anchors(goal, 6).unwrap_or_default()
        };
        let tied = ranked.len() > 1 && ranked[0]["score"] == ranked[1]["score"];
        let rivals = ranked.split_off(usize::from(!ranked.is_empty() && !tied));
        let next = if goal.status == GoalStatus::Held {
            "Review the existing hold with the owner before proceeding."
        } else if blocked {
            "Resolve prerequisites before pursuing this goal."
        } else if tied {
            "Equal support. Inspect callers of the tied rivals and compare the target action with an unrelated action before choosing."
        } else if ranked.is_empty() {
            "No distinguishing indexed evidence. Search structural anchors, inspect callers and compare the target action with an unrelated action."
        } else {
            ROLES
                .iter()
                .find(|r| r.0 == id)
                .map_or("Compare callers against a negative control.", |r| r.2)
        };
        let search = if ranked.is_empty() && !tied && !blocked && goal.status != GoalStatus::Held {
            Some(structural_search(&goal.title, goal.playbook))
        } else {
            None
        };
        Ok(json!({
            "goal_id": id,
            "created": created,
            "kind": goal.kind,
            "playbook": goal.playbook,
            "status": goal.status,
            "blocked": blocked,
            "outcome": if ranked.is_empty() { "abstain" } else { "inspect" },
            "tied": tied,
            "next_step": next,
            "structural_search": search,
            "clues": ranked,
            "rivals": rivals,
            "inspection_only": true
        }))
    }

    pub(super) fn focus_anchors(&self, goal: &Goal, limit: usize) -> Option<Vec<Value>> {
        if goal.id.starts_with("custom.focus.") {
            return Some(Vec::new());
        }
        let mut hits = rank(&self.index, &goal.id, limit, Some(self), None)?;
        for hit in &mut hits {
            let rva = hit["rva"].as_u64()?;
            hit["rva"] = json!(format!("0x{rva:X}"));
            hit["source_ref"] = json!(format!("fn:0x{rva:08X}"));
        }
        Some(hits)
    }
}

/// Score indexed companion functions only. Numeric RVAs belong to the supplied module.
#[must_use]
pub fn companion_focus(index: &ModuleIndex, graph: &CompanionGraph, goal_id: &str) -> Vec<Value> {
    rank(index, goal_id, 6, None, Some(graph)).unwrap_or_default()
}

fn rank(
    index: &ModuleIndex,
    goal_id: &str,
    limit: usize,
    main: Option<&GoalWorkspace>,
    companion: Option<&CompanionGraph>,
) -> Option<Vec<Value>> {
    let &(role, terms, _) = ROLES.iter().find(|r| r.0 == goal_id)?;
    let eligible = |rva: u32| {
        rva != 0
            && index.functions.contains_key(&Rva(rva))
            && main.is_none_or(|ws| !ws.library_labels.contains_key(&rva))
    };
    let api = match role {
        "core.save_load" => Some("WriteFile"),
        "core.asset_loader" => Some("ReadFile"),
        _ => None,
    };
    let catalog = &index.harvest.catalog;
    let mut support = BTreeMap::<u32, Support>::new();
    for s in &catalog.strings {
        let text = matches_terms(&s.text, terms);
        let incidental = api.is_some() && incidental_category(&s.text).is_some();
        if !text && !incidental {
            continue;
        }
        for owner in s.uses.iter().filter_map(|u| u.function) {
            let hit = support.entry(owner.0).or_default();
            hit.text |= text;
            hit.incidental |= incidental;
        }
    }
    for entry in catalog.registries.iter().flat_map(|reg| &reg.entries) {
        if matches!(&entry.name, EntryName::Text(t) if matches_terms(t,terms)) {
            support.entry(entry.target.0).or_default().registry = true;
        }
    }
    if let Some(symbol) = api {
        for import in &catalog.imports {
            if !is_file_transfer(&import.dll, &import.symbol) {
                continue;
            }
            for owner in import
                .uses
                .iter()
                .filter(|u| u.kind != ImportUseKind::AddressLoad)
                .filter_map(|u| u.function)
            {
                let hit = support.entry(owner.0).or_default();
                if import.symbol.starts_with(symbol) {
                    hit.api = true;
                } else {
                    hit.contrary = true;
                }
            }
        }
    }
    if support.is_empty() {
        return Some(Vec::new());
    }
    let mut ranked = Vec::new();
    for (&rva, hit) in &support {
        if !eligible(rva) || hit.incidental || (hit.contrary && !hit.api) {
            continue;
        }
        let supports = |other: &u32| {
            *other != rva
                && eligible(*other)
                && support
                    .get(other)
                    .is_some_and(|s| !s.incidental && !s.contrary && (s.text || s.registry))
        };
        let (related, writer) = if let Some(ws) = main {
            (
                ws.callers_by_rva
                    .get(&rva)
                    .into_iter()
                    .chain(ws.callees_by_rva.get(&rva))
                    .flatten()
                    .any(supports),
                ws.globals_written_by_rva.contains_key(&rva),
            )
        } else {
            let graph = companion?;
            (
                graph
                    .callers(rva)
                    .chain(graph.callees(rva))
                    .any(|other| supports(&other)),
                graph.writers.contains(&rva),
            )
        };
        if !(hit.text || hit.registry || (hit.api && related)) {
            continue;
        }
        let mut reasons = vec![role];
        let mut score = 0;
        if hit.text {
            score += 30;
            reasons.push("category_reference");
        }
        if hit.registry {
            score += 40;
            reasons.push("registry_target");
        }
        if related {
            score += 10;
            reasons.push("related_function");
        }
        if hit.api {
            score += 60;
            reasons.push(if api == Some("WriteFile") {
                "direct_WriteFile"
            } else {
                "direct_ReadFile"
            });
        }
        if writer {
            score += 5;
            reasons.push("global_write");
        }
        ranked.push((std::cmp::Reverse(score), rva, reasons));
    }
    ranked.sort_unstable();
    let mut out = Vec::new();
    for (std::cmp::Reverse(score), rva, reasons) in ranked.into_iter().take(limit) {
        let mut signals = main
            .and_then(|ws| ws.anchor_queue.items.iter().find(|item| item.rva.0 == rva))
            .map(|item| item.signals.clone())
            .unwrap_or_default();
        let hit = &support[&rva];
        for (present, signal) in [
            (hit.api, AnchorSignal::ApiBoundary),
            (hit.registry, AnchorSignal::RegistryTarget),
        ] {
            if present && !signals.contains(&signal) {
                signals.push(signal);
            }
        }
        if signals.is_empty() {
            signals.push(AnchorSignal::Unanchored);
        }
        out.push(json!({
                "rva": rva,
                "score": score, "reasons": reasons, "signals": signals,
                "label": role, "summary": "Structural inspection point only. Verify behavior independently."
            }));
    }
    Some(out)
}

fn is_file_transfer(dll: &str, symbol: &str) -> bool {
    matches!(
        symbol,
        "WriteFile" | "ReadFile" | "WriteFileEx" | "ReadFileEx"
    ) && classify_import(dll, symbol) == ApiCategory::FileIo
}

fn incidental_category(text: &str) -> Option<&'static str> {
    let groups: &[(&str, &[&str])] = &[
        (
            "preferences",
            &[
                "settings",
                "config",
                "configuration",
                "ini",
                "pref",
                "prefs",
                "preference",
                "preferences",
            ],
        ),
        ("logging", &["log", "logs", "logging"]),
        (
            "diagnostic",
            &[
                "report",
                "reports",
                "telemetry",
                "diagnostic",
                "diagnostics",
                "crash",
                "dump",
            ],
        ),
        ("screenshot", &["screenshot", "screenshots"]),
    ];
    groups
        .iter()
        .find(|(_, terms)| matches_terms(text, terms))
        .map(|g| g.0)
}

/// Sorted numeric adjacency lists for a native companion. Main images already own these maps.
pub struct CompanionGraph {
    calls: Vec<(u32, u32)>,
    reverse: Vec<(u32, u32)>,
    writers: BTreeSet<u32>,
    globals: Vec<(u32, u32)>,
}

fn values(edges: &[(u32, u32)], owner: u32) -> impl Iterator<Item = u32> + '_ {
    let start = edges.partition_point(|&(key, _)| key < owner);
    edges[start..]
        .iter()
        .take_while(move |&&(key, _)| key == owner)
        .map(|&(_, value)| value)
}

impl CompanionGraph {
    /// Index one immutable companion.
    #[must_use]
    pub fn new(index: &ModuleIndex) -> Self {
        let graph = &index.harvest.graph;
        let mut calls = graph.calls.clone();
        let mut reverse: Vec<_> = calls.iter().map(|&(a, b)| (b, a)).collect();
        let mut globals = graph.globals.clone();
        calls.sort_unstable();
        reverse.sort_unstable();
        globals.sort_unstable();
        Self {
            calls,
            reverse,
            globals,
            writers: graph
                .global_writes
                .iter()
                .map(|&(owner, _)| owner)
                .collect(),
        }
    }

    /// Indexed callers.
    pub fn callers(&self, rva: u32) -> impl Iterator<Item = u32> + '_ {
        values(&self.reverse, rva)
    }
    /// Indexed callees.
    pub fn callees(&self, rva: u32) -> impl Iterator<Item = u32> + '_ {
        values(&self.calls, rva)
    }
    /// Indexed global references.
    pub fn globals(&self, rva: u32) -> impl Iterator<Item = u32> + '_ {
        values(&self.globals, rva)
    }
}

/// Module-local inspection indexes. Strings remain in the private catalog.
#[derive(Debug, Default)]
pub struct InspectionIndex {
    strings: Vec<(u32, u32)>,
    directions: BTreeMap<u32, u8>,
    owners: Vec<(u32, u32)>,
    writes: Vec<(u32, u32)>,
}

impl InspectionIndex {
    /// Index references once for an immutable module.
    #[must_use]
    pub fn new(index: &ModuleIndex) -> Self {
        let graph = &index.harvest.graph;
        let catalog = &index.harvest.catalog;
        let mut out = Self::default();
        for (position, s) in catalog.strings.iter().enumerate() {
            let Ok(position) = u32::try_from(position) else {
                break;
            };
            out.strings.extend(
                s.uses
                    .iter()
                    .filter_map(|u| u.function.map(|r| (r.0, position))),
            );
        }
        out.strings.sort_unstable();
        out.strings.dedup();
        for import in &catalog.imports {
            if !is_file_transfer(&import.dll, &import.symbol) {
                continue;
            }
            for owner in import
                .uses
                .iter()
                .filter(|u| u.kind != ImportUseKind::AddressLoad)
                .filter_map(|u| u.function)
            {
                *out.directions.entry(owner.0).or_default() |= if import.symbol.starts_with("Read")
                {
                    1
                } else {
                    2
                };
            }
        }
        out.owners = graph.globals.iter().map(|&(owner, g)| (g, owner)).collect();
        out.owners.sort_unstable();
        out.writes.clone_from(&graph.global_writes);
        out.writes.sort_unstable();
        out
    }

    pub(super) fn strings<'a>(
        &'a self,
        index: &'a ModuleIndex,
        rva: u32,
    ) -> impl Iterator<Item = &'a str> {
        values(&self.strings, rva).filter_map(|i| {
            index
                .harvest
                .catalog
                .strings
                .get(i as usize)
                .map(|s| s.text.as_str())
        })
    }

    /// Redacted categories and bounded shared references, without inferred data flow.
    pub fn context(
        &self,
        index: &ModuleIndex,
        rva: u32,
        globals: impl Iterator<Item = u32>,
    ) -> Value {
        let mut categories = BTreeSet::new();
        for text in self.strings(index, rva) {
            if let Some(category) = incidental_category(text) {
                categories.insert(category);
            } else {
                for (id, terms, _) in ROLES {
                    if matches!(*id, "core.save_load" | "core.asset_loader")
                        && matches_terms(text, terms)
                    {
                        categories.insert(if *id == "core.save_load" {
                            "save"
                        } else {
                            "asset"
                        });
                    }
                }
            }
        }
        let bits = self.directions.get(&rva).copied().unwrap_or_default();
        let mut directions = Vec::new();
        if bits & 1 != 0 {
            directions.push("read");
        }
        if bits & 2 != 0 {
            directions.push("write");
        }
        let access = |owner, g| {
            if self.writes.binary_search(&(owner, g)).is_ok() {
                "write"
            } else {
                "read_or_address"
            }
        };
        let shared: Vec<_> = globals
            .take(16)
            .flat_map(|g| values(&self.owners, g).map(move |owner| (owner, g)))
            .filter(|&(owner, _)| owner != rva)
            .take(16)
            .map(|(owner, g)| {
                json!({
                    "global_rva": g,
                    "access": access(rva, g),
                    "other_rva": owner,
                    "other_access": access(owner, g)
                })
            })
            .collect();
        json!({
            "file_categories": categories,
            "file_directions": directions,
            "shared_globals": shared,
            "scope": "Same-module observations only. No inferred data flow or independence."
        })
    }
}
