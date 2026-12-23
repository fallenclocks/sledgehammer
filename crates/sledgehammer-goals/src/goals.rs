//! Private per-project Goal Catalog (`sledgehammer.goals/1`), Starter Goal Packs,
//! framework wish/table-key import, and the unambiguous 5-state goal lifecycle.
//!
//! A goal organizes discovery around what a modder or framework actually needs—for example
//! `ui.map.open` from a linked framework's `run-directions`, or `rpg.currency` from a
//! built-in Starter Pack—while keeping **technical evidence** completely separate from
//! **maintainer approval**:
//!
//! * [`GoalStatus::Pending`] — no candidate location attached yet.
//! * [`GoalStatus::Lead`] — candidate location + cited static, pack, or AI evidence.
//! * [`GoalStatus::ObservedLive`] — confirmed in a live session (hardware watchpoint,
//!   live pack agreement, live descriptor registry, or held-out differential comparison).
//! * [`GoalStatus::Approved`] — explicitly approved by the maintainer after deterministic
//!   locator verification on the exact measured build.
//! * [`GoalStatus::Held`] — explicitly held by the user, or auto-held on conflict,
//!   ambiguity, or stale build.
//!
//! Hard invariants enforced across every transition:
//! 1. A user can place any goal on [`GoalStatus::Held`] at any time.
//! 2. Approving a goal **never** supplies missing technical evidence—the candidate locator
//!    must resolve uniquely on the exact PE image with non-stale supporting evidence and
//!    no unresolved contradictions on the active candidate.
//! 3. Approving a previously [`GoalStatus::Held`] goal fails closed unless the caller
//!    explicitly acknowledges the recorded hold reason (`acknowledge_hold = true`).
//! 4. Contradictory, conflicting, and stale-revision evidence remains visible on the goal.
//!
//! Goal catalogs contain private project facts and live at `<project>/goals.json`. Only
//! [`GoalCatalogCounts`] is safe to share outside the developer's machine.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_scan::{
    is_valid_sha256, package::Requirements, sig::Signature, AnchorTable, HookPreference, PeImage,
    Rva, TargetKind,
};

use crate::approvals::evidence_is_for_candidate;
use crate::attest::{tool_names, Attestation, AttestationForm};
use sledgehammer_index::run_directions::Directions;
use sledgehammer_index::watch_observation::{validate_domain, validate_id};
use sledgehammer_index::{
    locator_review::{check_field_function, check_reach},
    project::{self, Project},
    watch_promote::WatchValueType,
};

/// Schema identifier for serialized [`GoalCatalog`] files (`<project>/goals.json`).
pub const GOALS_SCHEMA: &str = "sledgehammer.goals/1";

/// File name inside a private Sledgehammer project directory.
pub const GOALS_FILENAME: &str = "goals.json";

/// Maximum file size accepted when reading `<project>/goals.json`.
const MAX_GOALS_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum goals stored in one project catalog.
pub const MAX_GOALS: usize = 2_048;

/// Maximum evidence citations retained on a single goal.
pub const MAX_EVIDENCE_PER_GOAL: usize = 256;

/// Maximum fallback signatures attached to one goal candidate.
pub const MAX_SIGNATURES_PER_GOAL: usize = 32;

/// Maximum prerequisite dependencies declared on a single goal.
pub const MAX_DEPENDENCIES_PER_GOAL: usize = 32;

/// Minimum character length for a non-trivial proposal counterevidence statement.
pub const MIN_COUNTEREVIDENCE_CHARS: usize = 24;

/// Maximum character length for a proposal counterevidence statement.
pub const MAX_COUNTEREVIDENCE_CHARS: usize = 600;

/// Minimum distinct alphanumeric words required in a proposal counterevidence statement.
pub const MIN_COUNTEREVIDENCE_WORDS: usize = 4;

/// Validates that a proposal's `--counterevidence` statement is non-trivial:
/// names a concrete rival candidate, limitation, or falsification check rather than
/// an empty or boilerplate dismissal (`"none"`, `"n/a"`, `"looks good"`, `"no conflicts"`, etc.).
///
/// # Errors
/// Returns an actionable plain-English error when `raw` is empty, too short, contains
/// control/bidi characters, repeats trivial filler words, or lacks substantive detail.
pub fn validate_counterevidence(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "propose_candidate requires non-trivial --counterevidence (naming a rival candidate, limitation, or falsification check)".into(),
        );
    }
    if trimmed.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(
            "counterevidence must not contain control or bidirectional override characters".into(),
        );
    }
    let normalized: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    let char_len = normalized.chars().count();
    if char_len < MIN_COUNTEREVIDENCE_CHARS {
        return Err(format!(
            "counterevidence is too short ({char_len} chars, minimum {MIN_COUNTEREVIDENCE_CHARS}): name a rival candidate, limitation, or falsification check"
        ));
    }
    if char_len > MAX_COUNTEREVIDENCE_CHARS {
        return Err(format!(
            "counterevidence is too long ({char_len} chars, maximum {MAX_COUNTEREVIDENCE_CHARS})"
        ));
    }

    let tokens: Vec<String> = normalized
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    let distinct: BTreeSet<&str> = tokens.iter().map(String::as_str).collect();
    if distinct.len() < MIN_COUNTEREVIDENCE_WORDS {
        return Err(format!(
            "counterevidence needs at least {MIN_COUNTEREVIDENCE_WORDS} distinct words (got {}): name a rival candidate, limitation, or falsification check",
            distinct.len()
        ));
    }

    const DISMISSAL_FILLER: &[&str] = &[
        "a",
        "all",
        "alternative",
        "alternatives",
        "an",
        "and",
        "any",
        "applicable",
        "are",
        "at",
        "be",
        "candidate",
        "candidates",
        "checked",
        "conflict",
        "conflicts",
        "counter",
        "counterevidence",
        "evidence",
        "fine",
        "found",
        "good",
        "here",
        "hypotheses",
        "hypothesis",
        "is",
        "issue",
        "issues",
        "it",
        "lgtm",
        "looks",
        "me",
        "na",
        "nil",
        "no",
        "none",
        "not",
        "nothing",
        "null",
        "observed",
        "ok",
        "okay",
        "or",
        "other",
        "pass",
        "placeholder",
        "rival",
        "rivals",
        "seen",
        "skip",
        "tbd",
        "the",
        "there",
        "this",
        "to",
        "todo",
        "unknown",
        "yes",
        "yet",
    ];
    let substantive: BTreeSet<&str> = distinct
        .iter()
        .copied()
        .filter(|w| !DISMISSAL_FILLER.contains(w))
        .collect();
    if substantive.len() < 2 {
        return Err(
            "counterevidence looks like a placeholder dismissal; describe a concrete rival candidate, limitation, or falsification check".into(),
        );
    }

    Ok(normalized)
}

/// Built-in Starter Goal Packs for standalone games or layering on top of framework wishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StarterPackId {
    /// Default-on scan for high-leverage engine registries, reflection tables, and console
    /// command registrars.
    Jackpot,
    /// Universal framework foundation: frame/render tick, file/asset loader, save/load,
    /// pause/menu state, local player pointer, and camera transform.
    CoreFramework,
    /// Common single-player RPG / open-world modding goals (health/immortality, money,
    /// inventory, XP/level/skill points, quest state, entity spawn).
    RpgStarter,
}

impl StarterPackId {
    /// All built-in starter packs in presentation order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Jackpot, Self::CoreFramework, Self::RpgStarter]
    }

    /// Stable machine identifier (`jackpot`, `core_framework`, `rpg_starter`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Jackpot => "jackpot",
            Self::CoreFramework => "core_framework",
            Self::RpgStarter => "rpg_starter",
        }
    }

    /// Parses a CLI or UI pack name (`jackpot`, `core_framework` / `core`, `rpg_starter` / `rpg`).
    #[must_use]
    pub fn parse_id(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "jackpot" | "jackpot_scan" => Some(Self::Jackpot),
            "core" | "core_framework" | "framework" => Some(Self::CoreFramework),
            "rpg" | "rpg_starter" | "open_world" => Some(Self::RpgStarter),
            _ => None,
        }
    }

    /// Human-friendly display title.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Jackpot => "Jackpot Scan",
            Self::CoreFramework => "Core Framework Foundation",
            Self::RpgStarter => "RPG / Open-World Starter",
        }
    }

    /// Plain-English summary shown in Desktop and CLI help.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Jackpot => {
                "Find the engine's reflection table, script/native registry, and console command registrar."
            }
            Self::CoreFramework => {
                "Find frame/render tick, file loader, save/load boundary, pause/menu state, local player, and camera."
            }
            Self::RpgStarter => {
                "Find health/immortality, money, item grants, XP/level/skill points, quest state, and entity spawning."
            }
        }
    }
}

/// Primary discovery strategy recommended for a goal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Playbook {
    /// Mine static initializers, dehashed registries, reflection scans, and live engine-pack
    /// or heap-descriptor registry walks.
    RegistryMine,
    /// Walk caller hops outward from imported OS/GPU/file/input/audio API boundaries.
    StaticApi,
    /// Perform a repeated in-game action vs. matched negative and competing control actions.
    ActionTrace,
    /// Narrow a changing gameplay number in memory, attach a hardware watchpoint, promote
    /// `FieldInsn`, and fan out sibling fields through static object-graph slices.
    ValueWatchpoint,
}

impl Playbook {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RegistryMine => "registry_mine",
            Self::StaticApi => "static_api",
            Self::ActionTrace => "action_trace",
            Self::ValueWatchpoint => "value_watchpoint",
        }
    }

    /// Short plain-English explanation of the playbook.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::RegistryMine => {
                "Search static initializers, reflection clusters, and live descriptor/pack registries."
            }
            Self::StaticApi => {
                "Trace callers upward from imported OS, graphics, file I/O, or input APIs."
            }
            Self::ActionTrace => {
                "Record the action against an idle negative and competing actions to isolate the handler."
            }
            Self::ValueWatchpoint => {
                "Scan the live gameplay value, capture the writing instruction with a watchpoint, and slice sibling struct fields."
            }
        }
    }
}

/// Unambiguous 5-state lifecycle for every goal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalStatus {
    /// No candidate location attached yet.
    Pending,
    /// Candidate location + cited static, engine-pack, or AI evidence attached.
    Lead,
    /// Confirmed in a live session (watchpoint, live pack/registry, or held-out comparison).
    ObservedLive,
    /// Explicitly approved by the maintainer after deterministic verification on the exact build.
    Approved,
    /// Explicitly held by the user, or auto-held due to conflict, ambiguity, or stale build.
    Held,
}

impl GoalStatus {
    /// Stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Lead => "lead",
            Self::ObservedLive => "observed_live",
            Self::Approved => "approved",
            Self::Held => "held",
        }
    }

    /// `true` when this goal is eligible for export as an active binding.
    #[must_use]
    pub const fn is_exportable_binding(self) -> bool {
        matches!(self, Self::Approved)
    }

    /// `true` when this goal exports as a held tombstone rather than an active address.
    #[must_use]
    pub const fn is_held_tombstone(self) -> bool {
        matches!(self, Self::Held)
    }
}

/// Where a goal came from, keeping linked framework wishes distinguishable from built-in
/// starter packs and private custom goals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GoalSource {
    /// Imported from a linked framework's `run-directions` `wishes` list, preserving exact
    /// wording and comparison actions.
    FrameworkWish {
        /// Identifier of the source `run-directions` document.
        directions_id: String,
        /// Action ID that triggers the wished behavior, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<String>,
        /// Matched negative control action ID (for example `idle`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        negative: Option<String>,
        /// Competing action IDs from the same state (for example other full-screen menus).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        competing: Vec<String>,
        /// Number of repeated trials specified by the directions file.
        repeats: u32,
    },
    /// Imported from a linked framework's `run-directions` `values` list (numbers on screen).
    FrameworkScreenValue {
        /// Identifier of the source `run-directions` document.
        directions_id: String,
        /// Where the value is shown on screen.
        shown: String,
        /// Suspected storage type (`i32`, `f32`, ...), when specified.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value_type: Option<String>,
        /// Action IDs documented as changing the value.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        changes: Vec<String>,
    },
    /// Imported from a linked framework's address table (`fablex-ids.json`, `AnchorTable`,
    /// or `requirements.json`).
    FrameworkTableKey {
        /// Framework library or table name (for example `fablex.core` or `fable`).
        library: String,
        /// Optional feature group name from `requirements.json`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        feature: Option<String>,
    },
    /// Seeded from one of Sledgehammer's built-in Starter Goal Packs.
    StarterPack {
        /// Starter pack identifier.
        pack: StarterPackId,
    },
    /// Plain-English private goal created by the developer.
    Custom,
}

impl GoalSource {
    /// Stable source-category key for clean-room aggregate counts.
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::FrameworkWish { .. } => "framework_wish",
            Self::FrameworkScreenValue { .. } => "framework_screen_value",
            Self::FrameworkTableKey { .. } => "framework_table_key",
            Self::StarterPack { .. } => "starter_pack",
            Self::Custom => "custom",
        }
    }

    /// Presentation ordering: framework wishes & keys first, then starter packs, then custom.
    #[must_use]
    pub const fn sort_rank(&self) -> u8 {
        match self {
            Self::FrameworkWish { .. } => 0,
            Self::FrameworkScreenValue { .. } => 1,
            Self::FrameworkTableKey { .. } => 2,
            Self::StarterPack { .. } => 3,
            Self::Custom => 4,
        }
    }
}

/// Provenance class of one cited evidence item on a goal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Static structural evidence (API boundary, string ref, RTTI vtable, registrar,
    /// reflection cluster, flow/struct slice).
    StaticAnchor,
    /// Cached targeted Ghidra SSA P-Code structure hypothesis (`sledgehammer.structure/2`,
    /// zero C output; static evidence only).
    GhidraPcode,
    /// Disk-image engine-pack recipe walk.
    EnginePackDisk,
    /// AI / agent hypothesis citing local project facts (never promotes beyond `Lead`).
    AiProposal,
    /// Live hardware watchpoint observation (`FieldInsn` + hit proof).
    LiveWatchpoint,
    /// Live `loaded_image` engine-pack walk agreeing across reads.
    LivePackAgreement,
    /// Live heap descriptor registry scan.
    LiveRegistry,
    /// Held-out live differential comparison against negative/competing controls.
    LiveDifferential,
    /// Live passive function-entry canary confirming differential or cadence behavior.
    LiveCanary,
    /// Live structured memory/field probe confirming runtime invariants or responsiveness.
    LiveFieldProbe,
}

impl EvidenceKind {
    /// `true` when this evidence class represents runtime confirmation in a live game session.
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(
            self,
            Self::LiveWatchpoint
                | Self::LivePackAgreement
                | Self::LiveRegistry
                | Self::LiveDifferential
                | Self::LiveCanary
                | Self::LiveFieldProbe
        )
    }
}

/// Whether an evidence item supports or contradicts the goal's candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStance {
    /// Evidence supports the candidate locator or behavior.
    Supporting,
    /// Evidence contradicts, conflicts with, or invalidates the candidate.
    Contradictory,
}

/// One cited technical fact attached to a goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceItem {
    /// Stable per-goal citation identifier (for example `ev-1` or `wp:player.health`).
    pub id: String,
    /// Evidence provenance class.
    pub kind: EvidenceKind,
    /// Supporting vs. contradictory stance.
    pub stance: EvidenceStance,
    /// Plain-English summary of what this fact shows.
    pub summary: String,
    /// Clickable reference key into the project snapshot (for example `fn:0x00014200`,
    /// `watchpoint:0`, `comparison:held-out`, `pack-recipe:0`).
    pub source_ref: String,
    /// Lowercase SHA-256 of the executable build this evidence was collected on.
    pub build: String,
    /// Optional project snapshot revision digest when collected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_revision: Option<String>,
    /// Optional target RVA or field offset this evidence pertains to, so replacing a
    /// contradicted candidate keeps old contradictions visible without blocking a new target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_value: Option<u32>,
    /// `true` once the project build or snapshot revision moved past when this fact was captured.
    #[serde(default)]
    pub stale: bool,
    /// Who checked this fact: `tool:<name>@<version>` when the code path that ran the check
    /// wrote it, `agent:<backend>` for a model's claim, `person:<label>` for a person's word.
    /// Every new item carries it; it is absent only on items written before attestation,
    /// which [`crate::attest::evidence_attestation`] reads through the legacy mapping.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attested_by: Option<Attestation>,
}

impl EvidenceItem {
    /// Who checked this fact: `attested_by`, or the legacy mapping for an item written before
    /// attestation (`None`: unattested, so asserted).
    #[must_use]
    pub fn attestation(&self) -> Option<Attestation> {
        crate::attest::evidence_attestation(self)
    }
}

/// Scalar value type for a `field_offset` goal, matching framework address-table contracts
/// (for example `fablex-bridge-api::ValueType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldValueType {
    /// Signed 8-bit integer (1 byte).
    I8,
    /// Unsigned 8-bit integer (1 byte).
    U8,
    /// Signed 16-bit integer (2 bytes).
    I16,
    /// Unsigned 16-bit integer (2 bytes).
    U16,
    /// Signed 32-bit integer (4 bytes).
    I32,
    /// Unsigned 32-bit integer (4 bytes).
    U32,
    /// Signed 64-bit integer (8 bytes).
    I64,
    /// Unsigned 64-bit integer (8 bytes).
    U64,
    /// IEEE-754 32-bit float (4 bytes).
    F32,
    /// IEEE-754 64-bit float (8 bytes).
    F64,
    /// 1-byte boolean flag (1 byte).
    Bool,
    /// 64-bit raw pointer (8 bytes on Windows x64).
    Ptr,
}

impl FieldValueType {
    /// Exact byte width on Windows x64 (`1`, `2`, `4`, or `8`).
    #[must_use]
    pub const fn size(self) -> u64 {
        match self {
            Self::I8 | Self::U8 | Self::Bool => 1,
            Self::I16 | Self::U16 => 2,
            Self::I32 | Self::U32 | Self::F32 => 4,
            Self::I64 | Self::U64 | Self::F64 | Self::Ptr => 8,
        }
    }

    /// Canonical lowercase snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::U8 => "u8",
            Self::I16 => "i16",
            Self::U16 => "u16",
            Self::I32 => "i32",
            Self::U32 => "u32",
            Self::I64 => "i64",
            Self::U64 => "u64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Bool => "bool",
            Self::Ptr => "ptr",
        }
    }

    /// Parses a CLI or JSON scalar value type (`i8`, `u8`, `i16`, `u16`, `i32`, `u32`,
    /// `i64`, `u64`, `f32`, `f64`, `bool`, `ptr`).
    ///
    /// # Errors
    /// Returns an error if `raw` is not one of the 12 supported scalar field types.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "i8" => Ok(Self::I8),
            "u8" => Ok(Self::U8),
            "i16" => Ok(Self::I16),
            "u16" => Ok(Self::U16),
            "i32" => Ok(Self::I32),
            "u32" => Ok(Self::U32),
            "i64" => Ok(Self::I64),
            "u64" => Ok(Self::U64),
            "f32" => Ok(Self::F32),
            "f64" => Ok(Self::F64),
            "bool" => Ok(Self::Bool),
            "ptr" => Ok(Self::Ptr),
            other => Err(format!(
                "invalid field type '{other}' (expected i8|u8|i16|u16|i32|u32|i64|u64|f32|f64|bool|ptr)"
            )),
        }
    }

    /// Converts a live watchpoint [`WatchValueType`] into its matching [`FieldValueType`].
    #[must_use]
    pub const fn from_watch_value_type(ty: WatchValueType) -> Self {
        match ty {
            WatchValueType::U8 => Self::U8,
            WatchValueType::I16 => Self::I16,
            WatchValueType::I32 => Self::I32,
            WatchValueType::F32 => Self::F32,
            WatchValueType::I64 => Self::I64,
            WatchValueType::F64 => Self::F64,
        }
    }
}

/// Typed struct/class owner and scalar value type for a `field_offset` candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalFieldSpec {
    /// Declaring struct/class name (decorated RTTI `.?AV...@@` or readable `PlayerCharacter`).
    pub owner: String,
    /// Exact scalar value type of the field.
    #[serde(rename = "type")]
    pub value_type: FieldValueType,
}

/// Technical candidate locator attached to a goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCandidate {
    /// Target interpretation (`function`, `data`, `vtable`, `field_offset`).
    pub kind: TargetKind,
    /// Resolved RVA (or byte offset when `kind == FieldOffset`) on the current build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    /// Containing function RVA when `kind == FieldOffset` was observed at a `FieldInsn`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fn_rva: Option<u32>,
    /// Patch-resilient locators (`sledgehammer_scan::Signature`) that resolve back to `rva`.
    #[serde(default)]
    pub signatures: Vec<Signature>,
    /// Optional calling convention / ABI / type contract (for example `"fn(this, i32)"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    /// Optional typed owner class and scalar value type for `field_offset` targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_spec: Option<GoalFieldSpec>,
    /// `true` if `/OPT:ICF` folded this function body with another function.
    #[serde(default)]
    pub icf_shared: bool,
    /// Preferred hook mechanism (must never be `InlinePrologue` when `icf_shared` is `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_mechanism: Option<HookPreference>,
    /// Exact lowercase SHA-256 build on which deterministic verification last succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_build: Option<String>,
    /// Exact resolution, ambiguity, or conflict errors from the last verification pass.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_errors: Vec<String>,
    /// Non-trivial rival-hypothesis or falsification check recorded when proposing this candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterevidence: Option<String>,
}

impl GoalCandidate {
    // Verification and counterevidence describe the binding, but do not identify it.
    fn same_binding(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.rva == other.rva
            && self.fn_rva == other.fn_rva
            && self.signatures == other.signatures
            && self.contract == other.contract
            && self.field_spec == other.field_spec
            && self.icf_shared == other.icf_shared
            && self.hook_mechanism == other.hook_mechanism
    }

    /// SHA-256 of what a person approves in this candidate: the target, the function it was
    /// seen in, its contract, field type and hook choice. The signatures are not part of it.
    /// They are ways to find that target, verified again whenever they are used, so one more
    /// of them does not make another candidate.
    #[must_use]
    pub fn binding_digest(&self) -> String {
        let binding = serde_json::json!([
            self.kind,
            self.rva,
            self.fn_rva,
            self.contract,
            self.field_spec,
            self.icf_shared,
            self.hook_mechanism,
        ]);
        sledgehammer_index::naming::file_sha256(binding.to_string().as_bytes())
    }
}

/// Explicit maintainer sign-off record stored on an [`GoalStatus::Approved`] goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    /// Exact lowercase SHA-256 build approved.
    pub build: String,
    /// Maintainer's recorded reason for approving.
    pub reason: String,
    /// `true` if the maintainer explicitly acknowledged and cleared a prior `Held` status.
    #[serde(default)]
    pub prior_hold_acknowledged: bool,
    /// Set when the approval was given on an older build and tool code carried it here
    /// ([`GoalCatalog::carry_approval`]). Nobody reviewed the goal on this build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carried: Option<CarriedApproval>,
}

/// Where a carried approval came from and what placed it on this build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarriedApproval {
    /// The build on which the goal was approved by a decision, not by a carry.
    pub approved_build: String,
    /// The reason recorded with that approval.
    pub approved_reason: String,
    /// The build this carry started from: `approved_build`, or the build of an earlier carry.
    pub from_build: String,
    /// The address, or field offset, on `from_build`.
    pub from_value: u32,
    /// The independent kinds of evidence that agreed on the new place, two or more.
    pub evidence: Vec<String>,
}

/// What a build change took away from an approved goal: the approval and the exact binding
/// it was given for. [`GoalCatalog::carry_approval`] can bring it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldApproval {
    /// The approval as it stood.
    pub approval: ApprovalRecord,
    /// The approved binding.
    pub candidate: GoalCandidate,
}

/// The place that tool code found for an approved goal on a new build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarryTarget {
    /// The address, or field offset, on the new build.
    pub value: u32,
    /// The accessing function on the new build, for a field offset.
    pub fn_rva: Option<u32>,
    /// Signatures that resolve to `value` on the new build.
    pub signatures: Vec<Signature>,
    /// The independent kinds of evidence that agree, two or more.
    pub evidence: Vec<String>,
}

/// One modding or framework discovery goal inside a [`GoalCatalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Goal {
    /// Stable identifier (ASCII `[A-Za-z0-9._-:]`, for example `ui.map.open` or `rpg.currency`).
    pub id: String,
    /// Plain-English title shown in Desktop and CLI listings.
    pub title: String,
    /// Plain-English explanation of what this goal controls or provides.
    pub description: String,
    /// Capability domain (for example `cap.ui`, `cap.player`, `cap.render`).
    pub domain: String,
    /// Expected target interpretation (`function`, `data`, `vtable`, `field_offset`).
    pub kind: TargetKind,
    /// Provenance of the goal (framework wish, table key, starter pack, or custom).
    pub source: GoalSource,
    /// Recommended discovery playbook.
    pub playbook: Playbook,
    /// Current unambiguous lifecycle state.
    pub status: GoalStatus,
    /// Prerequisite goal IDs in the goal dependency DAG that should be resolved first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Attached candidate locator, once proposed or observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<GoalCandidate>,
    /// All supporting and contradictory technical citations (kept visible even when stale).
    #[serde(default)]
    pub evidence: Vec<EvidenceItem>,
    /// Plain-English reason why this goal is [`GoalStatus::Held`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hold_reason: Option<String>,
    /// Previous build digest if this goal was auto-held due to a build update.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_from_build: Option<String>,
    /// The approval that the build update put on hold. A later decision about the goal
    /// clears it, so only a goal nobody has touched since can be carried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_approval: Option<HeldApproval>,
    /// Explicit maintainer approval record (present only when [`GoalStatus::Approved`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalRecord>,
}

/// Computed diagnostic guidance for one [`Goal`] (missing evidence, conflicts, next step).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalAssessment {
    /// Plain-English list of evidence or verification steps still missing.
    pub missing_evidence: Vec<String>,
    /// Concrete recommended next check tailored to the goal's playbook and state.
    pub next_check: String,
    /// `true` if at least one non-stale supporting live observation exists on the current build.
    pub has_live_evidence: bool,
    /// `true` if any contradictory evidence exists on the goal (active or historical).
    pub has_contradictions: bool,
    /// `true` if any evidence item is marked stale.
    pub has_stale_evidence: bool,
    /// `true` if the candidate's locators resolved uniquely on the current build.
    pub locator_verified_on_build: bool,
    /// `true` if `approve_goal` can succeed right now (assuming hold acknowledgement if held).
    pub ready_to_approve: bool,
    /// Prerequisite goal IDs from `depends_on` that are still `Pending` or `Held`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_by: Vec<String>,
    /// Downstream goal IDs whose `depends_on` references this goal.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unblocks: Vec<String>,
}

/// Shareable clean-room aggregate counts for a [`GoalCatalog`] (zero game strings or RVAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoalCatalogCounts {
    /// Total goals in the catalog.
    pub total: usize,
    /// Goal counts grouped by [`GoalStatus`].
    pub by_status: BTreeMap<GoalStatus, usize>,
    /// Goal counts grouped by [`Playbook`].
    pub by_playbook: BTreeMap<Playbook, usize>,
    /// Goal counts grouped by fixed source category (`framework_wish`, `starter_pack`, ...).
    pub by_source: BTreeMap<String, usize>,
    /// Goals carrying contradictory evidence or locator verification errors.
    pub with_conflicts: usize,
    /// Goals carrying stale evidence from an older build or project revision.
    pub stale: usize,
    /// Goals blocked on at least one `Pending` or `Held` prerequisite in `depends_on`.
    #[serde(default)]
    pub blocked: usize,
    /// Goals eligible for export as active bindings (`Approved`).
    pub exportable_approved: usize,
    /// Goals exported as held tombstones (`Held`).
    pub exportable_held: usize,
}

/// Summary returned by [`GoalCatalog::reconcile_project`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileSummary {
    /// `true` if the project's main executable SHA-256 changed.
    pub build_changed: bool,
    /// `true` if the project's disk snapshot revision changed.
    pub revision_changed: bool,
    /// Goal IDs automatically transitioned from `Approved` to `Held` due to build change.
    pub auto_held_goals: Vec<String>,
    /// Number of evidence items newly marked stale.
    pub stale_evidence_marked: usize,
}

/// Summary returned when importing wishes, table keys, or starter packs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    /// New goals added.
    pub added: usize,
    /// Existing framework goals whose metadata was refreshed without dropping evidence.
    pub updated: usize,
    /// Existing goals left untouched (already present).
    pub skipped_existing: usize,
}

/// Outcome of deterministic locator verification on one goal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyGoalResult {
    /// Verified goal identifier.
    pub goal_id: String,
    /// `true` when every signature resolved uniquely and agreed on the exact PE image.
    pub ok: bool,
    /// Unanimously resolved RVA (or field offset), when `ok` is `true`.
    pub resolved_value: Option<u32>,
    /// Concrete verification failures, if any.
    pub errors: Vec<String>,
    /// `true` if an `Approved` goal was auto-held because verification failed.
    pub auto_held: bool,
}

/// Per-project Goal Catalog (`sledgehammer.goals/1`), stored privately at `<project>/goals.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCatalog {
    /// Always [`GOALS_SCHEMA`].
    pub schema: String,
    /// Exact lowercase SHA-256 of the project's main executable.
    pub build: String,
    /// Last reconciled project snapshot revision digest, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_revision: Option<String>,
    /// Optional linked framework identifier (for example `fable-ext`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_id: Option<String>,
    /// Built-in starter packs enabled on this project.
    #[serde(default)]
    pub enabled_packs: Vec<StarterPackId>,
    /// Ordered goals (framework wishes & keys first, then starter packs, then custom).
    #[serde(default)]
    pub goals: Vec<Goal>,
}

/// Classifies a plain-English custom goal into the best matching [`Playbook`] and
/// default [`TargetKind`].
#[must_use]
pub fn classify_custom_goal(
    title: &str,
    description: &str,
    kind_hint: Option<TargetKind>,
) -> (Playbook, TargetKind) {
    let haystack = format!("{} {}", title, description).to_ascii_lowercase();

    let contains_any = |terms: &[&str]| terms.iter().any(|t| haystack.contains(t));

    if contains_any(&[
        "health",
        "hp",
        "stamina",
        "mana",
        "ammo",
        "money",
        "gold",
        "currency",
        "eddies",
        "credit",
        "xp",
        "experience",
        "level",
        "skill point",
        "perk point",
        "attribute",
        "immortal",
        "god mode",
        "invincible",
        "damage",
        "position",
        "coord",
        "camera",
        "transform",
        "weight",
        "carry capacity",
        "local player",
    ]) {
        let kind = kind_hint.unwrap_or_else(|| {
            if contains_any(&["local player", "camera", "transform"]) {
                TargetKind::Data
            } else {
                TargetKind::FieldOffset
            }
        });
        return (Playbook::ValueWatchpoint, kind);
    }

    if contains_any(&[
        "reflection",
        "rtti",
        "native",
        "script",
        "console",
        "cvar",
        "command",
        "quest",
        "spawn",
        "give item",
        "add item",
        "inventory",
        "cheat",
        "registry",
        "table",
    ]) {
        let kind = kind_hint.unwrap_or_else(|| {
            if contains_any(&["reflection table", "type table"]) {
                TargetKind::Data
            } else {
                TargetKind::Function
            }
        });
        return (Playbook::RegistryMine, kind);
    }

    if contains_any(&[
        "render",
        "frame",
        "present",
        "swapchain",
        "dxgi",
        "d3d12",
        "tick",
        "file",
        "asset",
        "load",
        "save",
        "audio",
        "sound",
        "network",
        "socket",
        "window",
        "xinput",
        "input",
    ]) {
        return (
            Playbook::StaticApi,
            kind_hint.unwrap_or(TargetKind::Function),
        );
    }

    if kind_hint == Some(TargetKind::FieldOffset) {
        return (Playbook::ValueWatchpoint, TargetKind::FieldOffset);
    }

    (
        Playbook::ActionTrace,
        kind_hint.unwrap_or(TargetKind::Function),
    )
}

/// Returns the built-in goals belonging to `pack`.
#[must_use]
pub fn starter_pack_goals(pack: StarterPackId) -> Vec<Goal> {
    let make = |id: &str,
                title: &str,
                description: &str,
                domain: &str,
                kind: TargetKind,
                playbook: Playbook| Goal {
        id: id.to_owned(),
        title: title.to_owned(),
        description: description.to_owned(),
        domain: domain.to_owned(),
        kind,
        source: GoalSource::StarterPack { pack },
        playbook,
        status: GoalStatus::Pending,
        depends_on: Vec::new(),
        candidate: None,
        evidence: Vec::new(),
        hold_reason: None,
        held_from_build: None,
        held_approval: None,
        approval: None,
    };

    match pack {
        StarterPackId::Jackpot => vec![
            make(
                "jackpot.reflection_table",
                "Engine reflection table",
                "Locate the engine's runtime type/property reflection registry to name classes and struct fields in bulk.",
                "cap.engine",
                TargetKind::Data,
                Playbook::RegistryMine,
            ),
            make(
                "jackpot.script_registry",
                "Script / native function registry",
                "Locate the startup or heap-populated native/script function registration table.",
                "cap.script",
                TargetKind::Function,
                Playbook::RegistryMine,
            ),
            make(
                "jackpot.console_registrar",
                "Console command registrar",
                "Locate the console command / CVar registrar so built-in debug and gameplay commands are enumerated.",
                "cap.console",
                TargetKind::Function,
                Playbook::RegistryMine,
            ),
        ],
        StarterPackId::CoreFramework => vec![
            make(
                "core.frame_tick",
                "Frame / render tick",
                "Main per-frame render or simulation loop entry near the DXGI/D3D12 present boundary.",
                "cap.render",
                TargetKind::Function,
                Playbook::StaticApi,
            ),
            make(
                "core.asset_loader",
                "File / asset loader",
                "Core archive or asset loading entry point above OS file I/O boundaries.",
                "cap.io",
                TargetKind::Function,
                Playbook::StaticApi,
            ),
            make(
                "core.save_load",
                "Save / load boundary",
                "Function entered when saving or loading a game state.",
                "cap.save",
                TargetKind::Function,
                Playbook::StaticApi,
            ),
            make(
                "core.pause_menu",
                "Pause / menu state",
                "Handler or state toggle controlling the game's pause and top-level menus.",
                "cap.ui",
                TargetKind::Function,
                Playbook::ActionTrace,
            ),
            make(
                "core.local_player",
                "Local player pointer",
                "Global pointer or accessor yielding the active local player object.",
                "cap.player",
                TargetKind::Data,
                Playbook::ValueWatchpoint,
            ),
            make(
                "core.camera_transform",
                "World / camera transform",
                "Active world camera object or transform struct.",
                "cap.camera",
                TargetKind::Data,
                Playbook::ValueWatchpoint,
            ),
        ],
        StarterPackId::RpgStarter => vec![
            make(
                "rpg.health_damage",
                "Health & damage (Immortality)",
                "Player health field or damage-application function used to inspect or prevent incoming damage.",
                "cap.player",
                TargetKind::FieldOffset,
                Playbook::ValueWatchpoint,
            ),
            make(
                "rpg.currency",
                "Currency / money (Add money)",
                "Player currency balance field or add/spend currency routine.",
                "cap.economy",
                TargetKind::FieldOffset,
                Playbook::ValueWatchpoint,
            ),
            make(
                "rpg.inventory_give",
                "Inventory / item grant (Give item)",
                "Inventory manager routine that adds or spawns an item into the player's inventory.",
                "cap.inventory",
                TargetKind::Function,
                Playbook::RegistryMine,
            ),
            make(
                "rpg.progression",
                "Progression (XP / Level / Skill points)",
                "Player experience, level, or unspent skill/perk points field and writer.",
                "cap.player",
                TargetKind::FieldOffset,
                Playbook::ValueWatchpoint,
            ),
            make(
                "rpg.quest_state",
                "Quest state (Start / advance quest)",
                "Quest system manager or script routine that initiates or updates quest objectives.",
                "cap.quest",
                TargetKind::Function,
                Playbook::RegistryMine,
            ),
            make(
                "rpg.entity_spawn",
                "Entity spawn (Spawn item / NPC)",
                "World entity spawner used to instantiate items, props, or NPCs.",
                "cap.world",
                TargetKind::Function,
                Playbook::RegistryMine,
            ),
        ],
    }
}

impl GoalCatalog {
    /// Creates an empty goal catalog bound to `build` (lowercase 64-hex SHA-256).
    ///
    /// # Errors
    /// Rejects malformed SHA-256 build digests.
    pub fn new_empty(build: &str, project_revision: Option<String>) -> Result<Self, String> {
        let lower = build.to_ascii_lowercase();
        if !is_valid_sha256(&lower) {
            return Err(format!("goals: invalid build SHA-256 '{build}'"));
        }
        Ok(Self {
            schema: GOALS_SCHEMA.to_owned(),
            build: lower,
            project_revision,
            framework_id: None,
            enabled_packs: Vec::new(),
            goals: Vec::new(),
        })
    }

    /// Creates a new goal catalog with the default [`StarterPackId::Jackpot`] pack enabled.
    ///
    /// # Errors
    /// Rejects malformed SHA-256 build digests.
    pub fn new_with_defaults(
        build: &str,
        project_revision: Option<String>,
    ) -> Result<Self, String> {
        let mut catalog = Self::new_empty(build, project_revision)?;
        catalog.add_starter_pack(StarterPackId::Jackpot);
        Ok(catalog)
    }

    /// Parses and validates a serialized `sledgehammer.goals/1` JSON document.
    ///
    /// # Errors
    /// Rejects malformed JSON, unsupported schemas, or violated lifecycle invariants.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_GOALS_BYTES {
            return Err(format!(
                "goals file exceeds {} MiB limit",
                MAX_GOALS_BYTES / (1024 * 1024)
            ));
        }
        let catalog: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid goals JSON: {e}"))?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// Checks every structural and lifecycle invariant on this catalog.
    ///
    /// # Errors
    /// Returns the first broken invariant.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != GOALS_SCHEMA {
            return Err(format!(
                "unsupported goals schema '{}' (expected '{GOALS_SCHEMA}')",
                self.schema
            ));
        }
        if !is_valid_sha256(&self.build) {
            return Err(format!("invalid goals build SHA-256 '{}'", self.build));
        }
        if self.goals.len() > MAX_GOALS {
            return Err(format!(
                "goals catalog exceeds maximum of {MAX_GOALS} goals"
            ));
        }
        let mut seen_ids = BTreeSet::new();
        for goal in &self.goals {
            validate_id(&goal.id).map_err(|e| format!("goal '{}': {e}", goal.id))?;
            if !seen_ids.insert(goal.id.as_str()) {
                return Err(format!("duplicate goal id '{}'", goal.id));
            }
            if goal.title.trim().is_empty() {
                return Err(format!("goal '{}' has an empty title", goal.id));
            }
            validate_domain(&goal.domain).map_err(|e| format!("goal '{}' domain: {e}", goal.id))?;
            if goal.evidence.len() > MAX_EVIDENCE_PER_GOAL {
                return Err(format!(
                    "goal '{}' exceeds {MAX_EVIDENCE_PER_GOAL} evidence items",
                    goal.id
                ));
            }
            let mut seen_ev = BTreeSet::new();
            for ev in &goal.evidence {
                if ev.id.trim().is_empty() || !seen_ev.insert(ev.id.as_str()) {
                    return Err(format!(
                        "goal '{}' has missing or duplicate evidence id '{}'",
                        goal.id, ev.id
                    ));
                }
                if ev.summary.trim().is_empty() || ev.source_ref.trim().is_empty() {
                    return Err(format!(
                        "goal '{}' evidence '{}' needs non-empty summary and source_ref",
                        goal.id, ev.id
                    ));
                }
                if !is_valid_sha256(&ev.build) {
                    return Err(format!(
                        "goal '{}' evidence '{}' has invalid build SHA-256 '{}'",
                        goal.id, ev.id, ev.build
                    ));
                }
                if let Some(attested) = &ev.attested_by {
                    check_evidence_attestation(attested)
                        .map_err(|e| format!("goal '{}' evidence '{}': {e}", goal.id, ev.id))?;
                }
            }
            if let Some(cand) = &goal.candidate {
                if cand.kind != goal.kind {
                    return Err(format!(
                        "goal '{}' candidate kind '{}' disagrees with goal kind '{}'",
                        goal.id,
                        cand.kind.as_str(),
                        goal.kind.as_str()
                    ));
                }
                if cand.signatures.len() > MAX_SIGNATURES_PER_GOAL {
                    return Err(format!(
                        "goal '{}' candidate exceeds {MAX_SIGNATURES_PER_GOAL} signatures",
                        goal.id
                    ));
                }
                for (idx, sig) in cand.signatures.iter().enumerate() {
                    sig.validate()
                        .map_err(|e| format!("goal '{}' signature #{idx}: {e}", goal.id))?;
                    if sig.is_field() != (cand.kind == TargetKind::FieldOffset) {
                        return Err(format!(
                            "goal '{}' signature #{idx} does not match target kind '{}'",
                            goal.id,
                            cand.kind.as_str()
                        ));
                    }
                }
                if cand.hook_mechanism == Some(HookPreference::InlinePrologue) {
                    if cand.kind != TargetKind::Function {
                        return Err(format!(
                            "goal '{}' cannot use inline_prologue on '{}'",
                            goal.id,
                            cand.kind.as_str()
                        ));
                    }
                    if cand.icf_shared {
                        return Err(format!(
                            "goal '{}' cannot use inline_prologue on an icf_shared target",
                            goal.id
                        ));
                    }
                }
                if let Some(ref counter) = cand.counterevidence {
                    validate_counterevidence(counter)
                        .map_err(|e| format!("goal '{}' counterevidence: {e}", goal.id))?;
                }
                if let Some(ref fs) = cand.field_spec {
                    if cand.kind != TargetKind::FieldOffset {
                        return Err(format!(
                            "goal '{}' cannot attach field_spec on non-field_offset kind '{}'",
                            goal.id,
                            cand.kind.as_str()
                        ));
                    }
                    let owner = fs.owner.trim();
                    if owner.is_empty() || owner.len() > 160 || owner.chars().any(char::is_control)
                    {
                        return Err(format!(
                            "goal '{}' field_spec.owner must be 1..=160 printable characters",
                            goal.id
                        ));
                    }
                }
            }

            match goal.status {
                GoalStatus::Pending => {
                    if goal.approval.is_some() {
                        return Err(format!(
                            "pending goal '{}' must not carry an approval record",
                            goal.id
                        ));
                    }
                }
                GoalStatus::Lead | GoalStatus::ObservedLive => {
                    if goal.candidate.is_none() {
                        return Err(format!(
                            "{} goal '{}' must have a candidate locator",
                            goal.status.as_str(),
                            goal.id
                        ));
                    }
                    if goal.approval.is_some() {
                        return Err(format!(
                            "{} goal '{}' must not carry an approval record",
                            goal.status.as_str(),
                            goal.id
                        ));
                    }
                    if goal.status == GoalStatus::ObservedLive
                        && !goal
                            .evidence
                            .iter()
                            .any(|e| e.stance == EvidenceStance::Supporting && e.kind.is_live())
                    {
                        return Err(format!(
                            "observed_live goal '{}' requires at least one supporting live observation",
                            goal.id
                        ));
                    }
                }
                GoalStatus::Approved => {
                    let Some(approval) = &goal.approval else {
                        return Err(format!(
                            "approved goal '{}' is missing an approval record",
                            goal.id
                        ));
                    };
                    if approval.reason.trim().is_empty() || approval.build != self.build {
                        return Err(format!(
                            "approved goal '{}' approval record must match build {} with non-empty reason",
                            goal.id, self.build
                        ));
                    }
                    let Some(cand) = &goal.candidate else {
                        return Err(format!(
                            "approved goal '{}' is missing a verified candidate",
                            goal.id
                        ));
                    };
                    if cand.verified_build.as_deref() != Some(self.build.as_str())
                        || !cand.verification_errors.is_empty()
                        || cand.signatures.is_empty()
                    {
                        return Err(format!(
                            "approved goal '{}' must have signatures verified on build {}",
                            goal.id, self.build
                        ));
                    }
                    let has_supporting = goal.evidence.iter().any(|e| {
                        e.stance == EvidenceStance::Supporting && e.build == self.build && !e.stale
                    });
                    if !has_supporting {
                        return Err(format!(
                            "approved goal '{}' requires non-stale supporting evidence on build {}",
                            goal.id, self.build
                        ));
                    }
                }
                GoalStatus::Held => {
                    if goal
                        .hold_reason
                        .as_deref()
                        .is_none_or(|r| r.trim().is_empty())
                    {
                        return Err(format!(
                            "held goal '{}' must record a non-empty hold_reason",
                            goal.id
                        ));
                    }
                }
            }
        }
        self.validate_dag()?;
        Ok(())
    }

    /// Validates that every `depends_on` edge references an existing goal without
    /// self-dependencies, duplicates, overflow, or cycles.
    ///
    /// # Errors
    /// Returns a plain-English error naming the invalid reference or cycle path.
    pub fn validate_dag(&self) -> Result<(), String> {
        let by_id: BTreeMap<&str, &[String]> = self
            .goals
            .iter()
            .map(|g| (g.id.as_str(), g.depends_on.as_slice()))
            .collect();

        for goal in &self.goals {
            if goal.depends_on.len() > MAX_DEPENDENCIES_PER_GOAL {
                return Err(format!(
                    "goal '{}' exceeds {MAX_DEPENDENCIES_PER_GOAL} dependencies",
                    goal.id
                ));
            }
            let mut seen_deps = BTreeSet::new();
            for dep in &goal.depends_on {
                validate_id(dep)
                    .map_err(|e| format!("goal '{}' dependency '{}': {e}", goal.id, dep))?;
                if dep == &goal.id {
                    return Err(format!("goal '{}' cannot depend on itself", goal.id));
                }
                if !seen_deps.insert(dep.as_str()) {
                    return Err(format!(
                        "goal '{}' lists duplicate dependency '{dep}'",
                        goal.id
                    ));
                }
                if !by_id.contains_key(dep.as_str()) {
                    return Err(format!(
                        "goal '{}' depends on unknown goal '{dep}'",
                        goal.id
                    ));
                }
            }
        }

        // 3-color DFS cycle detection: 0 = unvisited, 1 = visiting, 2 = visited.
        let mut color: BTreeMap<&str, u8> = BTreeMap::new();
        let mut stack: Vec<&str> = Vec::new();
        fn dfs<'a>(
            node: &'a str,
            by_id: &BTreeMap<&'a str, &'a [String]>,
            color: &mut BTreeMap<&'a str, u8>,
            stack: &mut Vec<&'a str>,
        ) -> Result<(), String> {
            color.insert(node, 1);
            stack.push(node);
            if let Some(deps) = by_id.get(node) {
                for dep in *deps {
                    let dep_str = dep.as_str();
                    match color.get(dep_str).copied().unwrap_or(0) {
                        0 => dfs(dep_str, by_id, color, stack)?,
                        1 => {
                            let start = stack.iter().position(|&n| n == dep_str).unwrap_or(0);
                            let mut cycle: Vec<&str> = stack[start..].to_vec();
                            cycle.push(dep_str);
                            return Err(format!(
                                "goal dependency cycle detected: {}",
                                cycle.join(" -> ")
                            ));
                        }
                        _ => {}
                    }
                }
            }
            stack.pop();
            color.insert(node, 2);
            Ok(())
        }

        for goal in &self.goals {
            if color.get(goal.id.as_str()).copied().unwrap_or(0) == 0 {
                dfs(goal.id.as_str(), &by_id, &mut color, &mut stack)?;
            }
        }
        Ok(())
    }

    /// Returns prerequisite goal IDs from `goal.depends_on` that are still `Pending` or `Held`
    /// (i.e., do not yet have an active `Lead`, `ObservedLive`, or `Approved` candidate).
    #[must_use]
    pub fn blocked_by(&self, goal: &Goal) -> Vec<String> {
        goal.depends_on
            .iter()
            .filter(|dep_id| {
                self.get(dep_id)
                    .is_none_or(|dep| matches!(dep.status, GoalStatus::Pending | GoalStatus::Held))
            })
            .cloned()
            .collect()
    }

    /// Returns all goal IDs whose `depends_on` directly references `goal_id`.
    #[must_use]
    pub fn dependents_of(&self, goal_id: &str) -> Vec<String> {
        self.goals
            .iter()
            .filter(|g| g.depends_on.iter().any(|d| d == goal_id))
            .map(|g| g.id.clone())
            .collect()
    }

    /// Returns all goal IDs in a deterministic prerequisite-first topological order
    /// (prerequisites always precede dependents; ties prefer higher source priority,
    /// goals that unblock more dependents, then catalog insertion order).
    ///
    /// # Errors
    /// Returns an error if the goal dependency graph is invalid or contains a cycle.
    pub fn topological_order(&self) -> Result<Vec<String>, String> {
        self.validate_dag()?;
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut rank: BTreeMap<&str, (u8, usize)> = BTreeMap::new();
        for (idx, g) in self.goals.iter().enumerate() {
            indegree.insert(g.id.as_str(), g.depends_on.len());
            rank.insert(g.id.as_str(), (g.source.sort_rank(), idx));
            for dep in &g.depends_on {
                dependents
                    .entry(dep.as_str())
                    .or_default()
                    .push(g.id.as_str());
            }
        }
        let mut ready: Vec<&str> = indegree
            .iter()
            .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
            .collect();
        let sort_key = |id: &str| {
            let (source_rank, pos) = rank.get(id).copied().unwrap_or((u8::MAX, usize::MAX));
            let unblocks = dependents.get(id).map_or(0, Vec::len);
            (source_rank, std::cmp::Reverse(unblocks), pos)
        };
        ready.sort_by_key(|&id| sort_key(id));

        let mut order = Vec::with_capacity(self.goals.len());
        while !ready.is_empty() {
            let next = ready.remove(0);
            order.push(next.to_owned());
            if let Some(children) = dependents.get(next) {
                for &child in children {
                    if let Some(deg) = indegree.get_mut(child) {
                        *deg = deg.saturating_sub(1);
                        if *deg == 0 {
                            ready.push(child);
                        }
                    }
                }
                ready.sort_by_key(|&id| sort_key(id));
            }
        }
        Ok(order)
    }

    /// Replaces `goal_id`'s `depends_on` list after verifying all prerequisites exist and
    /// introduce no self-dependency, duplicates, or cycles. Rolls back on error.
    ///
    /// # Errors
    /// Returns an error if `goal_id` or any prerequisite is unknown, duplicated, or creates a cycle.
    pub fn set_dependencies(
        &mut self,
        goal_id: &str,
        depends_on: Vec<String>,
    ) -> Result<&Goal, String> {
        let mut cleaned = Vec::with_capacity(depends_on.len());
        let mut seen = BTreeSet::new();
        for raw in depends_on {
            let dep = raw.trim();
            if dep.is_empty() {
                continue;
            }
            validate_id(dep)?;
            if dep == goal_id {
                return Err(format!("goal '{goal_id}' cannot depend on itself"));
            }
            if !seen.insert(dep.to_owned()) {
                return Err(format!(
                    "goal '{goal_id}' lists duplicate dependency '{dep}'"
                ));
            }
            if self.get(dep).is_none() {
                return Err(format!("goal '{goal_id}' depends on unknown goal '{dep}'"));
            }
            cleaned.push(dep.to_owned());
        }
        if cleaned.len() > MAX_DEPENDENCIES_PER_GOAL {
            return Err(format!(
                "goal '{goal_id}' exceeds {MAX_DEPENDENCIES_PER_GOAL} dependencies"
            ));
        }

        let prev = {
            let goal = self
                .get_mut(goal_id)
                .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
            std::mem::replace(&mut goal.depends_on, cleaned)
        };
        if let Err(err) = self.validate_dag() {
            if let Some(goal) = self.get_mut(goal_id) {
                goal.depends_on = prev;
            }
            return Err(err);
        }
        Ok(self.get(goal_id).expect("goal exists"))
    }

    /// Finds a goal by stable ID.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Goal> {
        self.goals.iter().find(|g| g.id == id)
    }

    /// Finds a mutable goal by stable ID.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut Goal> {
        self.goals.iter_mut().find(|g| g.id == id)
    }

    /// Keeps goals deterministically ordered: framework wishes & keys first, then starter
    /// packs, then custom goals—preserving insertion order within each group.
    fn sort_goals_by_source_priority(&mut self) {
        self.goals.sort_by_key(|g| g.source.sort_rank());
    }

    /// Imports wishes and screen values from a framework's validated [`Directions`] file.
    ///
    /// Framework wishes always appear ahead of Starter Packs and Custom Goals, preserving
    /// each framework's exact wording, domain, and comparison controls (`negative` +
    /// `competing`). Re-importing refreshes framework wording without discarding existing
    /// evidence, candidate locators, approvals, or holds.
    pub fn import_run_directions(&mut self, directions: &Directions) -> ImportReport {
        let mut report = ImportReport::default();

        for wish in &directions.wishes {
            let domain = normalize_domain(&wish.domain, "cap.gameplay");
            let source = GoalSource::FrameworkWish {
                directions_id: directions.id.clone(),
                action: wish.action.clone(),
                negative: wish.negative.clone(),
                competing: wish.competing.clone(),
                repeats: wish.repeats,
            };
            let title = humanize_id(&wish.id);
            if let Some(existing) = self.get_mut(&wish.id) {
                existing.description.clone_from(&wish.note);
                existing.domain = domain;
                existing.source = source;
                existing.playbook = Playbook::ActionTrace;
                report.updated += 1;
            } else if self.goals.len() < MAX_GOALS {
                self.goals.push(Goal {
                    id: wish.id.clone(),
                    title,
                    description: wish.note.clone(),
                    domain,
                    kind: TargetKind::Function,
                    source,
                    playbook: Playbook::ActionTrace,
                    status: GoalStatus::Pending,
                    depends_on: Vec::new(),
                    candidate: None,
                    evidence: Vec::new(),
                    hold_reason: None,
                    held_from_build: None,
                    held_approval: None,
                    approval: None,
                });
                report.added += 1;
            }
        }

        for val in &directions.values {
            let changes: Vec<String> = val.changes.iter().map(|c| c.action.clone()).collect();
            let source = GoalSource::FrameworkScreenValue {
                directions_id: directions.id.clone(),
                shown: val.shown.clone(),
                value_type: val.ty.clone(),
                changes,
            };
            let title = humanize_id(&val.id);
            let description = match &val.ty {
                Some(ty) => format!("{} (expected type: {ty})", val.shown),
                None => val.shown.clone(),
            };
            if let Some(existing) = self.get_mut(&val.id) {
                existing.description = description;
                existing.source = source;
                existing.playbook = Playbook::ValueWatchpoint;
                report.updated += 1;
            } else if self.goals.len() < MAX_GOALS {
                self.goals.push(Goal {
                    id: val.id.clone(),
                    title,
                    description,
                    domain: infer_domain_from_id(&val.id),
                    kind: TargetKind::FieldOffset,
                    source,
                    playbook: Playbook::ValueWatchpoint,
                    status: GoalStatus::Pending,
                    depends_on: Vec::new(),
                    candidate: None,
                    evidence: Vec::new(),
                    hold_reason: None,
                    held_from_build: None,
                    held_approval: None,
                    approval: None,
                });
                report.added += 1;
            }
        }

        self.sort_goals_by_source_priority();
        report
    }

    /// Imports existing symbol keys from a linked framework's requirements file
    /// (`sledgehammer.requirements`), [`AnchorTable`], or `fablex-ids.json`-style table
    /// (`{ format: 1, game, ids: { ... } }`).
    ///
    /// # Errors
    /// Rejects invalid JSON or unrecognized table formats.
    pub fn import_framework_table_bytes(&mut self, bytes: &[u8]) -> Result<ImportReport, String> {
        let mut report = ImportReport::default();

        // 1. Try `sledgehammer_scan::package::Requirements`.
        if let Ok(req) = serde_json::from_slice::<Requirements>(bytes) {
            for feature in &req.features {
                for dep in &feature.dependencies {
                    let Some(key) = dep.key.as_deref() else {
                        continue;
                    };
                    if validate_id(key).is_err() {
                        continue;
                    }
                    let domain = normalize_domain(&dep.domain, &infer_domain_from_id(key));
                    let playbook = playbook_for_table_key(key, dep.kind);
                    let source = GoalSource::FrameworkTableKey {
                        library: req.library.clone(),
                        feature: Some(feature.name.clone()),
                    };
                    self.upsert_table_key(
                        key,
                        &humanize_id(key),
                        &format!("Required by {} ({})", req.library, feature.name),
                        &domain,
                        dep.kind,
                        playbook,
                        source,
                        &mut report,
                    );
                }
            }
            self.sort_goals_by_source_priority();
            return Ok(report);
        }

        // 2. Try `sledgehammer_scan::AnchorTable`.
        if let Ok(table) = serde_json::from_slice::<AnchorTable>(bytes) {
            for (key, anchor) in &table.anchors {
                if validate_id(key).is_err() {
                    continue;
                }
                let domain = normalize_domain(
                    anchor.domain.as_deref().unwrap_or(""),
                    &infer_domain_from_id(key),
                );
                let playbook = playbook_for_table_key(key, anchor.kind);
                let description = format!("Anchor key '{key}' from framework table.");
                self.upsert_table_key(
                    key,
                    &humanize_id(key),
                    &description,
                    &domain,
                    anchor.kind,
                    playbook,
                    GoalSource::FrameworkTableKey {
                        library: self
                            .framework_id
                            .clone()
                            .unwrap_or_else(|| "framework".to_owned()),
                        feature: None,
                    },
                    &mut report,
                );
            }
            self.sort_goals_by_source_priority();
            return Ok(report);
        }

        // 3. Try `fablex-ids.json` style (`{ format, game?, ids: { "<key>": { ... } } }`).
        let doc: Value = serde_json::from_slice(bytes)
            .map_err(|e| format!("invalid framework table JSON: {e}"))?;
        let Some(ids_obj) = doc.get("ids").and_then(Value::as_object) else {
            return Err(
                "unrecognized framework table JSON (expected requirements, AnchorTable, or { \"ids\": { ... } })"
                    .into(),
            );
        };
        let library = doc
            .get("library")
            .or_else(|| doc.get("game"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .or_else(|| self.framework_id.clone())
            .unwrap_or_else(|| "framework".to_owned());

        let mut pending_deps: Vec<(String, Vec<String>)> = Vec::new();
        for (key, meta) in ids_obj {
            if validate_id(key).is_err() {
                continue;
            }
            let kind = meta
                .get("kind")
                .and_then(Value::as_str)
                .and_then(parse_target_kind)
                .unwrap_or(TargetKind::Function);
            let domain = normalize_domain(
                meta.get("domain").and_then(Value::as_str).unwrap_or(""),
                &infer_domain_from_id(key),
            );
            let description = meta
                .get("description")
                .or_else(|| meta.get("note"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map_or_else(
                    || format!("Tracked key '{key}' from {library}."),
                    str::to_owned,
                );
            let playbook = playbook_for_table_key(key, kind);
            self.upsert_table_key(
                key,
                &humanize_id(key),
                &description,
                &domain,
                kind,
                playbook,
                GoalSource::FrameworkTableKey {
                    library: library.clone(),
                    feature: None,
                },
                &mut report,
            );
            if let Some(arr) = meta.get("depends_on").and_then(Value::as_array) {
                let mut deps = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return Err(format!(
                            "framework table key '{key}' has non-string entry in depends_on"
                        ));
                    };
                    deps.push(s.to_owned());
                }
                pending_deps.push((key.clone(), deps));
            }
        }
        for (key, deps) in pending_deps {
            if self.get(&key).is_some() {
                self.set_dependencies(&key, deps)?;
            }
        }
        self.sort_goals_by_source_priority();
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn upsert_table_key(
        &mut self,
        key: &str,
        title: &str,
        description: &str,
        domain: &str,
        kind: TargetKind,
        playbook: Playbook,
        source: GoalSource,
        report: &mut ImportReport,
    ) {
        if let Some(existing) = self.get_mut(key) {
            // Preserve richer framework wish / screen-value metadata when already imported.
            if matches!(
                existing.source,
                GoalSource::FrameworkWish { .. } | GoalSource::FrameworkScreenValue { .. }
            ) {
                report.skipped_existing += 1;
            } else {
                existing.description = description.to_owned();
                existing.domain = domain.to_owned();
                existing.source = source;
                report.updated += 1;
            }
        } else if self.goals.len() < MAX_GOALS {
            self.goals.push(Goal {
                id: key.to_owned(),
                title: title.to_owned(),
                description: description.to_owned(),
                domain: domain.to_owned(),
                kind,
                source,
                playbook,
                status: GoalStatus::Pending,
                depends_on: Vec::new(),
                candidate: None,
                evidence: Vec::new(),
                hold_reason: None,
                held_from_build: None,
                held_approval: None,
                approval: None,
            });
            report.added += 1;
        }
    }

    /// Adds all goals from a built-in [`StarterPackId`] (idempotent).
    pub fn add_starter_pack(&mut self, pack: StarterPackId) -> ImportReport {
        let mut report = ImportReport::default();
        if !self.enabled_packs.contains(&pack) {
            self.enabled_packs.push(pack);
        }
        for goal in starter_pack_goals(pack) {
            if self.get(&goal.id).is_some() {
                report.skipped_existing += 1;
                continue;
            }
            if self.goals.len() >= MAX_GOALS {
                break;
            }
            self.goals.push(goal);
            report.added += 1;
        }
        self.sort_goals_by_source_priority();
        report
    }

    /// Adds a private plain-English custom goal and auto-classifies its playbook.
    ///
    /// # Errors
    /// Rejects empty titles, invalid IDs/domains, duplicate IDs, or catalog overflow.
    pub fn add_custom_goal(
        &mut self,
        id: Option<&str>,
        title: &str,
        description: &str,
        domain: Option<&str>,
        kind_hint: Option<TargetKind>,
    ) -> Result<&Goal, String> {
        self.add_custom_goal_with_dependencies(
            id,
            title,
            description,
            domain,
            kind_hint,
            Vec::new(),
        )
    }

    /// Adds a private plain-English custom goal with optional prerequisite goal IDs
    /// (`depends_on`) validated against the catalog's dependency DAG.
    ///
    /// # Errors
    /// Rejects empty titles, invalid IDs/domains, duplicate IDs, catalog overflow, or
    /// invalid/unknown/cyclic prerequisite IDs (rolling back the insertion on failure).
    pub fn add_custom_goal_with_dependencies(
        &mut self,
        id: Option<&str>,
        title: &str,
        description: &str,
        domain: Option<&str>,
        kind_hint: Option<TargetKind>,
        depends_on: Vec<String>,
    ) -> Result<&Goal, String> {
        let title = title.trim();
        if title.is_empty() {
            return Err("custom goal requires a non-empty title".into());
        }
        if self.goals.len() >= MAX_GOALS {
            return Err(format!("goal catalog reached limit of {MAX_GOALS} goals"));
        }
        let goal_id = match id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                validate_id(explicit)?;
                explicit.to_owned()
            }
            None => self.unique_custom_id(title),
        };
        if self.get(&goal_id).is_some() {
            return Err(format!("goal '{goal_id}' already exists"));
        }
        let desc = if description.trim().is_empty() {
            title.to_owned()
        } else {
            description.trim().to_owned()
        };
        let (playbook, kind) = classify_custom_goal(title, &desc, kind_hint);
        let domain = match domain.map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                validate_domain(explicit)?;
                explicit.to_owned()
            }
            None => infer_domain_from_id(&goal_id),
        };
        self.goals.push(Goal {
            id: goal_id.clone(),
            title: title.to_owned(),
            description: desc,
            domain,
            kind,
            source: GoalSource::Custom,
            playbook,
            status: GoalStatus::Pending,
            depends_on: Vec::new(),
            candidate: None,
            evidence: Vec::new(),
            hold_reason: None,
            held_from_build: None,
            held_approval: None,
            approval: None,
        });
        if !depends_on.is_empty() {
            if let Err(err) = self.set_dependencies(&goal_id, depends_on) {
                self.goals.retain(|g| g.id != goal_id);
                return Err(err);
            }
        }
        self.sort_goals_by_source_priority();
        Ok(self.get(&goal_id).expect("just inserted"))
    }

    fn unique_custom_id(&self, title: &str) -> String {
        let mut slug = String::new();
        let mut prev_sep = false;
        for ch in title.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
                prev_sep = false;
            } else if !prev_sep && !slug.is_empty() {
                slug.push('_');
                prev_sep = true;
            }
            if slug.len() >= 48 {
                break;
            }
        }
        let trimmed = slug.trim_matches('_');
        let base = if trimmed.is_empty() {
            "custom.goal".to_owned()
        } else {
            format!("custom.{trimmed}")
        };
        if self.get(&base).is_none() {
            return base;
        }
        for n in 2..=9_999 {
            let candidate = format!("{base}_{n}");
            if self.get(&candidate).is_none() {
                return candidate;
            }
        }
        format!("{base}_overflow")
    }

    /// Attaches a proposed candidate locator + cited evidence to a goal.
    ///
    /// * Moves `Pending` → `Lead` (never directly to `ObservedLive` or `Approved`).
    /// * Moves `ObservedLive` → `Lead` when nothing seen live supports the new candidate, such
    ///   as the same field offset in another function.
    /// * A different locator or contract holds an approved goal and preserves its binding.
    /// * Never silently reopens a [`GoalStatus::Held`] goal.
    /// * If a new proposal conflicts with an existing `ObservedLive` or `Approved` candidate's
    ///   location, appends a [`EvidenceStance::Contradictory`] record and auto-holds the goal.
    ///
    /// # Errors
    /// Rejects unknown goal IDs, empty evidence, invalid signatures, or kind/build mismatches.
    pub fn propose_lead(
        &mut self,
        goal_id: &str,
        mut candidate: GoalCandidate,
        evidence: Vec<EvidenceItem>,
    ) -> Result<&Goal, String> {
        if evidence.is_empty() {
            return Err(format!(
                "goal '{goal_id}': cannot attach a lead without cited evidence"
            ));
        }
        let build = self.build.clone();
        let revision = self.project_revision.clone();
        let goal = self
            .get_mut(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;

        if candidate.kind != goal.kind {
            return Err(format!(
                "goal '{goal_id}': candidate kind '{}' disagrees with goal kind '{}'",
                candidate.kind.as_str(),
                goal.kind.as_str()
            ));
        }
        validate_candidate_shape(goal_id, &candidate)?;
        // Someone is working on the goal again, so its old approval no longer moves by itself.
        goal.held_approval = None;
        // A proposal alone never claims verification until `verify_goal` runs on the image.
        candidate.verified_build = None;
        candidate.verification_errors.clear();

        let prior_rva = goal.candidate.as_ref().and_then(|c| c.rva);
        let new_rva = candidate.rva;
        let changed_approval = goal.status == GoalStatus::Approved
            && !goal
                .candidate
                .as_ref()
                .is_some_and(|old| old.same_binding(&candidate));
        let conflicts_with_live_or_approved =
            matches!(goal.status, GoalStatus::ObservedLive | GoalStatus::Approved)
                && prior_rva.is_some()
                && new_rva.is_some()
                && prior_rva != new_rva;

        // Every item is checked before any is added, so a refused one changes nothing.
        for item in &evidence {
            validate_evidence_item(goal_id, item, &build)?;
            check_replacement(goal, item)?;
        }
        for mut item in evidence {
            validate_evidence_item(goal_id, &item, &build)?;
            if item.project_revision.is_none() {
                item.project_revision.clone_from(&revision);
            }
            if item.target_value.is_none() {
                item.target_value = new_rva;
            }
            append_evidence(goal, item)?;
        }

        if conflicts_with_live_or_approved {
            let old_v = prior_rva.unwrap_or(0);
            let new_v = new_rva.unwrap_or(0);
            let conflict_id = next_auto_evidence_id(goal, "conflict");
            append_evidence(
                goal,
                EvidenceItem {
                    id: conflict_id,
                    kind: EvidenceKind::StaticAnchor,
                    stance: EvidenceStance::Contradictory,
                    summary: format!(
                        "Competing proposal at 0x{new_v:X} disagrees with prior location 0x{old_v:X}."
                    ),
                    source_ref: format!("fn:0x{new_v:08X}"),
                    build: build.clone(),
                    project_revision: revision,
                    target_value: prior_rva,
                    stale: false,
                    attested_by: Some(Attestation::tool(
                        tool_names::CONFLICT_CHECK,
                        env!("CARGO_PKG_VERSION"),
                    )?),
                },
            )?;
            goal.approval = None;
            goal.status = GoalStatus::Held;
            goal.hold_reason = Some(format!(
                "Conflicting candidate locations (0x{old_v:X} vs 0x{new_v:X}); inspect evidence before re-approving."
            ));
        } else if changed_approval {
            goal.approval = None;
            goal.status = GoalStatus::Held;
            goal.hold_reason = Some("Proposed locator or contract differs from the approved binding. Review the original candidate before reopening.".into());
        } else if goal.status != GoalStatus::Approved {
            goal.candidate = Some(candidate);
            // The same offset in another function is another field, which nobody saw live.
            if goal.status == GoalStatus::Pending
                || (goal.status == GoalStatus::ObservedLive && !seen_live(goal, &build))
            {
                goal.status = GoalStatus::Lead;
            }
            // If `Held`, stay `Held` so a held ID is never silently reopened.
        }

        Ok(self.get(goal_id).expect("goal exists"))
    }

    /// Records live runtime confirmation (or contradiction) from a watchpoint, live engine
    /// pack walk, live descriptor registry, or held-out differential comparison.
    ///
    /// * Supporting live evidence for the goal's candidate transitions `Pending` / `Lead` →
    ///   `ObservedLive`. Evidence for another target is kept and changes no status.
    /// * Contradictory live evidence stays visible and auto-holds `ObservedLive` / `Approved`.
    /// * A different locator or contract holds an approved goal and preserves its binding.
    /// * Never silently reopens a [`GoalStatus::Held`] goal.
    ///
    /// # Errors
    /// Rejects unknown goal IDs, non-live evidence kinds, missing candidate on supporting
    /// promotion, or build/shape mismatches.
    pub fn record_live_observation(
        &mut self,
        goal_id: &str,
        candidate_update: Option<GoalCandidate>,
        mut evidence: EvidenceItem,
    ) -> Result<&Goal, String> {
        if !evidence.kind.is_live() {
            return Err(format!(
                "goal '{goal_id}': record_live_observation requires a live evidence kind"
            ));
        }
        let build = self.build.clone();
        let revision = self.project_revision.clone();
        validate_evidence_item(goal_id, &evidence, &build)?;
        if evidence.project_revision.is_none() {
            evidence.project_revision.clone_from(&revision);
        }

        let goal = self
            .get_mut(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;

        let mut changed_approval = false;
        if let Some(mut cand) = candidate_update {
            if cand.kind != goal.kind {
                return Err(format!(
                    "goal '{goal_id}': candidate kind '{}' disagrees with goal kind '{}'",
                    cand.kind.as_str(),
                    goal.kind.as_str()
                ));
            }
            validate_candidate_shape(goal_id, &cand)?;
            cand.verified_build = None;
            cand.verification_errors.clear();
            if evidence.target_value.is_none() {
                evidence.target_value = cand.rva;
            }
            if goal.status == GoalStatus::Approved {
                changed_approval = !goal
                    .candidate
                    .as_ref()
                    .is_some_and(|old| old.same_binding(&cand));
            } else {
                goal.candidate = Some(cand);
            }
        } else if evidence.target_value.is_none() {
            evidence.target_value = goal.candidate.as_ref().and_then(|c| c.rva);
        }

        // The goal was looked at live on this build, so its old approval no longer moves by itself.
        goal.held_approval = None;
        let stance = evidence.stance;
        let summary = evidence.summary.clone();
        append_evidence(goal, evidence)?;

        match stance {
            EvidenceStance::Supporting if changed_approval => {
                goal.approval = None;
                goal.status = GoalStatus::Held;
                goal.hold_reason = Some("Live observation proposed a different locator or contract. Review the approved binding.".into());
            }
            EvidenceStance::Supporting => {
                if goal.candidate.is_none() {
                    return Err(format!(
                        "goal '{goal_id}': supporting live observation requires an attached candidate"
                    ));
                }
                if matches!(goal.status, GoalStatus::Pending | GoalStatus::Lead)
                    && seen_live(goal, &build)
                {
                    goal.status = GoalStatus::ObservedLive;
                }
            }
            EvidenceStance::Contradictory => {
                if matches!(goal.status, GoalStatus::ObservedLive | GoalStatus::Approved) {
                    goal.approval = None;
                    goal.status = GoalStatus::Held;
                    goal.hold_reason = Some(format!("Contradictory live observation: {summary}"));
                }
            }
        }

        Ok(self.get(goal_id).expect("goal exists"))
    }

    /// Attaches one static (non-live) evidence item (such as a cached `sledgehammer.structure/2`
    /// Ghidra P-Code receipt) to `goal_id` without altering lifecycle status, approval, or hold
    /// state.
    ///
    /// # Errors
    /// Rejects unknown goal IDs, live evidence kinds, invalid evidence fields, or evidence limit
    /// overflow.
    pub fn record_static_evidence(
        &mut self,
        goal_id: &str,
        mut evidence: EvidenceItem,
    ) -> Result<&Goal, String> {
        if evidence.kind.is_live() {
            return Err(format!(
                "goal '{goal_id}': record_static_evidence rejects live evidence kinds"
            ));
        }
        let build = self.build.clone();
        let revision = self.project_revision.clone();
        validate_evidence_item(goal_id, &evidence, &build)?;
        if evidence.project_revision.is_none() {
            evidence.project_revision.clone_from(&revision);
        }
        let goal = self
            .get_mut(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
        append_evidence(goal, evidence)?;
        Ok(self.get(goal_id).expect("goal exists"))
    }

    /// Deterministically resolves every signature on one goal's candidate against `image`.
    ///
    /// Checks uniqueness, unanimous agreement across all signatures, [`TargetKind::check`],
    /// and `/OPT:ICF` hook-mechanism safety. If an [`GoalStatus::Approved`] goal fails
    /// verification, it is automatically placed on [`GoalStatus::Held`].
    ///
    /// # Errors
    /// Returns an error if `goal_id` is unknown or `build_sha256` does not match the catalog.
    pub fn verify_goal(
        &mut self,
        goal_id: &str,
        image: &PeImage<'_>,
        build_sha256: &str,
    ) -> Result<VerifyGoalResult, String> {
        let build = build_sha256.to_ascii_lowercase();
        if build != self.build {
            return Err(format!(
                "verify_goal build '{build}' does not match catalog build '{}'",
                self.build
            ));
        }
        let goal = self
            .get_mut(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;

        let mut errors = Vec::new();
        let mut resolved_value = None;
        let mut auto_held = false;
        let approved = goal.status == GoalStatus::Approved;

        match goal.candidate.as_mut() {
            None => {
                errors.push("no candidate locator attached".to_owned());
            }
            Some(cand) => {
                if let Err(e) = validate_candidate_shape(goal_id, cand) {
                    errors.push(e);
                }
                if cand.signatures.is_empty() {
                    errors.push("candidate has no fallback signatures to verify".to_owned());
                } else {
                    let mut agreed: Option<Rva> = None;
                    for (idx, sig) in cand.signatures.iter().enumerate() {
                        match sig.resolve(image) {
                            Ok(rva) => {
                                if let Err(e) = cand.kind.check(image, rva) {
                                    errors.push(format!("signature #{idx}: {e}"));
                                    continue;
                                }
                                if !approved {
                                    if let Err(e) = check_reach(image, sig) {
                                        errors.push(format!("signature #{idx}: {e}"));
                                    }
                                }
                                match agreed {
                                    None => agreed = Some(rva),
                                    Some(prev) if prev == rva => {}
                                    Some(prev) => errors.push(format!(
                                        "signature #{idx} resolved to {rva}, conflicting with earlier signature ({prev})"
                                    )),
                                }
                            }
                            Err(e) => {
                                errors.push(format!("signature #{idx}: {e}"));
                            }
                        }
                    }
                    if let (TargetKind::FieldOffset, Some(function), false) =
                        (cand.kind, cand.fn_rva, approved)
                    {
                        if let Err(e) = check_field_function(image, Rva(function), &cand.signatures)
                        {
                            errors.push(e);
                        }
                    }
                    if errors.is_empty() {
                        if let Some(rva) = agreed {
                            if let Some(expected) = cand.rva {
                                if expected != rva.0 {
                                    errors.push(format!(
                                        "signatures resolved to 0x{:X}, disagreeing with recorded candidate 0x{expected:X}",
                                        rva.0
                                    ));
                                }
                            } else if goal.status == GoalStatus::Approved {
                                errors.push("approved candidate has no recorded target".into());
                            } else {
                                cand.rva = Some(rva.0);
                            }
                            if errors.is_empty() {
                                resolved_value = Some(rva.0);
                            }
                        }
                    }
                }

                if errors.is_empty() {
                    cand.verified_build = Some(build.clone());
                    cand.verification_errors.clear();
                } else {
                    cand.verified_build = None;
                    cand.verification_errors.clone_from(&errors);
                }
            }
        }

        if !errors.is_empty() && goal.status == GoalStatus::Approved {
            goal.approval = None;
            goal.status = GoalStatus::Held;
            goal.hold_reason = Some(format!(
                "Locator verification failed on build {}: {}",
                &build[..8],
                errors.join("; ")
            ));
            auto_held = true;
        }

        Ok(VerifyGoalResult {
            goal_id: goal_id.to_owned(),
            ok: errors.is_empty(),
            resolved_value,
            errors,
            auto_held,
        })
    }

    /// Verifies every goal that currently has a candidate attached.
    ///
    /// # Errors
    /// Rejects a `build_sha256` that does not match the catalog.
    pub fn verify_all(
        &mut self,
        image: &PeImage<'_>,
        build_sha256: &str,
    ) -> Result<Vec<VerifyGoalResult>, String> {
        let ids: Vec<String> = self
            .goals
            .iter()
            .filter(|g| g.candidate.is_some())
            .map(|g| g.id.clone())
            .collect();
        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            results.push(self.verify_goal(&id, image, build_sha256)?);
        }
        Ok(results)
    }

    /// Explicitly approves a goal for export.
    ///
    /// Enforces all hard invariants:
    /// * Rejects empty maintainer `reason`.
    /// * Refuses to silently reopen a [`GoalStatus::Held`] goal unless `acknowledge_hold`
    ///   is `true`, quoting the recorded hold reason in the error.
    /// * Deterministically verifies every locator on `image` for `build_sha256`—never
    ///   supplies missing technical evidence.
    /// * Requires at least one non-stale supporting evidence item on `build_sha256` and
    ///   zero active contradictory citations against the candidate's resolved location.
    ///
    /// # Errors
    /// Returns a plain-English reason whenever any gate fails.
    pub fn approve_goal(
        &mut self,
        goal_id: &str,
        reason: &str,
        acknowledge_hold: bool,
        image: &PeImage<'_>,
        build_sha256: &str,
    ) -> Result<&Goal, String> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err("approve requires a non-empty maintainer reason".into());
        }
        let build = build_sha256.to_ascii_lowercase();
        if build != self.build {
            return Err(format!(
                "approve build '{build}' does not match catalog build '{}'",
                self.build
            ));
        }

        let (was_held, hold_reason) = {
            let goal = self
                .get(goal_id)
                .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
            (goal.status == GoalStatus::Held, goal.hold_reason.clone())
        };
        if was_held && !acknowledge_hold {
            let why = hold_reason.as_deref().unwrap_or("unspecified hold reason");
            return Err(format!(
                "goal '{goal_id}' is Held ({why}). Review the hold reason and pass acknowledge_hold=true to reopen and approve."
            ));
        }

        let verification = self.verify_goal(goal_id, image, &build)?;
        if !verification.ok {
            return Err(format!(
                "cannot approve goal '{goal_id}': locator verification failed ({})",
                verification.errors.join("; ")
            ));
        }

        let goal = self
            .get_mut(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
        let current_target = verification.resolved_value;

        let has_supporting = goal
            .evidence
            .iter()
            .any(|e| e.stance == EvidenceStance::Supporting && e.build == build && !e.stale);
        if !has_supporting {
            return Err(format!(
                "cannot approve goal '{goal_id}': missing non-stale supporting evidence on build {}",
                &build[..8]
            ));
        }

        let active_contradiction = goal.evidence.iter().find(|e| {
            e.stance == EvidenceStance::Contradictory
                && e.build == build
                && !e.stale
                && (e.target_value.is_none() || e.target_value == current_target)
        });
        if let Some(contra) = active_contradiction {
            return Err(format!(
                "cannot approve goal '{goal_id}': unresolved contradictory evidence ({}: {})",
                contra.id, contra.summary
            ));
        }

        goal.status = GoalStatus::Approved;
        goal.hold_reason = None;
        goal.held_from_build = None;
        goal.held_approval = None;
        goal.approval = Some(ApprovalRecord {
            build,
            reason: reason.to_owned(),
            prior_hold_acknowledged: was_held,
            carried: None,
        });

        Ok(self.get(goal_id).expect("goal exists"))
    }

    /// Carries an approval from an older build to this one, at the place `target` that tool
    /// code found by two independent roads.
    ///
    /// `held` is the approval and binding as they stood on the old build, and `template` the
    /// goal it belongs to: it is added when this catalog does not have it. The approval lands
    /// only on a goal that nobody has decided or worked on for this build: one with no
    /// candidate, or one that the build change itself put on hold. Everything
    /// [`Self::approve_goal`] checks is checked here too, on the new executable. An error
    /// changes nothing.
    ///
    /// # Errors
    /// Why the goal stays as it is.
    pub fn carry_approval(
        &mut self,
        template: &Goal,
        held: &HeldApproval,
        target: &CarryTarget,
        image: &PeImage<'_>,
        build_sha256: &str,
    ) -> Result<&Goal, String> {
        let id = template.id.as_str();
        let from_build = held.approval.build.clone();
        if from_build == self.build {
            return Err("It is already approved on this build.".into());
        }
        let evidence: BTreeSet<&String> = target.evidence.iter().collect();
        if evidence.len() < 2 {
            return Err("Only one kind of evidence places it on this build.".into());
        }
        let from_value = held
            .candidate
            .rva
            .ok_or("The approval records no address.")?;
        if held.candidate.icf_shared {
            return Err("The approved function is shared with others.".into());
        }

        // Work on a copy, so that a refusal leaves the catalog as it was.
        let mut next = self.clone();
        match next.get(id) {
            Some(goal) => check_carry_onto(goal, template)?,
            None => {
                let mut goal = template.clone();
                goal.status = GoalStatus::Pending;
                goal.candidate = None;
                goal.evidence.clear();
                goal.hold_reason = None;
                goal.held_from_build = None;
                goal.held_approval = None;
                goal.approval = None;
                next.goals.push(goal);
            }
        }
        let revision = next.project_revision.clone();
        let build = next.build.clone();
        let short = |b: &str| b.chars().take(8).collect::<String>();
        let kinds = evidence
            .iter()
            .map(|e| e.replace('_', " "))
            .collect::<Vec<_>>()
            .join(" and ");
        let goal = next.get_mut(id).expect("the goal was found or added above");
        goal.candidate = Some(GoalCandidate {
            rva: Some(target.value),
            fn_rva: target.fn_rva,
            signatures: target.signatures.clone(),
            verified_build: None,
            verification_errors: Vec::new(),
            ..held.candidate.clone()
        });
        append_evidence(
            goal,
            EvidenceItem {
                id: format!("carry:{}", short(&from_build)),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: format!(
                    "Carried from build {}: {kinds} agree on the new place. Behavior was not checked on this build.",
                    short(&from_build)
                ),
                source_ref: format!("carry:{}:0x{from_value:08X}", short(&from_build)),
                build: build.clone(),
                project_revision: revision,
                target_value: Some(target.value),
                stale: false,
                attested_by: Some(Attestation::tool(
                    tool_names::CARRY,
                    env!("CARGO_PKG_VERSION"),
                )?),
            },
        )?;
        let (approved_build, approved_reason) = match &held.approval.carried {
            Some(c) => (c.approved_build.clone(), c.approved_reason.clone()),
            None => (from_build.clone(), held.approval.reason.clone()),
        };
        let reason = format!(
            "Carried from build {} because {kinds} agree. Approved on build {}: {approved_reason}",
            short(&from_build),
            short(&approved_build)
        );
        next.approve_goal(id, &reason, true, image, build_sha256)?;
        let approval = next
            .get_mut(id)
            .and_then(|g| g.approval.as_mut())
            .expect("the goal was just approved");
        approval.prior_hold_acknowledged = false;
        approval.carried = Some(CarriedApproval {
            approved_build,
            approved_reason,
            from_build,
            from_value,
            evidence: evidence.into_iter().cloned().collect(),
        });
        next.validate()?;
        *self = next;
        Ok(self.get(id).expect("goal exists"))
    }

    /// Copies an approved goal from another project of the same executable, for example one
    /// made before only a companion DLL changed. The approval is of this very build, so it
    /// stays as it is. Like [`Self::carry_approval`], it lands only on a goal nobody has
    /// decided or worked on here, and an error changes nothing.
    ///
    /// # Errors
    /// Why the goal stays as it is.
    pub fn copy_approval(&mut self, approved: &Goal) -> Result<&Goal, String> {
        let id = approved.id.as_str();
        if approved.status != GoalStatus::Approved
            || approved
                .approval
                .as_ref()
                .is_none_or(|a| a.build != self.build)
        {
            return Err("It is not approved on this build.".into());
        }
        let mut next = self.clone();
        match next.goals.iter_mut().find(|g| g.id == id) {
            Some(goal) => {
                check_carry_onto(goal, approved)?;
                *goal = approved.clone();
            }
            None => next.goals.push(approved.clone()),
        }
        next.validate()?;
        *self = next;
        Ok(self.get(id).expect("goal exists"))
    }

    /// Places any goal on [`GoalStatus::Held`] with a required plain-English `reason`.
    ///
    /// Always allowed from any state; preserves all candidate and evidence history visibly.
    ///
    /// # Errors
    /// Rejects unknown goal IDs or an empty reason.
    pub fn hold_goal(&mut self, goal_id: &str, reason: &str) -> Result<&Goal, String> {
        let reason = reason.trim();
        if reason.is_empty() {
            return Err("hold requires a non-empty reason".into());
        }
        let goal = self
            .get_mut(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
        goal.approval = None;
        goal.status = GoalStatus::Held;
        goal.hold_reason = Some(reason.to_owned());
        goal.held_from_build = None;
        goal.held_approval = None;
        Ok(self.get(goal_id).expect("goal exists"))
    }

    /// Reconciles this catalog against a project's current executable `build` and snapshot
    /// `revision`.
    ///
    /// * When `build` changes: marks prior-build evidence stale, clears `verified_build`,
    ///   and auto-holds every `Approved` goal with a clear explanation while preserving its
    ///   prior build digest and evidence visibly.
    /// * When only `revision` changes: marks evidence from earlier revisions stale so the UI
    ///   and MCP clearly flag it without discarding history.
    pub fn reconcile_project(&mut self, build: &str, revision: Option<&str>) -> ReconcileSummary {
        let new_build = build.to_ascii_lowercase();
        let mut summary = ReconcileSummary::default();

        if self.build != new_build {
            summary.build_changed = true;
            let old_build = self.build.clone();
            let old_short = &old_build[..old_build.len().min(8)];
            let new_short = &new_build[..new_build.len().min(8)];
            for goal in &mut self.goals {
                for ev in &mut goal.evidence {
                    if ev.build != new_build && !ev.stale {
                        ev.stale = true;
                        summary.stale_evidence_marked += 1;
                    }
                }
                if let Some(cand) = &mut goal.candidate {
                    if cand.verified_build.as_deref() != Some(new_build.as_str()) {
                        cand.verified_build = None;
                    }
                }
                if goal.status == GoalStatus::Approved {
                    goal.held_approval = goal.approval.take().zip(goal.candidate.clone()).map(
                        |(approval, candidate)| HeldApproval {
                            approval,
                            candidate,
                        },
                    );
                    goal.status = GoalStatus::Held;
                    goal.held_from_build = Some(old_build.clone());
                    goal.hold_reason = Some(format!(
                        "Executable build changed ({old_short} -> {new_short}); re-verify locator on the new build before re-approving."
                    ));
                    summary.auto_held_goals.push(goal.id.clone());
                }
            }
            self.build = new_build;
            self.project_revision = revision.map(str::to_owned);
            return summary;
        }

        if let Some(rev) = revision {
            if self.project_revision.as_deref() != Some(rev) {
                summary.revision_changed = true;
                for goal in &mut self.goals {
                    for ev in &mut goal.evidence {
                        if ev.project_revision.as_deref() != Some(rev) && !ev.stale {
                            ev.stale = true;
                            summary.stale_evidence_marked += 1;
                        }
                    }
                }
                self.project_revision = Some(rev.to_owned());
            }
        }
        summary
    }

    /// Computes missing evidence, conflict/staleness flags, and concrete next-step guidance
    /// for one goal.
    #[must_use]
    pub fn assess(&self, goal: &Goal) -> GoalAssessment {
        let mut missing_evidence = Vec::new();

        let has_supporting = goal
            .evidence
            .iter()
            .any(|e| e.stance == EvidenceStance::Supporting && e.build == self.build && !e.stale);
        let has_live_evidence = seen_live(goal, &self.build);
        let has_contradictions = goal
            .evidence
            .iter()
            .any(|e| e.stance == EvidenceStance::Contradictory)
            || goal
                .candidate
                .as_ref()
                .is_some_and(|c| !c.verification_errors.is_empty());
        let has_stale_evidence = goal.evidence.iter().any(|e| e.stale);

        let current_target = goal.candidate.as_ref().and_then(|c| c.rva);
        let has_active_contradiction = goal.evidence.iter().any(|e| {
            e.stance == EvidenceStance::Contradictory
                && e.build == self.build
                && !e.stale
                && (e.target_value.is_none() || e.target_value == current_target)
        });

        let locator_verified_on_build = goal.candidate.as_ref().is_some_and(|c| {
            c.verified_build.as_deref() == Some(self.build.as_str())
                && c.verification_errors.is_empty()
                && !c.signatures.is_empty()
        });

        match &goal.candidate {
            None => {
                missing_evidence.push("No candidate locator attached yet.".to_owned());
            }
            Some(cand) => {
                if cand.signatures.is_empty() {
                    missing_evidence
                        .push("Attach at least one patch-resilient locator signature.".to_owned());
                }
                if !cand.verification_errors.is_empty() {
                    for err in &cand.verification_errors {
                        missing_evidence.push(format!("Locator verification error: {err}"));
                    }
                } else if !locator_verified_on_build {
                    missing_evidence.push(
                        "Run deterministic verification on the current executable build."
                            .to_owned(),
                    );
                }
            }
        }
        if !has_supporting {
            missing_evidence
                .push("Attach non-stale supporting evidence on the current build.".to_owned());
        }
        if has_active_contradiction {
            missing_evidence.push(
                "Resolve contradictory evidence on the active candidate before approving."
                    .to_owned(),
            );
        }
        if matches!(
            goal.playbook,
            Playbook::ActionTrace | Playbook::ValueWatchpoint
        ) && !has_live_evidence
        {
            missing_evidence
                .push("Live runtime confirmation recommended for this gameplay goal.".to_owned());
        }

        let blocked_by = self.blocked_by(goal);
        let unblocks = self.dependents_of(&goal.id);

        let mut next_check = match goal.status {
            GoalStatus::Held => {
                let why = goal.hold_reason.as_deref().unwrap_or("held pending review");
                format!(
                    "Held: {why}. Inspect supporting and contradictory evidence, verify a clean locator, then explicitly acknowledge the hold to approve."
                )
            }
            GoalStatus::Approved => {
                "Approved and verified on the active build; ready for export.".to_owned()
            }
            GoalStatus::ObservedLive => {
                if locator_verified_on_build && !has_active_contradiction {
                    "Live observation recorded and locator verified; inspect the contract and approve when ready.".to_owned()
                } else {
                    "Run deterministic locator verification on the exact build before approving."
                        .to_owned()
                }
            }
            GoalStatus::Lead => {
                if !locator_verified_on_build {
                    "Verify the proposed candidate signature uniquely against the executable."
                        .to_owned()
                } else if matches!(
                    goal.playbook,
                    Playbook::ActionTrace | Playbook::ValueWatchpoint
                ) {
                    recommend_pending_step(goal)
                } else {
                    "Static lead verified; review the evidence and either confirm live or approve."
                        .to_owned()
                }
            }
            GoalStatus::Pending => recommend_pending_step(goal),
        };
        if !blocked_by.is_empty() && goal.status == GoalStatus::Pending {
            next_check = format!(
                "Blocked on prerequisite goal(s): {} — resolve prerequisites first. {next_check}",
                blocked_by.join(", ")
            );
        }

        let ready_to_approve =
            locator_verified_on_build && has_supporting && !has_active_contradiction;

        GoalAssessment {
            missing_evidence,
            next_check,
            has_live_evidence,
            has_contradictions,
            has_stale_evidence,
            locator_verified_on_build,
            ready_to_approve,
            blocked_by,
            unblocks,
        }
    }

    /// Computes clean-room numeric counts safe to share anywhere (zero game strings/RVAs).
    #[must_use]
    pub fn counts(&self) -> GoalCatalogCounts {
        let mut counts = GoalCatalogCounts {
            total: self.goals.len(),
            ..GoalCatalogCounts::default()
        };
        for goal in &self.goals {
            *counts.by_status.entry(goal.status).or_default() += 1;
            *counts.by_playbook.entry(goal.playbook).or_default() += 1;
            *counts
                .by_source
                .entry(goal.source.kind_name().to_owned())
                .or_default() += 1;
            let assessment = self.assess(goal);
            if assessment.has_contradictions {
                counts.with_conflicts += 1;
            }
            if assessment.has_stale_evidence {
                counts.stale += 1;
            }
            if !assessment.blocked_by.is_empty() {
                counts.blocked += 1;
            }
            if goal.status.is_exportable_binding() {
                counts.exportable_approved += 1;
            }
            if goal.status.is_held_tombstone() {
                counts.exportable_held += 1;
            }
        }
        counts
    }
}

/// Reads `<project>/goals.json` if present, without modifying the project.
///
/// # Errors
/// Rejects symlinks, oversized files, invalid JSON, or invalid goal invariants.
pub fn load_from_project(project_dir: &Path) -> Result<Option<GoalCatalog>, String> {
    let absolute = project_dir
        .canonicalize()
        .map_err(|e| format!("goals: {e}"))?;
    match project::read_private(&absolute, Path::new(GOALS_FILENAME), MAX_GOALS_BYTES) {
        Ok(bytes) => Ok(Some(GoalCatalog::parse(&bytes)?)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("goals: {e}")),
    }
}

/// Loads `<project>/goals.json` (reconciling it against the active project build and
/// revision), or initializes a fresh catalog with the default [`StarterPackId::Jackpot`]
/// pack if no `goals.json` exists yet.
///
/// Does not write to disk until [`save_to_project`] is called.
///
/// # Errors
/// Returns an error if the project cannot be opened or an existing `goals.json` is invalid.
pub fn open_or_init_project(project_dir: &Path) -> Result<(GoalCatalog, ReconcileSummary), String> {
    let absolute = project_dir
        .canonicalize()
        .map_err(|e| format!("goals: {e}"))?;
    let project = Project::open(&absolute)?;
    if let Some(mut existing) = load_from_project(&absolute)? {
        let reconciled =
            existing.reconcile_project(&project.main_sha256, Some(project.revision.as_str()));
        Ok((existing, reconciled))
    } else {
        let fresh =
            GoalCatalog::new_with_defaults(&project.main_sha256, Some(project.revision.clone()))?;
        Ok((fresh, ReconcileSummary::default()))
    }
}

/// Validates and atomically persists `<project>/goals.json` under the project writer lock.
///
/// # Errors
/// Rejects invalid catalogs, build mismatches against `project.json`, lock contention, or
/// I/O failures.
pub fn save_to_project(project_dir: &Path, catalog: &GoalCatalog) -> Result<(), String> {
    save_if_current(project_dir, catalog, None)
}

// Compare under the same writer lock as the replacement. The expected catalog
// comes from open_or_init_project and includes its in-memory reconciliation.
pub(crate) fn save_if_current(
    project_dir: &Path,
    catalog: &GoalCatalog,
    expected: Option<&GoalCatalog>,
) -> Result<(), String> {
    catalog.validate()?;
    let absolute = project_dir
        .canonicalize()
        .map_err(|e| format!("goals: {e}"))?;
    let project = Project::open(&absolute)?;
    if project.main_sha256 != catalog.build {
        return Err(format!(
            "goals build '{}' does not match active project build '{}'",
            catalog.build, project.main_sha256
        ));
    }
    let _writer = project::Writer::acquire(&absolute)?;
    if let Some(expected) = expected {
        if open_or_init_project(&absolute)?.0 != *expected {
            return Err("Goal catalog changed. Reload and retry.".into());
        }
    }
    let mut bytes = serde_json::to_vec_pretty(catalog).map_err(|e| format!("goals: {e}"))?;
    bytes.push(b'\n');
    project::atomic(&absolute.join(GOALS_FILENAME), &bytes)
}

fn validate_candidate_shape(goal_id: &str, cand: &GoalCandidate) -> Result<(), String> {
    if cand.signatures.len() > MAX_SIGNATURES_PER_GOAL {
        return Err(format!(
            "goal '{goal_id}': exceeds {MAX_SIGNATURES_PER_GOAL} signatures"
        ));
    }
    for (idx, sig) in cand.signatures.iter().enumerate() {
        sig.validate()
            .map_err(|e| format!("goal '{goal_id}' signature #{idx}: {e}"))?;
        if sig.is_field() != (cand.kind == TargetKind::FieldOffset) {
            return Err(format!(
                "goal '{goal_id}' signature #{idx} does not match target kind '{}'",
                cand.kind.as_str()
            ));
        }
    }
    if cand.hook_mechanism == Some(HookPreference::InlinePrologue) {
        if cand.kind != TargetKind::Function {
            return Err(format!(
                "goal '{goal_id}': inline_prologue is only valid on function targets"
            ));
        }
        if cand.icf_shared {
            return Err(format!(
                "goal '{goal_id}': icf_shared target cannot use inline_prologue"
            ));
        }
    }
    if let Some(note) = &cand.counterevidence {
        validate_counterevidence(note)
            .map_err(|e| format!("goal '{goal_id}' counterevidence: {e}"))?;
    }
    Ok(())
}

/// Whether an old approval of `template` may land on `goal` as this build has it.
fn check_carry_onto(goal: &Goal, template: &Goal) -> Result<(), String> {
    if goal.kind != template.kind {
        return Err("The goal has another kind on this build.".into());
    }
    match goal.status {
        GoalStatus::Approved => Err("It is already approved on this build.".into()),
        GoalStatus::Held if goal.held_approval.is_some() => Ok(()),
        GoalStatus::Held => Err("Someone put it on hold.".into()),
        _ if goal.candidate.is_some() => {
            Err("This build already has a candidate for it under review.".into())
        }
        _ => Ok(()),
    }
}

/// Evidence and replications say who checked them; a model's approval label (`model:`) is
/// reserved for approval decisions.
fn check_evidence_attestation(attested: &Attestation) -> Result<(), String> {
    if attested.form() == AttestationForm::Model {
        return Err(format!(
            "attested_by '{attested}' is a model approval label; evidence is attested tool:, agent: or person:"
        ));
    }
    Ok(())
}

fn validate_evidence_item(goal_id: &str, item: &EvidenceItem, build: &str) -> Result<(), String> {
    if item.id.trim().is_empty() {
        return Err(format!("goal '{goal_id}': evidence id must not be empty"));
    }
    let Some(attested) = &item.attested_by else {
        return Err(format!(
            "goal '{goal_id}' evidence '{}': attested_by is required (who checked it: tool:, agent: or person:)",
            item.id
        ));
    };
    check_evidence_attestation(attested)
        .map_err(|e| format!("goal '{goal_id}' evidence '{}': {e}", item.id))?;
    if item.summary.trim().is_empty() {
        return Err(format!(
            "goal '{goal_id}' evidence '{}': summary must not be empty",
            item.id
        ));
    }
    if item.source_ref.trim().is_empty() {
        return Err(format!(
            "goal '{goal_id}' evidence '{}': source_ref must not be empty",
            item.id
        ));
    }
    if !item.build.eq_ignore_ascii_case(build) {
        return Err(format!(
            "goal '{goal_id}' evidence '{}' build '{}' does not match active build '{build}'",
            item.id, item.build
        ));
    }
    Ok(())
}

/// Whether `item` may replace the goal's item with the same ID, if it has one.
///
/// A replacement never erases what tool code checked or a contradiction: an item attested
/// `tool:` (written by tool code, or inferred so for a record written before attestation)
/// may be replaced only by another tool-attested item, and a contradictory item only by a
/// tool-attested contradiction. Tool code that refreshes its own item keeps working.
fn check_replacement(goal: &Goal, item: &EvidenceItem) -> Result<(), String> {
    let Some(existing) = goal.evidence.iter().find(|e| e.id == item.id) else {
        return Ok(());
    };
    let old_by = existing.attestation();
    let old_tool = old_by.as_ref().is_some_and(Attestation::is_tool);
    let new_tool = item
        .attestation()
        .as_ref()
        .is_some_and(Attestation::is_tool);
    let contradiction = existing.stance == EvidenceStance::Contradictory;
    if (old_tool || contradiction) && !new_tool
        || contradiction && item.stance != EvidenceStance::Contradictory
    {
        return Err(format!(
            "goal '{}': evidence '{}' is {} ({}); only the tool that checked it may replace it, so give the new item an ID of its own",
            goal.id,
            item.id,
            if contradiction {
                "a contradiction"
            } else {
                "checked by tool code"
            },
            crate::attest::describe(old_by.as_ref()),
        ));
    }
    Ok(())
}

/// Whether something was seen live on `build` that supports the goal's current candidate.
fn seen_live(goal: &Goal, build: &str) -> bool {
    goal.evidence.iter().any(|e| {
        e.stance == EvidenceStance::Supporting
            && e.kind.is_live()
            && e.build == build
            && !e.stale
            && evidence_is_for_candidate(goal, e)
    })
}

/// Adds `item` to the goal, or replaces the goal's item with the same ID when
/// [`check_replacement`] allows it.
fn append_evidence(goal: &mut Goal, item: EvidenceItem) -> Result<(), String> {
    check_replacement(goal, &item)?;
    if let Some(existing) = goal.evidence.iter_mut().find(|e| e.id == item.id) {
        *existing = item;
        return Ok(());
    }
    if goal.evidence.len() >= MAX_EVIDENCE_PER_GOAL {
        return Err(format!(
            "goal '{}' reached evidence limit ({MAX_EVIDENCE_PER_GOAL})",
            goal.id
        ));
    }
    goal.evidence.push(item);
    Ok(())
}

fn next_auto_evidence_id(goal: &Goal, prefix: &str) -> String {
    for n in 1..=MAX_EVIDENCE_PER_GOAL + 1 {
        let id = format!("{prefix}-{n}");
        if !goal.evidence.iter().any(|e| e.id == id) {
            return id;
        }
    }
    format!("{prefix}-overflow")
}

fn recommend_pending_step(goal: &Goal) -> String {
    match &goal.source {
        GoalSource::FrameworkWish {
            action: Some(action),
            negative,
            competing,
            ..
        } => {
            let neg = negative.as_deref().unwrap_or("idle");
            if competing.is_empty() {
                format!(
                    "Run a guided action trace for '{action}' with matched negative '{neg}' (or search static anchor leads)."
                )
            } else {
                format!(
                    "Run a guided action trace for '{action}' against negative '{neg}' and competing actions ({}).",
                    competing.join(", ")
                )
            }
        }
        GoalSource::FrameworkScreenValue {
            shown,
            value_type,
            changes,
            ..
        } => {
            let ty = value_type.as_deref().unwrap_or("numeric");
            if changes.is_empty() {
                format!("Scan the live {ty} value ({shown}) and set a hardware watchpoint.")
            } else {
                format!(
                    "Scan the live {ty} value ({shown}), trigger {}, and capture the writing instruction with a watchpoint.",
                    changes.join(" / ")
                )
            }
        }
        _ => goal.playbook.summary().to_owned(),
    }
}

fn parse_target_kind(raw: &str) -> Option<TargetKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "function" | "fn" => Some(TargetKind::Function),
        "data" | "global" => Some(TargetKind::Data),
        "vtable" => Some(TargetKind::Vtable),
        "field_offset" | "field" | "offset" => Some(TargetKind::FieldOffset),
        _ => None,
    }
}

fn normalize_domain(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if !trimmed.is_empty() && validate_domain(&trimmed).is_ok() {
        trimmed
    } else {
        fallback.to_owned()
    }
}

fn infer_domain_from_id(id: &str) -> String {
    let prefix = id.split(['.', '_', '-']).next().unwrap_or("custom");
    let candidate = format!("cap.{}", prefix.to_ascii_lowercase());
    if validate_domain(&candidate).is_ok() {
        candidate
    } else {
        "cap.custom".to_owned()
    }
}

fn playbook_for_table_key(key: &str, kind: TargetKind) -> Playbook {
    if kind == TargetKind::FieldOffset {
        return Playbook::ValueWatchpoint;
    }
    let (playbook, _) = classify_custom_goal(key, "", Some(kind));
    playbook
}

fn humanize_id(id: &str) -> String {
    let mut parts = Vec::new();
    for token in id.split(['.', '_', '-', ':']).filter(|t| !t.is_empty()) {
        let mut chars = token.chars();
        if let Some(first) = chars.next() {
            let mut word = first.to_ascii_uppercase().to_string();
            word.push_str(chars.as_str());
            parts.push(word);
        }
    }
    if parts.is_empty() {
        id.to_owned()
    } else {
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_build() -> String {
        "a".repeat(64)
    }

    fn sample_evidence(build: &str, id: &str) -> EvidenceItem {
        EvidenceItem {
            id: id.to_owned(),
            kind: EvidenceKind::StaticAnchor,
            stance: EvidenceStance::Supporting,
            summary: "Direct xref from debug assertion string in synthetic test binary".to_owned(),
            source_ref: "anchor:0x1000".to_owned(),
            build: build.to_owned(),
            project_revision: Some("rev-1".to_owned()),
            target_value: Some(0x1000),
            stale: false,
            attested_by: Some(Attestation::agent("test-agent").unwrap()),
        }
    }

    #[test]
    fn counterevidence_rejects_empty_short_repetitive_and_filler_dismissals() {
        let bad_cases = [
            "",
            "   ",
            "none",
            "no rival candidate found",
            "none found nothing checked ok",
            "n/a no other candidates here",
            "looks good to me yes",
            "test test test test test test test",
            "short note here ok",
            "line one\x1bline two with control char",
            "contains bidi \u{202E} override text inside note",
        ];
        for bad in bad_cases {
            assert!(
                validate_counterevidence(bad).is_err(),
                "expected rejection for counterevidence: {bad:?}"
            );
        }
    }

    #[test]
    fn counterevidence_accepts_concrete_rival_or_falsification_checks() {
        let good = "Checked sibling 0x2400 (UI tooltip formatter); excluded because it only reads the value and never writes the stamina field.";
        let cleaned = validate_counterevidence(good).expect("concrete counterevidence should pass");
        assert_eq!(cleaned, good);

        let too_long = "word ".repeat(200);
        assert!(validate_counterevidence(&too_long).is_err());
    }

    #[test]
    fn goal_dag_blocks_until_prerequisite_reaches_lead_and_rejects_cycles() {
        let build = test_build();
        let mut cat = GoalCatalog::new_empty(&build, Some("rev-1".to_owned())).unwrap();
        cat.add_custom_goal(
            Some("engine.world"),
            "Locate world singleton",
            "Find global world pointer",
            Some("cap.engine"),
            Some(TargetKind::Data),
        )
        .unwrap();
        cat.add_custom_goal_with_dependencies(
            Some("player.entity"),
            "Locate local player entity",
            "Walk from engine.world to active player",
            Some("cap.player"),
            Some(TargetKind::Function),
            vec!["engine.world".to_owned()],
        )
        .unwrap();
        cat.add_custom_goal_with_dependencies(
            Some("player.health"),
            "Locate player health offset",
            "Find health float offset inside player struct",
            Some("cap.player"),
            Some(TargetKind::FieldOffset),
            vec!["player.entity".to_owned()],
        )
        .unwrap();

        // Unknown dependency fails and rolls back insertion cleanly.
        assert!(cat
            .add_custom_goal_with_dependencies(
                Some("orphan.goal"),
                "Orphan goal",
                "Depends on missing goal",
                Some("cap.custom"),
                None,
                vec!["does.not.exist".to_owned()],
            )
            .is_err());
        assert!(cat.get("orphan.goal").is_none());

        // Self-dependency and 2-node / 3-node cycles are rejected with rollback.
        assert!(cat
            .set_dependencies("engine.world", vec!["engine.world".to_owned()])
            .is_err());
        assert!(cat
            .set_dependencies("engine.world", vec!["player.entity".to_owned()])
            .is_err());
        assert!(cat
            .set_dependencies("engine.world", vec!["player.health".to_owned()])
            .is_err());
        assert!(cat.get("engine.world").unwrap().depends_on.is_empty());

        // Topological order puts prerequisites before dependents.
        let topo = cat.topological_order().unwrap();
        assert_eq!(
            topo,
            vec![
                "engine.world".to_owned(),
                "player.entity".to_owned(),
                "player.health".to_owned()
            ]
        );

        // Initially both downstream goals are blocked.
        let counts = cat.counts();
        assert_eq!(counts.blocked, 2);
        let world_assess = cat.assess(cat.get("engine.world").unwrap());
        assert!(world_assess.blocked_by.is_empty());
        assert_eq!(world_assess.unblocks, vec!["player.entity".to_owned()]);
        let entity_assess = cat.assess(cat.get("player.entity").unwrap());
        assert_eq!(entity_assess.blocked_by, vec!["engine.world".to_owned()]);
        assert!(entity_assess.next_check.contains("Blocked on prerequisite"));

        // Moving `engine.world` to Lead unblocks `player.entity` (while `player.health` stays blocked).
        cat.propose_lead(
            "engine.world",
            GoalCandidate {
                kind: TargetKind::Data,
                rva: Some(0x1000),
                fn_rva: None,
                signatures: Vec::new(),
                contract: None,
                field_spec: None,
                hook_mechanism: None,
                icf_shared: false,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: Some(
                    "Checked rival global 0x1080; it is only referenced by the audio subsystem."
                        .to_owned(),
                ),
            },
            vec![sample_evidence(&build, "ev-world")],
        )
        .unwrap();

        assert_eq!(cat.counts().blocked, 1);
        assert!(cat.blocked_by(cat.get("player.entity").unwrap()).is_empty());
        assert_eq!(
            cat.blocked_by(cat.get("player.health").unwrap()),
            vec!["player.entity".to_owned()]
        );
    }

    #[test]
    fn framework_table_imports_optional_depends_on_edges() {
        let build = test_build();
        let mut cat = GoalCatalog::new_empty(&build, Some("rev-1".to_owned())).unwrap();
        let table = serde_json::json!({
            "format": 1,
            "library": "mini.ext",
            "ids": {
                "player.health": {
                    "kind": "field_offset",
                    "domain": "cap.player",
                    "description": "Health field on player",
                    "depends_on": ["engine.world"]
                },
                "engine.world": {
                    "kind": "data",
                    "domain": "cap.engine",
                    "description": "Global world root"
                }
            }
        });
        let report = cat
            .import_framework_table_bytes(table.to_string().as_bytes())
            .unwrap();
        assert_eq!(report.added, 2);
        assert_eq!(
            cat.get("player.health").unwrap().depends_on,
            vec!["engine.world".to_owned()]
        );
        assert_eq!(
            cat.blocked_by(cat.get("player.health").unwrap()),
            vec!["engine.world"]
        );
    }

    #[test]
    fn field_approval_includes_writer_and_type() {
        let build = test_build();
        let mut cat = GoalCatalog::new_empty(&build, None).unwrap();
        cat.add_custom_goal(
            Some("field"),
            "Field",
            "Synthetic field",
            None,
            Some(TargetKind::FieldOffset),
        )
        .unwrap();
        let candidate = GoalCandidate {
            kind: TargetKind::FieldOffset,
            rva: Some(16),
            fn_rva: Some(0x1000),
            signatures: vec![],
            contract: None,
            field_spec: Some(GoalFieldSpec {
                owner: "Player".into(),
                value_type: FieldValueType::U32,
            }),
            hook_mechanism: None,
            icf_shared: false,
            verified_build: Some(build.clone()),
            verification_errors: vec![],
            counterevidence: None,
        };
        let g = cat.get_mut("field").unwrap();
        g.status = GoalStatus::Approved;
        g.candidate = Some(candidate.clone());
        g.approval = Some(ApprovalRecord {
            build: build.clone(),
            reason: "Synthetic review".into(),
            prior_hold_acknowledged: false,
            carried: None,
        });
        for writer in [None, Some(0x2000), candidate.fn_rva] {
            let mut changed = cat.clone();
            let mut other = candidate.clone();
            other.fn_rva = writer;
            if writer == candidate.fn_rva {
                other.field_spec.as_mut().unwrap().value_type = FieldValueType::I32;
            }
            let g = changed
                .propose_lead("field", other, vec![sample_evidence(&build, "other")])
                .unwrap();
            assert_eq!(g.status, GoalStatus::Held);
            assert!(g.approval.is_none());
            assert_eq!(g.candidate.as_ref(), Some(&candidate));
        }
    }

    #[test]
    fn only_tool_code_replaces_a_checked_item_or_a_contradiction() {
        let build = test_build();
        let mut cat = GoalCatalog::new_empty(&build, Some("rev-1".to_owned())).unwrap();
        cat.add_custom_goal(
            Some("engine.world"),
            "Locate world singleton",
            "Find global world pointer",
            Some("cap.engine"),
            Some(TargetKind::Data),
        )
        .unwrap();
        let candidate = GoalCandidate {
            kind: TargetKind::Data,
            rva: Some(0x1000),
            fn_rva: None,
            signatures: Vec::new(),
            contract: None,
            field_spec: None,
            hook_mechanism: None,
            icf_shared: false,
            verified_build: None,
            verification_errors: Vec::new(),
            counterevidence: None,
        };
        cat.propose_lead(
            "engine.world",
            candidate.clone(),
            vec![sample_evidence(&build, "ev-agent")],
        )
        .unwrap();
        let tool = |name: &str, version: &str| Some(Attestation::tool(name, version).unwrap());
        let mut pcode = sample_evidence(&build, "pcode:0x00001000");
        pcode.attested_by = tool(tool_names::DECOMPILE, "1.0.0");
        cat.record_static_evidence("engine.world", pcode.clone())
            .unwrap();
        let mut rejected = sample_evidence(&build, "trace-rejected:engine.world:0x1000");
        rejected.kind = EvidenceKind::LiveDifferential;
        rejected.stance = EvidenceStance::Contradictory;
        rejected.attested_by = tool(tool_names::TRACE_CONFIRM, "1.0.0");
        cat.record_live_observation("engine.world", None, rejected.clone())
            .unwrap();
        // A legacy contradiction (no attested_by) counts as the tool's, as when it loads.
        let mut legacy = rejected.clone();
        legacy.id = "conflict-1".into();
        legacy.kind = EvidenceKind::StaticAnchor;
        legacy.source_ref = "fn:0x00001000".into();
        cat.get_mut("engine.world")
            .unwrap()
            .evidence
            .push(EvidenceItem {
                attested_by: None,
                ..legacy.clone()
            });
        let before = cat.get("engine.world").unwrap().evidence.clone();

        // A claim or a person's word under one of their IDs is refused on every path that
        // adds evidence, and a refused proposal adds nothing, not even its other items.
        for id in [&pcode.id, &rejected.id, &legacy.id] {
            let claim = sample_evidence(&build, id);
            let mut word = claim.clone();
            word.attested_by = Some(Attestation::person("cli").unwrap());
            let err = cat
                .propose_lead(
                    "engine.world",
                    candidate.clone(),
                    vec![sample_evidence(&build, "ev-new"), claim.clone()],
                )
                .unwrap_err();
            assert!(err.contains("only the tool that checked it"), "{err}");
            assert!(cat.record_static_evidence("engine.world", claim).is_err());
            assert!(cat.record_static_evidence("engine.world", word).is_err());
        }
        // Tool code cannot turn a contradiction into support under the same ID either.
        let mut flipped = rejected.clone();
        flipped.stance = EvidenceStance::Supporting;
        assert!(cat
            .record_live_observation("engine.world", None, flipped)
            .is_err());
        assert_eq!(cat.get("engine.world").unwrap().evidence, before);

        // Tool code refreshing its own items keeps working, a newer version included, and a
        // claim may still replace a claim.
        let mut fresh = pcode.clone();
        fresh.summary = "A fresh receipt from the same decompile".into();
        fresh.attested_by = tool(tool_names::DECOMPILE, "2.0.0");
        cat.record_static_evidence("engine.world", fresh.clone())
            .unwrap();
        let mut again = rejected.clone();
        again.summary = "Rejected again on new held-out trials".into();
        cat.record_live_observation("engine.world", None, again.clone())
            .unwrap();
        let mut claim = sample_evidence(&build, "ev-agent");
        claim.summary = "A sharper claim from the same agent".into();
        cat.record_static_evidence("engine.world", claim.clone())
            .unwrap();
        let goal = cat.get("engine.world").unwrap();
        for item in [&fresh, &again, &claim] {
            assert!(goal.evidence.contains(item), "{}", item.id);
        }
        assert_eq!(goal.evidence.len(), before.len());
    }

    #[test]
    fn new_evidence_must_say_who_checked_it_and_never_as_a_model() {
        let build = test_build();
        let mut cat = GoalCatalog::new_empty(&build, Some("rev-1".to_owned())).unwrap();
        cat.add_custom_goal(
            Some("engine.world"),
            "Locate world singleton",
            "Find global world pointer",
            Some("cap.engine"),
            Some(TargetKind::Data),
        )
        .unwrap();
        let candidate = GoalCandidate {
            kind: TargetKind::Data,
            rva: Some(0x1000),
            fn_rva: None,
            signatures: Vec::new(),
            contract: None,
            field_spec: None,
            hook_mechanism: None,
            icf_shared: false,
            verified_build: None,
            verification_errors: Vec::new(),
            counterevidence: Some(
                "Checked rival global 0x1080; it is only referenced by the audio subsystem."
                    .to_owned(),
            ),
        };

        let mut unattested = sample_evidence(&build, "ev-none");
        unattested.attested_by = None;
        let err = cat
            .propose_lead("engine.world", candidate.clone(), vec![unattested])
            .unwrap_err();
        assert!(err.contains("attested_by is required"), "{err}");

        let mut model = sample_evidence(&build, "ev-model");
        model.attested_by = Some(Attestation::model("claude-opus-5-5").unwrap());
        let err = cat
            .propose_lead("engine.world", candidate.clone(), vec![model])
            .unwrap_err();
        assert!(err.contains("model approval label"), "{err}");
        assert!(cat.get("engine.world").unwrap().evidence.is_empty());

        cat.propose_lead(
            "engine.world",
            candidate,
            vec![sample_evidence(&build, "ev-agent")],
        )
        .unwrap();
        let json = serde_json::to_string(&cat).unwrap();
        assert!(json.contains("\"attested_by\":\"agent:test-agent\""));
        let reloaded = GoalCatalog::parse(json.as_bytes()).unwrap();
        assert_eq!(
            reloaded.get("engine.world").unwrap().evidence[0]
                .attestation()
                .unwrap()
                .to_string(),
            "agent:test-agent"
        );

        // A goals file whose evidence claims a model approval, the retired `auto:` label, or a
        // malformed label fails closed instead of loading with a default.
        for bad in [
            "model:claude-opus-5-5",
            "auto:decompile",
            "Tool:goals-decompile@0.0.0",
            "tool:goals-decompile",
        ] {
            let forged = json.replace(
                "\"attested_by\":\"agent:test-agent\"",
                &format!("\"attested_by\":\"{bad}\""),
            );
            assert_ne!(forged, json);
            assert!(GoalCatalog::parse(forged.as_bytes()).is_err(), "{bad}");
        }
    }
}
