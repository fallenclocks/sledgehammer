//! Attestation: who checked an evidence item or a self-replication attempt (`attested_by`).
//!
//! A model may approve finds, so every record that can support a goal says who checked it,
//! and nothing a model writes can pass for a check that tool code ran:
//!
//! | Form | Written by | Tool-checked |
//! | --- | --- | --- |
//! | `tool:<name>@<version>` | Only the code path that ran the check, through [`Attestation::tool`] with its own name (see [`tool_names`]) and `env!("CARGO_PKG_VERSION")` | Yes, when the evidence kind or replication strategy is a road |
//! | `agent:<backend>` | A model's claim. An MCP caller is recorded as `agent:<client>` | Never |
//! | `person:<label>` | The owner or another person (the CLI's `--by`, default `person:cli`) | Never: shown as the owner's word |
//! | `model:<id>` | Reserved for a model's approval decision, written only by the Autopilot harness | Never, and refused on evidence and replications |
//!
//! Text that a caller supplies (a CLI flag, an MCP argument, a JSON file the caller wrote)
//! goes through [`parse_untrusted`]. It refuses `tool:`, `auto:` and `model:` in any letter
//! case and with any surrounding whitespace, and maps a bare label to `person:<label>`.
//!
//! # Road classes
//!
//! [`RoadClass`] sorts each piece of support for a goal:
//!
//! | Class | Examples | Tool-checked |
//! | --- | --- | --- |
//! | Semantic, self-describing | Reserved for a verified registry or pack binding to the goal | No current producer |
//! | Semantic, observed | Action trace confirmed on held-out trials | Yes |
//! | Structural | Promoted watchpoint, two signature families verified on the build, decompile consistency, struct slice, rival elimination | Yes, for the address only |
//! | Asserted | A proposer's anchor, an agent- or person-logged replication, an unattested record | No |
//!
//! A structural road proves that the address is found uniquely, not that it means what the
//! goal says. It counts toward the judge's two-road rule, but a goal whose only tool-checked
//! roads are structural still has its meaning only claimed; see [`RoadClass::is_semantic`].
//! [`EvidenceKind::AiProposal`] is a hypothesis, never a road, whoever wrote it.
//!
//! # Records written before attestation
//!
//! `goals.json` files and `replications.jsonl` lines written before this field existed load
//! unchanged, with `attested_by` absent. [`evidence_attestation`] and
//! [`replication_attestation`] then infer `tool:<name>@legacy` only for the record shapes
//! that tool code wrote, and treat everything else as unattested (asserted):
//!
//! | Legacy record | Inferred attestation |
//! | --- | --- |
//! | Evidence `pcode:0x<rva>` with `source_ref` `structure_v2:0x<rva>` (`goals decompile`) | `tool:goals-decompile@legacy` |
//! | Live watchpoint evidence `wp:...` with `source_ref` `watchpoint:fn:0x...@0x...` (CLI or MCP watch promote) | `tool:watch-promote@legacy` |
//! | Live differential evidence `trace-heldout:...` or contradictory `trace-rejected:...` (`goals trace confirm`) | `tool:goals-trace-confirm@legacy` |
//! | AI-proposal evidence `trace-train:...` (`goals trace rank --attach-lead`) | `tool:goals-trace-rank@legacy` (still never a road) |
//! | Static anchor evidence `prop:h<hop>:0x...` (`propagate`) | `tool:discover-propagate@legacy` |
//! | Contradictory static anchor `conflict-<n>` (the catalog's own conflict check) | `tool:goals-conflict-check@legacy` |
//! | Replication `recorded_by` `auto:decompile`, `auto:auto_sig`, `auto:watch_promote`, `auto:mcp_watch_promote` or `auto:trace_confirm` with that tool's own strategy | `tool:<that tool>@legacy` |
//! | Agent proposals, and replications recorded by `cli`, `mcp`, any other label, or an `auto:` label whose strategy that tool never logged | Unattested: asserted |
//!
//! The mapping reads the shapes those tool paths wrote. A legacy record that an agent shaped
//! the same way cannot be told apart, which is why the version reads `legacy`.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::approvals::{ReplicationAttempt, ReplicationStrategy};
use crate::goals::{EvidenceItem, EvidenceKind, EvidenceStance};

/// Version recorded on a `tool:` attestation inferred for a record written before attestation.
pub const LEGACY_VERSION: &str = "legacy";

/// Person label the CLI records when `--by` is not given (`person:cli`).
pub const CLI_DEFAULT_PERSON: &str = "cli";

/// Agent backend an MCP server records when it does not know its client (`agent:mcp`).
pub const MCP_DEFAULT_AGENT: &str = "mcp";

/// Tool names (`<name>` in `tool:<name>@<version>`) of the code paths that run checks.
pub mod tool_names {
    /// `goals decompile` / MCP `decompile_target`: cached Ghidra P-Code receipt.
    pub const DECOMPILE: &str = "goals-decompile";
    /// `goals auto-sig --all-leads`: synthesized signatures verified on the build.
    pub const AUTO_SIG: &str = "goals-auto-sig";
    /// `verify_goal`: every candidate signature resolved uniquely on the exact build.
    pub const VERIFY: &str = "goals-verify";
    /// `goals watch promote`: a recorded hardware watchpoint hit promoted to `FieldInsn`.
    pub const WATCH_PROMOTE: &str = "goals-watch-promote";
    /// MCP `live_promote_watchpoint`: the same promotion through the goals MCP server.
    pub const MCP_WATCH_PROMOTE: &str = "mcp-watch-promote";
    /// Legacy watchpoint evidence, which the CLI and MCP paths wrote in the same shape.
    pub const LEGACY_WATCH_PROMOTE: &str = "watch-promote";
    /// `goals trace rank --attach-lead`: the top training-trial rank (a lead, never a road).
    pub const TRACE_RANK: &str = "goals-trace-rank";
    /// `goals trace confirm`: a frozen experiment evaluated on held-out recordings.
    pub const TRACE_CONFIRM: &str = "goals-trace-confirm";
    /// Goal-bound held-out confirmation with locally reviewed freshness and labels.
    pub const TRACE_CONFIRM_BOUND: &str = "goals-trace-confirm-reviewed";
    /// MCP `run_recipe`, action hunt `confirm`: goal-bound held-out confirmation on trials the
    /// same run sent, watched on screen and labelled from its session journal, under a policy
    /// with `confirm_own_trials`. No person reviewed the labels.
    pub const TRACE_CONFIRM_OWN: &str = "goals-trace-confirm-own-session";
    /// `goals carry`: an approval followed to a new build by two independent roads.
    pub const CARRY: &str = "goals-carry";
    /// `propagate`: a type propagated from a typed seed through the call graph.
    pub const PROPAGATE: &str = "discover-propagate";
    /// The catalog's own check that a new proposal disagrees with a live or approved location.
    pub const CONFLICT_CHECK: &str = "goals-conflict-check";
    /// `run_replication` struct slice: the field's offset and width against the slice of its owner.
    pub const REPLICATE_STRUCT_SLICE: &str = "goals-replicate-struct-slice";
    /// `run_replication` orthogonal signature: two signature families of different kinds
    /// resolving uniquely to the candidate.
    pub const REPLICATE_SIGNATURES: &str = "goals-replicate-signatures";
    /// `run_replication` rival elimination: each rival checked against the goal's anchors.
    pub const REPLICATE_RIVALS: &str = "goals-replicate-rivals";
    /// MCP `run_recipe`, `confirm_in_fresh_session`: the promoted instruction wrote the
    /// value on screen again in a new game process.
    pub const MCP_LIVE_RECIPE_CONFIRM: &str = "mcp-live-recipe-confirm";
    /// MCP `run_recipe`, `mutate`: a test value written to the game was seen on screen and
    /// the original restored.
    pub const MCP_LIVE_MUTATION: &str = "mcp-live-mutation";
    /// MCP `run_recipe`, `canary`: passive execution canary verified differential or cadence
    /// firing on the candidate function against rivals and negative controls, then disarmed.
    pub const MCP_LIVE_CANARY: &str = "mcp-live-canary";
    /// MCP `run_recipe`, `verify_table`: read-only live structural verification of a registry
    /// table, vtable, or RTTI descriptor array (`RoadClass::SemanticSelfDescribing`).
    pub const MCP_LIVE_TABLE_VERIFY: &str = "mcp-live-table-verify";
    /// MCP `run_recipe`, `probe_field`: read-only live pointer-chain / scalar invariant check
    /// (`RoadClass::SemanticObserved`).
    pub const MCP_LIVE_FIELD_PROBE: &str = "mcp-live-field-probe";
    /// MCP `run_recipe`, `verify_hook`: ephemeral reversible behavioral hook probe
    /// (`capture_rcx` or `return_override`), always disarmed before returning.
    pub const MCP_LIVE_HOOK_PROBE: &str = "mcp-live-hook-probe";
}

const MAX_NAME_CHARS: usize = 48;
const MAX_VERSION_CHARS: usize = 32;
const MAX_MODEL_CHARS: usize = 96;
const MAX_LABEL_CHARS: usize = 160;

/// The four forms an attestation label takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationForm {
    /// `tool:<name>@<version>`: the code path that ran the check.
    Tool,
    /// `agent:<backend>`: a model's claim.
    Agent,
    /// `person:<label>`: the owner's or another person's word.
    Person,
    /// `model:<id>`: a model's approval decision (Autopilot harness only).
    Model,
}

impl AttestationForm {
    /// Label prefix without the colon (`tool`, `agent`, `person`, `model`).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Tool => "tool",
            Self::Agent => "agent",
            Self::Person => "person",
            Self::Model => "model",
        }
    }

    /// How a record attested this way is shown to the owner: `checked by tool code`,
    /// `an agent's claim`, `the owner's word` (a `person:` label, never a tool road) or
    /// `a model's approval`.
    #[must_use]
    pub const fn standing(self) -> &'static str {
        match self {
            Self::Tool => "checked by tool code",
            Self::Agent => "an agent's claim",
            Self::Person => "the owner's word",
            Self::Model => "a model's approval",
        }
    }
}

/// Who checked an evidence item or a replication, stored as one label string
/// (`tool:goals-decompile@0.0.0`, `agent:mcp`, `person:cli`, `model:claude-opus-5-5`).
///
/// Every value is valid by construction: the constructors and [`Attestation::parse`] check
/// each part, and deserialization goes through [`Attestation::parse`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attestation {
    form: AttestationForm,
    name: String,
    version: Option<String>,
}

impl Attestation {
    /// `tool:<name>@<version>` for the code path that ran a check. Call it only from that
    /// code path, with its own name from [`tool_names`] and `env!("CARGO_PKG_VERSION")`;
    /// never build one from caller-supplied text.
    ///
    /// # Errors
    /// Refuses a name outside 1 to 48 characters of `[a-z0-9._-]` starting with a letter or
    /// digit, or a version outside 1 to 32 characters of `[A-Za-z0-9.+-]`.
    pub fn tool(name: &str, version: &str) -> Result<Self, String> {
        check_part("tool name", name, MAX_NAME_CHARS, |c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
        })?;
        check_part("tool version", version, MAX_VERSION_CHARS, |c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-')
        })?;
        Ok(Self {
            form: AttestationForm::Tool,
            name: name.to_owned(),
            version: Some(version.to_owned()),
        })
    }

    /// `agent:<backend>`: a model's claim.
    ///
    /// # Errors
    /// Refuses a backend outside 1 to 48 characters of `[A-Za-z0-9._-]` starting with a
    /// letter or digit.
    pub fn agent(backend: &str) -> Result<Self, String> {
        check_part("agent backend", backend, MAX_NAME_CHARS, is_label_char)?;
        Ok(Self {
            form: AttestationForm::Agent,
            name: backend.to_owned(),
            version: None,
        })
    }

    /// `person:<label>`: the owner's or another person's word.
    ///
    /// # Errors
    /// Refuses a label outside 1 to 48 characters of `[A-Za-z0-9._-]` starting with a letter
    /// or digit (no spaces).
    pub fn person(label: &str) -> Result<Self, String> {
        check_part("person label", label, MAX_NAME_CHARS, is_label_char)?;
        Ok(Self {
            form: AttestationForm::Person,
            name: label.to_owned(),
            version: None,
        })
    }

    /// `model:<id>`: reserved for a model's approval decision, written only by the Autopilot
    /// harness. Evidence and replications refuse it.
    ///
    /// # Errors
    /// Refuses an id outside 1 to 96 characters of `[A-Za-z0-9._:@/-]` starting with a letter
    /// or digit.
    pub fn model(id: &str) -> Result<Self, String> {
        check_part("model id", id, MAX_MODEL_CHARS, |c| {
            is_label_char(c) || matches!(c, ':' | '@' | '/')
        })?;
        Ok(Self {
            form: AttestationForm::Model,
            name: id.to_owned(),
            version: None,
        })
    }

    /// Parses a stored label exactly as [`fmt::Display`] writes it (used when reading files).
    ///
    /// This is not a door for caller-supplied text: use [`parse_untrusted`] for that.
    ///
    /// # Errors
    /// Refuses surrounding whitespace, a prefix other than `tool:`, `agent:`, `person:` or
    /// `model:` (the retired `auto:` included), and any part the constructors refuse.
    pub fn parse(label: &str) -> Result<Self, String> {
        if label.is_empty() || label.chars().count() > MAX_LABEL_CHARS {
            return Err(format!(
                "attestation label must be 1 to {MAX_LABEL_CHARS} characters"
            ));
        }
        if label.trim() != label {
            return Err(format!(
                "attestation label '{label}' must not have surrounding whitespace"
            ));
        }
        let Some((prefix, rest)) = label.split_once(':') else {
            return Err(format!(
                "attestation label '{label}' needs a form: tool:<name>@<version>, agent:<backend>, person:<label> or model:<id>"
            ));
        };
        match prefix {
            "tool" => {
                let (name, version) = rest.split_once('@').ok_or_else(|| {
                    format!("attestation label '{label}' must read tool:<name>@<version>")
                })?;
                Self::tool(name, version)
            }
            "agent" => Self::agent(rest),
            "person" => Self::person(rest),
            "model" => Self::model(rest),
            "auto" => Err(format!(
                "attestation label '{label}': `auto:` is the retired recorder label; tool checks are attested tool:<name>@<version>"
            )),
            other => Err(format!(
                "attestation label '{label}' has unknown form '{other}:' (expected tool, agent, person or model)"
            )),
        }
    }

    /// Which of the four forms this is.
    #[must_use]
    pub const fn form(&self) -> AttestationForm {
        self.form
    }

    /// The tool name, agent backend, person label or model id.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The tool version (`Some` only for [`AttestationForm::Tool`]).
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// `true` for `tool:` attestations, the only form that can make a road tool-checked.
    #[must_use]
    pub const fn is_tool(&self) -> bool {
        matches!(self.form, AttestationForm::Tool)
    }

    /// `true` for a `tool:<name>@legacy` attestation inferred for a record written before
    /// attestation existed.
    #[must_use]
    pub fn is_legacy(&self) -> bool {
        self.is_tool() && self.version.as_deref() == Some(LEGACY_VERSION)
    }
}

/// Shows who checked a record for the owner: `<standing> (<label>)`, such as
/// `the owner's word (person:cli)`, or `unattested` for a legacy record without attestation.
#[must_use]
pub fn describe(attested_by: Option<&Attestation>) -> String {
    match attested_by {
        Some(attested) => format!("{} ({attested})", attested.form().standing()),
        None => "unattested".to_owned(),
    }
}

impl fmt::Display for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.version {
            Some(version) => write!(f, "{}:{}@{version}", self.form.prefix(), self.name),
            None => write!(f, "{}:{}", self.form.prefix(), self.name),
        }
    }
}

impl FromStr for Attestation {
    type Err = String;

    fn from_str(label: &str) -> Result<Self, Self::Err> {
        Self::parse(label)
    }
}

impl Serialize for Attestation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Attestation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Parses a label that a caller supplied: a CLI flag such as `--by`, an MCP argument, or a
/// field in JSON the caller wrote.
///
/// * Refuses `tool:` and `auto:` (only the code path that ran a check writes a tool label)
///   and `model:` (only the Autopilot harness records a model's approval), in any letter case
///   and with any whitespace around the label or its prefix.
/// * Accepts `person:<label>` and `agent:<backend>`.
/// * Maps a bare label (no colon) to `person:<label>`, as the CLI's `--by` does.
///
/// # Errors
/// Returns a plain-English refusal for the forms above, an unknown prefix, an empty label, or
/// a part the constructors refuse.
pub fn parse_untrusted(label: &str) -> Result<Attestation, String> {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return Err("attestation label must not be empty".into());
    }
    let Some((prefix, rest)) = trimmed.split_once(':') else {
        return Attestation::person(trimmed);
    };
    match prefix.trim().to_ascii_lowercase().as_str() {
        "tool" | "auto" => Err(format!(
            "'{trimmed}' claims a tool check: tool: (and the retired auto:) labels are written only by the code path that ran the check, never by a CLI flag or an MCP argument"
        )),
        "model" => Err(format!(
            "'{trimmed}' claims a model approval: model: labels are written only by the Autopilot harness"
        )),
        "person" => Attestation::person(rest.trim()),
        "agent" => Attestation::agent(rest.trim()),
        _ => Err(format!(
            "'{trimmed}' has an unknown attestation form '{}:' (use a bare label, person:<label> or agent:<backend>)",
            prefix.trim()
        )),
    }
}

/// Road class of one piece of support for a goal (design 5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoadClass {
    /// The game describes the target itself: a registry name, an engine pack recipe, a live
    /// engine pack or registry walk.
    SemanticSelfDescribing,
    /// A goal-bound action trace confirmed the target on held-out trials.
    SemanticObserved,
    /// Location evidence includes a promoted watchpoint, signature families verified on the
    /// build, decompile consistency, struct slice, rival elimination, a custom probe.
    Structural,
    /// Rests on a claim: a proposer's anchor, an agent- or person-logged replication, a record
    /// without attestation, or a hypothesis ([`EvidenceKind::AiProposal`]).
    Asserted,
}

impl RoadClass {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SemanticSelfDescribing => "semantic_self_describing",
            Self::SemanticObserved => "semantic_observed",
            Self::Structural => "structural",
            Self::Asserted => "asserted",
        }
    }

    /// `true` for the two semantic classes, the only roads that check what a goal means.
    #[must_use]
    pub const fn is_semantic(self) -> bool {
        matches!(self, Self::SemanticSelfDescribing | Self::SemanticObserved)
    }

    /// `true` when tool code checked this road, so the judge counts it. A structural road
    /// is tool-checked for the address only (see [`Self::is_semantic`]).
    #[must_use]
    pub const fn is_tool_checked(self) -> bool {
        !matches!(self, Self::Asserted)
    }
}

/// Classifies support of evidence kind `kind` attested by `attested_by` (`None`: unattested).
///
/// Anything not attested `tool:` is [`RoadClass::Asserted`], and so is
/// [`EvidenceKind::AiProposal`] whoever wrote it.
#[must_use]
pub fn evidence_road_class(kind: EvidenceKind, attested_by: Option<&Attestation>) -> RoadClass {
    if !attested_by.is_some_and(Attestation::is_tool) {
        return RoadClass::Asserted;
    }
    match kind {
        EvidenceKind::AiProposal => RoadClass::Asserted,
        EvidenceKind::StaticAnchor | EvidenceKind::GhidraPcode => RoadClass::Structural,
        EvidenceKind::LiveWatchpoint
            if attested_by.is_some_and(|a| {
                !a.is_legacy()
                    && matches!(
                        a.name(),
                        tool_names::WATCH_PROMOTE | tool_names::MCP_WATCH_PROMOTE
                    )
            }) =>
        {
            // A hit identifies the writer. The caller chooses its role afterwards.
            RoadClass::Structural
        }
        EvidenceKind::LiveDifferential
            if attested_by.is_some_and(|a| {
                !a.is_legacy()
                    && matches!(
                        a.name(),
                        tool_names::TRACE_CONFIRM_BOUND | tool_names::TRACE_CONFIRM_OWN
                    )
            }) =>
        {
            RoadClass::SemanticObserved
        }
        EvidenceKind::LiveCanary
            if attested_by
                .is_some_and(|a| !a.is_legacy() && a.name() == tool_names::MCP_LIVE_CANARY) =>
        {
            RoadClass::SemanticObserved
        }
        EvidenceKind::LiveRegistry
            if attested_by.is_some_and(|a| {
                !a.is_legacy() && a.name() == tool_names::MCP_LIVE_TABLE_VERIFY
            }) =>
        {
            RoadClass::SemanticSelfDescribing
        }
        EvidenceKind::LiveFieldProbe
            if attested_by.is_some_and(|a| {
                !a.is_legacy() && a.name() == tool_names::MCP_LIVE_FIELD_PROBE
            }) =>
        {
            RoadClass::SemanticObserved
        }
        _ => RoadClass::Asserted,
    }
}

/// Classifies a replication of `strategy` attested by `attested_by` (`None`: unattested).
///
/// Anything not attested `tool:` is [`RoadClass::Asserted`].
#[must_use]
pub fn replication_road_class(
    strategy: ReplicationStrategy,
    attested_by: Option<&Attestation>,
) -> RoadClass {
    if !attested_by.is_some_and(Attestation::is_tool) {
        return RoadClass::Asserted;
    }
    match strategy {
        ReplicationStrategy::GhidraPcode
        | ReplicationStrategy::StructSlice
        | ReplicationStrategy::OrthogonalSignature
        | ReplicationStrategy::RivalElimination
        | ReplicationStrategy::CustomProbe => RoadClass::Structural,
        // The live tools also log a replication. Only their matching observation
        // carries the subject and staleness checks. A log alone cannot replace it.
        ReplicationStrategy::LiveWatchpoint
        | ReplicationStrategy::LiveActionTrace
        | ReplicationStrategy::LiveMutation
        | ReplicationStrategy::LiveCanary
        | ReplicationStrategy::LiveTableVerify
        | ReplicationStrategy::LiveFieldProbe
        | ReplicationStrategy::LiveRegistryPack => RoadClass::Asserted,
    }
}

/// Road class of one evidence item, by its kind and its [`evidence_attestation`].
#[must_use]
pub fn classify_evidence(item: &EvidenceItem) -> RoadClass {
    evidence_road_class(item.kind, evidence_attestation(item).as_ref())
}

/// Road class of one replication attempt, by its strategy and its [`replication_attestation`].
#[must_use]
pub fn classify_replication(attempt: &ReplicationAttempt) -> RoadClass {
    replication_road_class(attempt.strategy, replication_attestation(attempt).as_ref())
}

/// Who checked `item`: its `attested_by`, or for a record written before attestation the
/// `tool:<name>@legacy` mapping of [`legacy_evidence_attestation`] (`None`: unattested).
#[must_use]
pub fn evidence_attestation(item: &EvidenceItem) -> Option<Attestation> {
    match &item.attested_by {
        Some(attested) => Some(attested.clone()),
        None => legacy_evidence_attestation(item),
    }
}

/// Who checked `attempt`: its `attested_by`, or for a record written before attestation the
/// `tool:<name>@legacy` mapping of [`legacy_replication_attestation`] (`None`: unattested).
#[must_use]
pub fn replication_attestation(attempt: &ReplicationAttempt) -> Option<Attestation> {
    match &attempt.attested_by {
        Some(attested) => Some(attested.clone()),
        None => legacy_replication_attestation(attempt),
    }
}

/// Infers `tool:<name>@legacy` for evidence in a shape that tool code wrote before
/// attestation existed (see the module table), ignoring any `attested_by` it carries.
#[must_use]
pub fn legacy_evidence_attestation(item: &EvidenceItem) -> Option<Attestation> {
    let name = legacy_evidence_tool(item)?;
    Attestation::tool(name, LEGACY_VERSION).ok()
}

/// Infers `tool:<name>@legacy` for a replication whose `recorded_by` names a tool path that
/// logged that strategy before attestation existed, ignoring any `attested_by` it carries.
#[must_use]
pub fn legacy_replication_attestation(attempt: &ReplicationAttempt) -> Option<Attestation> {
    let name = match (attempt.recorded_by.as_str(), attempt.strategy) {
        ("auto:decompile", ReplicationStrategy::GhidraPcode) => tool_names::DECOMPILE,
        ("auto:auto_sig", ReplicationStrategy::OrthogonalSignature) => tool_names::AUTO_SIG,
        ("auto:watch_promote", ReplicationStrategy::LiveWatchpoint) => tool_names::WATCH_PROMOTE,
        ("auto:mcp_watch_promote", ReplicationStrategy::LiveWatchpoint) => {
            tool_names::MCP_WATCH_PROMOTE
        }
        ("auto:trace_confirm", ReplicationStrategy::LiveActionTrace) => tool_names::TRACE_CONFIRM,
        _ => return None,
    };
    Attestation::tool(name, LEGACY_VERSION).ok()
}

fn legacy_evidence_tool(item: &EvidenceItem) -> Option<&'static str> {
    let id = item.id.as_str();
    let source = item.source_ref.as_str();
    match (item.kind, item.stance) {
        (EvidenceKind::GhidraPcode, EvidenceStance::Supporting) => {
            let at = id.strip_prefix("pcode:0x")?;
            (is_hex8(at) && source.strip_prefix("structure_v2:0x") == Some(at))
                .then_some(tool_names::DECOMPILE)
        }
        (EvidenceKind::LiveWatchpoint, EvidenceStance::Supporting) => {
            let insn = id.strip_prefix("wp:")?.rsplit_once(':')?.1;
            let watched = source.strip_prefix("watchpoint:fn:0x")?.split_once('@')?.1;
            (insn.starts_with("0x") && insn == watched).then_some(tool_names::LEGACY_WATCH_PROMOTE)
        }
        (EvidenceKind::LiveDifferential, EvidenceStance::Supporting) => {
            (id.starts_with("trace-heldout:") && source.starts_with("fn:0x"))
                .then_some(tool_names::TRACE_CONFIRM)
        }
        (EvidenceKind::LiveDifferential, EvidenceStance::Contradictory) => {
            (id.starts_with("trace-rejected:") && source.starts_with("fn:0x"))
                .then_some(tool_names::TRACE_CONFIRM)
        }
        (EvidenceKind::AiProposal, EvidenceStance::Supporting) => (id.starts_with("trace-train:")
            && source.starts_with("fn:0x"))
        .then_some(tool_names::TRACE_RANK),
        (EvidenceKind::StaticAnchor, EvidenceStance::Supporting) => (id.starts_with("prop:h")
            && source.starts_with("fn:0x"))
        .then_some(tool_names::PROPAGATE),
        (EvidenceKind::StaticAnchor, EvidenceStance::Contradictory) => {
            let n = id.strip_prefix("conflict-")?;
            (!n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && source.starts_with("fn:0x"))
                .then_some(tool_names::CONFLICT_CHECK)
        }
        _ => None,
    }
}

fn is_hex8(raw: &str) -> bool {
    raw.len() == 8 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_label_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

fn check_part(
    what: &str,
    raw: &str,
    max: usize,
    allowed: impl Fn(char) -> bool,
) -> Result<(), String> {
    let count = raw.chars().count();
    if count == 0 || count > max {
        return Err(format!(
            "{what} must be 1 to {max} characters (got {count})"
        ));
    }
    if !raw
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(format!(
            "{what} '{}' must start with a letter or digit",
            raw.escape_debug()
        ));
    }
    if let Some(bad) = raw.chars().find(|c| !allowed(*c)) {
        return Err(format!(
            "{what} '{}' contains '{}', which is not allowed (no spaces, colons or control characters)",
            raw.escape_debug(),
            bad.escape_debug()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::{ReplicationOutcome, REPLICATION_SCHEMA};

    const BUILD: &str = "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f";

    fn evidence(
        id: &str,
        kind: EvidenceKind,
        stance: EvidenceStance,
        source_ref: &str,
        attested_by: Option<Attestation>,
    ) -> EvidenceItem {
        EvidenceItem {
            id: id.into(),
            kind,
            stance,
            summary: "fixture evidence".into(),
            source_ref: source_ref.into(),
            build: BUILD.into(),
            project_revision: None,
            target_value: Some(0x1000),
            stale: false,
            attested_by,
        }
    }

    fn attempt(
        strategy: ReplicationStrategy,
        recorded_by: &str,
        attested_by: Option<Attestation>,
    ) -> ReplicationAttempt {
        ReplicationAttempt {
            schema: REPLICATION_SCHEMA.into(),
            id: "rep-1-1".into(),
            created_ms: 1,
            goal_id: "fixture.goal".into(),
            build: BUILD.into(),
            project_revision: None,
            candidate_rva: Some(0x1000),
            candidate_fn_rva: None,
            checked_rva: None,
            strategy,
            hypothesis: "fixture hypothesis text".into(),
            command: "fixture command".into(),
            outcome: ReplicationOutcome::Confirmed,
            summary: "fixture summary".into(),
            evidence_refs: Vec::new(),
            suggested_human_test: None,
            recorded_by: recorded_by.into(),
            attested_by,
        }
    }

    fn tool() -> Attestation {
        Attestation::tool("fixture-check", "1.2.3").unwrap()
    }

    const ALL_KINDS: [EvidenceKind; 10] = [
        EvidenceKind::StaticAnchor,
        EvidenceKind::GhidraPcode,
        EvidenceKind::EnginePackDisk,
        EvidenceKind::AiProposal,
        EvidenceKind::LiveWatchpoint,
        EvidenceKind::LivePackAgreement,
        EvidenceKind::LiveRegistry,
        EvidenceKind::LiveDifferential,
        EvidenceKind::LiveCanary,
        EvidenceKind::LiveFieldProbe,
    ];

    const ALL_STRATEGIES: [ReplicationStrategy; 12] = [
        ReplicationStrategy::GhidraPcode,
        ReplicationStrategy::StructSlice,
        ReplicationStrategy::OrthogonalSignature,
        ReplicationStrategy::RivalElimination,
        ReplicationStrategy::LiveWatchpoint,
        ReplicationStrategy::LiveActionTrace,
        ReplicationStrategy::LiveRegistryPack,
        ReplicationStrategy::LiveMutation,
        ReplicationStrategy::LiveCanary,
        ReplicationStrategy::LiveTableVerify,
        ReplicationStrategy::LiveFieldProbe,
        ReplicationStrategy::CustomProbe,
    ];

    #[test]
    fn constructors_write_and_parse_back_every_form() {
        let labels = [
            (
                Attestation::tool("goals-decompile", "0.9.0").unwrap(),
                "tool:goals-decompile@0.9.0",
            ),
            (
                Attestation::agent("claude-code").unwrap(),
                "agent:claude-code",
            ),
            (Attestation::person("cli").unwrap(), "person:cli"),
            (
                Attestation::model("claude-opus-5-5").unwrap(),
                "model:claude-opus-5-5",
            ),
        ];
        for (attestation, label) in labels {
            assert_eq!(attestation.to_string(), label);
            assert_eq!(Attestation::parse(label).unwrap(), attestation);
            assert_eq!(label.parse::<Attestation>().unwrap(), attestation);
            let json = serde_json::to_value(&attestation).unwrap();
            assert_eq!(json, serde_json::json!(label));
            assert_eq!(
                serde_json::from_value::<Attestation>(json).unwrap(),
                attestation
            );
        }
        let tool = Attestation::tool("goals-verify", env!("CARGO_PKG_VERSION")).unwrap();
        assert!(tool.is_tool());
        assert_eq!(tool.form(), AttestationForm::Tool);
        assert_eq!(tool.name(), "goals-verify");
        assert_eq!(tool.version(), Some(env!("CARGO_PKG_VERSION")));
        assert!(!tool.is_legacy());
        assert!(Attestation::tool("goals-verify", LEGACY_VERSION)
            .unwrap()
            .is_legacy());
        assert!(!Attestation::agent("mcp").unwrap().is_tool());
    }

    #[test]
    fn constructors_refuse_bad_parts() {
        assert!(Attestation::tool("", "1.0").is_err());
        assert!(
            Attestation::tool("Goals-Verify", "1.0").is_err(),
            "tool names are lowercase"
        );
        assert!(Attestation::tool("goals verify", "1.0").is_err());
        assert!(Attestation::tool("goals:verify", "1.0").is_err());
        assert!(Attestation::tool("goals-verify", "").is_err());
        assert!(Attestation::tool("goals-verify", "1.0@2").is_err());
        assert!(Attestation::tool(&"x".repeat(49), "1.0").is_err());
        assert!(Attestation::agent("claude code").is_err());
        assert!(Attestation::agent("-mcp").is_err());
        assert!(Attestation::agent("mcp\n").is_err());
        assert!(Attestation::agent("tool:x@1").is_err());
        assert!(Attestation::person("the owner").is_err());
        assert!(Attestation::person("ówner").is_err());
        assert!(Attestation::person("owner\u{202e}").is_err());
        assert!(Attestation::person("").is_err());
        assert!(Attestation::model("claude opus").is_err());
        assert!(Attestation::model(&"m".repeat(97)).is_err());
        assert!(Attestation::model("us.anthropic.claude-opus-5-5:0").is_ok());
    }

    #[test]
    fn strict_parse_refuses_auto_unknown_forms_and_whitespace() {
        for bad in [
            "auto:decompile",
            "cli",
            "mcp",
            " tool:goals-verify@1.0",
            "tool:goals-verify@1.0 ",
            "Tool:goals-verify@1.0",
            "tool:goals-verify",
            "robot:x",
            "person:",
            "",
        ] {
            assert!(Attestation::parse(bad).is_err(), "{bad:?} must be refused");
            assert!(
                serde_json::from_value::<Attestation>(serde_json::json!(bad)).is_err(),
                "{bad:?} must not deserialize"
            );
        }
    }

    #[test]
    fn parse_untrusted_refuses_tool_auto_and_model_in_any_case_or_spacing() {
        for bad in [
            "tool:goals-verify@0.0.0",
            "TOOL:goals-verify@0.0.0",
            "  Tool:goals-decompile@legacy  ",
            "tool :x@1",
            "\ttool\t:x@1\n",
            "auto:decompile",
            "AUTO:auto_sig",
            " auto : watch_promote",
            "model:claude-opus-5-5",
            "MODEL:x",
            " MoDeL :claude",
        ] {
            let err = parse_untrusted(bad).unwrap_err();
            assert!(
                err.contains("tool check") || err.contains("model approval"),
                "{bad:?}: {err}"
            );
        }
    }

    #[test]
    fn parse_untrusted_maps_bare_labels_to_person_and_keeps_agent_and_person() {
        assert_eq!(
            parse_untrusted("owner").unwrap().to_string(),
            "person:owner"
        );
        assert_eq!(parse_untrusted("  cli ").unwrap().to_string(), "person:cli");
        assert_eq!(
            parse_untrusted("person:owner").unwrap().to_string(),
            "person:owner"
        );
        assert_eq!(
            parse_untrusted("Person: owner").unwrap().to_string(),
            "person:owner"
        );
        assert_eq!(
            parse_untrusted("agent:codex").unwrap().to_string(),
            "agent:codex"
        );
        assert_eq!(
            parse_untrusted("AGENT:claude-code").unwrap().to_string(),
            "agent:claude-code"
        );
        for bad in [
            "",
            "   ",
            "robot:x",
            "\u{200b}tool:x@1",
            "the owner",
            "person:tool:x@1",
        ] {
            assert!(parse_untrusted(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn agent_and_person_never_make_a_road_tool_checked() {
        let claims = [
            None,
            Some(Attestation::agent("mcp").unwrap()),
            Some(Attestation::person("owner").unwrap()),
            Some(Attestation::model("claude-opus-5-5").unwrap()),
        ];
        for claim in &claims {
            for kind in ALL_KINDS {
                let class = evidence_road_class(kind, claim.as_ref());
                assert_eq!(class, RoadClass::Asserted, "{kind:?} by {claim:?}");
                assert!(!class.is_tool_checked());
            }
            for strategy in ALL_STRATEGIES {
                let class = replication_road_class(strategy, claim.as_ref());
                assert_eq!(class, RoadClass::Asserted, "{strategy:?} by {claim:?}");
            }
        }
    }

    #[test]
    fn tool_attested_support_gets_the_design_road_classes() {
        // The previous goal-bound producer predated local label review.
        let old = Attestation::tool("goals-trace-confirm-bound", "1.0.0").unwrap();
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveDifferential, Some(&old)),
            RoadClass::Asserted
        );
        let tool = tool();
        let by = Some(&tool);
        assert_eq!(
            evidence_road_class(EvidenceKind::StaticAnchor, by),
            RoadClass::Structural
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::GhidraPcode, by),
            RoadClass::Structural
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::EnginePackDisk, by),
            RoadClass::Asserted
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveRegistry, by),
            RoadClass::Asserted
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::LivePackAgreement, by),
            RoadClass::Asserted
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveWatchpoint, by),
            RoadClass::Asserted
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveDifferential, by),
            RoadClass::Asserted
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveCanary, by),
            RoadClass::Asserted
        );
        let canary_tool = Attestation::tool(tool_names::MCP_LIVE_CANARY, "0.1.0").unwrap();
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveCanary, Some(&canary_tool)),
            RoadClass::SemanticObserved
        );
        let legacy_canary = Attestation::tool(tool_names::MCP_LIVE_CANARY, LEGACY_VERSION).unwrap();
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveCanary, Some(&legacy_canary)),
            RoadClass::Asserted
        );
        let table_tool = Attestation::tool(tool_names::MCP_LIVE_TABLE_VERIFY, "0.1.0").unwrap();
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveRegistry, Some(&table_tool)),
            RoadClass::SemanticSelfDescribing
        );
        let legacy_table =
            Attestation::tool(tool_names::MCP_LIVE_TABLE_VERIFY, LEGACY_VERSION).unwrap();
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveRegistry, Some(&legacy_table)),
            RoadClass::Asserted
        );
        let field_tool = Attestation::tool(tool_names::MCP_LIVE_FIELD_PROBE, "0.1.0").unwrap();
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveFieldProbe, Some(&field_tool)),
            RoadClass::SemanticObserved
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::LiveFieldProbe, by),
            RoadClass::Asserted
        );
        assert_eq!(
            evidence_road_class(EvidenceKind::AiProposal, by),
            RoadClass::Asserted
        );
        for strategy in [
            ReplicationStrategy::GhidraPcode,
            ReplicationStrategy::StructSlice,
            ReplicationStrategy::OrthogonalSignature,
            ReplicationStrategy::RivalElimination,
            ReplicationStrategy::CustomProbe,
        ] {
            assert_eq!(replication_road_class(strategy, by), RoadClass::Structural);
        }
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveWatchpoint, by),
            RoadClass::Asserted
        );
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveActionTrace, by),
            RoadClass::Asserted
        );
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveMutation, by),
            RoadClass::Asserted
        );
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveMutation, None),
            RoadClass::Asserted
        );
        assert_eq!(
            ReplicationStrategy::parse("live_mutation").unwrap(),
            ReplicationStrategy::LiveMutation
        );
        assert_eq!(ReplicationStrategy::LiveMutation.as_str(), "live_mutation");
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveCanary, by),
            RoadClass::Asserted
        );
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveCanary, Some(&canary_tool)),
            RoadClass::Asserted
        );
        assert_eq!(
            ReplicationStrategy::parse("live_canary").unwrap(),
            ReplicationStrategy::LiveCanary
        );
        assert_eq!(ReplicationStrategy::LiveCanary.as_str(), "live_canary");
        assert_eq!(
            replication_road_class(ReplicationStrategy::LiveRegistryPack, by),
            RoadClass::Asserted
        );
        assert!(RoadClass::Structural.is_tool_checked());
        assert!(!RoadClass::Structural.is_semantic());
        assert!(RoadClass::SemanticObserved.is_semantic());
        assert!(RoadClass::SemanticSelfDescribing.is_semantic());
        assert_eq!(
            serde_json::to_value(RoadClass::SemanticSelfDescribing).unwrap(),
            serde_json::json!("semantic_self_describing")
        );
    }

    #[test]
    fn legacy_evidence_maps_only_tool_shapes_to_tool_legacy() {
        use EvidenceKind as K;
        use EvidenceStance as S;
        let cases = [
            (
                evidence(
                    "pcode:0x00001000",
                    K::GhidraPcode,
                    S::Supporting,
                    "structure_v2:0x00001000",
                    None,
                ),
                Some("tool:goals-decompile@legacy"),
            ),
            (
                evidence(
                    "wp:player.money:0x1044",
                    K::LiveWatchpoint,
                    S::Supporting,
                    "watchpoint:fn:0x00001000@0x1044",
                    None,
                ),
                Some("tool:watch-promote@legacy"),
            ),
            (
                evidence(
                    "trace-heldout:ui.map:0x1000",
                    K::LiveDifferential,
                    S::Supporting,
                    "fn:0x00001000",
                    None,
                ),
                Some("tool:goals-trace-confirm@legacy"),
            ),
            (
                evidence(
                    "trace-rejected:ui.map:0x1000",
                    K::LiveDifferential,
                    S::Contradictory,
                    "fn:0x00001000",
                    None,
                ),
                Some("tool:goals-trace-confirm@legacy"),
            ),
            (
                evidence(
                    "trace-train:ui.map:0x1000",
                    K::AiProposal,
                    S::Supporting,
                    "fn:0x00001000",
                    None,
                ),
                Some("tool:goals-trace-rank@legacy"),
            ),
            (
                evidence(
                    "prop:h1:0x00001000:p0",
                    K::StaticAnchor,
                    S::Supporting,
                    "fn:0x00001000",
                    None,
                ),
                Some("tool:discover-propagate@legacy"),
            ),
            (
                evidence(
                    "conflict-2",
                    K::StaticAnchor,
                    S::Contradictory,
                    "fn:0x00001100",
                    None,
                ),
                Some("tool:goals-conflict-check@legacy"),
            ),
            // Agent proposals and look-alikes that do not match the whole tool shape.
            (
                evidence(
                    "prop-1",
                    K::StaticAnchor,
                    S::Supporting,
                    "fn:0x00001000",
                    None,
                ),
                None,
            ),
            (
                evidence(
                    "ev-1",
                    K::GhidraPcode,
                    S::Supporting,
                    "structure_v2:0x00001000",
                    None,
                ),
                None,
            ),
            (
                evidence(
                    "pcode:0x00001000",
                    K::GhidraPcode,
                    S::Supporting,
                    "notes:by-hand",
                    None,
                ),
                None,
            ),
            (
                evidence(
                    "pcode:0x00001000",
                    K::GhidraPcode,
                    S::Supporting,
                    "structure_v2:0x00002000",
                    None,
                ),
                None,
            ),
            (
                evidence(
                    "wp:player.money:0x1044",
                    K::LiveWatchpoint,
                    S::Supporting,
                    "watchpoint:fn:0x00001000@0x9999",
                    None,
                ),
                None,
            ),
            (
                evidence(
                    "conflict-1",
                    K::StaticAnchor,
                    S::Supporting,
                    "fn:0x00001000",
                    None,
                ),
                None,
            ),
            (
                evidence(
                    "prop:h1:0x00001000:p0",
                    K::EnginePackDisk,
                    S::Supporting,
                    "fn:0x00001000",
                    None,
                ),
                None,
            ),
            (
                evidence("custom", K::LiveRegistry, S::Supporting, "registry:0", None),
                None,
            ),
        ];
        for (item, expected) in cases {
            let got = evidence_attestation(&item).map(|a| a.to_string());
            assert_eq!(got.as_deref(), expected, "{}", item.id);
            if let Some(attested) = evidence_attestation(&item) {
                assert!(attested.is_legacy());
            }
        }
        // An explicit attestation always wins over the legacy shape.
        let agent = Attestation::agent("mcp").unwrap();
        let item = evidence(
            "pcode:0x00001000",
            K::GhidraPcode,
            S::Supporting,
            "structure_v2:0x00001000",
            Some(agent.clone()),
        );
        assert_eq!(evidence_attestation(&item), Some(agent));
        assert_eq!(classify_evidence(&item), RoadClass::Asserted);
        let legacy = evidence(
            "pcode:0x00001000",
            K::GhidraPcode,
            S::Supporting,
            "structure_v2:0x00001000",
            None,
        );
        assert_eq!(classify_evidence(&legacy), RoadClass::Structural);
    }

    #[test]
    fn legacy_replications_map_auto_labels_only_with_their_own_strategy() {
        use ReplicationStrategy as T;
        let cases = [
            (
                "auto:decompile",
                T::GhidraPcode,
                Some("tool:goals-decompile@legacy"),
            ),
            (
                "auto:auto_sig",
                T::OrthogonalSignature,
                Some("tool:goals-auto-sig@legacy"),
            ),
            (
                "auto:watch_promote",
                T::LiveWatchpoint,
                Some("tool:goals-watch-promote@legacy"),
            ),
            (
                "auto:mcp_watch_promote",
                T::LiveWatchpoint,
                Some("tool:mcp-watch-promote@legacy"),
            ),
            (
                "auto:trace_confirm",
                T::LiveActionTrace,
                Some("tool:goals-trace-confirm@legacy"),
            ),
            ("auto:decompile", T::RivalElimination, None),
            ("auto:auto_sig", T::StructSlice, None),
            ("auto:anything", T::GhidraPcode, None),
            ("cli", T::RivalElimination, None),
            ("mcp", T::StructSlice, None),
            ("owner", T::LiveWatchpoint, None),
        ];
        for (recorded_by, strategy, expected) in cases {
            let rep = attempt(strategy, recorded_by, None);
            let got = replication_attestation(&rep).map(|a| a.to_string());
            assert_eq!(got.as_deref(), expected, "{recorded_by} {strategy:?}");
            assert_eq!(
                classify_replication(&rep).is_tool_checked(),
                expected.is_some() && matches!(strategy, T::GhidraPcode | T::OrthogonalSignature),
                "{recorded_by} {strategy:?}"
            );
        }
        let agent = Attestation::agent("mcp").unwrap();
        let rep = attempt(T::GhidraPcode, "auto:decompile", Some(agent.clone()));
        assert_eq!(replication_attestation(&rep), Some(agent));
        assert_eq!(classify_replication(&rep), RoadClass::Asserted);
    }

    #[test]
    fn every_tool_name_is_a_valid_tool_label() {
        for name in [
            tool_names::DECOMPILE,
            tool_names::AUTO_SIG,
            tool_names::VERIFY,
            tool_names::WATCH_PROMOTE,
            tool_names::MCP_WATCH_PROMOTE,
            tool_names::LEGACY_WATCH_PROMOTE,
            tool_names::TRACE_RANK,
            tool_names::TRACE_CONFIRM,
            tool_names::TRACE_CONFIRM_BOUND,
            tool_names::TRACE_CONFIRM_OWN,
            tool_names::PROPAGATE,
            tool_names::CONFLICT_CHECK,
            tool_names::REPLICATE_STRUCT_SLICE,
            tool_names::REPLICATE_SIGNATURES,
            tool_names::REPLICATE_RIVALS,
            tool_names::MCP_LIVE_RECIPE_CONFIRM,
            tool_names::MCP_LIVE_MUTATION,
            tool_names::MCP_LIVE_CANARY,
            tool_names::MCP_LIVE_TABLE_VERIFY,
            tool_names::MCP_LIVE_FIELD_PROBE,
            tool_names::MCP_LIVE_HOOK_PROBE,
        ] {
            let current = Attestation::tool(name, env!("CARGO_PKG_VERSION")).unwrap();
            assert_eq!(Attestation::parse(&current.to_string()).unwrap(), current);
            Attestation::tool(name, LEGACY_VERSION).unwrap();
        }
        Attestation::person(CLI_DEFAULT_PERSON).unwrap();
        Attestation::agent(MCP_DEFAULT_AGENT).unwrap();
    }

    #[test]
    fn person_labels_read_as_the_owners_word_and_never_as_a_tool_check() {
        let person = Attestation::person("cli").unwrap();
        assert_eq!(describe(Some(&person)), "the owner's word (person:cli)");
        assert_eq!(
            describe(Some(&Attestation::agent("mcp").unwrap())),
            "an agent's claim (agent:mcp)"
        );
        assert_eq!(
            describe(Some(&tool())),
            "checked by tool code (tool:fixture-check@1.2.3)"
        );
        assert_eq!(
            describe(Some(&Attestation::model("claude-opus-5-5").unwrap())),
            "a model's approval (model:claude-opus-5-5)"
        );
        assert_eq!(describe(None), "unattested");
        assert!(
            !evidence_road_class(EvidenceKind::LiveWatchpoint, Some(&person)).is_tool_checked()
        );
    }
}
