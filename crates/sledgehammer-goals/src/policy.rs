//! The Autopilot policy (`sledgehammer.autopilot-policy/1`): which tiers of IDs a model
//! may approve by itself in a framework's game, and what each of its approvals must show.
//!
//! The framework commits the policy as `[profiles.autopilot]` beside `[profiles.sync]` in
//! its `sledgehammer.toml`, because the framework pays for a wrong ID
//! ([`crate::sync::load_framework_autopilot_policy`]). A profile without the section gets
//! [`AutopilotPolicy::default`], the design's values. A local mission may add a `[policy]`
//! table with the same keys ([`PolicyOverrides`]); [`AutopilotPolicy::tighten`] accepts it
//! only when every key is at least as strict as the framework's, so a mission can make the
//! policy stricter and never looser.
//!
//! | Key | Default | Stricter means |
//! | --- | --- | --- |
//! | `schema` | `"sledgehammer.autopilot-policy/1"` (required in the framework's section) | — |
//! | `model_may_approve` | `["breadth", "patch_carry", "contract"]` | fewer tiers (a subset) |
//! | `contract_after_clean_runs` | `3` | more clean runs |
//! | `carry_on_patch` | `"two_roads"` | `"off"` |
//! | `flag_without_semantic_road` | `true` | `true`; a mission cannot turn it off |
//! | `max_road_error_ppm` | `1000` | lower |
//! | `breadth_wrong_rate_ceiling` | `0.01` | lower |
//! | `consent_ceiling` | `"standing"` | lower (`never` < `ask` < `standing`) |
//! | `confirm_own_trials` | `false` | `false`; a mission cannot turn it on |
//!
//! [`check_model_approval`] applies a policy to one approval the model asks for: whether
//! the policy lets the model approve that tier, whether the approval waits for the owner's
//! batch, and the flags the owner reads first. The numbers are placeholders until work
//! order AP-10 measures each road kind's error rate ([`RoadErrorRates`]).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::approvals::{GoalJudgement, JudgementTier};
use crate::goals::{Goal, GoalSource};

/// Schema identifier of a policy: the framework's `[profiles.autopilot]` section, a
/// mission's `[policy]` table and the effective policy a run keeps.
pub const AUTOPILOT_POLICY_SCHEMA: &str = "sledgehammer.autopilot-policy/1";

/// Largest `contract_after_clean_runs` a policy may set.
pub const MAX_CLEAN_RUNS: u32 = 1_000;

/// Largest `max_road_error_ppm` (one million parts per million: every road wrong).
pub const MAX_ROAD_ERROR_PPM: u32 = 1_000_000;

/// The keys of a policy, in the order the design lists them.
pub const POLICY_KEYS: [&str; 9] = [
    "schema",
    "model_may_approve",
    "contract_after_clean_runs",
    "carry_on_patch",
    "flag_without_semantic_road",
    "max_road_error_ppm",
    "breadth_wrong_rate_ceiling",
    "consent_ceiling",
    "confirm_own_trials",
];

/// The tier of an ID the model approves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalTier {
    /// An ID a framework's players depend on. Its approvals wait for the owner's batch,
    /// once per run, until the game has `contract_after_clean_runs` clean runs.
    Contract,
    /// A breadth ID, named in bulk from exports, vtables and registries (work order AP-21).
    Breadth,
    /// An ID carried to a new build by two tool-checked roads on patch day (work orders
    /// AP-19 and AP-20).
    PatchCarry,
}

impl ApprovalTier {
    /// Every tier.
    pub const ALL: [Self; 3] = [Self::Breadth, Self::PatchCarry, Self::Contract];

    /// The word used in policies and records (`contract`, `breadth`, `patch_carry`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contract => "contract",
            Self::Breadth => "breadth",
            Self::PatchCarry => "patch_carry",
        }
    }

    /// Parses a tier word.
    ///
    /// # Errors
    /// Refuses anything but `contract`, `breadth` and `patch_carry`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "contract" => Ok(Self::Contract),
            "breadth" => Ok(Self::Breadth),
            "patch_carry" => Ok(Self::PatchCarry),
            other => Err(format!(
                "unknown tier {other:?} (expected contract, breadth or patch_carry)"
            )),
        }
    }
}

impl fmt::Display for ApprovalTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether IDs carried across a patch by two roads ship on the model's approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarryOnPatch {
    /// No patch carry ships on the model's approval (the stricter setting).
    Off,
    /// An ID carried by two tool-checked roads ships on the model's approval.
    TwoRoads,
}

impl CarryOnPatch {
    /// The word used in policies (`off`, `two_roads`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::TwoRoads => "two_roads",
        }
    }
}

/// The most live play a mission may ask for, in increasing order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentCeiling {
    /// Never launch or play the game.
    Never,
    /// Ask the owner before each launch.
    Ask,
    /// Launch inside quiet hours without asking, once a supervised run has passed.
    Standing,
}

impl ConsentCeiling {
    /// The word used in policies and missions (`never`, `ask`, `standing`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Ask => "ask",
            Self::Standing => "standing",
        }
    }
}

/// A complete policy, every key set. [`Default`] holds the design's values (Appendix A).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutopilotPolicy {
    /// Always [`AUTOPILOT_POLICY_SCHEMA`].
    pub schema: String,
    /// The tiers the model may approve by itself. An empty list leaves every approval to
    /// the owner.
    pub model_may_approve: Vec<ApprovalTier>,
    /// Contract-tier approvals wait for the owner's batch until the game has this many
    /// consecutive clean runs.
    pub contract_after_clean_runs: u32,
    /// Whether two-road patch carries ship on the model's approval.
    pub carry_on_patch: CarryOnPatch,
    /// The report lists approvals without a tool-checked semantic road first. The
    /// approval record carries the flag either way.
    pub flag_without_semantic_road: bool,
    /// A road kind whose measured error rate is above this, in parts per million, is
    /// flagged on every approval that uses it.
    pub max_road_error_ppm: u32,
    /// When a scored run puts the breadth tier's wrong rate above this (a fraction,
    /// 0 to 1), breadth approvals wait for the owner.
    pub breadth_wrong_rate_ceiling: f64,
    /// The most live consent a mission may set.
    pub consent_ceiling: ConsentCeiling,
    /// An action hunt applies its held-out result when the run's own session journal vouches
    /// for every trial, instead of waiting for the owner to review the labels. Off unless the
    /// framework turns it on. A policy file from before the key reads as off.
    #[serde(default)]
    pub confirm_own_trials: bool,
}

impl Default for AutopilotPolicy {
    fn default() -> Self {
        Self {
            schema: AUTOPILOT_POLICY_SCHEMA.to_owned(),
            model_may_approve: vec![
                ApprovalTier::Breadth,
                ApprovalTier::PatchCarry,
                ApprovalTier::Contract,
            ],
            contract_after_clean_runs: 3,
            carry_on_patch: CarryOnPatch::TwoRoads,
            flag_without_semantic_road: true,
            max_road_error_ppm: 1_000,
            breadth_wrong_rate_ceiling: 0.01,
            consent_ceiling: ConsentCeiling::Standing,
            confirm_own_trials: false,
        }
    }
}

/// A policy with any key left out: the framework's `[profiles.autopilot]` section as
/// written (missing keys take the defaults) and a mission's `[policy]` table (missing keys
/// keep the framework's values). Unknown keys are errors.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyOverrides {
    /// [`AUTOPILOT_POLICY_SCHEMA`] when given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    /// See [`AutopilotPolicy::model_may_approve`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_may_approve: Option<Vec<ApprovalTier>>,
    /// See [`AutopilotPolicy::contract_after_clean_runs`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract_after_clean_runs: Option<u32>,
    /// See [`AutopilotPolicy::carry_on_patch`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carry_on_patch: Option<CarryOnPatch>,
    /// See [`AutopilotPolicy::flag_without_semantic_road`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flag_without_semantic_road: Option<bool>,
    /// See [`AutopilotPolicy::max_road_error_ppm`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_road_error_ppm: Option<u32>,
    /// See [`AutopilotPolicy::breadth_wrong_rate_ceiling`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub breadth_wrong_rate_ceiling: Option<f64>,
    /// See [`AutopilotPolicy::consent_ceiling`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_ceiling: Option<ConsentCeiling>,
    /// See [`AutopilotPolicy::confirm_own_trials`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_own_trials: Option<bool>,
}

impl PolicyOverrides {
    /// Checks every key that is set: the schema word, no tier listed twice, and each number
    /// in its range.
    ///
    /// # Errors
    /// Names the first key that fails.
    pub fn check(&self) -> Result<(), String> {
        if let Some(schema) = &self.schema {
            if schema != AUTOPILOT_POLICY_SCHEMA {
                return Err(format!(
                    "schema must be {AUTOPILOT_POLICY_SCHEMA:?}, found {schema:?}"
                ));
            }
        }
        if let Some(tiers) = &self.model_may_approve {
            for (i, tier) in tiers.iter().enumerate() {
                if tiers[..i].contains(tier) {
                    return Err(format!("model_may_approve lists {:?} twice", tier.as_str()));
                }
            }
        }
        if let Some(runs) = self.contract_after_clean_runs {
            if runs > MAX_CLEAN_RUNS {
                return Err(format!(
                    "contract_after_clean_runs must be 0 to {MAX_CLEAN_RUNS}, found {runs}"
                ));
            }
        }
        if let Some(ppm) = self.max_road_error_ppm {
            if ppm > MAX_ROAD_ERROR_PPM {
                return Err(format!(
                    "max_road_error_ppm must be 0 to {MAX_ROAD_ERROR_PPM}, found {ppm}"
                ));
            }
        }
        if let Some(rate) = self.breadth_wrong_rate_ceiling {
            if !rate.is_finite() || !(0.0..=1.0).contains(&rate) {
                return Err(format!(
                    "breadth_wrong_rate_ceiling must be a fraction from 0 to 1, found {rate}"
                ));
            }
        }
        Ok(())
    }

    /// `true` when no key is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Reads a table of keys (JSON, as converted from TOML) strictly.
    ///
    /// # Errors
    /// Not a table, an unknown key, a value of the wrong type or word, or a key that
    /// [`PolicyOverrides::check`] refuses.
    pub fn from_value(table: &Value) -> Result<Self, String> {
        if !table.is_object() {
            return Err("must be a table of keys".into());
        }
        let parsed: Self = serde_json::from_value(table.clone()).map_err(|e| e.to_string())?;
        parsed.check()?;
        Ok(parsed)
    }
}

impl AutopilotPolicy {
    /// Reads a framework's `[profiles.autopilot]` section (as JSON, converted from TOML).
    /// `schema` is required; every other key left out takes its default.
    ///
    /// # Errors
    /// A missing or different schema, an unknown key, a value of the wrong type or word,
    /// or a value out of range.
    pub fn from_section(table: &Value) -> Result<Self, String> {
        let given = PolicyOverrides::from_value(table)?;
        if given.schema.is_none() {
            return Err(format!("schema = {AUTOPILOT_POLICY_SCHEMA:?} is required"));
        }
        let mut policy = Self::default();
        policy.apply(&given);
        policy.check()?;
        Ok(policy)
    }

    /// Checks a complete policy: the schema, no tier listed twice, each number in range.
    ///
    /// # Errors
    /// Names the first key that fails.
    pub fn check(&self) -> Result<(), String> {
        self.as_overrides().check()?;
        if self.schema != AUTOPILOT_POLICY_SCHEMA {
            return Err(format!("schema must be {AUTOPILOT_POLICY_SCHEMA:?}"));
        }
        Ok(())
    }

    /// Whether the policy lets the model approve `tier` by itself.
    #[must_use]
    pub fn may_approve(&self, tier: ApprovalTier) -> bool {
        self.model_may_approve.contains(&tier)
    }

    /// This policy with a mission's `[policy]` applied, when every key the mission sets is
    /// at least as strict as this policy's. Returns the effective policy and the keys the
    /// mission made stricter.
    ///
    /// # Errors
    /// The first key that would loosen the policy, named, with both values; or a mission
    /// value that [`PolicyOverrides::check`] refuses.
    pub fn tighten(&self, mission: &PolicyOverrides) -> Result<(Self, Vec<&'static str>), String> {
        mission.check().map_err(|e| format!("[policy] {e}"))?;
        let loosens = |key: &str, mission: String, framework: String, why: &str| {
            Err(format!(
                "[policy] {key} = {mission} would loosen the framework's policy ({key} = {framework}): {why}"
            ))
        };
        let mut stricter = Vec::new();
        if let Some(tiers) = &mission.model_may_approve {
            if let Some(extra) = tiers.iter().find(|t| !self.may_approve(**t)) {
                return loosens(
                    "model_may_approve",
                    tier_list(tiers),
                    tier_list(&self.model_may_approve),
                    &format!(
                        "it lists {:?}, which the framework does not let the model approve; a mission can only leave tiers out",
                        extra.as_str()
                    ),
                );
            }
            if tiers.len() < self.model_may_approve.len() {
                stricter.push("model_may_approve");
            }
        }
        if let Some(runs) = mission.contract_after_clean_runs {
            if runs < self.contract_after_clean_runs {
                return loosens(
                    "contract_after_clean_runs",
                    runs.to_string(),
                    self.contract_after_clean_runs.to_string(),
                    "a mission may ask for more clean runs, not fewer",
                );
            }
            if runs > self.contract_after_clean_runs {
                stricter.push("contract_after_clean_runs");
            }
        }
        if let Some(carry) = mission.carry_on_patch {
            if carry == CarryOnPatch::TwoRoads && self.carry_on_patch == CarryOnPatch::Off {
                return loosens(
                    "carry_on_patch",
                    format!("{:?}", carry.as_str()),
                    format!("{:?}", self.carry_on_patch.as_str()),
                    "\"off\" is stricter than \"two_roads\"",
                );
            }
            if carry != self.carry_on_patch {
                stricter.push("carry_on_patch");
            }
        }
        if let Some(flag) = mission.flag_without_semantic_road {
            if !flag && self.flag_without_semantic_road {
                return loosens(
                    "flag_without_semantic_road",
                    "false".into(),
                    "true".into(),
                    "a mission cannot turn the flag off",
                );
            }
            if flag && !self.flag_without_semantic_road {
                stricter.push("flag_without_semantic_road");
            }
        }
        if let Some(ppm) = mission.max_road_error_ppm {
            if ppm > self.max_road_error_ppm {
                return loosens(
                    "max_road_error_ppm",
                    ppm.to_string(),
                    self.max_road_error_ppm.to_string(),
                    "a mission may lower the ceiling, not raise it",
                );
            }
            if ppm < self.max_road_error_ppm {
                stricter.push("max_road_error_ppm");
            }
        }
        if let Some(rate) = mission.breadth_wrong_rate_ceiling {
            if rate > self.breadth_wrong_rate_ceiling {
                return loosens(
                    "breadth_wrong_rate_ceiling",
                    rate.to_string(),
                    self.breadth_wrong_rate_ceiling.to_string(),
                    "a mission may lower the ceiling, not raise it",
                );
            }
            if rate < self.breadth_wrong_rate_ceiling {
                stricter.push("breadth_wrong_rate_ceiling");
            }
        }
        if let Some(ceiling) = mission.consent_ceiling {
            if ceiling > self.consent_ceiling {
                return loosens(
                    "consent_ceiling",
                    format!("{:?}", ceiling.as_str()),
                    format!("{:?}", self.consent_ceiling.as_str()),
                    "a mission may lower the ceiling (never < ask < standing), not raise it",
                );
            }
            if ceiling < self.consent_ceiling {
                stricter.push("consent_ceiling");
            }
        }
        if let Some(own) = mission.confirm_own_trials {
            if own && !self.confirm_own_trials {
                return loosens(
                    "confirm_own_trials",
                    "true".into(),
                    "false".into(),
                    "only the framework's policy for the game can turn it on",
                );
            }
            if !own && self.confirm_own_trials {
                stricter.push("confirm_own_trials");
            }
        }
        let mut effective = self.clone();
        effective.apply(mission);
        Ok((effective, stricter))
    }

    fn apply(&mut self, given: &PolicyOverrides) {
        if let Some(tiers) = &given.model_may_approve {
            self.model_may_approve.clone_from(tiers);
        }
        if let Some(v) = given.contract_after_clean_runs {
            self.contract_after_clean_runs = v;
        }
        if let Some(v) = given.carry_on_patch {
            self.carry_on_patch = v;
        }
        if let Some(v) = given.flag_without_semantic_road {
            self.flag_without_semantic_road = v;
        }
        if let Some(v) = given.max_road_error_ppm {
            self.max_road_error_ppm = v;
        }
        if let Some(v) = given.breadth_wrong_rate_ceiling {
            self.breadth_wrong_rate_ceiling = v;
        }
        if let Some(v) = given.consent_ceiling {
            self.consent_ceiling = v;
        }
        if let Some(v) = given.confirm_own_trials {
            self.confirm_own_trials = v;
        }
    }

    fn as_overrides(&self) -> PolicyOverrides {
        PolicyOverrides {
            schema: Some(self.schema.clone()),
            model_may_approve: Some(self.model_may_approve.clone()),
            contract_after_clean_runs: Some(self.contract_after_clean_runs),
            carry_on_patch: Some(self.carry_on_patch),
            flag_without_semantic_road: Some(self.flag_without_semantic_road),
            max_road_error_ppm: Some(self.max_road_error_ppm),
            breadth_wrong_rate_ceiling: Some(self.breadth_wrong_rate_ceiling),
            consent_ceiling: Some(self.consent_ceiling),
            confirm_own_trials: Some(self.confirm_own_trials),
        }
    }
}

fn tier_list(tiers: &[ApprovalTier]) -> String {
    let words: Vec<String> = tiers.iter().map(|t| format!("{:?}", t.as_str())).collect();
    format!("[{}]", words.join(", "))
}

/// The tier a goal belongs to, which the model's approval of it defaults to.
///
/// Every goal is contract tier today: framework wishes, table keys and screen values are
/// what the framework's players depend on, and starter-pack and custom goals end up in the
/// same address package. Contract is also the strictest tier, so a goal nothing marks
/// otherwise is never approved under a looser one. Work order AP-21 marks breadth goals
/// and AP-20 marks IDs carried across a patch; they extend this function.
#[must_use]
pub const fn goal_tier(goal: &Goal) -> ApprovalTier {
    match goal.source {
        GoalSource::FrameworkWish { .. }
        | GoalSource::FrameworkScreenValue { .. }
        | GoalSource::FrameworkTableKey { .. }
        | GoalSource::StarterPack { .. }
        | GoalSource::Custom => ApprovalTier::Contract,
    }
}

/// Measured error rates by road kind, in parts per million (`live_watchpoint`,
/// `orthogonal_signatures`, `struct_slice`, ...). Work order AP-10 measures them on
/// fixtures; until its table exists the map is empty and no approval shows a rate.
pub type RoadErrorRates = BTreeMap<String, u32>;

/// The road kind of a judge's road key, the key error rates are measured under:
/// `evidence:live_watchpoint` is `live_watchpoint`, `replication:struct_slice` is
/// `struct_slice`, and `orthogonal_signatures:pattern+string_ref` is
/// `orthogonal_signatures`.
#[must_use]
pub fn road_kind(road: &str) -> &str {
    match road.split_once(':') {
        Some(("evidence" | "replication", kind)) => kind,
        Some((family, _)) => family,
        None => road,
    }
}

/// A flag on a model approval: what the owner reads first.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ApprovalFlag {
    /// No tool-checked semantic road supports what the goal means: tools found the
    /// address, and its meaning rests on the model's claim
    /// (`no_tool_checked_semantic_road`).
    NoToolCheckedSemanticRoad,
    /// The judge's tier was below `high_confidence_ready` when the model approved
    /// (`judge_below_high_confidence_ready`).
    JudgeBelowHighConfidenceReady,
    /// The approval uses a road kind whose measured error rate is above the policy's
    /// `max_road_error_ppm` (`road_error_above_ceiling:<kind>`).
    RoadErrorAboveCeiling(String),
}

const FLAG_NO_SEMANTIC: &str = "no_tool_checked_semantic_road";
const FLAG_JUDGE_BELOW: &str = "judge_below_high_confidence_ready";
const FLAG_ROAD_ERROR: &str = "road_error_above_ceiling";

impl fmt::Display for ApprovalFlag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoToolCheckedSemanticRoad => f.write_str(FLAG_NO_SEMANTIC),
            Self::JudgeBelowHighConfidenceReady => f.write_str(FLAG_JUDGE_BELOW),
            Self::RoadErrorAboveCeiling(kind) => write!(f, "{FLAG_ROAD_ERROR}:{kind}"),
        }
    }
}

impl FromStr for ApprovalFlag {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            FLAG_NO_SEMANTIC => Ok(Self::NoToolCheckedSemanticRoad),
            FLAG_JUDGE_BELOW => Ok(Self::JudgeBelowHighConfidenceReady),
            _ => match raw.split_once(':') {
                Some((FLAG_ROAD_ERROR, kind)) if road_kind_ok(kind) => {
                    Ok(Self::RoadErrorAboveCeiling(kind.to_owned()))
                }
                _ => Err(format!("unknown approval flag {raw:?}")),
            },
        }
    }
}

impl Serialize for ApprovalFlag {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ApprovalFlag {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

fn road_kind_ok(kind: &str) -> bool {
    !kind.is_empty()
        && kind.len() <= 48
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// One approval the model asks for, as [`check_model_approval`] sees it.
#[derive(Debug, Clone, Copy)]
pub struct ModelApprovalCheck<'a> {
    /// The run's effective policy.
    pub policy: &'a AutopilotPolicy,
    /// The goal's own tier ([`goal_tier`]).
    pub goal_tier: ApprovalTier,
    /// The tier the model named, if any.
    pub asked_tier: Option<ApprovalTier>,
    /// The judge's fresh judgement of the goal.
    pub judgement: &'a GoalJudgement,
    /// The game's consecutive clean runs before this approval.
    pub clean_runs: u32,
    /// The breadth tier's wrong rate on the last scored run (work order AP-21); `None`
    /// until a scored run exists.
    pub breadth_wrong_rate: Option<f64>,
    /// Measured error rates by road kind ([`RoadErrorRates`]; empty until AP-10).
    pub road_error_rates: &'a RoadErrorRates,
}

/// What the policy says about one approval the model asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelApprovalVerdict {
    /// The tier the approval is recorded under.
    pub tier: ApprovalTier,
    /// `true` when the approval waits for the owner's batch.
    pub waits_for_owner: bool,
    /// Why it waits.
    pub wait_reason: Option<String>,
    /// What the owner reads first.
    pub flags: Vec<ApprovalFlag>,
    /// The measured error rate of each road kind the approval uses, where one is known.
    pub road_error_ppm: BTreeMap<String, u32>,
}

/// Applies the policy to one approval the model asks for.
///
/// * The tier is the one the model named, or the goal's own. The model may name the goal's
///   own tier or `contract`, the strictest, and nothing else.
/// * The policy must list the tier in `model_may_approve`. A patch carry also needs
///   `carry_on_patch = "two_roads"` and two tool-checked roads.
/// * Every tier requires individual owner review unless the judge rates the goal high
///   with tool-checked semantic support. For high-confidence goals, a contract waits
///   for the owner while the game has fewer than
///   `contract_after_clean_runs` clean runs; a breadth approval waits while the last scored
///   run's breadth wrong rate is above `breadth_wrong_rate_ceiling`; a patch carry does not
///   wait.
/// * Flags: no tool-checked semantic road, a judge tier below `high_confidence_ready`, and
///   each road kind whose measured error rate is above `max_road_error_ppm`. The first two
///   flags require individual review. A measured error flag alone is advisory.
///
/// # Errors
/// The tier the model named does not fit the goal, the policy does not let the model
/// approve the tier, or a patch carry lacks its two roads or is turned off.
pub fn check_model_approval(c: &ModelApprovalCheck<'_>) -> Result<ModelApprovalVerdict, String> {
    let goal = &c.judgement.goal_id;
    let tier = match c.asked_tier {
        Some(asked) if asked != c.goal_tier && asked != ApprovalTier::Contract => {
            return Err(format!(
                "goal '{goal}' is a {} goal: the model may approve it as {} or as contract, never as {asked}",
                c.goal_tier, c.goal_tier
            ));
        }
        Some(asked) => asked,
        None => c.goal_tier,
    };
    if !c.policy.may_approve(tier) {
        return Err(format!(
            "the policy does not let the model approve {tier} IDs (model_may_approve = {}); ask the owner with request_approval instead",
            tier_list(&c.policy.model_may_approve)
        ));
    }
    if tier == ApprovalTier::PatchCarry {
        if c.policy.carry_on_patch == CarryOnPatch::Off {
            return Err(
                "the policy turns patch carries off (carry_on_patch = \"off\"); ask the owner with request_approval instead"
                    .into(),
            );
        }
        let roads = c.judgement.corroboration_roads.len();
        if roads < 2 {
            return Err(format!(
                "a patch carry ships on the model's approval only with two tool-checked roads; goal '{goal}' has {roads}"
            ));
        }
    }

    let mut flags = Vec::new();
    if !c.judgement.semantic_road_checked {
        flags.push(ApprovalFlag::NoToolCheckedSemanticRoad);
    }
    if c.judgement.tier != JudgementTier::HighConfidenceReady {
        flags.push(ApprovalFlag::JudgeBelowHighConfidenceReady);
    }
    let mut road_error_ppm = BTreeMap::new();
    for road in c.judgement.roads.iter().filter(|r| r.tool_checked) {
        let kind = road_kind(&road.road);
        if let Some(&ppm) = c.road_error_rates.get(kind) {
            road_error_ppm.insert(kind.to_owned(), ppm);
            let flag = ApprovalFlag::RoadErrorAboveCeiling(kind.to_owned());
            if ppm > c.policy.max_road_error_ppm && road_kind_ok(kind) && !flags.contains(&flag) {
                flags.push(flag);
            }
        }
    }

    let wait_reason = match tier {
        _ if !c.judgement.semantic_road_checked || c.judgement.tier != JudgementTier::HighConfidenceReady =>
            Some("Individual owner review required because the judge lacks high confidence with tool-checked semantic evidence.".into()),
        ApprovalTier::Contract if c.clean_runs < c.policy.contract_after_clean_runs => Some(format!(
            "contract-tier approvals wait for the owner's batch until this game has {} clean runs; it has {}",
            c.policy.contract_after_clean_runs, c.clean_runs
        )),
        ApprovalTier::Breadth => c
            .breadth_wrong_rate
            .filter(|rate| *rate > c.policy.breadth_wrong_rate_ceiling)
            .map(|rate| {
                format!(
                    "the last scored run put the breadth wrong rate at {rate}, above the policy's ceiling of {}; breadth approvals wait for the owner",
                    c.policy.breadth_wrong_rate_ceiling
                )
            }),
        _ => None,
    };
    Ok(ModelApprovalVerdict {
        tier,
        waits_for_owner: wait_reason.is_some(),
        wait_reason,
        flags,
        road_error_ppm,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approvals::JudgedRoad;
    use crate::attest::{Attestation, RoadClass};
    use crate::goals::GoalStatus;
    use serde_json::json;

    fn judgement(
        tier: JudgementTier,
        semantic: bool,
        roads: &[(&str, RoadClass)],
    ) -> GoalJudgement {
        let roads: Vec<JudgedRoad> = roads
            .iter()
            .map(|(road, class)| JudgedRoad {
                road: (*road).to_owned(),
                class: *class,
                attested_by: Some(Attestation::tool("goals-verify", "1.0.0").unwrap()),
                tool_checked: class.is_tool_checked(),
            })
            .collect();
        GoalJudgement {
            goal_id: "player.money".into(),
            status: GoalStatus::Lead,
            tier,
            candidate_rva: Some(0x1000),
            corroboration_roads: roads
                .iter()
                .filter(|r| r.tool_checked)
                .map(|r| r.road.clone())
                .collect(),
            asserted_roads: Vec::new(),
            roads,
            semantic_road_checked: semantic,
            blockers: Vec::new(),
            replications_logged: 0,
            suggested_replications: Vec::new(),
            recommended_testing_suggestions: Vec::new(),
            can_submit_request: true,
        }
    }

    fn check<'a>(
        policy: &'a AutopilotPolicy,
        judgement: &'a GoalJudgement,
        rates: &'a RoadErrorRates,
        goal_tier: ApprovalTier,
        asked: Option<ApprovalTier>,
        clean_runs: u32,
    ) -> Result<ModelApprovalVerdict, String> {
        check_model_approval(&ModelApprovalCheck {
            policy,
            goal_tier,
            asked_tier: asked,
            judgement,
            clean_runs,
            breadth_wrong_rate: None,
            road_error_rates: rates,
        })
    }

    #[test]
    fn defaults_are_the_designs_values() {
        let p = AutopilotPolicy::default();
        assert_eq!(p.schema, AUTOPILOT_POLICY_SCHEMA);
        assert_eq!(
            p.model_may_approve,
            vec![
                ApprovalTier::Breadth,
                ApprovalTier::PatchCarry,
                ApprovalTier::Contract
            ]
        );
        assert_eq!(p.contract_after_clean_runs, 3);
        assert_eq!(p.carry_on_patch, CarryOnPatch::TwoRoads);
        assert!(p.flag_without_semantic_road);
        assert_eq!(p.max_road_error_ppm, 1_000);
        assert!((p.breadth_wrong_rate_ceiling - 0.01).abs() < f64::EPSILON);
        assert_eq!(p.consent_ceiling, ConsentCeiling::Standing);
        assert!(!p.confirm_own_trials);
        p.check().unwrap();
        // The keys, written out, are exactly the design's.
        let v = serde_json::to_value(&p).unwrap();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        let mut want = POLICY_KEYS.to_vec();
        want.sort_unstable();
        assert_eq!(keys, want);
    }

    #[test]
    fn a_section_needs_its_schema_and_refuses_unknown_keys_and_bad_values() {
        let ok = AutopilotPolicy::from_section(&json!({
            "schema": AUTOPILOT_POLICY_SCHEMA,
            "model_may_approve": ["breadth"],
            "contract_after_clean_runs": 5
        }))
        .unwrap();
        assert_eq!(ok.model_may_approve, vec![ApprovalTier::Breadth]);
        assert_eq!(ok.contract_after_clean_runs, 5);
        // Keys left out take the defaults.
        assert_eq!(ok.consent_ceiling, ConsentCeiling::Standing);

        for (bad, why) in [
            (json!({}), "schema"),
            (
                json!({"schema": "sledgehammer.autopilot-policy/2"}),
                "schema",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "model_may_aprove": []}),
                "unknown field",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "model_may_approve": ["everything"]}),
                "unknown variant",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "model_may_approve": ["breadth", "breadth"]}),
                "twice",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "contract_after_clean_runs": -1}),
                "invalid value",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "contract_after_clean_runs": 5000}),
                "contract_after_clean_runs",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "carry_on_patch": "one_road"}),
                "unknown variant",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "breadth_wrong_rate_ceiling": 1.5}),
                "breadth_wrong_rate_ceiling",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "max_road_error_ppm": 2_000_000}),
                "max_road_error_ppm",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "flag_without_semantic_road": "yes"}),
                "invalid type",
            ),
            (
                json!({"schema": AUTOPILOT_POLICY_SCHEMA, "consent_ceiling": "always"}),
                "unknown variant",
            ),
            (json!(["schema"]), "table"),
        ] {
            let err = AutopilotPolicy::from_section(&bad).unwrap_err();
            assert!(err.contains(why), "{bad}: {err}");
        }
    }

    #[test]
    fn a_mission_may_tighten_every_key() {
        let framework = AutopilotPolicy {
            confirm_own_trials: true,
            ..AutopilotPolicy::default()
        };
        let mission = PolicyOverrides {
            schema: None,
            model_may_approve: Some(vec![ApprovalTier::Breadth]),
            contract_after_clean_runs: Some(5),
            carry_on_patch: Some(CarryOnPatch::Off),
            flag_without_semantic_road: Some(true),
            max_road_error_ppm: Some(500),
            breadth_wrong_rate_ceiling: Some(0.005),
            consent_ceiling: Some(ConsentCeiling::Ask),
            confirm_own_trials: Some(false),
        };
        let (effective, stricter) = framework.tighten(&mission).unwrap();
        assert_eq!(effective.model_may_approve, vec![ApprovalTier::Breadth]);
        assert_eq!(effective.contract_after_clean_runs, 5);
        assert_eq!(effective.carry_on_patch, CarryOnPatch::Off);
        assert_eq!(effective.max_road_error_ppm, 500);
        assert_eq!(effective.consent_ceiling, ConsentCeiling::Ask);
        assert!(!effective.confirm_own_trials);
        assert_eq!(
            stricter,
            vec![
                "model_may_approve",
                "contract_after_clean_runs",
                "carry_on_patch",
                "max_road_error_ppm",
                "breadth_wrong_rate_ceiling",
                "consent_ceiling",
                "confirm_own_trials"
            ]
        );
        // An empty [policy] changes nothing.
        let (same, none) = framework.tighten(&PolicyOverrides::default()).unwrap();
        assert_eq!(same, framework);
        assert!(none.is_empty());
    }

    #[test]
    fn a_mission_may_not_loosen_any_key() {
        let framework = AutopilotPolicy {
            model_may_approve: vec![ApprovalTier::Breadth],
            contract_after_clean_runs: 4,
            carry_on_patch: CarryOnPatch::Off,
            flag_without_semantic_road: true,
            max_road_error_ppm: 500,
            breadth_wrong_rate_ceiling: 0.005,
            consent_ceiling: ConsentCeiling::Ask,
            ..AutopilotPolicy::default()
        };
        let cases = [
            (
                PolicyOverrides {
                    model_may_approve: Some(vec![ApprovalTier::Breadth, ApprovalTier::Contract]),
                    ..PolicyOverrides::default()
                },
                "model_may_approve",
            ),
            (
                PolicyOverrides {
                    contract_after_clean_runs: Some(2),
                    ..PolicyOverrides::default()
                },
                "contract_after_clean_runs",
            ),
            (
                PolicyOverrides {
                    carry_on_patch: Some(CarryOnPatch::TwoRoads),
                    ..PolicyOverrides::default()
                },
                "carry_on_patch",
            ),
            (
                PolicyOverrides {
                    flag_without_semantic_road: Some(false),
                    ..PolicyOverrides::default()
                },
                "flag_without_semantic_road",
            ),
            (
                PolicyOverrides {
                    max_road_error_ppm: Some(501),
                    ..PolicyOverrides::default()
                },
                "max_road_error_ppm",
            ),
            (
                PolicyOverrides {
                    breadth_wrong_rate_ceiling: Some(0.02),
                    ..PolicyOverrides::default()
                },
                "breadth_wrong_rate_ceiling",
            ),
            (
                PolicyOverrides {
                    consent_ceiling: Some(ConsentCeiling::Standing),
                    ..PolicyOverrides::default()
                },
                "consent_ceiling",
            ),
        ];
        for (mission, key) in cases {
            let err = framework.tighten(&mission).unwrap_err();
            assert!(
                err.starts_with(&format!("[policy] {key} = ")),
                "{key}: {err}"
            );
            assert!(err.contains("loosen"), "{key}: {err}");
        }
    }

    #[test]
    fn the_model_names_the_goals_tier_or_contract_and_the_policy_must_allow_it() {
        let policy = AutopilotPolicy::default();
        let rates = RoadErrorRates::new();
        let j = judgement(
            JudgementTier::HighConfidenceReady,
            true,
            &[("evidence:live_differential", RoadClass::SemanticObserved)],
        );
        // Default: the goal's own tier.
        let v = check(&policy, &j, &rates, ApprovalTier::Contract, None, 0).unwrap();
        assert_eq!(v.tier, ApprovalTier::Contract);
        // A contract goal is never approved as breadth or as a patch carry.
        for asked in [ApprovalTier::Breadth, ApprovalTier::PatchCarry] {
            let err =
                check(&policy, &j, &rates, ApprovalTier::Contract, Some(asked), 9).unwrap_err();
            assert!(err.contains("never as"), "{err}");
        }
        // A breadth goal may be approved as contract, the stricter tier.
        let v = check(
            &policy,
            &j,
            &rates,
            ApprovalTier::Breadth,
            Some(ApprovalTier::Contract),
            0,
        )
        .unwrap();
        assert_eq!(v.tier, ApprovalTier::Contract);
        assert!(v.waits_for_owner);
        // A tier the policy leaves to the owner is refused.
        let only_breadth = AutopilotPolicy {
            model_may_approve: vec![ApprovalTier::Breadth],
            ..AutopilotPolicy::default()
        };
        let err = check(&only_breadth, &j, &rates, ApprovalTier::Contract, None, 9).unwrap_err();
        assert!(
            err.contains("does not let the model approve contract"),
            "{err}"
        );
    }

    #[test]
    fn contract_waits_until_the_clean_runs_and_breadth_and_carries_do_not() {
        let policy = AutopilotPolicy::default();
        let rates = RoadErrorRates::new();
        let two_roads = judgement(
            JudgementTier::HighConfidenceReady,
            true,
            &[
                (
                    "orthogonal_signatures:pattern+string_ref",
                    RoadClass::Structural,
                ),
                ("evidence:live_differential", RoadClass::SemanticObserved),
            ],
        );
        for (runs, waits) in [(0, true), (2, true), (3, false), (7, false)] {
            let v = check(
                &policy,
                &two_roads,
                &rates,
                ApprovalTier::Contract,
                None,
                runs,
            )
            .unwrap();
            assert_eq!(v.waits_for_owner, waits, "{runs} clean runs");
            assert_eq!(v.wait_reason.is_some(), waits);
        }
        let v = check(&policy, &two_roads, &rates, ApprovalTier::Breadth, None, 0).unwrap();
        assert!(!v.waits_for_owner);
        let v = check(
            &policy,
            &two_roads,
            &rates,
            ApprovalTier::PatchCarry,
            None,
            0,
        )
        .unwrap();
        assert!(!v.waits_for_owner);

        // A patch carry needs two tool-checked roads and carry_on_patch two_roads.
        let one_road = judgement(
            JudgementTier::HighConfidenceReady,
            true,
            &[("evidence:live_differential", RoadClass::SemanticObserved)],
        );
        let err = check(
            &policy,
            &one_road,
            &rates,
            ApprovalTier::PatchCarry,
            None,
            0,
        )
        .unwrap_err();
        assert!(err.contains("two tool-checked roads"), "{err}");
        let off = AutopilotPolicy {
            carry_on_patch: CarryOnPatch::Off,
            ..AutopilotPolicy::default()
        };
        let err = check(&off, &two_roads, &rates, ApprovalTier::PatchCarry, None, 0).unwrap_err();
        assert!(err.contains("carry_on_patch"), "{err}");

        // A scored breadth wrong rate above the ceiling sends breadth to the owner.
        let v = check_model_approval(&ModelApprovalCheck {
            policy: &policy,
            goal_tier: ApprovalTier::Breadth,
            asked_tier: None,
            judgement: &two_roads,
            clean_runs: 0,
            breadth_wrong_rate: Some(0.05),
            road_error_rates: &rates,
        })
        .unwrap();
        assert!(v.waits_for_owner);
        assert!(v.wait_reason.unwrap().contains("breadth wrong rate"));
    }

    #[test]
    fn flags_show_a_claimed_meaning_a_low_judge_tier_and_unreliable_roads() {
        let policy = AutopilotPolicy::default();
        let structural = judgement(
            JudgementTier::NeedsHumanJudgement,
            false,
            &[
                (
                    "orthogonal_signatures:pattern+string_ref",
                    RoadClass::Structural,
                ),
                ("evidence:live_watchpoint", RoadClass::Asserted),
            ],
        );
        let mut rates = RoadErrorRates::new();
        rates.insert("orthogonal_signatures".into(), 1_500);
        // An asserted road's kind never shows a rate: only tool-checked roads count.
        rates.insert("live_watchpoint".into(), 9_000);
        let v = check(
            &policy,
            &structural,
            &rates,
            ApprovalTier::Contract,
            None,
            0,
        )
        .unwrap();
        assert_eq!(
            v.flags,
            vec![
                ApprovalFlag::NoToolCheckedSemanticRoad,
                ApprovalFlag::JudgeBelowHighConfidenceReady,
                ApprovalFlag::RoadErrorAboveCeiling("orthogonal_signatures".into()),
            ]
        );
        assert_eq!(
            v.road_error_ppm,
            BTreeMap::from([("orthogonal_signatures".to_owned(), 1_500)])
        );
        let words: Vec<String> = v.flags.iter().map(ToString::to_string).collect();
        assert_eq!(
            words,
            vec![
                "no_tool_checked_semantic_road",
                "judge_below_high_confidence_ready",
                "road_error_above_ceiling:orthogonal_signatures"
            ]
        );
        for word in &words {
            assert_eq!(&word.parse::<ApprovalFlag>().unwrap().to_string(), word);
        }
        assert!("road_error_above_ceiling:".parse::<ApprovalFlag>().is_err());
        assert!("looks_fine".parse::<ApprovalFlag>().is_err());

        // A clear approval: a tool-checked semantic road, the top judge tier, no rates.
        let clear = judgement(
            JudgementTier::HighConfidenceReady,
            true,
            &[("evidence:live_differential", RoadClass::SemanticObserved)],
        );
        let v = check(
            &policy,
            &clear,
            &RoadErrorRates::new(),
            ApprovalTier::Contract,
            None,
            3,
        )
        .unwrap();
        assert!(v.flags.is_empty());
        assert!(v.road_error_ppm.is_empty());
        assert!(!v.waits_for_owner);
    }

    #[test]
    fn road_kinds_follow_the_judges_road_keys() {
        assert_eq!(road_kind("evidence:live_watchpoint"), "live_watchpoint");
        assert_eq!(road_kind("replication:struct_slice"), "struct_slice");
        assert_eq!(
            road_kind("orthogonal_signatures:pattern+string_ref"),
            "orthogonal_signatures"
        );
        assert_eq!(road_kind("plain"), "plain");
    }
}
