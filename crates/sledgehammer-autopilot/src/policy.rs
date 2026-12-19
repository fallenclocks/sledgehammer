//! The run's Autopilot policy: what the model may approve in this run.
//!
//! The framework commits the policy as `[profiles.autopilot]` in its `sledgehammer.toml`
//! (`sledgehammer.autopilot-policy/1`); a profile without the section, or a mission without
//! a framework, gets the defaults. The mission's `[policy]` may make each key stricter and
//! never looser, and its `[live] consent` may not exceed the effective `consent_ceiling`.
//! [`run_policy`] applies those rules; `plan` and `run` refuse a mission that breaks one,
//! naming the key.
//!
//! A new run keeps the result as `policy.json` (`sledgehammer.autopilot-run-policy/1`): the
//! framework's policy, the mission's table, the keys it tightened, the effective policy,
//! the game whose clean runs count ([`crate::trust`]) and the trust ledger. The MCP server's
//! `approve_goal` reads it; a resumed run keeps the policy it started with.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::policy::{
    AutopilotPolicy, ConsentCeiling, PolicyOverrides, RoadErrorRates,
};
use sledgehammer_discover::sync::load_framework_autopilot_policy;

use crate::mission::{Consent, Mission};
use crate::roads;
use crate::rundir::{read_limited, write_json_atomic, RunDir};
use crate::trust;

/// Schema identifier of `policy.json`.
pub const RUN_POLICY_SCHEMA: &str = "sledgehammer.autopilot-run-policy/1";
/// The run's policy file.
pub const RUN_POLICY_FILE: &str = "policy.json";
/// Largest `policy.json` read.
const MAX_RUN_POLICY_BYTES: u64 = 256 * 1024;

/// Where the framework's side of the policy came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// The profile's `[profiles.autopilot]`.
    FrameworkSection,
    /// The framework's profile declares no `[profiles.autopilot]`: the defaults.
    FrameworkDefaults,
    /// The mission names no framework: the defaults.
    NoFramework,
}

/// A run's policy, as `policy.json` keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunPolicy {
    /// Always [`RUN_POLICY_SCHEMA`].
    pub schema: String,
    /// Where the framework's policy came from.
    pub source: PolicySource,
    /// The framework's `id`, when the mission names a framework.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_id: Option<String>,
    /// The framework profile the policy belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// The framework's policy (or the defaults).
    pub framework: AutopilotPolicy,
    /// The mission's `[policy]`, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission: Option<PolicyOverrides>,
    /// The keys the mission made stricter.
    pub stricter: Vec<String>,
    /// The policy this run follows.
    pub effective: AutopilotPolicy,
    /// The game whose clean runs count this run's approvals ([`trust::game_key`]).
    pub game: String,
    /// The trust ledger that counts them.
    pub trust_ledger: PathBuf,
}

/// The effective policy of a run of `mission`.
///
/// # Errors
/// The framework's manifest cannot be read or its `[profiles.autopilot]` is invalid, the
/// mission's `[policy]` would loosen a key (the error names it), or `[live] consent` exceeds
/// the effective `consent_ceiling`.
pub fn run_policy(mission: &Mission) -> Result<RunPolicy, String> {
    let (source, framework_id, profile_id, framework) = match &mission.game.framework {
        Some(dir) => {
            let found = load_framework_autopilot_policy(dir, mission.game.profile.as_deref())
                .map_err(|e| format!("framework {}: {e}", dir.display()))?;
            let source = if found.declared {
                PolicySource::FrameworkSection
            } else {
                PolicySource::FrameworkDefaults
            };
            (
                source,
                Some(found.framework_id),
                found.profile_id,
                found.policy,
            )
        }
        None => (
            PolicySource::NoFramework,
            None,
            None,
            AutopilotPolicy::default(),
        ),
    };
    let (effective, stricter) = match &mission.policy {
        Some(table) => framework.tighten(table)?,
        None => (framework.clone(), Vec::new()),
    };
    check_consent(mission.live.consent, effective.consent_ceiling)?;
    Ok(RunPolicy {
        schema: RUN_POLICY_SCHEMA.to_owned(),
        source,
        framework_id,
        game: trust::game_key(profile_id.as_deref(), &mission.game.project),
        profile_id,
        framework,
        mission: mission.policy.clone(),
        stricter: stricter.into_iter().map(str::to_owned).collect(),
        effective,
        trust_ledger: mission
            .game
            .trust_ledger
            .clone()
            .unwrap_or_else(|| trust::default_ledger(&mission.game.project)),
    })
}

fn check_consent(consent: Consent, ceiling: ConsentCeiling) -> Result<(), String> {
    let rank = match consent {
        Consent::Never => ConsentCeiling::Never,
        Consent::Ask => ConsentCeiling::Ask,
        Consent::Standing => ConsentCeiling::Standing,
    };
    if rank > ceiling {
        return Err(format!(
            "[live] consent = {:?} is above the policy's consent_ceiling = {:?}: lower the consent, or ask the framework for a higher ceiling",
            consent.as_str(),
            ceiling.as_str()
        ));
    }
    Ok(())
}

/// Writes `policy.json` into the run folder.
///
/// # Errors
/// The file cannot be written.
pub fn write_run_policy(dir: &RunDir, policy: &RunPolicy) -> Result<(), String> {
    write_json_atomic(&run_policy_path(dir), policy)
}

/// Reads the run's `policy.json`.
///
/// # Errors
/// The file is missing, too large, not valid JSON, has unknown fields or another schema.
pub fn read_run_policy(dir: &RunDir) -> Result<RunPolicy, String> {
    let path = run_policy_path(dir);
    let bytes = read_limited(&path, MAX_RUN_POLICY_BYTES)?;
    let policy: RunPolicy =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if policy.schema != RUN_POLICY_SCHEMA {
        return Err(format!(
            "{}: schema must be {RUN_POLICY_SCHEMA:?}",
            path.display()
        ));
    }
    policy
        .effective
        .check()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(policy)
}

/// The run's `policy.json`.
#[must_use]
pub fn run_policy_path(dir: &RunDir) -> PathBuf {
    dir.path().join(RUN_POLICY_FILE)
}

/// Measured error rates by road kind, in parts per million (the 95% upper bound), from the
/// committed road calibration table alone ([`crate::roads`]). Kinds with no trials are
/// absent, so nothing is flagged for them.
///
/// # Errors
/// The committed table is invalid (a test keeps it valid).
pub fn measured_road_error_ppm() -> Result<RoadErrorRates, String> {
    roads::measured_rates(None)
}

/// [`measured_road_error_ppm`] for a run of `mission`: the owner's local table
/// (`[game] road_calibration`), when the mission names one, is merged over the committed
/// one. The shown rates are the ones `approve_goal` records beside each road and compares
/// with the policy's `max_road_error_ppm`.
///
/// # Errors
/// The committed table or the local file is invalid; an approval then fails closed.
pub fn measured_road_error_ppm_for(mission: &Mission) -> Result<RoadErrorRates, String> {
    roads::measured_rates(mission.game.road_calibration.as_deref())
}

/// A short digest that names a folder without writing its path into shared records.
pub(crate) fn path_digest(path: &Path) -> String {
    let real = path
        .canonicalize()
        .unwrap_or_else(|_| crate::mission::normalize(path));
    file_sha256(real.to_string_lossy().as_bytes())[..16].to_owned()
}
