//! Shared two-stage fail-closed Linked Framework Sync (`package-sync-v1`).
//!
//! Powers both Sledgehammer Desktop Step 4 and the headless `sledgehammer-discover goals`
//! CLI (`sync-preview` and `sync-apply`):
//!
//! 1. **Stage 1 (`preview_sync_with_checker`, read-only on the linked checkout):**
//!    - Stages a verified portable package (`dist/package/`) strictly inside Sledgehammer's
//!      private project directory (`<project>/sync-stage/<run>/`), never inside the linked
//!      framework checkout.
//!    - Hashes the checkout's `table_path` baseline before invoking the framework's
//!      checker (`sync-preview --json ...`).
//!    - Re-verifies checker authorization, confirms `table_path` in the checkout was not
//!      modified during preview, independently reads and hashes the staged candidate JSON,
//!      and validates every digest and diff bucket before returning [`SyncPreview`].
//! 2. **Stage 2 (`apply_sync`, branch-only local commit — never `main`, never `git push`):**
//!    - Re-verifies git worktree root, clean working tree, branch non-existence, current
//!      project revision and `goals.json` digest, unchanged baseline digest, and unchanged
//!      staged candidate digest.
//!    - Creates `<branch_prefix>/r<release>-<manifest8>`, atomically writes ONLY
//!      `table_path` from the verified candidate bytes, verifies ONLY `table_path` is staged,
//!      and commits locally (rolling back cleanly if any step fails).

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_index::{
    inventory,
    naming::file_sha256,
    project::{self, Project},
};
use sledgehammer_scan::is_valid_sha256;

use crate::export_bundle::{export_goal_bundle, ExportOptions, ExportReport};
use crate::policy::AutopilotPolicy;

/// Protocol identifier required in `[profiles.sync].protocol` and checker JSON output.
pub const SYNC_PROTOCOL: &str = "package-sync-v1";

/// Schema identifier required in the framework checker's `sync-preview --json` stdout payload.
pub const SYNC_PREVIEW_SCHEMA: &str = "sledgehammer.sync-preview/1";

/// Schema identifier written to `<project>/sync-stage/<run>/preview.json` by CLI `sync-preview`.
pub const SYNC_RECEIPT_SCHEMA: &str = "sledgehammer.sync-receipt/1";

/// Standard framework manifest filename inside a linked framework checkout root.
pub const FRAMEWORK_MANIFEST: &str = "sledgehammer.toml";

const GOALS_FILE: &str = "goals.json";
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
const MAX_TABLE_BYTES: u64 = 16 << 20;
const MAX_REQUIREMENTS_BYTES: u64 = 4 << 20;
const MAX_PREVIEW_STDOUT: u64 = 256 << 10;
const MAX_RECEIPT_BYTES: u64 = 4 << 20;
const MAX_DIFF_KEYS: usize = 4096;
const MAX_WARNINGS: usize = 64;
const CHECKER_TIMEOUT_SECS: u64 = 120;

const INVALID_PREVIEW_MSG: &str =
    "Framework sync preview failed validation. Verify the checker version and retry.";

const ALLOWED_PREVIEW_KEYS: &[&str] = &[
    "schema",
    "protocol",
    "framework",
    "library",
    "build",
    "release",
    "manifest_sha256",
    "payload_sha256",
    "baseline_sha256",
    "candidate_sha256",
    "table_revision",
    "min_reader",
    "diff",
    "warnings",
];

const ALLOWED_DIFF_KEYS: &[&str] = &["added", "moved", "restored", "held", "unchanged"];

const ROOT_KEYS: &[&str] = &["schema", "id", "name", "notice", "licenses", "profiles"];
const PROFILE_KEYS: &[&str] = &[
    "id",
    "title",
    "mode",
    "theme",
    "exe",
    "steam_folder",
    "exclude_exes",
    "provisional",
    "directions",
    "engine_pack",
    "diagnostics",
    "check",
    "required_checks",
    "sync",
    "autopilot",
];
const SYNC_KEYS: &[&str] = &[
    "protocol",
    "library",
    "table_path",
    "requirements",
    "branch_prefix",
];

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Data-only `[profiles.sync]` contract declared in a linked framework's `sledgehammer.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfig {
    /// Protocol identifier; must be [`SYNC_PROTOCOL`] (`"package-sync-v1"`).
    pub protocol: String,
    /// Target address-library namespace (for example `"fablex.core"`).
    pub library: String,
    /// Repo-relative POSIX JSON path of the framework's committed address table.
    pub table_path: String,
    /// Optional repo-relative POSIX JSON path of the framework's requirements manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirements: Option<String>,
    /// Target git branch prefix (default `"sledgehammer"`).
    pub branch_prefix: String,
}

/// UI-independent profile metadata required to execute `package-sync-v1` preview and apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncProfile {
    /// Framework identifier from top-level `id` in `sledgehammer.toml`.
    pub framework_id: String,
    /// Human-readable framework name from top-level `name` in `sledgehammer.toml`.
    pub framework_name: String,
    /// Profile slug from `[[profiles]].id`.
    pub profile_id: String,
    /// Game title from `[[profiles]].title`.
    pub title: String,
    /// Expected main executable basename from `[[profiles]].exe`.
    pub exe: String,
    /// Validated `[profiles.sync]` configuration.
    pub sync: SyncConfig,
}

/// Parameters for Stage 1 (`preview_sync_with_checker`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncPreviewRequest {
    /// Private Sledgehammer project directory containing `project.json` and `goals.json`.
    pub project_root: PathBuf,
    /// Path to the exact game executable matching the project build and profile `exe`.
    pub exe_path: PathBuf,
    /// Root directory of the linked framework git checkout.
    pub checkout_root: PathBuf,
    /// Resolved framework sync profile (`[profiles.sync]`).
    pub profile: SyncProfile,
    /// Monotonic release number (`>= 1`). Release `2+` requires `parent_package_dir`.
    pub release: u32,
    /// Previous `dist/package/` folder for parent manifest chaining (required iff `release > 1`).
    pub parent_package_dir: Option<PathBuf>,
}

/// Per-symbol diff buckets reported by the framework's `sync-preview` checker.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncDiff {
    /// Newly added symbol IDs.
    pub added: Vec<String>,
    /// Existing symbol IDs whose resolved offset/RVA moved.
    pub moved: Vec<String>,
    /// Previously held symbol IDs restored to active bindings.
    pub restored: Vec<String>,
    /// Symbol IDs emitted as held tombstones.
    pub held: Vec<String>,
    /// Active symbol IDs whose offset/RVA did not change.
    #[serde(default)]
    pub unchanged: Vec<String>,
}

impl SyncDiff {
    /// Total number of added, moved, restored, and held symbol entries.
    #[must_use]
    pub fn changed_count(&self) -> usize {
        self.added.len() + self.moved.len() + self.restored.len() + self.held.len()
    }
}

/// Verified Stage 1 preview output ready for review and Stage 2 (`apply_sync`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncPreview {
    /// Framework identifier (`sledgehammer.toml` `id`).
    pub framework_id: String,
    /// Human-readable framework display name.
    pub framework_name: String,
    /// Address-library namespace (`[profiles.sync].library`).
    pub library: String,
    /// Lowercase SHA-256 of the verified game executable build.
    pub build: String,
    /// Monotonic package release number (`>= 1`).
    pub release: u32,
    /// Lowercase SHA-256 of the staged `dist/package/manifest.json`.
    pub manifest_sha256: String,
    /// Lowercase SHA-256 of the staged `dist/package/table.shrt`.
    pub payload_sha256: String,
    /// Lowercase SHA-256 of the linked checkout's baseline `table_path` before preview.
    pub baseline_sha256: String,
    /// Lowercase SHA-256 of the independently verified staged `candidate.json`.
    pub candidate_sha256: String,
    /// Optional schema revision of the framework's address table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_revision: Option<u32>,
    /// Optional minimum reader version required by the candidate table (`1` or `2`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_reader: Option<u32>,
    /// Verified per-symbol change buckets.
    pub diff: SyncDiff,
    /// Non-fatal bounded advisory warnings returned by the checker.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Canonical root directory of the linked framework checkout.
    pub checkout_root: PathBuf,
    /// Repo-relative POSIX path of the single JSON file to update in `checkout_root`.
    pub table_path: String,
    /// Target local git branch name (`<branch_prefix>/r<release>-<manifest8>`).
    pub branch_name: String,
    /// Private staging directory inside `<project>/sync-stage/` holding the package & candidate.
    pub staged_dir: PathBuf,
    /// Exact path to `<staged_dir>/candidate.json`.
    pub staged_candidate_path: PathBuf,
    /// Active Sledgehammer project revision digest captured at preview time.
    pub project_revision: String,
    /// Lowercase SHA-256 of `<project>/goals.json` captured at preview time.
    pub goals_sha256: String,
}

/// Persisted on-disk preview receipt (`<project>/sync-stage/<run>/preview.json`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncPreviewReceipt {
    schema: String,
    protocol: String,
    preview: SyncPreview,
}

/// Verified Stage 2 result returned by [`apply_sync`] after committing locally to a new branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncApplied {
    /// Newly created local git branch name (never `main`/`master`/`HEAD`).
    pub branch: String,
    /// Full 40-hex commit SHA on `branch`.
    pub commit_sha: String,
    /// Canonical linked framework checkout root where the commit was created.
    pub checkout_root: PathBuf,
    /// Repo-relative POSIX path of the single JSON table committed.
    pub table_path: String,
    /// Verified SHA-256 of the committed candidate JSON bytes.
    pub candidate_sha256: String,
    /// Address-library namespace.
    pub library: String,
    /// Monotonic package release number.
    pub release: u32,
}

/// Formats the deterministic release branch name `<branch_prefix>/r<release>-<manifest8>`.
///
/// # Errors
/// Rejects release `0`, invalid SHA-256 digests, or unsafe/protected branch prefixes (`main`,
/// `master`, `HEAD`, `origin`, traversal, or invalid git ref characters).
pub fn format_sync_branch(
    branch_prefix: &str,
    release: u32,
    manifest_sha256: &str,
) -> Result<String, String> {
    if release == 0 || !is_valid_sha256(manifest_sha256) {
        return Err("Invalid release number or manifest digest for sync branch.".into());
    }
    let prefix = branch_prefix.trim();
    if prefix.is_empty()
        || prefix.len() > 64
        || prefix.contains("..")
        || prefix.contains("@{")
        || matches!(
            prefix.to_ascii_lowercase().as_str(),
            "main" | "master" | "head" | "origin"
        )
    {
        return Err(format!("Unsafe sync branch prefix {prefix:?}."));
    }
    let name = format!("{prefix}/r{release}-{}", &manifest_sha256[..8]);
    validate_branch_name(&name)?;
    Ok(name)
}

/// Validates a [`SyncConfig`] against the strict data-only `package-sync-v1` rules.
///
/// # Errors
/// Returns an error if `protocol`, `library`, `table_path`, `requirements`, or `branch_prefix`
/// fail safety or format validation.
pub fn validate_sync_config(cfg: &SyncConfig) -> Result<(), String> {
    if cfg.protocol != SYNC_PROTOCOL {
        return Err(format!(
            "Unsupported sync protocol {:?} (expected {SYNC_PROTOCOL:?}).",
            cfg.protocol
        ));
    }
    if !valid_library_id(&cfg.library) {
        return Err(format!(
            "Invalid sync library identifier {:?}.",
            cfg.library
        ));
    }
    let _ = validate_rel_json_path(&cfg.table_path)?;
    if let Some(ref req) = cfg.requirements {
        let _ = validate_rel_json_path(req)?;
    }
    if !valid_branch_prefix(&cfg.branch_prefix) {
        return Err(format!(
            "Invalid sync branch_prefix {:?}.",
            cfg.branch_prefix
        ));
    }
    Ok(())
}

/// Reads and strictly validates `<checkout_root>/sledgehammer.toml` to extract one
/// `[profiles.sync]`-enabled [`SyncProfile`].
///
/// Uses a bounded, fail-closed std-Rust parser for the flat framework manifest grammar so the
/// CLI shares the exact same data-only contract as Sledgehammer Desktop with zero extra crate
/// dependencies.
///
/// # Errors
/// Fails closed if `sledgehammer.toml` is missing, symlinked, starts with a UTF-8 BOM, exceeds
/// 1 MiB, uses unknown keys/sections, fails field validation, has no `[profiles.sync]` entry,
/// or has multiple sync-enabled profiles when `profile_id` is `None`.
pub fn load_framework_sync_profile(
    checkout_root: &Path,
    profile_id: Option<&str>,
) -> Result<SyncProfile, String> {
    let checkout_canon = check_plain_dir(checkout_root)?;
    let bytes = read_bounded_plain(
        &checkout_canon,
        Path::new(FRAMEWORK_MANIFEST),
        MAX_MANIFEST_BYTES,
        FRAMEWORK_MANIFEST,
    )?;
    parse_framework_sync_profile_bytes(&bytes, profile_id)
}

/// Parses raw `sledgehammer.toml` bytes and selects one `[profiles.sync]` [`SyncProfile`].
///
/// # Errors
/// Same validation errors as [`load_framework_sync_profile`].
pub fn parse_framework_sync_profile_bytes(
    bytes: &[u8],
    profile_id: Option<&str>,
) -> Result<SyncProfile, String> {
    let manifest = validate_framework_manifest(bytes)?;
    let sync_profiles: Vec<SyncProfile> = manifest
        .profiles
        .into_iter()
        .filter_map(|p| {
            p.sync.map(|sync| SyncProfile {
                framework_id: manifest.framework_id.clone(),
                framework_name: manifest.framework_name.clone(),
                profile_id: p.id,
                title: p.title,
                exe: p.exe,
                sync,
            })
        })
        .collect();

    if let Some(want) = profile_id {
        let want = want.trim();
        sync_profiles
            .into_iter()
            .find(|p| p.profile_id == want)
            .ok_or_else(|| {
                format!(
                    "{FRAMEWORK_MANIFEST}: profile {want:?} not found or does not declare [profiles.sync]."
                )
            })
    } else {
        match sync_profiles.len() {
            0 => Err(format!(
                "{FRAMEWORK_MANIFEST}: no [[profiles]] entry declares [profiles.sync]."
            )),
            1 => Ok(sync_profiles.into_iter().next().expect("checked len == 1")),
            _ => {
                let ids: Vec<&str> = sync_profiles
                    .iter()
                    .map(|p| p.profile_id.as_str())
                    .collect();
                Err(format!(
                    "{FRAMEWORK_MANIFEST}: multiple sync-enabled profiles found ({}); pass --profile <id>.",
                    ids.join(", ")
                ))
            }
        }
    }
}

/// The Autopilot policy a framework commits for one of its profiles (`[profiles.autopilot]`,
/// schema [`crate::policy::AUTOPILOT_POLICY_SCHEMA`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FrameworkAutopilotPolicy {
    /// The framework's `id`.
    pub framework_id: String,
    /// The profile the policy belongs to; `None` when the manifest has no profile to name.
    pub profile_id: Option<String>,
    /// `true` when the profile declares `[profiles.autopilot]`; `false` when the policy is
    /// [`AutopilotPolicy::default`] because it does not.
    pub declared: bool,
    /// The policy.
    pub policy: AutopilotPolicy,
}

/// Reads and strictly validates `<checkout_root>/sledgehammer.toml` (the same checks as
/// [`load_framework_sync_profile`]) and returns one profile's Autopilot policy.
///
/// A profile without `[profiles.autopilot]` gets [`AutopilotPolicy::default`]. With
/// `profile_id` set, that profile must exist. Without it, the manifest must have one profile,
/// or no profile may declare the section.
///
/// # Errors
/// Any manifest error, an invalid `[profiles.autopilot]` on any profile (unknown keys
/// included), an unknown `profile_id`, or several profiles to choose from without one.
pub fn load_framework_autopilot_policy(
    checkout_root: &Path,
    profile_id: Option<&str>,
) -> Result<FrameworkAutopilotPolicy, String> {
    let checkout_canon = check_plain_dir(checkout_root)?;
    let bytes = read_bounded_plain(
        &checkout_canon,
        Path::new(FRAMEWORK_MANIFEST),
        MAX_MANIFEST_BYTES,
        FRAMEWORK_MANIFEST,
    )?;
    parse_framework_autopilot_policy_bytes(&bytes, profile_id)
}

/// Parses raw `sledgehammer.toml` bytes and returns one profile's Autopilot policy.
///
/// # Errors
/// Same errors as [`load_framework_autopilot_policy`].
pub fn parse_framework_autopilot_policy_bytes(
    bytes: &[u8],
    profile_id: Option<&str>,
) -> Result<FrameworkAutopilotPolicy, String> {
    let manifest = validate_framework_manifest(bytes)?;
    let chosen = if let Some(want) = profile_id {
        let want = want.trim();
        let found = manifest.profiles.into_iter().find(|p| p.id == want);
        Some(found.ok_or_else(|| {
            format!("{FRAMEWORK_MANIFEST}: no [[profiles]] entry has id {want:?}.")
        })?)
    } else if manifest.profiles.len() <= 1 {
        manifest.profiles.into_iter().next()
    } else if manifest.profiles.iter().all(|p| p.autopilot.is_none()) {
        None
    } else {
        let ids: Vec<&str> = manifest.profiles.iter().map(|p| p.id.as_str()).collect();
        return Err(format!(
            "{FRAMEWORK_MANIFEST}: several profiles ({}) and at least one declares [profiles.autopilot]; name the profile.",
            ids.join(", ")
        ));
    };
    let (profile_id, autopilot) = match chosen {
        Some(p) => (Some(p.id), p.autopilot),
        None => (None, None),
    };
    Ok(FrameworkAutopilotPolicy {
        framework_id: manifest.framework_id,
        profile_id,
        declared: autopilot.is_some(),
        policy: autopilot.unwrap_or_default(),
    })
}

struct ValidatedProfile {
    id: String,
    title: String,
    exe: String,
    sync: Option<SyncConfig>,
    autopilot: Option<AutopilotPolicy>,
}

struct ValidatedManifest {
    framework_id: String,
    framework_name: String,
    profiles: Vec<ValidatedProfile>,
}

/// Every check the framework manifest gets, whichever part of it a caller reads.
fn validate_framework_manifest(bytes: &[u8]) -> Result<ValidatedManifest, String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(format!(
            "{FRAMEWORK_MANIFEST} starts with a UTF-8 BOM (EF BB BF). Re-save as UTF-8 without BOM."
        ));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| format!("{FRAMEWORK_MANIFEST} must be valid UTF-8."))?;
    let doc = parse_manifest_toml(text)?;

    match doc.root.get("schema") {
        Some(TomlVal::Int(1)) => {}
        _ => return Err(format!("{FRAMEWORK_MANIFEST}: expected `schema = 1`.")),
    }
    for key in doc.root.keys() {
        if !ROOT_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "{FRAMEWORK_MANIFEST}: unsupported root key {key:?}."
            ));
        }
    }
    let framework_id = req_slug(&doc.root, "id")?;
    let framework_name = req_line(&doc.root, "name")?;

    let mut profiles: Vec<ValidatedProfile> = Vec::new();
    let mut all_ids: Vec<String> = Vec::new();
    for (idx, prof) in doc.profiles.iter().enumerate() {
        for key in prof.fields.keys() {
            if !PROFILE_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: unsupported profile key {key:?} in [[profiles]] #{idx}."
                ));
            }
        }
        let pid = req_slug(&prof.fields, "id")?;
        if all_ids.iter().any(|existing| existing == &pid) {
            return Err(format!(
                "{FRAMEWORK_MANIFEST}: duplicate profile id {pid:?}."
            ));
        }
        all_ids.push(pid.clone());
        let title = req_line(&prof.fields, "title")?;
        let exe_name = req_line(&prof.fields, "exe")?;
        if !valid_exe_name(&exe_name) {
            return Err(format!(
                "{FRAMEWORK_MANIFEST}: invalid exe basename {exe_name:?} on profile {pid:?}."
            ));
        }

        let sync_map = match (&prof.sync_section, prof.fields.get("sync")) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: profile {pid:?} defines both [profiles.sync] and inline sync."
                ));
            }
            (Some(map), None) => Some(map),
            (None, Some(TomlVal::InlineTable(map))) => Some(map),
            (None, Some(_)) => {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: profile {pid:?} `sync` must be a table."
                ));
            }
            (None, None) => None,
        };

        let sync = if let Some(sync_fields) = sync_map {
            for key in sync_fields.keys() {
                if !SYNC_KEYS.contains(&key.as_str()) {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: unsupported [profiles.sync] key {key:?} on profile {pid:?}."
                    ));
                }
            }
            let protocol = req_line(sync_fields, "protocol")?;
            let library = req_line(sync_fields, "library")?;
            let table_path = req_line(sync_fields, "table_path")?;
            let requirements = opt_line(sync_fields, "requirements")?;
            let branch_prefix = opt_line(sync_fields, "branch_prefix")?
                .unwrap_or_else(|| "sledgehammer".to_owned());
            let sync = SyncConfig {
                protocol,
                library,
                table_path,
                requirements,
                branch_prefix,
            };
            validate_sync_config(&sync)?;
            Some(sync)
        } else {
            None
        };

        let autopilot = match (&prof.autopilot_section, prof.fields.get("autopilot")) {
            (Some(_), Some(_)) => {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: profile {pid:?} defines both [profiles.autopilot] and inline autopilot."
                ));
            }
            (Some(map), None) | (None, Some(TomlVal::InlineTable(map))) => Some(
                AutopilotPolicy::from_section(&toml_table_to_json(map)).map_err(|e| {
                    format!("{FRAMEWORK_MANIFEST}: [profiles.autopilot] on profile {pid:?}: {e}")
                })?,
            ),
            (None, Some(_)) => {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: profile {pid:?} `autopilot` must be a table."
                ));
            }
            (None, None) => None,
        };

        profiles.push(ValidatedProfile {
            id: pid,
            title,
            exe: exe_name,
            sync,
            autopilot,
        });
    }

    Ok(ValidatedManifest {
        framework_id,
        framework_name,
        profiles,
    })
}

/// Resolves the framework sync checker executable for CLI usage without searching arbitrary `PATH`
/// binaries.
///
/// When `explicit_checker` is supplied, validates it exists as a regular file and canonicalizes it.
/// Otherwise checks `<current_exe_dir>/checkers/<framework_id><EXE_SUFFIX>` (matching Desktop's
/// installed layout).
///
/// # Errors
/// Returns an actionable error if no checker binary can be found or the supplied path is invalid.
pub fn resolve_cli_checker(
    framework_id: &str,
    explicit_checker: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = explicit_checker {
        let abs = std::path::absolute(path)
            .map_err(|e| format!("Invalid --checker path {}: {e}", path.display()))?;
        let meta = fs::metadata(&abs)
            .map_err(|e| format!("Checker binary not found ({}): {e}", abs.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "Checker path is not a regular file: {}",
                abs.display()
            ));
        }
        return fs::canonicalize(&abs)
            .map(strip_verbatim)
            .map_err(|e| format!("Cannot resolve checker {}: {e}", abs.display()));
    }

    if framework_id.is_empty()
        || !framework_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("Unsafe framework ID {framework_id:?}."));
    }
    if let Ok(self_exe) = std::env::current_exe() {
        if let Some(dir) = self_exe.parent() {
            let rel = Path::new("checkers")
                .join(format!("{framework_id}{}", std::env::consts::EXE_SUFFIX));
            if inventory::open_file(dir, &rel).is_ok() {
                return Ok(dir.join(rel));
            }
        }
    }

    Err(format!(
        "No installed checker found at checkers/{framework_id}{}. Pass --checker <path-to-framework-cli> (for example `fablex`).",
        std::env::consts::EXE_SUFFIX
    ))
}

/// Stage 1 (Core): Stages a verified portable package privately under `<project>/sync-stage/`,
/// invokes `checker_exe sync-preview --json ...`, confirms `table_path` in `checkout_root` was
/// not modified, independently hashes `candidate.json`, and validates every digest and diff field.
///
/// # Errors
/// Fails closed on overlapping directories, invalid profile/release/parent arguments, UTF-8 BOM
/// JSON, checker failures or timeouts, baseline mutations, digest mismatches, no-op diffs, or
/// failed `reverify_checker`.
pub fn preview_sync_with_checker<F>(
    req: &SyncPreviewRequest,
    checker_exe: &Path,
    checker_cwd: &Path,
    reverify_checker: F,
) -> Result<SyncPreview, String>
where
    F: Fn() -> Result<(), String>,
{
    let sync_cfg = &req.profile.sync;
    validate_sync_config(sync_cfg)?;
    if req.release == 0 {
        return Err("Sync release number must be at least 1.".into());
    }
    if (req.release > 1) != req.parent_package_dir.is_some() {
        return Err(if req.release > 1 {
            "Release 2+ requires the previous dist/package/ folder for parent manifest chaining."
                .into()
        } else {
            "Release 1 cannot specify a parent package folder.".into()
        });
    }

    let project_root = check_plain_dir(&req.project_root)?;
    let checkout_root = check_plain_dir(&req.checkout_root)?;
    if paths_overlap(&project_root, &checkout_root) {
        return Err(
            "The Sledgehammer project folder and linked framework checkout must be separate directories."
                .into(),
        );
    }

    let table_rel = validate_rel_json_path(&sync_cfg.table_path)?;
    let req_rel = sync_cfg
        .requirements
        .as_deref()
        .map(validate_rel_json_path)
        .transpose()?;

    // Read project metadata & goals digest.
    let project = Project::open(&project_root)?;
    let goals_bytes = read_bounded_plain(
        &project_root,
        Path::new(GOALS_FILE),
        MAX_TABLE_BYTES,
        "goals.json",
    )?;
    let goals_sha256 = file_sha256(&goals_bytes);

    // Verify selected EXE filename matches profile and hashes to project's build.
    let exe_abs = std::path::absolute(&req.exe_path)
        .map_err(|e| format!("Invalid EXE path {}: {e}", req.exe_path.display()))?;
    let exe_name = exe_abs
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Select a valid game executable.")?;
    if !exe_name.eq_ignore_ascii_case(&req.profile.exe) {
        return Err(format!(
            "Selected executable '{}' does not match profile executable '{}'.",
            exe_name, req.profile.exe
        ));
    }

    // Read & hash baseline table_path strictly inside the linked checkout (read-only).
    let (_, initial_baseline_sha256) = read_json_object_and_hash(
        &checkout_root,
        &table_rel,
        MAX_TABLE_BYTES,
        "baseline table",
    )?;
    if let Some(ref r) = req_rel {
        let _ = read_json_object_and_hash(
            &checkout_root,
            r,
            MAX_REQUIREMENTS_BYTES,
            "requirements file",
        )?;
    }

    // Create a unique private staging directory inside <project_root>/sync-stage/ (never in checkout!).
    let stage_parent = project_root.join("sync-stage");
    fs::create_dir_all(&stage_parent)
        .map_err(|e| format!("Cannot create private sync staging directory: {e}"))?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = STAGE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staged_dir = stage_parent.join(format!("r{}-{nanos}-{seq}", req.release));
    fs::create_dir(&staged_dir).map_err(|e| {
        format!(
            "Cannot create sync stage folder {}: {e}",
            staged_dir.display()
        )
    })?;

    // Stage verified portable package into staged_dir (deterministically re-verifies all Approved goals on EXE).
    let export_report = export_goal_bundle(&ExportOptions {
        project_dir: project_root.clone(),
        out_dir: staged_dir.clone(),
        exe_path: Some(exe_abs.clone()),
        library: Some(sync_cfg.library.clone()),
        release: req.release,
        parent_package_dir: req.parent_package_dir.clone(),
        include_sdk_rs: false,
        include_sdk_h: false,
        sign_key_path: None,
    })?;

    let staged_package_dir = staged_dir.join("dist").join("package");
    let staged_candidate_path = staged_dir.join("candidate.json");
    let baseline_abs = checkout_root.join(&table_rel);

    // Invoke checker with direct argv (never shell, no stdin/stderr, bounded stdout + timeout).
    let mut cmd = Command::new(checker_exe);
    cmd.current_dir(checker_cwd)
        .args(["sync-preview", "--json", "--exe"])
        .arg(&exe_abs)
        .arg("--baseline")
        .arg(&baseline_abs)
        .arg("--package")
        .arg(&staged_package_dir)
        .arg("--library")
        .arg(&sync_cfg.library)
        .arg("--manifest-sha256")
        .arg(&export_report.manifest_sha256)
        .arg("--out-candidate")
        .arg(&staged_candidate_path);
    if let Some(parent_dir) = &req.parent_package_dir {
        let parent_manifest = std::path::absolute(parent_dir.join("manifest.json"))
            .map_err(|e| format!("Invalid parent manifest path: {e}"))?;
        cmd.arg("--parent-manifest").arg(parent_manifest);
    }
    if let Some(ref r) = req_rel {
        cmd.arg("--requirements").arg(checkout_root.join(r));
    }
    if let Some(ref field_specs_sha256) = export_report.field_specs_sha256 {
        cmd.arg("--field-specs")
            .arg(staged_dir.join("dev").join("field-specs.json"))
            .arg("--field-specs-sha256")
            .arg(field_specs_sha256);
    }

    let stdout_bytes = invoke_checker(cmd)?;

    // TOCTOU guard: re-verify checker authorization after exit.
    reverify_checker()?;

    // Verify checkout baseline did NOT change during read-only preview!
    let (_, after_baseline_sha256) = read_json_object_and_hash(
        &checkout_root,
        &table_rel,
        MAX_TABLE_BYTES,
        "baseline table",
    )?;
    if after_baseline_sha256 != initial_baseline_sha256 {
        return Err(
            "Baseline table changed on disk during read-only sync preview. Sync aborted.".into(),
        );
    }

    // Independently read and hash the staged candidate JSON written into our private staging directory.
    let (_, actual_candidate_sha256) = read_json_object_and_hash(
        &staged_dir,
        Path::new("candidate.json"),
        MAX_TABLE_BYTES,
        "staged candidate table",
    )?;

    // Strictly validate the advisory JSON summary against every independently computed digest.
    let validated = validate_preview_response(
        &stdout_bytes,
        &req.profile,
        sync_cfg,
        &export_report,
        &initial_baseline_sha256,
        &actual_candidate_sha256,
    )?;

    if actual_candidate_sha256 == initial_baseline_sha256 {
        return Err(
            "Candidate table is identical to the current baseline; there are no changes to commit."
                .into(),
        );
    }

    let branch_name = format_sync_branch(
        &sync_cfg.branch_prefix,
        export_report.release,
        &export_report.manifest_sha256,
    )?;

    Ok(SyncPreview {
        framework_id: req.profile.framework_id.clone(),
        framework_name: req.profile.framework_name.clone(),
        library: sync_cfg.library.clone(),
        build: export_report.build,
        release: export_report.release,
        manifest_sha256: export_report.manifest_sha256,
        payload_sha256: export_report.payload_sha256,
        baseline_sha256: initial_baseline_sha256,
        candidate_sha256: actual_candidate_sha256,
        table_revision: validated.table_revision,
        min_reader: validated.min_reader,
        diff: validated.diff,
        warnings: validated.warnings,
        checkout_root,
        table_path: sync_cfg.table_path.clone(),
        branch_name,
        staged_dir,
        staged_candidate_path,
        project_revision: project.revision,
        goals_sha256,
    })
}

/// Persists a verified [`SyncPreview`] atomically to `<staged_dir>/preview.json` (UTF-8, no BOM)
/// so a separate CLI `goals sync-apply --preview <path>` step can re-verify and commit it.
///
/// # Errors
/// Returns an error if `preview.staged_dir` is invalid or serialization/atomic write fails.
pub fn save_preview_receipt(preview: &SyncPreview) -> Result<PathBuf, String> {
    let staged_dir = check_plain_dir(&preview.staged_dir)?;
    let receipt = SyncPreviewReceipt {
        schema: SYNC_RECEIPT_SCHEMA.to_owned(),
        protocol: SYNC_PROTOCOL.to_owned(),
        preview: preview.clone(),
    };
    let mut bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| format!("Failed serializing sync preview receipt: {e}"))?;
    bytes.push(b'\n');
    let path = staged_dir.join("preview.json");
    project::atomic(&path, &bytes)?;
    Ok(path)
}

/// Loads and validates a CLI sync preview receipt (`preview.json`), enforcing that the receipt
/// lives strictly inside `<project_root>/sync-stage/` and matches its own staging folder.
///
/// # Errors
/// Fails closed if `preview_path` escapes `<project_root>/sync-stage/`, uses symlinks, contains a
/// UTF-8 BOM, has an invalid schema/protocol, or points outside its own staging directory.
pub fn load_preview_receipt(
    project_root: &Path,
    preview_path: &Path,
) -> Result<SyncPreview, String> {
    let project_canon = check_plain_dir(project_root)?;
    let stage_root = check_plain_dir(&project_canon.join("sync-stage"))
        .map_err(|_| "No sync-stage directory exists in this project; run sync-preview first.")?;
    let abs_preview = std::path::absolute(preview_path)
        .map_err(|e| format!("Invalid --preview path {}: {e}", preview_path.display()))?;
    let canon_preview = fs::canonicalize(&abs_preview)
        .map(strip_verbatim)
        .map_err(|e| format!("Cannot open preview receipt {}: {e}", abs_preview.display()))?;
    let rel_from_stage = canon_preview.strip_prefix(&stage_root).map_err(|_| {
        "Preview receipt must live inside <project>/sync-stage/ created by sync-preview."
    })?;
    let bytes = read_bounded_plain(
        &stage_root,
        rel_from_stage,
        MAX_RECEIPT_BYTES,
        "sync preview receipt",
    )?;
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(
            "Sync preview receipt starts with a UTF-8 BOM (EF BB BF). Re-run sync-preview.".into(),
        );
    }
    let receipt: SyncPreviewReceipt = serde_json::from_slice(&bytes)
        .map_err(|e| format!("Invalid sync preview receipt JSON: {e}"))?;
    if receipt.schema != SYNC_RECEIPT_SCHEMA || receipt.protocol != SYNC_PROTOCOL {
        return Err(format!(
            "Unsupported sync preview receipt schema/protocol ({}, {}).",
            receipt.schema, receipt.protocol
        ));
    }
    let expected_staged_dir = canon_preview
        .parent()
        .ok_or("Invalid sync preview receipt directory.")?;
    let recorded_staged_dir = check_plain_dir(&receipt.preview.staged_dir)?;
    if recorded_staged_dir != expected_staged_dir {
        return Err(
            "Sync preview receipt staged_dir does not match its containing sync-stage folder."
                .into(),
        );
    }
    Ok(receipt.preview)
}

/// Stage 2 (Branch-Only Approved Commit): Re-verifies every precondition, creates a brand-new
/// local branch `<branch_prefix>/r<release>-<manifest8>` (never `main`), writes ONLY `table_path`
/// from the verified staged candidate JSON, and commits locally (never pushes).
///
/// # Errors
/// Fails closed (rolling back any partial branch/write) on unsafe branch names, overlapping paths,
/// changed `goals.json`/project revision/baseline/candidate digests, dirty git worktrees, existing
/// target branches, or git commit failures.
pub fn apply_sync(project_root: &Path, preview: &SyncPreview) -> Result<SyncApplied, String> {
    validate_branch_name(&preview.branch_name)?;
    let table_rel = validate_rel_json_path(&preview.table_path)?;
    let project_root = check_plain_dir(project_root)?;
    let checkout_root = check_plain_dir(&preview.checkout_root)?;
    if paths_overlap(&project_root, &checkout_root) {
        return Err(
            "The Sledgehammer project folder and linked framework checkout must be separate directories."
                .into(),
        );
    }

    // Re-verify project revision & goals.json have not changed since preview.
    let project = Project::open(&project_root)?;
    if project.revision != preview.project_revision {
        return Err("Project revision changed after sync preview. Run Preview again first.".into());
    }
    let goals_bytes = read_bounded_plain(
        &project_root,
        Path::new(GOALS_FILE),
        MAX_TABLE_BYTES,
        "goals.json",
    )?;
    if file_sha256(&goals_bytes) != preview.goals_sha256 {
        return Err(
            "Goal catalog changed after sync preview. Run Preview Framework Sync again first."
                .into(),
        );
    }

    // Re-verify baseline table_path on disk still matches preview.baseline_sha256.
    let (_, current_baseline_sha) = read_json_object_and_hash(
        &checkout_root,
        &table_rel,
        MAX_TABLE_BYTES,
        "baseline table",
    )?;
    if current_baseline_sha != preview.baseline_sha256 {
        return Err(
            "Baseline table changed on disk after sync preview. Run Preview again before committing."
                .into(),
        );
    }

    // Re-verify staged candidate JSON still matches preview.candidate_sha256 and lives inside staged_dir.
    let staged_dir = check_plain_dir(&preview.staged_dir)?;
    if !staged_dir.starts_with(&project_root) {
        return Err(
            "Staged sync folder must remain inside Sledgehammer's private project directory."
                .into(),
        );
    }
    let (candidate_bytes, current_candidate_sha) = read_json_object_and_hash(
        &staged_dir,
        Path::new("candidate.json"),
        MAX_TABLE_BYTES,
        "staged candidate table",
    )?;
    if current_candidate_sha != preview.candidate_sha256 {
        return Err(
            "Staged candidate table changed after sync preview. Run Preview again before committing."
                .into(),
        );
    }

    // Verify git worktree root, clean working tree, existing HEAD, and unused target branch.
    let inside = run_git(&checkout_root, &["rev-parse", "--is-inside-work-tree"])?;
    if inside.trim() != "true" {
        return Err("Linked framework folder is not a git repository.".into());
    }
    let toplevel = run_git(&checkout_root, &["rev-parse", "--show-toplevel"])?;
    let toplevel_canon = check_plain_dir(Path::new(toplevel.trim()))?;
    if toplevel_canon != checkout_root {
        return Err(format!(
            "Linked folder must be the git repository root ({}), not a subdirectory.",
            toplevel_canon.display()
        ));
    }
    let orig_head_sha = run_git(&checkout_root, &["rev-parse", "--verify", "HEAD"])
        .map_err(|_| "Linked git repository has no commits yet (missing HEAD).")?
        .trim()
        .to_owned();
    let orig_branch = run_git(
        &checkout_root,
        &["symbolic-ref", "--quiet", "--short", "HEAD"],
    )
    .ok()
    .map(|s| s.trim().to_owned())
    .filter(|s| !s.is_empty());

    let status_before = run_git(
        &checkout_root,
        &["status", "--porcelain", "--untracked-files=all"],
    )?;
    if !status_before.trim().is_empty() {
        return Err(
            "Linked framework checkout has uncommitted or untracked changes. Clean or stash it before syncing."
                .into(),
        );
    }

    let ref_name = format!("refs/heads/{}", preview.branch_name);
    if git_succeeds(
        &checkout_root,
        &["show-ref", "--verify", "--quiet", &ref_name],
    ) {
        return Err(format!(
            "Branch '{}' already exists in the linked checkout. Delete it or increment the release number.",
            preview.branch_name
        ));
    }

    // Create the new branch from HEAD (NEVER commit to main!).
    run_git(&checkout_root, &["checkout", "-b", &preview.branch_name])?;

    let rollback = |err: String| -> String {
        let _ = run_git(&checkout_root, &["reset", "--hard", &orig_head_sha]);
        if let Some(ref b) = orig_branch {
            let _ = run_git(&checkout_root, &["checkout", b]);
        } else {
            let _ = run_git(&checkout_root, &["checkout", "--detach", &orig_head_sha]);
        }
        let _ = run_git(&checkout_root, &["branch", "-D", &preview.branch_name]);
        err
    };

    // Re-check destination is still a non-symlink file inside checkout_root, then atomically replace ONLY table_path.
    if let Err(e) = write_verified_table(&checkout_root, &table_rel, &candidate_bytes) {
        return Err(rollback(e));
    }

    // Confirm written file matches candidate_sha256 exactly.
    match read_json_object_and_hash(&checkout_root, &table_rel, MAX_TABLE_BYTES, "written table") {
        Ok((_, written_sha)) if written_sha == preview.candidate_sha256 => {}
        Ok(_) => {
            return Err(rollback(
                "Written table digest mismatch after copy. Rolled back branch.".into(),
            ));
        }
        Err(e) => return Err(rollback(e)),
    }

    // Stage ONLY table_path and verify nothing else is staged.
    if let Err(e) = run_git(&checkout_root, &["add", "--", &preview.table_path]) {
        return Err(rollback(e));
    }
    let staged_files = match run_git(
        &checkout_root,
        &[
            "-c",
            "core.quotepath=false",
            "diff",
            "--cached",
            "--name-only",
        ],
    ) {
        Ok(out) => out,
        Err(e) => return Err(rollback(e)),
    };
    let staged_list: Vec<&str> = staged_files
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if staged_list != [preview.table_path.as_str()] {
        return Err(rollback(format!(
            "Refusing commit: unexpected staged files ({staged_list:?})."
        )));
    }

    let manifest8 = &preview.manifest_sha256[..8];
    let commit_msg = format!(
        "chore(addrlib): sync {} r{} ({manifest8})\n\nSynced by Sledgehammer via {SYNC_PROTOCOL}.\nManifest SHA-256: {}\nCandidate SHA-256: {}",
        preview.library, preview.release, preview.manifest_sha256, preview.candidate_sha256
    );
    if let Err(e) = run_git(
        &checkout_root,
        &[
            "commit",
            "--only",
            "-m",
            &commit_msg,
            "--",
            &preview.table_path,
        ],
    ) {
        return Err(rollback(format!(
            "Could not create local git commit (check git user.name / user.email): {e}"
        )));
    }

    let commit_sha = run_git(&checkout_root, &["rev-parse", "HEAD"])?
        .trim()
        .to_owned();
    let status_after = run_git(
        &checkout_root,
        &["status", "--porcelain", "--untracked-files=all"],
    )?;
    if !status_after.trim().is_empty() {
        return Err("Commit succeeded, but unexpected files remain in the linked checkout.".into());
    }

    Ok(SyncApplied {
        branch: preview.branch_name.clone(),
        commit_sha,
        checkout_root,
        table_path: preview.table_path.clone(),
        candidate_sha256: preview.candidate_sha256.clone(),
        library: preview.library.clone(),
        release: preview.release,
    })
}

struct ValidatedSummary {
    table_revision: Option<u32>,
    min_reader: Option<u32>,
    diff: SyncDiff,
    warnings: Vec<String>,
}

fn validate_preview_response(
    bytes: &[u8],
    profile: &SyncProfile,
    sync_cfg: &SyncConfig,
    export: &ExportReport,
    expected_baseline_sha256: &str,
    expected_candidate_sha256: &str,
) -> Result<ValidatedSummary, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| INVALID_PREVIEW_MSG)?;
    let obj = value.as_object().ok_or(INVALID_PREVIEW_MSG)?;
    if let Some(unknown) = obj
        .keys()
        .find(|k| !ALLOWED_PREVIEW_KEYS.contains(&k.as_str()))
    {
        return Err(format!(
            "Sync preview returned unexpected field {unknown:?}."
        ));
    }

    let req_str = |key: &str| -> Result<&str, String> {
        obj.get(key)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Sync preview missing string field {key:?}."))
    };

    if req_str("schema")? != SYNC_PREVIEW_SCHEMA {
        return Err(format!(
            "Unexpected sync preview schema (expected {SYNC_PREVIEW_SCHEMA})."
        ));
    }
    if req_str("protocol")? != SYNC_PROTOCOL {
        return Err(format!(
            "Unexpected sync preview protocol (expected {SYNC_PROTOCOL})."
        ));
    }
    if req_str("framework")? != profile.framework_id {
        return Err("Sync preview framework ID does not match the active profile.".into());
    }
    if req_str("library")? != sync_cfg.library {
        return Err("Sync preview library does not match [profiles.sync].library.".into());
    }
    if req_str("build")? != export.build {
        return Err("Sync preview build SHA-256 does not match the staged package.".into());
    }
    let release = obj
        .get("release")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("Sync preview missing valid release number.")?;
    if release != export.release {
        return Err("Sync preview release number does not match the staged package.".into());
    }
    if req_str("manifest_sha256")? != export.manifest_sha256 {
        return Err("Sync preview manifest_sha256 does not match the staged package.".into());
    }
    if req_str("payload_sha256")? != export.payload_sha256 {
        return Err("Sync preview payload_sha256 does not match the staged package.".into());
    }
    if req_str("baseline_sha256")? != expected_baseline_sha256 {
        return Err(
            "Sync preview baseline_sha256 does not match the baseline table read from disk.".into(),
        );
    }
    let claimed_candidate = req_str("candidate_sha256")?;
    if !is_valid_sha256(claimed_candidate) || claimed_candidate != expected_candidate_sha256 {
        return Err(
            "Candidate SHA-256 mismatch: staged candidate file differs from checker preview digest."
                .into(),
        );
    }

    let table_revision = match obj.get("table_revision") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .filter(|n| (1..=u64::from(u32::MAX)).contains(n))
                .ok_or("Sync preview returned invalid table_revision.")?;
            Some(n as u32)
        }
    };
    let min_reader = match obj.get("min_reader") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let n = v
                .as_u64()
                .filter(|n| matches!(n, 1 | 2))
                .ok_or("Sync preview returned unsupported min_reader (expected 1 or 2).")?;
            Some(n as u32)
        }
    };

    let diff_obj = obj
        .get("diff")
        .and_then(Value::as_object)
        .ok_or("Sync preview missing diff object.")?;
    if let Some(unknown) = diff_obj
        .keys()
        .find(|k| !ALLOWED_DIFF_KEYS.contains(&k.as_str()))
    {
        return Err(format!("Sync preview diff has unexpected key {unknown:?}."));
    }

    let mut seen_keys = BTreeSet::new();
    let mut read_bucket = |key: &str, required: bool| -> Result<Vec<String>, String> {
        let Some(item) = diff_obj.get(key) else {
            if required {
                return Err(format!("Sync preview diff missing required array {key:?}."));
            }
            return Ok(Vec::new());
        };
        let arr = item
            .as_array()
            .ok_or_else(|| format!("Sync preview diff.{key} must be an array."))?;
        let mut out = Vec::with_capacity(arr.len());
        for entry in arr {
            let sym = entry
                .as_str()
                .filter(|s| is_safe_line(s, 128))
                .ok_or_else(|| format!("Invalid symbol name in sync preview diff.{key}."))?;
            if seen_keys.len() >= MAX_DIFF_KEYS {
                return Err("Sync preview diff exceeds maximum symbol limit.".into());
            }
            if !seen_keys.insert(sym.to_owned()) {
                return Err(format!(
                    "Duplicate or conflicting symbol {sym:?} in sync preview diff."
                ));
            }
            out.push(sym.to_owned());
        }
        Ok(out)
    };

    let diff = SyncDiff {
        added: read_bucket("added", true)?,
        moved: read_bucket("moved", true)?,
        restored: read_bucket("restored", true)?,
        held: read_bucket("held", true)?,
        unchanged: read_bucket("unchanged", false)?,
    };

    if !diff.held.is_empty() && min_reader == Some(1) {
        return Err(
            "Sync preview has held symbols but declared min_reader = 1 (expected 2).".into(),
        );
    }

    let warnings = match obj.get("warnings") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let arr = v
                .as_array()
                .filter(|a| a.len() <= MAX_WARNINGS)
                .ok_or("Sync preview warnings must be a bounded array.")?;
            arr.iter()
                .map(|w| {
                    w.as_str()
                        .filter(|s| is_safe_line(s, 256))
                        .map(str::to_owned)
                        .ok_or_else(|| "Invalid warning string in sync preview.".to_owned())
                })
                .collect::<Result<Vec<_>, _>>()?
        }
    };

    Ok(ValidatedSummary {
        table_revision,
        min_reader,
        diff,
        warnings,
    })
}

fn validate_branch_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 96
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.ends_with('.')
        || name.contains("..")
        || name.contains("//")
        || name.contains("@{")
        || !name.contains('/')
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "main" | "master" | "head"
        )
    {
        return Err(format!("Refusing unsafe target git branch name {name:?}."));
    }
    if !name.split('/').all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && !seg.ends_with('.')
            && !seg.to_ascii_lowercase().ends_with(".lock")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }) {
        return Err(format!("Invalid characters in target git branch {name:?}."));
    }
    Ok(())
}

fn validate_rel_json_path(rel: &str) -> Result<PathBuf, String> {
    let parts: Vec<&str> = rel.split('/').collect();
    if parts.is_empty() || parts.len() > 12 {
        return Err(format!("Invalid relative JSON path {rel:?}."));
    }
    let mut out = PathBuf::new();
    for part in &parts {
        if !valid_basename(part) {
            return Err(format!("Unsafe relative path component in {rel:?}."));
        }
        out.push(part);
    }
    if !parts
        .last()
        .is_some_and(|leaf| leaf.to_ascii_lowercase().ends_with(".json"))
    {
        return Err(format!("Expected a .json relative path, got {rel:?}."));
    }
    Ok(out)
}

fn is_safe_line(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.trim() == s
        && !s.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn valid_basename(s: &str) -> bool {
    let stem = s
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_lowercase();
    let numbered = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"));
    is_safe_line(s, 128)
        && !s.ends_with('.')
        && !s.starts_with('.')
        && !s.contains(['/', '\\', ':', '<', '>', '|', '?', '*', '"'])
        && !matches!(
            stem.as_str(),
            "con" | "prn" | "aux" | "nul" | "clock$" | "conin$" | "conout$"
        )
        && !numbered.is_some_and(|n| {
            matches!(n, "¹" | "²" | "³") || (n.len() == 1 && n.as_bytes()[0].is_ascii_digit())
        })
}

fn valid_exe_name(name: &str) -> bool {
    valid_basename(name) && name.to_ascii_lowercase().ends_with(".exe")
}

fn valid_library_id(s: &str) -> bool {
    is_safe_line(s, 128)
        && s.split('.').all(|part| {
            !part.is_empty()
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

fn valid_branch_prefix(s: &str) -> bool {
    if !is_safe_line(s, 64)
        || s.contains("..")
        || s.contains("@{")
        || matches!(
            s.to_ascii_lowercase().as_str(),
            "main" | "master" | "head" | "origin"
        )
    {
        return false;
    }
    let parts: Vec<&str> = s.split('/').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|seg| {
        !seg.is_empty()
            && seg.as_bytes()[0].is_ascii_alphanumeric()
            && !seg.ends_with('.')
            && !seg.to_ascii_lowercase().ends_with(".lock")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            if let Some(rest) = raw.strip_prefix(r"\\?\") {
                if !rest.starts_with("UNC\\") {
                    return PathBuf::from(rest);
                }
            }
        }
    }
    path
}

fn check_plain_dir(path: &Path) -> Result<PathBuf, String> {
    let abs = std::path::absolute(path)
        .map_err(|e| format!("Invalid directory {}: {e}", path.display()))?;
    let meta = fs::symlink_metadata(&abs)
        .map_err(|_| format!("Directory does not exist: {}", abs.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Expected a local directory without links: {}",
            abs.display()
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(format!(
                "Refusing reparse point directory: {}",
                abs.display()
            ));
        }
    }
    fs::canonicalize(&abs)
        .map(strip_verbatim)
        .map_err(|e| format!("Cannot resolve {}: {e}", abs.display()))
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let a = fs::canonicalize(a)
        .map(strip_verbatim)
        .unwrap_or_else(|_| a.to_path_buf());
    let b = fs::canonicalize(b)
        .map(strip_verbatim)
        .unwrap_or_else(|_| b.to_path_buf());
    a == b || a.starts_with(&b) || b.starts_with(&a)
}

fn read_bounded_plain(root: &Path, rel: &Path, limit: u64, label: &str) -> Result<Vec<u8>, String> {
    let file = inventory::open_file(root, rel)
        .map_err(|e| format!("Cannot open {label} ({}): {e}", rel.display()))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("Cannot read {label} ({}): {e}", rel.display()))?;
    if bytes.is_empty() {
        return Err(format!("{label} ({}) is empty.", rel.display()));
    }
    if bytes.len() as u64 > limit {
        return Err(format!(
            "{label} ({}) exceeds the {} MiB safety limit.",
            rel.display(),
            limit >> 20
        ));
    }
    Ok(bytes)
}

fn read_json_object_and_hash(
    root: &Path,
    rel: &Path,
    limit: u64,
    label: &str,
) -> Result<(Vec<u8>, String), String> {
    let bytes = read_bounded_plain(root, rel, limit, label)?;
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(format!(
            "{label} ({}) starts with a UTF-8 BOM (EF BB BF). Re-save it as UTF-8 without BOM (avoid Windows PowerShell 5.1 Set-Content -Encoding UTF8).",
            rel.display()
        ));
    }
    let parsed: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{label} ({}) is not valid JSON: {e}", rel.display()))?;
    if !parsed.is_object() {
        return Err(format!(
            "{label} ({}) must be a JSON object.",
            rel.display()
        ));
    }
    let sha = file_sha256(&bytes);
    Ok((bytes, sha))
}

fn invoke_checker(mut cmd: Command) -> Result<Vec<u8>, String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Could not launch framework sync checker: {e}"))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_PREVIEW_STDOUT + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => {
                return Err(format!(
                    "Framework sync checker refused this package (exit code {}). Verify your goals, build, and baseline table.",
                    status.code().unwrap_or(-1)
                ));
            }
            Ok(Some(_)) if reader.is_finished() => break,
            Ok(_) if start.elapsed() < Duration::from_secs(CHECKER_TIMEOUT_SECS) => {
                thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(
                    "The framework sync checker stopped responding. Check the installation and retry."
                        .into(),
                );
            }
        }
    }
    reader
        .join()
        .ok()
        .and_then(Result::ok)
        .filter(|b| b.len() <= MAX_PREVIEW_STDOUT as usize)
        .ok_or_else(|| INVALID_PREVIEW_MSG.into())
}

fn write_verified_table(
    checkout_root: &Path,
    table_rel: &Path,
    candidate_bytes: &[u8],
) -> Result<(), String> {
    // Reject symlinks/reparse points along every component of table_rel.
    let _ = inventory::open_file(checkout_root, table_rel)
        .map_err(|e| format!("Cannot verify destination table path: {e}"))?;
    let target = checkout_root.join(table_rel);
    let parent = target
        .parent()
        .ok_or("Invalid destination table parent directory.")?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("Invalid destination table filename.")?;
    let tmp_name = format!(".{file_name}.sledgehammer-sync.{}.tmp", std::process::id());
    let tmp_path = parent.join(tmp_name);
    fs::write(&tmp_path, candidate_bytes)
        .map_err(|e| format!("Failed writing staged candidate bytes: {e}"))?;
    if let Err(e) = fs::rename(&tmp_path, &target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed replacing {} with verified candidate: {e}",
            target.display()
        ));
    }
    Ok(())
}

fn git_command(cwd: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd.current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn git_succeeds(cwd: &Path, args: &[&str]) -> bool {
    git_command(cwd, args)
        .output()
        .is_ok_and(|out| out.status.success())
}

fn run_git(cwd: &Path, args: &[&str]) -> Result<String, String> {
    let output = git_command(cwd, args)
        .output()
        .map_err(|e| format!("Could not run git ({}): {e}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let detail = if stderr.is_empty() {
            format!("exit code {}", output.status.code().unwrap_or(-1))
        } else {
            stderr.chars().take(240).collect()
        };
        return Err(format!("git {} failed: {detail}", args.join(" ")));
    }
    String::from_utf8(output.stdout).map_err(|_| "git produced non-UTF-8 output.".into())
}

// ---------------------------------------------------------------------------
// Strict, dependency-free TOML parser for `sledgehammer.toml` (`schema = 1`).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum TomlVal {
    Str(String),
    Int(i64),
    /// Only inside `[profiles.autopilot]` (and an inline `autopilot = { ... }`).
    Float(f64),
    Bool(bool),
    Array(Vec<TomlVal>),
    InlineTable(BTreeMap<String, TomlVal>),
}

#[derive(Default)]
struct ParsedProfile {
    fields: BTreeMap<String, TomlVal>,
    sync_section: Option<BTreeMap<String, TomlVal>>,
    autopilot_section: Option<BTreeMap<String, TomlVal>>,
}

#[derive(Default)]
struct ParsedManifest {
    root: BTreeMap<String, TomlVal>,
    profiles: Vec<ParsedProfile>,
}

enum Section {
    Root,
    Profile,
    ProfileSync,
    ProfileAutopilot,
}

/// Converts a parsed table to JSON for typed, strict deserialization.
fn toml_table_to_json(map: &BTreeMap<String, TomlVal>) -> Value {
    Value::Object(
        map.iter()
            .map(|(k, v)| (k.clone(), toml_to_json(v)))
            .collect(),
    )
}

fn toml_to_json(val: &TomlVal) -> Value {
    match val {
        TomlVal::Str(s) => Value::String(s.clone()),
        TomlVal::Int(i) => Value::from(*i),
        TomlVal::Float(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
        TomlVal::Bool(b) => Value::Bool(*b),
        TomlVal::Array(items) => Value::Array(items.iter().map(toml_to_json).collect()),
        TomlVal::InlineTable(map) => toml_table_to_json(map),
    }
}

fn req_line(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<String, String> {
    match map.get(key) {
        Some(TomlVal::Str(s)) if is_safe_line(s, 256) => Ok(s.clone()),
        _ => Err(format!(
            "{FRAMEWORK_MANIFEST}: expected a single non-empty string for {key:?}."
        )),
    }
}

fn opt_line(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<Option<String>, String> {
    match map.get(key) {
        None => Ok(None),
        Some(TomlVal::Str(s)) if is_safe_line(s, 256) => Ok(Some(s.clone())),
        _ => Err(format!(
            "{FRAMEWORK_MANIFEST}: expected a single non-empty string for {key:?}."
        )),
    }
}

fn req_slug(map: &BTreeMap<String, TomlVal>, key: &str) -> Result<String, String> {
    let s = req_line(map, key)?;
    if !valid_basename(&s)
        || s.len() > 64
        || s == "custom"
        || !s.as_bytes()[0].is_ascii_alphanumeric()
        || !s
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(format!(
            "{FRAMEWORK_MANIFEST}: invalid or reserved {key} {s:?}."
        ));
    }
    Ok(s)
}

fn parse_manifest_toml(input: &str) -> Result<ParsedManifest, String> {
    let mut out = ParsedManifest::default();
    let mut section = Section::Root;
    let lines: Vec<&str> = input.lines().collect();
    let mut idx = 0usize;

    while idx < lines.len() {
        let cleaned = strip_toml_comment(lines[idx]).trim();
        idx += 1;
        if cleaned.is_empty() {
            continue;
        }
        if cleaned.starts_with("[[") && cleaned.ends_with("]]") {
            let name = cleaned[2..cleaned.len() - 2].trim();
            if name != "profiles" {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: unsupported array section [[{name}]]."
                ));
            }
            out.profiles.push(ParsedProfile::default());
            section = Section::Profile;
            continue;
        }
        if cleaned.starts_with('[') && cleaned.ends_with(']') {
            let name = cleaned[1..cleaned.len() - 1].trim();
            if name == "profiles.sync" {
                let Some(last) = out.profiles.last_mut() else {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: [profiles.sync] must follow a [[profiles]] section."
                    ));
                };
                if last.sync_section.is_some() {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: duplicate [profiles.sync] on the same profile."
                    ));
                }
                last.sync_section = Some(BTreeMap::new());
                section = Section::ProfileSync;
                continue;
            }
            if name == "profiles.autopilot" {
                let Some(last) = out.profiles.last_mut() else {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: [profiles.autopilot] must follow a [[profiles]] section."
                    ));
                };
                if last.autopilot_section.is_some() {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: duplicate [profiles.autopilot] on the same profile."
                    ));
                }
                last.autopilot_section = Some(BTreeMap::new());
                section = Section::ProfileAutopilot;
                continue;
            }
            return Err(format!(
                "{FRAMEWORK_MANIFEST}: unsupported section [{name}]."
            ));
        }

        let (raw_key, raw_rhs) = cleaned
            .split_once('=')
            .ok_or_else(|| format!("{FRAMEWORK_MANIFEST}: malformed line {cleaned:?}."))?;
        let key = raw_key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(format!("{FRAMEWORK_MANIFEST}: invalid key {key:?}."));
        }

        let mut rhs = raw_rhs.trim().to_owned();
        while !delimiters_balanced(&rhs) {
            if idx >= lines.len() {
                return Err(format!(
                    "{FRAMEWORK_MANIFEST}: unterminated value for key {key:?}."
                ));
            }
            let next = strip_toml_comment(lines[idx]).trim();
            idx += 1;
            if !next.is_empty() {
                rhs.push(' ');
                rhs.push_str(next);
            }
        }

        // Floats appear only in the Autopilot policy (`breadth_wrong_rate_ceiling`).
        let floats = match section {
            Section::ProfileAutopilot => true,
            Section::Profile => key == "autopilot",
            Section::Root | Section::ProfileSync => false,
        };
        let val = parse_toml_value(&rhs, floats)?;
        let target_map = match section {
            Section::Root => &mut out.root,
            Section::Profile => &mut out.profiles.last_mut().expect("profile active").fields,
            Section::ProfileSync => out
                .profiles
                .last_mut()
                .expect("profile active")
                .sync_section
                .as_mut()
                .expect("sync section active"),
            Section::ProfileAutopilot => out
                .profiles
                .last_mut()
                .expect("profile active")
                .autopilot_section
                .as_mut()
                .expect("autopilot section active"),
        };
        if target_map.insert(key.to_owned(), val).is_some() {
            return Err(format!("{FRAMEWORK_MANIFEST}: duplicate key {key:?}."));
        }
    }

    Ok(out)
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' => return &line[..i],
                _ => {}
            }
        }
    }
    line
}

fn delimiters_balanced(raw: &str) -> bool {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut brackets = 0i32;
    let mut braces = 0i32;
    for b in raw.bytes() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' => brackets += 1,
                b']' => brackets -= 1,
                b'{' => braces += 1,
                b'}' => braces -= 1,
                _ => {}
            }
        }
    }
    !in_double && !in_single && brackets <= 0 && braces <= 0
}

fn parse_toml_value(raw: &str, floats: bool) -> Result<TomlVal, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("{FRAMEWORK_MANIFEST}: empty TOML value."));
    }
    if s.starts_with('"') {
        return parse_double_quoted(s).map(TomlVal::Str);
    }
    if s.starts_with('\'') {
        if s.len() >= 2 && s.ends_with('\'') && !s[1..s.len() - 1].contains('\'') {
            return Ok(TomlVal::Str(s[1..s.len() - 1].to_owned()));
        }
        return Err(format!(
            "{FRAMEWORK_MANIFEST}: malformed literal string {s:?}."
        ));
    }
    if s == "true" || s == "false" {
        return Ok(TomlVal::Bool(s == "true"));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = s[1..s.len() - 1].trim();
        let mut items = Vec::new();
        if !inner.is_empty() {
            for part in split_top_level_commas(inner)? {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    items.push(parse_toml_value(trimmed, floats)?);
                }
            }
        }
        return Ok(TomlVal::Array(items));
    }
    if s.starts_with('{') && s.ends_with('}') {
        let inner = s[1..s.len() - 1].trim();
        let mut map = BTreeMap::new();
        if !inner.is_empty() {
            for part in split_top_level_commas(inner)? {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (k, v) = trimmed.split_once('=').ok_or_else(|| {
                    format!("{FRAMEWORK_MANIFEST}: malformed inline table entry {trimmed:?}.")
                })?;
                let key = k.trim();
                if map
                    .insert(key.to_owned(), parse_toml_value(v, floats)?)
                    .is_some()
                {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: duplicate inline table key {key:?}."
                    ));
                }
            }
        }
        return Ok(TomlVal::InlineTable(map));
    }
    if floats {
        if let Some(f) = parse_toml_float(s) {
            return Ok(TomlVal::Float(f));
        }
    }
    s.replace('_', "")
        .parse::<i64>()
        .map(TomlVal::Int)
        .map_err(|_| format!("{FRAMEWORK_MANIFEST}: unsupported TOML value {s:?}."))
}

/// A finite TOML float with a fraction or an exponent (`0.01`, `1e-3`, `-2.5E2`); `None`
/// for anything else, integers included.
fn parse_toml_float(s: &str) -> Option<f64> {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (mantissa, exponent) = match digits.find(['e', 'E']) {
        Some(at) => (&digits[..at], Some(&digits[at + 1..])),
        None => (digits, None),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    let number = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit() || b == b'_')
            && part.as_bytes()[0].is_ascii_digit()
            && part.as_bytes()[part.len() - 1].is_ascii_digit()
            && !part.contains("__")
    };
    let exponent_ok = exponent.is_none_or(|e| number(e.strip_prefix(['+', '-']).unwrap_or(e)));
    if frac_part.is_none() && exponent.is_none() {
        return None;
    }
    if !number(int_part) || !frac_part.is_none_or(number) || !exponent_ok {
        return None;
    }
    s.replace('_', "")
        .parse::<f64>()
        .ok()
        .filter(|f| f.is_finite())
}

fn parse_double_quoted(raw: &str) -> Result<String, String> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(format!("{FRAMEWORK_MANIFEST}: malformed string {raw:?}."));
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                other => {
                    return Err(format!(
                        "{FRAMEWORK_MANIFEST}: unsupported string escape \\{other:?}."
                    ));
                }
            }
        } else if c == '"' {
            return Err(format!(
                "{FRAMEWORK_MANIFEST}: unescaped quote in string {raw:?}."
            ));
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn split_top_level_commas(input: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut depth = 0i32;

    for (i, b) in input.bytes().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    parts.push(&input[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
    }
    if in_double || in_single || depth != 0 {
        return Err(format!("{FRAMEWORK_MANIFEST}: unbalanced delimiters."));
    }
    parts.push(&input[start..]);
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fable_style_manifest_and_rejects_bom_or_unknown_keys() {
        let toml = r#"
schema = 1
id = "mini-ext"
name = "Mini EXT"
licenses = ["LICENSE", "LICENSE-MPL-2.0"]
notice = "Synthetic framework metadata."

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"
theme = "forest"
provisional = true
directions = "run-directions/mini-rpg.json"
engine_pack = "engine-packs/mini-engine.json"
diagnostics = "doctor-v1"

[profiles.sync]
protocol = "package-sync-v1"
library = "minirpg.core"
table_path = "data/addrlib/minirpg-ids.json"
branch_prefix = "sledgehammer"
"#;
        let profile = parse_framework_sync_profile_bytes(toml.as_bytes(), None).unwrap();
        assert_eq!(profile.framework_id, "mini-ext");
        assert_eq!(profile.profile_id, "mini-rpg");
        assert_eq!(profile.exe, "MiniRpg.exe");
        assert_eq!(profile.sync.library, "minirpg.core");
        assert_eq!(profile.sync.table_path, "data/addrlib/minirpg-ids.json");
        assert_eq!(profile.sync.branch_prefix, "sledgehammer");

        // UTF-8 BOM rejected cleanly.
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(toml.as_bytes());
        assert!(parse_framework_sync_profile_bytes(&with_bom, None)
            .unwrap_err()
            .contains("UTF-8 BOM"));

        // Unknown sync key rejected cleanly.
        let bad_key = format!("{toml}\nunknown_flag = \"nope\"\n");
        assert!(parse_framework_sync_profile_bytes(bad_key.as_bytes(), None).is_err());

        // Manifest without [profiles.sync] fails closed.
        let no_sync = r#"
schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"
"#;
        assert!(parse_framework_sync_profile_bytes(no_sync.as_bytes(), None)
            .unwrap_err()
            .contains("[profiles.sync]"));
    }

    #[test]
    fn ambiguous_multi_profile_manifest_requires_explicit_profile_flag() {
        let toml = r#"
schema = 1
id = "multi-ext"
name = "Multi EXT"

[[profiles]]
id = "alpha"
title = "Alpha"
exe = "Alpha.exe"
sync = { protocol = "package-sync-v1", library = "multi.alpha", table_path = "data/alpha.json" }

[[profiles]]
id = "beta"
title = "Beta"
exe = "Beta.exe"
[profiles.sync]
protocol = "package-sync-v1"
library = "multi.beta"
table_path = "data/beta.json"
"#;
        let err = parse_framework_sync_profile_bytes(toml.as_bytes(), None).unwrap_err();
        assert!(err.contains("--profile"), "{err}");

        let beta = parse_framework_sync_profile_bytes(toml.as_bytes(), Some("beta")).unwrap();
        assert_eq!(beta.sync.library, "multi.beta");
        assert_eq!(beta.sync.branch_prefix, "sledgehammer");
    }

    const AUTOPILOT_MANIFEST: &str = r#"
schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"

[profiles.sync]
protocol = "package-sync-v1"
library = "minirpg.core"
table_path = "data/addrlib/minirpg-ids.json"

[profiles.autopilot]
schema = "sledgehammer.autopilot-policy/1"
model_may_approve = ["breadth", "patch_carry"] # contract stays with the owner
contract_after_clean_runs = 4
carry_on_patch = "off"
flag_without_semantic_road = true
max_road_error_ppm = 1_000
breadth_wrong_rate_ceiling = 0.005
consent_ceiling = "ask"
"#;

    #[test]
    fn autopilot_section_keeps_the_sync_profile_and_parses_strictly() {
        use crate::policy::{ApprovalTier, CarryOnPatch, ConsentCeiling};

        // The sync profile is unchanged by the new section.
        let sync = parse_framework_sync_profile_bytes(AUTOPILOT_MANIFEST.as_bytes(), None).unwrap();
        assert_eq!(sync.profile_id, "mini-rpg");
        assert_eq!(sync.sync.library, "minirpg.core");

        let got =
            parse_framework_autopilot_policy_bytes(AUTOPILOT_MANIFEST.as_bytes(), None).unwrap();
        assert_eq!(got.framework_id, "mini-ext");
        assert_eq!(got.profile_id.as_deref(), Some("mini-rpg"));
        assert!(got.declared);
        assert_eq!(
            got.policy.model_may_approve,
            vec![ApprovalTier::Breadth, ApprovalTier::PatchCarry]
        );
        assert_eq!(got.policy.contract_after_clean_runs, 4);
        assert_eq!(got.policy.carry_on_patch, CarryOnPatch::Off);
        assert_eq!(got.policy.max_road_error_ppm, 1_000);
        assert!((got.policy.breadth_wrong_rate_ceiling - 0.005).abs() < 1e-12);
        assert_eq!(got.policy.consent_ceiling, ConsentCeiling::Ask);

        // The section may come before [profiles.sync], or inline.
        let reordered = AUTOPILOT_MANIFEST
            .split_once("[profiles.sync]")
            .map(|(head, tail)| {
                let (sync_part, autopilot_part) = tail.split_once("[profiles.autopilot]").unwrap();
                format!("{head}[profiles.autopilot]{autopilot_part}\n[profiles.sync]{sync_part}")
            })
            .unwrap();
        assert_eq!(
            parse_framework_autopilot_policy_bytes(reordered.as_bytes(), None).unwrap(),
            got
        );
        parse_framework_sync_profile_bytes(reordered.as_bytes(), None).unwrap();
        let inline = r#"
schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"
autopilot = { schema = "sledgehammer.autopilot-policy/1", model_may_approve = ["breadth"],
              breadth_wrong_rate_ceiling = 0.02 }
sync = { protocol = "package-sync-v1", library = "minirpg.core", table_path = "data/ids.json" }
"#;
        let inline_policy = parse_framework_autopilot_policy_bytes(inline.as_bytes(), None)
            .unwrap()
            .policy;
        assert_eq!(inline_policy.model_may_approve, vec![ApprovalTier::Breadth]);
        assert_eq!(inline_policy.contract_after_clean_runs, 3);
        parse_framework_sync_profile_bytes(inline.as_bytes(), None).unwrap();

        // Unknown keys inside the section fail both readers.
        let unknown = format!("{AUTOPILOT_MANIFEST}model_may_approve_all = true\n");
        for err in [
            parse_framework_sync_profile_bytes(unknown.as_bytes(), None).unwrap_err(),
            parse_framework_autopilot_policy_bytes(unknown.as_bytes(), None).unwrap_err(),
        ] {
            assert!(err.contains("[profiles.autopilot]"), "{err}");
            assert!(err.contains("model_may_approve_all"), "{err}");
        }
        for (bad, why) in [
            (
                AUTOPILOT_MANIFEST.replace("schema = \"sledgehammer.autopilot-policy/1\"\n", ""),
                "schema",
            ),
            (
                AUTOPILOT_MANIFEST.replace("\"off\"", "\"three_roads\""),
                "three_roads",
            ),
            (
                AUTOPILOT_MANIFEST.replace("0.005", "1.5"),
                "breadth_wrong_rate_ceiling",
            ),
            (
                AUTOPILOT_MANIFEST.replace("0.005", "nan"),
                "unsupported TOML value",
            ),
            (
                AUTOPILOT_MANIFEST.replace("\"patch_carry\"]", "\"patch_carry\", \"breadth\"]"),
                "twice",
            ),
            (
                format!("{AUTOPILOT_MANIFEST}\n[profiles.autopilot]\nschema = \"x\"\n"),
                "duplicate [profiles.autopilot]",
            ),
            (
                AUTOPILOT_MANIFEST.replace(
                    "exe = \"MiniRpg.exe\"",
                    "exe = \"MiniRpg.exe\"\nautopilot = {}",
                ),
                "both [profiles.autopilot] and inline",
            ),
            (
                AUTOPILOT_MANIFEST.replace(
                    "exe = \"MiniRpg.exe\"",
                    "exe = \"MiniRpg.exe\"\ntheme = 1.5",
                ),
                "unsupported TOML value",
            ),
            (
                "schema = 1\nid = \"x\"\nname = \"X\"\n[profiles.autopilot]\n".to_owned(),
                "must follow a [[profiles]]",
            ),
        ] {
            let err = parse_framework_autopilot_policy_bytes(bad.as_bytes(), None).unwrap_err();
            assert!(err.contains(why), "{why}: {err}");
            assert!(parse_framework_sync_profile_bytes(bad.as_bytes(), None).is_err());
        }
    }

    #[test]
    fn a_profile_without_the_section_gets_the_default_policy() {
        let old = r#"
schema = 1
id = "multi-ext"
name = "Multi EXT"

[[profiles]]
id = "alpha"
title = "Alpha"
exe = "Alpha.exe"
sync = { protocol = "package-sync-v1", library = "multi.alpha", table_path = "data/alpha.json" }

[[profiles]]
id = "beta"
title = "Beta"
exe = "Beta.exe"
"#;
        // An old manifest: no profile declares the section, so every profile has the defaults.
        let got = parse_framework_autopilot_policy_bytes(old.as_bytes(), None).unwrap();
        assert!(!got.declared);
        assert_eq!(got.profile_id, None);
        assert_eq!(got.policy, AutopilotPolicy::default());
        let beta = parse_framework_autopilot_policy_bytes(old.as_bytes(), Some("beta")).unwrap();
        assert_eq!(beta.profile_id.as_deref(), Some("beta"));
        assert!(!beta.declared);
        assert!(
            parse_framework_autopilot_policy_bytes(old.as_bytes(), Some("gamma"))
                .unwrap_err()
                .contains("gamma")
        );
        assert_eq!(
            parse_framework_sync_profile_bytes(old.as_bytes(), None)
                .unwrap()
                .profile_id,
            "alpha"
        );

        // Once one profile declares it, a caller must name the profile.
        let declared = format!(
            "{old}[profiles.autopilot]\nschema = \"sledgehammer.autopilot-policy/1\"\ncontract_after_clean_runs = 5\n"
        );
        let err = parse_framework_autopilot_policy_bytes(declared.as_bytes(), None).unwrap_err();
        assert!(err.contains("name the profile"), "{err}");
        let beta =
            parse_framework_autopilot_policy_bytes(declared.as_bytes(), Some("beta")).unwrap();
        assert!(beta.declared);
        assert_eq!(beta.policy.contract_after_clean_runs, 5);
        let alpha =
            parse_framework_autopilot_policy_bytes(declared.as_bytes(), Some("alpha")).unwrap();
        assert!(!alpha.declared);
        assert_eq!(alpha.policy.contract_after_clean_runs, 3);
    }

    #[test]
    fn toml_floats_need_digits_on_both_sides() {
        for (raw, want) in [
            ("0.01", Some(0.01)),
            ("1e-3", Some(0.001)),
            ("-2.5E2", Some(-250.0)),
            ("+1_000.5", Some(1000.5)),
            ("1", None),
            ("1.", None),
            (".5", None),
            ("1__0.5", None),
            ("inf", None),
            ("nan", None),
            ("1e400", None),
            ("1.0.0", None),
        ] {
            assert_eq!(parse_toml_float(raw), want, "{raw}");
        }
    }

    #[test]
    fn branch_naming_rejects_protected_refs_and_distinguishes_releases() {
        let m1 = "1".repeat(64);
        let m2 = "2".repeat(64);
        let b1 = format_sync_branch("sledgehammer", 1, &m1).unwrap();
        let b2 = format_sync_branch("sledgehammer", 2, &m2).unwrap();
        assert_eq!(b1, "sledgehammer/r1-11111111");
        assert_eq!(b2, "sledgehammer/r2-22222222");
        assert_ne!(b1, b2);

        for bad in ["main", "master", "HEAD", "origin", "a..b", "foo@{1}", ""] {
            assert!(
                format_sync_branch(bad, 1, &m1).is_err(),
                "expected rejection for branch prefix {bad:?}"
            );
        }
    }
}
