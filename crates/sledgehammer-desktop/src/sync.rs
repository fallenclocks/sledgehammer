//! Two-stage fail-closed Linked Framework Sync (PR 9a + PR 9b).
//!
//! Stage 1 (`preview_sync`, read-only on the linked checkout):
//!   1. Stages a verified portable package (`dist/package/`) strictly inside Sledgehammer's private
//!      project directory (`<project>/sync-stage/<run>/`), never inside the linked checkout.
//!   2. Hashes the checkout's `table_path` baseline before invoking the trusted installed checker
//!      `checkers/<framework-id><EXE_SUFFIX> sync-preview --json ...`.
//!   3. Re-verifies checker authorization, confirms `table_path` in the checkout was not modified,
//!      independently reads and hashes the staged candidate JSON, and validates every digest and
//!      diff field before returning a verified [`SyncPreview`].
//!
//! Stage 2 (`apply_sync`, branch-only local commit — never `main`, never `git push`):
//!   1. Re-verifies git worktree root, clean working tree, branch non-existence, current goals
//!      digest, unchanged baseline digest, and unchanged staged candidate digest.
//!   2. Creates `<branch_prefix>/r<release>-<manifest8>`, atomically writes ONLY `table_path`
//!      from the verified candidate bytes, verifies ONLY `table_path` is staged, and commits
//!      locally (rolling back cleanly if any step fails).

use crate::{
    data,
    imports::checker::Binding,
    profiles::{self, Profile, SyncConfig},
};
use serde_json::Value;
use sledgehammer_discover::{
    export_bundle::{export_goal_bundle, ExportOptions, ExportReport},
    inventory,
    naming::file_sha256,
    project::Project,
};
use sledgehammer_scan::is_valid_sha256;
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub const SYNC_PROTOCOL: &str = "package-sync-v1";
pub const SYNC_PREVIEW_SCHEMA: &str = "sledgehammer.sync-preview/1";
const GOALS_FILE: &str = "goals.json";

const MAX_TABLE_BYTES: u64 = 16 << 20;
const MAX_REQUIREMENTS_BYTES: u64 = 4 << 20;
const MAX_PREVIEW_STDOUT: u64 = 256 << 10;
const MAX_DIFF_KEYS: usize = 4096;
const MAX_WARNINGS: usize = 64;
const CHECKER_TIMEOUT_SECS: u64 = 120;

const INSTALL_MSG: &str =
    "Install the matching framework profile and checker alongside Desktop, then reload the project.";
const CHANGED_MSG: &str = "The installed framework profile or checker changed during sync preview.";
const INVALID_PREVIEW_MSG: &str =
    "Framework sync preview failed validation. Verify the installed checker version and retry.";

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

static STAGE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncPreviewRequest {
    pub(crate) project_root: PathBuf,
    pub(crate) exe_path: PathBuf,
    pub(crate) checkout_root: PathBuf,
    pub(crate) profile: Profile,
    pub(crate) release: u32,
    pub(crate) parent_package_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SyncDiff {
    pub(crate) added: Vec<String>,
    pub(crate) moved: Vec<String>,
    pub(crate) restored: Vec<String>,
    pub(crate) held: Vec<String>,
    pub(crate) unchanged: Vec<String>,
}

impl SyncDiff {
    pub(crate) fn changed_count(&self) -> usize {
        self.added.len() + self.moved.len() + self.restored.len() + self.held.len()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncPreview {
    pub(crate) framework_id: String,
    pub(crate) framework_name: String,
    pub(crate) library: String,
    pub(crate) build: String,
    pub(crate) release: u32,
    pub(crate) manifest_sha256: String,
    pub(crate) payload_sha256: String,
    pub(crate) baseline_sha256: String,
    pub(crate) candidate_sha256: String,
    pub(crate) table_revision: Option<u32>,
    pub(crate) min_reader: Option<u32>,
    pub(crate) diff: SyncDiff,
    pub(crate) warnings: Vec<String>,
    pub(crate) checkout_root: PathBuf,
    pub(crate) table_path: String,
    pub(crate) branch_name: String,
    pub(crate) staged_dir: PathBuf,
    pub(crate) staged_candidate_path: PathBuf,
    pub(crate) project_revision: String,
    pub(crate) goals_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncApplied {
    pub(crate) branch: String,
    pub(crate) commit_sha: String,
    pub(crate) checkout_root: PathBuf,
    pub(crate) table_path: String,
    pub(crate) candidate_sha256: String,
    pub(crate) library: String,
    pub(crate) release: u32,
}

/// Formats the deterministic release branch name `<branch_prefix>/r<release>-<manifest8>`.
pub(crate) fn format_sync_branch(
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
        if part.is_empty()
            || part.len() > 128
            || part.trim() != *part
            || part.starts_with('.')
            || part.ends_with('.')
            || part.contains(['/', '\\', ':', '<', '>', '|', '?', '*', '"'])
            || part.chars().any(char::is_control)
        {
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

fn authorize_sync_checker(
    desktop_dir: &Path,
    profile: &Profile,
    project_root: &Path,
    project: &Project,
) -> Result<(PathBuf, Profile), String> {
    let Some(sync_cfg) = &profile.sync else {
        return Err("This profile does not declare [profiles.sync].".into());
    };
    if sync_cfg.protocol != SYNC_PROTOCOL {
        return Err("Unsupported sync protocol.".into());
    }
    let id = &profile.framework_id;
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(INSTALL_MSG.into());
    }

    // Resolve the trusted installed profile matching this profile's exact identity, pins, and sync config.
    let installed_matches: Vec<Profile> = profiles::installed()
        .into_iter()
        .flatten()
        .filter(|entry| profile.same_sync_checker(entry))
        .collect();
    if installed_matches.len() != 1 {
        return Err(INSTALL_MSG.into());
    }
    let installed = installed_matches.into_iter().next().unwrap();
    let expected_root = desktop_dir.join("profiles").join(id);
    if installed.root != expected_root {
        return Err(CHANGED_MSG.into());
    }

    // If the project's published report carries a saved framework binding, ensure it agrees.
    if let Ok(Some((_, report_manifest, _))) = data::manifest(project_root, project) {
        if let Ok(Some(binding)) = Binding::read(&report_manifest["offline_run"]) {
            if !binding.accepts(&installed)
                || binding
                    .matching(profiles::installed(), &installed.exe)
                    .as_ref()
                    != Some(&installed)
            {
                return Err(CHANGED_MSG.into());
            }
        }
    }

    inventory::open_file(
        desktop_dir,
        &Path::new("profiles").join(id).join(profiles::MANIFEST),
    )
    .map_err(|_| INSTALL_MSG)?;
    let helper_rel = Path::new("checkers").join(format!("{id}{}", std::env::consts::EXE_SUFFIX));
    inventory::open_file(desktop_dir, &helper_rel).map_err(|_| INSTALL_MSG)?;
    Ok((desktop_dir.join(helper_rel), installed))
}

/// Stage 1 (Production): Stage a verified portable package privately, invoke the trusted
/// installed `checkers/<framework-id>` binary with `sync-preview --json`, and independently
/// verify baseline, candidate, and manifest digests. Never modifies the linked checkout.
pub(crate) fn preview_sync(req: &SyncPreviewRequest) -> Result<SyncPreview, String> {
    let desktop = std::env::current_exe().map_err(|_| INSTALL_MSG)?;
    let desktop_dir = desktop
        .parent()
        .filter(|d| d.is_absolute())
        .ok_or(INSTALL_MSG)?
        .to_path_buf();
    let project = Project::open(&req.project_root)?;
    let (checker_exe, installed_profile) =
        authorize_sync_checker(&desktop_dir, &req.profile, &req.project_root, &project)?;

    let mut verified_req = req.clone();
    verified_req.profile = installed_profile.clone();

    preview_sync_with_checker(&verified_req, &checker_exe, &desktop_dir, || {
        let latest = Project::open(&req.project_root)?;
        authorize_sync_checker(&desktop_dir, &installed_profile, &req.project_root, &latest)
            .map(|_| ())
    })
}

pub(crate) fn preview_sync_with_checker<F>(
    req: &SyncPreviewRequest,
    checker_exe: &Path,
    checker_cwd: &Path,
    reverify_checker: F,
) -> Result<SyncPreview, String>
where
    F: Fn() -> Result<(), String>,
{
    let sync_cfg = req
        .profile
        .sync
        .as_ref()
        .ok_or("This profile does not declare [profiles.sync].")?;
    if sync_cfg.protocol != SYNC_PROTOCOL {
        return Err(format!(
            "Unsupported sync protocol {:?}.",
            sync_cfg.protocol
        ));
    }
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

    // Invoke trusted checker with direct argv (never shell, no stdin/stderr, bounded stdout + timeout).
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

struct ValidatedSummary {
    table_revision: Option<u32>,
    min_reader: Option<u32>,
    diff: SyncDiff,
    warnings: Vec<String>,
}

fn is_safe_line(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.trim() == s
        && !s.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

fn validate_preview_response(
    bytes: &[u8],
    profile: &Profile,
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
        .map_err(|_| INSTALL_MSG)?;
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

/// Stage 2 (Branch-Only Approved Commit): Re-verifies every precondition, creates a brand-new
/// local branch `<branch_prefix>/r<release>-<manifest8>` (never `main`), writes ONLY `table_path`
/// from the verified staged candidate JSON, and commits locally (never pushes).
pub(crate) fn apply_sync(
    project_root: &Path,
    preview: &SyncPreview,
) -> Result<SyncApplied, String> {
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
        "chore(addrlib): sync {} r{} ({manifest8})\n\nSynced by Sledgehammer Desktop via {SYNC_PROTOCOL}.\nManifest SHA-256: {}\nCandidate SHA-256: {}",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::SyncConfig;
    use serde_json::json;
    use sledgehammer_discover::{
        goals::{
            open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
            GoalCandidate, GoalStatus,
        },
        goals_ops::synthesize_candidate_signatures,
    };
    use sledgehammer_scan::{PeImage, TargetKind};

    #[cfg(unix)]
    fn write_stub_checker(dir: &Path, script_body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("stub-checker");
        fs::write(&path, format!("#!/usr/bin/env python3\n{script_body}")).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }

    #[cfg(windows)]
    fn write_stub_checker(dir: &Path, script_body: &str) -> PathBuf {
        let py = dir.join("stub_checker.py");
        fs::write(&py, script_body).unwrap();
        let bat = dir.join("stub-checker.cmd");
        fs::write(&bat, format!("@python \"{}\" %*\r\n", py.display())).unwrap();
        bat
    }

    fn init_git_repo(root: &Path, table_rel: &str, baseline_json: &str) {
        fs::create_dir_all(root).unwrap();
        let table_path = root.join(table_rel);
        fs::create_dir_all(table_path.parent().unwrap()).unwrap();
        fs::write(&table_path, baseline_json).unwrap();
        run_git(root, &["init", "-b", "main"]).unwrap();
        run_git(root, &["config", "user.name", "Sledgehammer Test"]).unwrap();
        run_git(root, &["config", "user.email", "test@example.invalid"]).unwrap();
        run_git(root, &["add", "."]).unwrap();
        run_git(root, &["commit", "-m", "initial baseline"]).unwrap();
    }

    fn setup_approved_project(tmp: &Path) -> (PathBuf, PathBuf, String, Profile) {
        let (project_root, _) = crate::fixture::fixture(tmp, 0);
        let exe_path = tmp.join("source/sample.exe");
        let exe_bytes = fs::read(&exe_path).unwrap();
        let build = file_sha256(&exe_bytes);
        let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
        let sample = sledgehammer_scan::testing::sample_game(0, false, false);
        let fn_rva = sample.expected[0].1;
        let sigs = synthesize_candidate_signatures(
            &img,
            None,
            TargetKind::Function,
            fn_rva,
            None,
            &[],
            &[],
        )
        .unwrap();

        let (mut cat, _) = open_or_init_project(&project_root).unwrap();
        let g = cat
            .add_custom_goal(
                Some("core.sample_fn"),
                "Sample Function",
                "Verified test function",
                Some("cap.core"),
                Some(TargetKind::Function),
            )
            .unwrap();
        let goal_id = g.id.clone();
        cat.propose_lead(
            &goal_id,
            GoalCandidate {
                kind: TargetKind::Function,
                rva: Some(fn_rva),
                fn_rva: None,
                signatures: sigs,
                contract: None,
                icf_shared: false,
                hook_mechanism: None,
                verified_build: None,
                verification_errors: Vec::new(),
                counterevidence: None,
            },
            vec![EvidenceItem {
                id: "ev-sync-1".into(),
                kind: EvidenceKind::StaticAnchor,
                stance: EvidenceStance::Supporting,
                summary: "fixture test anchor".into(),
                source_ref: format!("fn:0x{fn_rva:08X}"),
                build: build.clone(),
                project_revision: None,
                target_value: Some(fn_rva),
                stale: false,
            }],
        )
        .unwrap();
        cat.verify_goal(&goal_id, &img, &build).unwrap();
        cat.approve_goal(&goal_id, "Verified on fixture", false, &img, &build)
            .unwrap();
        assert_eq!(cat.get(&goal_id).unwrap().status, GoalStatus::Approved);
        save_to_project(&project_root, &cat).unwrap();

        let profile = Profile {
            framework_id: "sample-ext".into(),
            framework_name: "Sample EXT".into(),
            slug: "sample-game".into(),
            title: "Sample Game".into(),
            exe: "sample.exe".into(),
            installed: true,
            sync: Some(SyncConfig {
                protocol: SYNC_PROTOCOL.into(),
                library: "samplex.core".into(),
                table_path: "data/addrlib/sample-ids.json".into(),
                requirements: None,
                branch_prefix: "sledgehammer".into(),
            }),
            ..Default::default()
        };
        (project_root, exe_path, build, profile)
    }

    const VALID_STUB_CHECKER: &str = r#"
import hashlib, json, os, sys

args = sys.argv[1:]
assert args[0] == "sync-preview" and args[1] == "--json", args
opts = {}
i = 2
while i < len(args):
    opts[args[i]] = args[i + 1]
    i += 2

baseline_bytes = open(opts["--baseline"], "rb").read()
baseline_sha = hashlib.sha256(baseline_bytes).hexdigest()
manifest_bytes = open(os.path.join(opts["--package"], "manifest.json"), "rb").read()
payload_bytes = open(os.path.join(opts["--package"], "table.shrt"), "rb").read()
manifest = json.loads(manifest_bytes)
manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
payload_sha = hashlib.sha256(payload_bytes).hexdigest()
assert manifest_sha == opts["--manifest-sha256"]

table = json.loads(baseline_bytes)
table["table_version"] = table.get("table_version", 1) + 1
table["builds"][manifest["build"]] = {
    "offsets": {s["key"]: s["id"] for s in manifest["symbols"] if s["status"] == "available"},
    "held": [s["key"] for s in manifest["symbols"] if s["status"] != "available"],
}
candidate_bytes = (json.dumps(table, indent=2, sort_keys=True) + "\n").encode("utf-8")
with open(opts["--out-candidate"], "wb") as f:
    f.write(candidate_bytes)
candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()

summary = {
    "schema": "sledgehammer.sync-preview/1",
    "protocol": "package-sync-v1",
    "framework": "sample-ext",
    "library": manifest["library"],
    "build": manifest["build"],
    "release": manifest["release"],
    "manifest_sha256": manifest_sha,
    "payload_sha256": payload_sha,
    "baseline_sha256": baseline_sha,
    "candidate_sha256": candidate_sha,
    "table_revision": table["table_version"],
    "min_reader": 1,
    "diff": {
        "added": [s["key"] for s in manifest["symbols"] if s["status"] == "available"],
        "moved": [],
        "restored": [],
        "held": [s["key"] for s in manifest["symbols"] if s["status"] != "available"],
        "unchanged": [],
    },
    "warnings": [],
}
if os.environ.get("TAMPER_CANDIDATE_SHA") == "1":
    summary["candidate_sha256"] = "0" * 64
print(json.dumps(summary))
"#;

    #[test]
    fn preview_verifies_independently_and_apply_commits_only_table_to_new_branch() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", &baseline);
        let main_before = run_git(&checkout, &["rev-parse", "refs/heads/main"])
            .unwrap()
            .trim()
            .to_owned();

        let checker = write_stub_checker(tmp.path(), VALID_STUB_CHECKER);
        let req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path,
            checkout_root: checkout.clone(),
            profile,
            release: 1,
            parent_package_dir: None,
        };

        // Stage 1: Preview is strictly read-only on the linked checkout.
        let preview = preview_sync_with_checker(&req, &checker, tmp.path(), || Ok(())).unwrap();
        assert_eq!(preview.library, "samplex.core");
        assert_eq!(preview.release, 1);
        assert_eq!(preview.diff.added, vec!["core.sample_fn"]);
        assert!(preview.branch_name.starts_with(&format!(
            "sledgehammer/r1-{}",
            &preview.manifest_sha256[..8]
        )));
        assert_eq!(
            run_git(
                &checkout,
                &["status", "--porcelain", "--untracked-files=all"]
            )
            .unwrap()
            .trim(),
            ""
        );
        assert_eq!(
            fs::read_to_string(checkout.join("data/addrlib/sample-ids.json")).unwrap(),
            baseline
        );
        assert!(preview
            .staged_dir
            .starts_with(fs::canonicalize(&project_root).unwrap()));

        // Stage 2: Apply creates new branch, writes ONLY table_path, leaves main untouched.
        let applied = apply_sync(&project_root, &preview).unwrap();
        assert_eq!(applied.branch, preview.branch_name);
        assert_eq!(applied.candidate_sha256, preview.candidate_sha256);

        let head_branch = run_git(&checkout, &["symbolic-ref", "--short", "HEAD"])
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(head_branch, preview.branch_name);
        assert_ne!(head_branch, "main");

        // `main` must be completely untouched.
        let main_after = run_git(&checkout, &["rev-parse", "refs/heads/main"])
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(main_before, main_after);

        // Commit touched ONLY data/addrlib/sample-ids.json (zero packages or private files).
        let touched = run_git(
            &checkout,
            &["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
        )
        .unwrap();
        assert_eq!(touched.trim(), "data/addrlib/sample-ids.json");
        assert_eq!(
            run_git(
                &checkout,
                &["status", "--porcelain", "--untracked-files=all"]
            )
            .unwrap()
            .trim(),
            ""
        );
        let written_sha =
            file_sha256(&fs::read(checkout.join("data/addrlib/sample-ids.json")).unwrap());
        assert_eq!(written_sha, preview.candidate_sha256);

        // Applying the same preview a second time must fail closed (branch already exists / baseline changed).
        assert!(apply_sync(&project_root, &preview).is_err());
    }

    #[test]
    fn preview_and_apply_fail_closed_on_tampering_dirty_tree_or_stale_baseline() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", &baseline);

        // 1. Tampered candidate_sha256 from checker fails closed.
        let bad_checker = write_stub_checker(
            tmp.path(),
            &VALID_STUB_CHECKER.replace(
                "if os.environ.get(\"TAMPER_CANDIDATE_SHA\") == \"1\":",
                "if True:",
            ),
        );
        let req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path: exe_path.clone(),
            checkout_root: checkout.clone(),
            profile: profile.clone(),
            release: 1,
            parent_package_dir: None,
        };
        let err = preview_sync_with_checker(&req, &bad_checker, tmp.path(), || Ok(())).unwrap_err();
        assert!(err.contains("Candidate SHA-256 mismatch"), "{err}");

        // 2. Valid preview, then dirty working tree -> apply fails closed without creating branch.
        let good_dir = tmp.path().join("good");
        fs::create_dir_all(&good_dir).unwrap();
        let good_checker = write_stub_checker(&good_dir, VALID_STUB_CHECKER);
        let preview =
            preview_sync_with_checker(&req, &good_checker, tmp.path(), || Ok(())).unwrap();

        fs::write(checkout.join("untracked.txt"), "dirty").unwrap();
        let dirty_err = apply_sync(&project_root, &preview).unwrap_err();
        assert!(
            dirty_err.contains("uncommitted or untracked"),
            "{dirty_err}"
        );
        fs::remove_file(checkout.join("untracked.txt")).unwrap();

        // 3. Baseline changed on disk between preview and apply -> fails closed.
        let altered =
            json!({"format": 1, "game": "sample", "table_version": 9, "ids": {}, "builds": {}})
                .to_string();
        fs::write(checkout.join("data/addrlib/sample-ids.json"), &altered).unwrap();
        run_git(&checkout, &["add", "data/addrlib/sample-ids.json"]).unwrap();
        run_git(&checkout, &["commit", "-m", "external edit"]).unwrap();
        let stale_err = apply_sync(&project_root, &preview).unwrap_err();
        assert!(stale_err.contains("Baseline table changed"), "{stale_err}");

        // 4. Re-preview on updated baseline, then tamper staged candidate -> fails closed.
        let preview2 =
            preview_sync_with_checker(&req, &good_checker, tmp.path(), || Ok(())).unwrap();
        fs::write(&preview2.staged_candidate_path, r#"{"tampered":true}"#).unwrap();
        let cand_err = apply_sync(&project_root, &preview2).unwrap_err();
        assert!(
            cand_err.contains("Staged candidate table changed"),
            "{cand_err}"
        );

        // Confirm checkout is still on `main` and no sync branch was created.
        assert_eq!(
            run_git(&checkout, &["symbolic-ref", "--short", "HEAD"])
                .unwrap()
                .trim(),
            "main"
        );
    }

    #[test]
    fn branch_naming_distinguishes_same_build_releases_and_rejects_main() {
        let m1 = "1".repeat(64);
        let m2 = "2".repeat(64);
        let b1 = format_sync_branch("sledgehammer", 1, &m1).unwrap();
        let b2 = format_sync_branch("sledgehammer", 2, &m2).unwrap();
        assert_eq!(b1, "sledgehammer/r1-11111111");
        assert_eq!(b2, "sledgehammer/r2-22222222");
        assert_ne!(b1, b2);
        assert!(format_sync_branch("main", 1, &m1).is_err());
        assert!(format_sync_branch("master", 1, &m1).is_err());
        assert!(format_sync_branch("sledgehammer", 0, &m1).is_err());
    }

    #[test]
    fn preview_rejects_mutating_checker_and_apply_rejects_goals_change_or_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        let (project_root, exe_path, _build, profile) = setup_approved_project(tmp.path());
        let checkout = tmp.path().join("linked-framework");
        let baseline =
            json!({"format": 1, "game": "sample", "table_version": 1, "ids": {}, "builds": {}})
                .to_string();
        init_git_repo(&checkout, "data/addrlib/sample-ids.json", &baseline);

        // 1. Overlapping project/checkout path fails closed.
        let overlap_req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path: exe_path.clone(),
            checkout_root: project_root.clone(),
            profile: profile.clone(),
            release: 1,
            parent_package_dir: None,
        };
        let stub = write_stub_checker(tmp.path(), VALID_STUB_CHECKER);
        let overlap_err =
            preview_sync_with_checker(&overlap_req, &stub, tmp.path(), || Ok(())).unwrap_err();
        assert!(
            overlap_err.contains("separate directories"),
            "{overlap_err}"
        );

        // 2. A checker that mutates the baseline during read-only preview fails closed.
        let mutating_dir = tmp.path().join("mutating");
        fs::create_dir_all(&mutating_dir).unwrap();
        let mutating_checker = write_stub_checker(
            &mutating_dir,
            &VALID_STUB_CHECKER.replace(
                "candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()",
                "candidate_sha = hashlib.sha256(candidate_bytes).hexdigest()\nopen(opts['--baseline'], 'wb').write(b'{\"mutated\":true}')",
            ),
        );
        let req = SyncPreviewRequest {
            project_root: project_root.clone(),
            exe_path,
            checkout_root: checkout.clone(),
            profile,
            release: 1,
            parent_package_dir: None,
        };
        let mut_err =
            preview_sync_with_checker(&req, &mutating_checker, tmp.path(), || Ok(())).unwrap_err();
        assert!(mut_err.contains("Baseline table changed"), "{mut_err}");
        // Restore baseline before testing goals.json change between preview and apply.
        run_git(
            &checkout,
            &["checkout", "--", "data/addrlib/sample-ids.json"],
        )
        .unwrap();

        // 3. Changing goals.json between preview and apply fails closed without creating a branch.
        let preview = preview_sync_with_checker(&req, &stub, tmp.path(), || Ok(())).unwrap();
        let (mut cat, _) = open_or_init_project(&project_root).unwrap();
        cat.add_custom_goal(None, "Extra unapproved goal", "", None, None)
            .unwrap();
        save_to_project(&project_root, &cat).unwrap();
        let goals_err = apply_sync(&project_root, &preview).unwrap_err();
        assert!(goals_err.contains("Goal catalog changed"), "{goals_err}");
        assert_eq!(
            run_git(&checkout, &["symbolic-ref", "--short", "HEAD"])
                .unwrap()
                .trim(),
            "main"
        );
    }

    #[test]
    fn utf8_bom_json_gives_actionable_hint() {
        let tmp = tempfile::tempdir().unwrap();
        let bom_json = b"\xEF\xBB\xBF{\"format\":1}";
        fs::write(tmp.path().join("bom.json"), bom_json).unwrap();
        let err = read_json_object_and_hash(
            tmp.path(),
            Path::new("bom.json"),
            MAX_TABLE_BYTES,
            "baseline table",
        )
        .unwrap_err();
        assert!(err.contains("UTF-8 BOM"), "{err}");
    }
}
