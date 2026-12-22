//! Portable Address Library Export Bundle (`dist/package/` + `dev/`).
//!
//! Exports a verified Sledgehammer Goal Catalog (`<project>/goals.json`) into two strictly
//! separated trees:
//!
//! * **`<out>/dist/package/`** — stripped, consumer-safe distributable bundle containing **only**:
//!   * `manifest.json` (`sledgehammer.address-package/1`),
//!   * `table.shrt` (binary `sledgehammer.runtime-table/1` runtime lookup table),
//!   * optional `manifest.sig` (64-byte raw Ed25519 signature over the exact `manifest.json`
//!     bytes when `--sign-key` is provided).
//!
//!   `dist/package/` never contains private evidence notes, hold/approval reasons, game strings,
//!   signatures, host file paths, or unapproved (`Pending` / `Lead` / `ObservedLive`) goals, and
//!   is verified on write via [`Package::open`] (or [`Package::open_verified`] when signed).
//! * **`<out>/dev/`** — private developer artifacts meant to stay on the maintainer's machine:
//!   * `anchors.json` ([`AnchorTable`] with multi-locator fallback signatures for patch day),
//!   * `summary.md` (plain-English build, approved bindings, held tombstones, and pending counts),
//!   * optional `sdk.rs` (zero-dependency typed Rust ID/RVA/offset constants),
//!   * optional `sdk.h` (zero-dependency C/C++ header with typed `uint64_t` IDs & `uint32_t` RVAs).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sledgehammer_scan::{
    anchor::{Anchor, BuildEntry},
    is_valid_sha256,
    package::{Manifest, Package, PublisherPolicy, Status, Symbol, SCHEMA, TARGET},
    rtti::undecorate_type_name,
    sig::Signature,
    AnchorTable, PeImage, RuntimeEntry, RuntimeTable, Rva, TargetKind, MAX_FIELD_OFFSET,
    RUNTIME_TABLE_SCHEMA,
};

use crate::goals::{
    open_or_init_project, FieldValueType, Goal, GoalCatalog, GoalSource, GoalStatus,
};
use sledgehammer_index::{
    evidence::parse_field, naming::file_sha256, project::Project, shrt_writer::pack,
    watch_observation::validate_domain,
};

/// Schema identifier for the verified developer-only `dev/field-specs.json` sidecar used by
/// `package-sync-v1` checkers for Day-1 `field_offset` declaration.
pub const FIELD_SPECS_SCHEMA: &str = "sledgehammer.field-specs/1";

/// One verified Day-1 `field_offset` specification emitted into `dev/field-specs.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportedFieldSpec {
    /// Declaring struct/class name (decorated RTTI `.?AV...@@` or readable `PlayerCharacter`).
    pub owner: String,
    /// Exact scalar value type (`i8`, `u8`, `i16`, `u16`, `i32`, `u32`, `i64`, `u64`, `f32`, `f64`, `bool`, `ptr`).
    #[serde(rename = "type")]
    pub value_type: FieldValueType,
    /// Byte width on Windows x64 (`1`, `2`, `4`, or `8`), matching `value_type.size()`.
    pub width: u64,
    /// Verified byte offset for `build` matching `table.shrt`.
    pub offset: u32,
    /// Verified `FieldInsn` / `FieldDisp` fallback signatures that resolve uniquely to `offset`.
    pub signatures: Vec<Signature>,
}

/// Verified developer-only `dev/field-specs.json` sidecar (`sledgehammer.field-specs/1`).
///
/// Never placed in `dist/package/`. Passed to `package-sync-v1` checkers via
/// `--field-specs <path> --field-specs-sha256 <hex>` only when approved `field_offset`
/// bindings with typed metadata are exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldSpecsSidecar {
    /// Always [`FIELD_SPECS_SCHEMA`] (`"sledgehammer.field-specs/1"`).
    pub schema: String,
    /// Address-library namespace matching `dist/package/manifest.json`.
    pub library: String,
    /// Lowercase SHA-256 of the target game executable matching `dist/package/manifest.json`.
    pub build: String,
    /// Approved `field_offset` specifications keyed by stable symbol key.
    pub fields: BTreeMap<String, ExportedFieldSpec>,
}

/// Options controlling [`export_goal_bundle`].
#[derive(Debug, Clone)]
pub struct ExportOptions {
    /// Private Sledgehammer project directory containing `goals.json`.
    pub project_dir: PathBuf,
    /// Destination directory where `dist/package/` and `dev/` will be written.
    pub out_dir: PathBuf,
    /// Optional path to the exact game executable for final build-hash & locator re-verification.
    pub exe_path: Option<PathBuf>,
    /// Publisher-selected library namespace (for example `cyberpunk2077` or `fablex.core`).
    /// When `None`, defaults to `catalog.framework_id` or a sanitized project folder slug.
    pub library: Option<String>,
    /// Release number (`>= 1`). Releases `> 1` require `parent_package_dir`.
    pub release: u32,
    /// Optional previous `dist/package/` directory when emitting release `> 1` to pin `parent_sha256`.
    pub parent_package_dir: Option<PathBuf>,
    /// Emit `dev/sdk.rs` typed Rust constants alongside `dev/anchors.json` and `dev/summary.md`.
    pub include_sdk_rs: bool,
    /// Emit `dev/sdk.h` zero-dependency C/C++ header.
    pub include_sdk_h: bool,
    /// Optional path to a 32-byte raw or 64-char hex Ed25519 signing seed to emit `dist/package/manifest.sig`.
    pub sign_key_path: Option<PathBuf>,
}

impl ExportOptions {
    /// Creates default export options (`release = 1`, unsigned, no optional SDK files).
    #[must_use]
    pub fn new(project_dir: PathBuf, out_dir: PathBuf) -> Self {
        Self {
            project_dir,
            out_dir,
            exe_path: None,
            library: None,
            release: 1,
            parent_package_dir: None,
            include_sdk_rs: false,
            include_sdk_h: false,
            sign_key_path: None,
        }
    }
}

/// Summary of an exported portable address library bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReport {
    /// Library namespace recorded in `dist/package/manifest.json`.
    pub library: String,
    /// Release number recorded in `dist/package/manifest.json`.
    pub release: u32,
    /// Exact lowercase SHA-256 of the target game executable.
    pub build: String,
    /// Lowercase SHA-256 of `dist/package/manifest.json`.
    pub manifest_sha256: String,
    /// Lowercase SHA-256 of `dist/package/table.shrt`.
    pub payload_sha256: String,
    /// Lowercase SHA-256 of developer-only `dev/field-specs.json` when approved `field_offset`
    /// bindings with typed metadata were exported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_specs_sha256: Option<String>,
    /// Optional parent manifest SHA-256 when `release > 1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_sha256: Option<String>,
    /// `true` when `dist/package/manifest.sig` was emitted and verified with [`Package::open_verified`].
    pub signed: bool,
    /// Lowercase hex Ed25519 verifying public key when `signed` is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher_public_key_hex: Option<String>,
    /// `true` when all `Approved` bindings were re-verified against `--exe` during export.
    pub verified_on_exe: bool,
    /// Number of active (`Approved`) bindings emitted.
    pub approved_count: usize,
    /// Number of tombstoned (`Held`) entries emitted.
    pub held_count: usize,
    /// Number of excluded in-progress goals (`Pending` + `Lead` + `ObservedLive`).
    pub excluded_in_progress: usize,
    /// Number of anchors written to `dev/anchors.json`.
    pub anchors_exported: usize,
    /// Relative paths emitted inside `<out>/dist/package/` (safe to distribute).
    pub dist_files: Vec<String>,
    /// Relative paths emitted inside `<out>/dev/` (private developer files).
    pub dev_files: Vec<String>,
    /// Root output directory where the bundle was written.
    pub out_dir: String,
}

/// Sanitizes an arbitrary display name or folder slug into a valid `sledgehammer-scan`
/// package library identifier (`[A-Za-z0-9._-]`, 1..=128 chars).
#[must_use]
pub fn sanitize_library_name(raw: &str) -> String {
    let mut segments: Vec<String> = Vec::new();
    for seg in raw.split('.') {
        let mut clean = String::new();
        let mut prev_sep = false;
        for ch in seg.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                clean.push(ch.to_ascii_lowercase());
                prev_sep = false;
            } else if !prev_sep && !clean.is_empty() {
                clean.push('-');
                prev_sep = true;
            }
        }
        let trimmed = clean.trim_matches(|c| c == '-' || c == '_');
        if !trimmed.is_empty() {
            segments.push(trimmed.to_owned());
        }
    }
    let joined = segments.join(".");
    if joined.is_empty() {
        "sledgehammer.game".to_owned()
    } else if joined.len() > 128 {
        joined[..128].trim_end_matches('.').to_owned()
    } else {
        joined
    }
}

/// Exports `Approved` bindings and `Held` tombstones from a project's `goals.json` into a
/// verified portable bundle (`dist/package/` + `dev/`).
///
/// # Errors
/// Fails closed if:
/// * `goals.json` has zero `Approved` and zero `Held` goals,
/// * any `Approved` goal lacks verified signatures on the current build (or fails re-verification
///   against `--exe`),
/// * `release == 0`, or `release > 1` without a valid parent package,
/// * any symbol key, domain, or library name fails strict `sledgehammer-scan` identifier checks,
/// * the emitted `dist/package/` fails [`Package::open`] (or [`Package::open_verified`] when signed).
pub fn export_goal_bundle(opts: &ExportOptions) -> Result<ExportReport, String> {
    if opts.release == 0 {
        return Err("export release must be >= 1".into());
    }
    if opts.release == 1 && opts.parent_package_dir.is_some() {
        return Err("release 1 cannot specify a parent package (use --release >= 2)".into());
    }
    if opts.release > 1 && opts.parent_package_dir.is_none() {
        return Err(
            "release > 1 requires --parent <previous_package_dir> to pin parent_sha256".into(),
        );
    }

    let project_dir = opts
        .project_dir
        .canonicalize()
        .map_err(|e| format!("project {}: {e}", opts.project_dir.display()))?;
    let project = Project::open(&project_dir)?;
    let (catalog, _reconciled) = open_or_init_project(&project_dir)?;

    if !is_valid_sha256(&catalog.build) {
        return Err(format!(
            "catalog build '{}' is not a valid lowercase SHA-256 digest",
            catalog.build
        ));
    }

    let library = match opts
        .library
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => {
            if !is_valid_package_ident(explicit) {
                return Err(format!(
                    "invalid --library '{explicit}' (expected dot-separated ASCII [A-Za-z0-9_-], <= 128 chars)"
                ));
            }
            explicit.to_owned()
        }
        None => catalog
            .framework_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(sanitize_library_name)
            .unwrap_or_else(|| {
                let exe_stem = project
                    .sources
                    .iter()
                    .find(|s| s.sha256.as_deref() == Some(project.main_sha256.as_str()))
                    .and_then(|s| s.locator.rsplit('/').next())
                    .and_then(|name| Path::new(name).file_stem().and_then(|st| st.to_str()))
                    .filter(|s| !s.is_empty());
                let fallback = exe_stem
                    .or_else(|| project_dir.file_name().and_then(|n| n.to_str()))
                    .unwrap_or("sledgehammer-game");
                sanitize_library_name(fallback)
            }),
    };

    // Load and validate optional EXE for final deterministic re-verification.
    let exe_bytes = if let Some(ref exe_path) = opts.exe_path {
        let bytes = fs::read(exe_path)
            .map_err(|e| format!("could not read --exe {}: {e}", exe_path.display()))?;
        let actual_build = file_sha256(&bytes);
        if actual_build != catalog.build {
            return Err(format!(
                "--exe build {actual_build} does not match project build {}",
                catalog.build
            ));
        }
        Some(bytes)
    } else {
        None
    };
    let exe_image = exe_bytes
        .as_deref()
        .map(|b| PeImage::from_file_bytes(b).map_err(|e| format!("invalid PE image: {e}")))
        .transpose()?;

    // Load optional parent package when release > 1.
    let parent_pkg: Option<(Vec<u8>, Vec<u8>, Manifest, String)> =
        if let Some(ref parent_dir) = opts.parent_package_dir {
            let pm = fs::read(parent_dir.join("manifest.json"))
                .map_err(|e| format!("parent manifest.json: {e}"))?;
            let pt = fs::read(parent_dir.join("table.shrt"))
                .map_err(|e| format!("parent table.shrt: {e}"))?;
            let parsed: Manifest = serde_json::from_slice(&pm)
                .map_err(|e| format!("invalid parent manifest.json: {e}"))?;
            let _ = Package::open(&pm, &pt, &library, &parsed.build)
                .map_err(|e| format!("invalid parent package: {e}"))?;
            if parsed.release.checked_add(1) != Some(opts.release) {
                return Err(format!(
                    "parent release {} does not precede requested release {}",
                    parsed.release, opts.release
                ));
            }
            let sha = file_sha256(&pm);
            Some((pm, pt, parsed, sha))
        } else {
            None
        };

    // Partition goals strictly by status. Pending / Lead / ObservedLive NEVER export.
    let mut exportable_by_key: BTreeMap<String, &Goal> = BTreeMap::new();
    let mut excluded_in_progress = 0usize;
    for goal in &catalog.goals {
        match goal.status {
            GoalStatus::Approved | GoalStatus::Held => {
                if exportable_by_key.insert(goal.id.clone(), goal).is_some() {
                    return Err(format!("duplicate goal id '{}'", goal.id));
                }
            }
            GoalStatus::Pending | GoalStatus::Lead | GoalStatus::ObservedLive => {
                excluded_in_progress += 1;
            }
        }
    }

    if exportable_by_key.is_empty() {
        return Err(
            "no Approved or Held goals to export; verify and approve at least one goal first"
                .into(),
        );
    }

    // Check every Approved goal is verified on the current build (and re-verify against --exe if given).
    for (key, goal) in &exportable_by_key {
        if !is_valid_package_ident(key) || !key.contains('.') {
            return Err(format!(
                "goal id '{key}' is not a valid package symbol key (must contain '.' and only [A-Za-z0-9._-])"
            ));
        }
        validate_domain(&goal.domain)
            .map_err(|e| format!("goal '{key}' has invalid domain '{}': {e}", goal.domain))?;
        if goal.status == GoalStatus::Approved {
            verify_approved_goal_ready(&catalog, goal, exe_image.as_ref())?;
        }
    }

    // Assign stable IDs: inherit prior IDs when parent package exists, then assign dense IDs.
    let mut prior_by_key: BTreeMap<&str, &Symbol> = BTreeMap::new();
    let mut next_id = 1u64;
    if let Some((_, _, ref pm, _)) = parent_pkg {
        for sym in &pm.symbols {
            prior_by_key.insert(sym.key.as_str(), sym);
            next_id = next_id.max(sym.id.saturating_add(1));
        }
    }

    let mut symbols: Vec<Symbol> = Vec::new();
    let mut runtime_entries: BTreeMap<String, RuntimeEntry> = BTreeMap::new();
    let mut anchor_table = AnchorTable {
        revision: opts.release,
        anchors: BTreeMap::new(),
        builds: BTreeMap::new(),
    };
    let mut build_entry = BuildEntry {
        exe_version: String::new(),
        steam_build_id: None,
        offsets: BTreeMap::new(),
        held: BTreeSet::new(),
    };

    let mut approved_goals: Vec<(&Goal, u64, u32)> = Vec::new();
    let mut held_goals: Vec<(&Goal, u64)> = Vec::new();
    let mut exported_field_specs: BTreeMap<String, ExportedFieldSpec> = BTreeMap::new();

    // First emit all goals present in this catalog in deterministic sorted key order.
    for (key, goal) in &exportable_by_key {
        let prior = prior_by_key.remove(key.as_str());
        let id = prior.map_or_else(
            || {
                let assigned = next_id;
                next_id += 1;
                assigned
            },
            |s| s.id,
        );
        let (owner, width) = if let Some(prev) = prior {
            (prev.owner.clone(), prev.width)
        } else {
            field_metadata_for_goal(goal)
        };
        let contract_revision = prior.map_or(1, |s| s.contract_revision.max(1));

        match goal.status {
            GoalStatus::Approved => {
                let cand = goal
                    .candidate
                    .as_ref()
                    .ok_or_else(|| format!("approved goal '{key}' has no candidate"))?;
                let value = cand
                    .rva
                    .ok_or_else(|| format!("approved goal '{key}' has no resolved RVA/offset"))?;
                let icf_shared = goal.kind == TargetKind::Function && cand.icf_shared;
                let contract_sha = match prior.and_then(|p| p.contract_sha256.as_ref()) {
                    Some(prev_sha) => prev_sha.clone(),
                    None => compute_contract_sha256(
                        &library,
                        key,
                        goal.kind,
                        &goal.domain,
                        owner.as_deref(),
                        width,
                        contract_revision,
                    )?,
                };
                let record_sha = if matches!(goal.kind, TargetKind::Function | TargetKind::Vtable) {
                    Some(
                        prior
                            .and_then(|p| p.record_sha256.clone())
                            .unwrap_or_else(|| compute_record_sha256(&library, key, goal.kind)),
                    )
                } else {
                    None
                };

                runtime_entries.insert(
                    key.clone(),
                    RuntimeEntry {
                        kind: goal.kind,
                        value,
                        quarantined: false,
                        prologue: None,
                        domain: Some(goal.domain.clone()),
                        icf_shared,
                        hook_mechanism: None,
                    },
                );
                symbols.push(Symbol {
                    key: key.clone(),
                    id,
                    kind: goal.kind,
                    domain: goal.domain.clone(),
                    contract_revision,
                    status: Status::Available,
                    owner,
                    width,
                    record_sha256: record_sha,
                    contract_sha256: Some(contract_sha),
                });

                let mut anchor = Anchor::new(goal.kind, cand.signatures.clone())
                    .with_domain(goal.domain.clone())
                    .with_icf_shared(icf_shared);
                if let Some(hook) = cand.hook_mechanism {
                    anchor = anchor.with_hook_mechanism(hook);
                }
                anchor_table.anchors.insert(key.clone(), anchor);
                build_entry.offsets.insert(key.clone(), Rva(value));
                if goal.kind == TargetKind::FieldOffset {
                    let sym_owner = symbols.last().and_then(|s| s.owner.as_deref());
                    let sym_width = symbols.last().and_then(|s| s.width);
                    if let Some(spec) =
                        exported_field_spec_for_goal(goal, cand, value, sym_owner, sym_width)?
                    {
                        exported_field_specs.insert(key.clone(), spec);
                    }
                }
                approved_goals.push((goal, id, value));
            }
            GoalStatus::Held => {
                let contract_sha = prior.and_then(|p| p.contract_sha256.clone());
                let record_sha = prior.and_then(|p| p.record_sha256.clone());

                runtime_entries.insert(
                    key.clone(),
                    RuntimeEntry {
                        kind: goal.kind,
                        value: if goal.kind == TargetKind::FieldOffset {
                            u32::MAX
                        } else {
                            0
                        },
                        quarantined: true,
                        prologue: None,
                        domain: Some(goal.domain.clone()),
                        icf_shared: false,
                        hook_mechanism: None,
                    },
                );
                symbols.push(Symbol {
                    key: key.clone(),
                    id,
                    kind: goal.kind,
                    domain: goal.domain.clone(),
                    contract_revision,
                    status: Status::Held,
                    owner,
                    width,
                    record_sha256: record_sha,
                    contract_sha256: contract_sha,
                });

                if let Some(cand) = &goal.candidate {
                    if !cand.signatures.is_empty() {
                        let mut anchor = Anchor::new(goal.kind, cand.signatures.clone())
                            .with_domain(goal.domain.clone());
                        if let Some(hook) = cand.hook_mechanism {
                            anchor = anchor.with_hook_mechanism(hook);
                        }
                        if anchor.validate().is_ok() {
                            anchor_table.anchors.insert(key.clone(), anchor);
                            build_entry.held.insert(key.clone());
                        }
                    }
                }
                held_goals.push((goal, id));
            }
            GoalStatus::Pending | GoalStatus::Lead | GoalStatus::ObservedLive => {}
        }
    }

    // Carry forward any parent symbols missing from the current catalog as Held tombstones
    // so `Package::open_parent` identity monotonicity always holds on release > 1.
    for (prior_key, prev) in prior_by_key {
        let status = if prev.status == Status::Retired {
            Status::Retired
        } else {
            Status::Held
        };
        runtime_entries.insert(
            prior_key.to_owned(),
            RuntimeEntry {
                kind: prev.kind,
                value: if prev.kind == TargetKind::FieldOffset {
                    u32::MAX
                } else {
                    0
                },
                quarantined: true,
                prologue: None,
                domain: Some(prev.domain.clone()),
                icf_shared: false,
                hook_mechanism: None,
            },
        );
        symbols.push(Symbol {
            key: prev.key.clone(),
            id: prev.id,
            kind: prev.kind,
            domain: prev.domain.clone(),
            contract_revision: prev.contract_revision,
            status,
            owner: prev.owner.clone(),
            width: prev.width,
            record_sha256: prev.record_sha256.clone(),
            contract_sha256: prev.contract_sha256.clone(),
        });
    }

    symbols.sort_by_key(|s| s.id);
    let table_bytes = pack(&RuntimeTable {
        schema: RUNTIME_TABLE_SCHEMA.to_owned(),
        build: catalog.build.clone(),
        table_version: opts.release,
        entries: runtime_entries,
    })?;
    let payload_sha256 = file_sha256(&table_bytes);

    let database_sha256 = if is_valid_sha256(&project.revision) {
        project.revision.clone()
    } else {
        let raw_cat = serde_json::to_vec(&catalog).map_err(|e| e.to_string())?;
        file_sha256(&raw_cat)
    };
    let parent_sha256 = parent_pkg.as_ref().map(|(_, _, _, sha)| sha.clone());

    let manifest = Manifest {
        schema: SCHEMA.to_owned(),
        library: library.clone(),
        release: opts.release,
        parent_sha256: parent_sha256.clone(),
        build: catalog.build.clone(),
        database_sha256,
        target: TARGET.to_owned(),
        payload_sha256: payload_sha256.clone(),
        symbols: symbols.clone(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    let manifest_sha256 = file_sha256(&manifest_bytes);

    // Strictly verify the stripped distributable package via `sledgehammer-scan`.
    let opened = Package::open(&manifest_bytes, &table_bytes, &library, &catalog.build)?;
    if let Some((ref pm, ref pt, _, _)) = parent_pkg {
        opened.open_parent(pm, pt)?;
    }

    // Optional Ed25519 signature over the exact `manifest.json` bytes.
    let (sig_bytes, pub_key_hex) = if let Some(ref key_path) = opts.sign_key_path {
        let seed = read_ed25519_seed(key_path)?;
        let signing_key = SigningKey::from_bytes(&seed);
        let signature = signing_key.sign(&manifest_bytes);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let policy = PublisherPolicy {
            public_key: pub_bytes,
            minimum_release: Some(opts.release),
            expected_parent: parent_sha256.as_deref(),
        };
        let _ = Package::open_verified(
            &manifest_bytes,
            &table_bytes,
            &library,
            &catalog.build,
            &policy,
            &signature.to_bytes(),
        )?;
        let hex: String = pub_bytes.iter().map(|b| format!("{b:02x}")).collect();
        (Some(signature.to_bytes().to_vec()), Some(hex))
    } else {
        (None, None)
    };

    // Validate `dev/anchors.json` before touching disk.
    if !build_entry.offsets.is_empty() || !build_entry.held.is_empty() {
        anchor_table
            .builds
            .insert(catalog.build.clone(), build_entry);
    }
    anchor_table
        .validate()
        .map_err(|e| format!("exported anchors.json failed validation: {e}"))?;
    let anchors_bytes = serde_json::to_vec_pretty(&anchor_table).map_err(|e| e.to_string())?;

    let summary_md = render_summary_markdown(
        &library,
        opts.release,
        &catalog.build,
        &manifest_sha256,
        &payload_sha256,
        pub_key_hex.as_deref(),
        exe_image.is_some(),
        &approved_goals,
        &held_goals,
        excluded_in_progress,
    );

    // Write output directories cleanly, preserving strict separation between `dist/package/` and `dev/`.
    let dist_dir = opts.out_dir.join("dist").join("package");
    let dev_dir = opts.out_dir.join("dev");
    fs::create_dir_all(&dist_dir).map_err(|e| format!("create {}: {e}", dist_dir.display()))?;
    fs::create_dir_all(&dev_dir).map_err(|e| format!("create {}: {e}", dev_dir.display()))?;

    write_atomic(&dist_dir.join("manifest.json"), &manifest_bytes)?;
    write_atomic(&dist_dir.join("table.shrt"), &table_bytes)?;
    let mut dist_files = vec![
        "dist/package/manifest.json".to_owned(),
        "dist/package/table.shrt".to_owned(),
    ];
    let sig_path = dist_dir.join("manifest.sig");
    if let Some(ref sig) = sig_bytes {
        write_atomic(&sig_path, sig)?;
        dist_files.push("dist/package/manifest.sig".to_owned());
    } else if sig_path.exists() {
        let _ = fs::remove_file(&sig_path);
    }

    write_atomic(&dev_dir.join("anchors.json"), &anchors_bytes)?;
    write_atomic(&dev_dir.join("summary.md"), summary_md.as_bytes())?;
    let mut dev_files = vec!["dev/anchors.json".to_owned(), "dev/summary.md".to_owned()];

    let field_specs_path = dev_dir.join("field-specs.json");
    let field_specs_sha256 = if exported_field_specs.is_empty() {
        if field_specs_path.exists() {
            let _ = fs::remove_file(&field_specs_path);
        }
        None
    } else {
        let sidecar = FieldSpecsSidecar {
            schema: FIELD_SPECS_SCHEMA.to_owned(),
            library: library.clone(),
            build: catalog.build.clone(),
            fields: exported_field_specs,
        };
        let mut sidecar_bytes =
            serde_json::to_vec_pretty(&sidecar).map_err(|e| format!("field-specs.json: {e}"))?;
        sidecar_bytes.push(b'\n');
        let sha = file_sha256(&sidecar_bytes);
        write_atomic(&field_specs_path, &sidecar_bytes)?;
        dev_files.push("dev/field-specs.json".to_owned());
        Some(sha)
    };

    if opts.include_sdk_rs {
        let sdk_rs = render_sdk_rs(
            &library,
            opts.release,
            &catalog.build,
            &manifest_sha256,
            &symbols,
            &approved_goals,
        );
        write_atomic(&dev_dir.join("sdk.rs"), sdk_rs.as_bytes())?;
        dev_files.push("dev/sdk.rs".to_owned());
    }

    if opts.include_sdk_h {
        let sdk_h = render_sdk_h(
            &library,
            opts.release,
            &catalog.build,
            &manifest_sha256,
            &symbols,
            &approved_goals,
        );
        write_atomic(&dev_dir.join("sdk.h"), sdk_h.as_bytes())?;
        dev_files.push("dev/sdk.h".to_owned());
    }

    Ok(ExportReport {
        library,
        release: opts.release,
        build: catalog.build,
        manifest_sha256,
        payload_sha256,
        field_specs_sha256,
        parent_sha256,
        signed: sig_bytes.is_some(),
        publisher_public_key_hex: pub_key_hex,
        verified_on_exe: exe_image.is_some(),
        approved_count: approved_goals.len(),
        held_count: held_goals.len(),
        excluded_in_progress,
        anchors_exported: anchor_table.anchors.len(),
        dist_files,
        dev_files,
        out_dir: opts.out_dir.display().to_string(),
    })
}

fn verify_approved_goal_ready(
    catalog: &GoalCatalog,
    goal: &Goal,
    exe_image: Option<&PeImage<'_>>,
) -> Result<(), String> {
    let assess = catalog.assess(goal);
    if assess.has_contradictions {
        return Err(format!(
            "approved goal '{}' has unresolved contradictory evidence; hold or re-verify first",
            goal.id
        ));
    }
    // A carried approval keeps the evidence of older builds as history. It rests on the
    // carry's own evidence, which is of this build.
    let carried = goal.approval.as_ref().is_some_and(|a| a.carried.is_some());
    let stale = goal
        .evidence
        .iter()
        .any(|e| e.stale && (!carried || e.build == catalog.build));
    if stale {
        return Err(format!(
            "approved goal '{}' has stale evidence; re-verify on the current build first",
            goal.id
        ));
    }
    let cand = goal
        .candidate
        .as_ref()
        .ok_or_else(|| format!("approved goal '{}' has no candidate locator", goal.id))?;
    let expected = cand
        .rva
        .ok_or_else(|| format!("approved goal '{}' has no resolved RVA/offset", goal.id))?;
    if cand.signatures.is_empty() {
        return Err(format!(
            "approved goal '{}' has no fallback signatures",
            goal.id
        ));
    }
    if goal.kind == TargetKind::FieldOffset {
        if expected > MAX_FIELD_OFFSET {
            return Err(format!(
                "approved field goal '{}' offset 0x{expected:X} exceeds MAX_FIELD_OFFSET",
                goal.id
            ));
        }
    } else if expected == 0 {
        return Err(format!(
            "approved goal '{}' has zero RVA; non-field bindings must have RVA > 0",
            goal.id
        ));
    }
    if let Some(img) = exe_image {
        for (idx, sig) in cand.signatures.iter().enumerate() {
            let resolved = sig
                .resolve(img)
                .map_err(|e| format!("approved goal '{}' signature #{idx}: {e}", goal.id))?;
            goal.kind
                .check(img, resolved)
                .map_err(|e| format!("approved goal '{}' signature #{idx}: {e}", goal.id))?;
            if resolved.0 != expected {
                return Err(format!(
                    "approved goal '{}' signature #{idx} resolved to 0x{:X}, disagreeing with recorded 0x{expected:X}",
                    goal.id, resolved.0
                ));
            }
        }
    } else if cand.verified_build.as_deref() != Some(catalog.build.as_str()) {
        return Err(format!(
            "approved goal '{}' is not verified on build {}; pass --exe or run `goals verify` first",
            goal.id,
            &catalog.build[..8]
        ));
    }
    Ok(())
}

fn is_valid_package_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

/// Sanitizes a struct/class owner name into a valid `sledgehammer-scan` package identifier
/// (`[A-Za-z0-9._-]`, 1..=128 chars), undecorating MSVC RTTI names and preserving ASCII case
/// so framework table owners like `PlayerCharacter` match without case loss.
#[must_use]
pub fn sanitize_field_owner(raw: &str) -> String {
    let readable = undecorate_type_name(raw.trim());
    let normalized = readable.replace("::", ".");
    let mut segments: Vec<String> = Vec::new();
    for seg in normalized.split('.') {
        let mut clean = String::new();
        let mut prev_sep = false;
        for ch in seg.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                clean.push(ch);
                prev_sep = false;
            } else if !prev_sep && !clean.is_empty() {
                clean.push('-');
                prev_sep = true;
            }
        }
        let trimmed = clean.trim_matches(|c| c == '-' || c == '_');
        if !trimmed.is_empty() {
            segments.push(trimmed.to_owned());
        }
    }
    let joined = segments.join(".");
    if joined.is_empty() {
        "game".to_owned()
    } else if joined.len() > 128 {
        joined[..128].trim_end_matches('.').to_owned()
    } else {
        joined
    }
}

fn field_metadata_for_goal(goal: &Goal) -> (Option<String>, Option<u64>) {
    if goal.kind != TargetKind::FieldOffset {
        return (None, None);
    }
    if let Some(fs) = goal.candidate.as_ref().and_then(|c| c.field_spec.as_ref()) {
        let clean = sanitize_field_owner(&fs.owner);
        return (Some(clean), Some(fs.value_type.size()));
    }
    if let Some(contract) = goal.candidate.as_ref().and_then(|c| c.contract.as_deref()) {
        if let Some((owner, _, width)) = parse_field(contract) {
            if matches!(width, 1 | 2 | 4 | 8) {
                let clean = sanitize_field_owner(owner);
                return (Some(clean), Some(width));
            }
        }
    }
    let source_width = match &goal.source {
        GoalSource::FrameworkScreenValue {
            value_type: Some(vt),
            ..
        } => FieldValueType::parse(vt).ok().map(FieldValueType::size),
        _ => None,
    };
    let owner_prefix = goal
        .id
        .split('.')
        .next()
        .map(sanitize_field_owner)
        .filter(|s| is_valid_package_ident(s))
        .unwrap_or_else(|| "game".to_owned());
    (Some(owner_prefix), Some(source_width.unwrap_or(4)))
}

fn exported_field_spec_for_goal(
    goal: &Goal,
    cand: &crate::goals::GoalCandidate,
    offset: u32,
    manifest_owner: Option<&str>,
    manifest_width: Option<u64>,
) -> Result<Option<ExportedFieldSpec>, String> {
    let expected_width = manifest_width.ok_or_else(|| {
        format!(
            "approved field_offset goal '{}' is missing manifest width",
            goal.id
        )
    })?;
    let resolved: Option<(String, FieldValueType)> = if let Some(ref fs) = cand.field_spec {
        if fs.value_type.size() != expected_width {
            return Err(format!(
                "approved field_offset goal '{}' field_spec type '{}' ({}B) disagrees with manifest width {}B",
                goal.id,
                fs.value_type.as_str(),
                fs.value_type.size(),
                expected_width
            ));
        }
        Some((fs.owner.trim().to_owned(), fs.value_type))
    } else if let GoalSource::FrameworkScreenValue {
        value_type: Some(ref vt),
        ..
    } = goal.source
    {
        match FieldValueType::parse(vt) {
            Ok(parsed) if parsed.size() == expected_width => {
                let owner = cand
                    .contract
                    .as_deref()
                    .and_then(parse_field)
                    .map(|(o, _, _)| o.to_owned())
                    .or_else(|| manifest_owner.map(str::to_owned))
                    .unwrap_or_else(|| "game".to_owned());
                Some((owner, parsed))
            }
            _ => None,
        }
    } else if let Some(contract) = cand.contract.as_deref() {
        if let Some((owner, _, width)) = parse_field(contract) {
            if width == expected_width {
                let ty = match width {
                    1 => Some(FieldValueType::U8),
                    2 => Some(FieldValueType::U16),
                    4 => Some(FieldValueType::U32),
                    8 => Some(FieldValueType::U64),
                    _ => None,
                };
                ty.map(|t| (owner.to_owned(), t))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(resolved.map(|(owner, value_type)| ExportedFieldSpec {
        owner,
        value_type,
        width: value_type.size(),
        offset,
        signatures: cand.signatures.clone(),
    }))
}

fn compute_contract_sha256(
    library: &str,
    key: &str,
    kind: TargetKind,
    domain: &str,
    owner: Option<&str>,
    width: Option<u64>,
    contract_revision: u32,
) -> Result<String, String> {
    let payload = serde_json::to_vec(&json!([
        library,
        key,
        kind,
        domain,
        owner,
        width,
        contract_revision,
    ]))
    .map_err(|e| e.to_string())?;
    Ok(file_sha256(&payload))
}

fn compute_record_sha256(library: &str, key: &str, kind: TargetKind) -> String {
    let payload = serde_json::to_vec(&json!([library, kind, key])).unwrap_or_default();
    file_sha256(&payload)
}

fn read_ed25519_seed(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read(path).map_err(|e| format!("--sign-key {}: {e}", path.display()))?;
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        return Ok(seed);
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "signing key must be 32 raw bytes or 64 hex characters".to_owned())?
        .trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("signing key must be 32 raw bytes or 64 hex characters".into());
    }
    let mut seed = [0u8; 32];
    for (i, slot) in seed.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)
            .map_err(|_| "invalid hex byte in signing key".to_owned())?;
    }
    Ok(seed)
}

#[allow(clippy::too_many_arguments)]
fn render_summary_markdown(
    library: &str,
    release: u32,
    build: &str,
    manifest_sha256: &str,
    payload_sha256: &str,
    pub_key_hex: Option<&str>,
    verified_on_exe: bool,
    approved: &[(&Goal, u64, u32)],
    held: &[(&Goal, u64)],
    excluded_in_progress: usize,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Sledgehammer Address Bundle Summary — `{library}` (release {release})"
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **Build SHA-256:** `{build}`");
    let _ = writeln!(out, "- **Manifest SHA-256:** `{manifest_sha256}`");
    let _ = writeln!(
        out,
        "- **Payload (`table.shrt`) SHA-256:** `{payload_sha256}`"
    );
    let _ = writeln!(
        out,
        "- **Verified against EXE during export:** {}",
        if verified_on_exe {
            "yes"
        } else {
            "cached build verification"
        }
    );
    if let Some(pk) = pub_key_hex {
        let _ = writeln!(out, "- **Ed25519 Signed:** yes (public key `{pk}`)");
    } else {
        let _ = writeln!(out, "- **Ed25519 Signed:** no (unsigned local bundle)");
    }
    let _ = writeln!(
        out,
        "- **Counts:** {} approved binding(s), {} held tombstone(s), {} in-progress goal(s) excluded",
        approved.len(),
        held.len(),
        excluded_in_progress
    );

    let _ = writeln!(out);
    let _ = writeln!(out, "## Approved Bindings");
    let _ = writeln!(out);
    if approved.is_empty() {
        let _ = writeln!(out, "_None._");
    } else {
        let _ = writeln!(
            out,
            "| ID | Key | Kind | Domain | Value | Signatures | Approval Reason |"
        );
        let _ = writeln!(out, "| ---: | --- | --- | --- | --- | ---: | --- |");
        for (goal, sym_id, val) in approved {
            let sigs = goal.candidate.as_ref().map_or(0, |c| c.signatures.len());
            let reason = goal
                .approval
                .as_ref()
                .map_or("", |a| a.reason.as_str())
                .replace('|', "\\|");
            let _ = writeln!(
                out,
                "| {sym_id} | `{}` | `{}` | `{}` | `0x{val:X}` | {sigs} | {reason} |",
                goal.id,
                goal.kind.as_str(),
                goal.domain
            );
        }
    }

    if !held.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "## Held Tombstones");
        let _ = writeln!(out);
        let _ = writeln!(out, "| ID | Key | Kind | Domain | Hold Reason |");
        let _ = writeln!(out, "| ---: | --- | --- | --- | --- |");
        for (goal, sym_id) in held {
            let reason = goal
                .hold_reason
                .as_deref()
                .unwrap_or("Held")
                .replace('|', "\\|");
            let _ = writeln!(
                out,
                "| {sym_id} | `{}` | `{}` | `{}` | {reason} |",
                goal.id,
                goal.kind.as_str(),
                goal.domain
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> **Distribution note:** Ship only `dist/package/` (`manifest.json`, `table.shrt`, and optional `manifest.sig`). Keep `dev/` private on your development machine."
    );
    out
}

fn const_ident(key: &str) -> String {
    let mut out = String::new();
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        format!("S_{out}")
    } else {
        out
    }
}

fn render_sdk_rs(
    library: &str,
    release: u32,
    build: &str,
    manifest_sha256: &str,
    symbols: &[Symbol],
    approved: &[(&Goal, u64, u32)],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "// Generated by Sledgehammer portable export (private dev SDK; do not edit by hand)."
    );
    let _ = writeln!(out, "// Build SHA-256: {build}");
    let _ = writeln!(out);
    let _ = writeln!(out, "pub const LIBRARY: &str = {library:?};");
    let _ = writeln!(out, "pub const RELEASE: u32 = {release};");
    let _ = writeln!(out, "pub const BUILD_SHA256: &str = {build:?};");
    let _ = writeln!(
        out,
        "pub const MANIFEST_SHA256: &str = {manifest_sha256:?};"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/// Stable numeric symbol IDs matching `dist/package/manifest.json`."
    );
    let _ = writeln!(out, "pub mod ids {{");
    for sym in symbols {
        let ident = const_ident(&sym.key);
        let note = match sym.status {
            Status::Available => "Approved",
            Status::Held => "Held tombstone",
            Status::Retired => "Retired tombstone",
        };
        let _ = writeln!(out, "    /// `{}` ({}, {note})", sym.key, sym.kind.as_str());
        let _ = writeln!(out, "    pub const {ident}: u64 = {};", sym.id);
    }
    let _ = writeln!(out, "}}");

    let rvas: Vec<_> = approved
        .iter()
        .filter(|(g, _, _)| g.kind != TargetKind::FieldOffset)
        .collect();
    if !rvas.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "/// Approved RVAs for build `{}` (for exact-build development reference).",
            &build[..12]
        );
        let _ = writeln!(out, "pub mod rvas {{");
        for (goal, _, val) in rvas {
            let ident = const_ident(&goal.id);
            let _ = writeln!(out, "    /// `{}` ({})", goal.id, goal.kind.as_str());
            let _ = writeln!(out, "    pub const {ident}: u32 = 0x{val:08X};");
        }
        let _ = writeln!(out, "}}");
    }

    let fields: Vec<_> = approved
        .iter()
        .filter(|(g, _, _)| g.kind == TargetKind::FieldOffset)
        .collect();
    if !fields.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "/// Approved struct field offsets for build `{}`.",
            &build[..12]
        );
        let _ = writeln!(out, "pub mod field_offsets {{");
        for (goal, _, val) in fields {
            let ident = const_ident(&goal.id);
            let _ = writeln!(out, "    /// `{}`", goal.id);
            let _ = writeln!(out, "    pub const {ident}: u32 = 0x{val:X};");
        }
        let _ = writeln!(out, "}}");
    }

    out
}

fn render_sdk_h(
    library: &str,
    release: u32,
    build: &str,
    manifest_sha256: &str,
    symbols: &[Symbol],
    approved: &[(&Goal, u64, u32)],
) -> String {
    let guard = format!("SH_BUNDLE_{}_H", const_ident(library));
    let mut out = String::new();
    let _ = writeln!(
        out,
        "/* Generated by Sledgehammer portable export (private dev header; do not edit by hand). */"
    );
    let _ = writeln!(out, "#ifndef {guard}");
    let _ = writeln!(out, "#define {guard}");
    let _ = writeln!(out);
    let _ = writeln!(out, "#include <stdint.h>");
    let _ = writeln!(out);
    let _ = writeln!(out, "#define SH_LIBRARY {library:?}");
    let _ = writeln!(out, "#define SH_RELEASE {release}u");
    let _ = writeln!(out, "#define SH_BUILD_SHA256 {build:?}");
    let _ = writeln!(out, "#define SH_MANIFEST_SHA256 {manifest_sha256:?}");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "/* Stable numeric symbol IDs matching dist/package/manifest.json */"
    );
    for sym in symbols {
        let ident = const_ident(&sym.key);
        let status = match sym.status {
            Status::Available => "approved",
            Status::Held => "held",
            Status::Retired => "retired",
        };
        let _ = writeln!(
            out,
            "#define SH_ID_{ident} UINT64_C({}) /* {} ({status}) */",
            sym.id, sym.key
        );
    }

    let rvas: Vec<_> = approved
        .iter()
        .filter(|(g, _, _)| g.kind != TargetKind::FieldOffset)
        .collect();
    if !rvas.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "/* Approved RVAs for build {} */", &build[..12]);
        for (goal, _, val) in rvas {
            let ident = const_ident(&goal.id);
            let _ = writeln!(
                out,
                "#define SH_RVA_{ident} UINT32_C(0x{val:08X}) /* {} */",
                goal.id
            );
        }
    }

    let fields: Vec<_> = approved
        .iter()
        .filter(|(g, _, _)| g.kind == TargetKind::FieldOffset)
        .collect();
    if !fields.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "/* Approved struct field offsets for build {} */",
            &build[..12]
        );
        for (goal, _, val) in fields {
            let ident = const_ident(&goal.id);
            let _ = writeln!(
                out,
                "#define SH_OFF_{ident} UINT32_C(0x{val:X}) /* {} */",
                goal.id
            );
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(out, "#endif /* {guard} */");
    out
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = parent.join(format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("out"),
        std::process::id()
    ));
    fs::write(&tmp, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{}: {e}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_library_name_produces_valid_identifiers() {
        assert_eq!(sanitize_library_name("Cyberpunk 2077"), "cyberpunk-2077");
        assert_eq!(sanitize_library_name("fablex.core"), "fablex.core");
        assert_eq!(sanitize_library_name("///"), "sledgehammer.game");
        assert!(is_valid_package_ident(&sanitize_library_name(
            "My Game (v2.1)"
        )));
    }

    #[test]
    fn const_ident_handles_dots_dashes_and_leading_digits() {
        assert_eq!(
            const_ident("jackpot.reflection_table"),
            "JACKPOT_REFLECTION_TABLE"
        );
        assert_eq!(const_ident("2077.core-tick"), "S_2077_CORE_TICK");
    }
}
