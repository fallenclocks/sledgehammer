//! Bounded Rust Ghidra headless runner and resumable `sledgehammer.structure/2` cache.
//!
//! Launches `analyzeHeadless` with `-noanalysis` by default (targeted function
//! formation and SSA P-Code extraction only, zero decompiler C output) under a
//! strict process wall-clock timeout, validates every output against the PE image,
//! and caches per-function hypotheses under `<project>/structure/v2/` tracked by
//! the project [`Ledger`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sledgehammer_scan::{is_valid_sha256, PeImage};
use tempfile::Builder;

use crate::inventory;
use crate::naming::file_sha256;
use crate::project::{self, Ledger, State, Writer};
use crate::structure_v2::{
    BatchSettings, FunctionHypothesis, FunctionStatus, StructureBatch, MAX_BATCH_BYTES,
    MAX_FUNCTIONS, STRUCTURE_V2_SCHEMA,
};
use crate::toolchain::{self, ResolvedToolchain, GHIDRA_HOME_ENV, JAVA_HOME_ENV};

/// Embedded clean-room Ghidra headless P-Code exporter script.
pub const EMBEDDED_EXPORTER_JAVA: &str =
    include_str!("../../../scripts/ghidra/ExportSledgehammerPcode.java");

/// Default provider tag emitted by [`EMBEDDED_EXPORTER_JAVA`].
pub const DEFAULT_PROVIDER: &str = "ghidra.pcode";

/// Default simplification style passed to Ghidra's decompiler interface.
pub const DEFAULT_SIMPLIFY_STYLE: &str = "decompile";

/// Default analysis mode (`"targeted"` passes `-noanalysis` to `analyzeHeadless`).
pub const DEFAULT_ANALYSIS_MODE: &str = "targeted";

/// Upper bound on per-function decompilation timeout (1 hour).
pub const MAX_DECOMPILE_TIMEOUT_SECS: u32 = 3600;

const MAX_REQUEST_BYTES: usize = 32 << 20;
const MAX_EXPORTER_BYTES: u64 = 16 << 20;
const CACHE_META_SCHEMA: &str = "sledgehammer.structure.cache_meta/1";
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const HARD_TIMEOUT_GRACE_SECS: u64 = 30;
const MAX_LOG_TAIL_BYTES: usize = 2048;

/// Returns the lowercase 64-hex SHA-256 digest of [`EMBEDDED_EXPORTER_JAVA`].
#[must_use]
pub fn embedded_exporter_sha256() -> String {
    file_sha256(EMBEDDED_EXPORTER_JAVA.as_bytes())
}

/// One target function request for [`ExportSledgehammerPcode.java`](EMBEDDED_EXPORTER_JAVA).
///
/// `type_hints` maps zero-based parameter indices to caller-supplied type names
/// and serializes as `[{"param_index": k, "type_name": v}]` to match the Java
/// exporter's `readRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetRequest {
    /// Target function entry RVA relative to the PE image base.
    pub rva: u32,
    /// Optional parameter index -> type name hints.
    #[serde(
        default,
        serialize_with = "serialize_type_hints",
        deserialize_with = "deserialize_type_hints"
    )]
    pub type_hints: BTreeMap<u32, String>,
}

impl TargetRequest {
    /// Creates a target request with no type hints.
    #[must_use]
    pub const fn new(rva: u32) -> Self {
        Self {
            rva,
            type_hints: BTreeMap::new(),
        }
    }

    /// Creates a target request with caller-supplied parameter type hints.
    #[must_use]
    pub const fn with_hints(rva: u32, type_hints: BTreeMap<u32, String>) -> Self {
        Self { rva, type_hints }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireTypeHint<'a> {
    param_index: u32,
    type_name: &'a str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnedWireTypeHint {
    param_index: u32,
    type_name: String,
}

fn serialize_type_hints<S>(hints: &BTreeMap<u32, String>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    let mut seq = serializer.serialize_seq(Some(hints.len()))?;
    for (&param_index, type_name) in hints {
        seq.serialize_element(&WireTypeHint {
            param_index,
            type_name: type_name.as_str(),
        })?;
    }
    seq.end()
}

fn deserialize_type_hints<'de, D>(deserializer: D) -> Result<BTreeMap<u32, String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct HintsVisitor;

    impl<'de> Visitor<'de> for HintsVisitor {
        type Value = BTreeMap<u32, String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a sequence of {param_index, type_name} objects, a map, or null")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(BTreeMap::new())
        }

        fn visit_none<E>(self) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Ok(BTreeMap::new())
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some(item) = seq.next_element::<OwnedWireTypeHint>()? {
                match out.get(&item.param_index) {
                    Some(existing) if existing != &item.type_name => {
                        return Err(de::Error::custom(format!(
                            "conflicting type_hints for param_index {}: '{existing}' vs '{}'",
                            item.param_index, item.type_name
                        )));
                    }
                    _ => {
                        out.entry(item.param_index).or_insert(item.type_name);
                    }
                }
            }
            Ok(out)
        }

        fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some((key, val)) = map.next_entry::<String, String>()? {
                let idx: u32 = key.parse().map_err(|_| {
                    de::Error::custom(format!("invalid parameter index key '{key}'"))
                })?;
                out.entry(idx).or_insert(val);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(HintsVisitor)
}

/// Options controlling bounded Ghidra headless execution and project caching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecompileOptions {
    /// Per-function decompile timeout in seconds (default `30`, max `3600`).
    pub decompile_timeout_secs: u32,
    /// Batch deadline in seconds passed to the exporter (default `300`).
    pub batch_timeout_secs: u64,
    /// Maximum functions accepted per run (default `256`, max `50_000`).
    pub max_functions: usize,
    /// Analysis mode: `"targeted"` (passes `-noanalysis`) or `"auto"`.
    pub analysis_mode: String,
    /// Whether to read/reuse cached per-function entries in `<project>/structure/v2/`.
    pub use_cache: bool,
    /// Optional explicit toolchain directory overriding default resolution.
    pub tools_dir: Option<PathBuf>,
    /// Optional local Java script overriding [`EMBEDDED_EXPORTER_JAVA`].
    pub exporter_override: Option<PathBuf>,
}

impl Default for DecompileOptions {
    fn default() -> Self {
        Self {
            decompile_timeout_secs: 30,
            batch_timeout_secs: 300,
            max_functions: 256,
            analysis_mode: DEFAULT_ANALYSIS_MODE.to_owned(),
            use_cache: true,
            tools_dir: None,
            exporter_override: None,
        }
    }
}

impl DecompileOptions {
    /// Validates option bounds before running Ghidra or touching caches.
    ///
    /// # Errors
    /// Returns an error if timeouts, `max_functions`, or `analysis_mode` are out of range.
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_DECOMPILE_TIMEOUT_SECS).contains(&self.decompile_timeout_secs) {
            return Err(format!(
                "decompile_timeout_secs must be in 1..={MAX_DECOMPILE_TIMEOUT_SECS} (got {})",
                self.decompile_timeout_secs
            ));
        }
        if self.batch_timeout_secs == 0 {
            return Err("batch_timeout_secs must be at least 1".into());
        }
        if !(1..=MAX_FUNCTIONS).contains(&self.max_functions) {
            return Err(format!(
                "max_functions must be in 1..={MAX_FUNCTIONS} (got {})",
                self.max_functions
            ));
        }
        if !matches!(self.analysis_mode.as_str(), "targeted" | "auto") {
            return Err(format!(
                "analysis_mode must be 'targeted' or 'auto' (got '{}')",
                self.analysis_mode
            ));
        }
        Ok(())
    }

    fn to_batch_settings(&self) -> BatchSettings {
        BatchSettings {
            decompile_timeout_secs: self.decompile_timeout_secs,
            max_functions: self.max_functions,
            analysis_mode: self.analysis_mode.clone(),
            simplify_style: DEFAULT_SIMPLIFY_STYLE.to_owned(),
            c_output: false,
        }
    }
}

/// Toolchain and exporter script provenance identifying a compatible cache namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainIdentity {
    /// Provider name (default `"ghidra.pcode"`).
    pub provider: String,
    /// Ghidra version string (for example `"12.2"` or `"unknown"`).
    pub tool_version: String,
    /// JDK version string (for example `"25.0.5.1+2"` or `"unknown"`).
    pub jdk_version: String,
    /// Lowercase 64-hex SHA-256 of the exporter script.
    pub exporter_sha256: String,
}

impl ToolchainIdentity {
    /// Builds a [`ToolchainIdentity`] from a resolved toolchain and exporter digest.
    #[must_use]
    pub fn from_resolved(resolved: &ResolvedToolchain, exporter_sha256: String) -> Self {
        Self {
            provider: DEFAULT_PROVIDER.to_owned(),
            tool_version: resolved
                .ghidra_version
                .clone()
                .filter(|v| is_valid_token(v))
                .unwrap_or_else(|| "unknown".to_owned()),
            jdk_version: resolved
                .jdk_version
                .clone()
                .filter(|v| is_valid_token(v))
                .unwrap_or_else(|| "unknown".to_owned()),
            exporter_sha256,
        }
    }

    fn validate(&self) -> Result<(), String> {
        if !is_valid_token(&self.provider) {
            return Err(format!("invalid provider '{}'", self.provider));
        }
        if !is_valid_token(&self.tool_version) {
            return Err(format!("invalid tool_version '{}'", self.tool_version));
        }
        if !is_valid_token(&self.jdk_version) {
            return Err(format!("invalid jdk_version '{}'", self.jdk_version));
        }
        if !is_valid_sha256(&self.exporter_sha256) {
            return Err(format!(
                "invalid exporter_sha256 '{}'",
                self.exporter_sha256
            ));
        }
        Ok(())
    }
}

/// Result summary returned by [`run_cached`] and [`run_cached_with_executor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompileReport {
    /// Validated `sledgehammer.structure/2` batch for the requested targets.
    pub batch: StructureBatch,
    /// Number of requested targets served from cache.
    pub cache_hits: usize,
    /// Number of requested targets executed in this run.
    pub executed: usize,
    /// Deterministic 32-hex cache key.
    pub cache_key: String,
    /// Path to `<project>/structure/v2/<cache_key>.json` when cached into a project.
    pub cache_path: Option<PathBuf>,
    /// Elapsed wall-clock time in milliseconds.
    pub elapsed_ms: u128,
}

#[derive(Serialize)]
struct WireExportRequest<'a> {
    build: &'a str,
    expected_image_base: u64,
    decompile_timeout_secs: u32,
    batch_timeout_secs: u64,
    max_functions: usize,
    analysis_mode: &'a str,
    exporter_sha256: &'a str,
    targets: &'a [TargetRequest],
}

#[derive(Serialize)]
struct CacheKeyInput<'a> {
    schema: &'a str,
    build: &'a str,
    provider: &'a str,
    tool_version: &'a str,
    jdk_version: &'a str,
    exporter_sha256: &'a str,
    settings: &'a BatchSettings,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheMeta {
    schema: String,
    cache_key: String,
    build: String,
    target_hint_hashes: BTreeMap<u32, String>,
}

/// Computes the deterministic 32-hex cache key for a build, toolchain identity, and settings.
#[must_use]
pub fn cache_key(build: &str, identity: &ToolchainIdentity, settings: &BatchSettings) -> String {
    let input = CacheKeyInput {
        schema: STRUCTURE_V2_SCHEMA,
        build,
        provider: &identity.provider,
        tool_version: &identity.tool_version,
        jdk_version: &identity.jdk_version,
        exporter_sha256: &identity.exporter_sha256,
        settings,
    };
    let encoded = serde_json::to_vec(&input).unwrap_or_default();
    let digest = file_sha256(&encoded);
    digest[..32].to_owned()
}

/// Returns the project ledger job ID (`structure_v2:<build_short>:<cache_key>`).
#[must_use]
pub fn cache_job_id(build: &str, key: &str) -> String {
    let short_len = build.len().min(16);
    let build_short = &build[..short_len];
    project::ledger_id("structure_v2", &format!("{build_short}:{key}"))
}

/// Returns the version string recorded in `ledger.json` for a `structure_v2` job.
#[must_use]
pub fn ledger_version(identity: &ToolchainIdentity, settings: &BatchSettings) -> String {
    format!(
        "{}|{}|{}|{}|{}",
        identity.tool_version,
        identity.jdk_version,
        identity.exporter_sha256,
        settings.analysis_mode,
        settings.decompile_timeout_secs
    )
}

/// Parses a `--targets` JSON file (`[TargetRequest, ...]` or `{"targets": [...]}`).
///
/// # Errors
/// Returns an error if the JSON exceeds [`MAX_REQUEST_BYTES`] or does not match either shape.
pub fn parse_targets_json(bytes: &[u8]) -> Result<Vec<TargetRequest>, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TargetsWrapper {
        targets: Vec<TargetRequest>,
    }

    if bytes.is_empty() || bytes.len() > MAX_REQUEST_BYTES {
        return Err(format!(
            "targets JSON is empty or exceeds {MAX_REQUEST_BYTES} byte limit"
        ));
    }
    if let Ok(list) = serde_json::from_slice::<Vec<TargetRequest>>(bytes) {
        return Ok(list);
    }
    let wrapped: TargetsWrapper = serde_json::from_slice(bytes).map_err(|e| {
        format!("invalid targets JSON (expected array or {{\"targets\": [...]}}): {e}")
    })?;
    Ok(wrapped.targets)
}

/// Resolves a ready Ghidra + JDK toolchain using the current process environment.
///
/// # Errors
/// Returns an actionable error telling the developer how to install or configure
/// Ghidra and JDK 25 if either entrypoint is unavailable.
pub fn resolve_ready_toolchain(tools_dir: Option<&Path>) -> Result<ResolvedToolchain, String> {
    resolve_ready_toolchain_with_env(tools_dir, &toolchain::process_env())
}

/// Resolves a ready Ghidra + JDK toolchain using an explicit environment map.
///
/// # Errors
/// Returns an actionable error telling the developer how to install or configure
/// Ghidra and JDK 25 if either entrypoint is unavailable.
pub fn resolve_ready_toolchain_with_env(
    tools_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> Result<ResolvedToolchain, String> {
    let resolved = match toolchain::resolve_with_env(tools_dir, env) {
        Ok(r) => r,
        Err(err) => {
            let has_ghidra = env
                .get(GHIDRA_HOME_ENV)
                .is_some_and(|v| !v.trim().is_empty());
            let has_java = env.get(JAVA_HOME_ENV).is_some_and(|v| !v.trim().is_empty());
            if tools_dir.is_none() && has_ghidra && has_java {
                let empty = Builder::new()
                    .prefix("sledgehammer-empty-tools-")
                    .tempdir()
                    .map_err(|_| err.clone())?;
                toolchain::resolve_with_env(Some(empty.path()), env)?
            } else {
                return Err(err);
            }
        }
    };
    if resolved.is_ready() && resolved.ghidra_home.is_some() && resolved.java_home.is_some() {
        return Ok(resolved);
    }

    let mut missing = Vec::new();
    if resolved.analyze_headless.is_none() || resolved.ghidra_home.is_none() {
        missing.push(format!("Ghidra (source: {})", resolved.ghidra_source));
    }
    if resolved.java_bin.is_none() || resolved.java_home.is_none() {
        missing.push(format!("JDK 25 (source: {})", resolved.java_source));
    }
    let manifest_note = resolved
        .manifest_error
        .as_deref()
        .map(|e| format!(" [manifest error: {e}]"))
        .unwrap_or_default();

    Err(format!(
        "Ghidra headless toolchain is not ready ({} missing){manifest_note}. \
         Run `sledgehammer-discover toolchain install ghidra` or set {GHIDRA_HOME_ENV} and {JAVA_HOME_ENV}.",
        missing.join(", ")
    ))
}

/// Executes Ghidra headless P-Code extraction on `exe_path` for `targets` without caching.
///
/// Uses an ephemeral `tempfile::TempDir` for the Ghidra project and scripts,
/// enforces a hard process timeout (`batch_timeout_secs + 30` seconds), and
/// validates the emitted `sledgehammer.structure/2` JSON against the PE image.
///
/// # Errors
/// Returns an error if options/targets are invalid, toolchain is missing, Ghidra
/// fails or times out, or the returned batch fails PE image validation.
pub fn run_ghidra_batch(
    exe_path: &Path,
    targets: &[TargetRequest],
    options: &DecompileOptions,
) -> Result<StructureBatch, String> {
    run_ghidra_batch_with_env(exe_path, targets, options, &toolchain::process_env())
}

/// Like [`run_ghidra_batch`], resolving the toolchain against an explicit environment map.
///
/// # Errors
/// Same error conditions as [`run_ghidra_batch`].
pub fn run_ghidra_batch_with_env(
    exe_path: &Path,
    targets: &[TargetRequest],
    options: &DecompileOptions,
    env: &BTreeMap<String, String>,
) -> Result<StructureBatch, String> {
    options.validate()?;
    let dedup_targets = normalize_targets(targets, options.max_functions)?;
    let resolved = resolve_ready_toolchain_with_env(options.tools_dir.as_deref(), env)?;
    let (exporter_source, exporter_sha256) =
        resolve_exporter(options.exporter_override.as_deref())?;
    let identity = ToolchainIdentity::from_resolved(&resolved, exporter_sha256);

    let exe_bytes = read_exe_bytes(exe_path)?;
    let image =
        PeImage::from_file_bytes(&exe_bytes).map_err(|e| format!("{}: {e}", exe_path.display()))?;
    let build = file_sha256(&exe_bytes);

    run_ghidra_batch_internal(
        exe_path,
        &exe_bytes,
        &image,
        &build,
        &dedup_targets,
        options,
        &resolved,
        &identity,
        &exporter_source,
    )
}

/// Runs cached decompilation using the live Ghidra headless toolchain.
///
/// Stores per-function hypotheses under `<project_dir>/structure/v2/<cache_key>.json`
/// and tracks execution status in `<project_dir>/ledger.json`.
///
/// # Errors
/// Returns an error if toolchain resolution fails, options/targets are invalid,
/// project locking or storage fails, or Ghidra execution fails.
pub fn run_cached(
    project_dir: &Path,
    exe_path: &Path,
    targets: &[TargetRequest],
    options: &DecompileOptions,
) -> Result<DecompileReport, String> {
    options.validate()?;
    let resolved = resolve_ready_toolchain(options.tools_dir.as_deref())?;
    let (exporter_source, exporter_sha256) =
        resolve_exporter(options.exporter_override.as_deref())?;
    let identity = ToolchainIdentity::from_resolved(&resolved, exporter_sha256);

    let exe_bytes = read_exe_bytes(exe_path)?;
    let image =
        PeImage::from_file_bytes(&exe_bytes).map_err(|e| format!("{}: {e}", exe_path.display()))?;
    let build = file_sha256(&exe_bytes);

    run_cached_with_executor(
        project_dir,
        exe_path,
        targets,
        options,
        &identity,
        |missing, opts, id| {
            run_ghidra_batch_internal(
                exe_path,
                &exe_bytes,
                &image,
                &build,
                missing,
                opts,
                &resolved,
                id,
                &exporter_source,
            )
        },
    )
}

/// Runs resumable cached decompilation using a caller-supplied executor closure.
///
/// This enables deterministic offline testing of cold, warm, partial-resume, and
/// `type_hints`-invalidation behavior without requiring a live Ghidra install.
///
/// # Errors
/// Returns an error on invalid options/targets/identity, unsafe project directory,
/// writer lock contention, ledger failure, executor error, or batch validation failure.
pub fn run_cached_with_executor<F>(
    project_dir: &Path,
    exe_path: &Path,
    targets: &[TargetRequest],
    options: &DecompileOptions,
    identity: &ToolchainIdentity,
    mut executor: F,
) -> Result<DecompileReport, String>
where
    F: FnMut(
        &[TargetRequest],
        &DecompileOptions,
        &ToolchainIdentity,
    ) -> Result<StructureBatch, String>,
{
    let started = Instant::now();
    options.validate()?;
    identity.validate()?;
    let dedup_targets = normalize_targets(targets, options.max_functions)?;

    let exe_bytes = read_exe_bytes(exe_path)?;
    let image =
        PeImage::from_file_bytes(&exe_bytes).map_err(|e| format!("{}: {e}", exe_path.display()))?;
    let build = file_sha256(&exe_bytes);
    let settings = options.to_batch_settings();
    let key = cache_key(&build, identity, &settings);
    let job_id = cache_job_id(&build, &key);
    let version = ledger_version(identity, &settings);

    let canon_project = ensure_structure_v2_dirs(project_dir)?;
    let display_cache_path = project_dir
        .join("structure")
        .join("v2")
        .join(format!("{key}.json"));
    let cache_rel = Path::new("structure")
        .join("v2")
        .join(format!("{key}.json"));
    let meta_rel = Path::new("structure")
        .join("v2")
        .join(format!("{key}.meta.json"));
    let cache_abs = canon_project.join(&cache_rel);
    let meta_abs = canon_project.join(&meta_rel);

    let _writer = Writer::acquire(&canon_project)?;
    let mut ledger = Ledger::load(&canon_project)?;
    ledger.requeue();
    let upstream = BTreeSet::from([project::ledger_id("decode", &build)]);
    ledger.declare(&job_id, &version, upstream);

    let (mut existing_batch, mut existing_hints) = load_valid_cache(
        &canon_project,
        &cache_rel,
        &meta_rel,
        &exe_bytes,
        &image,
        &key,
        &build,
        identity,
        &settings,
    );

    let mut cached_map: BTreeMap<u32, FunctionHypothesis> = existing_batch
        .as_ref()
        .map(|b| {
            b.functions
                .iter()
                .cloned()
                .map(|f| (f.entry_rva, f))
                .collect()
        })
        .unwrap_or_default();

    let mut hits: BTreeMap<u32, FunctionHypothesis> = BTreeMap::new();
    let mut missing: Vec<TargetRequest> = Vec::new();
    for target in &dedup_targets {
        let wanted_hint = type_hints_digest(&target.type_hints);
        let cached_fn = cached_map.get(&target.rva);
        let is_hit = options.use_cache
            && existing_hints
                .get(&target.rva)
                .is_some_and(|h| h == &wanted_hint)
            && cached_fn.is_some_and(|f| f.status != FunctionStatus::Timeout);
        if is_hit {
            if let Some(func) = cached_fn {
                hits.insert(target.rva, func.clone());
                continue;
            }
        }
        missing.push(target.clone());
    }

    if missing.is_empty() {
        if ledger.state(&job_id) != Some(State::Done) {
            ledger.set(&job_id, State::Done);
            ledger.save(&canon_project)?;
        }
        let template = existing_batch
            .take()
            .ok_or_else(|| "internal cache state error".to_owned())?;
        let batch = build_filtered_batch(&template, &hits, &dedup_targets)?;
        batch.validate_against_image(&exe_bytes, &image)?;
        return Ok(DecompileReport {
            batch,
            cache_hits: dedup_targets.len(),
            executed: 0,
            cache_key: key,
            cache_path: Some(display_cache_path),
            elapsed_ms: started.elapsed().as_millis(),
        });
    }

    ledger.set(&job_id, State::Running);
    ledger.save(&canon_project)?;

    let exec_result = executor(&missing, options, identity);
    let new_batch = match exec_result {
        Ok(batch) => {
            match validate_executor_batch(&batch, &exe_bytes, &image, &missing, identity, &settings)
            {
                Ok(()) => batch,
                Err(err) => {
                    ledger.set(&job_id, State::Failed);
                    let _ = ledger.save(&canon_project);
                    return Err(err);
                }
            }
        }
        Err(err) => {
            ledger.set(&job_id, State::Failed);
            let _ = ledger.save(&canon_project);
            return Err(err);
        }
    };

    for func in &new_batch.functions {
        cached_map.insert(func.entry_rva, func.clone());
    }
    for target in &missing {
        existing_hints.insert(target.rva, type_hints_digest(&target.type_hints));
    }

    let merged_disk_batch = StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: build.clone(),
        image_base: image.image_base(),
        provider: new_batch.provider.clone(),
        tool_version: new_batch.tool_version.clone(),
        jdk_version: new_batch.jdk_version.clone(),
        exporter_sha256: new_batch.exporter_sha256.clone(),
        settings,
        functions: cached_map.values().cloned().collect(),
    };
    merged_disk_batch.validate_against_image(&exe_bytes, &image)?;

    let meta = CacheMeta {
        schema: CACHE_META_SCHEMA.to_owned(),
        cache_key: key.clone(),
        build,
        target_hint_hashes: existing_hints,
    };

    let mut disk_json = serde_json::to_vec_pretty(&merged_disk_batch)
        .map_err(|e| format!("cannot serialize structure/2 cache: {e}"))?;
    disk_json.push(b'\n');
    let mut meta_json = serde_json::to_vec_pretty(&meta)
        .map_err(|e| format!("cannot serialize structure/2 cache metadata: {e}"))?;
    meta_json.push(b'\n');

    if let Err(err) = project::atomic(&cache_abs, &disk_json)
        .and_then(|()| project::atomic(&meta_abs, &meta_json))
    {
        ledger.set(&job_id, State::Failed);
        let _ = ledger.save(&canon_project);
        return Err(err);
    }

    ledger.set(&job_id, State::Done);
    ledger.save(&canon_project)?;

    let returned_batch = build_filtered_batch(&merged_disk_batch, &cached_map, &dedup_targets)?;
    Ok(DecompileReport {
        batch: returned_batch,
        cache_hits: hits.len(),
        executed: missing.len(),
        cache_key: key,
        cache_path: Some(display_cache_path),
        elapsed_ms: started.elapsed().as_millis(),
    })
}

#[allow(clippy::too_many_arguments)]
fn run_ghidra_batch_internal(
    exe_path: &Path,
    exe_bytes: &[u8],
    image: &PeImage<'_>,
    build: &str,
    targets: &[TargetRequest],
    options: &DecompileOptions,
    resolved: &ResolvedToolchain,
    identity: &ToolchainIdentity,
    exporter_source: &str,
) -> Result<StructureBatch, String> {
    let analyze_headless = resolved
        .analyze_headless
        .as_deref()
        .ok_or("resolved toolchain missing analyzeHeadless")?;
    let java_home = resolved
        .java_home
        .as_deref()
        .ok_or("resolved toolchain missing java_home")?;

    let abs_exe = std::path::absolute(exe_path)
        .map_err(|e| format!("cannot resolve path {}: {e}", exe_path.display()))?;

    let work = Builder::new()
        .prefix("sledgehammer-ghidra-")
        .tempdir()
        .map_err(|e| format!("cannot create temporary Ghidra workspace: {e}"))?;
    let project_dir = work.path().join("project");
    let script_dir = work.path().join("scripts");
    fs::create_dir_all(&project_dir)
        .map_err(|e| format!("cannot create temporary Ghidra project directory: {e}"))?;
    fs::create_dir_all(&script_dir)
        .map_err(|e| format!("cannot create temporary Ghidra script directory: {e}"))?;

    let script_path = script_dir.join("ExportSledgehammerPcode.java");
    fs::write(&script_path, exporter_source.as_bytes())
        .map_err(|e| format!("cannot write exporter script: {e}"))?;

    let req_path = work.path().join("request.json");
    let out_path = work.path().join("output.json");
    let stdout_path = work.path().join("ghidra-stdout.log");
    let stderr_path = work.path().join("ghidra-stderr.log");

    let wire_req = WireExportRequest {
        build,
        expected_image_base: image.image_base(),
        decompile_timeout_secs: options.decompile_timeout_secs,
        batch_timeout_secs: options.batch_timeout_secs,
        max_functions: options.max_functions,
        analysis_mode: &options.analysis_mode,
        exporter_sha256: &identity.exporter_sha256,
        targets,
    };
    let req_bytes = serde_json::to_vec_pretty(&wire_req)
        .map_err(|e| format!("cannot serialize Ghidra request: {e}"))?;
    if req_bytes.len() > MAX_REQUEST_BYTES {
        return Err(format!(
            "Ghidra request exceeds {MAX_REQUEST_BYTES} byte limit"
        ));
    }
    fs::write(&req_path, &req_bytes)
        .map_err(|e| format!("cannot write Ghidra request file: {e}"))?;

    let stdout_file =
        File::create(&stdout_path).map_err(|e| format!("cannot create stdout log: {e}"))?;
    let stderr_file =
        File::create(&stderr_path).map_err(|e| format!("cannot create stderr log: {e}"))?;

    let hard_timeout = Duration::from_secs(
        options
            .batch_timeout_secs
            .saturating_add(HARD_TIMEOUT_GRACE_SECS),
    );
    let overall_deadline = Instant::now() + hard_timeout;

    let java_bin_dir = java_home.join("bin");
    let mut path_entries = vec![java_bin_dir];
    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    let joined_path = std::env::join_paths(path_entries)
        .map_err(|e| format!("cannot construct child PATH: {e}"))?;

    let direct_jars = resolved.ghidra_home.as_deref().and_then(|ghidra_home| {
        let java_bin = resolved.java_bin.as_deref()?;
        let util_jar = ghidra_home
            .join("Ghidra")
            .join("Framework")
            .join("Utility")
            .join("lib")
            .join("Utility.jar");
        let launch_support_jar = ghidra_home.join("support").join("LaunchSupport.jar");
        (util_jar.is_file() && launch_support_jar.is_file()).then_some((
            ghidra_home,
            java_bin,
            util_jar,
            launch_support_jar,
        ))
    });

    let mut cmd = if let Some((ghidra_home, java_bin, util_jar, launch_support_jar)) = direct_jars {
        let ls_timeout = overall_deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(30))
            .max(Duration::from_secs(1));
        let vmargs = collect_launch_support_vmargs(
            java_bin,
            java_home,
            &joined_path,
            &launch_support_jar,
            ghidra_home,
            work.path(),
            ls_timeout,
        )?;
        let mut c = Command::new(java_bin);
        c.args(&vmargs);
        #[cfg(windows)]
        if let Some(user_profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
            let mut arg = std::ffi::OsString::from("-Duser.home=");
            arg.push(user_profile);
            c.arg(arg);
        }
        c.args(["-Xmx2G", "-XX:ParallelGCThreads=2", "-XX:CICompilerCount=2"])
            .arg("-cp")
            .arg(&util_jar)
            .arg("ghidra.Ghidra")
            .arg("ghidra.app.util.headless.AnalyzeHeadless");
        c
    } else {
        Command::new(analyze_headless)
    };

    cmd.arg(&project_dir)
        .arg("sledgehammer")
        .arg("-import")
        .arg(&abs_exe);
    if options.analysis_mode == DEFAULT_ANALYSIS_MODE {
        cmd.arg("-noanalysis");
    }
    cmd.arg("-scriptPath")
        .arg(&script_dir)
        .arg("-postScript")
        .arg("ExportSledgehammerPcode.java")
        .arg(&req_path)
        .arg(&out_path)
        .arg("-deleteProject")
        .env("JAVA_HOME", java_home)
        .env("PATH", &joined_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "failed to spawn Ghidra headless runner ({}): {e}",
            analyze_headless.display()
        )
    })?;

    let status = wait_for_child(
        &mut child,
        overall_deadline,
        "Ghidra headless",
        hard_timeout,
    )?;

    if !status.success() {
        let stderr_tail = read_log_tail(&stderr_path);
        let stdout_tail = read_log_tail(&stdout_path);
        return Err(format!(
            "Ghidra analyzeHeadless exited with {status} (stderr: {stderr_tail}; stdout: {stdout_tail})"
        ));
    }

    let out_meta = fs::symlink_metadata(&out_path).map_err(|e| {
        format!(
            "Ghidra did not write output JSON {}: {e}",
            out_path.display()
        )
    })?;
    if !out_meta.is_file() || inventory::linked(&out_meta) {
        return Err("Ghidra output JSON path is not a regular file".into());
    }
    if out_meta.len() > MAX_BATCH_BYTES as u64 {
        return Err(format!(
            "Ghidra output JSON exceeds {MAX_BATCH_BYTES} byte limit"
        ));
    }

    let out_bytes = fs::read(&out_path)
        .map_err(|e| format!("cannot read Ghidra output JSON {}: {e}", out_path.display()))?;
    let batch = StructureBatch::parse(&out_bytes)?;
    let expected_settings = options.to_batch_settings();
    validate_executor_batch(
        &batch,
        exe_bytes,
        image,
        targets,
        identity,
        &expected_settings,
    )?;
    Ok(batch)
}

fn collect_launch_support_vmargs(
    java_bin: &Path,
    java_home: &Path,
    joined_path: &std::ffi::OsStr,
    launch_support_jar: &Path,
    ghidra_home: &Path,
    work_dir: &Path,
    timeout: Duration,
) -> Result<Vec<String>, String> {
    let stdout_path = work_dir.join("launchsupport-stdout.log");
    let stderr_path = work_dir.join("launchsupport-stderr.log");
    let stdout_file = File::create(&stdout_path)
        .map_err(|e| format!("cannot create LaunchSupport stdout log: {e}"))?;
    let stderr_file = File::create(&stderr_path)
        .map_err(|e| format!("cannot create LaunchSupport stderr log: {e}"))?;

    let mut cmd = Command::new(java_bin);
    cmd.arg("-cp")
        .arg(launch_support_jar)
        .arg("LaunchSupport")
        .arg(ghidra_home)
        .arg("-vmargs")
        .env("JAVA_HOME", java_home)
        .env("PATH", joined_path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let mut child = cmd.spawn().map_err(|e| {
        format!(
            "failed to spawn LaunchSupport via {}: {e}",
            java_bin.display()
        )
    })?;

    let status = wait_for_child(
        &mut child,
        Instant::now() + timeout,
        "Ghidra LaunchSupport",
        timeout,
    )?;
    if !status.success() {
        let stderr_tail = read_log_tail(&stderr_path);
        let stdout_tail = read_log_tail(&stdout_path);
        return Err(format!(
            "Ghidra LaunchSupport exited with {status} (stderr: {stderr_tail}; stdout: {stdout_tail})"
        ));
    }

    let mut raw = Vec::new();
    let file =
        File::open(&stdout_path).map_err(|e| format!("cannot read LaunchSupport output: {e}"))?;
    file.take(1024 * 1024)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read LaunchSupport output: {e}"))?;
    let text = String::from_utf8(raw)
        .map_err(|_| "LaunchSupport emitted non-UTF-8 vmargs output".to_owned())?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

fn wait_for_child(
    child: &mut std::process::Child,
    deadline: Instant,
    label: &str,
    timeout: Duration,
) -> Result<std::process::ExitStatus, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(child);
                    return Err(format!(
                        "{label} process exceeded hard timeout ({}s)",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                kill_process_tree(child);
                return Err(format!("failed polling {label} process: {e}"));
            }
        }
    }
}

fn validate_executor_batch(
    batch: &StructureBatch,
    exe_bytes: &[u8],
    image: &PeImage<'_>,
    expected_targets: &[TargetRequest],
    identity: &ToolchainIdentity,
    expected_settings: &BatchSettings,
) -> Result<(), String> {
    batch.validate_against_image(exe_bytes, image)?;
    if batch.provider != identity.provider {
        return Err(format!(
            "structure/2 batch provider '{}' does not match expected '{}'",
            batch.provider, identity.provider
        ));
    }
    if batch.exporter_sha256 != identity.exporter_sha256 {
        return Err(format!(
            "structure/2 batch exporter_sha256 '{}' does not match expected '{}'",
            batch.exporter_sha256, identity.exporter_sha256
        ));
    }
    if &batch.settings != expected_settings {
        return Err("structure/2 batch settings do not match requested options".into());
    }

    let expected_rvas: BTreeSet<u32> = expected_targets.iter().map(|t| t.rva).collect();
    let returned_rvas: BTreeSet<u32> = batch.functions.iter().map(|f| f.entry_rva).collect();
    if expected_rvas != returned_rvas {
        return Err(format!(
            "structure/2 batch functions ({}) do not match requested target RVAs ({})",
            returned_rvas.len(),
            expected_rvas.len()
        ));
    }
    Ok(())
}

fn normalize_targets(
    targets: &[TargetRequest],
    max_functions: usize,
) -> Result<Vec<TargetRequest>, String> {
    if targets.is_empty() {
        return Err("at least one target RVA is required".into());
    }
    let mut by_rva: BTreeMap<u32, TargetRequest> = BTreeMap::new();
    for target in targets {
        let entry = by_rva
            .entry(target.rva)
            .or_insert_with(|| TargetRequest::new(target.rva));
        for (&idx, type_name) in &target.type_hints {
            match entry.type_hints.get(&idx) {
                Some(existing) if existing != type_name => {
                    return Err(format!(
                        "conflicting type_hints for target 0x{:X} param_index {idx}: '{existing}' vs '{type_name}'",
                        target.rva
                    ));
                }
                Some(_) => {}
                None => {
                    entry.type_hints.insert(idx, type_name.clone());
                }
            }
        }
    }
    if by_rva.len() > max_functions {
        return Err(format!(
            "requested {} unique target RVAs, exceeding max_functions ({max_functions})",
            by_rva.len()
        ));
    }
    Ok(by_rva.into_values().collect())
}

fn read_exe_bytes(exe_path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(exe_path)
        .map_err(|e| format!("cannot stat {}: {e}", exe_path.display()))?;
    if !meta.is_file() || inventory::linked(&meta) {
        return Err(format!("{} is not a regular file", exe_path.display()));
    }
    fs::read(exe_path).map_err(|e| format!("cannot read {}: {e}", exe_path.display()))
}

fn resolve_exporter(override_path: Option<&Path>) -> Result<(String, String), String> {
    match override_path {
        Some(path) => {
            let meta = fs::symlink_metadata(path)
                .map_err(|e| format!("cannot stat exporter script {}: {e}", path.display()))?;
            if !meta.is_file() || inventory::linked(&meta) {
                return Err(format!(
                    "exporter script {} must be a regular file",
                    path.display()
                ));
            }
            if meta.len() > MAX_EXPORTER_BYTES {
                return Err(format!(
                    "exporter script {} exceeds {MAX_EXPORTER_BYTES} byte limit",
                    path.display()
                ));
            }
            let text = fs::read_to_string(path)
                .map_err(|e| format!("cannot read exporter script {}: {e}", path.display()))?;
            let digest = file_sha256(text.as_bytes());
            Ok((text, digest))
        }
        None => Ok((
            EMBEDDED_EXPORTER_JAVA.to_owned(),
            embedded_exporter_sha256(),
        )),
    }
}

fn ensure_structure_v2_dirs(project_dir: &Path) -> Result<PathBuf, String> {
    if let Ok(meta) = fs::symlink_metadata(project_dir) {
        if inventory::linked(&meta) || !meta.is_dir() {
            return Err("project directory must be a regular directory, not a link".into());
        }
    } else {
        fs::create_dir_all(project_dir).map_err(|e| {
            format!(
                "cannot create project directory {}: {e}",
                project_dir.display()
            )
        })?;
    }
    let canon = project_dir
        .canonicalize()
        .map_err(|e| format!("cannot canonicalize {}: {e}", project_dir.display()))?;
    let structure_dir = canon.join("structure");
    project::directory(&structure_dir)?;
    let v2_dir = structure_dir.join("v2");
    project::directory(&v2_dir)?;
    Ok(canon)
}

#[allow(clippy::too_many_arguments)]
fn load_valid_cache(
    canon_project: &Path,
    cache_rel: &Path,
    meta_rel: &Path,
    exe_bytes: &[u8],
    image: &PeImage<'_>,
    key: &str,
    build: &str,
    identity: &ToolchainIdentity,
    settings: &BatchSettings,
) -> (Option<StructureBatch>, BTreeMap<u32, String>) {
    let Ok(batch_bytes) = project::read_private(canon_project, cache_rel, MAX_BATCH_BYTES as u64)
    else {
        return (None, BTreeMap::new());
    };
    let Ok(batch) = StructureBatch::parse(&batch_bytes) else {
        return (None, BTreeMap::new());
    };
    if batch.validate_against_image(exe_bytes, image).is_err() {
        return (None, BTreeMap::new());
    }
    if batch.provider != identity.provider
        || batch.exporter_sha256 != identity.exporter_sha256
        || &batch.settings != settings
    {
        return (None, BTreeMap::new());
    }

    let Ok(meta_bytes) = project::read_private(canon_project, meta_rel, MAX_REQUEST_BYTES as u64)
    else {
        return (Some(batch), BTreeMap::new());
    };
    let Ok(meta) = serde_json::from_slice::<CacheMeta>(&meta_bytes) else {
        return (Some(batch), BTreeMap::new());
    };
    if meta.schema != CACHE_META_SCHEMA || meta.cache_key != key || meta.build != build {
        return (Some(batch), BTreeMap::new());
    }
    (Some(batch), meta.target_hint_hashes)
}

fn build_filtered_batch(
    template: &StructureBatch,
    functions: &BTreeMap<u32, FunctionHypothesis>,
    requested_targets: &[TargetRequest],
) -> Result<StructureBatch, String> {
    let mut selected = Vec::with_capacity(requested_targets.len());
    for target in requested_targets {
        let func = functions.get(&target.rva).ok_or_else(|| {
            format!(
                "missing cached/executed function hypothesis for 0x{:X}",
                target.rva
            )
        })?;
        selected.push(func.clone());
    }
    selected.sort_by_key(|f| f.entry_rva);
    Ok(StructureBatch {
        schema: template.schema.clone(),
        build: template.build.clone(),
        image_base: template.image_base,
        provider: template.provider.clone(),
        tool_version: template.tool_version.clone(),
        jdk_version: template.jdk_version.clone(),
        exporter_sha256: template.exporter_sha256.clone(),
        settings: template.settings.clone(),
        functions: selected,
    })
}

fn type_hints_digest(hints: &BTreeMap<u32, String>) -> String {
    let encoded = serde_json::to_vec(hints).unwrap_or_default();
    file_sha256(&encoded)
}

fn is_valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b':'))
}

#[cfg(windows)]
fn kill_process_tree(child: &mut std::process::Child) {
    let pid = child.id().to_string();
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &pid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(not(windows))]
fn kill_process_tree(child: &mut std::process::Child) {
    let root_pid = child.id();
    if let Ok(out) = Command::new("ps")
        .args(["-eo", "pid=,ppid="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut parts = line.split_whitespace();
                if let (Some(pid_s), Some(ppid_s)) = (parts.next(), parts.next()) {
                    if let (Ok(pid), Ok(ppid)) = (pid_s.parse::<u32>(), ppid_s.parse::<u32>()) {
                        children.entry(ppid).or_default().push(pid);
                    }
                }
            }
            let mut queue = std::collections::VecDeque::from([root_pid]);
            let mut descendants = Vec::new();
            let mut seen = BTreeSet::from([root_pid]);
            while let Some(cur) = queue.pop_front() {
                if let Some(kids) = children.get(&cur) {
                    for &kid in kids {
                        if seen.insert(kid) {
                            descendants.push(kid.to_string());
                            queue.push_back(kid);
                        }
                    }
                }
            }
            if !descendants.is_empty() {
                let _ = Command::new("kill")
                    .arg("-KILL")
                    .args(&descendants)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn read_log_tail(path: &Path) -> String {
    let Ok(file) = File::open(path) else {
        return "unavailable".to_owned();
    };
    let mut bytes = Vec::new();
    let _ = file.take(64 * 1024).read_to_end(&mut bytes);
    let text = String::from_utf8_lossy(&bytes);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "empty".to_owned();
    }
    if trimmed.len() <= MAX_LOG_TAIL_BYTES {
        return trimmed.replace(['\r', '\n'], " ");
    }
    let start = trimmed
        .char_indices()
        .map(|(i, _)| i)
        .rfind(|&i| trimmed.len() - i <= MAX_LOG_TAIL_BYTES)
        .unwrap_or(0);
    trimmed[start..].replace(['\r', '\n'], " ")
}
