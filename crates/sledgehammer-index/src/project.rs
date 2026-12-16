//! Resumable, disk-only projects. Each successful decode gets a content-addressed
//! object and a disposable cache entry. Only the final manifest activates a revision.
//! Keep the project outside the installation and both directories quiescent during
//! indexing. Only aggregate counts are suitable for sharing.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sledgehammer_scan::is_valid_sha256;
use tempfile::NamedTempFile;

use crate::inventory::{self, Entry, Kind, Reason};
use crate::live::Harvest;
use crate::module_index::{ModuleIndex, SearchHit};
use crate::naming::file_sha256;
use crate::observations::{Inventory, Limits, Observations, VerifiedSource};

mod derived;
mod ledger;
mod run;
pub use ledger::{id as ledger_id, Job, Ledger, State};
pub use run::{run, run_until, RunSummary};
#[doc(hidden)]
pub use run::{run_locked, Writer};
const SCHEMA: u32 = 1;
// Keep existing project manifests readable. Change the decode cache key when
// analysis changes, so re-indexing refreshes facts even for unchanged modules.
const READER: &str = "disk-v1";
// Version of a module decode job, matching the cache key below.
const DECODE: &str = "disk-v1-static2";

/// Largest in-memory [`Harvest`] JSON accepted for hybrid indexing (512 MiB).
pub const MAX_HARVEST_BYTES: u64 = 512 * 1024 * 1024;

/// Runtime limits for an indexing pass.
#[derive(Debug, Clone)]
pub struct IndexOptions {
    /// Absolute or installation-relative path, required for multiple EXEs.
    pub exe: Option<PathBuf>,
    /// Inventory only the explicitly selected executable.
    pub exe_only: bool,
    /// Maximum concurrent decodes, from 1 through 32. Defaults to two.
    pub workers: usize,
    /// Maximum total module input bytes per batch. Defaults to 512 MiB.
    pub max_bytes: u64,
    /// Optional exchange to validate against the current inventory.
    pub observations: Option<PathBuf>,
    /// Optional build-verified in-memory [`Harvest`] JSON (`sledgehammer-recorder` /
    /// `harvest_image`) used to index the selected main executable in place of on-disk code.
    pub harvest: Option<PathBuf>,
    /// Free bytes that must remain in the output volume beyond the input of
    /// the next batch. Checked before each batch. Defaults to 64 MiB.
    pub reserve_bytes: u64,
}

impl Default for IndexOptions {
    fn default() -> Self {
        Self {
            exe: None,
            exe_only: false,
            observations: None,
            harvest: None,
            workers: 2,
            max_bytes: 512 * 1024 * 1024,
            reserve_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Counts only. Source counts include copies, module counts use distinct digests.
#[derive(Debug, Default, Serialize)]
pub struct IndexSummary {
    /// Files and inaccessible items encountered.
    pub examined: usize,
    /// Items deliberately omitted.
    pub skipped: usize,
    /// Unreadable, malformed or over-budget items.
    pub failed: usize,
    /// Distinct modules successfully indexed.
    pub modules: usize,
    /// Modules freshly decoded during this run.
    pub decoded: usize,
    /// Modules restored from verified objects during this run.
    pub reused: usize,
    /// Candidate function starts, including uncertain starts.
    pub functions: usize,
    /// RTTI classes.
    pub classes: usize,
    /// References to writable globals.
    pub references: usize,
    /// Registry entries.
    pub registrations: usize,
    /// Call edges.
    pub calls: usize,
    /// Observed writes among the global references.
    pub global_writes: usize,
    /// Statically imported API symbols referenced by code.
    pub imports: usize,
    /// Distinct validated observations, zero for a disk-only revision.
    pub observations: usize,
    /// Jobs a previous writer left running, returned to pending this run.
    pub requeued: usize,
    /// Why the optional trace stage was skipped, if it was. Not stored in
    /// the revision.
    #[serde(skip)]
    pub trace_skipped: Option<String>,
}

impl IndexSummary {
    fn add(&mut self, module: &ModuleIndex, reused: bool) {
        let catalog = &module.harvest.catalog;
        let graph = &module.harvest.graph;
        self.modules += 1;
        self.reused += usize::from(reused);
        self.decoded += usize::from(!reused);
        self.functions += module.functions.len();
        self.classes += catalog.classes.len();
        self.references += graph.globals.len();
        self.registrations += catalog
            .registries
            .iter()
            .map(|r| r.entries.len())
            .sum::<usize>();
        self.calls += graph.calls.len();
        self.global_writes += graph.global_writes.len();
        self.imports += catalog.imports.len();
    }
}

/// Processing outcome for a single installation path.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Successfully decoded or restored from cache.
    Indexed,
    /// Fingerprinted content, available to subsequent readers.
    Metadata,
    /// Unsupported format, link or special file.
    Skipped,
    /// Failed to read or parse, or too large for the byte budget.
    Failed,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Issue {
    Inventory(Reason),
    ByteLimit,
    ReadError,
    InvalidModule,
}

/// A private source occurrence, even if another path has identical content.
#[derive(Debug, Serialize, Deserialize)]
pub struct Source {
    /// Installation-relative path using slash separators.
    pub locator: String,
    /// Inventory classification.
    pub kind: Kind,
    /// Digest of the file, when successfully read.
    pub sha256: Option<String>,
    /// Result of processing this occurrence.
    pub status: Status,
    reason: Option<Issue>,
    /// Internal cross-crate cached module object hash.
    #[doc(hidden)]
    pub object: Option<String>,
}

/// The active project snapshot. Its source list does not change mid-query.
#[derive(Debug)]
pub struct Project {
    /// SHA-256 of the explicitly selected or unique main executable.
    pub main_sha256: String,
    /// Stable identifier for this selection, source set and reader.
    pub revision: String,
    /// Source occurrences in path order.
    pub sources: Vec<Source>,
    /// Internal cross-crate digest of the active observation exchange.
    #[doc(hidden)]
    pub observation_digest: Option<String>,
    /// Internal cross-crate digest of the active trace file.
    #[doc(hidden)]
    pub trace_digest: Option<String>,
    /// Internal cross-crate digest of the in-memory harvest used for the main executable.
    #[doc(hidden)]
    pub harvest_digest: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    schema: u32,
    reader: String,
    tool: String,
    main_sha256: String,
    revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    observation_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trace_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    harvest_digest: Option<String>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Internal cross-crate helper: read a bounded regular file inside a project directory.
///
/// # Errors
/// Returns an I/O error if the path is unsafe, unreadable, or exceeds `limit`.
#[doc(hidden)]
pub fn read_private(out: &Path, relative: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = inventory::open_file(out, relative)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized project file",
        ));
    }
    Ok(bytes)
}

fn revision(
    main: &str,
    sources: &[u8],
    observations: Option<&str>,
    trace: Option<&str>,
    harvest: Option<&str>,
) -> String {
    let mut hash = Sha256::new();
    hash.update(SCHEMA.to_le_bytes());
    hash.update(READER.as_bytes());
    hash.update(main.as_bytes());
    // Preserve the identity of existing disk-only revisions.
    if let Some(digest) = observations {
        hash.update(b"observations/1\0");
        hash.update(digest.as_bytes());
    }
    // Derived links depend on the trace rules, so their digest is identity.
    if let Some(digest) = trace {
        hash.update(b"trace/1\0");
        hash.update(digest.as_bytes());
    }
    // Hybrid harvest revisions depend on the verified in-memory harvest bytes.
    if let Some(digest) = harvest {
        hash.update(b"harvest/1\0");
        hash.update(digest.as_bytes());
    }
    hash.update(sources);
    hex(&hash.finalize())
}

fn io_error(error: impl std::fmt::Display) -> String {
    format!("project: {error}")
}

/// Hash the content files an exchange names, such as packages, string tables
/// and databases that no Sledgehammer reader opens. Only regular files the
/// inventory skipped for lack of a reader qualify; links and failures stay
/// skipped. Hashing every asset on every run would be costly, so files no
/// exchange names are left alone. The importer still checks every digest.
fn fingerprint_named(
    root: &Path,
    exchange: &Path,
    sources: &mut [Source],
    cancelled: &mut impl FnMut() -> bool,
) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Named {
        locator: String,
    }
    #[derive(Deserialize)]
    struct Head {
        #[serde(default)]
        sources: Vec<Named>,
    }
    let meta = fs::symlink_metadata(exchange).map_err(io_error)?;
    if !meta.is_file() || inventory::linked(&meta) {
        return Err("expected a regular observation file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(exchange)
        .map_err(io_error)?
        .take(Limits::default().bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    // A malformed or oversized exchange is reported by the importer itself.
    let Ok(head) = serde_json::from_slice::<Head>(&bytes) else {
        return Ok(());
    };
    let named: BTreeSet<_> = head.sources.into_iter().map(|s| s.locator).collect();
    for source in sources.iter_mut() {
        if cancelled() {
            return Err("index cancelled".into());
        }
        let unread = matches!(source.kind, Kind::Archive | Kind::Unsupported)
            && source.status == Status::Skipped
            && matches!(source.reason, Some(Issue::Inventory(Reason::NoReader)));
        if !unread || !named.contains(&source.locator) {
            continue;
        }
        match inventory::open_file(root, Path::new(&source.locator)).and_then(stream_hash) {
            Ok(hash) => {
                source.sha256 = Some(hash);
                source.status = Status::Metadata;
                source.reason = None;
            }
            Err(_) => {
                source.status = Status::Failed;
                source.reason = Some(Issue::ReadError);
            }
        }
    }
    Ok(())
}

/// Internal cross-crate helper: build an observation [`Inventory`] from verified project sources.
#[doc(hidden)]
#[must_use]
pub fn verified_sources(sources: &[Source]) -> Inventory {
    sources
        .iter()
        .filter(|s| matches!(s.status, Status::Indexed | Status::Metadata))
        .filter_map(|s| {
            Some((
                s.locator.clone(),
                VerifiedSource {
                    sha256: s.sha256.clone()?,
                    is_module: s.status == Status::Indexed,
                },
            ))
        })
        .collect()
}

impl Project {
    /// True when this revision stores a validated exchange.
    #[must_use]
    pub const fn has_observations(&self) -> bool {
        self.observation_digest.is_some()
    }

    /// True when this revision indexed the main executable from an in-memory harvest.
    #[must_use]
    pub const fn has_harvest(&self) -> bool {
        self.harvest_digest.is_some()
    }

    /// Load this revision's private observations without accessing the installation.
    ///
    /// # Errors
    /// Returns an error for a disk-only revision or a damaged or stale exchange.
    pub fn observations(&self, out: &Path) -> Result<Observations, String> {
        let digest = self
            .observation_digest
            .as_deref()
            .ok_or("no observations in this revision, run index with --observations")?;
        let path = Path::new("revisions")
            .join(&self.revision)
            .join("observations.json");
        let bytes = read_private(out, &path, Limits::default().bytes as u64).map_err(io_error)?;
        if file_sha256(&bytes) != digest {
            return Err("observation digest mismatch".into());
        }
        let inventory = verified_sources(&self.sources);
        let Some(expected) = &self.trace_digest else {
            return Observations::read(&bytes[..], &self.main_sha256, &inventory);
        };
        let path = Path::new("revisions")
            .join(&self.revision)
            .join("trace.json");
        let trace = read_private(out, &path, Limits::default().bytes as u64).map_err(io_error)?;
        if file_sha256(&trace) != *expected {
            return Err("trace digest mismatch".into());
        }
        derived::combine(&bytes, &trace, &self.main_sha256, &inventory)
    }

    /// Function starts the disk index found in the main executable.
    ///
    /// # Errors
    /// The main module's object is missing or damaged.
    pub fn main_functions(&self, out: &Path) -> Result<BTreeSet<u32>, String> {
        Ok(self
            .main_index(out)?
            .functions
            .keys()
            .map(|r| r.0)
            .collect())
    }

    /// Loads the verified main-executable [`ModuleIndex`] stored in this project.
    ///
    /// # Errors
    /// Returns an error if the main executable has not been indexed or its cached object is missing/corrupt.
    pub fn main_index(&self, out: &Path) -> Result<ModuleIndex, String> {
        let source = self
            .sources
            .iter()
            .find(|s| {
                s.kind == Kind::Exe
                    && s.status == Status::Indexed
                    && s.sha256.as_ref() == Some(&self.main_sha256)
            })
            .ok_or("project has no indexed main executable")?;
        let object = source.object.as_deref().ok_or("missing module object")?;
        read_object(out, &self.main_sha256, object)
    }

    /// Open the current manifest and verify its sources without the installation.
    ///
    /// # Errors
    /// The manifest is missing, unsupported or inconsistent with its revision.
    pub fn open(out: &Path) -> Result<Self, String> {
        let manifest: Manifest = serde_json::from_slice(
            &read_private(out, Path::new("project.json"), 4096).map_err(io_error)?,
        )
        .map_err(io_error)?;
        if manifest.schema != SCHEMA
            || manifest.reader != READER
            || !is_valid_sha256(&manifest.main_sha256)
            || !is_valid_sha256(&manifest.revision)
            || manifest
                .observation_digest
                .as_deref()
                .is_some_and(|s| !is_valid_sha256(s))
            || manifest
                .trace_digest
                .as_deref()
                .is_some_and(|s| !is_valid_sha256(s) || manifest.observation_digest.is_none())
            || manifest
                .harvest_digest
                .as_deref()
                .is_some_and(|s| !is_valid_sha256(s))
        {
            return Err("invalid or unsupported project manifest".into());
        }
        let dir = Path::new("revisions").join(&manifest.revision);
        let bytes = read_private(out, &dir.join("sources.jsonl"), u64::MAX).map_err(io_error)?;
        if revision(
            &manifest.main_sha256,
            &bytes,
            manifest.observation_digest.as_deref(),
            manifest.trace_digest.as_deref(),
            manifest.harvest_digest.as_deref(),
        ) != manifest.revision
        {
            return Err("project source digest mismatch".into());
        }
        let sources = serde_json::Deserializer::from_slice(&bytes)
            .into_iter::<Source>()
            .collect::<Result<Vec<_>, _>>()
            .map_err(io_error)?;
        if !sources.iter().any(|s| {
            s.kind == Kind::Exe
                && s.status == Status::Indexed
                && s.sha256.as_ref() == Some(&manifest.main_sha256)
        }) {
            return Err("project has no indexed main executable".into());
        }
        Ok(Self {
            main_sha256: manifest.main_sha256,
            revision: manifest.revision,
            observation_digest: manifest.observation_digest,
            trace_digest: manifest.trace_digest,
            harvest_digest: manifest.harvest_digest,
            sources,
        })
    }
}

/// Runs `f` as the project's only writer: holds `.writer.lock` (refusing if another
/// writer has it), loads the job ledger with interrupted jobs requeued, and saves the
/// ledger afterwards, whether `f` succeeded or not.
///
/// # Errors
/// The lock is held elsewhere, the ledger is damaged, `f` failed, or saving failed.
pub fn with_writer<T>(
    out: &Path,
    f: impl FnOnce(&mut Ledger) -> Result<T, String>,
) -> Result<T, String> {
    let writer = run::Writer::acquire(out)?;
    with_ledger(out, &writer, f)
}

/// Internal cross-crate helper: run a closure with the project job ledger under an active writer lock.
///
/// # Errors
/// Returns an error if loading, running `f`, or saving the ledger fails.
#[doc(hidden)]
pub fn with_ledger<T>(
    out: &Path,
    _writer: &Writer,
    f: impl FnOnce(&mut Ledger) -> Result<T, String>,
) -> Result<T, String> {
    let mut jobs = Ledger::load(out)?;
    jobs.requeue();
    let result = f(&mut jobs);
    jobs.save(out)?;
    result
}

/// Find exact names and aliases in the active revision, including competing hits.
///
/// # Errors
/// Returns an error rather than partial results for missing or corrupt objects.
pub fn search(out: &Path, query: &str) -> Result<Vec<SearchHit>, String> {
    let project = Project::open(out)?;
    let mut hits = Vec::new();
    let mut seen = BTreeSet::new();
    for source in &project.sources {
        if source.status != Status::Indexed {
            continue;
        }
        let sha = source.sha256.as_deref().ok_or("missing module SHA-256")?;
        if seen.insert(sha) {
            let object = source.object.as_deref().ok_or("missing module object")?;
            hits.extend(read_object(out, sha, object)?.search(query));
        }
    }
    Ok(hits)
}

impl Project {
    /// Search distinct modules in source order. Count all matching aliases but
    /// materialize only the requested window, even when browsing an empty prefix.
    ///
    /// # Errors
    /// A referenced module is missing, invalid or stale.
    pub fn search_window(
        &self,
        out: &Path,
        query: &str,
        contains: bool,
        offset: usize,
        limit: usize,
    ) -> Result<(usize, Vec<SearchHit>), String> {
        let needle = query.to_lowercase();
        let mut hits = Vec::new();
        let mut total = 0;
        for (sha, object) in self.search_objects()? {
            let module = read_object(out, sha, object)?;
            let mut collect = |name: &str, targets: &BTreeSet<sledgehammer_scan::Rva>| {
                for &rva in targets {
                    let Some(function) = module.functions.get(&rva) else {
                        continue;
                    };
                    if total >= offset && hits.len() < limit {
                        hits.push(SearchHit {
                            module_sha256: sha.to_owned(),
                            name: name.to_owned(),
                            rva,
                            origins: function.origins.clone(),
                            uncertain: function.uncertain(),
                        });
                    }
                    total += 1;
                }
            };
            if contains {
                for (name, targets) in &module.names {
                    if needle.is_empty() || name.to_lowercase().contains(&needle) {
                        collect(name, targets);
                    }
                }
            } else if let Some(targets) = module.names.get(query) {
                collect(query, targets);
            }
        }
        Ok((total, hits))
    }

    fn search_objects(&self) -> Result<Vec<(&str, &str)>, String> {
        let mut objects = Vec::new();
        let mut seen = BTreeSet::new();
        for source in self.sources.iter().filter(|s| s.status == Status::Indexed) {
            let sha = source.sha256.as_deref().ok_or("missing module SHA-256")?;
            if seen.insert(sha) {
                objects.push((
                    sha,
                    source.object.as_deref().ok_or("missing module object")?,
                ));
            }
        }
        Ok(objects)
    }

    /// Verify object digests before reusing search hits from this revision.
    ///
    /// # Errors
    /// A referenced module is missing or its content has changed.
    pub fn verify_search_objects(&self, out: &Path) -> Result<(), String> {
        for (sha, object) in self.search_objects()? {
            verified_object(out, sha, object)?;
        }
        Ok(())
    }
}

// Check even a not-yet-created destination before writing the first directory.
// Reject a pre-existing storage subdirectory redirected into the installation.
fn prepare(root: &Path, out: &Path) -> Result<PathBuf, String> {
    let root = root.canonicalize().map_err(io_error)?;
    if fs::symlink_metadata(out).is_ok_and(|m| inventory::linked(&m)) {
        return Err("project output cannot be a link or reparse point".into());
    }
    let mut path = std::path::absolute(out).map_err(io_error)?;
    let mut suffix = Vec::new();
    while !path.try_exists().map_err(io_error)? {
        suffix.push(
            path.file_name()
                .ok_or("invalid project directory")?
                .to_owned(),
        );
        path.pop();
    }
    let mut path = path.canonicalize().map_err(io_error)?;
    path.extend(suffix.into_iter().rev());
    if path.starts_with(&root) || root.starts_with(&path) {
        return Err("use a project directory separate from the installation".into());
    }
    fs::create_dir_all(&path).map_err(io_error)?;
    let path = path.canonicalize().map_err(io_error)?;
    if path.starts_with(&root) || root.starts_with(&path) {
        return Err("project and installation directories overlap".into());
    }
    let marker = path.join(".sledgehammer-project");
    if read_private(&path, Path::new(".sledgehammer-project"), 1)
        .ok()
        .as_deref()
        != Some(b"1")
    {
        if fs::read_dir(&path).map_err(io_error)?.next().is_some() {
            return Err("choose an empty directory or an existing Sledgehammer project".into());
        }
        atomic(&marker, b"1")?;
    }
    for name in ["cache", "objects", "revisions"] {
        directory(&path.join(name))?;
    }
    Ok(path)
}

/// Internal cross-crate helper: ensure `path` exists as a canonical directory.
///
/// # Errors
/// Returns an error if creation fails or `path` is not a real directory.
#[doc(hidden)]
pub fn directory(path: &Path) -> Result<(), String> {
    if !path.try_exists().map_err(io_error)? {
        fs::create_dir(path).map_err(io_error)?;
    }
    if path.canonicalize().map_err(io_error)? != path || !path.is_dir() {
        return Err("invalid project subdirectory".into());
    }
    Ok(())
}

/// Internal cross-crate helper: write `data` atomically and verify its SHA-256 digest.
///
/// # Errors
/// Returns an error on I/O failure or verification mismatch.
#[doc(hidden)]
pub fn atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let mut temp = NamedTempFile::new_in(path.parent().ok_or("missing output directory")?)
        .map_err(io_error)?;
    temp.write_all(data).map_err(io_error)?;
    temp.as_file().sync_all().map_err(io_error)?;
    if stream_hash(temp.reopen().map_err(io_error)?).map_err(io_error)? != file_sha256(data) {
        return Err("project file failed verification".into());
    }
    temp.persist(path).map_err(io_error)?;
    Ok(())
}

fn stream_hash(mut file: impl Read) -> io::Result<String> {
    let mut sha = Sha256::new();
    let mut buffer = [0; 16384];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        sha.update(&buffer[..read]);
    }
    Ok(hex(&sha.finalize()))
}

fn verified_object(out: &Path, input: &str, object: &str) -> Result<fs::File, String> {
    if !is_valid_sha256(input) || !is_valid_sha256(object) {
        return Err("invalid module digest".into());
    }
    let mut file =
        inventory::open_file(out, &Path::new("objects").join(object)).map_err(io_error)?;
    if stream_hash(&mut file).map_err(io_error)? != object {
        return Err("cached module digest mismatch".into());
    }
    Ok(file)
}

/// Internal cross-crate helper: verify and deserialize a content-addressed [`ModuleIndex`] object.
///
/// # Errors
/// Returns an error if the digest is invalid, verification fails, or deserialization fails.
#[doc(hidden)]
pub fn read_object(out: &Path, input: &str, object: &str) -> Result<ModuleIndex, String> {
    let mut file = verified_object(out, input, object)?;
    file.rewind().map_err(io_error)?;
    let module: ModuleIndex = serde_json::from_reader(BufReader::new(file)).map_err(io_error)?;
    if input != module.sha256 {
        return Err("wrong module in cache".into());
    }
    module.harvest.check(input)?;
    Ok(module)
}

fn cache_key_for(input: &str, harvest_digest: Option<&str>) -> PathBuf {
    match harvest_digest {
        Some(h) => Path::new("cache").join(format!("{SCHEMA}-{READER}-sites1-{input}-harvest-{h}")),
        None => Path::new("cache").join(format!("{SCHEMA}-{READER}-sites1-{input}")),
    }
}

fn decode_job_id(input: &str, harvest_digest: Option<&str>) -> String {
    match harvest_digest {
        Some(h) => ledger::id("decode", &format!("{input}:{h}")),
        None => ledger::id("decode", input),
    }
}

fn read_harvest_file(path: &Path) -> Result<(String, Harvest), String> {
    let meta = fs::symlink_metadata(path).map_err(io_error)?;
    if !meta.is_file() || inventory::linked(&meta) {
        return Err("expected a regular harvest file".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(io_error)?
        .take(MAX_HARVEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > MAX_HARVEST_BYTES {
        return Err(format!(
            "harvest file exceeds {} MiB",
            MAX_HARVEST_BYTES / (1024 * 1024)
        ));
    }
    let digest = file_sha256(&bytes);
    let harvest: Harvest =
        serde_json::from_slice(&bytes).map_err(|e| format!("invalid harvest JSON: {e}"))?;
    harvest.check(&harvest.exe_sha256)?;
    Ok((digest, harvest))
}

fn save_object(
    out: &Path,
    module: &ModuleIndex,
    harvest_digest: Option<&str>,
) -> Result<String, String> {
    let dir = out.join("objects");
    let mut temp = NamedTempFile::new_in(&dir).map_err(io_error)?;
    {
        let mut writer = BufWriter::new(&mut temp);
        serde_json::to_writer(&mut writer, module).map_err(io_error)?;
        writer.flush().map_err(io_error)?;
    }
    temp.as_file().sync_all().map_err(io_error)?;
    let object = stream_hash(temp.reopen().map_err(io_error)?).map_err(io_error)?;
    temp.persist(dir.join(&object)).map_err(io_error)?;
    atomic(
        &out.join(cache_key_for(&module.sha256, harvest_digest)),
        object.as_bytes(),
    )?;
    Ok(object)
}

/// What a revision stores beyond its sources.
struct Evidence<'a> {
    /// Canonical supplied exchange.
    observations: Option<&'a [u8]>,
    /// Write the private report and candidates, as `run` does.
    disk_run: bool,
    /// The view the report queries: supplied, or supplied plus derived.
    facts: Option<&'a Observations>,
    /// Stored derived document, when the trace stage succeeded.
    trace: Option<&'a [u8]>,
    /// Trace counts, or why the trace stage was skipped, for the report.
    trace_report: Option<&'a serde_json::Value>,
    /// SHA-256 of the verified in-memory harvest used for the main executable.
    harvest_digest: Option<&'a str>,
}

fn publish(
    out: &Path,
    main_sha256: String,
    sources: &[Source],
    summary: &IndexSummary,
    evidence: Evidence<'_>,
) -> Result<String, String> {
    let Evidence {
        observations,
        disk_run,
        facts,
        trace,
        trace_report,
        harvest_digest,
    } = evidence;
    if sources.len() != summary.examined || summary.modules != summary.decoded + summary.reused {
        return Err("inconsistent project counts".into());
    }
    let mut bytes = Vec::new();
    for source in sources {
        serde_json::to_writer(&mut bytes, source).map_err(io_error)?;
        bytes.push(b'\n');
    }
    let observation_digest = observations.map(file_sha256);
    let trace_digest = trace.map(file_sha256);
    let revision = revision(
        &main_sha256,
        &bytes,
        observation_digest.as_deref(),
        trace_digest.as_deref(),
        harvest_digest,
    );
    let dir = out.join("revisions").join(&revision);
    directory(&dir)?;
    atomic(&dir.join("sources.jsonl"), &bytes)?;
    if let Some(data) = observations {
        atomic(&dir.join("observations.json"), data)?;
    }
    if let Some(data) = trace {
        atomic(&dir.join("trace.json"), data)?;
    }
    // A revision describes facts, independent of which workers or cache produced them.
    let mut counts = serde_json::to_value(summary).map_err(io_error)?;
    if let Some(fields) = counts.as_object_mut() {
        fields.remove("decoded");
        fields.remove("reused");
        fields.remove("requeued");
    }
    atomic(
        &dir.join("summary.json"),
        &serde_json::to_vec(&counts).map_err(io_error)?,
    )?;
    if disk_run {
        run::report(&dir, &revision, &main_sha256, summary, facts, trace_report)?;
    }
    let manifest = Manifest {
        schema: SCHEMA,
        reader: READER.into(),
        tool: env!("CARGO_PKG_VERSION").into(),
        main_sha256,
        revision: revision.clone(),
        observation_digest,
        trace_digest,
        harvest_digest: harvest_digest.map(str::to_owned),
    };
    atomic(
        &out.join("project.json"),
        &serde_json::to_vec_pretty(&manifest).map_err(io_error)?,
    )?;
    Ok(revision)
}

/// Refuse to start a batch that could exhaust the output volume. A decoded
/// object can be larger than its input, so the reserve is the safety margin.
/// Free space can still shrink afterwards; publication stays atomic.
fn preflight(out: &Path, needed: u64) -> Result<(), String> {
    let available = fs4::available_space(out).map_err(io_error)?;
    if available < needed {
        return Err(format!(
            "insufficient free space in the project volume: {needed} bytes needed, {available} available"
        ));
    }
    Ok(())
}

struct Batch {
    pending: BTreeMap<String, Vec<u8>>,
    bytes: u64,
    // One outcome per unique module, including failures shared by multiple paths.
    completed: BTreeMap<String, Option<String>>,
}

impl Batch {
    fn read(&mut self, root: &Path, entry: Entry, limit: u64) -> Source {
        let mut source = Source {
            locator: entry
                .path
                .iter()
                .map(|s| s.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/"),
            kind: entry.kind,
            status: Status::Failed,
            sha256: None,
            reason: None,
            object: None,
        };
        if let Some(reason) = entry.reason {
            if !reason.is_failure() {
                source.status = Status::Skipped;
            }
            source.reason = Some(Issue::Inventory(reason));
        } else if entry.kind.is_module() && entry.size > limit {
            source.reason = Some(Issue::ByteLimit);
        } else {
            match self.read_file(root, &entry) {
                Ok(hash) => {
                    source.sha256 = Some(hash);
                    source.status = if entry.kind.is_module() {
                        Status::Indexed
                    } else {
                        Status::Metadata
                    };
                }
                Err(_) => source.reason = Some(Issue::ReadError),
            }
        }
        source
    }

    fn read_file(&mut self, root: &Path, entry: &Entry) -> io::Result<String> {
        let mut file = inventory::open_file(root, &entry.path)?;
        if !entry.kind.is_module() {
            return stream_hash(file);
        }
        let len = usize::try_from(entry.size).map_err(io::Error::other)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).map_err(io::Error::other)?;
        bytes.resize(len, 0);
        file.read_exact(&mut bytes)?;
        if file.read(&mut [0])? != 0 {
            return Err(io::Error::other("source changed length during indexing"));
        }
        let hash = file_sha256(&bytes);
        if !self.completed.contains_key(&hash) && !self.pending.contains_key(&hash) {
            self.bytes += entry.size;
            self.pending.insert(hash.clone(), bytes);
        }
        Ok(hash)
    }

    // Process the batch before reading another file. Keep only the digest of
    // each completed result, never the entire project's modules in memory.
    fn flush(
        &mut self,
        out: &Path,
        summary: &mut IndexSummary,
        reserve: u64,
        jobs: &mut Ledger,
        harvest: Option<(&str, &Harvest)>,
    ) -> Result<(), String> {
        if self.pending.is_empty() {
            return Ok(());
        }
        preflight(out, self.bytes.saturating_add(reserve))?;
        let harvest_target = harvest.map(|(_, h)| h.exe_sha256.to_ascii_lowercase());
        let harvest_for = |hash: &str| {
            harvest
                .filter(|_| harvest_target.as_deref() == Some(hash))
                .map(|(digest, _)| digest)
        };
        for hash in self.pending.keys() {
            let job = decode_job_id(hash, harvest_for(hash));
            jobs.declare(&job, DECODE, BTreeSet::new());
            if jobs.state(&job) != Some(State::Done) {
                jobs.set(&job, State::Running);
            }
        }
        jobs.save(out)?;
        let work = std::mem::take(&mut self.pending);
        self.bytes = 0;
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for (input, bytes) in work {
                let hash = input.clone();
                let item_harvest = harvest
                    .filter(|_| harvest_target.as_deref() == Some(hash.as_str()))
                    .map(|(d, h)| (d.to_owned(), h.clone()));
                let worker = std::thread::Builder::new()
                    .spawn_scoped(scope, move || {
                        let h_digest = item_harvest.as_ref().map(|(d, _)| d.as_str());
                        if let Some(key) = read_private(out, &cache_key_for(&hash, h_digest), 64)
                            .ok()
                            .and_then(|v| String::from_utf8(v).ok())
                        {
                            if let Ok(module) = read_object(out, &hash, &key) {
                                return Ok(Some((module, key, true)));
                            }
                        }
                        // A failed parse of one optional DLL should not discard
                        // other modules. Storage failures still abort publication.
                        let decoded = match item_harvest {
                            Some((ref d, h)) => {
                                let res = std::panic::catch_unwind(|| {
                                    ModuleIndex::decode_hashed_with_harvest(&bytes, &hash, h)
                                });
                                (res, Some(d.clone()))
                            }
                            None => (
                                std::panic::catch_unwind(|| {
                                    ModuleIndex::decode_hashed(&bytes, &hash)
                                }),
                                None,
                            ),
                        };
                        let (Ok(Ok(module)), save_digest) = decoded else {
                            return Ok(None);
                        };
                        let key = save_object(out, &module, save_digest.as_deref())?;
                        Ok::<_, String>(Some((module, key, false)))
                    })
                    .map_err(io_error)?;
                workers.push((input, worker));
            }
            for (input, worker) in workers {
                let result = worker.join().map_err(|_| "module index worker failed")??;
                let key = result.map(|(module, key, reused)| {
                    summary.add(&module, reused);
                    key
                });
                let state = if key.is_some() {
                    State::Done
                } else {
                    State::Failed
                };
                jobs.set(&decode_job_id(&input, harvest_for(&input)), state);
                self.completed.insert(input, key);
            }
            Ok::<_, String>(())
        })?;
        jobs.save(out)
    }
}

/// Index a directory or resume from verified module objects.
///
/// # Errors
/// Missing or ambiguous main EXE, invalid options, unsafe output or storage failure.
/// A damaged secondary module is recorded as a failed source.
pub fn index(root: &Path, out: &Path, options: &IndexOptions) -> Result<IndexSummary, String> {
    index_until(root, out, options, || false)
}

/// Like [`index`], checking for cancellation between batches and before publication.
/// Completed objects remain reusable even if the new revision was never activated.
///
/// # Errors
/// As for [`index`], plus cancellation when the callback returns true.
pub fn index_until(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
    cancelled: impl FnMut() -> bool,
) -> Result<IndexSummary, String> {
    execute(root, out, options, None, &[], cancelled).map(|(summary, _, _, _)| summary)
}

fn inventory_for(root: &Path, out: &Path, options: &IndexOptions) -> Result<Vec<Entry>, String> {
    if !options.exe_only {
        return inventory::scan(root, out);
    }
    let exe = options.exe.as_deref().ok_or("--exe-only requires --exe")?;
    let entry = inventory::single_exe(root, exe)?;
    if entry.size > options.max_bytes {
        return Err("--exe exceeds --max-bytes".into());
    }
    Ok(vec![entry])
}

fn execute(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
    resume: Option<bool>,
    deferred: &[String],
    mut cancelled: impl FnMut() -> bool,
) -> Result<(IndexSummary, bool, String, Writer), String> {
    if !(1..=32).contains(&options.workers) || options.max_bytes == 0 {
        return Err("expected 1 to 32 workers and a nonzero input byte budget".into());
    }
    let entries = inventory_for(root, out, options)?;
    let selected = inventory::select_exe(root, &entries, options.exe.as_deref())?;
    let out = prepare(root, out)?;
    let writer = run::Writer::acquire(&out)?;
    let resumed = resume.is_some() && run::existing(&out)?;
    if resumed && resume == Some(false) {
        return Err("existing project or checkpoints require --resume".into());
    }
    let snapshot = resume.map(|_| entries.clone());
    let mut jobs = Ledger::load(&out)?;
    let mut summary = IndexSummary {
        examined: entries.len(),
        requeued: jobs.requeue(),
        ..IndexSummary::default()
    };
    for name in deferred {
        let job = ledger::id("deferred", name);
        jobs.declare(&job, "1", BTreeSet::new());
        jobs.set(&job, State::Deferred);
    }
    jobs.save(&out)?;
    let harvest_input = options
        .harvest
        .as_deref()
        .map(read_harvest_file)
        .transpose()?;
    let harvest_ref = harvest_input.as_ref().map(|(d, h)| (d.as_str(), h));
    let mut sources = Vec::with_capacity(entries.len());
    let mut batch = Batch {
        pending: BTreeMap::new(),
        completed: BTreeMap::new(),
        bytes: 0,
    };
    let mut main = None;
    for entry in entries {
        if !batch.pending.is_empty()
            && (batch.pending.len() >= options.workers
                || (entry.kind.is_module() && entry.size > options.max_bytes - batch.bytes))
        {
            batch.flush(
                &out,
                &mut summary,
                options.reserve_bytes,
                &mut jobs,
                harvest_ref,
            )?;
            if cancelled() {
                return Err("index cancelled".into());
            }
        }
        let is_main = entry.path == selected;
        if is_main {
            main = Some(sources.len());
        }
        let source = batch.read(root, entry, options.max_bytes);
        if is_main {
            if let (Some((_, h)), Some(sha)) = (&harvest_input, source.sha256.as_deref()) {
                h.check(sha)?;
            }
        }
        sources.push(source);
    }
    batch.flush(
        &out,
        &mut summary,
        options.reserve_bytes,
        &mut jobs,
        harvest_ref,
    )?;
    if cancelled() {
        return Err("index cancelled".into());
    }
    if let Some(path) = &options.observations {
        fingerprint_named(root, path, &mut sources, &mut cancelled)?;
    }
    for source in &mut sources {
        if source.status == Status::Indexed {
            source.object = source
                .sha256
                .as_ref()
                .and_then(|hash| batch.completed.get(hash))
                .cloned()
                .flatten();
            if source.object.is_none() {
                source.status = Status::Failed;
                source.reason = Some(Issue::InvalidModule);
            }
        }
        summary.failed += usize::from(source.status == Status::Failed);
        summary.skipped += usize::from(source.status == Status::Skipped);
    }
    let selected = &sources[main.ok_or("missing main executable")?];
    if selected.status != Status::Indexed {
        return Err(format!(
            "could not index selected executable: {:?}",
            selected.reason
        ));
    }
    let main_sha256 = selected
        .sha256
        .clone()
        .ok_or("missing selected executable digest")?;
    let harvest_digest = if let Some((digest, h)) = &harvest_input {
        h.check(&main_sha256)?;
        Some(digest.as_str())
    } else {
        None
    };
    let mut observations = None;
    if let Some(path) = &options.observations {
        let meta = fs::symlink_metadata(path).map_err(io_error)?;
        if !meta.is_file() || inventory::linked(&meta) {
            return Err("expected a regular observation file".into());
        }
        let report = Observations::read_into(
            fs::File::open(path).map_err(io_error)?,
            &main_sha256,
            &verified_sources(&sources),
            Limits::default(),
            &mut cancelled,
            |set| observations = Some(set),
        );
        if observations.is_none() {
            return Err(report.detail);
        }
        summary.observations = report.records;
    }
    let canonical = observations
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()
        .map_err(io_error)?;
    // `run` derives native links from the main module and queries the
    // combined view. The supplied exchange is stored unchanged beside them.
    // An optional stage: a failure is recorded and the completed disk pass is
    // still published, without derived links.
    let mut trace = None;
    let mut trace_skipped = None;
    // Recorded after the observations job, which resets its descendants.
    let mut trace_job = None;
    if let (Some(_), Some(set), Some(bytes)) = (resume, &observations, &canonical) {
        let main = &sources[main.ok_or("missing main executable")?];
        let key = batch
            .completed
            .get(&main_sha256)
            .cloned()
            .flatten()
            .ok_or("missing main module object")?;
        let module = read_object(&out, &main_sha256, &key)?;
        let mut exe = Vec::new();
        inventory::open_file(root, Path::new(&main.locator))
            .and_then(|mut f| f.read_to_end(&mut exe))
            .map_err(io_error)?;
        if file_sha256(&exe) != main_sha256 {
            return Err("source digest changed during run".into());
        }
        let digest = file_sha256(bytes);
        let upstream = BTreeSet::from([
            decode_job_id(&main_sha256, harvest_digest),
            ledger::id("observations", &digest),
        ]);
        let attempt = derived::build(&module, &exe, &main.locator, set, &digest).and_then(
            |(document, counts)| {
                let combined =
                    derived::combine(bytes, &document, &main_sha256, &verified_sources(&sources))?;
                Ok((document, combined, counts))
            },
        );
        match attempt {
            Ok((document, combined, counts)) => {
                let job = ledger::id("trace", &file_sha256(&document));
                trace_job = Some((job, upstream, State::Done));
                let counts = serde_json::to_value(counts).map_err(io_error)?;
                trace = Some((document, combined, counts));
            }
            Err(reason) => {
                trace_job = Some((ledger::id("trace", &digest), upstream, State::Failed));
                trace_skipped = Some(serde_json::json!({ "skipped": reason }));
                summary.trace_skipped = Some(reason);
            }
        }
    }
    if cancelled() {
        return Err("index cancelled".into());
    }
    if let Some(snapshot) = snapshot {
        run::verify(root, &out, options, &snapshot, &sources, &mut cancelled)?;
        if let Some(path) = &options.observations {
            let meta = fs::symlink_metadata(path).map_err(io_error)?;
            if !meta.is_file() || inventory::linked(&meta) {
                return Err("observation input changed during run".into());
            }
            let current = Observations::read(
                fs::File::open(path).map_err(io_error)?,
                &main_sha256,
                &verified_sources(&sources),
            )?;
            if Some(serde_json::to_vec(&current).map_err(io_error)?) != canonical {
                return Err("observation input changed during run".into());
            }
        }
        if let Some(path) = &options.harvest {
            let (current_digest, _) =
                read_harvest_file(path).map_err(|_| "harvest input changed during run")?;
            if Some(current_digest.as_str()) != harvest_digest {
                return Err("harvest input changed during run".into());
            }
        }
        if cancelled() {
            return Err("run cancelled".into());
        }
    }
    // A revision depends on every indexed module and the validated exchange.
    let mut upstream: BTreeSet<_> = sources
        .iter()
        .filter(|s| s.status == Status::Indexed)
        .filter_map(|s| s.sha256.as_deref())
        .map(|h| decode_job_id(h, (h == main_sha256).then_some(harvest_digest).flatten()))
        .collect();
    if let Some(bytes) = &canonical {
        let job = ledger::id("observations", &file_sha256(bytes));
        let build = BTreeSet::from([decode_job_id(&main_sha256, harvest_digest)]);
        jobs.declare(&job, "observations/1", build);
        jobs.set(&job, State::Done);
        upstream.insert(job);
    }
    if let Some((job, upstream, state)) = trace_job {
        jobs.declare(&job, crate::trace::VERSION, upstream);
        jobs.set(&job, state);
    }
    let facts = trace.as_ref().map(|t| &t.1).or(observations.as_ref());
    let revision = publish(
        &out,
        main_sha256,
        &sources,
        &summary,
        Evidence {
            observations: canonical.as_deref(),
            disk_run: resume.is_some(),
            facts,
            trace: trace.as_ref().map(|t| &t.0[..]),
            trace_report: trace.as_ref().map(|t| &t.2).or(trace_skipped.as_ref()),
            harvest_digest,
        },
    )?;
    let job = ledger::id("revision", &revision);
    jobs.declare(&job, READER, upstream);
    jobs.set(&job, State::Done);
    jobs.save(&out)?;
    Ok((summary, resumed, revision, writer))
}
