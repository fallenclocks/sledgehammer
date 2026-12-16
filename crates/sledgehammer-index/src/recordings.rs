//! Import existing recordings without launching the game.
//!
//! The self-test bundle leaves each run in `local/selftest/<run>/` with a
//! `results.jsonl` and, for the `record` scenario, `record/<id>.shtrace` plus
//! `record/harvest-<id>.json`. [`import`] accepts that folder, one run, or one record
//! directory, and sorts every file it finds into:
//!
//! * sessions: one per distinct trace file (by content digest), with its build
//!   identity, coverage and warnings kept apart from its file stem and run;
//! * harvests: paired with a trace of the same run and stem, or kept as build context
//!   when nothing pairs them;
//! * skipped files, each with a reason code.
//!
//! A trace whose header names no build is unverified and isolated: it is listed but
//! never mixed into the build's sessions. A trace or harvest of another build is
//! skipped. Copies of one file are counted once, and a copy collected again by a later
//! run (the harness copies everything left in its trace folder) is marked stale there.
//! Nothing here reads the game, and repeating an import of unchanged files gives the
//! same result.
//!
//! [`compare`] then counts what each harvest adds over the disk index and how the
//! sampled functions of each session overlap both. Disk, each harvest and the combined
//! view stay separately countable; a function seen on a sampled stack is never
//! confused with one only found in a catalog.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sledgehammer_scan::is_valid_sha256;
use sledgehammer_trace::format::header_version;
use sledgehammer_trace::{Trace, TraceError};

use crate::live::Harvest;
use crate::naming::file_sha256;

/// Version of the records [`import`] and [`compare`] produce.
pub const SCHEMA: u32 = 1;

/// Most folder levels [`import`] descends below the folder it was given.
pub const MAX_DEPTH: usize = 6;

/// The self-test check that marks a recorder's first written windows.
pub const SAMPLING_CHECK: &str = "record.sampling";

/// How far a trace's build identity was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Identity {
    /// The header names the selected EXE.
    Verified,
    /// The header names no build. Listed, never mixed with verified sessions.
    Unverified,
    /// No EXE was selected, so nothing could be checked (trace-only inspection).
    Unchecked,
}

/// Why a file was left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Recorded or harvested on a different EXE.
    OtherBuild,
    /// The file could not be read.
    Unreadable,
    /// Not a trace, or its header is damaged.
    DamagedHeader,
    /// Written by a newer trace format.
    NewerFormat,
    /// Not valid harvest JSON.
    BadJson,
    /// A harvest that fails its own consistency checks or cannot merge.
    InvalidHarvest,
    /// A live artifact (`address-db`, `structure/2`, `pack-run`, `live-registries`,
    /// `watchpoint-observations`) failed schema or consistency checks.
    InvalidArtifact,
    /// A harvest or live artifact whose build cannot be checked because no EXE was selected.
    NoExe,
}

/// A file left out, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    /// Path under the imported folder, with `/` separators.
    pub locator: String,
    /// Reason code.
    pub reason: Reason,
    /// Short detail.
    pub detail: String,
}

/// What the harness wrote about one run, if it wrote anything.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunResults {
    /// The run's own identifier.
    pub run: Option<String>,
    /// EXE the harness says it ran.
    pub exe_sha256: Option<String>,
    /// Status of the [`SAMPLING_CHECK`] check: an early checkpoint, not a count.
    pub sampling: Option<String>,
    /// Lines that were not valid JSON objects.
    pub bad_lines: usize,
}

/// Counts that describe how complete a trace is. Every flag is independent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Header format version (1: stack counts only, 2: leaf counts too).
    pub version: u64,
    /// Window length in milliseconds.
    pub window_ms: u32,
    /// Complete windows read.
    pub windows: usize,
    /// End of the last window or record, in milliseconds.
    pub duration_ms: u64,
    /// The file ended inside a record. Complete records before it are kept.
    pub truncated: bool,
    /// The recorder wrote its closing `record_end` event.
    pub record_end: bool,
    /// Gaps between consecutive windows longer than one window.
    pub gaps: usize,
    /// Milliseconds inside those gaps.
    pub gap_ms: u64,
    /// No window has leaf counts, so stack counts are the only count type.
    pub missing_leaf: bool,
    /// Input changes recorded (counts only; the inputs stay private).
    pub inputs: usize,
    /// Events recorded.
    pub events: usize,
}

/// One distinct trace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// SHA-256 of the trace file: the session's identity.
    pub trace_sha256: String,
    /// First location of the file, path order.
    pub locator: String,
    /// File name without `.shtrace`. Pairs it with `harvest-<stem>.json`.
    pub stem: String,
    /// Run folder it came from (the folder holding `results.jsonl`, else its own).
    pub run: String,
    /// Build named by the trace header (empty when it names none).
    pub exe_sha256: String,
    /// How far the build was checked.
    pub identity: Identity,
    /// The paired harvest's digest, when one matched run and stem.
    pub harvest_sha256: Option<String>,
    /// What the run's `results.jsonl` said.
    pub results: Option<RunResults>,
    /// How complete the trace is.
    pub coverage: Coverage,
    /// Further copies of the same file. Copies in a later run are stale collections.
    pub copies: Vec<String>,
    /// Later runs that collected this file again.
    pub stale_in: Vec<String>,
    /// Anything that limits what the trace can support.
    pub warnings: Vec<String>,
    /// Optional companion files beside the trace (counts only).
    #[serde(default)]
    pub companions: CompanionCounts,
}

/// What the optional companions of a session hold. All zero when capture was off.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanionCounts {
    /// Frames accepted.
    pub frames: usize,
    /// Of those, with the file missing.
    pub frames_missing: usize,
    /// Spans without frames.
    pub gaps: usize,
    /// Interned sampled paths.
    pub paths: usize,
    /// State observations.
    pub state: usize,
    /// Lines or references refused.
    pub refused: usize,
}

/// How a harvest relates to the sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HarvestRole {
    /// Same run and stem as a trace of this build.
    Paired,
    /// Same build, no matching trace: build context only.
    Context,
}

/// One distinct harvest file of the selected build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarvestSource {
    /// SHA-256 of the file.
    pub sha256: String,
    /// First location of the file.
    pub locator: String,
    /// `<stem>` of `harvest-<stem>.json`.
    pub stem: String,
    /// Run folder.
    pub run: String,
    /// Paired or context.
    pub role: HarvestRole,
    /// The paired trace's digest.
    pub trace_sha256: Option<String>,
    /// When and how the harvest says it was taken.
    pub taken: String,
    /// Distinct candidate locations in the graph and catalog (see [`harvest_functions`]).
    pub functions: usize,
    /// Further copies of the same file.
    pub copies: Vec<String>,
}

/// Kind of clean-room live artifact discovered alongside recordings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiveArtifactKind {
    /// In-memory clean-room address database (`sledgehammer.address-db/1`, zero code bytes).
    AddressDb,
    /// Plaintext coverage report beside a memory address database (`sledgehammer.memory-db-report/1`).
    MemoryDbReport,
    /// In-process `sledgehammer.structure/2` batch.
    Structure,
    /// Live engine-pack walk output (`sledgehammer.pack-run/1`).
    PackRun,
    /// Live heap descriptor registry scan (`sledgehammer.live-registries/1`).
    LiveRegistries,
    /// Hardware watchpoint field observations (`sledgehammer.watchpoint-observation/2` or `/1`).
    Watchpoints,
}

/// One distinct, build-verified live artifact of the selected build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveArtifactSource {
    /// SHA-256 of the artifact file.
    pub sha256: String,
    /// First location of the file under the imported folder.
    pub locator: String,
    /// Run folder it came from.
    pub run: String,
    /// Artifact schema category.
    pub kind: LiveArtifactKind,
    /// Primary record count (functions, rows, entries, or observations).
    pub items: usize,
    /// Further identical copies of the same file.
    pub copies: Vec<String>,
}

/// Validated live artifact payload kept separate from disk facts.
#[derive(Debug, Clone)]
pub enum LiveArtifactPayload {
    /// Memory-harvested [`crate::address_db::AddressDb`].
    AddressDb(Box<crate::address_db::AddressDb>),
    /// Accompanying [`crate::memory_db::MemoryDbReport`].
    MemoryDbReport(Box<crate::memory_db::MemoryDbReport>),
    /// Live [`crate::structure_v2::StructureBatch`].
    Structure(Box<crate::structure_v2::StructureBatch>),
    /// One or more [`crate::engine_pack::apply::PackRun`] reports.
    PackRuns(Vec<crate::engine_pack::apply::PackRun>),
    /// Build-bound [`crate::live_registry::LiveRegistriesReport`].
    LiveRegistries(Box<crate::live_registry::LiveRegistriesReport>),
    /// Validated [`crate::watch_observation::WatchpointObservationBatch`].
    Watchpoints(Box<crate::watch_observation::WatchpointObservationBatch>),
}

/// Everything found under one folder.
#[derive(Debug, Default)]
pub struct Import {
    /// The selected EXE, when one was given.
    pub exe_sha256: Option<String>,
    /// Distinct traces in path order, verified and isolated alike.
    pub sessions: Vec<Session>,
    /// Distinct harvests of the selected build, in path order.
    pub harvests: Vec<HarvestSource>,
    /// Distinct build-verified live artifacts (`address-db`, `structure/2`, `pack-run`,
    /// `live-registries`, `watchpoints`) in path order.
    pub artifacts: Vec<LiveArtifactSource>,
    /// Files left out.
    pub skipped: Vec<Skipped>,
    /// Trace contents, parallel to [`Import::sessions`].
    pub traces: Vec<Trace>,
    /// Harvest contents, parallel to [`Import::harvests`].
    pub harvest_data: Vec<Harvest>,
    /// Parsed live artifact payloads, parallel to [`Import::artifacts`].
    pub artifact_data: Vec<LiveArtifactPayload>,
    /// Every harvest of the selected build merged in path order.
    pub combined: Option<Harvest>,
}

impl Import {
    /// Sessions of the selected build whose identity was verified.
    pub fn verified(&self) -> impl Iterator<Item = (&Session, &Trace)> {
        self.sessions
            .iter()
            .zip(&self.traces)
            .filter(|(s, _)| s.identity == Identity::Verified)
    }

    /// `true` when at least one build-verified session, harvest, or live artifact was imported.
    #[must_use]
    pub fn has_verified_material(&self) -> bool {
        self.verified().next().is_some() || !self.harvests.is_empty() || !self.artifacts.is_empty()
    }
}

/// Candidate locations in a harvest, including isolated catalog targets and owners.
/// The harvest has no disk image to validate these as executable starts.
#[must_use]
pub fn harvest_functions(h: &Harvest) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    for &(a, b) in &h.graph.calls {
        out.insert(a);
        out.insert(b);
    }
    out.extend(h.graph.globals.iter().map(|g| g.0));
    for string in &h.catalog.strings {
        out.extend(string.uses.iter().filter_map(|u| u.function.map(|f| f.0)));
    }
    for class in &h.catalog.classes {
        for table in &class.vtables {
            out.extend(table.slots.iter().map(|rva| rva.0));
        }
    }
    for r in &h.catalog.registries {
        if let crate::catalog::RegistryShape::CallSites { function } = r.shape {
            out.insert(function.0);
        }
        out.extend(r.entries.iter().map(|e| e.target.0));
    }
    out
}

/// Functions a trace saw, and which count type it used.
#[must_use]
pub fn sampled_functions(t: &Trace) -> (BTreeSet<u32>, &'static str) {
    let leaf = t.windows.iter().any(|w| !w.leaf.is_empty());
    let set = t
        .windows
        .iter()
        .flat_map(|w| if leaf { &w.leaf } else { &w.hits })
        .map(|h| h.0)
        .collect();
    (set, if leaf { "leaf" } else { "stack" })
}

fn label(root: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p);
    let s = rel
        .iter()
        .map(|c| c.to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if s.is_empty() {
        ".".into()
    } else {
        s
    }
}

// Regular files only, no links, path order (run folders are named by date).
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let Ok(meta) = fs::symlink_metadata(e.path()) else {
                continue;
            };
            if meta.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((e.path(), depth + 1));
                }
            } else if meta.is_file() {
                files.push(e.path());
            }
        }
    }
    files.sort();
    files
}

/// Reads one `results.jsonl`. Bad lines are counted, never fatal.
#[must_use]
pub fn read_results(text: &str) -> RunResults {
    let mut out = RunResults::default();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let Ok(Value::Object(v)) =
            serde_json::from_str::<Value>(line.trim_start_matches('\u{feff}'))
        else {
            out.bad_lines += 1;
            continue;
        };
        let s = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_owned);
        match v.get("type").and_then(Value::as_str) {
            Some("run") => {
                out.run = out.run.take().or_else(|| s("run"));
                out.exe_sha256 = out
                    .exe_sha256
                    .take()
                    .or_else(|| s("exe_sha256").map(|h| h.to_ascii_lowercase()));
            }
            Some("check" | "case") if s("id").as_deref() == Some(SAMPLING_CHECK) => {
                out.sampling = s("status");
            }
            _ => {}
        }
    }
    out
}

// The folder that holds a `results.jsonl` for this file: the nearest ancestor up to
// the imported folder, or the folder just above it (a record directory was given).
fn run_dir(root: &Path, file: &Path, has_results: &dyn Fn(&Path) -> bool) -> PathBuf {
    let mut d = file.parent();
    while let Some(dir) = d {
        if has_results(dir) {
            return dir.to_path_buf();
        }
        if dir == root {
            break;
        }
        d = dir.parent();
    }
    if let Some(up) = root.parent().filter(|p| has_results(p)) {
        return up.to_path_buf();
    }
    file.parent().unwrap_or(root).to_path_buf()
}

fn coverage(t: &Trace, version: u64) -> Coverage {
    let mut c = Coverage {
        version,
        window_ms: t.window_ms,
        windows: t.windows.len(),
        duration_ms: t.duration_ms(),
        truncated: t.truncated,
        record_end: t.events.iter().any(|e| e.kind == "record_end"),
        missing_leaf: !t.windows.iter().any(|w| !w.leaf.is_empty()),
        inputs: t.inputs.len(),
        events: t.events.len(),
        ..Coverage::default()
    };
    let step = u64::from(t.window_ms.max(1));
    for pair in t.windows.windows(2) {
        let end = pair[0].t + step;
        if pair[1].t > end {
            c.gaps += 1;
            c.gap_ms += pair[1].t - end;
        }
    }
    c
}

fn warnings(c: &Coverage, results: Option<&RunResults>, header: &str) -> Vec<String> {
    let mut w = Vec::new();
    if c.version < 2 || c.missing_leaf {
        w.push("stack counts only (no leaf data)".into());
    }
    if c.truncated {
        w.push("damaged tail: complete records kept".into());
    }
    if !c.record_end {
        w.push("no record_end event: the recording did not close normally".into());
    }
    if c.gaps > 0 {
        w.push(format!(
            "{} time gap(s), {} ms without windows",
            c.gaps, c.gap_ms
        ));
    }
    if c.windows == 0 {
        w.push("no windows".into());
    }
    if let Some(r) = results {
        if r.bad_lines > 0 {
            w.push(format!("results.jsonl: {} unreadable line(s)", r.bad_lines));
        }
        if let Some(exe) = &r.exe_sha256 {
            if !header.is_empty() && !exe.eq_ignore_ascii_case(header) {
                w.push("results.jsonl names a different EXE than the trace header".into());
            }
        }
    }
    w
}

/// Imports every trace and harvest under `dir` (a self-test folder, one run, or one
/// record directory). With `exe_sha256`, traces and harvests are checked against that
/// build; without it, traces are listed for inspection and harvests are skipped.
///
/// The result depends only on the files' contents and relative paths.
#[must_use]
pub fn import(dir: &Path, exe_sha256: Option<&str>) -> Import {
    let exe = exe_sha256.map(str::to_ascii_lowercase);
    let files = walk(dir);
    let mut results_cache: BTreeMap<PathBuf, Option<RunResults>> = BTreeMap::new();
    let mut load_results = |d: &Path| -> Option<RunResults> {
        results_cache
            .entry(d.to_path_buf())
            .or_insert_with(|| {
                let p = d.join("results.jsonl");
                fs::symlink_metadata(&p)
                    .ok()
                    .filter(fs::Metadata::is_file)
                    .and_then(|_| fs::read(&p).ok())
                    .map(|b| read_results(&String::from_utf8_lossy(&b)))
            })
            .clone()
    };
    let has_results =
        |d: &Path| fs::symlink_metadata(d.join("results.jsonl")).is_ok_and(|m| m.is_file());
    let run_label = |run: &Path| {
        if run.starts_with(dir) {
            label(dir, run)
        } else {
            // A record directory was given: name the run by its folder.
            run.file_name()
                .map_or_else(|| ".".into(), |n| n.to_string_lossy().into_owned())
        }
    };

    let mut out = Import {
        exe_sha256: exe.clone(),
        ..Import::default()
    };
    let mut by_digest: BTreeMap<String, usize> = BTreeMap::new();
    let mut harvest_digest: BTreeMap<String, usize> = BTreeMap::new();
    let mut artifact_digest: BTreeMap<String, usize> = BTreeMap::new();
    // (run, stem) -> session index, for pairing.
    let mut stems: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut pending_harvests = Vec::new();
    let mut pending_artifacts = Vec::new();

    for path in files {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let is_trace = lower.ends_with(".shtrace");
        let artifact_kind = classify_live_artifact_name(&lower);
        let is_report_json = artifact_kind.is_none() && lower.ends_with(".report.json");
        let is_harvest =
            artifact_kind.is_none() && lower.starts_with("harvest") && lower.ends_with(".json");
        if !is_trace && !is_harvest && artifact_kind.is_none() && !is_report_json {
            continue;
        }
        let locator = label(dir, &path);
        let skip = |reason, detail: String| Skipped {
            locator: locator.clone(),
            reason,
            detail,
        };
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                out.skipped.push(skip(Reason::Unreadable, e.to_string()));
                continue;
            }
        };
        let resolved_artifact_kind = if let Some(kind) = artifact_kind {
            Some(kind)
        } else if is_report_json
            && bytes
                .windows(crate::memory_db::MEMORY_DB_REPORT_SCHEMA.len())
                .any(|w| w == crate::memory_db::MEMORY_DB_REPORT_SCHEMA.as_bytes())
        {
            Some(LiveArtifactKind::MemoryDbReport)
        } else {
            None
        };
        if !is_trace && !is_harvest && resolved_artifact_kind.is_none() {
            continue;
        }
        let digest = file_sha256(&bytes);
        let run_path = run_dir(dir, &path, &has_results);
        let run = run_label(&run_path);
        if let Some(kind) = resolved_artifact_kind {
            pending_artifacts.push((locator, run, kind, digest, bytes));
            continue;
        }
        if is_harvest {
            pending_harvests.push((locator, run, name, digest, bytes));
            continue;
        }
        if let Some(&i) = by_digest.get(&digest) {
            let s = &mut out.sessions[i];
            s.copies.push(locator);
            if s.run != run && !s.stale_in.contains(&run) {
                s.stale_in.push(run);
            }
            continue;
        }
        let read = header_version(&bytes).and_then(|v| Trace::read(&bytes).map(|t| (v, t)));
        let (version, trace) = match read {
            Ok(x) => x,
            Err(e @ TraceError::Version(_)) => {
                out.skipped.push(skip(Reason::NewerFormat, e.to_string()));
                continue;
            }
            Err(e) => {
                out.skipped.push(skip(Reason::DamagedHeader, e.to_string()));
                continue;
            }
        };
        let header = trace.exe_sha256.to_ascii_lowercase();
        let identity = match (&exe, header.is_empty()) {
            (_, true) => Identity::Unverified,
            (None, false) => Identity::Unchecked,
            (Some(e), false) if *e == header => Identity::Verified,
            (Some(_), false) => {
                out.skipped.push(skip(
                    Reason::OtherBuild,
                    format!("recorded on another build ({header})"),
                ));
                continue;
            }
        };
        let results = load_results(&run_path);
        let cov = coverage(&trace, version);
        let mut warn = warnings(&cov, results.as_ref(), &header);
        if identity == Identity::Unverified {
            warn.push("header names no build: isolated from verified sessions".into());
        }
        let stem = name[..name.len() - ".shtrace".len()].to_owned();
        // Companions are keyed by the recorder's session ID, the trace's file stem.
        let c =
            sledgehammer_trace::companion::Companions::load(path.parent().unwrap_or(dir), &stem);
        let companions = CompanionCounts {
            frames: c.visual.frames.len(),
            frames_missing: c.visual.frames.iter().filter(|f| !f.present).count(),
            gaps: c.visual.gaps.len(),
            paths: c.paths.paths.len(),
            state: c.state.len(),
            refused: c.refused.len(),
        };
        stems
            .entry((run.clone(), stem.clone()))
            .or_insert(out.sessions.len());
        by_digest.insert(digest.clone(), out.sessions.len());
        out.sessions.push(Session {
            trace_sha256: digest,
            locator,
            stem,
            run,
            exe_sha256: header,
            identity,
            harvest_sha256: None,
            results,
            coverage: cov,
            copies: Vec::new(),
            stale_in: Vec::new(),
            warnings: warn,
            companions,
        });
        out.traces.push(trace);
    }

    for (locator, run, name, digest, bytes) in pending_harvests {
        let skip = |reason, detail: String| Skipped {
            locator: locator.clone(),
            reason,
            detail,
        };
        if let Some(&i) = harvest_digest.get(&digest) {
            out.harvests[i].copies.push(locator);
            continue;
        }
        let Some(exe) = &exe else {
            out.skipped.push(skip(
                Reason::NoExe,
                "no EXE selected to check the build".into(),
            ));
            continue;
        };
        let h = match serde_json::from_slice::<Harvest>(&bytes) {
            Ok(h) => h,
            Err(e) => {
                out.skipped
                    .push(skip(Reason::BadJson, format!("not a harvest file: {e}")));
                continue;
            }
        };
        if is_valid_sha256(&h.exe_sha256.to_ascii_lowercase())
            && !h.exe_sha256.eq_ignore_ascii_case(exe)
        {
            out.skipped.push(skip(
                Reason::OtherBuild,
                format!("harvested from another build ({})", h.exe_sha256),
            ));
            continue;
        }
        if let Err(e) = h.check(exe) {
            out.skipped.push(skip(Reason::InvalidHarvest, e));
            continue;
        }
        let merged = match &mut out.combined {
            Some(m) => m.merge(h.clone()).map(|_| ()),
            None => {
                out.combined = Some(h.clone());
                Ok(())
            }
        };
        if let Err(e) = merged {
            out.skipped.push(skip(Reason::InvalidHarvest, e));
            continue;
        }
        let stem = name
            .get("harvest-".len()..name.len() - ".json".len())
            .unwrap_or_default()
            .to_owned();
        let paired = stems
            .get(&(run.clone(), stem.clone()))
            .copied()
            .filter(|&i| out.sessions[i].identity == Identity::Verified);
        let trace_sha256 = paired.map(|i| {
            let s = &mut out.sessions[i];
            s.harvest_sha256.get_or_insert_with(|| digest.clone());
            s.trace_sha256.clone()
        });
        harvest_digest.insert(digest.clone(), out.harvests.len());
        out.harvests.push(HarvestSource {
            sha256: digest,
            locator,
            stem,
            run,
            role: if paired.is_some() {
                HarvestRole::Paired
            } else {
                HarvestRole::Context
            },
            trace_sha256,
            taken: h.taken.clone(),
            functions: harvest_functions(&h).len(),
            copies: Vec::new(),
        });
        out.harvest_data.push(h);
    }

    for (locator, run, kind, digest, bytes) in pending_artifacts {
        if let Some(&i) = artifact_digest.get(&digest) {
            out.artifacts[i].copies.push(locator);
            continue;
        }
        let Some(exe) = &exe else {
            out.skipped.push(Skipped {
                locator,
                reason: Reason::NoExe,
                detail: "no EXE selected to check the build".into(),
            });
            continue;
        };
        match parse_live_artifact(kind, &bytes, exe) {
            Ok((payload, items)) => {
                artifact_digest.insert(digest.clone(), out.artifacts.len());
                out.artifacts.push(LiveArtifactSource {
                    sha256: digest,
                    locator,
                    run,
                    kind,
                    items,
                    copies: Vec::new(),
                });
                out.artifact_data.push(payload);
            }
            Err((reason, detail)) => {
                out.skipped.push(Skipped {
                    locator,
                    reason,
                    detail,
                });
            }
        }
    }

    for s in &mut out.sessions {
        if s.identity == Identity::Verified && s.harvest_sha256.is_none() {
            s.warnings.push("no paired harvest".into());
        }
    }
    out
}

fn classify_live_artifact_name(lower: &str) -> Option<LiveArtifactKind> {
    if lower.ends_with(".address-db.json") {
        Some(LiveArtifactKind::AddressDb)
    } else if lower.ends_with(".address-db.report.json") {
        Some(LiveArtifactKind::MemoryDbReport)
    } else if lower.ends_with(".structure.json") {
        Some(LiveArtifactKind::Structure)
    } else if lower.starts_with("pack-run") && lower.ends_with(".json") {
        Some(LiveArtifactKind::PackRun)
    } else if lower.starts_with("live-registries") && lower.ends_with(".json") {
        Some(LiveArtifactKind::LiveRegistries)
    } else if lower.starts_with("watchpoint-observations") && lower.ends_with(".json") {
        Some(LiveArtifactKind::Watchpoints)
    } else {
        None
    }
}

fn check_build_digest(
    label: &str,
    build: &str,
    expected_exe: &str,
) -> Result<(), (Reason, String)> {
    let lower = build.to_ascii_lowercase();
    if !is_valid_sha256(&lower) {
        return Err((
            Reason::InvalidArtifact,
            format!("{label} has invalid build SHA-256 '{build}'"),
        ));
    }
    if !lower.eq_ignore_ascii_case(expected_exe) {
        return Err((
            Reason::OtherBuild,
            format!("{label} belongs to another build ({lower})"),
        ));
    }
    Ok(())
}

fn parse_live_artifact(
    kind: LiveArtifactKind,
    bytes: &[u8],
    exe: &str,
) -> Result<(LiveArtifactPayload, usize), (Reason, String)> {
    match kind {
        LiveArtifactKind::AddressDb => {
            let db: crate::address_db::AddressDb = serde_json::from_slice(bytes)
                .map_err(|e| (Reason::BadJson, format!("not an address-db file: {e}")))?;
            if db.schema != crate::address_db::ADDRESS_DB_SCHEMA {
                return Err((
                    Reason::InvalidArtifact,
                    format!("unexpected address-db schema '{}'", db.schema),
                ));
            }
            check_build_digest("address-db", &db.build, exe)?;
            let items = db.functions.len();
            Ok((LiveArtifactPayload::AddressDb(Box::new(db)), items))
        }
        LiveArtifactKind::MemoryDbReport => {
            let report: crate::memory_db::MemoryDbReport = serde_json::from_slice(bytes)
                .map_err(|e| (Reason::BadJson, format!("not a memory-db report: {e}")))?;
            if report.schema != crate::memory_db::MEMORY_DB_REPORT_SCHEMA {
                return Err((
                    Reason::InvalidArtifact,
                    format!("unexpected memory-db report schema '{}'", report.schema),
                ));
            }
            check_build_digest("memory-db report", &report.build, exe)?;
            let items = report.counts.proven + report.counts.weak;
            Ok((LiveArtifactPayload::MemoryDbReport(Box::new(report)), items))
        }
        LiveArtifactKind::Structure => {
            let batch = crate::structure_v2::StructureBatch::parse(bytes).map_err(|e| {
                if e.contains("invalid structure/2 batch JSON") {
                    (Reason::BadJson, e)
                } else {
                    (Reason::InvalidArtifact, e)
                }
            })?;
            check_build_digest("structure/2 batch", &batch.build, exe)?;
            batch
                .validate_build(exe)
                .map_err(|e| (Reason::InvalidArtifact, e))?;
            let items = batch.functions.len();
            Ok((LiveArtifactPayload::Structure(Box::new(batch)), items))
        }
        LiveArtifactKind::PackRun => {
            let runs: Vec<crate::engine_pack::apply::PackRun> =
                if let Ok(single) = serde_json::from_slice(bytes) {
                    vec![single]
                } else {
                    serde_json::from_slice(bytes)
                        .map_err(|e| (Reason::BadJson, format!("not a pack-run file: {e}")))?
                };
            if runs.is_empty() {
                return Err((Reason::InvalidArtifact, "pack-run array is empty".into()));
            }
            let mut rows = 0usize;
            for run in &runs {
                if run.schema != crate::engine_pack::apply::PACK_RUN_SCHEMA {
                    return Err((
                        Reason::InvalidArtifact,
                        format!("unexpected pack-run schema '{}'", run.schema),
                    ));
                }
                check_build_digest("pack-run", &run.build, exe)?;
                rows += run.recipes.iter().map(|r| r.rows.len()).sum::<usize>();
            }
            Ok((LiveArtifactPayload::PackRuns(runs), rows))
        }
        LiveArtifactKind::LiveRegistries => {
            let report: crate::live_registry::LiveRegistriesReport = serde_json::from_slice(bytes)
                .map_err(|e| (Reason::BadJson, format!("not a live-registries file: {e}")))?;
            if report.schema != crate::live_registry::LIVE_REGISTRIES_SCHEMA {
                return Err((
                    Reason::InvalidArtifact,
                    format!("unexpected live-registries schema '{}'", report.schema),
                ));
            }
            check_build_digest("live-registries", &report.build, exe)?;
            report
                .validate_for(exe)
                .map_err(|e| (Reason::InvalidArtifact, e))?;
            let items = report.scan.groups.iter().map(|g| g.entries.len()).sum();
            Ok((LiveArtifactPayload::LiveRegistries(Box::new(report)), items))
        }
        LiveArtifactKind::Watchpoints => {
            let batch = crate::watch_observation::WatchpointObservationBatch::parse_json(bytes)
                .map_err(|e| {
                    if e.contains("invalid watchpoint observation JSON") {
                        (Reason::BadJson, e)
                    } else {
                        (Reason::InvalidArtifact, e)
                    }
                })?;
            check_build_digest("watchpoint observations", &batch.exe_sha256, exe)?;
            batch
                .validate_for(exe)
                .map_err(|e| (Reason::InvalidArtifact, e))?;
            let items = batch.observations.len();
            Ok((LiveArtifactPayload::Watchpoints(Box::new(batch)), items))
        }
    }
}

/// What one source adds over the disk index.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceCounts {
    /// Functions this source knows of.
    pub functions: usize,
    /// Of those, also in the disk index.
    pub on_disk: usize,
    /// Of those, absent from the disk index.
    pub unique_vs_disk: usize,
    /// Of those, absent from every other harvest and from disk.
    pub unique_overall: usize,
    /// Of those, sampled in at least one verified session.
    pub sampled: usize,
}

/// How one session's sampled functions overlap the catalogs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCounts {
    /// The session.
    pub trace_sha256: String,
    /// `leaf` or `stack`: the count type used.
    pub count: String,
    /// Distinct functions seen on a sampled stack (or as the leaf).
    pub sampled: usize,
    /// Of those, in the disk index.
    pub on_disk: usize,
    /// Of those, in the combined harvest.
    pub in_harvest: usize,
    /// Of those, in no catalog at all: seen on a stack only.
    pub stack_only: usize,
}

/// Disk, each harvest and the combined view, counted separately.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    /// [`SCHEMA`].
    pub schema: u32,
    /// Functions in the disk index (`None` when no project was given).
    pub disk_functions: Option<usize>,
    /// Per harvest, by digest.
    pub harvests: BTreeMap<String, SourceCounts>,
    /// The merged harvest.
    pub combined: Option<SourceCounts>,
    /// Disk functions sampled in no verified session: found in a catalog only.
    pub catalog_only: Option<usize>,
    /// Per verified session.
    pub sessions: Vec<SessionCounts>,
    /// Some sessions counted leaf functions and others stack functions; the
    /// `sampled` and `catalog_only` totals union both kinds.
    pub mixed_counts: bool,
}

/// Counts what each source adds. `disk` is the main module's function starts from
/// the project index, when there is one.
#[must_use]
pub fn compare(import: &Import, disk: Option<&BTreeSet<u32>>) -> Comparison {
    let empty = BTreeSet::new();
    let disk_set = disk.unwrap_or(&empty);
    let per: Vec<BTreeSet<u32>> = import.harvest_data.iter().map(harvest_functions).collect();
    let combined = import.combined.as_ref().map(harvest_functions);
    let mut sampled_all = BTreeSet::new();
    let mut sessions = Vec::new();
    for (s, t) in import.verified() {
        let (set, count) = sampled_functions(t);
        let in_h = combined.as_ref().unwrap_or(&empty);
        sessions.push(SessionCounts {
            trace_sha256: s.trace_sha256.clone(),
            count: count.into(),
            sampled: set.len(),
            on_disk: set.intersection(disk_set).count(),
            in_harvest: set.intersection(in_h).count(),
            stack_only: set
                .iter()
                .filter(|f| !disk_set.contains(f) && !in_h.contains(f))
                .count(),
        });
        sampled_all.extend(set);
    }
    let counts = |set: &BTreeSet<u32>, others: &[&BTreeSet<u32>]| SourceCounts {
        functions: set.len(),
        on_disk: set.intersection(disk_set).count(),
        unique_vs_disk: set.difference(disk_set).count(),
        unique_overall: set
            .iter()
            .filter(|f| !disk_set.contains(f) && others.iter().all(|o| !o.contains(f)))
            .count(),
        sampled: set.intersection(&sampled_all).count(),
    };
    let harvests = import
        .harvests
        .iter()
        .zip(&per)
        .enumerate()
        .map(|(i, (h, set))| {
            let others: Vec<_> = per
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, o)| o)
                .collect();
            (h.sha256.clone(), counts(set, &others))
        })
        .collect();
    Comparison {
        schema: SCHEMA,
        disk_functions: disk.map(BTreeSet::len),
        harvests,
        combined: combined.as_ref().map(|c| counts(c, &[])),
        catalog_only: disk.map(|d| d.difference(&sampled_all).count()),
        mixed_counts: sessions.iter().any(|s| s.count == "leaf")
            && sessions.iter().any(|s| s.count == "stack"),
        sessions,
    }
}

/// The summary [`write`] stores beside `sessions.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// [`SCHEMA`].
    pub schema: u32,
    /// Digest of the stored records: equal for equal imports.
    pub import_sha256: String,
    /// The selected EXE.
    pub exe_sha256: Option<String>,
    /// Project revision the comparison used.
    pub revision: Option<String>,
    /// Sessions by identity.
    pub sessions: BTreeMap<String, usize>,
    /// Harvests by role.
    pub harvests: BTreeMap<String, usize>,
    /// Verified live artifacts by kind (omitted when none were imported).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub artifacts: BTreeMap<String, usize>,
    /// Skipped files by reason.
    pub skipped: BTreeMap<String, usize>,
    /// Source counts.
    pub comparison: Comparison,
}

fn word<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Builds the summary of an import and its comparison.
#[must_use]
pub fn summarize(import: &Import, comparison: Comparison, revision: Option<&str>) -> Summary {
    let mut sessions = BTreeMap::new();
    for s in &import.sessions {
        *sessions.entry(word(&s.identity)).or_insert(0) += 1;
    }
    let mut harvests = BTreeMap::new();
    for h in &import.harvests {
        *harvests.entry(word(&h.role)).or_insert(0) += 1;
    }
    let mut artifacts = BTreeMap::new();
    for a in &import.artifacts {
        *artifacts.entry(word(&a.kind)).or_insert(0) += 1;
    }
    let mut skipped = BTreeMap::new();
    for s in &import.skipped {
        *skipped.entry(word(&s.reason)).or_insert(0) += 1;
    }
    Summary {
        schema: SCHEMA,
        import_sha256: file_sha256(&records(import)),
        exe_sha256: import.exe_sha256.clone(),
        revision: revision.map(str::to_owned),
        sessions,
        harvests,
        artifacts,
        skipped,
        comparison,
    }
}

/// Internal cross-crate helper: serialize a recording import's JSONL records.
#[doc(hidden)]
#[must_use]
pub fn records(import: &Import) -> Vec<u8> {
    let mut bytes = Vec::new();
    for s in &import.sessions {
        serde_json::to_writer(&mut bytes, s).expect("serializable");
        bytes.push(b'\n');
    }
    for h in &import.harvests {
        serde_json::to_writer(&mut bytes, &serde_json::json!({ "harvest": h }))
            .expect("serializable");
        bytes.push(b'\n');
    }
    for a in &import.artifacts {
        serde_json::to_writer(&mut bytes, &serde_json::json!({ "artifact": a }))
            .expect("serializable");
        bytes.push(b'\n');
    }
    for s in &import.skipped {
        serde_json::to_writer(&mut bytes, &serde_json::json!({ "skipped": s }))
            .expect("serializable");
        bytes.push(b'\n');
    }
    bytes
}

fn atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("missing output directory")?;
    if fs::read(path).is_ok_and(|old| old == data) {
        return Ok(());
    }
    let mut temp = tempfile::NamedTempFile::new_in(dir).map_err(|e| e.to_string())?;
    temp.write_all(data).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Stores the import privately under `<project>/recordings/`: `sessions.jsonl`
/// (sessions, then harvests, then skipped files), `summary.json`, and the combined
/// harvest as `harvest.json`. Unchanged files are left alone, so a repeated import
/// rewrites nothing.
///
/// # Errors
/// The folder cannot be created or a file cannot be written.
pub fn write(project: &Path, import: &Import, summary: &Summary) -> Result<(), String> {
    let dir = project.join("recordings");
    if fs::symlink_metadata(&dir).is_ok_and(|m| !m.is_dir()) {
        return Err("project recordings path is not a directory".into());
    }
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    atomic(&dir.join("sessions.jsonl"), &records(import))?;
    atomic(
        &dir.join("summary.json"),
        &serde_json::to_vec_pretty(summary).map_err(|e| e.to_string())?,
    )?;
    let harvest = dir.join("harvest.json");
    match &import.combined {
        Some(h) => atomic(&harvest, &serde_json::to_vec(h).map_err(|e| e.to_string())?)?,
        None => {
            if harvest.exists() {
                fs::remove_file(&harvest).map_err(|e| e.to_string())?;
            }
        }
    }
    Ok(())
}

/// Imports `dir` against a project's selected build, compares it with the project's
/// disk index and stores the result under the project (see [`write`]). Without a
/// project, imports against `exe_sha256` (or nothing, for trace-only inspection) and
/// stores nothing.
///
/// # Errors
/// The project cannot be opened or written, or `dir` is not a folder.
pub fn analyze(
    project: Option<&Path>,
    dir: &Path,
    exe_sha256: Option<&str>,
) -> Result<(Import, Summary), String> {
    if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{}: not a folder", dir.display()));
    }
    let Some(out) = project else {
        let found = import(dir, exe_sha256);
        let comparison = compare(&found, None);
        let summary = summarize(&found, comparison, None);
        return Ok((found, summary));
    };
    // The whole import runs as the project's only writer, as a ledger job that
    // depends on the active revision: a new revision resets it, and a crash leaves
    // it running so the next writer requeues it.
    let writer = crate::project::Writer::acquire(out)?;
    analyze_locked(out, dir, exe_sha256, &writer)
}

/// Internal cross-crate helper: analyze and persist recordings under an active project writer lock.
///
/// # Errors
/// Returns an error if the folder is invalid or writing fails.
#[doc(hidden)]
pub fn analyze_locked(
    out: &Path,
    dir: &Path,
    exe_sha256: Option<&str>,
    writer: &crate::project::Writer,
) -> Result<(Import, Summary), String> {
    if !fs::metadata(dir).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{}: not a folder", dir.display()));
    }
    crate::project::with_ledger(out, writer, |jobs| {
        use crate::project::{ledger_id, State};

        let active = crate::project::Project::open(out)?;
        if let Some(exe) = exe_sha256 {
            if !exe.eq_ignore_ascii_case(&active.main_sha256) {
                return Err("--exe is not the project's selected main executable".into());
            }
        }
        let disk = active.main_functions(out)?;
        let found = import(dir, Some(&active.main_sha256));
        let comparison = compare(&found, Some(&disk));
        let summary = summarize(&found, comparison, Some(&active.revision));
        let job = ledger_id("recordings", &summary.import_sha256);
        jobs.declare(
            &job,
            JOB_VERSION,
            BTreeSet::from([ledger_id("revision", &active.revision)]),
        );
        jobs.set(&job, State::Running);
        jobs.save(out)?;
        match write(out, &found, &summary) {
            Ok(()) => jobs.set(&job, State::Done),
            Err(e) => {
                jobs.set(&job, State::Failed);
                return Err(e);
            }
        }
        Ok((found, summary))
    })
}

/// Internal cross-crate undo backup for recordings during offline publication.
#[doc(hidden)]
pub struct ImportBackup {
    files: Vec<(&'static str, Option<tempfile::NamedTempFile>)>,
    ledger: crate::project::Ledger,
}

impl ImportBackup {
    /// Capture current recordings files and ledger under an active project writer lock.
    ///
    /// # Errors
    /// Returns an error if any existing recording file cannot be backed up.
    pub fn capture(out: &Path, _writer: &crate::project::Writer) -> Result<Self, String> {
        let mut files = Vec::new();
        for name in [
            "recordings/sessions.jsonl",
            "recordings/harvest.json",
            "recordings/summary.json",
        ] {
            let backup = match crate::inventory::open_file(out, Path::new(name)) {
                Ok(mut old) => {
                    let mut temp =
                        tempfile::NamedTempFile::new_in(out).map_err(|e| e.to_string())?;
                    std::io::copy(&mut old, &mut temp).map_err(|e| e.to_string())?;
                    temp.as_file().sync_all().map_err(|e| e.to_string())?;
                    Some(temp)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(format!(
                        "cannot preserve the previous recording import: {e}"
                    ))
                }
            };
            files.push((name, backup));
        }
        Ok(Self {
            files,
            ledger: crate::project::Ledger::load(out)?,
        })
    }

    /// Restore previously captured recordings files and ledger.
    ///
    /// # Errors
    /// Returns an error if restoration fails.
    pub fn restore(self, out: &Path, _writer: &crate::project::Writer) -> Result<(), String> {
        let dir = out.join("recordings");
        match fs::symlink_metadata(&dir) {
            Ok(meta) if meta.is_dir() && !crate::inventory::linked(&meta) => {}
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && self.files.iter().all(|(_, f)| f.is_none()) =>
            {
                return self.ledger.save(out)
            }
            _ => return Err("cannot restore a replaced recording directory".into()),
        }
        for (name, backup) in self.files {
            let dest = out.join(name);
            match backup {
                Some(temp) => {
                    temp.persist(dest)
                        .map_err(|e| format!("cannot restore previous recording import: {e}"))?;
                }
                None => match fs::remove_file(dest) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!("cannot roll back incomplete recording import: {e}"))
                    }
                },
            }
        }
        self.ledger.save(out)
    }
}

/// Rules version of the `recordings` ledger job.
pub const JOB_VERSION: &str = "recordings/2";

/// Picks a session by position among the usable ones (verified, or unchecked when no
/// EXE was selected) or by a prefix of its trace digest. A digest stays valid when
/// more files are added; a position may not.
///
/// # Errors
/// No session matches, or a digest prefix matches more than one.
pub fn select<'a>(import: &'a Import, selector: &str) -> Result<(&'a Session, &'a Trace), String> {
    let usable: Vec<_> = import
        .sessions
        .iter()
        .zip(&import.traces)
        .filter(|(s, _)| matches!(s.identity, Identity::Verified | Identity::Unchecked))
        .collect();
    if let Ok(i) = selector.parse::<usize>() {
        if selector.len() < 8 {
            return usable
                .get(i)
                .copied()
                .ok_or_else(|| format!("no session {i}: {} usable session(s)", usable.len()));
        }
    }
    let needle = selector.to_ascii_lowercase();
    let hits: Vec<_> = usable
        .iter()
        .filter(|(s, _)| s.trace_sha256.starts_with(&needle))
        .collect();
    match hits.as_slice() {
        [one] => Ok(**one),
        [] => Err(format!("no usable session with digest {selector}")),
        _ => Err(format!(
            "digest prefix {selector} matches {} sessions",
            hits.len()
        )),
    }
}

/// One function in a review, with what the catalogs say about it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reviewed {
    /// Function start.
    pub rva: u32,
    /// Share of windows seen before, during and after the selection.
    pub rates: [f32; 3],
    /// Registry names that point at it in the combined harvest.
    pub names: Vec<String>,
    /// Static callers and callees in the combined harvest (not observed calls).
    pub static_callers: Vec<u32>,
    /// See `static_callers`.
    pub static_callees: Vec<u32>,
    /// In the disk index.
    pub on_disk: bool,
}

/// A review of one moment of one session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MomentReview {
    /// The session's stable identity.
    pub trace_sha256: String,
    /// Where the file was found.
    pub locator: String,
    /// The raw comparison.
    pub review: sledgehammer_trace::Review,
    /// The rising functions with catalog context.
    pub rising: Vec<Reviewed>,
    /// The falling functions with catalog context.
    pub falling: Vec<Reviewed>,
    /// What this review cannot tell, and what would.
    pub open_questions: Vec<String>,
}

/// Reviews `[at_ms, at_ms + span_ms)` of a session beside its neighbors, adding names
/// and static neighbors from the combined harvest and disk membership.
#[must_use]
pub fn review_moment(
    import: &Import,
    session: &Session,
    trace: &Trace,
    at_ms: u64,
    span_ms: u64,
    disk: Option<&BTreeSet<u32>>,
    limit: usize,
) -> MomentReview {
    use crate::catalog::EntryName;
    use sledgehammer_scan::Rva;

    let r = sledgehammer_trace::review(trace, at_ms, span_ms, None, limit);
    let graph = import.combined.as_ref().map(Harvest::call_graph);
    let mut names: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    if let Some(h) = &import.combined {
        for reg in &h.catalog.registries {
            for e in &reg.entries {
                let n = match &e.name {
                    EntryName::Text(t) => t.clone(),
                    EntryName::Hash(v) => format!("hash:{v:#x}"),
                };
                let list = names.entry(e.target.0).or_default();
                if !list.contains(&n) {
                    list.push(n);
                }
            }
        }
    }
    let annotate = |list: &[sledgehammer_trace::transitions::Presence]| {
        list.iter()
            .map(|p| Reviewed {
                rva: p.rva,
                rates: p.rates,
                names: names.get(&p.rva).cloned().unwrap_or_default(),
                static_callers: graph
                    .as_ref()
                    .map(|g| g.callers(Rva(p.rva)).into_iter().map(|r| r.0).collect())
                    .unwrap_or_default(),
                static_callees: graph
                    .as_ref()
                    .map(|g| g.callees(Rva(p.rva)).into_iter().map(|r| r.0).collect())
                    .unwrap_or_default(),
                on_disk: disk.is_some_and(|d| d.contains(&p.rva)),
            })
            .collect::<Vec<_>>()
    };
    let rising = annotate(&r.rising);
    let falling = annotate(&r.falling);
    let mut open = Vec::new();
    if r.stack_fallback {
        open.push("stack counts only: callers on every stack can hide the change".into());
    }
    if import.combined.is_none() {
        open.push("no harvest: names and static neighbors unavailable".into());
    }
    if r.inputs == 0 && r.events.is_empty() {
        open.push(
            "no input or marker nearby: a matched session with a marker at this moment would tell a player action from a background change".into(),
        );
    }
    open.push("co-occurrence only: no ordered calls, roles stay unconfirmed".into());
    MomentReview {
        trace_sha256: session.trace_sha256.clone(),
        locator: session.locator.clone(),
        review: r,
        rising,
        falling,
        open_questions: open,
    }
}

/// Usable sessions of one build: verified ones, or, without a selected EXE, the
/// unchecked sessions of the build most sessions name. RVAs of different builds are
/// never pooled. Returns the sessions and how many usable sessions were left out.
#[must_use]
pub fn one_build(import: &Import) -> (Vec<(&Session, &Trace)>, usize) {
    let usable: Vec<(&Session, &Trace)> = import
        .sessions
        .iter()
        .zip(&import.traces)
        .filter(|(s, _)| matches!(s.identity, Identity::Verified | Identity::Unchecked))
        .collect();
    let mut builds: BTreeMap<&str, usize> = BTreeMap::new();
    for (s, _) in &usable {
        *builds.entry(s.exe_sha256.as_str()).or_default() += 1;
    }
    let Some(build) = builds
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0)))
        .map(|(b, _)| (*b).to_owned())
    else {
        return (Vec::new(), 0);
    };
    let total = usable.len();
    let kept: Vec<_> = usable
        .into_iter()
        .filter(|(s, _)| s.exe_sha256 == build)
        .collect();
    let left = total - kept.len();
    (kept, left)
}

/// Sessions named by `digests`, which must all be usable and of one build.
///
/// # Errors
/// A digest names no usable session, or the sessions span builds.
pub fn sessions_of<'a>(
    import: &'a Import,
    digests: impl IntoIterator<Item = &'a str>,
) -> Result<Vec<(&'a Session, &'a Trace)>, String> {
    let mut out: Vec<(&Session, &Trace)> = Vec::new();
    for d in digests.into_iter().collect::<BTreeSet<_>>() {
        let hit = import
            .sessions
            .iter()
            .zip(&import.traces)
            .find(|(s, _)| {
                s.trace_sha256 == d
                    && matches!(s.identity, Identity::Verified | Identity::Unchecked)
            })
            .ok_or_else(|| format!("no usable session with digest {d}"))?;
        out.push(hit);
    }
    if out
        .windows(2)
        .any(|p| p[0].0.exe_sha256 != p[1].0.exe_sha256)
    {
        return Err(
            "labelled sessions come from different builds; score one build at a time".into(),
        );
    }
    Ok(out)
}

/// Repeated moments across every usable session of one build, grouped by profile.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Groups {
    /// Count type used for every session (never mixed).
    pub count: sledgehammer_trace::Count,
    /// Sessions searched.
    pub sessions: usize,
    /// Sessions left out because their count type differs.
    pub other_count: usize,
    /// Usable sessions left out because they name another build.
    pub other_build: usize,
    /// Every change found, with its session.
    pub members: Vec<sledgehammer_trace::profiles::Member>,
    /// Groups, best first; one-offs last and never upgraded.
    pub groups: Vec<sledgehammer_trace::profiles::Group>,
}

/// Finds sustained transitions and bursts in every usable session and groups them.
/// Sessions are grouped only with others of the same count type: leaf when most
/// sessions have it.
#[must_use]
pub fn group_moments(import: &Import) -> Groups {
    use sledgehammer_trace::profiles::{changes, group, idf, Member, Params};
    use sledgehammer_trace::{has_leaf, Count};

    let (usable, other_build) = one_build(import);
    let leaf = usable.iter().filter(|(_, t)| has_leaf(t)).count();
    let count = if leaf * 2 >= usable.len() && leaf > 0 {
        Count::Leaf
    } else {
        Count::Stack
    };
    let same: Vec<_> = usable
        .iter()
        .filter(|(_, t)| count == Count::Stack || has_leaf(t))
        .collect();
    let traces: Vec<&Trace> = same.iter().map(|(_, t)| *t).collect();
    let weights = idf(&traces, count);
    let members: Vec<Member> = same
        .iter()
        .flat_map(|(s, t)| {
            changes(t, Some(count), &weights, &Params::default())
                .into_iter()
                .map(|change| Member {
                    session: s.trace_sha256.clone(),
                    change,
                })
        })
        .collect();
    let groups = group(&members, 0.3, &[]);
    Groups {
        count,
        sessions: same.len(),
        other_count: usable.len() - same.len(),
        other_build,
        members,
        groups,
    }
}
