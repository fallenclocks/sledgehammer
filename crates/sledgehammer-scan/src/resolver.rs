// Ported from fable-ext: crates/fablex-addrlib/src/resolver.rs @ f52db8f
//! Startup resolution of every anchor in an [`AnchorTable`] against the running game image.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::anchor::{
    is_valid_sha256, matches_bytes_at, validate_prologue, Anchor, AnchorTable, TargetKind,
};
use crate::batch::resolve_signatures_batched;
use crate::error::{Error, SigError};
use crate::pe::PeImage;
use crate::rva::Rva;
use crate::sig::Signature;

/// Version 1 cached the first successful signature without checking agreement.
pub const CACHE_FORMAT: u32 = 2;

/// Format version of the sibling verified-agreement snapshot (`addrlib/<sha256>.verified.json`).
pub const VERIFIED_CACHE_FORMAT: u32 = 1;

/// Number of image bytes snapshotted per resolved non-field anchor under
/// [`ResolvePolicy::VerifiedOnce`] for constant-time repeat-launch checks.
const BYTE_CHECK_LEN: usize = 16;

/// Policy controlling whether resolution may scan code sections or trust known-build offsets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvePolicy {
    /// Default behavior: check known-build offsets, verify multi-signature agreement, scan on
    /// unknown builds or missing offsets, and verify any configured `prologue` invariant.
    #[default]
    Standard,
    /// Runs the full multi-signature agreement check once per `(exe_sha256, table_fingerprint)`
    /// and stores a short byte snapshot at each resolved address in the scan cache. Subsequent
    /// launches for the same executable and table perform zero full image sweeps, verifying
    /// `kind.check`, `prologue`, and the snapshotted bytes in O(1) per anchor.
    VerifiedOnce,
    /// On a known build, resolve strictly via O(1) stored offset lookup, `kind.check`, and
    /// any local `prologue` invariant with zero `.text` sweeps (omitted or stale offsets
    /// fail closed rather than falling back to scanning). Unknown builds still fall back
    /// to scanning.
    KnownBuildPrologueOnly,
    /// Never scan `.text` on any build: unknown builds fail closed immediately, and known
    /// builds perform only O(1) stored offset lookup, `kind.check`, and any local `prologue`
    /// invariant verification.
    StrictKnownBuild,
}

/// Summary counters returned alongside [`Resolution`] by [`resolve_with_stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResolveStats {
    /// Number of full executable-section sweeps performed.
    pub full_code_passes: usize,
    /// Number of full data-section sweeps performed.
    pub full_data_passes: usize,
    /// Number of deduplicated byte patterns scanned.
    pub patterns_scanned: usize,
    /// Number of deduplicated strings scanned.
    pub strings_scanned: usize,
    /// Anchors resolved from the table's known-build offsets.
    pub table_hits: usize,
    /// Anchors resolved from the on-disk scan cache.
    pub cache_hits: usize,
    /// Anchors resolved via a fresh signature scan.
    pub scanned: usize,
}

impl ResolveStats {
    /// Total number of full image sweeps (`full_code_passes + full_data_passes`).
    #[must_use]
    pub const fn total_full_passes(&self) -> usize {
        self.full_code_passes + self.full_data_passes
    }
}

/// Capability domains quarantined because one or more anchors in the domain failed to resolve.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainQuarantine {
    /// Map from capability domain name to sorted list of failed/held anchor IDs.
    pub quarantined: BTreeMap<String, Vec<String>>,
}

impl DomainQuarantine {
    /// Returns `true` if `domain` is quarantined.
    #[must_use]
    pub fn is_quarantined(&self, domain: &str) -> bool {
        self.quarantined.contains_key(domain)
    }

    /// Returns the sorted list of failed/held anchor IDs that quarantined `domain`, if any.
    #[must_use]
    pub fn failed_ids(&self, domain: &str) -> Option<&[String]> {
        self.quarantined.get(domain).map(Vec::as_slice)
    }
}

/// Error returned when a domain-checked anchor lookup cannot yield a usable RVA.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DomainLookupError {
    /// The anchor's capability domain is quarantined because one or more anchors in it failed.
    #[error(
        "capability domain '{domain}' is quarantined (failed anchors: {})",
        failed_ids.join(", ")
    )]
    Quarantined {
        /// Name of the quarantined capability domain.
        domain: String,
        /// Sorted list of anchor IDs in `domain` that failed or were held.
        failed_ids: Vec<String>,
    },
    /// The anchor itself did not resolve (and has no quarantined capability domain).
    #[error("{0}")]
    Unresolved(String),
}

/// Where a resolved RVA came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum ResolvedSource {
    /// Stored offset for a build the table lists.
    Table,
    /// Offset from this machine's scan cache.
    Cache,
    /// Fresh scan. `signature` identifies the first agreeing signature.
    Scan {
        /// Index into the anchor's `signatures` list.
        signature: usize,
    },
}

/// A successfully resolved anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolved {
    /// RVA (or field offset) of the anchor on the running build.
    pub rva: Rva,
    /// How it was resolved.
    #[serde(flatten)]
    pub source: ResolvedSource,
}

/// Why an anchor could not be resolved, with one entry per attempted signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveFailure {
    /// One message per attempt (stored offset check and each signature).
    pub attempts: Vec<String>,
}

impl ResolveFailure {
    /// Single-line summary of every attempt.
    #[must_use]
    pub fn summary(&self) -> String {
        self.attempts.join("; ")
    }
}

/// Result of resolving a whole table on one build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resolution {
    /// Lowercase SHA-256 of the running EXE.
    pub exe_sha256: String,
    /// `true` if the table lists this build.
    pub known_build: bool,
    /// [`AnchorTable::revision`] used.
    pub table_version: u32,
    /// Successfully resolved anchors.
    pub resolved: BTreeMap<String, Resolved>,
    /// Anchors that could not be resolved, with reasons.
    pub failed: BTreeMap<String, ResolveFailure>,
}

impl Resolution {
    /// Returns the RVA of anchor `id`, if it resolved.
    #[must_use]
    pub fn rva(&self, id: &str) -> Option<Rva> {
        self.resolved.get(id).map(|r| r.rva)
    }

    /// Returns the absolute address of `id` for a module loaded at `base`.
    ///
    /// For a `field_offset` anchor this is meaningless; use [`Self::rva`] (the offset) instead.
    #[must_use]
    pub fn address(&self, id: &str, base: u64) -> Option<u64> {
        self.rva(id).map(|r| r.to_address(base))
    }

    /// Short label for messages, e.g. `table v3, build 1a2b3c4d (unknown)`.
    #[must_use]
    pub fn build_label(&self) -> String {
        let short = self.exe_sha256.get(..12).unwrap_or(&self.exe_sha256);
        let known = if self.known_build { "known" } else { "unknown" };
        format!("table v{}, build {short} ({known})", self.table_version)
    }

    /// Computes capability-domain quarantine across `table`: if ANY anchor declaring
    /// `domain: Some(d)` is not in `self.resolved`, the entire domain `d` is quarantined.
    #[must_use]
    pub fn domain_quarantine(&self, table: &AnchorTable) -> DomainQuarantine {
        collect_domain_quarantine(
            self,
            table
                .anchors
                .iter()
                .map(|(id, anchor)| (id.as_str(), anchor.domain.as_deref())),
        )
    }

    /// Returns the RVA of `id` only if both `id` resolved AND its capability domain (if any)
    /// has zero failed or held anchors in `table`.
    pub fn rva_checked(&self, table: &AnchorTable, id: &str) -> Result<Rva, DomainLookupError> {
        let domain = table.anchors.get(id).and_then(|a| a.domain.as_deref());
        checked_rva_lookup(
            self,
            domain,
            table
                .anchors
                .iter()
                .map(|(entry_id, anchor)| (entry_id.as_str(), anchor.domain.as_deref())),
            id,
        )
    }
}

pub(crate) fn collect_domain_quarantine<'a>(
    resolution: &Resolution,
    entries: impl Iterator<Item = (&'a str, Option<&'a str>)>,
) -> DomainQuarantine {
    let mut quarantined: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (id, domain) in entries {
        let Some(domain) = domain else {
            continue;
        };
        if !resolution.resolved.contains_key(id) {
            quarantined
                .entry(domain.to_owned())
                .or_default()
                .push(id.to_owned());
        }
    }
    for ids in quarantined.values_mut() {
        ids.sort();
    }
    DomainQuarantine { quarantined }
}

pub(crate) fn checked_rva_lookup<'a>(
    resolution: &Resolution,
    domain: Option<&str>,
    entries: impl Iterator<Item = (&'a str, Option<&'a str>)>,
    id: &str,
) -> Result<Rva, DomainLookupError> {
    if let Some(domain) = domain {
        let mut failed_ids: Vec<String> = entries
            .filter(|&(entry_id, entry_domain)| {
                entry_domain == Some(domain) && !resolution.resolved.contains_key(entry_id)
            })
            .map(|(entry_id, _)| entry_id.to_owned())
            .collect();
        if !failed_ids.is_empty() {
            failed_ids.sort();
            return Err(DomainLookupError::Quarantined {
                domain: domain.to_owned(),
                failed_ids,
            });
        }
    }
    if let Some(rva) = resolution.rva(id) {
        return Ok(rva);
    }
    let reason = resolution
        .failed
        .get(id)
        .map(ResolveFailure::summary)
        .unwrap_or_else(|| format!("anchor '{id}' is not resolved"));
    Err(DomainLookupError::Unresolved(reason))
}

/// On-disk cache of a previous scan of an unknown build: `_runtime/addrlib/<sha256>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheFile {
    /// Cache format ([`CACHE_FORMAT`]).
    pub format: u32,
    /// EXE hash the cache belongs to.
    pub exe_sha256: String,
    /// [`AnchorTable::fingerprint`] of the anchors it was scanned with.
    pub table_fingerprint: String,
    /// Resolved RVAs.
    pub offsets: BTreeMap<String, Rva>,
    /// Anchors that failed, with reasons, so a failing scan is not repeated every boot.
    #[serde(default)]
    pub failed: BTreeMap<String, String>,
}

/// Sibling cache written next to [`CacheFile`] (`addrlib/<sha256>.verified.json`) by
/// [`ResolvePolicy::VerifiedOnce`] once full multi-signature agreement has passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCacheFile {
    /// Format version ([`VERIFIED_CACHE_FORMAT`]).
    pub format: u32,
    /// EXE hash this verified snapshot belongs to.
    pub exe_sha256: String,
    /// [`AnchorTable::fingerprint`] of the anchors that were verified.
    pub table_fingerprint: String,
    /// Verified RVAs (both table and scanned).
    pub offsets: BTreeMap<String, Rva>,
    /// Verified failures, so a broken anchor is not rescanned on every launch.
    #[serde(default)]
    pub failed: BTreeMap<String, String>,
    /// Lowercase hex byte snapshots at each resolved non-field RVA for O(1) repeat checks.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub byte_checks: BTreeMap<String, String>,
}

/// Options for [`resolve`].
#[derive(Debug, Clone, Default)]
pub struct ResolveOptions {
    /// The framework's runtime directory. When set, a scan (on an unknown build, or for
    /// anchors a known build has no valid offset for) is cached in `addrlib/<sha256>.json`.
    pub runtime_dir: Option<PathBuf>,
    /// Ignore and overwrite any existing cache (for an explicit rescan).
    pub ignore_cache: bool,
}

impl ResolveOptions {
    /// Path of the cache file for `exe_sha256`, when a runtime dir is configured.
    #[must_use]
    pub fn cache_path(&self, exe_sha256: &str) -> Option<PathBuf> {
        self.runtime_dir
            .as_ref()
            .map(|dir| dir.join("addrlib").join(format!("{exe_sha256}.json")))
    }

    /// Path of the sibling verified-agreement snapshot for `exe_sha256`
    /// (`addrlib/<sha256>.verified.json`), when a runtime dir is configured.
    #[must_use]
    pub fn verified_cache_path(&self, exe_sha256: &str) -> Option<PathBuf> {
        self.runtime_dir.as_ref().map(|dir| {
            dir.join("addrlib")
                .join(format!("{exe_sha256}.verified.json"))
        })
    }
}

/// Scans one anchor of `table` by name. See [`scan_anchor`].
pub fn scan_id(
    image: &PeImage<'_>,
    table: &AnchorTable,
    id: &str,
) -> Result<Resolved, ResolveFailure> {
    match table.anchors.get(id) {
        Some(anchor) => scan_anchor(image, anchor),
        None => Err(ResolveFailure {
            attempts: vec![format!("anchor '{id}' is not defined in the table")],
        }),
    }
}

/// Missing, ambiguous and out-of-kind signatures allow fallback. All unique,
/// kind-valid results must agree on the final RVA or field offset.
pub fn scan_anchor(image: &PeImage<'_>, anchor: &Anchor) -> Result<Resolved, ResolveFailure> {
    scan_or_verify(image, anchor, None)
}

pub(crate) fn verify_anchor_prologue(
    image: &PeImage<'_>,
    anchor: &Anchor,
    rva: Rva,
) -> Result<(), String> {
    let Some(prologue) = &anchor.prologue else {
        return Ok(());
    };
    validate_prologue(prologue, anchor.kind)?;
    matches_bytes_at(image, rva, prologue)
}

fn snapshot_bytes_hex(image: &PeImage<'_>, kind: TargetKind, rva: Rva) -> Option<String> {
    if kind == TargetKind::FieldOffset {
        return None;
    }
    let section = image.section_for(u64::from(rva.0))?;
    let sec_bytes = image.section_bytes(section)?;
    let rel = (rva.0 - section.virtual_address) as usize;
    let avail = sec_bytes.get(rel..)?;
    let take = avail.len().min(BYTE_CHECK_LEN);
    if take == 0 {
        return None;
    }
    let mut hex = String::with_capacity(take * 2);
    for &b in &avail[..take] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || (hex.len() & 1) != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    for i in (0..raw.len()).step_by(2) {
        let s = std::str::from_utf8(&raw[i..i + 2]).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

enum ByteCheckOutcome {
    Matched,
    MissingSnapshot,
    Changed(String),
}

fn verify_byte_check(
    image: &PeImage<'_>,
    kind: TargetKind,
    rva: Rva,
    expected_hex: Option<&String>,
) -> ByteCheckOutcome {
    if kind == TargetKind::FieldOffset {
        return ByteCheckOutcome::Matched;
    }
    let Some(hex) = expected_hex else {
        return ByteCheckOutcome::MissingSnapshot;
    };
    let Some(expected) = decode_hex_bytes(hex) else {
        return ByteCheckOutcome::MissingSnapshot;
    };
    match image.read(rva, expected.len()) {
        Some(actual) if actual == expected.as_slice() => ByteCheckOutcome::Matched,
        Some(_) => ByteCheckOutcome::Changed(format!(
            "verified bytes changed at {rva} since full agreement check"
        )),
        None => ByteCheckOutcome::Changed(format!(
            "cannot read {} verified bytes at {rva}",
            expected.len()
        )),
    }
}

fn evaluate_anchor_from_sig_results(
    image: &PeImage<'_>,
    anchor: &Anchor,
    stored: Option<Resolved>,
    sig_results: &[Result<Rva, SigError>],
) -> Result<Resolved, ResolveFailure> {
    let mut attempts = Vec::new();
    let mut first = None;
    for (idx, (sig, res)) in anchor.signatures.iter().zip(sig_results).enumerate() {
        match res {
            Ok(rva) => match anchor.kind.check(image, *rva) {
                Ok(()) => {
                    let (signature, target) = *first.get_or_insert((idx, *rva));
                    if *rva != target {
                        return Err(ResolveFailure {
                            attempts: vec![format!(
                                "signatures disagree: #{signature} resolved to {target}, #{idx} to {rva}"
                            )],
                        });
                    }
                }
                Err(why) => attempts.push(format!("signature #{idx} ({}): {why}", sig.describe())),
            },
            Err(
                err @ (SigError::NotFound { .. }
                | SigError::Ambiguous { .. }
                | SigError::OutOfBounds { .. }),
            ) => {
                attempts.push(format!("signature #{idx}: {err}"));
            }
        }
    }
    if let Some(found) = stored {
        if let Some((signature, target)) = first {
            if found.rva != target {
                return Err(ResolveFailure {
                    attempts: vec![format!(
                        "{:?} offset {} disagrees with signature #{signature} at {target}",
                        found.source, found.rva
                    )],
                });
            }
        } else if found.source == ResolvedSource::Cache {
            return Err(ResolveFailure { attempts });
        }
        // An exact-build table may provide offsets even when no locator survives.
        verify_anchor_prologue(image, anchor, found.rva).map_err(|why| ResolveFailure {
            attempts: vec![why],
        })?;
        return Ok(found);
    }
    let found = first
        .map(|(signature, rva)| Resolved {
            rva,
            source: ResolvedSource::Scan { signature },
        })
        .ok_or(ResolveFailure { attempts })?;
    verify_anchor_prologue(image, anchor, found.rva).map_err(|why| ResolveFailure {
        attempts: vec![why],
    })?;
    Ok(found)
}

fn scan_or_verify(
    image: &PeImage<'_>,
    anchor: &Anchor,
    stored: Option<Resolved>,
) -> Result<Resolved, ResolveFailure> {
    // A single locator cannot contradict a second one. Keep the exact-build
    // fast path for these anchors.
    if let Some(found) = stored.filter(|_| anchor.signatures.len() <= 1) {
        verify_anchor_prologue(image, anchor, found.rva).map_err(|why| ResolveFailure {
            attempts: vec![why],
        })?;
        return Ok(found);
    }
    let sig_results: Vec<Result<Rva, SigError>> =
        anchor.signatures.iter().map(|s| s.resolve(image)).collect();
    evaluate_anchor_from_sig_results(image, anchor, stored, &sig_results)
}

fn read_cache(path: &Path, exe_sha256: &str, fingerprint: &str) -> Option<CacheFile> {
    let text = std::fs::read_to_string(path).ok()?;
    let cache: CacheFile = serde_json::from_str(&text).ok()?;
    (cache.format == CACHE_FORMAT
        && cache.exe_sha256 == exe_sha256
        && cache.table_fingerprint == fingerprint)
        .then_some(cache)
}

fn write_cache(path: &Path, cache: &CacheFile) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(cache)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn read_verified_cache(
    path: &Path,
    exe_sha256: &str,
    fingerprint: &str,
) -> Option<VerifiedCacheFile> {
    let text = std::fs::read_to_string(path).ok()?;
    let cache: VerifiedCacheFile = serde_json::from_str(&text).ok()?;
    (cache.format == VERIFIED_CACHE_FORMAT
        && cache.exe_sha256 == exe_sha256
        && cache.table_fingerprint == fingerprint)
        .then_some(cache)
}

fn write_verified_cache(path: &Path, cache: &VerifiedCacheFile) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(cache)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Resolves every anchor in `table` for the running build.
///
/// `exe_sha256` must be the lowercase hex SHA-256 of the game EXE (see
/// `sledgehammer-rt`'s build identity). This function never hashes the EXE itself.
///
/// Prefer a bounds-checked table offset, then the local cache, then a fresh scan.
/// For anchors with multiple signatures, verify agreement even on a table or
/// cache hit. A cached hit must still have at least one successful signature.
/// A cache write failure is not fatal; the scan result is still returned.
pub fn resolve(
    table: &AnchorTable,
    exe_sha256: &str,
    image: &PeImage<'_>,
    options: &ResolveOptions,
) -> Resolution {
    resolve_with_policy(
        table,
        exe_sha256,
        image,
        options,
        None,
        ResolvePolicy::Standard,
    )
}

/// Review decisions for one build and anchor table revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionHolds {
    /// Lowercase SHA-256 of the reviewed executable.
    pub exe_sha256: String,
    /// Anchor definitions covered by the review, from [`AnchorTable::fingerprint`].
    pub table_fingerprint: String,
    /// Revision of the reviewed table.
    pub table_revision: u32,
    /// Anchor names awaiting review.
    pub ids: BTreeSet<String>,
}

/// Resolves unheld anchors as in [`resolve`], reporting held IDs as failures.
/// A scope mismatch fails every anchor. A pass with active holds leaves the
/// ordinary scan cache read-only so review decisions cannot outlive their scope.
pub fn resolve_with_holds(
    table: &AnchorTable,
    exe_sha256: &str,
    image: &PeImage<'_>,
    options: &ResolveOptions,
    holds: &ResolutionHolds,
) -> Resolution {
    resolve_with_policy(
        table,
        exe_sha256,
        image,
        options,
        Some(holds),
        ResolvePolicy::Standard,
    )
}

/// Resolves every anchor in `table` under the given [`ResolvePolicy`] and optional review holds.
pub fn resolve_with_policy(
    table: &AnchorTable,
    exe_sha256: &str,
    image: &PeImage<'_>,
    options: &ResolveOptions,
    holds: Option<&ResolutionHolds>,
    policy: ResolvePolicy,
) -> Resolution {
    resolve_with_stats(table, exe_sha256, image, options, holds, policy, 0).0
}

/// Resolves every anchor in `table` under `policy`, capping batched image sweeps at
/// `max_threads` (`0` = automatic up to 4 threads), and returns both the [`Resolution`]
/// and [`ResolveStats`].
pub fn resolve_with_stats(
    table: &AnchorTable,
    exe_sha256: &str,
    image: &PeImage<'_>,
    options: &ResolveOptions,
    holds: Option<&ResolutionHolds>,
    policy: ResolvePolicy,
    max_threads: usize,
) -> (Resolution, ResolveStats) {
    let exe_sha256 = exe_sha256.to_ascii_lowercase();
    let build = table.builds.get(&exe_sha256);
    let mut resolution = Resolution {
        exe_sha256: exe_sha256.clone(),
        known_build: build.is_some(),
        table_version: table.revision,
        resolved: BTreeMap::new(),
        failed: BTreeMap::new(),
    };
    let mut stats = ResolveStats::default();

    let fingerprint = table.fingerprint();
    if let Some(review) = holds {
        let mismatch = !is_valid_sha256(&exe_sha256)
            || review.exe_sha256 != exe_sha256
            || review.table_fingerprint != fingerprint
            || review.table_revision != table.revision;
        for id in table.anchors.keys() {
            if mismatch || review.ids.contains(id) {
                let reason = if mismatch {
                    "blocked: review scope mismatch"
                } else {
                    "blocked: pending review"
                };
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![reason.to_owned()],
                    },
                );
            }
        }
        if resolution.failed.len() == table.anchors.len() {
            return (resolution, stats);
        }
    }

    if policy == ResolvePolicy::StrictKnownBuild && build.is_none() {
        for id in table.anchors.keys() {
            if !resolution.failed.contains_key(id) {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![
                            "unknown build: scanning disabled by strict_known_build policy"
                                .to_owned(),
                        ],
                    },
                );
            }
        }
        return (resolution, stats);
    }

    // Known builds in Standard/VerifiedOnce modes also use the cache for anchors whose stored
    // offset is missing or stale. Policies that forbid `.text` sweeps on known builds never read
    // or write the scan cache when scanning is disabled.
    let no_scan_fallback = policy == ResolvePolicy::StrictKnownBuild
        || (policy == ResolvePolicy::KnownBuildPrologueOnly && build.is_some());
    let cache_path = if !no_scan_fallback && is_valid_sha256(&exe_sha256) {
        options.cache_path(&exe_sha256)
    } else {
        None
    };
    let verified_path = if policy == ResolvePolicy::VerifiedOnce && is_valid_sha256(&exe_sha256) {
        options.verified_cache_path(&exe_sha256)
    } else {
        None
    };
    let cache = match (&cache_path, options.ignore_cache) {
        (Some(path), false) => read_cache(path, &exe_sha256, &fingerprint),
        _ => None,
    };
    let verified_cache = match (&verified_path, options.ignore_cache) {
        (Some(path), false) => read_verified_cache(path, &exe_sha256, &fingerprint),
        _ => None,
    };

    struct PendingAnchor<'a> {
        id: &'a str,
        anchor: &'a Anchor,
        stored: Option<Resolved>,
        stale: Option<String>,
        sig_start: usize,
        sig_len: usize,
    }

    let mut pending: Vec<PendingAnchor<'_>> = Vec::new();
    let mut batched_sigs: Vec<&Signature> = Vec::new();
    let mut scanned_any = false;
    let mut need_write_verified_cache = false;

    for (id, anchor) in &table.anchors {
        if holds.is_some() && resolution.failed.contains_key(id) {
            continue;
        }
        if build.is_some_and(|b| b.held.contains(id)) {
            resolution.failed.insert(
                id.clone(),
                ResolveFailure {
                    attempts: vec![
                        "held on this build: independent roads disagreed on patch day".to_owned(),
                    ],
                },
            );
            continue;
        }

        // VerifiedOnce fast path: once agreement was verified for this (EXE, table_fingerprint),
        // repeat launches check kind, prologue, and snapshotted bytes in O(1) with zero sweeps.
        if let Some(vc) = verified_cache.as_ref() {
            if let Some(rva) = build.and_then(|b| b.offsets.get(id)) {
                if let Some(reason) = vc.failed.get(id) {
                    resolution.failed.insert(
                        id.clone(),
                        ResolveFailure {
                            attempts: vec![format!("cached failure: {reason}")],
                        },
                    );
                    continue;
                }
                if vc.offsets.get(id) == Some(rva) {
                    match anchor.kind.check(image, *rva) {
                        Ok(()) => {
                            if let Err(why) = verify_anchor_prologue(image, anchor, *rva) {
                                resolution.failed.insert(
                                    id.clone(),
                                    ResolveFailure {
                                        attempts: vec![format!("stored offset rejected: {why}")],
                                    },
                                );
                                continue;
                            }
                            match verify_byte_check(
                                image,
                                anchor.kind,
                                *rva,
                                vc.byte_checks.get(id),
                            ) {
                                ByteCheckOutcome::Matched => {
                                    resolution.resolved.insert(
                                        id.clone(),
                                        Resolved {
                                            rva: *rva,
                                            source: ResolvedSource::Table,
                                        },
                                    );
                                    continue;
                                }
                                ByteCheckOutcome::Changed(why) => {
                                    resolution.failed.insert(
                                        id.clone(),
                                        ResolveFailure {
                                            attempts: vec![why],
                                        },
                                    );
                                    continue;
                                }
                                ByteCheckOutcome::MissingSnapshot => {
                                    // Snapshot missing (e.g. hand-edited cache): fall through to
                                    // full verification.
                                }
                            }
                        }
                        Err(why) => {
                            resolution.failed.insert(
                                id.clone(),
                                ResolveFailure {
                                    attempts: vec![format!("stored offset rejected: {why}")],
                                },
                            );
                            continue;
                        }
                    }
                }
            } else if let Some(rva) = vc.offsets.get(id) {
                if anchor.kind.check(image, *rva).is_ok()
                    && verify_anchor_prologue(image, anchor, *rva).is_ok()
                {
                    match verify_byte_check(image, anchor.kind, *rva, vc.byte_checks.get(id)) {
                        ByteCheckOutcome::Matched => {
                            resolution.resolved.insert(
                                id.clone(),
                                Resolved {
                                    rva: *rva,
                                    source: ResolvedSource::Cache,
                                },
                            );
                            continue;
                        }
                        ByteCheckOutcome::Changed(why) => {
                            resolution.failed.insert(
                                id.clone(),
                                ResolveFailure {
                                    attempts: vec![why],
                                },
                            );
                            continue;
                        }
                        ByteCheckOutcome::MissingSnapshot => {}
                    }
                }
            } else if let Some(reason) = vc.failed.get(id) {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![format!("cached failure: {reason}")],
                    },
                );
                continue;
            }
        }

        let mut stale = None;
        let mut stored = None;

        if let Some(rva) = build.and_then(|b| b.offsets.get(id)) {
            match anchor.kind.check(image, *rva) {
                Ok(()) => {
                    if let Err(why) = verify_anchor_prologue(image, anchor, *rva) {
                        resolution.failed.insert(
                            id.clone(),
                            ResolveFailure {
                                attempts: vec![format!("stored offset rejected: {why}")],
                            },
                        );
                        continue;
                    }
                    stored = Some(Resolved {
                        rva: *rva,
                        source: ResolvedSource::Table,
                    });
                }
                Err(why) => stale = Some(format!("stored offset rejected: {why}")),
            }
        }

        if let Some(found) = stored.filter(|_| {
            matches!(
                policy,
                ResolvePolicy::KnownBuildPrologueOnly | ResolvePolicy::StrictKnownBuild
            )
        }) {
            resolution.resolved.insert(id.clone(), found);
            continue;
        }

        if no_scan_fallback {
            let mut attempts = Vec::new();
            if let Some(why) = stale {
                attempts.push(why);
            } else {
                attempts.push("missing stored offset".to_owned());
            }
            let policy_name = match policy {
                ResolvePolicy::StrictKnownBuild => "strict_known_build",
                ResolvePolicy::KnownBuildPrologueOnly => "known_build_prologue_only",
                ResolvePolicy::Standard | ResolvePolicy::VerifiedOnce => unreachable!(),
            };
            attempts.push(format!("scanning disabled by {policy_name} policy"));
            resolution
                .failed
                .insert(id.clone(), ResolveFailure { attempts });
            continue;
        }

        if let Some(cache) = cache.as_ref().filter(|_| stored.is_none()) {
            if let Some(rva) = cache.offsets.get(id) {
                if anchor.kind.check(image, *rva).is_ok()
                    && verify_anchor_prologue(image, anchor, *rva).is_ok()
                {
                    stored = Some(Resolved {
                        rva: *rva,
                        source: ResolvedSource::Cache,
                    });
                }
            } else if let Some(reason) = cache.failed.get(id) {
                resolution.failed.insert(
                    id.clone(),
                    ResolveFailure {
                        attempts: vec![format!("cached failure: {reason}")],
                    },
                );
                continue;
            }
        }

        if policy == ResolvePolicy::VerifiedOnce {
            need_write_verified_cache = true;
        }

        // Single-signature fast path: a single locator cannot contradict a second one.
        if let Some(found) = stored.filter(|_| anchor.signatures.len() <= 1) {
            match verify_anchor_prologue(image, anchor, found.rva) {
                Ok(()) => {
                    resolution.resolved.insert(id.clone(), found);
                }
                Err(why) => {
                    let mut failure = ResolveFailure {
                        attempts: vec![why],
                    };
                    if let Some(stale_why) = stale {
                        failure.attempts.insert(0, stale_why);
                    }
                    resolution.failed.insert(id.clone(), failure);
                }
            }
            continue;
        }

        scanned_any |= stored.is_none();
        let sig_start = batched_sigs.len();
        for sig in &anchor.signatures {
            batched_sigs.push(sig);
        }
        pending.push(PendingAnchor {
            id: id.as_str(),
            anchor,
            stored,
            stale,
            sig_start,
            sig_len: anchor.signatures.len(),
        });
    }

    if !pending.is_empty() {
        let (all_sig_results, batch_stats) =
            resolve_signatures_batched(image, &batched_sigs, max_threads);
        stats.full_code_passes = batch_stats.full_code_passes;
        stats.full_data_passes = batch_stats.full_data_passes;
        stats.patterns_scanned = batch_stats.patterns_scanned;
        stats.strings_scanned = batch_stats.strings_scanned;

        for item in pending {
            let slice = &all_sig_results[item.sig_start..item.sig_start + item.sig_len];
            match evaluate_anchor_from_sig_results(image, item.anchor, item.stored, slice) {
                Ok(found) => {
                    resolution.resolved.insert(item.id.to_owned(), found);
                }
                Err(mut failure) => {
                    if let Some(why) = item.stale {
                        failure.attempts.insert(0, why);
                    }
                    resolution.failed.insert(item.id.to_owned(), failure);
                }
            }
        }
    }

    for resolved in resolution.resolved.values() {
        match resolved.source {
            ResolvedSource::Table => stats.table_hits += 1,
            ResolvedSource::Cache => stats.cache_hits += 1,
            ResolvedSource::Scan { .. } => stats.scanned += 1,
        }
    }

    if holds.is_some_and(|review| !review.ids.is_empty()) {
        return (resolution, stats);
    }

    if let (Some(path), true) = (cache_path, scanned_any) {
        let cache = CacheFile {
            format: CACHE_FORMAT,
            exe_sha256: exe_sha256.clone(),
            table_fingerprint: fingerprint.clone(),
            offsets: resolution
                .resolved
                .iter()
                .map(|(id, r)| (id.clone(), r.rva))
                .collect(),
            failed: resolution
                .failed
                .iter()
                .map(|(id, f)| (id.clone(), f.summary()))
                .collect(),
        };
        // Best effort: a read-only game folder must not break resolution.
        let _ = write_cache(&path, &cache);
    }

    if let (Some(vpath), true) = (verified_path, need_write_verified_cache) {
        let byte_checks = resolution
            .resolved
            .iter()
            .filter_map(|(id, r)| {
                let kind = table.anchors.get(id)?.kind;
                snapshot_bytes_hex(image, kind, r.rva).map(|hex| (id.clone(), hex))
            })
            .collect();
        let vcache = VerifiedCacheFile {
            format: VERIFIED_CACHE_FORMAT,
            exe_sha256,
            table_fingerprint: fingerprint,
            offsets: resolution
                .resolved
                .iter()
                .map(|(id, r)| (id.clone(), r.rva))
                .collect(),
            failed: resolution
                .failed
                .iter()
                .map(|(id, f)| (id.clone(), f.summary()))
                .collect(),
            byte_checks,
        };
        let _ = write_verified_cache(&vpath, &vcache);
    }

    (resolution, stats)
}

/// Returns the subset of `ids` (anchor names) that did not resolve, keeping order and dropping
/// duplicates.
#[must_use]
pub fn missing_ids<'a>(resolution: &Resolution, ids: &'a [String]) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    ids.iter()
        .map(String::as_str)
        .filter(|id| !resolution.resolved.contains_key(*id) && seen.insert(*id))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{sample_game, sample_table_json};
    use crate::BuildEntry;

    const ID: &str = "player.apply_damage";

    fn review(table: &AnchorTable) -> ResolutionHolds {
        ResolutionHolds {
            exe_sha256: "a".repeat(64),
            table_fingerprint: table.fingerprint(),
            table_revision: table.revision,
            ids: BTreeSet::from([ID.to_owned()]),
        }
    }

    #[test]
    fn hold_precedes_scan_cache_and_stored_offset() {
        let bytes = sample_game(0, false, false).builder.build_file();
        let image = PeImage::from_file_bytes(&bytes).unwrap();
        let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
        let holds = review(&table);
        let sha = &holds.exe_sha256;
        let dir = tempfile::tempdir().unwrap();
        let options = ResolveOptions {
            runtime_dir: Some(dir.path().to_owned()),
            ignore_cache: false,
        };
        let path = options.cache_path(sha).unwrap();
        let check = |table: &AnchorTable| {
            let result = resolve_with_holds(table, sha, &image, &options, &holds);
            assert_eq!(result.rva(ID), None);
            assert_eq!(result.failed[ID].summary(), "blocked: pending review");
            assert_eq!(result.resolved.len(), table.anchors.len() - 1);
        };
        check(&table);
        assert!(!path.exists());
        let baseline = resolve(&table, sha, &image, &options);
        let mut cache = read_cache(&path, sha, &holds.table_fingerprint).unwrap();
        cache.offsets.retain(|id, _| id == ID);
        for success in [true, false] {
            if !success {
                cache.offsets.clear();
                cache.failed.insert(ID.to_owned(), "old failure".into());
            }
            write_cache(&path, &cache).unwrap();
            check(&table);
            assert_eq!(
                read_cache(&path, sha, &holds.table_fingerprint).as_ref(),
                Some(&cache)
            );
            let ordinary = resolve(&table, sha, &image, &options);
            if success {
                assert_eq!(ordinary.resolved[ID].source, ResolvedSource::Cache);
            } else {
                assert_eq!(ordinary.failed[ID].summary(), "cached failure: old failure");
            }
        }
        let mut build = BuildEntry::default();
        build
            .offsets
            .insert(ID.to_owned(), baseline.resolved[ID].rva);
        table.builds.insert(sha.clone(), build);
        check(&table);
        assert_eq!(
            resolve(&table, sha, &image, &options).resolved[ID].source,
            ResolvedSource::Table
        );
    }

    #[test]
    fn mismatched_review_blocks_every_anchor_even_with_empty_hold_list() {
        let bytes = sample_game(0, false, false).builder.build_file();
        let image = PeImage::from_file_bytes(&bytes).unwrap();
        let table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
        let mut holds = review(&table);
        holds.ids.clear();
        let options = ResolveOptions::default();
        let run = |scope: &ResolutionHolds| {
            resolve_with_holds(&table, &holds.exe_sha256, &image, &options, scope)
        };
        assert_eq!(
            run(&holds),
            resolve(&table, &holds.exe_sha256, &image, &options)
        );
        for scope in [
            ResolutionHolds {
                exe_sha256: "b".repeat(64),
                ..holds.clone()
            },
            ResolutionHolds {
                table_fingerprint: String::new(),
                ..holds.clone()
            },
            ResolutionHolds {
                table_revision: holds.table_revision + 1,
                ..holds.clone()
            },
        ] {
            let result = run(&scope);
            assert!(result.resolved.is_empty());
            assert_eq!(result.failed.len(), table.anchors.len());
            assert_eq!(
                result.failed[ID].summary(),
                "blocked: review scope mismatch"
            );
        }
    }
}
