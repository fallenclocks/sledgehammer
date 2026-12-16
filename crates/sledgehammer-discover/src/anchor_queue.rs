//! Anchor-outward candidate queue (`sledgehammer.anchor-queue/1`) and honest disk
//! coverage assessment.
//!
//! Instead of dumping tens of thousands of unlabeled `Unnamed` RVAs or linked open-source
//! middleware (`library::*`) into default queues, this module surfaces only functions
//! anchored by concrete structural or live signals (API boundaries, initializers/registries,
//! reflection clusters, sole-owner string + global writers, RTTI vtables, pack recipes, or
//! live watchpoints). When no qualifying lead exists, it returns an honest empty list with
//! clear next-step guidance rather than padding with random unknowns.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::{PeImage, Rva};

use crate::api_anchors::ApiAnchorReport;
use crate::engine_pack::apply::PackRun;
use crate::engine_pack::recipe::Cell;
use crate::live_registry::{LiveRegistriesReport, ValueKind};
use crate::module_index::{ModuleIndex, Origin};
use crate::naming::{file_sha256, is_placeholder_name};
use crate::project::{self, Project, Status};
use crate::recordings::{Import, LiveArtifactPayload};
use crate::reflection_scan::ReflectionScanReport;
use crate::watch_observation::WatchpointObservationBatch;

/// Expected schema identifier for `library-matches.json` sidecar files.
const LIBRARY_MATCHES_SCHEMA: &str = "sledgehammer.library-matches/1";

/// Schema identifier for serialized [`AnchorQueueReport`] documents.
pub const ANCHOR_QUEUE_SCHEMA: &str = "sledgehammer.anchor-queue/1";

/// Default maximum items emitted into one [`AnchorQueueReport`].
pub const DEFAULT_MAX_QUEUE_ITEMS: usize = 512;

/// Minimum executable section bytes before [`assess_disk_coverage`] can flag low disk coverage.
const MIN_LOW_COVERAGE_CODE_BYTES: u64 = 256 * 1024;

/// Threshold above which a 1 MiB+ code section with fewer than 1 function per 64 KiB
/// (i.e., < 16 functions per MiB) is flagged as low disk coverage.
const LOW_COVERAGE_BYTES_PER_FN: u64 = 65_536;

/// Factual notice emitted when disk decode finds unusually low valid-code coverage.
pub const LOW_DISK_COVERAGE_NOTICE: &str = "Very little readable code was decoded from disk; this game may unpack code in memory—run an in-memory harvest to inspect the loaded image.";

/// Honest assessment of how much readable code was decoded from the on-disk executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskCoverage {
    /// Total executable bytes present across code sections on disk.
    pub code_bytes: u64,
    /// Distinct candidate function starts decoded from disk.
    pub decoded_functions: usize,
    /// Candidate functions backed by a valid `.pdata` unwind record.
    pub unwind_functions: usize,
    /// `true` when executable sections on disk yielded unusually few decoded functions.
    pub low_disk_coverage: bool,
    /// Plain-English explanation when [`Self::low_disk_coverage`] is `true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
}

impl DiskCoverage {
    /// Pure numeric + boolean counts for shareable `counts.json` (no text/paths).
    #[must_use]
    pub fn counts_json(&self) -> Value {
        json!({
            "code_bytes": self.code_bytes,
            "decoded_functions": self.decoded_functions,
            "unwind_functions": self.unwind_functions,
            "low_disk_coverage": self.low_disk_coverage,
        })
    }
}

/// Evaluates whether on-disk decoding recovered an expected amount of readable code.
///
/// Never claims DRM or encryption is proven: only flags unusually low decoded function
/// density relative to executable section size so the user knows an in-memory harvest
/// may be needed.
#[must_use]
pub fn assess_disk_coverage(image: &PeImage<'_>, index: &ModuleIndex) -> DiskCoverage {
    let code_bytes: u64 = image
        .code_sections()
        .map(|(sec, bytes)| u64::try_from(bytes.len()).unwrap_or(u64::from(sec.raw_size)))
        .sum();
    let decoded_functions = index.functions.len();
    let unwind_functions = index
        .functions
        .values()
        .filter(|f| f.origins.contains(&Origin::Unwind))
        .count();

    let low_disk_coverage = code_bytes >= MIN_LOW_COVERAGE_CODE_BYTES
        && (decoded_functions < 16
            || (code_bytes >= 1024 * 1024
                && u64::try_from(decoded_functions)
                    .unwrap_or(u64::MAX)
                    .saturating_mul(LOW_COVERAGE_BYTES_PER_FN)
                    < code_bytes));

    DiskCoverage {
        code_bytes,
        decoded_functions,
        unwind_functions,
        low_disk_coverage,
        notice: low_disk_coverage.then(|| LOW_DISK_COVERAGE_NOTICE.to_owned()),
    }
}

/// Concrete structural or live signal anchoring a function in the default queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorSignal {
    /// Confirmed in a live hardware watchpoint observation.
    Watchpoint,
    /// Identified by a live `loaded_image` engine-pack walk.
    LivePack,
    /// Named by a live heap descriptor registry scan.
    LiveRegistry,
    /// Reached within 0..=4 caller hops of an imported OS/graphics boundary API.
    ApiBoundary,
    /// Named by a disk engine-pack recipe.
    EnginePack,
    /// Recipient of repeated static/initializer registration calls.
    Registrar,
    /// Target named or hashed in a static/initializer registry.
    RegistryTarget,
    /// Call-site registrar for a statically detected reflection cluster (`unverified`).
    ReflectionCluster,
    /// Sole owner of a referenced string that also writes a global variable.
    StringGlobalWrite,
    /// Target in a primary or secondary RTTI vtable.
    VtableMethod,
    /// Open-source middleware matched by library subtraction (hidden by default).
    Middleware,
    /// Unanchored `Unnamed` function (hidden by default).
    Unanchored,
}

/// Filtering knobs for [`build_anchor_queue`] and [`query`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorQueueOptions {
    /// Include `library::*` middleware functions matched via library subtraction (default `false`).
    pub include_middleware: bool,
    /// Include unanchored `Unnamed` RVAs (default `false`).
    pub include_unanchored: bool,
    /// Maximum items emitted into [`AnchorQueueReport::items`].
    pub max_items: usize,
}

impl Default for AnchorQueueOptions {
    fn default() -> Self {
        Self {
            include_middleware: false,
            include_unanchored: false,
            max_items: DEFAULT_MAX_QUEUE_ITEMS,
        }
    }
}

/// One ranked entry in the anchor-outward candidate queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorQueueItem {
    /// Primary function start RVA.
    pub rva: Rva,
    /// Best available label (or `"Unnamed"` when unanchored/unnamed).
    pub label: String,
    /// Deterministic signal tags supporting this function.
    pub signals: Vec<AnchorSignal>,
    /// Priority tier (lower is stronger signal).
    pub priority: u8,
    /// `true` if tagged as linked open-source middleware (`ArchiveMatched`).
    pub middleware: bool,
    /// `true` if backed by at least one qualifying anchor signal.
    pub anchored: bool,
    /// Plain-English summary of why this location was surfaced.
    pub summary: String,
}

/// Shareable numeric-only totals for [`AnchorQueueReport`] (zero strings or RVAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorQueueCounts {
    /// Total functions indexed in the main module.
    pub total_functions: usize,
    /// Functions carrying at least one qualifying non-middleware anchor signal.
    pub anchored_candidates: usize,
    /// Items retained in [`AnchorQueueReport::items`] after filters and `max_items`.
    pub emitted: usize,
    /// Middleware functions excluded because `include_middleware` is `false`.
    pub hidden_middleware: usize,
    /// Unanchored `Unnamed` functions excluded because `include_unanchored` is `false`.
    pub hidden_unanchored: usize,
    /// Retained items counted per primary [`AnchorSignal`].
    pub by_signal: BTreeMap<AnchorSignal, usize>,
    /// Retained `api_boundary` items counted per fixed API category (`render`, `input`, etc.).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub by_api_category: BTreeMap<String, usize>,
}

/// Anchor-outward queue report (`sledgehammer.anchor-queue/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorQueueReport {
    /// Always [`ANCHOR_QUEUE_SCHEMA`].
    pub schema: String,
    /// Lowercase SHA-256 of the main executable.
    pub build: String,
    /// Whether `library::*` middleware functions were included.
    pub include_middleware: bool,
    /// Whether unanchored `Unnamed` functions were included.
    pub include_unanchored: bool,
    /// Safe shareable aggregate counts.
    pub counts: AnchorQueueCounts,
    /// Actionable next-step guidance when [`Self::items`] is empty (or low coverage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
    /// Ranked candidate items.
    pub items: Vec<AnchorQueueItem>,
}

#[derive(Deserialize)]
struct LibraryMatchEntryView {
    game_rva: u32,
    name: String,
}

#[derive(Deserialize)]
struct LibraryMatchReportView {
    names: Vec<LibraryMatchEntryView>,
}

#[derive(Deserialize)]
struct LibrarySubtractionView {
    schema: String,
    reports: Vec<LibraryMatchReportView>,
}

/// Parses a `library-matches.json` (`sledgehammer.library-matches/1`) sidecar into
/// unambiguous `game_rva -> library::name` labels, withholding RVAs claimed by conflicting names.
///
/// # Errors
/// Returns an error when the JSON is malformed or does not carry the expected schema identifier.
pub fn parse_library_labels(bytes: &[u8]) -> Result<BTreeMap<u32, String>, String> {
    let parsed: LibrarySubtractionView =
        serde_json::from_slice(bytes).map_err(|e| format!("library-matches: {e}"))?;
    if parsed.schema != LIBRARY_MATCHES_SCHEMA {
        return Err(format!(
            "unsupported library-matches schema '{}', expected '{LIBRARY_MATCHES_SCHEMA}'",
            parsed.schema
        ));
    }
    let mut by_rva: BTreeMap<u32, Option<String>> = BTreeMap::new();
    for report in parsed.reports {
        for hit in report.names {
            by_rva
                .entry(hit.game_rva)
                .and_modify(|slot| {
                    if slot.as_deref() != Some(hit.name.as_str()) {
                        *slot = None;
                    }
                })
                .or_insert(Some(hit.name));
        }
    }
    Ok(by_rva
        .into_iter()
        .filter_map(|(rva, label)| label.map(|l| (rva, l)))
        .collect())
}

/// Inputs gathered from static and optional live sources for building an anchor queue.
#[doc(hidden)]
pub struct AnchorQueueInputs<'a> {
    /// Indexed main module snapshot.
    pub index: &'a ModuleIndex,
    /// Import API boundary anchor hits.
    pub api_anchors: &'a ApiAnchorReport,
    /// Optional reflection scan report.
    pub reflection: Option<&'a ReflectionScanReport>,
    /// Optional disk engine-pack run report.
    pub disk_pack: Option<&'a PackRun>,
    /// Live engine-pack run reports.
    pub live_pack_runs: &'a [&'a PackRun],
    /// Live descriptor registry reports.
    pub live_registries: &'a [&'a LiveRegistriesReport],
    /// Watchpoint observation batches.
    pub watchpoints: &'a [&'a WatchpointObservationBatch],
    /// Unambiguous middleware `library::name` labels by RVA.
    pub library_labels: &'a BTreeMap<u32, String>,
    /// Optional honest disk-coverage assessment.
    pub disk_coverage: Option<&'a DiskCoverage>,
}

/// Collects live pack runs, live registries, and watchpoints from an [`Import`].
#[doc(hidden)]
pub fn collect_live_slices(
    import: Option<&Import>,
) -> (
    Vec<&PackRun>,
    Vec<&LiveRegistriesReport>,
    Vec<&WatchpointObservationBatch>,
) {
    let mut packs = Vec::new();
    let mut regs = Vec::new();
    let mut watches = Vec::new();
    if let Some(found) = import {
        for payload in &found.artifact_data {
            match payload {
                LiveArtifactPayload::PackRuns(runs) => packs.extend(runs.iter()),
                LiveArtifactPayload::LiveRegistries(r) => regs.push(r.as_ref()),
                LiveArtifactPayload::Watchpoints(w) => watches.push(w.as_ref()),
                LiveArtifactPayload::AddressDb(_)
                | LiveArtifactPayload::MemoryDbReport(_)
                | LiveArtifactPayload::Structure(_) => {}
            }
        }
    }
    (packs, regs, watches)
}

/// Builds the deterministic anchor-outward queue and returns both the report and the set
/// of anchored (non-middleware) RVAs so function rows share the exact same classification.
#[doc(hidden)]
pub fn build_anchor_queue(
    inputs: &AnchorQueueInputs<'_>,
    options: &AnchorQueueOptions,
) -> (AnchorQueueReport, BTreeSet<u32>) {
    let index = inputs.index;
    let names_by_fn = index.names_by_function();

    // Index every signal source by RVA.
    let mut api_by_rva: BTreeMap<u32, (u8, String, String)> = BTreeMap::new();
    for hit in &inputs.api_anchors.anchors {
        let first_api = hit
            .apis
            .iter()
            .find(|a| {
                a.split_once('!').is_some_and(|(dll, sym)| {
                    crate::api_anchors::classify_import(dll, sym) == hit.category
                })
            })
            .or_else(|| hit.apis.first())
            .map_or("api", String::as_str);
        api_by_rva.insert(
            hit.rva.0,
            (
                hit.min_hops,
                hit.category.as_str().to_owned(),
                first_api.to_owned(),
            ),
        );
    }

    let mut reflection_by_rva: BTreeMap<u32, usize> = BTreeMap::new();
    if let Some(refl) = inputs.reflection {
        for cluster in &refl.clusters {
            if cluster.kind == "call_site" {
                *reflection_by_rva.entry(cluster.registrar_rva).or_default() +=
                    cluster.entries.len();
            }
        }
    }

    let collect_pack_rvas = |runs: &[&PackRun]| -> BTreeMap<u32, String> {
        let mut out = BTreeMap::new();
        for run in runs {
            for recipe in &run.recipes {
                if recipe.error.is_some() {
                    continue;
                }
                for row in &recipe.rows {
                    let row_label = row.iter().find_map(|c| match c {
                        Cell::Text(t) => Some(t.clone()),
                        _ => None,
                    });
                    for cell in row {
                        if let Cell::Rva(rva) = cell {
                            out.entry(*rva).or_insert_with(|| {
                                row_label.clone().unwrap_or_else(|| {
                                    format!("{} ({})", recipe.recipe, recipe.role)
                                })
                            });
                        }
                    }
                }
            }
        }
        out
    };

    let disk_pack_rvas = inputs
        .disk_pack
        .map(|p| collect_pack_rvas(&[p]))
        .unwrap_or_default();
    let live_pack_rvas = collect_pack_rvas(inputs.live_pack_runs);

    let mut live_reg_rvas: BTreeMap<u32, String> = BTreeMap::new();
    for reg in inputs.live_registries {
        for group in &reg.scan.groups {
            if group.value_kind != ValueKind::Function {
                continue;
            }
            for entry in &group.entries {
                if let Ok(rva) = u32::try_from(entry.value) {
                    live_reg_rvas
                        .entry(rva)
                        .or_insert_with(|| entry.name.clone());
                }
            }
        }
    }

    let mut watchpoint_rvas: BTreeMap<u32, (String, u32)> = BTreeMap::new();
    for batch in inputs.watchpoints {
        for obs in &batch.observations {
            watchpoint_rvas
                .entry(obs.fn_rva)
                .or_insert_with(|| (obs.id.clone(), obs.offset));
        }
    }

    // Single-owner strings + global writers.
    let writers: BTreeSet<u32> = index
        .harvest
        .graph
        .global_writes
        .iter()
        .map(|&(fn_rva, _)| fn_rva)
        .collect();
    let mut sole_string_owners: BTreeSet<u32> = BTreeSet::new();
    for s in &index.harvest.catalog.strings {
        let owners: BTreeSet<u32> = s
            .uses
            .iter()
            .filter_map(|u| u.function.map(|r| r.0))
            .collect();
        if owners.len() == 1 {
            if let Some(&only) = owners.iter().next() {
                sole_string_owners.insert(only);
            }
        }
    }

    let mut anchored_rvas = BTreeSet::new();
    let mut counts = AnchorQueueCounts {
        total_functions: index.functions.len(),
        ..AnchorQueueCounts::default()
    };

    // Include functions present in the disk index plus any watchpoint/live-pack/live-registry
    // functions that might not appear in a sparse disk index (keeping live evidence visible).
    let mut all_rvas: BTreeSet<u32> = index.functions.keys().map(|r| r.0).collect();
    all_rvas.extend(watchpoint_rvas.keys().copied());
    all_rvas.extend(live_pack_rvas.keys().copied());
    all_rvas.extend(live_reg_rvas.keys().copied());

    let mut candidates: Vec<Candidate> = Vec::new();

    for rva in all_rvas {
        let origins = index.functions.get(&Rva(rva)).map(|f| &f.origins);
        let lib_label = inputs.library_labels.get(&rva);
        let is_middleware = lib_label.is_some();

        let mut signals = Vec::new();
        let mut reasons = Vec::new();
        let mut best_priority = 99u8;
        let mut hop_tiebreak = 99u8;
        let api_hit = api_by_rva.get(&rva);

        // Order signals from strongest/rarest to broadest so `signals[0]` is always the
        // highest-leverage primary signal for this function.
        if let Some((id, offset)) = watchpoint_rvas.get(&rva) {
            signals.push(AnchorSignal::Watchpoint);
            reasons.push(format!("watchpoint hit ({id} +0x{offset:X})"));
            best_priority = 0;
        }
        if let Some(desc) = live_pack_rvas.get(&rva) {
            signals.push(AnchorSignal::LivePack);
            reasons.push(format!("live pack walk ({desc})"));
            best_priority = best_priority.min(1);
        }
        if let Some(name) = live_reg_rvas.get(&rva) {
            signals.push(AnchorSignal::LiveRegistry);
            reasons.push(format!("live descriptor registry ({name})"));
            best_priority = best_priority.min(1);
        }
        if let Some(desc) = disk_pack_rvas.get(&rva) {
            signals.push(AnchorSignal::EnginePack);
            reasons.push(format!("engine pack recipe ({desc})"));
            best_priority = best_priority.min(2);
        }
        if origins.is_some_and(|o| o.contains(&Origin::Registrar)) {
            signals.push(AnchorSignal::Registrar);
            reasons.push("static/initializer registrar".into());
            best_priority = best_priority.min(2);
        }
        if origins.is_some_and(|o| o.contains(&Origin::RegistryTarget)) {
            signals.push(AnchorSignal::RegistryTarget);
            reasons.push("named/hashed registry entry".into());
            best_priority = best_priority.min(2);
        }
        if let Some(&fields) = reflection_by_rva.get(&rva) {
            signals.push(AnchorSignal::ReflectionCluster);
            reasons.push(format!(
                "static reflection call_site registrar ({fields} fields, unverified)"
            ));
            best_priority = best_priority.min(3);
        }
        if let Some((hops, cat, api)) = api_hit.filter(|(hops, _, _)| *hops <= 1) {
            signals.push(AnchorSignal::ApiBoundary);
            reasons.push(format!("{cat} API boundary (hop {hops}: {api})"));
            best_priority = best_priority.min(4);
            hop_tiebreak = *hops;
        }
        if sole_string_owners.contains(&rva) && writers.contains(&rva) {
            signals.push(AnchorSignal::StringGlobalWrite);
            reasons.push("sole-owner string reference + global write".into());
            best_priority = best_priority.min(5);
        }
        if origins.is_some_and(|o| o.contains(&Origin::VtableSlot)) {
            signals.push(AnchorSignal::VtableMethod);
            reasons.push("RTTI vtable method".into());
            best_priority = best_priority.min(6);
        }
        if let Some((hops, cat, api)) = api_hit.filter(|(hops, _, _)| *hops > 1) {
            signals.push(AnchorSignal::ApiBoundary);
            reasons.push(format!("{cat} API boundary (hop {hops}: {api})"));
            best_priority = best_priority.min(7);
            hop_tiebreak = *hops;
        }

        let has_anchor = !signals.is_empty();
        if has_anchor && !is_middleware {
            anchored_rvas.insert(rva);
            counts.anchored_candidates += 1;
        }

        if is_middleware {
            if !options.include_middleware {
                counts.hidden_middleware += 1;
                continue;
            }
            signals.push(AnchorSignal::Middleware);
            if let Some(lib) = lib_label {
                reasons.push(format!("middleware ({lib}, archive_matched)"));
            }
            best_priority = best_priority.max(90);
        } else if !has_anchor {
            if !options.include_unanchored {
                counts.hidden_unanchored += 1;
                continue;
            }
            signals.push(AnchorSignal::Unanchored);
            reasons.push("unanchored function (explicitly included)".into());
            best_priority = 99;
        }

        let disk_label = names_by_fn
            .get(&Rva(rva))
            .and_then(|labels| {
                labels
                    .iter()
                    .copied()
                    .find(|s| !is_placeholder_name(s))
                    .or_else(|| labels.first().copied())
            })
            .map(str::to_owned);
        let label = disk_label
            .or_else(|| live_reg_rvas.get(&rva).cloned())
            .or_else(|| watchpoint_rvas.get(&rva).map(|(id, _)| id.clone()))
            .or_else(|| lib_label.cloned())
            .or_else(|| api_hit.map(|(hops, cat, api)| format!("{cat} (hop {hops}: {api})")))
            .unwrap_or_else(|| "Unnamed".to_owned());

        let primary = if is_middleware {
            AnchorSignal::Middleware
        } else {
            signals.first().copied().unwrap_or(AnchorSignal::Unanchored)
        };
        let api_category = (primary == AnchorSignal::ApiBoundary)
            .then(|| api_hit.map(|(_, cat, _)| cat.clone()))
            .flatten();
        let bucket = (primary, api_category.clone().unwrap_or_default());

        let summary = reasons.join("; ");
        candidates.push(Candidate {
            priority: best_priority,
            hop_tiebreak,
            rva,
            bucket,
            api_category,
            item: AnchorQueueItem {
                rva: Rva(rva),
                label,
                signals,
                priority: best_priority,
                middleware: is_middleware,
                anchored: has_anchor,
                summary,
            },
        });
    }

    let selected = select_balanced(candidates, options.max_items);

    let mut items = Vec::with_capacity(selected.len());
    for cand in selected {
        if let Some(&primary) = cand.item.signals.first() {
            let count_key = if cand.item.middleware {
                AnchorSignal::Middleware
            } else {
                primary
            };
            *counts.by_signal.entry(count_key).or_default() += 1;
        }
        if let Some(cat) = cand.api_category {
            *counts.by_api_category.entry(cat).or_default() += 1;
        }
        items.push(cand.item);
    }
    counts.emitted = items.len();

    let next_step = if items.is_empty() {
        if inputs
            .disk_coverage
            .is_some_and(|cov| cov.low_disk_coverage)
        {
            Some(
                "No anchor leads were found on disk and very little readable code was decoded. Run an in-memory harvest (scripts/live-session.ps1 with -RecordAddressDb) to inspect the loaded image."
                    .to_owned(),
            )
        } else {
            Some(
                "No qualifying static anchor leads were found on disk. Collect a live recording or watchpoint session, attach an engine pack, or opt into include_unanchored to inspect raw starts."
                    .to_owned(),
            )
        }
    } else if inputs
        .disk_coverage
        .is_some_and(|cov| cov.low_disk_coverage)
    {
        Some(LOW_DISK_COVERAGE_NOTICE.to_owned())
    } else {
        None
    };

    (
        AnchorQueueReport {
            schema: ANCHOR_QUEUE_SCHEMA.to_owned(),
            build: index.sha256.clone(),
            include_middleware: options.include_middleware,
            include_unanchored: options.include_unanchored,
            counts,
            next_step,
            items,
        },
        anchored_rvas,
    )
}

struct Candidate {
    priority: u8,
    hop_tiebreak: u8,
    rva: u32,
    bucket: (AnchorSignal, String),
    api_category: Option<String>,
    item: AnchorQueueItem,
}

/// Deterministically selects up to `max_items` candidates without letting any single
/// abundant signal family or API category crowd out rarer structural hubs.
fn select_balanced(mut candidates: Vec<Candidate>, max_items: usize) -> Vec<Candidate> {
    candidates.sort_by_key(|c| (c.priority, c.hop_tiebreak, c.rva));
    if candidates.len() <= max_items || max_items == 0 {
        candidates.truncate(max_items);
        return candidates;
    }

    let mut selected = Vec::with_capacity(max_items);
    let mut anchored_buckets: BTreeMap<(AnchorSignal, String), VecDeque<Candidate>> =
        BTreeMap::new();
    let mut opt_in_buckets: BTreeMap<(AnchorSignal, String), VecDeque<Candidate>> = BTreeMap::new();

    for cand in candidates {
        if cand.priority == 0 && selected.len() < max_items {
            selected.push(cand);
        } else if cand.priority < 90 {
            anchored_buckets
                .entry(cand.bucket.clone())
                .or_default()
                .push_back(cand);
        } else {
            opt_in_buckets
                .entry(cand.bucket.clone())
                .or_default()
                .push_back(cand);
        }
    }

    let drain_round_robin = |buckets: BTreeMap<(AnchorSignal, String), VecDeque<Candidate>>,
                             selected: &mut Vec<Candidate>| {
        let mut queues: Vec<((u8, AnchorSignal, String), VecDeque<Candidate>)> = buckets
            .into_iter()
            .filter_map(|(key, q)| {
                let min_pri = q.front()?.priority;
                Some(((min_pri, key.0, key.1), q))
            })
            .collect();
        queues.sort_by(|a, b| a.0.cmp(&b.0));

        while selected.len() < max_items {
            let mut progressed = false;
            for (_, q) in &mut queues {
                if selected.len() >= max_items {
                    break;
                }
                if let Some(cand) = q.pop_front() {
                    selected.push(cand);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    };

    drain_round_robin(anchored_buckets, &mut selected);
    if selected.len() < max_items {
        drain_round_robin(opt_in_buckets, &mut selected);
    }

    selected.sort_by_key(|c| (c.priority, c.hop_tiebreak, c.rva));
    selected
}

/// Verified active snapshot pointer for a published project: relative snapshot path
/// (`reports/snapshot-...`), SHA-256 of `report.html`, and parsed `manifest.json`.
#[derive(Debug, Clone)]
pub struct ActiveSnapshot {
    /// Snapshot directory relative to the project root (for example `reports/snapshot-abc`).
    pub relative_dir: std::path::PathBuf,
    /// Lowercase SHA-256 of `report.html`.
    pub entry_sha256: String,
    /// Verified `manifest.json` matching `project.main_sha256` and `project.revision`.
    pub manifest: Value,
}

impl ActiveSnapshot {
    /// Reads an optional sidecar JSON file from this verified snapshot (rejecting symlinks
    /// and files over 64 MiB).
    ///
    /// # Errors
    /// Returns an error for I/O errors other than `NotFound` or oversized/linked files.
    pub fn read_sidecar(
        &self,
        project_root: &Path,
        filename: &str,
    ) -> Result<Option<Vec<u8>>, String> {
        match project::read_private(project_root, &self.relative_dir.join(filename), 64 << 20) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("report: {e}")),
        }
    }
}

/// Resolves and verifies the active published snapshot pointer (`report.html` →
/// `reports/snapshot-*/manifest.json`) for `project`, returning `Ok(None)` if no
/// `report.html` exists yet.
///
/// # Errors
/// Rejects damaged, digest-mismatched, or stale reports.
pub fn active_snapshot(out: &Path, project: &Project) -> Result<Option<ActiveSnapshot>, String> {
    let absolute = out.canonicalize().map_err(|e| format!("report: {e}"))?;
    let entry = match project::read_private(&absolute, Path::new("report.html"), 1 << 20) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("report: {e}")),
    };
    let entry_sha256 = file_sha256(&entry);
    let (name, digest) = std::str::from_utf8(&entry)
        .map_err(|e| format!("report: {e}"))?
        .trim_end()
        .lines()
        .next_back()
        .and_then(|s| s.strip_prefix("<!-- sledgehammer-report "))
        .and_then(|s| s.strip_suffix(" -->"))
        .and_then(|s| s.split_once(' '))
        .filter(|(n, _)| {
            n.starts_with("snapshot-")
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        .ok_or("no active published snapshot found")?;

    let snap_rel = Path::new("reports").join(name);
    let manifest_bytes =
        project::read_private(&absolute, &snap_rel.join("manifest.json"), 64 << 20)
            .map_err(|e| format!("report: {e}"))?;
    if file_sha256(&manifest_bytes) != digest {
        return Err("report digest mismatch".into());
    }
    let manifest: Value =
        serde_json::from_slice(&manifest_bytes).map_err(|e| format!("report: {e}"))?;
    if manifest["schema"] != "sledgehammer.explorer/1"
        || manifest["build"] != project.main_sha256
        || manifest["revision"] != project.revision
    {
        return Err("stale report".into());
    }
    Ok(Some(ActiveSnapshot {
        relative_dir: snap_rel,
        entry_sha256,
        manifest,
    }))
}

/// Read-only query over a published project's active snapshot, supporting live toggling
/// of [`AnchorQueueOptions::include_middleware`] and [`AnchorQueueOptions::include_unanchored`]
/// without re-running offline analysis.
///
/// # Errors
/// Rejects missing, stale, damaged, or mismatched reports.
pub fn query(out: &Path, options: AnchorQueueOptions) -> Result<AnchorQueueReport, String> {
    let absolute = out.canonicalize().map_err(|e| format!("report: {e}"))?;
    let project = Project::open(&absolute)?;
    let snap = active_snapshot(&absolute, &project)?.ok_or("no active published snapshot found")?;
    let snap_rel = &snap.relative_dir;
    let manifest = &snap.manifest;

    let main_source = project
        .sources
        .iter()
        .find(|s| s.sha256.as_ref() == Some(&project.main_sha256) && s.status == Status::Indexed)
        .ok_or("main module index missing")?;
    let object = main_source
        .object
        .as_deref()
        .ok_or("main module object missing")?;
    let index = project::read_object(&absolute, &project.main_sha256, object)?;

    let load_opt = |file: &str| -> Result<Option<Vec<u8>>, String> {
        match project::read_private(&absolute, &snap_rel.join(file), 64 << 20) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("report: {e}")),
        }
    };

    let api_anchors: ApiAnchorReport = match load_opt("api-anchors.json")? {
        Some(bytes) => serde_json::from_slice(&bytes).map_err(|e| format!("report: {e}"))?,
        None => {
            let graph = index.harvest.call_graph();
            crate::api_anchors::build_api_anchors(
                &index.harvest.catalog,
                &graph,
                &crate::api_anchors::AnchorOptions::default(),
            )
        }
    };
    let reflection: Option<ReflectionScanReport> = load_opt("reflection-scan.json")?
        .map(|b| serde_json::from_slice(&b).map_err(|e| format!("report: {e}")))
        .transpose()?;
    let disk_pack: Option<PackRun> = load_opt("pack-run.json")?
        .map(|b| serde_json::from_slice(&b).map_err(|e| format!("report: {e}")))
        .transpose()?;
    let library_labels = load_opt("library-matches.json")?
        .map(|b| parse_library_labels(&b).map_err(|e| format!("report: {e}")))
        .transpose()?
        .unwrap_or_default();
    let live_packs: Vec<PackRun> = load_opt("live-pack-runs.json")?
        .map(|b| serde_json::from_slice(&b).map_err(|e| format!("report: {e}")))
        .transpose()?
        .unwrap_or_default();
    let live_regs: Vec<LiveRegistriesReport> = load_opt("live-registries.json")?
        .map(|b| serde_json::from_slice(&b).map_err(|e| format!("report: {e}")))
        .transpose()?
        .unwrap_or_default();
    let live_watches: Vec<WatchpointObservationBatch> = load_opt("live-watchpoints.json")?
        .map(|b| serde_json::from_slice(&b).map_err(|e| format!("report: {e}")))
        .transpose()?
        .unwrap_or_default();
    let disk_coverage: Option<DiskCoverage> = manifest
        .get("disk_coverage")
        .filter(|v| !v.is_null())
        .map(|v| serde_json::from_value(v.clone()).map_err(|e| format!("report: {e}")))
        .transpose()?;

    let live_pack_refs: Vec<&PackRun> = live_packs.iter().collect();
    let live_reg_refs: Vec<&LiveRegistriesReport> = live_regs.iter().collect();
    let live_watch_refs: Vec<&WatchpointObservationBatch> = live_watches.iter().collect();

    let (report, _) = build_anchor_queue(
        &AnchorQueueInputs {
            index: &index,
            api_anchors: &api_anchors,
            reflection: reflection.as_ref(),
            disk_pack: disk_pack.as_ref(),
            live_pack_runs: &live_pack_refs,
            live_registries: &live_reg_refs,
            watchpoints: &live_watch_refs,
            library_labels: &library_labels,
            disk_coverage: disk_coverage.as_ref(),
        },
        &options,
    );
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_candidate(
        rva: u32,
        priority: u8,
        hops: u8,
        signal: AnchorSignal,
        api_cat: Option<&str>,
    ) -> Candidate {
        let api_category = api_cat.map(str::to_owned);
        Candidate {
            priority,
            hop_tiebreak: hops,
            rva,
            bucket: (signal, api_category.clone().unwrap_or_default()),
            api_category,
            item: AnchorQueueItem {
                rva: Rva(rva),
                label: format!("fn_{rva:X}"),
                signals: vec![signal],
                priority,
                middleware: signal == AnchorSignal::Middleware,
                anchored: !matches!(signal, AnchorSignal::Middleware | AnchorSignal::Unanchored),
                summary: String::new(),
            },
        }
    }

    #[test]
    fn select_balanced_preserves_rare_hubs_and_api_categories_under_heavy_skew() {
        let mut cands = Vec::new();
        let mut rva = 0x1000u32;
        let mut next_rva = || {
            rva += 0x10;
            rva
        };

        // 3 watchpoints (priority 0)
        for _ in 0..3 {
            cands.push(fake_candidate(
                next_rva(),
                0,
                99,
                AnchorSignal::Watchpoint,
                None,
            ));
        }
        // 4 registrars (priority 2)
        for _ in 0..4 {
            cands.push(fake_candidate(
                next_rva(),
                2,
                99,
                AnchorSignal::Registrar,
                None,
            ));
        }
        // 5 reflection clusters (priority 3)
        for _ in 0..5 {
            cands.push(fake_candidate(
                next_rva(),
                3,
                99,
                AnchorSignal::ReflectionCluster,
                None,
            ));
        }
        // 4 render API boundaries (hop 0/1) vs 200 network API boundaries (hop 0..4)
        for i in 0..4 {
            cands.push(fake_candidate(
                next_rva(),
                4,
                i % 2,
                AnchorSignal::ApiBoundary,
                Some("render"),
            ));
        }
        for i in 0..200u32 {
            let hops = (i % 5) as u8;
            let pri = if hops <= 1 { 4 } else { 7 };
            cands.push(fake_candidate(
                next_rva(),
                pri,
                hops,
                AnchorSignal::ApiBoundary,
                Some("network"),
            ));
        }
        // 200 string+global writers (priority 5) and 20 RTTI vtable methods (priority 6)
        for _ in 0..200 {
            cands.push(fake_candidate(
                next_rva(),
                5,
                99,
                AnchorSignal::StringGlobalWrite,
                None,
            ));
        }
        for _ in 0..20 {
            cands.push(fake_candidate(
                next_rva(),
                6,
                99,
                AnchorSignal::VtableMethod,
                None,
            ));
        }
        // 50 explicitly included unanchored functions (priority 99) must not steal anchored slots
        for _ in 0..50 {
            cands.push(fake_candidate(
                next_rva(),
                99,
                99,
                AnchorSignal::Unanchored,
                None,
            ));
        }

        let selected = select_balanced(cands, 40);
        assert_eq!(selected.len(), 40);

        let count_sig = |sig: AnchorSignal| {
            selected
                .iter()
                .filter(|c| c.item.signals.first() == Some(&sig))
                .count()
        };
        let count_cat = |cat: &str| {
            selected
                .iter()
                .filter(|c| c.api_category.as_deref() == Some(cat))
                .count()
        };

        // Every rare hub and watchpoint survives 100%, with balanced slices of abundant families.
        assert_eq!(count_sig(AnchorSignal::Watchpoint), 3);
        assert_eq!(count_sig(AnchorSignal::Registrar), 4);
        assert_eq!(count_sig(AnchorSignal::ReflectionCluster), 5);
        assert_eq!(count_cat("render"), 4);
        assert!(count_cat("network") >= 6 && count_cat("network") <= 12);
        assert!(count_sig(AnchorSignal::StringGlobalWrite) >= 6);
        assert!(count_sig(AnchorSignal::VtableMethod) >= 6);
        assert_eq!(count_sig(AnchorSignal::Unanchored), 0);

        // Selected items remain sorted by (priority, hop_tiebreak, rva) with Watchpoints first.
        assert_eq!(selected[0].item.signals[0], AnchorSignal::Watchpoint);
        for pair in selected.windows(2) {
            assert!(
                (pair[0].priority, pair[0].hop_tiebreak, pair[0].rva)
                    <= (pair[1].priority, pair[1].hop_tiebreak, pair[1].rva)
            );
        }
    }
}
