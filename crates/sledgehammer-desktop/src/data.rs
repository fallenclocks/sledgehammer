//! Read-only operations. A response belongs to one project revision and request.
use serde_json::Value;
use sledgehammer_discover::{
    activity::Scope,
    evidence,
    explorer::investigation,
    inventory,
    naming::file_sha256,
    project::{Ledger, Project, Status},
    struct_diff,
};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

mod grid;
pub(crate) use grid::function_location;
pub use investigation::{QueueFilter, QueueSort};

pub const LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Overview,
    Evidence,
    Search,
    Investigate,
    Compare,
    Jobs,
    Package,
    Doctor,
    Check,
    Behavior,
    Assistant,
    Autopilot,
}

impl View {
    pub const ALL: [(Self, &'static str); 12] = [
        (Self::Overview, "Overview"),
        (Self::Evidence, "Evidence"),
        (Self::Search, "Name search"),
        (Self::Investigate, "Investigations"),
        (Self::Compare, "Build comparison"),
        (Self::Jobs, "Saved jobs"),
        (Self::Package, "Compatibility"),
        (Self::Doctor, "Framework diagnostics"),
        (Self::Check, "Framework check"),
        (Self::Behavior, "Patch evidence"),
        (Self::Assistant, "Assistant setup"),
        (Self::Autopilot, "Autopilot"),
    ];
    pub fn prompt(self) -> Option<&'static str> {
        match self {
            Self::Package => Some("Address package folder"),
            Self::Doctor => Some("Framework diagnostics JSON file"),
            Self::Check => Some("Game executable or folder"),
            Self::Behavior => Some("Behavior review queue JSON file"),
            Self::Assistant => Some("Client"),
            Self::Search => Some("Name or alias"),
            Self::Evidence => Some("Exact evidence key"),
            Self::Compare => Some("Baseline project folder"),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EvidenceMode {
    #[default]
    Key,
    Function,
    Browse,
}

#[derive(Clone, Debug, Default)]
pub struct GridRow {
    pub cells: Vec<String>,
    pub key: Option<String>,
    pub facts: Vec<(String, String)>,
}

#[derive(Clone, Debug)]
pub struct Request {
    pub queue_filter: QueueFilter,
    pub queue_sort: QueueSort,
    pub limit: usize,
    pub filter: String,
    pub contains: bool,
    pub evidence_mode: EvidenceMode,
    pub version: Option<String>,
    pub check_guard: Option<Box<CheckGuard>>,
    pub root: PathBuf,
    pub revision: Option<String>,
    pub view: View,
    pub input: String,
    pub options: crate::imports::Options,
    pub offset: usize,
    pub cursor: Option<String>,
    pub baseline_revision: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckGuard {
    profile: crate::profiles::Profile,
    digest: String,
}

impl CheckGuard {
    pub fn capture(s: &Snapshot) -> Option<Box<Self>> {
        let ResultReport::Current { digest, .. } = &s.report else {
            return None;
        };
        Some(Box::new(Self {
            profile: s.profile.clone()?,
            digest: digest.clone(),
        }))
    }
}

impl Request {
    pub fn custom_queue(&self) -> bool {
        self.queue_filter != QueueFilter::All || self.queue_sort != QueueSort::Recommended
    }
    pub fn open(root: PathBuf) -> Self {
        Self {
            root,
            queue_filter: QueueFilter::All,
            queue_sort: QueueSort::Recommended,
            limit: LIMIT,
            filter: String::new(),
            contains: false,
            evidence_mode: EvidenceMode::default(),
            version: None,
            check_guard: None,
            revision: None,
            view: View::Overview,
            input: String::new(),
            options: Default::default(),
            offset: 0,
            cursor: None,
            baseline_revision: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Overview {
    pub sessions: usize,
    pub locations: usize,
    pub has_profile: bool,
    pub functions: usize,
    pub scoped: bool,
    pub classes: usize,
    pub registries: usize,
    pub api_anchors: usize,
    pub api_by_category: std::collections::BTreeMap<String, usize>,
    pub reflection_clusters: usize,
    pub reflection_fields: usize,
    pub middleware_hidden: usize,
    pub unanchored_hidden: usize,
    pub anchored_leads: usize,
    pub low_disk_coverage: bool,
    pub disk_coverage_notice: Option<String>,
    pub hybrid_harvest: bool,
    pub hybrid_harvest_taken: Option<String>,
    pub live_registry_entries: usize,
    pub hazard_warnings: Vec<String>,
}

impl Overview {
    fn from_manifest(root: &Path, p: &Project, m: &Value) -> Self {
        let run = &m["offline_run"];
        let count = |v: &Value| {
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or_default()
        };
        let mut out = Self {
            sessions: count(&m["import"]["sessions"]["verified"]),
            locations: m["investigation"]["rvas"].as_array().map_or(0, Vec::len),
            has_profile: ["engine_pack", "directions"].iter().all(|key| {
                run["inputs_sha256"][key]
                    .as_str()
                    .is_some_and(sledgehammer_scan::is_valid_sha256)
            }),
            functions: count(&m["run"]["index"]["functions"]),
            scoped: run["policy"]["exe_only"] == true,
            classes: count(&m["run"]["index"]["classes"]),
            registries: count(&m["run"]["index"]["registrations"]),
            low_disk_coverage: m["disk_coverage"]["low_disk_coverage"] == true,
            disk_coverage_notice: m["disk_coverage"]["notice"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(clipped),
            hybrid_harvest: m["hybrid_harvest"]["enabled"] == true,
            hybrid_harvest_taken: m["hybrid_harvest"]["taken"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(clipped),
            live_registry_entries: count(&m["live_artifacts"]["counts"]["registry_entries"]),
            hazard_warnings: m["hazard_warnings"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .take(8)
                        .map(clipped)
                        .collect()
                })
                .unwrap_or_default(),
            ..Default::default()
        };
        // Read optional snapshot sidecars read-only (best-effort; older snapshots simply leave zeros).
        if let Ok(Some(snap)) =
            sledgehammer_discover::explorer::anchor_queue::active_snapshot(root, p)
        {
            if let Ok(Some(bytes)) = snap.read_sidecar(root, "api-anchors.json") {
                if let Ok(report) = serde_json::from_slice::<
                    sledgehammer_discover::api_anchors::ApiAnchorReport,
                >(&bytes)
                {
                    out.api_anchors = report.counts.anchored_functions;
                    for (cat, n) in report.counts.by_category {
                        out.api_by_category.insert(cat.as_str().to_owned(), n);
                    }
                }
            }
            if let Ok(Some(bytes)) = snap.read_sidecar(root, "reflection-scan.json") {
                if let Ok(refl) = serde_json::from_slice::<
                    sledgehammer_discover::reflection_scan::ReflectionScanReport,
                >(&bytes)
                {
                    out.reflection_clusters = refl.clusters.len();
                    out.reflection_fields = refl.counts.total_fields;
                }
            }
            if let Ok(Some(bytes)) = snap.read_sidecar(root, "anchor-queue.json") {
                if let Ok(q) = serde_json::from_slice::<
                    sledgehammer_discover::explorer::anchor_queue::AnchorQueueReport,
                >(&bytes)
                {
                    out.anchored_leads = q.counts.anchored_candidates;
                    out.middleware_hidden = q.counts.hidden_middleware;
                    out.unanchored_hidden = q.counts.hidden_unanchored;
                }
            }
        }
        out
    }
}

#[derive(Debug, Default)]
pub struct Snapshot {
    /// Display-only IDs from the validated report. Tool availability uses profile matching.
    pub recorded_framework: Option<(String, String)>,
    pub profile: Option<crate::profiles::Profile>,
    pub suggested_exe: Option<PathBuf>,
    pub exe_locator: Option<PathBuf>,
    pub activity: Option<Scope>,
    pub overview: Overview,
    pub goals: Option<sledgehammer_discover::goals::GoalCatalog>,
    /// Why an existing `goals.json` could not be read. `None` when it is simply absent.
    pub goals_problem: Option<String>,
    pub exe: String,
    pub build: String,
    pub revision: String,
    pub sources: usize,
    pub indexed: usize,
    pub missing: usize,
    pub observations: bool,
    pub report: ResultReport,
    pub page: Results,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub enum ResultReport {
    #[default]
    Missing,
    Invalid(String),
    Current {
        digest: String,
        mode: String,
        partial: bool,
        warning: String,
        records: u64,
        comparison: Option<String>,
        offline_run: Option<String>,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Results {
    pub grid: Vec<GridRow>,
    pub summary: Vec<(String, String)>,
    pub outcome: Option<String>,
    pub evidence_status: Option<evidence::Status>,
    pub version: Option<String>,
    pub headline: String,
    pub note: String,
    pub rows: Vec<(String, String)>,
    pub total: usize,
    pub next: Option<String>,
    pub baseline_revision: Option<String>,
}

pub(crate) fn read(root: &Path, file: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    inventory::open_file(root, file)
        .map_err(|e| e.to_string())?
        .take(cap + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > cap {
        return Err("Report exceeds the reader limit".into());
    }
    Ok(bytes)
}

pub(crate) fn manifest(
    root: &Path,
    p: &Project,
) -> Result<Option<(String, Value, String)>, String> {
    read_manifest(root, p, false)
}

/// Only writer preflight may use an older publication to check the original binding.
/// Cancellation can leave the disk index ahead of the last published report.
pub(crate) fn resume_manifest(root: &Path, p: &Project) -> Result<Option<Value>, String> {
    Ok(read_manifest(root, p, true)?.map(|(_, m, _)| m))
}

fn read_manifest(
    root: &Path,
    p: &Project,
    resume: bool,
) -> Result<Option<(String, Value, String)>, String> {
    let entry = Path::new("report.html");
    match inventory::open_file(root, entry) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(_) => {}
    }
    let bytes = read(root, entry, 1 << 20)?;
    let (name, digest) = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.trim_end().lines().next_back())
        .and_then(|s| s.strip_prefix("<!-- sledgehammer-report "))
        .and_then(|s| s.strip_suffix(" -->"))
        .and_then(|s| s.split_once(' '))
        .filter(|(n, _)| {
            n.starts_with("snapshot-")
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
        .ok_or("Missing or malformed report marker")?;
    let manifest = read(
        root,
        &Path::new("reports").join(name).join("manifest.json"),
        64 << 20,
    )?;
    if file_sha256(&manifest) != digest {
        return Err("Report manifest digest mismatch".into());
    }
    let m: Value = serde_json::from_slice(&manifest).map_err(|e| e.to_string())?;
    if m["schema"] != "sledgehammer.explorer/1" {
        return Err("Unsupported report schema".into());
    }
    if m["build"] != p.main_sha256 || (!resume && m["revision"] != p.revision) {
        return Err("Stale report · build or revision changed".into());
    }
    if resume && (m["revision"] != p.revision || m.get("offline_run").is_some()) {
        let run = &m["offline_run"];
        if !m["revision"]
            .as_str()
            .is_some_and(sledgehammer_scan::is_valid_sha256)
            || run["schema"] != "sledgehammer.offline-run/1"
            || run["build"] != p.main_sha256
            || run["revision"] != m["revision"]
            || run["stages"]["index"] != true
            || run["stages"]["publish"] != true
            || !run["inputs_sha256"].as_object().is_some_and(|pins| {
                pins.values().all(|digest| {
                    digest
                        .as_str()
                        .is_some_and(sledgehammer_scan::is_valid_sha256)
                })
            })
        {
            return Err("Stale or unsupported saved run".into());
        }
    }
    if bytes != read(root, entry, 1 << 20)? {
        return Err("Report changed while reading".into());
    }
    Ok(Some((digest.into(), m, file_sha256(&bytes))))
}
struct Publication {
    report: ResultReport,
    overview: Overview,
    activity: Option<Scope>,
    binding: Option<crate::imports::checker::Binding>,
}

fn report(root: &Path, p: &Project) -> Result<Publication, String> {
    let Some((digest, m, entry)) = manifest(root, p)? else {
        return Ok(Publication {
            report: ResultReport::Missing,
            overview: Overview::default(),
            activity: Scope::new(root, &p.main_sha256, &p.revision, None),
            binding: None,
        });
    };
    let held_out = &m["investigation"]["comparison"];
    let comparison = if held_out.is_null() {
        None
    } else {
        if held_out["exe_sha256"] != p.main_sha256 || held_out["schema"] != 1 {
            return Err("Held-out comparison does not match this build".into());
        }
        Some(format!("Held-out comparison   ·   {}\n{}\nAssociation only. No role or native call is approved.",
            clipped(held_out["verdict"].as_str().unwrap_or("Unknown")),
            detail(&serde_json::json!({"candidate":held_out["test"]["candidate"],"rival":held_out["test"]["rival"],"trials":held_out["test"]["trials"],"reasons":held_out["reasons"]}))))
    };
    let run = &m["offline_run"];
    let offline_run = if run.is_null() {
        None
    } else if run["schema"] != "sledgehammer.offline-run/1"
        || run["build"] != p.main_sha256
        || run["revision"] != p.revision
    {
        return Err("Stale or unsupported saved run".into());
    } else {
        let stages = run["stages"]
            .as_object()
            .ok_or("Missing stage list")?
            .iter()
            .filter(|(_, v)| v.as_bool() == Some(true))
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "Requested stages   {}\n{}",
            clipped(&stages),
            detail(
                &serde_json::json!({"inputs_sha256":run["inputs_sha256"],"baseline_build":run["baseline_build"],"import_sha256":run["import_sha256"],"evidence_sha256":run["evidence_sha256"],"derived_trace_sha256":run["derived_trace_sha256"]})
            )
        ))
    };
    Ok(Publication {
        report: ResultReport::Current {
            offline_run,
            comparison,
            digest,
            mode: clipped(m["mode"].as_str().unwrap_or("Unknown mode")),
            partial: m["run"]["partial"].as_bool().unwrap_or(true),
            warning: clipped(m["warning"].as_str().unwrap_or_default()),
            records: m["total"].as_u64().ok_or("Missing report count")?,
        },
        overview: Overview::from_manifest(root, p, &m),
        activity: Scope::new(root, &p.main_sha256, &p.revision, Some(&entry)),
        binding: crate::imports::checker::Binding::read(run)?,
    })
}

pub(crate) fn clipped(s: &str) -> String {
    let mut text: String = s.chars().take(2048).collect();
    if text.len() < s.len() {
        text.push_str(" … [shortened]");
    }
    text
}

fn detail(value: &Value) -> String {
    clipped(&serde_json::to_string_pretty(value).unwrap_or_default())
}

pub(crate) fn paged(
    total: usize,
    at: usize,
    rows: impl Iterator<Item = (String, String)>,
) -> Results {
    Results {
        total,
        rows: rows.skip(at).take(LIMIT).collect(),
        next: (at.saturating_add(LIMIT) < total).then(String::new),
        ..Default::default()
    }
}

fn check_revision(p: &Project, expected: Option<&str>) -> Result<(), String> {
    if expected.is_some_and(|r| r != p.revision) {
        Err("Project revision changed. Reload the project before continuing.".into())
    } else {
        Ok(())
    }
}

pub fn investigation_cursor(snapshot: &Snapshot, page: usize) -> Result<Option<String>, String> {
    investigation_cursor_for(snapshot, page, LIMIT)
}

pub fn investigation_cursor_for(
    snapshot: &Snapshot,
    page: usize,
    limit: usize,
) -> Result<Option<String>, String> {
    if !matches!(limit, 8 | 12 | 16) {
        return Err("Choose 8, 12 or 16 rows per page.".into());
    }
    let ResultReport::Current { digest, .. } = &snapshot.report else {
        return Err("Reload a current report before choosing a page.".into());
    };
    let start = page
        .checked_sub(1)
        .and_then(|n| n.checked_mul(limit))
        .filter(|&n| n < snapshot.overview.locations)
        .ok_or("Page outside the investigation queue.")?;
    Ok((start != 0).then(|| format!("{digest}:{start}")))
}

fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn investigation_row(v: &Value) -> (String, String) {
    let id = v["id"].as_str().unwrap_or("Location");
    let short = id.split_once('+').map_or(id, |(_, rva)| rva);
    let count = |key: &str, unit: &str| match v["sampling"][key].as_u64() {
        Some(1) => format!("1 {unit}"),
        Some(n) => format!("{n} {unit}s"),
        None => format!("unknown {unit}s"),
    };
    let typed = match v["typed_total"].as_u64() {
        Some(0) => "No typed observations".into(),
        Some(1) => "1 typed observation".into(),
        Some(n) => format!("{n} typed observations"),
        None => "Typed evidence unknown".into(),
    };
    let comparison = v["comparison"]
        .as_str()
        .map(|label| format!("   ·   {}", clipped(label)))
        .unwrap_or_default();
    let leaf = count("leaf_hits", "leaf hit");
    let stack = count("stack_hits", "stack hit");
    let sessions = count("sampled_sessions", "sampled session");
    let next = clipped(v["next_check"].as_str().unwrap_or_default());
    (
        format!(
            "{}   ·   {leaf}   ·   {stack}   ·   {sessions}\n{typed}{comparison}   ·   {next}",
            clipped(short)
        ),
        detail(v),
    )
}

pub(crate) fn assistant_scope(scope: Option<&Scope>) -> Result<&Scope, String> {
    scope.filter(|s| s.is_current()).ok_or_else(|| {
        "The project or report changed or is unavailable. Reload before using the assistant.".into()
    })
}

pub fn load(q: &Request) -> Result<Snapshot, String> {
    load_cached(q, &mut None)
}

// One immutable, bounded result per reader. A new Compare action clears the
// baseline revision, even when the user selects the same two folders again.
pub enum Comparison {
    Builds(Box<Builds>),
    Search(grid::Names),
    Queue(investigation::QueueIndex),
}

pub struct Builds {
    root: PathBuf,
    baseline: PathBuf,
    revision: String,
    prior: String,
    report: struct_diff::StructDiffReport,
}

pub fn load_cached(q: &Request, cache: &mut Option<Comparison>) -> Result<Snapshot, String> {
    load_cancellable(q, cache, &|| false)
}

pub fn load_cancellable(
    q: &Request,
    cache: &mut Option<Comparison>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Snapshot, String> {
    if cancelled() {
        return Err("Cancelled".into());
    }
    if !matches!(q.limit, 8 | 12 | 16) {
        return Err("Choose 8, 12 or 16 rows per page.".into());
    }
    let reuse = match (cache.as_ref(), q.view) {
        (Some(Comparison::Search(_)), View::Search) => true,
        (Some(Comparison::Queue(_)), View::Investigate) => q.revision.is_some(),
        (Some(Comparison::Builds(_)), View::Compare) => q.baseline_revision.is_some(),
        _ => false,
    };
    if !reuse {
        *cache = None;
    }

    let p = Project::open(&q.root)?;
    check_revision(&p, q.revision.as_deref())?;
    let publication = report(&q.root, &p).unwrap_or_else(|e| Publication {
        report: ResultReport::Invalid(e),
        overview: Overview::default(),
        activity: None,
        binding: None,
    });
    let main_source = p
        .sources
        .iter()
        .find(|s| s.kind == inventory::Kind::Exe && s.sha256.as_ref() == Some(&p.main_sha256));
    let exe_locator = main_source.and_then(|s| {
        let candidate = PathBuf::from(&s.locator);
        (candidate.is_absolute() && candidate.is_file()).then_some(candidate)
    });
    let (goals, goals_problem) = match sledgehammer_discover::goals::load_from_project(&q.root) {
        Ok(Some(mut catalog)) => {
            catalog.reconcile_project(&p.main_sha256, Some(&p.revision));
            (Some(catalog), None)
        }
        Ok(None) => (None, None),
        Err(e) => (None, Some(e)),
    };
    let mut result = Snapshot {
        activity: publication.activity,
        overview: publication.overview,
        exe_locator,
        goals,
        goals_problem,
        exe: main_source
            .map(|s| {
                s.locator
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            })
            .unwrap_or_default(),
        build: p.main_sha256.clone(),
        revision: p.revision.clone(),
        sources: p.sources.len(),
        indexed: p
            .sources
            .iter()
            .filter(|s| s.status == Status::Indexed)
            .count(),
        missing: p
            .sources
            .iter()
            .filter(|s| matches!(s.status, Status::Skipped | Status::Failed))
            .count(),
        observations: p.has_observations(),
        report: publication.report,
        ..Default::default()
    };
    if let Some(binding) = publication.binding {
        if let crate::imports::checker::Binding::Guided(id) = &binding {
            result.recorded_framework = Some((id.framework_id.clone(), id.profile_id.clone()));
        }
        if crate::imports::checker::indexed(&p, &result.exe) {
            result.profile = binding.matching(crate::profiles::catalog(), &result.exe);
            result.suggested_exe = result
                .profile
                .as_ref()
                .and_then(|profile| profile.suggested_exe());
        }
    }
    let input = q.input.trim();
    let browse = (q.view == View::Search && q.contains)
        || (q.view == View::Evidence && q.evidence_mode == EvidenceMode::Browse);
    if q.view.prompt().is_some() && input.is_empty() && !browse {
        return Err("Enter a value to continue.".into());
    }
    let mut page = match q.view {
        View::Check => {
            if q.check_guard.is_some() && q.check_guard != CheckGuard::capture(&result) {
                return Err(
                    "The displayed profile or report changed. Reload the project before checking."
                        .into(),
                );
            }
            let page = crate::imports::checker::check(q, &p, &result)?;
            if report(&q.root, &p)
                .ok()
                .map(|publication| publication.report)
                .as_ref()
                != Some(&result.report)
            {
                return Err("Report changed during the check. Reload the project.".into());
            }
            page
        }
        View::Package | View::Doctor | View::Behavior | View::Assistant => {
            crate::imports::load(q, &p, result.activity.as_ref())?
        }
        // The Autopilot view reads its own files; its page is never shown.
        View::Overview | View::Autopilot => grid::overview(q, &p),
        View::Jobs => grid::jobs(q)?,
        View::Search => grid::search(q, &p, cache)?,
        View::Evidence => grid::evidence_page(q, &p)?,
        View::Investigate => {
            let key = match input {
                "" => None,
                location if location.starts_with("0x") => {
                    Some(format!("{}+{location}", p.main_sha256))
                }
                id => Some(id.to_owned()),
            };
            let custom = key.is_none() && q.custom_queue();
            let packet = if custom {
                if q.cursor.is_some() {
                    return Err("Choose a page for this queue.".into());
                }
                let Comparison::Queue(index) =
                    cache.get_or_insert_with(|| Comparison::Queue(Default::default()))
                else {
                    return Err("Unexpected queue cache".into());
                };
                investigation::queue(
                    &q.root,
                    index,
                    q.queue_filter,
                    q.queue_sort,
                    q.offset,
                    q.limit,
                    cancelled,
                )
            } else {
                investigation::query(&q.root, key.as_deref(), q.cursor.as_deref(), q.limit)
            };
            let v=packet.map_err(|e|match e.as_str(){
                    "run with --recordings first"=>"No recordings imported. Choose Advanced inputs > Recordings folder, then run the project again.".to_owned(),
                    "stale or missing investigation. Refresh with --recordings"=>"Stale or missing investigation. Refresh recordings using Advanced inputs > Recordings folder.".to_owned(),
                    _=>e,
                })?;
            check_revision(&p, v["revision"].as_str())?;
            let version =
                custom.then(|| v["report_sha256"].as_str().unwrap_or_default().to_owned());
            if custom && q.version.is_some() && q.version != version {
                return Err("Report changed. Reload the investigation queue.".into());
            }
            if report(&q.root, &p)?.report != result.report {
                return Err("Report changed during investigation. Reload the project.".into());
            }
            Results {
                version,
                note: v["scope"].as_str().unwrap_or_default().into(),
                headline: if key.is_some() {
                    format!(
                        "Investigation at {}",
                        clipped(input.rsplit('+').next().unwrap_or(input))
                    )
                } else {
                    String::new()
                },
                total: if key.is_some() {
                    1
                } else {
                    v["total"].as_u64().unwrap_or_default() as usize
                },
                next: v["next"].as_str().map(str::to_owned),
                grid: v["items"]
                    .as_array()
                    .ok_or("Missing investigation items")?
                    .iter()
                    .map(|item| grid::investigation(item, key.is_some()))
                    .collect(),
                rows: v["items"]
                    .as_array()
                    .ok_or("Missing investigation items")?
                    .iter()
                    .map(investigation_row)
                    .collect(),
                ..Default::default()
            }
        }
        View::Compare => {
            let base = Path::new(input);
            let prior = Project::open(base).map_err(|e| format!("Baseline {e}"))?;
            check_revision(&prior, q.baseline_revision.as_deref())?;
            if cache.is_none() {
                let a = struct_diff::load_project_snapshot(base)?;
                let b = struct_diff::load_project_snapshot(&q.root)?;
                if a.build != prior.main_sha256 || b.build != p.main_sha256 {
                    return Err("Build changed during comparison".into());
                }
                let diff = struct_diff::diff_builds(
                    &a.as_inputs(None, None, None),
                    &b.as_inputs(None, None, None),
                    &struct_diff::DiffOptions {
                        max_functions: 5000,
                        max_fields: 5000,
                        ..Default::default()
                    },
                )?;
                *cache = Some(Comparison::Builds(Box::new(Builds {
                    root: q.root.clone(),
                    baseline: base.to_owned(),
                    revision: p.revision.clone(),
                    prior: prior.revision.clone(),
                    report: diff,
                })));
            }
            let Some(Comparison::Builds(saved)) = cache.as_ref() else {
                return Err("Missing comparison".into());
            };
            if saved.root != q.root
                || saved.baseline != base
                || saved.revision != p.revision
                || saved.prior != prior.revision
            {
                return Err("Comparison inputs changed. Compare again.".into());
            }
            let diff = &saved.report;
            check_revision(&Project::open(base)?, Some(&prior.revision))?;
            let mut page = grid::comparison(q, diff);
            page.headline = format!(
                "{} matched   ·   {} ambiguous   ·   {} unavailable   ·   {} shifted fields",
                diff.counts.matched_functions,
                diff.counts.ambiguous_functions,
                diff.counts.unavailable_functions,
                diff.counts.shifted_fields
            );
            page.note = format!(
                "{} to {}\nStatic comparison only. Prior approvals do not carry forward. {}",
                diff.baseline_build,
                diff.current_build,
                if diff.truncated {
                    "Results truncated."
                } else {
                    ""
                }
            );
            page.baseline_revision = Some(prior.revision);
            page
        }
    };
    if page.headline.is_empty() {
        let (one, many) = match q.view {
            View::Overview => ("source file", "source files"),
            View::Search => ("match", "matches"),
            View::Jobs => ("checkpoint", "checkpoints"),
            _ => ("location", "locations"),
        };
        page.headline = counted(page.total, one, many);
    }
    result.page = page;
    check_revision(&Project::open(&q.root)?, Some(&p.revision))?;
    if q.view == View::Assistant {
        assistant_scope(result.activity.as_ref())?;
    }
    Ok(result)
}
