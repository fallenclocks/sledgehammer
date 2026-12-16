//! Shared offline Goal-Driven discovery operations for both the `sledgehammer-discover goals`
//! CLI and `sledgehammer-mcp --goals-project`.
//!
//! Keeping all offline query, inspection, static `struct_slice`, candidate proposal,
//! verification, live-check planning, export preview, redaction, and agent-prompt rendering
//! in one module ensures zero-config CLI agents (Claude Code, Codex, Antigravity) and MCP
//! clients share identical behavior, privacy controls, and hard exclusions.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sledgehammer_scan::{sig::Signature, HookPreference, PeImage, Rva, TargetKind};

use crate::{
    api_anchors::{
        build_api_anchors, classify_import, AnchorOptions, ApiAnchorReport, ApiCategory,
    },
    catalog::EntryName,
    cfg,
    engine_pack::{
        apply::PackRun,
        identify::{identify, InstallFacts},
        recipe::Cell,
        Effect, Pack,
    },
    explorer::anchor_queue::{
        self, active_snapshot, AnchorQueueOptions, AnchorQueueReport, AnchorSignal,
    },
    flow::{self, Limits},
    goals::{
        open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance, Goal,
        GoalCandidate, GoalCatalog, GoalSource, GoalStatus, Playbook, GOALS_FILENAME,
    },
    library_match::LibrarySubtractionReport,
    live_registry::{LiveRegistriesReport, ValueKind},
    module_index::ModuleIndex,
    naming::{file_sha256, is_placeholder_name},
    project::Project,
    reflection_scan::ReflectionScanReport,
    structure_v2::StructureBatch,
    watch_observation::WatchpointObservationBatch,
};

/// Notice surfaced whenever local project names and referenced strings are enabled.
pub const LOCAL_CONTEXT_PRIVACY_NOTICE: &str = "Local dev context is ON: this server shares this project's RTTI class names, referenced strings, and registry names with your connected MCP client (which may transmit them to its cloud model provider). Start with --redact for counts and citations only. Raw EXE bytes, disassembly dumps, and benchmark answer keys are always excluded.";

/// Notice surfaced when `--redact` is active.
pub const REDACTED_PRIVACY_NOTICE: &str = "Redacted mode is ON (--redact): game strings, RTTI names, registry names, and field labels are masked; responses contain structural counts, RVAs, and citations only. Raw EXE bytes, disassembly dumps, and benchmark answer keys are always excluded.";

/// Configuration for opening a [`GoalWorkspace`].
#[derive(Debug, Clone)]
pub struct GoalWorkspaceConfig {
    /// Path to the private Sledgehammer project directory (from `sledgehammer-discover run`).
    pub project_dir: PathBuf,
    /// Optional path to the exact game executable matching the project's `main_sha256`.
    pub exe_path: Option<PathBuf>,
    /// When `true`, masks game strings, RTTI names, registry names, and field labels.
    pub redact: bool,
    /// Optional engine packs for hazard checks and live-check planning.
    pub packs: Vec<PathBuf>,
    /// Optional explicit title ID for engine-pack hazard matching.
    pub title: Option<String>,
    /// Optional game install directory for engine-pack recognition clues.
    pub install: Option<PathBuf>,
}

impl GoalWorkspaceConfig {
    /// Creates an offline workspace configuration for `project_dir`.
    #[must_use]
    pub fn offline(project_dir: PathBuf) -> Self {
        Self {
            project_dir,
            exe_path: None,
            redact: false,
            packs: Vec::new(),
            title: None,
            install: None,
        }
    }
}

/// Checks whether a user-supplied file path points to a benchmark answer key or oracle
/// that is hard-excluded from goal-driven agent sessions.
#[must_use]
pub fn is_forbidden_answer_key_path(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    lower == "oracle.json"
        || lower == "cyberpunk2077_addresses.json"
        || lower.ends_with("_addresses.json")
        || lower.ends_with(".oracle.json")
}

/// Loaded offline goal-discovery workspace over a verified Sledgehammer project.
pub struct GoalWorkspace {
    project_dir: PathBuf,
    build: String,
    revision: String,
    report_sha256: Option<String>,
    exe_name: String,
    redact: bool,
    probes_refused: Option<String>,
    loaded_packs: Vec<Pack>,
    index: ModuleIndex,
    exe_bytes: Option<Vec<u8>>,
    api_anchors: ApiAnchorReport,
    anchor_queue: AnchorQueueReport,
    reflection: Option<ReflectionScanReport>,
    disk_pack: Option<PackRun>,
    library_labels: BTreeMap<u32, String>,
    live_packs: Vec<PackRun>,
    live_registries: Vec<LiveRegistriesReport>,
    live_watchpoints: Vec<WatchpointObservationBatch>,
    live_structures: Vec<StructureBatch>,
    catalog: GoalCatalog,
    callers_by_rva: BTreeMap<u32, Vec<u32>>,
    callees_by_rva: BTreeMap<u32, Vec<u32>>,
    globals_read_by_rva: BTreeMap<u32, Vec<u32>>,
    globals_written_by_rva: BTreeMap<u32, Vec<u32>>,
}

impl GoalWorkspace {
    /// Opens a verified project workspace for goal-driven offline operations, failing closed on
    /// forbidden answer-key inputs, corrupt projects, invalid packs, or mismatched EXEs.
    ///
    /// # Errors
    /// Returns an error if any forbidden path is supplied, the project cannot be opened,
    /// `--exe` does not match the project's `main_sha256`, or an attached pack fails to parse.
    pub fn open(config: GoalWorkspaceConfig) -> Result<Self, String> {
        for p in config.packs.iter().chain(config.exe_path.iter()) {
            if is_forbidden_answer_key_path(p) {
                return Err(format!(
                    "refusing forbidden answer-key or oracle path: {}",
                    p.display()
                ));
            }
        }

        let project_dir = config
            .project_dir
            .canonicalize()
            .map_err(|e| format!("project {}: {e}", config.project_dir.display()))?;
        let project = Project::open(&project_dir)?;
        let index = project.main_index(&project_dir)?;
        let snapshot = active_snapshot(&project_dir, &project)?;
        let report_sha256 = snapshot.as_ref().map(|s| s.entry_sha256.clone());

        let load_sidecar = |filename: &str| -> Result<Option<Vec<u8>>, String> {
            match &snapshot {
                Some(snap) => snap.read_sidecar(&project_dir, filename),
                None => Ok(None),
            }
        };

        let api_anchors: ApiAnchorReport = match load_sidecar("api-anchors.json")? {
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("api-anchors: {e}"))?
            }
            None => {
                let graph = index.harvest.call_graph();
                build_api_anchors(&index.harvest.catalog, &graph, &AnchorOptions::default())
            }
        };
        let reflection: Option<ReflectionScanReport> = load_sidecar("reflection-scan.json")?
            .map(|b| serde_json::from_slice(&b).map_err(|e| format!("reflection-scan: {e}")))
            .transpose()?;
        let disk_pack: Option<PackRun> = load_sidecar("pack-run.json")?
            .map(|b| serde_json::from_slice(&b).map_err(|e| format!("pack-run: {e}")))
            .transpose()?;
        let library_matches: Option<LibrarySubtractionReport> =
            load_sidecar("library-matches.json")?
                .map(|b| serde_json::from_slice(&b).map_err(|e| format!("library-matches: {e}")))
                .transpose()?;
        let library_labels = library_matches
            .as_ref()
            .map(LibrarySubtractionReport::names_by_rva)
            .unwrap_or_default();
        let live_packs: Vec<PackRun> = load_sidecar("live-pack-runs.json")?
            .map(|b| serde_json::from_slice(&b).map_err(|e| format!("live-pack-runs: {e}")))
            .transpose()?
            .unwrap_or_default();
        let live_registries: Vec<LiveRegistriesReport> = load_sidecar("live-registries.json")?
            .map(|b| serde_json::from_slice(&b).map_err(|e| format!("live-registries: {e}")))
            .transpose()?
            .unwrap_or_default();
        let live_watchpoints: Vec<WatchpointObservationBatch> =
            load_sidecar("live-watchpoints.json")?
                .map(|b| serde_json::from_slice(&b).map_err(|e| format!("live-watchpoints: {e}")))
                .transpose()?
                .unwrap_or_default();
        let live_structures: Vec<StructureBatch> = load_sidecar("live-structures.json")?
            .map(|b| serde_json::from_slice(&b).map_err(|e| format!("live-structures: {e}")))
            .transpose()?
            .unwrap_or_default();

        let live_pack_refs: Vec<&PackRun> = live_packs.iter().collect();
        let live_reg_refs: Vec<&LiveRegistriesReport> = live_registries.iter().collect();
        let live_wp_refs: Vec<&WatchpointObservationBatch> = live_watchpoints.iter().collect();
        let (anchor_queue, _) = anchor_queue::build_anchor_queue(
            &anchor_queue::AnchorQueueInputs {
                index: &index,
                api_anchors: &api_anchors,
                reflection: reflection.as_ref(),
                disk_pack: disk_pack.as_ref(),
                live_pack_runs: &live_pack_refs,
                live_registries: &live_reg_refs,
                watchpoints: &live_wp_refs,
                library_labels: &library_labels,
                disk_coverage: None,
            },
            &AnchorQueueOptions::default(),
        );

        let (catalog, reconciled) = open_or_init_project(&project_dir)?;
        if reconciled.build_changed
            || reconciled.revision_changed
            || !project_dir.join(GOALS_FILENAME).exists()
        {
            save_to_project(&project_dir, &catalog)?;
        }

        let (exe_bytes, exe_name) = match &config.exe_path {
            Some(path) => {
                let bytes =
                    std::fs::read(path).map_err(|e| format!("--exe {}: {e}", path.display()))?;
                let digest = file_sha256(&bytes);
                if digest != project.main_sha256 {
                    return Err(format!(
                        "--exe build ({}) does not match project build ({})",
                        &digest[..12],
                        &project.main_sha256[..12]
                    ));
                }
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned();
                (Some(bytes), name)
            }
            None => {
                let name = project
                    .sources
                    .iter()
                    .find(|s| s.sha256.as_deref() == Some(&project.main_sha256))
                    .and_then(|s| Path::new(&s.locator).file_name().and_then(|n| n.to_str()))
                    .unwrap_or_default()
                    .to_owned();
                (None, name)
            }
        };

        let mut loaded_packs = Vec::new();
        for p in &config.packs {
            let bytes = std::fs::read(p).map_err(|e| format!("--pack {}: {e}", p.display()))?;
            loaded_packs.push(Pack::parse(&bytes)?);
        }

        let mut probes_refused = None;
        if !loaded_packs.is_empty() {
            if let Some(ref bytes) = exe_bytes {
                let img = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
                let mut facts = InstallFacts::from_image(&img, &index.harvest.catalog);
                if let Some(ref root) = config.install {
                    facts.add_install(root)?;
                }
                let report = identify(
                    bytes,
                    &img,
                    &facts,
                    config.install.is_some(),
                    &loaded_packs,
                    &exe_name,
                    config.title.as_deref(),
                )?;
                for m in &report.packs {
                    if m.effects.contains(&Effect::RefuseAll)
                        || m.effects.contains(&Effect::RefuseDiscoveryProbes)
                    {
                        let title = m.title.as_deref().map_or_else(
                            || "a title it does not list".to_owned(),
                            |t| format!("title {t}"),
                        );
                        probes_refused = Some(format!(
                            "engine pack {} forbids discovery probes in this game ({title})",
                            m.pack
                        ));
                        break;
                    }
                }
            }
        }

        let mut callers_by_rva: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut callees_by_rva: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for &(caller, callee) in &index.harvest.graph.calls {
            callees_by_rva.entry(caller).or_default().push(callee);
            callers_by_rva.entry(callee).or_default().push(caller);
        }
        let write_set: BTreeSet<(u32, u32)> =
            index.harvest.graph.global_writes.iter().copied().collect();
        let mut globals_read_by_rva: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        let mut globals_written_by_rva: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for &(fn_rva, global_rva) in &index.harvest.graph.globals {
            if write_set.contains(&(fn_rva, global_rva)) {
                globals_written_by_rva
                    .entry(fn_rva)
                    .or_default()
                    .push(global_rva);
            } else {
                globals_read_by_rva
                    .entry(fn_rva)
                    .or_default()
                    .push(global_rva);
            }
        }

        Ok(Self {
            project_dir,
            build: project.main_sha256,
            revision: project.revision,
            report_sha256,
            exe_name,
            redact: config.redact,
            probes_refused,
            loaded_packs,
            index,
            exe_bytes,
            api_anchors,
            anchor_queue,
            reflection,
            disk_pack,
            library_labels,
            live_packs,
            live_registries,
            live_watchpoints,
            live_structures,
            catalog,
            callers_by_rva,
            callees_by_rva,
            globals_read_by_rva,
            globals_written_by_rva,
        })
    }

    /// Canonical project directory.
    #[must_use]
    pub fn project_dir(&self) -> &Path {
        &self.project_dir
    }

    /// Lowercase SHA-256 of the project's main executable.
    #[must_use]
    pub fn build(&self) -> &str {
        &self.build
    }

    /// Active project revision string.
    #[must_use]
    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Active verified `report.html` SHA-256, if published.
    #[must_use]
    pub fn report_sha256(&self) -> Option<&str> {
        self.report_sha256.as_deref()
    }

    /// Basename of the project's main executable.
    #[must_use]
    pub fn exe_name(&self) -> &str {
        &self.exe_name
    }

    /// Whether `--redact` mode is enabled.
    #[must_use]
    pub const fn redact(&self) -> bool {
        self.redact
    }

    /// Reason why live discovery probes are refused by an engine pack, if any.
    #[must_use]
    pub fn probes_refused(&self) -> Option<&str> {
        self.probes_refused.as_deref()
    }

    /// Overrides the probe refusal reason (e.g. after checking a live session).
    pub fn set_probes_refused(&mut self, reason: Option<String>) {
        self.probes_refused = reason;
    }

    /// Parsed engine packs attached to this workspace.
    #[must_use]
    pub fn loaded_packs(&self) -> &[Pack] {
        &self.loaded_packs
    }

    /// Loaded main executable bytes, when `--exe` was supplied.
    #[must_use]
    pub fn exe_bytes(&self) -> Option<&[u8]> {
        self.exe_bytes.as_deref()
    }

    /// Mutable reference to the in-memory [`GoalCatalog`].
    pub fn catalog_mut(&mut self) -> &mut GoalCatalog {
        &mut self.catalog
    }

    /// Reloads `<project>/goals.json` from disk so external Desktop/CLI changes are immediately visible.
    ///
    /// # Errors
    /// Returns an error if `goals.json` cannot be opened or reconciled.
    pub fn reload_goals(&mut self) -> Result<(), String> {
        let (catalog, _) = open_or_init_project(&self.project_dir)?;
        self.catalog = catalog;
        Ok(())
    }

    /// Persists the current [`GoalCatalog`] back to `<project>/goals.json`.
    ///
    /// # Errors
    /// Returns an error if atomic persistence fails.
    pub fn save_goals(&self) -> Result<(), String> {
        save_to_project(&self.project_dir, &self.catalog)
    }

    /// Masks `text` with a short deterministic digest tag when `--redact` is active.
    #[must_use]
    pub fn redact_text(&self, text: &str) -> String {
        if self.redact {
            format!("[redacted:{}]", &file_sha256(text.as_bytes())[..8])
        } else {
            text.to_owned()
        }
    }

    fn label_for_rva(&self, rva: u32) -> Option<String> {
        if let Some(lib) = self.library_labels.get(&rva) {
            return Some(if self.redact {
                "[middleware]".to_owned()
            } else {
                lib.clone()
            });
        }
        let names = self.index.names_by_function();
        let disk = names.get(&Rva(rva)).and_then(|labels| {
            labels
                .iter()
                .copied()
                .find(|s| !is_placeholder_name(s))
                .or_else(|| labels.first().copied())
        });
        disk.map(|s| self.redact_text(s))
    }

    /// Lists project goals with unambiguous 5-state status, missing evidence, conflicts, and next check.
    ///
    /// # Errors
    /// Returns an error if `<project>/goals.json` cannot be reloaded.
    pub fn goals_list(&mut self, args: &Value, mode_label: &str) -> Result<Value, String> {
        self.reload_goals()?;
        let status_filter = args.get("status").and_then(Value::as_str);
        let playbook_filter = args.get("playbook").and_then(Value::as_str);
        let source_filter = args.get("source").and_then(Value::as_str);

        let goals: Vec<Value> = self
            .catalog
            .goals
            .iter()
            .filter(|g| status_filter.is_none_or(|s| g.status.as_str() == s))
            .filter(|g| playbook_filter.is_none_or(|p| g.playbook.as_str() == p))
            .filter(|g| source_filter.is_none_or(|s| g.source.kind_name() == s))
            .map(|g| {
                let assess = self.catalog.assess(g);
                json!({
                    "id": g.id,
                    "title": g.title,
                    "description": g.description,
                    "domain": g.domain,
                    "kind": g.kind.as_str(),
                    "source": g.source.kind_name(),
                    "playbook": g.playbook.as_str(),
                    "status": g.status.as_str(),
                    "candidate_rva": g.candidate.as_ref().and_then(|c| c.rva).map(|v| format!("0x{v:X}")),
                    "signatures": g.candidate.as_ref().map_or(0, |c| c.signatures.len()),
                    "evidence_count": g.evidence.len(),
                    "hold_reason": g.hold_reason,
                    "missing_evidence": assess.missing_evidence,
                    "next_check": assess.next_check,
                    "has_live_evidence": assess.has_live_evidence,
                    "has_contradictions": assess.has_contradictions,
                    "has_stale_evidence": assess.has_stale_evidence,
                    "locator_verified_on_build": assess.locator_verified_on_build,
                    "ready_to_approve": assess.ready_to_approve,
                })
            })
            .collect();

        Ok(json!({
            "build": self.build,
            "revision": self.revision,
            "mode": mode_label,
            "redacted": self.redact,
            "live_refused_reason": self.probes_refused,
            "counts": self.catalog.counts(),
            "goals": goals,
        }))
    }

    /// Returns the full cited evidence packet and playbook-matched anchor suggestions for one goal.
    ///
    /// # Errors
    /// Returns an error if `goal_id` is missing or unknown.
    pub fn goal_brief(&mut self, args: &Value) -> Result<Value, String> {
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?;
        let mut goal = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
            .clone();
        let assess = self.catalog.assess(&goal);
        let suggested_anchors = self.suggested_anchors_for_goal(&goal, 8);
        if self.redact {
            redact_goal_for_output(&mut goal);
        }

        let supporting: Vec<&EvidenceItem> = goal
            .evidence
            .iter()
            .filter(|e| e.stance == EvidenceStance::Supporting)
            .collect();
        let contradictory: Vec<&EvidenceItem> = goal
            .evidence
            .iter()
            .filter(|e| e.stance == EvidenceStance::Contradictory)
            .collect();

        Ok(json!({
            "build": self.build,
            "revision": self.revision,
            "redacted": self.redact,
            "goal": goal,
            "assessment": assess,
            "supporting_evidence": supporting,
            "contradictory_evidence": contradictory,
            "suggested_anchors": suggested_anchors,
        }))
    }

    fn suggested_anchors_for_goal(&self, goal: &Goal, limit: usize) -> Vec<Value> {
        let mut out = Vec::new();
        let mut seen_rvas: BTreeSet<u32> = BTreeSet::new();
        let preferred_cats = preferred_api_categories_for_goal(goal);

        // Pass 1: Domain-matched API boundary items already ranked in the balanced anchor queue.
        if !preferred_cats.is_empty()
            && matches!(goal.playbook, Playbook::StaticApi | Playbook::ActionTrace)
        {
            for item in &self.anchor_queue.items {
                if out.len() >= limit {
                    break;
                }
                if item.middleware {
                    continue;
                }
                let matches_cat = self
                    .api_anchors
                    .anchors
                    .iter()
                    .any(|a| a.rva == item.rva && preferred_cats.contains(&a.category));
                if matches_cat && seen_rvas.insert(item.rva.0) {
                    out.push(json!({
                        "rva": format!("0x{:X}", item.rva.0),
                        "label": self.redact_text(&item.label),
                        "signals": item.signals,
                        "summary": if self.redact { "[redacted]".to_owned() } else { item.summary.clone() },
                        "source_ref": format!("fn:0x{:08X}", item.rva.0),
                    }));
                }
            }

            // Pass 2: Direct API boundary hits in the preferred category if the queue had fewer than `limit`.
            for hit in &self.api_anchors.anchors {
                if out.len() >= limit {
                    break;
                }
                if self.library_labels.contains_key(&hit.rva.0)
                    || !preferred_cats.contains(&hit.category)
                {
                    continue;
                }
                if seen_rvas.insert(hit.rva.0) {
                    let api = primary_api_for_hit(hit);
                    let label = format!("{} (hop {}: {api})", hit.category.as_str(), hit.min_hops);
                    out.push(json!({
                        "rva": format!("0x{:X}", hit.rva.0),
                        "label": self.redact_text(&label),
                        "signals": [AnchorSignal::ApiBoundary],
                        "summary": if self.redact {
                            "[redacted]".to_owned()
                        } else {
                            format!("{} API boundary (hop {}: {api})", hit.category.as_str(), hit.min_hops)
                        },
                        "source_ref": format!("fn:0x{:08X}", hit.rva.0),
                    }));
                }
            }
        }

        let preferred_signals: &[AnchorSignal] = match goal.playbook {
            Playbook::RegistryMine => &[
                AnchorSignal::LivePack,
                AnchorSignal::LiveRegistry,
                AnchorSignal::EnginePack,
                AnchorSignal::Registrar,
                AnchorSignal::RegistryTarget,
                AnchorSignal::ReflectionCluster,
            ],
            Playbook::StaticApi => &[AnchorSignal::ApiBoundary, AnchorSignal::StringGlobalWrite],
            Playbook::ValueWatchpoint => &[
                AnchorSignal::Watchpoint,
                AnchorSignal::ReflectionCluster,
                AnchorSignal::StringGlobalWrite,
                AnchorSignal::VtableMethod,
            ],
            Playbook::ActionTrace => &[
                AnchorSignal::ApiBoundary,
                AnchorSignal::StringGlobalWrite,
                AnchorSignal::VtableMethod,
            ],
        };

        for item in &self.anchor_queue.items {
            if out.len() >= limit {
                break;
            }
            if item.middleware {
                continue;
            }
            if item.signals.iter().any(|s| preferred_signals.contains(s))
                && seen_rvas.insert(item.rva.0)
            {
                out.push(json!({
                    "rva": format!("0x{:X}", item.rva.0),
                    "label": self.redact_text(&item.label),
                    "signals": item.signals,
                    "summary": if self.redact { "[redacted]".to_owned() } else { item.summary.clone() },
                    "source_ref": format!("fn:0x{:08X}", item.rva.0),
                }));
            }
        }
        out
    }

    /// Searches the balanced anchor queue, API boundaries, RTTI classes, strings, registries,
    /// reflection clusters, live registries, and pack runs (hiding middleware by default).
    ///
    /// # Errors
    /// Currently infallible for valid JSON arguments.
    pub fn anchor_search(&self, args: &Value) -> Result<Value, String> {
        let query = args
            .get("query")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let signal_filter = args.get("signal").and_then(Value::as_str);
        let api_cat_filter = args.get("api_category").and_then(Value::as_str);
        let include_middleware = args
            .get("include_middleware")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(20, |v| usize::try_from(v).unwrap_or(20))
            .clamp(1, 50);

        let query_lower = query.map(str::to_ascii_lowercase);
        let query_rva = query.and_then(parse_hex_or_dec_u32);

        let mut results: Vec<Value> = Vec::new();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();

        let middleware_queue = if include_middleware && !self.anchor_queue.include_middleware {
            anchor_queue::query(
                &self.project_dir,
                AnchorQueueOptions {
                    include_middleware: true,
                    ..AnchorQueueOptions::default()
                },
            )
            .ok()
        } else {
            None
        };
        let active_queue = middleware_queue.as_ref().unwrap_or(&self.anchor_queue);

        for item in &active_queue.items {
            if results.len() >= limit {
                break;
            }
            if item.middleware && !include_middleware {
                continue;
            }
            if let Some(sig) = signal_filter {
                let matched_sig = item.signals.iter().any(|s| {
                    serde_json::to_value(s)
                        .ok()
                        .and_then(|v| v.as_str().map(|s| s == sig))
                        .unwrap_or(false)
                });
                if !matched_sig {
                    continue;
                }
            }
            if let Some(cat) = api_cat_filter {
                let is_cat = self
                    .api_anchors
                    .anchors
                    .iter()
                    .any(|a| a.rva == item.rva && a.category.as_str() == cat);
                if !is_cat {
                    continue;
                }
            }
            if let Some(ref q) = query_lower {
                let rva_match = query_rva == Some(item.rva.0);
                let text_match = !self.redact
                    && (item.label.to_ascii_lowercase().contains(q)
                        || item.summary.to_ascii_lowercase().contains(q));
                if !rva_match && !text_match {
                    continue;
                }
            }
            let key = format!("fn:0x{:08X}", item.rva.0);
            if seen_keys.insert(key.clone()) {
                results.push(json!({
                    "kind": "anchor_queue",
                    "rva": format!("0x{:X}", item.rva.0),
                    "label": self.redact_text(&item.label),
                    "signals": item.signals,
                    "middleware": item.middleware,
                    "summary": if self.redact { "[redacted]".to_owned() } else { item.summary.clone() },
                    "source_ref": key,
                }));
            }
        }

        if results.len() < limit && (api_cat_filter.is_some() || query.is_some()) {
            for hit in &self.api_anchors.anchors {
                if results.len() >= limit {
                    break;
                }
                if self.library_labels.contains_key(&hit.rva.0) && !include_middleware {
                    continue;
                }
                if let Some(cat) = api_cat_filter {
                    if hit.category.as_str() != cat {
                        continue;
                    }
                }
                if let Some(ref q) = query_lower {
                    let rva_match = query_rva == Some(hit.rva.0);
                    let api_match = hit.apis.iter().any(|a| a.to_ascii_lowercase().contains(q))
                        || hit.category.as_str().contains(q.as_str());
                    if !rva_match && !api_match {
                        continue;
                    }
                }
                let key = format!("fn:0x{:08X}", hit.rva.0);
                if seen_keys.insert(key.clone()) {
                    results.push(json!({
                        "kind": "api_boundary",
                        "rva": format!("0x{:X}", hit.rva.0),
                        "category": hit.category.as_str(),
                        "min_hops": hit.min_hops,
                        "apis": hit.apis,
                        "source_ref": key,
                    }));
                }
            }
        }

        if results.len() < limit && query.is_some() && !self.redact {
            let q = query_lower.as_deref().unwrap_or("");
            for class in &self.index.harvest.catalog.classes {
                if results.len() >= limit {
                    break;
                }
                if !class.name.to_ascii_lowercase().contains(q) {
                    continue;
                }
                let first_vtable = class.vtables.first().map(|v| v.rva.0).unwrap_or(0);
                let key = format!("class:{}", class.name);
                if seen_keys.insert(key.clone()) {
                    results.push(json!({
                        "kind": "rtti_class",
                        "name": class.name,
                        "vtable_rva": format!("0x{first_vtable:X}"),
                        "vtables": class.vtables.len(),
                        "methods": class.vtables.iter().map(|v| v.slots.len()).sum::<usize>(),
                        "bases": class.bases,
                        "source_ref": key,
                    }));
                }
            }

            for s in &self.index.harvest.catalog.strings {
                if results.len() >= limit {
                    break;
                }
                if !s.text.to_ascii_lowercase().contains(q) {
                    continue;
                }
                let owners: Vec<u32> = s
                    .uses
                    .iter()
                    .filter_map(|u| u.function.map(|r| r.0))
                    .filter(|r| include_middleware || !self.library_labels.contains_key(r))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if owners.is_empty() {
                    continue;
                }
                let key = format!("string:0x{:08X}", s.rva.0);
                if seen_keys.insert(key.clone()) {
                    results.push(json!({
                        "kind": "string",
                        "text": s.text,
                        "rva": format!("0x{:X}", s.rva.0),
                        "functions": owners.iter().take(8).map(|r| format!("0x{r:X}")).collect::<Vec<_>>(),
                        "owner_count": owners.len(),
                        "source_ref": format!("fn:0x{:08X}", owners[0]),
                    }));
                }
            }

            for reg in &self.index.harvest.catalog.registries {
                for entry in &reg.entries {
                    if results.len() >= limit {
                        break;
                    }
                    let name = match &entry.name {
                        EntryName::Text(t) => t.clone(),
                        EntryName::Hash(h) => format!("hash_{h:016X}"),
                    };
                    if !name.to_ascii_lowercase().contains(q) {
                        continue;
                    }
                    let key = format!("reg:{name}:0x{:08X}", entry.target.0);
                    if seen_keys.insert(key) {
                        results.push(json!({
                            "kind": "registry",
                            "name": name,
                            "rva": format!("0x{:X}", entry.target.0),
                            "source_ref": format!("fn:0x{:08X}", entry.target.0),
                        }));
                    }
                }
            }

            if let Some(ref refl) = self.reflection {
                for cluster in &refl.clusters {
                    if results.len() >= limit {
                        break;
                    }
                    let matched_fields: Vec<Value> = cluster
                        .entries
                        .iter()
                        .filter(|e| {
                            e.field_name.to_ascii_lowercase().contains(q)
                                || e.class_name
                                    .as_deref()
                                    .is_some_and(|c| c.to_ascii_lowercase().contains(q))
                        })
                        .take(12)
                        .map(|e| {
                            json!({
                                "class": e.class_name,
                                "field": e.field_name,
                                "offset": format!("0x{:X}", e.offset),
                                "size": e.size,
                            })
                        })
                        .collect();
                    if matched_fields.is_empty() {
                        continue;
                    }
                    let key = format!("refl:0x{:08X}", cluster.registrar_rva);
                    if seen_keys.insert(key) {
                        results.push(json!({
                            "kind": "reflection_cluster",
                            "cluster_kind": cluster.kind,
                            "registrar_rva": format!("0x{:X}", cluster.registrar_rva),
                            "verified": false,
                            "matched_fields": matched_fields,
                            "source_ref": format!("fn:0x{:08X}", cluster.registrar_rva),
                        }));
                    }
                }
            }

            for live_reg in &self.live_registries {
                for group in &live_reg.scan.groups {
                    for entry in &group.entries {
                        if results.len() >= limit {
                            break;
                        }
                        if !entry.name.to_ascii_lowercase().contains(q) {
                            continue;
                        }
                        let key = format!("live-reg:{}:0x{:X}", entry.name, entry.value);
                        if seen_keys.insert(key) {
                            results.push(json!({
                                "kind": "live_registry",
                                "name": entry.name,
                                "value_kind": group.value_kind,
                                "value": format!("0x{:X}", entry.value),
                                "class": group.class,
                                "source_ref": if group.value_kind == ValueKind::Function {
                                    format!("fn:0x{:08X}", entry.value)
                                } else {
                                    format!("vtable:0x{:08X}", group.vtable)
                                },
                            }));
                        }
                    }
                }
            }

            let pack_iter = self
                .disk_pack
                .iter()
                .map(|p| ("engine_pack", p))
                .chain(self.live_packs.iter().map(|p| ("live_pack", p)));
            for (kind_tag, pack_run) in pack_iter {
                for recipe in &pack_run.recipes {
                    if recipe.error.is_some() {
                        continue;
                    }
                    for row in &recipe.rows {
                        if results.len() >= limit {
                            break;
                        }
                        let text_hit = row.iter().find_map(|c| match c {
                            Cell::Text(t) if t.to_ascii_lowercase().contains(q) => Some(t.as_str()),
                            _ => None,
                        });
                        let rva_hit = row.iter().find_map(|c| match c {
                            Cell::Rva(r) => Some(*r),
                            _ => None,
                        });
                        if text_hit.is_none()
                            && !recipe.recipe.to_ascii_lowercase().contains(q)
                            && !recipe.role.to_ascii_lowercase().contains(q)
                        {
                            continue;
                        }
                        let label = text_hit.unwrap_or(&recipe.recipe);
                        let key = format!(
                            "{kind_tag}:{}:{label}:{}",
                            recipe.recipe,
                            rva_hit.unwrap_or(0)
                        );
                        if seen_keys.insert(key) {
                            results.push(json!({
                                "kind": kind_tag,
                                "pack": pack_run.pack,
                                "recipe": recipe.recipe,
                                "role": recipe.role,
                                "label": label,
                                "rva": rva_hit.map(|r| format!("0x{r:X}")),
                                "source_ref": rva_hit.map_or_else(
                                    || format!("pack-recipe:{}", recipe.recipe),
                                    |r| format!("fn:0x{r:08X}")
                                ),
                            }));
                        }
                    }
                }
            }
        }

        Ok(json!({
            "build": self.build,
            "redacted": self.redact,
            "include_middleware": include_middleware,
            "count": results.len(),
            "queue_counts": self.anchor_queue.counts,
            "results": results,
        }))
    }

    /// Inspects one function RVA (callers, callees, globals, strings, vtable slots, API boundary,
    /// watchpoints, live structure, and static CFG/flow field summary — zero raw bytes or disassembly).
    ///
    /// # Errors
    /// Returns an error if `rva` is missing or not a valid RVA.
    pub fn function_inspect(&self, args: &Value) -> Result<Value, String> {
        let rva = parse_rva_arg(args, "rva")?;
        let indexed = self.index.functions.get(&Rva(rva));

        let callers: Vec<Value> = self
            .callers_by_rva
            .get(&rva)
            .into_iter()
            .flatten()
            .take(32)
            .map(|&c| json!({ "rva": format!("0x{c:X}"), "label": self.label_for_rva(c) }))
            .collect();
        let callees: Vec<Value> = self
            .callees_by_rva
            .get(&rva)
            .into_iter()
            .flatten()
            .take(32)
            .map(|&c| json!({ "rva": format!("0x{c:X}"), "label": self.label_for_rva(c) }))
            .collect();
        let globals_read: Vec<String> = self
            .globals_read_by_rva
            .get(&rva)
            .into_iter()
            .flatten()
            .take(32)
            .map(|g| format!("0x{g:X}"))
            .collect();
        let globals_written: Vec<String> = self
            .globals_written_by_rva
            .get(&rva)
            .into_iter()
            .flatten()
            .take(32)
            .map(|g| format!("0x{g:X}"))
            .collect();

        let raw_strings: Vec<&str> = self
            .index
            .harvest
            .catalog
            .strings
            .iter()
            .filter(|s| s.uses.iter().any(|u| u.function == Some(Rva(rva))))
            .map(|s| s.text.as_str())
            .collect();
        let strings = if self.redact {
            json!({ "count": raw_strings.len(), "redacted": true })
        } else {
            json!(raw_strings.into_iter().take(24).collect::<Vec<_>>())
        };

        let mut vtable_slots = Vec::new();
        for class in &self.index.harvest.catalog.classes {
            for vt in &class.vtables {
                for (slot, &target) in vt.slots.iter().enumerate() {
                    if target == Rva(rva) {
                        vtable_slots.push(json!({
                            "class": self.redact_text(&class.name),
                            "vtable_rva": format!("0x{:X}", vt.rva.0),
                            "offset": vt.offset,
                            "slot": slot,
                        }));
                    }
                }
            }
        }

        let api_boundary = self
            .api_anchors
            .anchors
            .iter()
            .find(|a| a.rva == Rva(rva))
            .map(|a| {
                json!({
                    "category": a.category.as_str(),
                    "min_hops": a.min_hops,
                    "apis": a.apis,
                    "hub_capped": a.hub_capped,
                })
            });

        let flow_summary = self.exe_bytes.as_deref().and_then(|bytes| {
            let img = PeImage::from_file_bytes(bytes).ok()?;
            let graph = cfg::from_image(&img, Rva(rva)).ok()?;
            let report = flow::analyze(
                &graph,
                [Some(0), Some(1), Some(2), Some(3)],
                Limits::default(),
            );
            let field_sites: Vec<Value> = report
                .sites
                .iter()
                .filter_map(|s| {
                    let f = s.field.as_ref()?;
                    Some(json!({
                        "site_rva": format!("0x{:X}", s.site),
                        "param_index": f.owner,
                        "deref_path": f.path,
                        "offset": f.offset,
                        "offset_hex": fmt_signed_hex(f.offset),
                        "width": s.width,
                        "access": s.kind,
                    }))
                })
                .take(48)
                .collect();
            Some(json!({
                "blocks": graph.blocks.len(),
                "field_sites": field_sites,
                "issues": report.issues,
            }))
        });

        let live_structure = self.live_structures.iter().find_map(|batch| {
            batch
                .functions
                .iter()
                .find(|f| f.entry_rva == rva)
                .map(|f| {
                    json!({
                        "status": f.status,
                        "sites": f.sites.len(),
                        "calls": f.calls.len(),
                    })
                })
        });

        let watchpoints: Vec<Value> = self
            .live_watchpoints
            .iter()
            .flat_map(|b| &b.observations)
            .filter(|o| o.fn_rva == rva)
            .map(|o| {
                json!({
                    "id": o.id,
                    "insn_rva": format!("0x{:X}", o.insn_rva),
                    "offset": format!("0x{:X}", o.offset),
                    "width": o.width,
                    "access": o.access,
                    "hit_count": o.hit_count,
                    "owner_class": o.owner_class.as_deref().map(|c| self.redact_text(c)),
                })
            })
            .collect();

        Ok(json!({
            "build": self.build,
            "rva": format!("0x{rva:X}"),
            "source_ref": format!("fn:0x{rva:08X}"),
            "redacted": self.redact,
            "indexed": indexed.is_some(),
            "origins": indexed.map(|f| &f.origins),
            "label": self.label_for_rva(rva),
            "middleware": self.library_labels.contains_key(&rva),
            "callers": callers,
            "callees": callees,
            "globals_read": globals_read,
            "globals_written": globals_written,
            "strings": strings,
            "vtable_slots": vtable_slots,
            "api_boundary": api_boundary,
            "flow_summary": flow_summary,
            "live_structure": live_structure,
            "watchpoints": watchpoints,
        }))
    }

    /// Extracts static field reads/writes and reflection/structure offsets from JSON tool args.
    ///
    /// # Errors
    /// Returns an error if neither `owner` nor `function_rva` is supplied, or if `owner` is
    /// requested in `--redact` mode.
    pub fn struct_slice(&self, args: &Value) -> Result<Value, String> {
        let owner = args.get("owner").and_then(Value::as_str).map(str::trim);
        let fn_rva = args
            .get("function_rva")
            .or_else(|| args.get("rva"))
            .and_then(parse_rva_value);
        let insn_rva = args.get("insn_rva").and_then(parse_rva_value);
        let base_reg = args
            .get("base_reg")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok());
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(64, |v| usize::try_from(v).unwrap_or(64))
            .clamp(1, 200);

        if owner.is_none() && fn_rva.is_none() {
            return Err(
                "struct_slice requires either 'owner' (RTTI class name) or 'function_rva'".into(),
            );
        }
        if owner.is_some() && self.redact {
            return Err(
                "owner-name lookup is disabled in --redact mode; pass function_rva instead".into(),
            );
        }

        self.compute_struct_slice(owner, fn_rva, base_reg, insn_rva, limit)
    }

    /// Computes a static struct field slice across CFG/flow, live structures, and reflection clusters.
    ///
    /// # Errors
    /// Currently infallible once arguments are validated.
    pub fn compute_struct_slice(
        &self,
        owner: Option<&str>,
        fn_rva: Option<u32>,
        base_reg: Option<u8>,
        insn_rva: Option<u32>,
        limit: usize,
    ) -> Result<Value, String> {
        #[derive(Default)]
        struct FieldAcc {
            widths: BTreeSet<u32>,
            accesses: BTreeSet<String>,
            sites: BTreeSet<String>,
            reflection_names: BTreeSet<String>,
        }

        let mut fields: BTreeMap<(Vec<i64>, i64), FieldAcc> = BTreeMap::new();
        let mut analyzed_functions: BTreeSet<u32> = BTreeSet::new();
        let mut target_owner_param: Option<u32> = None;

        fn slice_function(
            img: &PeImage<'_>,
            func_rva: u32,
            filter_param: Option<u32>,
            match_insn: Option<u32>,
            fields: &mut BTreeMap<(Vec<i64>, i64), FieldAcc>,
            analyzed_functions: &mut BTreeSet<u32>,
            target_owner_param: &mut Option<u32>,
        ) {
            let Ok(graph) = cfg::from_image(img, Rva(func_rva)) else {
                return;
            };
            analyzed_functions.insert(func_rva);
            let report = flow::analyze(
                &graph,
                [Some(0), Some(1), Some(2), Some(3)],
                Limits::default(),
            );

            let inferred_param = match_insn.and_then(|target_site| {
                report
                    .sites
                    .iter()
                    .find(|s| s.site == target_site)
                    .and_then(|s| s.field.as_ref().map(|f| f.owner))
            });
            let active_param = inferred_param.or(filter_param);
            if inferred_param.is_some() {
                *target_owner_param = inferred_param;
            }

            for site in &report.sites {
                let Some(f) = &site.field else {
                    continue;
                };
                if let Some(want) = active_param {
                    if f.owner != want {
                        continue;
                    }
                }
                let acc = fields.entry((f.path.clone(), f.offset)).or_default();
                acc.widths.insert(site.width);
                if let Some(kind_str) = serde_json::to_value(site.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                {
                    acc.accesses.insert(kind_str);
                }
                acc.sites
                    .insert(format!("fn:0x{func_rva:08X}@0x{:X}", site.site));
            }
        }

        let img = self
            .exe_bytes
            .as_deref()
            .and_then(|bytes| PeImage::from_file_bytes(bytes).ok());

        if let Some(func_rva) = fn_rva {
            let param_from_reg = base_reg.and_then(x64_reg_to_win64_param_index);
            if let Some(ref img) = img {
                slice_function(
                    img,
                    func_rva,
                    param_from_reg,
                    insn_rva,
                    &mut fields,
                    &mut analyzed_functions,
                    &mut target_owner_param,
                );
            }

            for batch in &self.live_structures {
                if let Some(f) = batch.functions.iter().find(|f| f.entry_rva == func_rva) {
                    for s in &f.sites {
                        if let Some(want) = target_owner_param.or(param_from_reg) {
                            if s.owner.index != Some(want) {
                                continue;
                            }
                        }
                        let acc = fields.entry((s.deref_path.clone(), s.offset)).or_default();
                        acc.widths.insert(s.width);
                        if let Some(kind_str) = serde_json::to_value(s.access)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                        {
                            acc.accesses.insert(kind_str);
                        }
                        acc.sites
                            .insert(format!("structure:0x{func_rva:08X}@0x{:X}", s.site_rva));
                    }
                }
            }
        }

        let mut matched_class_name = None;
        if let Some(owner_q) = owner {
            let q_lower = owner_q.to_ascii_lowercase();
            if let Some(class) = self.index.harvest.catalog.classes.iter().find(|c| {
                c.name.eq_ignore_ascii_case(owner_q)
                    || c.name.to_ascii_lowercase().contains(&q_lower)
            }) {
                matched_class_name = Some(class.name.clone());
                if let Some(ref img) = img {
                    let methods: BTreeSet<u32> = class
                        .vtables
                        .iter()
                        .flat_map(|v| v.slots.iter().map(|r| r.0))
                        .take(24)
                        .collect();
                    for m in methods {
                        slice_function(
                            img,
                            m,
                            Some(0),
                            None,
                            &mut fields,
                            &mut analyzed_functions,
                            &mut target_owner_param,
                        );
                    }
                }
            }

            if let Some(ref refl) = self.reflection {
                for cluster in &refl.clusters {
                    for entry in &cluster.entries {
                        if entry
                            .class_name
                            .as_deref()
                            .is_some_and(|c| c.to_ascii_lowercase().contains(&q_lower))
                        {
                            let acc = fields
                                .entry((Vec::new(), i64::from(entry.offset)))
                                .or_default();
                            if let Some(sz) = entry.size {
                                if sz > 0 {
                                    acc.widths.insert(sz);
                                }
                            }
                            acc.accesses.insert("reflection_unverified".to_owned());
                            acc.reflection_names
                                .insert(self.redact_text(&entry.field_name));
                        }
                    }
                }
            }
        }

        let field_rows: Vec<Value> = fields
            .into_iter()
            .take(limit)
            .map(|((path, offset), acc)| {
                json!({
                    "deref_path": path,
                    "offset": offset,
                    "offset_hex": fmt_signed_hex(offset),
                    "widths": acc.widths,
                    "accesses": acc.accesses,
                    "sites": acc.sites.into_iter().take(8).collect::<Vec<_>>(),
                    "reflection_names": acc.reflection_names,
                })
            })
            .collect();

        Ok(json!({
            "build": self.build,
            "redacted": self.redact,
            "owner": matched_class_name.as_deref().map(|n| self.redact_text(n)),
            "function_rva": fn_rva.map(|r| format!("0x{r:X}")),
            "resolved_param_index": target_owner_param,
            "analyzed_functions": analyzed_functions.len(),
            "exe_loaded": self.exe_bytes.is_some(),
            "field_count": field_rows.len(),
            "fields": field_rows,
        }))
    }

    /// Attaches a candidate locator + cited evidence to a goal in `<project>/goals.json`.
    /// Moves `Pending` -> `Lead` only (auto-holds on conflict; rejects forged live evidence kinds).
    ///
    /// # Errors
    /// Returns an error if arguments are invalid, evidence is empty, live evidence is forged, or
    /// the goal cannot be updated/saved.
    pub fn propose_candidate(&mut self, args: &Value) -> Result<Value, String> {
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?;
        let existing_kind = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
            .kind;
        let kind = match args.get("kind").and_then(Value::as_str) {
            Some(raw) => parse_target_kind(raw)?,
            None => existing_kind,
        };
        let rva = args.get("rva").and_then(parse_rva_value);
        let fn_rva = args.get("fn_rva").and_then(parse_rva_value);
        let signatures: Vec<Signature> = match args.get("signatures") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => {
                serde_json::from_value(v.clone()).map_err(|e| format!("invalid signatures: {e}"))?
            }
        };
        let contract = args
            .get("contract")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let icf_shared = args
            .get("icf_shared")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hook_mechanism: Option<HookPreference> = match args.get("hook_mechanism") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| format!("invalid hook_mechanism: {e}"))?,
            ),
        };

        let raw_ev = args
            .get("evidence")
            .and_then(Value::as_array)
            .ok_or("evidence (non-empty array of cited facts) is required")?;
        if raw_ev.is_empty() {
            return Err("propose_candidate requires at least one cited evidence item".into());
        }

        let mut evidence_items = Vec::with_capacity(raw_ev.len());
        for (i, item) in raw_ev.iter().enumerate() {
            let kind_str = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("ai_proposal");
            let ev_kind = match kind_str {
                "ai_proposal" => EvidenceKind::AiProposal,
                "static_anchor" => EvidenceKind::StaticAnchor,
                "engine_pack_disk" => EvidenceKind::EnginePackDisk,
                other => {
                    return Err(format!(
                        "propose_candidate cannot forge live evidence kind '{other}' (use ai_proposal, static_anchor, or engine_pack_disk)"
                    ))
                }
            };
            let summary = item
                .get("summary")
                .and_then(Value::as_str)
                .ok_or("each evidence item requires summary (string)")?;
            let source_ref = item
                .get("source_ref")
                .and_then(Value::as_str)
                .ok_or("each evidence item requires source_ref (string)")?;
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("prop-{}", i + 1), str::to_owned);
            evidence_items.push(EvidenceItem {
                id,
                kind: ev_kind,
                stance: EvidenceStance::Supporting,
                summary: summary.to_owned(),
                source_ref: source_ref.to_owned(),
                build: self.build.clone(),
                project_revision: Some(self.revision.clone()),
                target_value: rva,
                stale: false,
            });
        }

        let candidate = GoalCandidate {
            kind,
            rva,
            fn_rva,
            signatures,
            contract,
            icf_shared,
            hook_mechanism,
            verified_build: None,
            verification_errors: Vec::new(),
        };

        let updated = self
            .catalog
            .propose_lead(goal_id, candidate, evidence_items)?
            .clone();
        self.save_goals()?;
        let assess = self.catalog.assess(&updated);
        Ok(json!({
            "goal_id": updated.id,
            "status": updated.status.as_str(),
            "hold_reason": updated.hold_reason,
            "assessment": assess,
            "note": "Saved to goals.json. AI proposals only reach Lead (or Held on conflict); run verify_candidates and let the maintainer explicitly Approve.",
        }))
    }

    /// Deterministically resolves candidate locators for one goal or all goals against `--exe`.
    ///
    /// # Errors
    /// Returns an error if `--exe` was not provided, the PE image fails to parse, or `goal_id` is unknown.
    pub fn verify_candidates(&mut self, args: &Value) -> Result<Value, String> {
        self.reload_goals()?;
        let Some(ref bytes) = self.exe_bytes else {
            return Err(
                "verify_candidates requires --exe <game.exe> matching the project build".into(),
            );
        };
        let img = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
        let results = if let Some(goal_id) = args.get("goal_id").and_then(Value::as_str) {
            vec![self.catalog.verify_goal(goal_id, &img, &self.build)?]
        } else {
            self.catalog.verify_all(&img, &self.build)?
        };
        self.save_goals()?;

        let passed = results.iter().filter(|r| r.ok).count();
        let failed = results.len() - passed;
        Ok(json!({
            "build": self.build,
            "verified": passed,
            "failed": failed,
            "results": results,
            "counts": self.catalog.counts(),
        }))
    }

    /// Generates a concrete playbook-matched live-verification plan for `goal_id`, respecting
    /// active engine-pack hazards.
    ///
    /// # Errors
    /// Returns an error if `goal_id` is missing or unknown.
    pub fn plan_live_check(
        &mut self,
        args: &Value,
        live_currently_active: bool,
    ) -> Result<Value, String> {
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?;
        let goal = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
            .clone();

        if let Some(ref why) = self.probes_refused {
            return Ok(json!({
                "goal_id": goal.id,
                "playbook": goal.playbook.as_str(),
                "live_allowed": false,
                "refusal_reason": why,
                "recommendation": "Live discovery probes are refused by the engine pack for this title. Stay in Offline Discovery Mode and use static anchors or clean-room pack recipes.",
            }));
        }

        let plan = match goal.playbook {
            Playbook::ValueWatchpoint => {
                let (value_hint, changes) = match &goal.source {
                    GoalSource::FrameworkScreenValue {
                        shown,
                        value_type,
                        changes,
                        ..
                    } => (
                        format!("{} ({})", shown, value_type.as_deref().unwrap_or("i32/f32")),
                        changes.clone(),
                    ),
                    _ => (goal.description.clone(), Vec::new()),
                };
                json!({
                    "kind": "watchpoint_recipe",
                    "value_to_track": value_hint,
                    "trigger_actions": changes,
                    "steps": [
                        "1. Launch the game in Live Guided Session mode (--live --exe <game.exe>).",
                        "2. Call live_scan with the current on-screen value (try i32 or f32).",
                        "3. Ask the player to change the value in-game and narrow with live_scan (decreased / increased / exact) until <= 4 addresses remain.",
                        "4. Arm hardware watchpoints with live_watch on those addresses and trigger the value change once more.",
                        "5. Inspect live_hits to confirm the writing instruction, then call live_promote_watchpoint with goal_id to attach Observed Live FieldInsn evidence and run automatic struct_slice fan-out."
                    ],
                })
            }
            Playbook::ActionTrace => match &goal.source {
                GoalSource::FrameworkWish {
                    directions_id,
                    action,
                    negative,
                    competing,
                    repeats,
                } => json!({
                    "kind": "run_directions_trial_plan",
                    "directions_id": directions_id,
                    "action": action,
                    "negative": negative,
                    "competing": competing,
                    "repeats": repeats,
                    "steps": [
                        "1. Start a Live Guided Session with --live --directions <directions.json>.",
                        "2. Call session_brief -> session_look -> session_confirm to lock the starting screen state.",
                        "3. Follow session_next and session_act to repeat the target action against the matched negative and competing actions.",
                        "4. Call session_score to obtain a held-out differential verdict with controls, then inspect top candidates."
                    ],
                }),
                _ => json!({
                    "kind": "action_trace_plan",
                    "suggested_controls": {
                        "positive": format!("Trigger '{}'", goal.title),
                        "negative": "idle (same state, no input, equal wait window)",
                        "competing": "trigger an unrelated menu or action from the same state"
                    },
                    "steps": [
                        "1. Collect a live recording session alternating positive triggers, idle negatives, and a competing action (6+ repeats).",
                        "2. Import the run folder with `sledgehammer-discover run ... --recordings <runDir>`.",
                        "3. Confirm the top differential candidate on a held-out session before proposing."
                    ],
                }),
            },
            Playbook::RegistryMine => json!({
                "kind": "live_registry_and_pack_plan",
                "steps": [
                    "1. Launch the game in Live Guided Session mode (--live --exe <game.exe> --pack <pack.json>).",
                    "2. Call live_registries to scan heap descriptor objects grouped by vtable.",
                    "3. Call live_pack_run to execute loaded_image engine-pack walks (each verified across two agreeing reads).",
                    "4. Import the saved live-registries / pack-run files into the project and propose verified locators."
                ],
            }),
            Playbook::StaticApi => json!({
                "kind": "static_api_verification_plan",
                "steps": [
                    "1. Use anchor_search / `goals search` (api_category: render/file_io/input/audio) and function_inspect / `goals inspect` to locate the caller above the OS/GPU boundary.",
                    "2. Attach a unique Pattern or StringRef locator with propose_candidate / `goals propose` and run verify_candidates / `goals verify`.",
                    "3. Optionally confirm in a short live recording that the function executes on every frame or asset load."
                ],
            }),
        };

        Ok(json!({
            "goal_id": goal.id,
            "status": goal.status.as_str(),
            "playbook": goal.playbook.as_str(),
            "live_allowed": true,
            "live_currently_active": live_currently_active,
            "plan": plan,
        }))
    }

    /// Returns a read-only preview of `Approved` bindings vs. `Held` tombstones after reloading `goals.json`.
    ///
    /// # Errors
    /// Returns an error if `<project>/goals.json` cannot be reloaded.
    pub fn export_preview(&mut self) -> Result<Value, String> {
        self.reload_goals()?;
        let mut approved = Vec::new();
        let mut held = Vec::new();
        let mut warnings = Vec::new();

        for goal in &self.catalog.goals {
            let assess = self.catalog.assess(goal);
            match goal.status {
                GoalStatus::Approved => {
                    let cand = goal.candidate.as_ref();
                    approved.push(json!({
                        "id": goal.id,
                        "kind": goal.kind.as_str(),
                        "domain": goal.domain,
                        "rva": cand.and_then(|c| c.rva).map(|v| format!("0x{v:X}")),
                        "signatures": cand.map_or(0, |c| c.signatures.len()),
                        "icf_shared": cand.is_some_and(|c| c.icf_shared),
                        "hook_mechanism": cand.and_then(|c| c.hook_mechanism),
                        "verified_on_build": assess.locator_verified_on_build,
                    }));
                    if !assess.locator_verified_on_build {
                        warnings.push(format!(
                            "approved goal '{}' is not verified on current build",
                            goal.id
                        ));
                    }
                }
                GoalStatus::Held => {
                    held.push(json!({
                        "id": goal.id,
                        "domain": goal.domain,
                        "hold_reason": goal.hold_reason,
                        "held_from_build": goal.held_from_build,
                    }));
                }
                GoalStatus::Pending | GoalStatus::Lead | GoalStatus::ObservedLive => {}
            }
        }

        let counts = self.catalog.counts();
        Ok(json!({
            "build": self.build,
            "revision": self.revision,
            "counts": counts,
            "approved_bindings": approved,
            "held_tombstones": held,
            "warnings": warnings,
            "note": "Read-only preview. Only Approved goals emit active bindings; Held goals emit tombstones; Pending/Lead/ObservedLive goals stay excluded until verified and approved by the maintainer.",
        }))
    }
}

/// Renders a zero-config, ready-to-paste CLI prompt for coding agents (Claude Code, Codex,
/// Antigravity) to run the full offline goal-discovery loop via `sledgehammer-discover goals`.
#[must_use]
pub fn render_agent_prompt(
    project_dir: &Path,
    exe_path: Option<&Path>,
    redact: bool,
    cli_bin: Option<&str>,
) -> String {
    let bin = cli_bin.unwrap_or("sledgehammer-discover");
    let proj = project_dir.display();
    let exe_flag = exe_path
        .map(|p| format!(" --exe \"{}\"", p.display()))
        .unwrap_or_default();
    let redact_flag = if redact { " --redact" } else { "" };
    let privacy_line = if redact {
        "Redacted mode is ON: pass `--redact` on every read command so game strings, RTTI class names, and registry names remain masked."
    } else {
        "Local dev context is ON: game strings, RTTI names, and registry names from this project may appear in CLI output (add `--redact` to mask them)."
    };

    format!(
        "You are helping discover and verify modding goals for a Sledgehammer project using the local CLI (zero MCP setup required).\n\
\n\
Project: `{proj}`\n\
{privacy_line}\n\
\n\
Hard rules:\n\
- NEVER inspect raw game EXE bytes, run disassembly/strings tools directly on the EXE, or open benchmark answer keys (`*_addresses.json`, `oracle.json`).\n\
- Only use the `sledgehammer-discover goals` commands below.\n\
- Every candidate proposal must cite verifiable evidence (`--source-ref` and `--summary`). Proposals only move a goal to `Lead` (or `Held` on conflict); only the maintainer can run `goals approve`.\n\
\n\
Workflow commands:\n\
1. List open goals:\n\
   `{bin} goals list --project \"{proj}\"`\n\
2. Read one goal's evidence packet & suggested anchors:\n\
   `{bin} goals brief --project \"{proj}\" --goal <goal_id>{redact_flag} --json`\n\
3. Search balanced anchors (API boundaries, RTTI, strings, registries, reflection):\n\
   `{bin} goals search --project \"{proj}\" --query <term_or_rva>{redact_flag} --json`\n\
4. Inspect a candidate function (callers, callees, globals, strings, static flow summary):\n\
   `{bin} goals inspect --project \"{proj}\" --rva <0xRVA>{exe_flag}{redact_flag} --json`\n\
5. Slice sibling struct fields on a function or RTTI class:\n\
   `{bin} goals struct-slice --project \"{proj}\" --rva <0xRVA> --base-reg 1{exe_flag}{redact_flag} --json`\n\
6. Propose a candidate locator (`Pending` -> `Lead` only) and verify it deterministically:\n\
   `{bin} goals propose --project \"{proj}\" --goal <goal_id> --kind function --rva <0xRVA> --sig '<signature_json>' --evidence-kind static_anchor --source-ref fn:0x<RVA> --summary \"<why>\" --json`\n\
   `{bin} goals verify --project \"{proj}\" --goal <goal_id>{exe_flag} --json`\n\
7. If a goal needs live gameplay confirmation, print its live check plan (or preview ready exports):\n\
   `{bin} goals plan --project \"{proj}\" --goal <goal_id>{exe_flag} --json`\n\
   `{bin} goals export-preview --project \"{proj}\" --json`\n\
\n\
Start by listing the goals, pick the highest-priority `pending` goal with strong static anchors, investigate it, and report verified `Lead` candidates ready for maintainer review."
    )
}

/// Redacts class and entry names inside a `live_registries` JSON payload.
pub fn redact_live_registries_value(value: &mut Value) {
    if let Some(groups) = value.get_mut("groups").and_then(Value::as_array_mut) {
        for g in groups {
            if let Some(obj) = g.as_object_mut() {
                if obj.get("class").is_some_and(Value::is_string) {
                    obj.insert("class".into(), json!("[redacted]"));
                }
                if let Some(entries) = obj.get_mut("entries").and_then(Value::as_array_mut) {
                    for e in entries {
                        if let Some(eo) = e.as_object_mut() {
                            eo.insert("name".into(), json!("[redacted]"));
                        }
                    }
                }
            }
        }
    }
}

/// Redacts function and RTTI class names inside a `live_hits` JSON payload.
pub fn redact_live_hits_value(value: &mut Value) {
    if let Some(hits) = value.get_mut("hits").and_then(Value::as_array_mut) {
        for hit in hits {
            if let Some(funcs) = hit.get_mut("functions").and_then(Value::as_array_mut) {
                for f in funcs {
                    if let Some(fo) = f.as_object_mut() {
                        if fo.get("name").is_some_and(Value::is_string) {
                            fo.insert("name".into(), json!("[redacted]"));
                        }
                    }
                }
            }
            if let Some(access) = hit.get_mut("access").and_then(Value::as_object_mut) {
                if access.get("class").is_some_and(Value::is_string) {
                    access.insert("class".into(), json!("[redacted]"));
                }
            }
        }
    }
}

/// Redacts game strings and RTTI class names embedded in a [`Goal`]'s candidate signatures or
/// `class:` evidence citations before returning it in `--redact` mode.
pub fn redact_goal_for_output(goal: &mut Goal) {
    if let Some(cand) = &mut goal.candidate {
        for sig in &mut cand.signatures {
            match sig {
                Signature::StringRef { string, .. } => *string = "[redacted]".to_owned(),
                Signature::VtableSlot { type_name, .. } => *type_name = "[redacted]".to_owned(),
                Signature::FieldDisp { string, .. } => {
                    if string.is_some() {
                        *string = Some("[redacted]".to_owned());
                    }
                }
                Signature::FieldInsn {
                    string, type_name, ..
                } => {
                    if string.is_some() {
                        *string = Some("[redacted]".to_owned());
                    }
                    if type_name.is_some() {
                        *type_name = Some("[redacted]".to_owned());
                    }
                }
                Signature::Pattern { .. } => {}
            }
        }
    }
    for ev in &mut goal.evidence {
        if ev.source_ref.starts_with("class:") {
            ev.source_ref = "class:[redacted]".to_owned();
        }
    }
}

/// Parses a hex (`0x...`) or decimal `u32` string.
#[must_use]
pub fn parse_hex_or_dec_u32(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

/// Parses a JSON number or hex/decimal string into an RVA (`u32`).
#[must_use]
pub fn parse_rva_value(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|u| u32::try_from(u).ok()),
        Value::String(s) => parse_hex_or_dec_u32(s),
        _ => None,
    }
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("{key} (non-empty string) is required"))
}

fn parse_rva_arg(args: &Value, key: &str) -> Result<u32, String> {
    args.get(key)
        .and_then(parse_rva_value)
        .ok_or_else(|| format!("{key} (hex RVA like 0x14200 or integer) is required"))
}

fn parse_target_kind(raw: &str) -> Result<TargetKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "function" | "fn" => Ok(TargetKind::Function),
        "data" | "global" => Ok(TargetKind::Data),
        "vtable" => Ok(TargetKind::Vtable),
        "field_offset" | "field" => Ok(TargetKind::FieldOffset),
        other => Err(format!("unknown target kind '{other}'")),
    }
}

const fn x64_reg_to_win64_param_index(reg: u8) -> Option<u32> {
    match reg {
        1 => Some(0), // RCX
        2 => Some(1), // RDX
        8 => Some(2), // R8
        9 => Some(3), // R9
        _ => None,
    }
}

fn fmt_signed_hex(off: i64) -> String {
    if off < 0 {
        format!("-0x{:X}", off.unsigned_abs())
    } else {
        format!("+0x{off:X}")
    }
}

fn preferred_api_categories_for_goal(goal: &Goal) -> &'static [ApiCategory] {
    let domain = goal.domain.to_ascii_lowercase();
    let text = format!("{} {}", goal.id, goal.title).to_ascii_lowercase();
    if domain.contains("render")
        || domain.contains("camera")
        || text.contains("render")
        || text.contains("frame")
        || text.contains("dxgi")
        || text.contains("present")
    {
        &[ApiCategory::Render]
    } else if domain.contains("asset")
        || domain.contains("save")
        || domain.contains("file")
        || text.contains("asset")
        || text.contains("save")
        || text.contains("load")
    {
        &[ApiCategory::FileIo]
    } else if domain.contains("input")
        || domain.contains("ui")
        || text.contains("pause")
        || text.contains("menu")
        || text.contains("input")
    {
        &[ApiCategory::Input, ApiCategory::WindowLifecycle]
    } else if domain.contains("audio") || text.contains("audio") || text.contains("sound") {
        &[ApiCategory::Audio]
    } else if domain.contains("net") || text.contains("network") || text.contains("socket") {
        &[ApiCategory::Network]
    } else {
        &[]
    }
}

fn primary_api_for_hit(hit: &crate::api_anchors::ApiAnchorHit) -> &str {
    hit.apis
        .iter()
        .find(|a| {
            a.split_once('!')
                .is_some_and(|(dll, sym)| classify_import(dll, sym) == hit.category)
        })
        .or_else(|| hit.apis.first())
        .map_or("api", String::as_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_anchors::ApiAnchorHit;
    use crate::goals::{GoalCatalog, StarterPackId};

    #[test]
    fn domain_mapping_routes_render_assets_and_ui_goals_to_matching_api_categories() {
        let mut catalog = GoalCatalog::new_with_defaults(&"aa".repeat(32), None).unwrap();
        catalog.add_starter_pack(StarterPackId::CoreFramework);
        assert_eq!(
            preferred_api_categories_for_goal(catalog.get("core.frame_tick").unwrap()),
            &[ApiCategory::Render]
        );
        assert_eq!(
            preferred_api_categories_for_goal(catalog.get("core.asset_loader").unwrap()),
            &[ApiCategory::FileIo]
        );
        assert_eq!(
            preferred_api_categories_for_goal(catalog.get("core.save_load").unwrap()),
            &[ApiCategory::FileIo]
        );
        assert_eq!(
            preferred_api_categories_for_goal(catalog.get("core.pause_menu").unwrap()),
            &[ApiCategory::Input, ApiCategory::WindowLifecycle]
        );

        let mixed = ApiAnchorHit {
            rva: Rva(0x1000),
            category: ApiCategory::Render,
            min_hops: 0,
            apis: vec![
                "kernel32.dll!LoadLibraryA".to_owned(),
                "sl.interposer.dll!slSetFeatureLoaded".to_owned(),
            ],
            path_to_api: Vec::new(),
            hub_capped: false,
        };
        assert_eq!(
            primary_api_for_hit(&mixed),
            "sl.interposer.dll!slSetFeatureLoaded"
        );
    }
}
