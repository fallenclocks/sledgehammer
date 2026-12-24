//! Shared offline Goal-Driven discovery operations for both the `sledgehammer-discover goals`
//! CLI and `sledgehammer-mcp --goals-project`.
//!
//! Keeping all offline query, inspection, static `struct_slice`, candidate proposal,
//! verification, live-check planning, export preview, redaction, and agent-prompt rendering
//! in one module ensures zero-config CLI agents (Claude Code, Codex, Antigravity) and MCP
//! clients share identical behavior, privacy controls, and hard exclusions.

mod focus;
mod members;
mod redaction;
mod replicate;

pub use focus::{companion_focus, validate_focus_question, CompanionGraph, InspectionIndex};
pub use replicate::ReplicationReport;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind, Register};
use serde_json::{json, Value};
use sledgehammer_scan::{
    sig::{RipOperand, Signature},
    BytePattern, HookPreference, PeImage, Rva, TargetKind,
};

use crate::approvals::{
    is_candidate_function, judge_catalog, load_approval_queue, read_replications,
    record_checked_replication_attempt, record_replication_attempt, submit_approval_request,
    ApprovalRequestKind, NewReplicationAttempt, ReplicationOutcome, ReplicationStrategy,
    RivalOption, SubmitApprovalRequest,
};
use crate::attest::{parse_untrusted, tool_names, Attestation};
use crate::goals::{
    open_or_init_project, save_to_project, validate_counterevidence, EvidenceItem, EvidenceKind,
    EvidenceStance, FieldValueType, Goal, GoalCandidate, GoalCatalog, GoalFieldSpec, GoalSource,
    GoalStatus, Playbook, GOALS_FILENAME,
};
use sledgehammer_index::{
    anchor_queue::{
        self, active_snapshot, parse_library_labels, AnchorQueueOptions, AnchorQueueReport,
        AnchorSignal,
    },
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
    flow::{self, Limits},
    ghidra::{self, DecompileOptions, DecompileReport, TargetRequest, ToolchainIdentity},
    live_registry::{LiveRegistriesReport, ValueKind},
    locator_review::{check_reach, same_function},
    module_index::ModuleIndex,
    naming::{file_sha256, is_placeholder_name},
    project::Project,
    reflection_scan::ReflectionScanReport,
    structure_v2::{FunctionHypothesis, FunctionStatus, StructureBatch, STRUCTURE_V2_SCHEMA},
    watch_observation::WatchpointObservationBatch,
};

/// Schema identifier for bounded clean-room `goals decompile` evidence receipts.
pub const DECOMPILE_RECEIPT_SCHEMA: &str = "sledgehammer.decompile-receipt/1";

/// Notice surfaced whenever local project names and referenced strings are enabled.
pub const LOCAL_CONTEXT_PRIVACY_NOTICE: &str = "Local dev context is ON: this server shares this project's RTTI class names, referenced strings, and registry names with your connected MCP client (which may transmit them to its cloud model provider). Start with --redact for counts and citations only. Raw EXE bytes, disassembly dumps, and benchmark answer keys are always excluded.";

/// Notice surfaced when `--redact` is active.
pub const REDACTED_PRIVACY_NOTICE: &str = "Redacted mode is ON (--redact): game strings, RTTI names, registry names, and field labels are masked; responses include structural counts, RVAs, citations and public goal IDs. Legacy custom IDs can contain title slugs. Raw EXE bytes, disassembly dumps, and benchmark answer keys are always excluded.";

/// Longest evidence ID `propose_candidate` takes, in characters (an ID like a run's).
const MAX_EVIDENCE_ID_CHARS: usize = 64;
/// Longest evidence `source_ref` `propose_candidate` takes (an approval's evidence ref).
const MAX_EVIDENCE_REF_CHARS: usize = 160;
/// Longest evidence summary `propose_candidate` takes (a counterevidence note's limit).
const MAX_EVIDENCE_SUMMARY_CHARS: usize = crate::goals::MAX_COUNTEREVIDENCE_CHARS;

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
    /// Optional managed toolchain directory overriding default Ghidra/JDK resolution.
    pub tools_dir: Option<PathBuf>,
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
            tools_dir: None,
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

/// A function's callers, its callees, and the globals it reads and writes, from the
/// index's call graph.
type GraphMaps = (
    BTreeMap<u32, Vec<u32>>,
    BTreeMap<u32, Vec<u32>>,
    BTreeMap<u32, Vec<u32>>,
    BTreeMap<u32, Vec<u32>>,
);

fn graph_maps(index: &ModuleIndex) -> GraphMaps {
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
    (
        callers_by_rva,
        callees_by_rva,
        globals_read_by_rva,
        globals_written_by_rva,
    )
}

/// Lazy reverse index powering `.text` neighborhood clustering and shared-global /
/// call-graph subsystem affinity in [`GoalWorkspace::function_inspect`].
struct NeighborhoodIndex {
    users_by_global: BTreeMap<u32, Vec<u32>>,
    classes_by_rva: BTreeMap<u32, BTreeSet<String>>,
}

impl NeighborhoodIndex {
    fn build(index: &ModuleIndex) -> Self {
        let mut users_map: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for &(fn_rva, global_rva) in &index.harvest.graph.globals {
            users_map.entry(global_rva).or_default().insert(fn_rva);
        }
        let users_by_global = users_map
            .into_iter()
            .map(|(g, users)| (g, users.into_iter().collect()))
            .collect();

        let mut classes_by_rva: BTreeMap<u32, BTreeSet<String>> = BTreeMap::new();
        for class in &index.harvest.catalog.classes {
            for vt in &class.vtables {
                for &slot_rva in &vt.slots {
                    classes_by_rva
                        .entry(slot_rva.0)
                        .or_default()
                        .insert(class.name.clone());
                }
            }
        }
        Self {
            users_by_global,
            classes_by_rva,
        }
    }
}

/// Loaded offline goal-discovery workspace over a verified Sledgehammer project.
pub struct GoalWorkspace {
    project_dir: PathBuf,
    exe_path: Option<PathBuf>,
    tools_dir: Option<PathBuf>,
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
    inspection: std::sync::OnceLock<InspectionIndex>,
    classes: std::sync::OnceLock<Result<sledgehammer_index::classes::Classes, String>>,
    neighborhood: std::sync::OnceLock<NeighborhoodIndex>,
    callers_by_rva: BTreeMap<u32, Vec<u32>>,
    callees_by_rva: BTreeMap<u32, Vec<u32>>,
    globals_read_by_rva: BTreeMap<u32, Vec<u32>>,
    globals_written_by_rva: BTreeMap<u32, Vec<u32>>,
}

struct ParsedDecompileArgs {
    exe_path: PathBuf,
    rva: u32,
    goal_id: Option<String>,
    target: TargetRequest,
    options: DecompileOptions,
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
        let library_labels = load_sidecar("library-matches.json")?
            .map(|b| parse_library_labels(&b))
            .transpose()?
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

        let (exe_bytes, exe_path, exe_name) = match &config.exe_path {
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
                let canonical = path.canonicalize().unwrap_or_else(|_| path.clone());
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default()
                    .to_owned();
                (Some(bytes), Some(canonical), name)
            }
            None => {
                let name = project
                    .sources
                    .iter()
                    .find(|s| s.sha256.as_deref() == Some(&project.main_sha256))
                    .and_then(|s| Path::new(&s.locator).file_name().and_then(|n| n.to_str()))
                    .unwrap_or_default()
                    .to_owned();
                (None, None, name)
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

        let (callers_by_rva, callees_by_rva, globals_read_by_rva, globals_written_by_rva) =
            graph_maps(&index);

        Ok(Self {
            project_dir,
            exe_path,
            tools_dir: config.tools_dir,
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
            inspection: std::sync::OnceLock::new(),
            classes: std::sync::OnceLock::new(),
            neighborhood: std::sync::OnceLock::new(),
            callers_by_rva,
            callees_by_rva,
            globals_read_by_rva,
            globals_written_by_rva,
        })
    }

    /// The harvest the workspace's index is built from: the file's own, or the one
    /// [`Self::use_harvest`] loaded.
    #[must_use]
    pub fn harvest(&self) -> &sledgehammer_index::live::Harvest {
        &self.index.harvest
    }

    /// Loads a harvest taken of the running game in place of the index's own, so the
    /// offline tools (`anchor_search`, `function_inspect`, `struct_slice`, the briefs)
    /// see the names and registries it holds. Only this open workspace changes: the
    /// project on disk is not touched. The caller merged it with the harvests before it.
    ///
    /// # Errors
    /// No `--exe` was given, the harvest is of another build or inconsistent, or the
    /// EXE no longer indexes.
    pub fn use_harvest(
        &mut self,
        harvest: sledgehammer_index::live::Harvest,
    ) -> Result<(), String> {
        let bytes = self
            .exe_bytes
            .as_deref()
            .ok_or("loading a harvest needs the game's EXE (--exe)")?;
        harvest.check(&self.build)?;
        let index = ModuleIndex::decode_with_harvest(bytes, harvest)?;
        if index.sha256 != self.build {
            return Err("the EXE does not match the project's build".to_owned());
        }
        let api_anchors = build_api_anchors(
            &index.harvest.catalog,
            &index.harvest.call_graph(),
            &AnchorOptions::default(),
        );
        let live_pack_refs: Vec<&PackRun> = self.live_packs.iter().collect();
        let live_reg_refs: Vec<&LiveRegistriesReport> = self.live_registries.iter().collect();
        let live_wp_refs: Vec<&WatchpointObservationBatch> = self.live_watchpoints.iter().collect();
        let (anchor_queue, _) = anchor_queue::build_anchor_queue(
            &anchor_queue::AnchorQueueInputs {
                index: &index,
                api_anchors: &api_anchors,
                reflection: self.reflection.as_ref(),
                disk_pack: self.disk_pack.as_ref(),
                live_pack_runs: &live_pack_refs,
                live_registries: &live_reg_refs,
                watchpoints: &live_wp_refs,
                library_labels: &self.library_labels,
                disk_coverage: None,
            },
            &AnchorQueueOptions::default(),
        );
        let (callers, callees, read, written) = graph_maps(&index);
        self.index = index;
        self.api_anchors = api_anchors;
        self.anchor_queue = anchor_queue;
        self.inspection = std::sync::OnceLock::new();
        self.neighborhood = std::sync::OnceLock::new();
        self.callers_by_rva = callers;
        self.callees_by_rva = callees;
        self.globals_read_by_rva = read;
        self.globals_written_by_rva = written;
        Ok(())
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

    /// Splits zero-copy access to loaded EXE bytes and [`Harvest`] from mutable access
    /// to [`GoalCatalog`] for in-process static type propagation.
    pub fn propagation_parts_mut(
        &mut self,
    ) -> Option<(&[u8], &sledgehammer_index::live::Harvest, &mut GoalCatalog)> {
        let bytes = self.exe_bytes.as_deref()?;
        Some((bytes, &self.index.harvest, &mut self.catalog))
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

    /// Returns the best available project label for `rva`, honoring `--redact` mode.
    #[must_use]
    pub fn label_for_rva(&self, rva: u32) -> Option<String> {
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

    /// Lists project goals with unambiguous 5-state status, dependency readiness, missing
    /// evidence, conflicts, and next check.
    ///
    /// # Errors
    /// Returns an error if `<project>/goals.json` cannot be reloaded.
    pub fn goals_list(&mut self, args: &Value, mode_label: &str) -> Result<Value, String> {
        self.reload_goals()?;
        let status_filter = args.get("status").and_then(Value::as_str);
        let playbook_filter = args.get("playbook").and_then(Value::as_str);
        let source_filter = args.get("source").and_then(Value::as_str);
        let ready_only = args
            .get("ready_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let topo_rank: BTreeMap<String, usize> = self
            .catalog
            .topological_order()
            .unwrap_or_else(|_| self.catalog.goals.iter().map(|g| g.id.clone()).collect())
            .into_iter()
            .enumerate()
            .map(|(i, id)| (id, i))
            .collect();

        let mut matching: Vec<(&Goal, crate::goals::GoalAssessment, usize)> = self
            .catalog
            .goals
            .iter()
            .enumerate()
            .filter(|(_, g)| status_filter.is_none_or(|s| g.status.as_str() == s))
            .filter(|(_, g)| playbook_filter.is_none_or(|p| g.playbook.as_str() == p))
            .filter(|(_, g)| source_filter.is_none_or(|s| g.source.kind_name() == s))
            .filter_map(|(idx, g)| {
                let assess = self.catalog.assess(g);
                if ready_only && !assess.blocked_by.is_empty() {
                    return None;
                }
                let rank = topo_rank.get(&g.id).copied().unwrap_or(idx);
                Some((g, assess, rank))
            })
            .collect();

        // Keep unblocked goals ahead of blocked ones while preserving topological & source priority.
        matching.sort_by_key(|(_, assess, rank)| (!assess.blocked_by.is_empty(), *rank));

        let goals: Vec<Value> = matching
            .into_iter()
            .map(|(g, assess, _)| {
                if self.redact {
                    return redaction::list_item(g, &assess);
                }
                let counterevidence = g.candidate.as_ref().and_then(|c| c.counterevidence.as_deref());
                json!({
                    "id": g.id,
                    "title": g.title,
                    "description": g.description,
                    "domain": g.domain,
                    "kind": g.kind.as_str(),
                    "source": g.source.kind_name(),
                    "playbook": g.playbook.as_str(),
                    "status": g.status.as_str(),
                    "depends_on": g.depends_on,
                    "blocked_by": assess.blocked_by,
                    "unblocks": assess.unblocks,
                    "ready": assess.blocked_by.is_empty(),
                    "candidate_rva": g.candidate.as_ref().and_then(|c| c.rva).map(|v| format!("0x{v:X}")),
                    "signatures": g.candidate.as_ref().map_or(0, |c| c.signatures.len()),
                    "counterevidence": counterevidence,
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
            "live_refused_reason": self.probes_refused.as_deref().map(|r| if self.redact { "[redacted]" } else { r }),
            "counts": self.catalog.counts(),
            "goals": goals,
        }))
    }

    /// Returns the full cited evidence packet, prerequisite states, and playbook-matched anchor
    /// suggestions for one goal.
    ///
    /// # Errors
    /// Returns an error if `goal_id` is missing or unknown.
    pub fn goal_brief(&mut self, args: &Value) -> Result<Value, String> {
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?;
        let goal = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
            .clone();
        let assess = self.catalog.assess(&goal);
        let prerequisites: Vec<Value> = goal
            .depends_on
            .iter()
            .filter_map(|dep_id| {
                let dep = self.catalog.get(dep_id)?;
                let dep_assess = self.catalog.assess(dep);
                Some(json!({
                    "id": dep.id,
                    "status": dep.status.as_str(),
                    "kind": dep.kind.as_str(),
                    "candidate_rva": dep.candidate.as_ref().and_then(|c| c.rva).map(|v| format!("0x{v:X}")),
                    "verified": dep_assess.locator_verified_on_build,
                }))
            })
            .collect();
        let suggested_anchors = self.suggested_anchors_for_goal(&goal, 8);

        if self.redact {
            let public = redaction::brief_goal(&goal);
            let select = |stance| {
                goal.evidence
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| e.stance == stance)
                    .map(|(i, _)| &public["evidence"][i])
                    .collect::<Vec<_>>()
            };
            return Ok(json!({
                "build": self.build, "revision": self.revision, "redacted": true,
                "goal": public, "depends_on": goal.depends_on,
                "blocked_by": assess.blocked_by, "unblocks": assess.unblocks,
                "prerequisites": prerequisites, "assessment": redaction::assessment(&goal, &assess),
                "supporting_evidence": select(EvidenceStance::Supporting),
                "contradictory_evidence": select(EvidenceStance::Contradictory),
                "suggested_anchors": suggested_anchors,
            }));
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
            "depends_on": goal.depends_on,
            "blocked_by": assess.blocked_by,
            "unblocks": assess.unblocks,
            "prerequisites": prerequisites,
            "assessment": assess,
            "supporting_evidence": supporting,
            "contradictory_evidence": contradictory,
            "suggested_anchors": suggested_anchors,
        }))
    }

    fn suggested_anchors_for_goal(&self, goal: &Goal, limit: usize) -> Vec<Value> {
        let mut out = Vec::new();
        let mut seen_rvas: BTreeSet<u32> = BTreeSet::new();
        if let Some(hints) = self.focus_anchors(goal, limit) {
            if !hints.is_empty()
                || !matches!(goal.id.as_str(), "core.frame_tick" | "core.pause_menu")
            {
                return hints;
            }
        }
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
                let apis = redaction::api_labels(&hit.apis, self.redact);
                if let Some(ref q) = query_lower {
                    let rva_match = query_rva == Some(hit.rva.0);
                    let api_match = apis.iter().any(|a| a.to_ascii_lowercase().contains(q))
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
                        "apis": apis,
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

        let inspection = self
            .inspection
            .get_or_init(|| InspectionIndex::new(&self.index));
        let raw_strings = inspection.strings(&self.index, rva);
        let globals = self
            .globals_read_by_rva
            .get(&rva)
            .into_iter()
            .chain(self.globals_written_by_rva.get(&rva))
            .flatten()
            .copied();
        let strings = if self.redact {
            json!({ "count": raw_strings.count(), "redacted": true })
        } else {
            json!(raw_strings.take(24).collect::<Vec<_>>())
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
                    "apis": redaction::api_labels(&a.apis, self.redact),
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
                "issues": (!self.redact).then_some(&report.issues),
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
                    "id": self.redact_text(&o.id),
                    "insn_rva": format!("0x{:X}", o.insn_rva),
                    "offset": format!("0x{:X}", o.offset),
                    "width": o.width,
                    "access": o.access,
                    "hit_count": o.hit_count,
                    "owner_class": o.owner_class.as_deref().map(|c| self.redact_text(c)),
                })
            })
            .collect();

        let neighborhood = self
            .neighborhood
            .get_or_init(|| NeighborhoodIndex::build(&self.index));
        let code_neighbors = self.compute_code_neighbors(rva, inspection, neighborhood);
        let related_functions = self.compute_related_functions(rva, neighborhood);

        Ok(json!({
            "build": self.build,
            "rva": format!("0x{rva:X}"),
            "source_ref": format!("fn:0x{rva:08X}"),
            "redacted": self.redact,
            "indexed": indexed.is_some(),
            "origins": indexed.map(|f| &f.origins),
            "label": self.label_for_rva(rva),
            "middleware": self.library_labels.contains_key(&rva),
            "structural_context": inspection.context(&self.index, rva, globals),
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
            "code_neighbors": code_neighbors,
            "related_functions": related_functions,
        }))
    }

    fn all_globals_of(&self, rva: u32) -> BTreeSet<u32> {
        self.globals_read_by_rva
            .get(&rva)
            .into_iter()
            .chain(self.globals_written_by_rva.get(&rva))
            .flatten()
            .copied()
            .collect()
    }

    fn all_call_peers_of(&self, rva: u32) -> BTreeSet<u32> {
        self.callers_by_rva
            .get(&rva)
            .into_iter()
            .chain(self.callees_by_rva.get(&rva))
            .flatten()
            .copied()
            .collect()
    }

    /// Physical `.text` / translation-unit neighbors (`±6` adjacent indexed functions within
    /// 64 KiB) scored by class, shared-global, shared-call-peer, and byte-proximity cohesion.
    fn compute_code_neighbors(
        &self,
        rva: u32,
        inspection: &InspectionIndex,
        neighborhood: &NeighborhoodIndex,
    ) -> Vec<Value> {
        use std::ops::Bound::{Excluded, Unbounded};
        const HALF_WINDOW: usize = 6;
        const MAX_BYTE_GAP: i64 = 0x10_000;

        let target_globals = self.all_globals_of(rva);
        let target_peers = self.all_call_peers_of(rva);
        let target_classes = neighborhood.classes_by_rva.get(&rva);

        let mut before: Vec<(i32, u32)> = self
            .index
            .functions
            .range(..Rva(rva))
            .rev()
            .take(HALF_WINDOW)
            .enumerate()
            .map(|(i, (k, _))| (-((i + 1) as i32), k.0))
            .collect();
        before.reverse();

        let after: Vec<(i32, u32)> = self
            .index
            .functions
            .range((Excluded(Rva(rva)), Unbounded))
            .take(HALF_WINDOW)
            .enumerate()
            .map(|(i, (k, _))| ((i + 1) as i32, k.0))
            .collect();

        let mut out = Vec::new();
        for (slot_offset, n_rva) in before.into_iter().chain(after) {
            let delta_bytes = i64::from(n_rva) - i64::from(rva);
            if delta_bytes.abs() > MAX_BYTE_GAP {
                continue;
            }
            let n_globals = self.all_globals_of(n_rva);
            let shared_globals = target_globals.intersection(&n_globals).count();
            let n_peers = self.all_call_peers_of(n_rva);
            let shared_call_peers = target_peers.intersection(&n_peers).count();
            let same_class = target_classes
                .zip(neighborhood.classes_by_rva.get(&n_rva))
                .is_some_and(|(a, b)| !a.is_disjoint(b));
            let proximity = 1.0 / (1.0 + (delta_bytes.abs() as f64 / 4096.0));
            let cohesion = (if same_class { 3.0 } else { 0.0 })
                + (shared_globals as f64 * 2.0).min(6.0)
                + (shared_call_peers as f64 * 1.5).min(4.5)
                + proximity;
            let cohesion = (cohesion * 100.0).round() / 100.0;

            let n_strings: Vec<&str> = inspection.strings(&self.index, n_rva).collect();
            let mut item = json!({
                "rva": format!("0x{n_rva:X}"),
                "delta_bytes": delta_bytes,
                "slot_offset": slot_offset,
                "label": self.label_for_rva(n_rva),
                "middleware": self.library_labels.contains_key(&n_rva),
                "shared_globals": shared_globals,
                "shared_call_peers": shared_call_peers,
                "same_class": same_class,
                "cohesion": cohesion,
                "string_count": n_strings.len(),
            });
            if !self.redact && !n_strings.is_empty() {
                item["sample_strings"] = json!(n_strings.into_iter().take(3).collect::<Vec<_>>());
            }
            out.push(item);
        }
        out
    }

    /// Cross-binary subsystem peers ranked by inverse-degree weighted shared-global,
    /// co-callee, co-caller, and same-class affinity (skipping mega-hubs with degree > 64).
    fn compute_related_functions(&self, rva: u32, neighborhood: &NeighborhoodIndex) -> Vec<Value> {
        const MAX_HUB_DEGREE: usize = 64;
        const MAX_RESULTS: usize = 12;

        #[derive(Default)]
        struct Acc {
            score: f64,
            shared_globals: usize,
            shared_callees: usize,
            shared_callers: usize,
            same_class: bool,
        }

        let mut accs: BTreeMap<u32, Acc> = BTreeMap::new();
        let target_globals = self.all_globals_of(rva);
        for g in target_globals {
            if let Some(users) = neighborhood.users_by_global.get(&g) {
                let deg = users.len();
                if deg > 1 && deg <= MAX_HUB_DEGREE {
                    let w = 2.0 / ((2 + deg) as f64).ln();
                    for &u in users {
                        if u == rva || self.library_labels.contains_key(&u) {
                            continue;
                        }
                        let e = accs.entry(u).or_default();
                        e.score += w;
                        e.shared_globals += 1;
                    }
                }
            }
        }

        if let Some(callees) = self.callees_by_rva.get(&rva) {
            let uniq: BTreeSet<u32> = callees.iter().copied().collect();
            for c in uniq {
                if let Some(co_callers) = self.callers_by_rva.get(&c) {
                    let deg = co_callers.len();
                    if deg > 1 && deg <= MAX_HUB_DEGREE {
                        let w = 1.0 / ((2 + deg) as f64).ln();
                        let uniq_u: BTreeSet<u32> = co_callers.iter().copied().collect();
                        for u in uniq_u {
                            if u == rva || self.library_labels.contains_key(&u) {
                                continue;
                            }
                            let e = accs.entry(u).or_default();
                            e.score += w;
                            e.shared_callees += 1;
                        }
                    }
                }
            }
        }

        if let Some(callers) = self.callers_by_rva.get(&rva) {
            let uniq: BTreeSet<u32> = callers.iter().copied().collect();
            for p in uniq {
                if let Some(co_callees) = self.callees_by_rva.get(&p) {
                    let deg = co_callees.len();
                    if deg > 1 && deg <= MAX_HUB_DEGREE {
                        let w = 1.0 / ((2 + deg) as f64).ln();
                        let uniq_u: BTreeSet<u32> = co_callees.iter().copied().collect();
                        for u in uniq_u {
                            if u == rva || self.library_labels.contains_key(&u) {
                                continue;
                            }
                            let e = accs.entry(u).or_default();
                            e.score += w;
                            e.shared_callers += 1;
                        }
                    }
                }
            }
        }

        if let Some(target_classes) = neighborhood.classes_by_rva.get(&rva) {
            for (&u, e) in &mut accs {
                if neighborhood
                    .classes_by_rva
                    .get(&u)
                    .is_some_and(|c| !target_classes.is_disjoint(c))
                {
                    e.same_class = true;
                    e.score += 1.5;
                }
            }
        }

        let mut ranked: Vec<(u32, Acc)> = accs.into_iter().collect();
        ranked.sort_by(|(a_rva, a), (b_rva, b)| {
            b.score.total_cmp(&a.score).then_with(|| a_rva.cmp(b_rva))
        });
        ranked
            .into_iter()
            .take(MAX_RESULTS)
            .map(|(u, a)| {
                json!({
                    "rva": format!("0x{u:X}"),
                    "label": self.label_for_rva(u),
                    "score": (a.score * 100.0).round() / 100.0,
                    "shared_globals": a.shared_globals,
                    "shared_callees": a.shared_callees,
                    "shared_callers": a.shared_callers,
                    "same_class": a.same_class,
                    "delta_bytes": i64::from(u) - i64::from(rva),
                })
            })
            .collect()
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

    /// Runs bounded, cached targeted Ghidra SSA P-Code extraction (`sledgehammer.structure/2`,
    /// `-noanalysis` by default, zero C output) for one function RVA and emits a clean-room
    /// `sledgehammer.decompile-receipt/1` evidence receipt.
    ///
    /// When `goal_id` is supplied and extraction succeeds (`status == "ok"`), attaches a static
    /// [`EvidenceKind::GhidraPcode`] citation (`structure_v2:0x<RVA>`) to that goal in
    /// `<project>/goals.json` without changing its lifecycle status.
    ///
    /// # Errors
    /// Fails closed if `--exe` was not supplied, `rva` or options are invalid, `goal_id` is
    /// unknown, the Ghidra/JDK toolchain is unavailable, or Ghidra extraction/validation fails.
    pub fn decompile_target(&mut self, args: &Value) -> Result<Value, String> {
        let parsed = self.parse_decompile_args(args)?;
        let report = ghidra::run_cached(
            &self.project_dir,
            &parsed.exe_path,
            std::slice::from_ref(&parsed.target),
            &parsed.options,
        )?;
        self.finalize_decompile_receipt(&parsed, report)
    }

    /// Same as [`Self::decompile_target`], using a caller-supplied executor closure for
    /// deterministic offline tests of cold runs, warm cache hits, redaction, and receipt hashing.
    ///
    /// # Errors
    /// Same error conditions as [`Self::decompile_target`].
    pub fn decompile_target_with_executor<F>(
        &mut self,
        args: &Value,
        identity: &ToolchainIdentity,
        executor: F,
    ) -> Result<Value, String>
    where
        F: FnMut(
            &[TargetRequest],
            &DecompileOptions,
            &ToolchainIdentity,
        ) -> Result<StructureBatch, String>,
    {
        let parsed = self.parse_decompile_args(args)?;
        let report = ghidra::run_cached_with_executor(
            &self.project_dir,
            &parsed.exe_path,
            std::slice::from_ref(&parsed.target),
            &parsed.options,
            identity,
            executor,
        )?;
        self.finalize_decompile_receipt(&parsed, report)
    }

    fn parse_decompile_args(&mut self, args: &Value) -> Result<ParsedDecompileArgs, String> {
        self.reload_goals()?;
        let exe_path = self
            .exe_path
            .clone()
            .ok_or("decompile_target requires --exe <game.exe> matching the project build")?;
        let rva = parse_rva_arg(args, "rva")?;
        let goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if let Some(ref id) = goal_id {
            if self.catalog.get(id).is_none() {
                return Err(format!("unknown goal '{id}'"));
            }
        }
        let analysis_mode = args
            .get("analysis_mode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(ghidra::DEFAULT_ANALYSIS_MODE)
            .to_owned();
        let timeout_secs = match args.get("timeout_secs") {
            None | Some(Value::Null) => 30u32,
            Some(v) => {
                let raw = v
                    .as_u64()
                    .ok_or("timeout_secs must be a positive integer")?;
                u32::try_from(raw).map_err(|_| "timeout_secs exceeds u32 range")?
            }
        };
        let use_cache = args
            .get("use_cache")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let tools_dir = args
            .get("tools_dir")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| self.tools_dir.clone());

        let mut type_hints: BTreeMap<u32, String> = BTreeMap::new();
        if let Some(hints_val) = args.get("type_hints") {
            if !hints_val.is_null() {
                let obj = hints_val.as_object().ok_or(
                    "type_hints must be an object mapping param index strings to type names",
                )?;
                for (k, v) in obj {
                    let idx: u32 = k
                        .parse()
                        .map_err(|_| format!("invalid type_hints parameter index '{k}'"))?;
                    let name = v
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            format!("type_hints['{k}'] must be a non-empty type name string")
                        })?;
                    if name.chars().any(char::is_control) {
                        return Err(format!(
                            "type_hints['{k}'] must not contain control characters"
                        ));
                    }
                    type_hints.insert(idx, name.to_owned());
                }
            }
        }

        let options = DecompileOptions {
            decompile_timeout_secs: timeout_secs,
            batch_timeout_secs: u64::from(timeout_secs).saturating_add(60).max(120),
            max_functions: 1,
            analysis_mode,
            use_cache,
            tools_dir,
            exporter_override: None,
        };
        options.validate()?;

        Ok(ParsedDecompileArgs {
            exe_path,
            rva,
            goal_id,
            target: TargetRequest::with_hints(rva, type_hints),
            options,
        })
    }

    fn finalize_decompile_receipt(
        &mut self,
        parsed: &ParsedDecompileArgs,
        report: DecompileReport,
    ) -> Result<Value, String> {
        let func: &FunctionHypothesis = report
            .batch
            .functions
            .iter()
            .find(|f| f.entry_rva == parsed.rva)
            .ok_or_else(|| {
                format!(
                    "structure/2 batch did not include requested function 0x{:X}",
                    parsed.rva
                )
            })?;

        let receipt_bytes =
            serde_json::to_vec(func).map_err(|e| format!("decompile receipt: {e}"))?;
        let receipt_sha256 = file_sha256(&receipt_bytes);
        let cache_path = report.cache_path.as_deref().map(|p| {
            p.strip_prefix(&self.project_dir)
                .map(|rel| rel.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| format!("structure/v2/{}.json", report.cache_key))
        });

        let signature_summary = func.signature.as_ref().map(|sig| {
            json!({
                "calling_convention": sig.calling_convention,
                "param_count": sig.param_count,
                "params": sig.params.iter().take(16).map(|p| json!({
                    "index": p.index,
                    "storage": p.storage,
                    "size": p.size,
                    "kind": p.kind,
                })).collect::<Vec<_>>(),
                "return_storage": sig.return_storage,
                "return_size": sig.return_size,
                "return_kind": sig.return_kind,
                "mutates_memory": sig.mutates_memory,
            })
        });

        let field_accesses: Vec<Value> = func
            .sites
            .iter()
            .take(32)
            .map(|site| {
                json!({
                    "site_rva": format!("0x{:X}", site.site_rva),
                    "access": site.access,
                    "width": site.width,
                    "value_kind": site.value_kind,
                    "owner": {
                        "kind": site.owner.kind,
                        "index": site.owner.index,
                        "global_rva": site.owner.global_rva.map(|g| format!("0x{g:X}")),
                        "type_name": site.owner.type_name.as_deref().map(|t| self.redact_text(t)),
                        "evidence": (!self.redact).then_some(&site.owner.evidence),
                    },
                    "deref_path": site.deref_path,
                    "offset": site.offset,
                    "offset_hex": fmt_signed_hex(site.offset),
                    "indexed": site.indexed,
                    "alternatives_count": site.alternatives.len(),
                    "limitations": (!self.redact).then_some(&site.limitations),
                })
            })
            .collect();

        let calls: Vec<Value> = func
            .calls
            .iter()
            .take(32)
            .map(|call| {
                json!({
                    "site_rva": format!("0x{:X}", call.site_rva),
                    "callee_rva": call.callee_rva.map(|r| format!("0x{r:X}")),
                    "callee_label": call.callee_rva.and_then(|r| self.label_for_rva(r)),
                    "indirect": call.indirect,
                    "arg_flows": call.arg_flows.iter().take(8).map(|af| json!({
                        "arg_index": af.arg_index,
                        "source_kind": (!self.redact).then_some(&af.source_kind),
                        "param_index": af.param_index,
                        "global_rva": af.global_rva.map(|g| format!("0x{g:X}")),
                        "deref_path": af.deref_path,
                        "offset": af.offset,
                        "is_deref": af.is_deref,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();

        let function_summary = json!({
            "entry_rva": format!("0x{:X}", func.entry_rva),
            "label": self.label_for_rva(func.entry_rva),
            "status": func.status,
            "reason": func.reason.as_deref().map(|r| if self.redact { "[redacted]".to_owned() } else { r.to_owned() }),
            "decompile_ms": func.decompile_ms,
            "signature": (!self.redact).then_some(&signature_summary),
            "field_access_count": func.sites.len(),
            "field_accesses": field_accesses,
            "call_count": func.calls.len(),
            "calls": calls,
            "limitations": (!self.redact).then_some(&func.limitations),
        });

        let cache_hit = report.cache_hits > 0 && report.executed == 0;
        // A receipt attaches to a goal only as a check of its current candidate: the candidate
        // itself or the function that holds a field-offset candidate.
        let not_the_candidate = parsed.goal_id.as_ref().and_then(|gid| {
            let goal = self.catalog.get(gid)?;
            if is_candidate_function(goal, parsed.rva) {
                return None;
            }
            Some(match goal.candidate.as_ref() {
                None => format!(
                    "goal '{gid}' has no candidate yet; a decompile attaches only to the candidate it checked"
                ),
                Some(c) => format!(
                    "0x{:X} is not goal '{gid}''s candidate ({}) or the function that holds it ({}); a decompile attaches only to the candidate it checked",
                    parsed.rva,
                    c.rva.map_or_else(|| "none".to_owned(), |r| format!("0x{r:X}")),
                    c.fn_rva.map_or_else(|| "none".to_owned(), |r| format!("0x{r:X}")),
                ),
            })
        });
        let goal_attachment = if let Some(ref gid) = parsed.goal_id {
            if let Some(reason) = not_the_candidate {
                Some(json!({
                    "goal_id": gid,
                    "attached": false,
                    "reason": reason,
                }))
            } else if func.status == FunctionStatus::Ok {
                let param_count = func.signature.as_ref().map_or(0, |s| s.param_count);
                let evidence_id = format!("pcode:0x{:08X}", parsed.rva);
                let source_ref = format!("structure_v2:0x{:08X}", parsed.rva);
                let summary = format!(
                    "Cached Ghidra P-Code ({}, {}): {} param(s), {} field access(es), {} call(s), receipt {}.",
                    report.batch.settings.analysis_mode,
                    if cache_hit { "cache hit" } else { "fresh" },
                    param_count,
                    func.sites.len(),
                    func.calls.len(),
                    &receipt_sha256[..12],
                );
                // This code path ran the decompile, so it attests the receipt itself.
                let attested_by =
                    Attestation::tool(tool_names::DECOMPILE, env!("CARGO_PKG_VERSION"))?;
                let target_value = self
                    .catalog
                    .get(gid)
                    .and_then(|g| g.candidate.as_ref())
                    .and_then(|c| c.rva)
                    .or(Some(parsed.rva));
                let ev_item = EvidenceItem {
                    id: evidence_id.clone(),
                    kind: EvidenceKind::GhidraPcode,
                    stance: EvidenceStance::Supporting,
                    summary,
                    source_ref: source_ref.clone(),
                    build: self.build.clone(),
                    project_revision: Some(self.revision.clone()),
                    target_value,
                    stale: false,
                    attested_by: Some(attested_by.clone()),
                };
                self.catalog.record_static_evidence(gid, ev_item)?;
                self.save_goals()?;
                let _ = record_checked_replication_attempt(
                    &self.project_dir,
                    NewReplicationAttempt {
                        goal_id: gid.clone(),
                        strategy: ReplicationStrategy::GhidraPcode,
                        hypothesis: format!(
                            "Targeted Ghidra SSA P-Code at 0x{:X} should confirm parameter count and field/call structure.",
                            parsed.rva
                        ),
                        command: format!("goals decompile --rva 0x{:X} --goal {gid}", parsed.rva),
                        outcome: ReplicationOutcome::Confirmed,
                        summary: format!(
                            "Verified P-Code structure receipt {}: {} param(s), {} field site(s), {} call(s).",
                            &receipt_sha256[..12],
                            param_count,
                            func.sites.len(),
                            func.calls.len()
                        ),
                        evidence_refs: vec![source_ref.clone()],
                        suggested_human_test: None,
                        attested_by,
                    },
                    parsed.rva,
                );
                Some(json!({
                    "goal_id": gid,
                    "attached": true,
                    "evidence_id": evidence_id,
                    "evidence_kind": "ghidra_pcode",
                    "source_ref": source_ref,
                }))
            } else {
                Some(json!({
                    "goal_id": gid,
                    "attached": false,
                    "reason": format!("decompile status was {:?}; only status 'ok' attaches evidence", func.status),
                }))
            }
        } else {
            None
        };

        Ok(json!({
            "schema": DECOMPILE_RECEIPT_SCHEMA,
            "structure_schema": STRUCTURE_V2_SCHEMA,
            "build": self.build,
            "revision": self.revision,
            "rva": format!("0x{:X}", parsed.rva),
            "analysis_mode": (!self.redact).then_some(&report.batch.settings.analysis_mode),
            "c_output": false,
            "cache_hit": cache_hit,
            "executed": report.executed > 0,
            "cache_key": report.cache_key,
            "cache_path": (!self.redact).then_some(&cache_path),
            "receipt_sha256": receipt_sha256,
            "provider": (!self.redact).then_some(&report.batch.provider),
            "tool_version": (!self.redact).then_some(&report.batch.tool_version),
            "status": func.status,
            "redacted": self.redact,
            "function_summary": function_summary,
            "goal_attachment": goal_attachment,
        }))
    }

    /// Attaches a candidate locator + cited evidence to a goal in `<project>/goals.json`.
    /// Moves `Pending` -> `Lead` only (auto-holds on conflict; rejects forged live evidence kinds).
    ///
    /// Every cited item is attested `caller`: the CLI's `--by` label (`person:cli` by default)
    /// or the MCP client's `agent:` label. A proposal is the caller's claim, so its items are
    /// asserted roads until tool code checks them.
    ///
    /// # Errors
    /// Returns an error if arguments are invalid (an `rva` or `fn_rva` that is not an RVA, an
    /// evidence ID, `source_ref` or summary over 64, 160 or 600 characters), evidence is empty,
    /// live evidence is forged, `caller` is a `tool:` or `model:` label, an `attested_by` /
    /// `recorded_by` argument names anyone but `caller` (`tool:`, `auto:` and `model:` always
    /// refused), or the goal cannot be updated/saved.
    pub fn propose_candidate(
        &mut self,
        args: &Value,
        caller: &Attestation,
    ) -> Result<Value, String> {
        let caller = caller_attestation(caller, args, "propose_candidate")?;
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?;
        let existing = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
        let existing_kind = existing.kind;
        let existing_items: BTreeMap<String, EvidenceItem> = existing
            .evidence
            .iter()
            .map(|e| (e.id.clone(), e.clone()))
            .collect();
        let kind = match args.get("kind").and_then(Value::as_str) {
            Some(raw) => parse_target_kind(raw)?,
            None => existing_kind,
        };
        let rva = optional_rva_arg(args, "rva")?;
        let fn_rva = optional_rva_arg(args, "fn_rva")?;
        let auto_sig_opt = args.get("auto_sig").and_then(Value::as_bool);
        let repair_string_refs = args
            .get("repair_string_refs")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut signatures: Vec<Signature> = match args.get("signatures") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => {
                serde_json::from_value(v.clone()).map_err(|e| format!("invalid signatures: {e}"))?
            }
        };
        let mut contract = args
            .get("contract")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let field_spec: Option<GoalFieldSpec> = match args.get("field_spec") {
            Some(v) if !v.is_null() => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| format!("invalid field_spec: {e}"))?,
            ),
            _ => match (
                args.get("field_owner").and_then(Value::as_str),
                args.get("field_type").and_then(Value::as_str),
            ) {
                (Some(owner), Some(ty)) => {
                    let owner = owner.trim();
                    if owner.is_empty() {
                        return Err("field_owner must not be empty".into());
                    }
                    Some(GoalFieldSpec {
                        owner: owner.to_owned(),
                        value_type: FieldValueType::parse(ty)?,
                    })
                }
                (Some(_), None) => {
                    return Err("field_owner requires field_type (i8|u8|i16|u16|i32|u32|i64|u64|f32|f64|bool|ptr)".into());
                }
                (None, Some(_)) => {
                    return Err("field_type requires field_owner (struct/class name)".into());
                }
                (None, None) => None,
            },
        };
        if let Some(ref fs) = field_spec {
            if kind != TargetKind::FieldOffset {
                return Err(format!(
                    "field_spec / field_owner / field_type can only be set on field_offset goals (got '{}')",
                    kind.as_str()
                ));
            }
            if contract.is_none() {
                if let Some(off) = rva {
                    let width_tag = match fs.value_type.size() {
                        1 => "u8",
                        2 => "u16",
                        8 => "u64",
                        _ => "u32",
                    };
                    let clean_owner: String = fs
                        .owner
                        .chars()
                        .filter(|c| !matches!(c, '+' | ':' | '\n' | '\r'))
                        .collect();
                    contract = Some(format!("{clean_owner}+0x{off:X}:{width_tag}"));
                }
            }
        }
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

        let raw_counterevidence = args.get("counterevidence").and_then(Value::as_str).ok_or(
            "counterevidence (non-trivial rival candidate check or falsification note) is required",
        )?;
        let counterevidence = validate_counterevidence(raw_counterevidence)
            .map_err(|e| format!("propose_candidate counterevidence rejected: {e}"))?;

        let raw_ev = args
            .get("evidence")
            .and_then(Value::as_array)
            .ok_or("evidence (non-empty array of cited facts) is required")?;
        if raw_ev.is_empty() {
            return Err("propose_candidate requires at least one cited evidence item".into());
        }

        let mut evidence_items = Vec::with_capacity(raw_ev.len());
        let mut named_ids = BTreeSet::new();
        for (i, item) in raw_ev.iter().enumerate() {
            let kind_str = item
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("ai_proposal");
            let ev_kind = match kind_str {
                "ai_proposal" => EvidenceKind::AiProposal,
                "static_anchor" => EvidenceKind::StaticAnchor,
                "ghidra_pcode" => EvidenceKind::GhidraPcode,
                "engine_pack_disk" => EvidenceKind::EnginePackDisk,
                other => {
                    return Err(format!(
                        "propose_candidate cannot forge live evidence kind '{other}' (use ai_proposal, static_anchor, ghidra_pcode, or engine_pack_disk)"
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
            let named = match item.get("id") {
                None | Some(Value::Null) => None,
                Some(Value::String(named)) => Some(named.clone()),
                Some(_) => return Err(format!("evidence[{i}] id must be a string")),
            };
            if let Some(named) = &named {
                if !named_ids.insert(named.clone()) {
                    return Err(format!(
                        "evidence[{i}] id '{named}' appears twice in this proposal"
                    ));
                }
            }
            let id = named.clone().unwrap_or_else(|| format!("prop-{}", i + 1));
            for (field, text, max) in [
                ("id", id.as_str(), MAX_EVIDENCE_ID_CHARS),
                ("source_ref", source_ref, MAX_EVIDENCE_REF_CHARS),
                ("summary", summary, MAX_EVIDENCE_SUMMARY_CHARS),
            ] {
                let n = text.chars().count();
                if n > max {
                    return Err(format!(
                        "evidence[{i}] {field} is too long ({n} chars, maximum {max})"
                    ));
                }
            }
            let attested_by = caller_attestation(&caller, item, &format!("evidence[{i}]"))?;
            let new_item = EvidenceItem {
                id,
                kind: ev_kind,
                stance: EvidenceStance::Supporting,
                summary: summary.to_owned(),
                source_ref: source_ref.to_owned(),
                build: self.build.clone(),
                project_revision: Some(self.revision.clone()),
                target_value: rva,
                stale: false,
                attested_by: Some(attested_by),
            };
            // An ID the caller names must be new: a proposal adds evidence and never
            // replaces an item on the goal (a tool's check, a contradiction, anyone's
            // citation). The one exception is the very item already there, as when a call
            // cut before its journal line ends runs again: that replaces nothing.
            if let Some(named) = &named {
                if existing_items
                    .get(named)
                    .is_some_and(|old| *old != new_item)
                {
                    return Err(format!(
                        "evidence[{i}] id '{named}' is already on goal '{goal_id}'; a proposal never replaces evidence, so give the item an ID of its own (or leave id out)"
                    ));
                }
            }
            evidence_items.push(new_item);
        }

        let mut auto_synthesized = false;
        if auto_sig_opt == Some(true) {
            let Some(bytes) = self.exe_bytes.as_deref() else {
                return Err("auto_sig requires --exe <game.exe> matching the project build".into());
            };
            let Some(target_rva) = rva else {
                return Err("auto_sig requires rva (hex RVA or field offset)".into());
            };
            let img = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
            signatures = synthesize_candidate_signatures(
                &img,
                Some(&self.index),
                kind,
                target_rva,
                fn_rva,
                &evidence_items,
                &signatures,
            )?;
            auto_synthesized = true;
        } else if repair_string_refs && !signatures.is_empty() {
            if let (Some(bytes), Some(target_rva)) = (self.exe_bytes.as_deref(), rva) {
                if let Ok(img) = PeImage::from_file_bytes(bytes) {
                    signatures = repair_function_string_refs(
                        &img,
                        Some(&self.index),
                        kind,
                        target_rva,
                        &signatures,
                    );
                }
            }
        } else if auto_sig_opt.is_none() && signatures.is_empty() {
            if let (Some(bytes), Some(target_rva)) = (self.exe_bytes.as_deref(), rva) {
                if let Ok(img) = PeImage::from_file_bytes(bytes) {
                    if let Ok(synthesized) = synthesize_candidate_signatures(
                        &img,
                        Some(&self.index),
                        kind,
                        target_rva,
                        fn_rva,
                        &evidence_items,
                        &signatures,
                    ) {
                        signatures = synthesized;
                        auto_synthesized = true;
                    }
                }
            }
        }

        let candidate = GoalCandidate {
            kind,
            rva,
            fn_rva,
            signatures,
            contract,
            field_spec,
            icf_shared,
            hook_mechanism,
            verified_build: None,
            verification_errors: Vec::new(),
            counterevidence: Some(counterevidence),
        };

        let updated = self
            .catalog
            .propose_lead(goal_id, candidate, evidence_items)?
            .clone();
        self.save_goals()?;
        let assess = self.catalog.assess(&updated);
        let sig_count = updated.candidate.as_ref().map_or(0, |c| c.signatures.len());
        let counterevidence_out = updated.candidate.as_ref().and_then(|c| {
            c.counterevidence.as_deref().map(|note| {
                if self.redact {
                    "[redacted]".to_owned()
                } else {
                    note.to_owned()
                }
            })
        });
        Ok(json!({
            "goal_id": updated.id,
            "status": updated.status.as_str(),
            "signatures_attached": sig_count,
            "auto_synthesized": auto_synthesized,
            "counterevidence": counterevidence_out,
            "hold_reason": (!self.redact).then_some(&updated.hold_reason),
            "assessment": if self.redact { redaction::assessment(&updated, &assess) } else { json!(assess) },
            "note": "Saved to goals.json. AI proposals only reach Lead (or Held on conflict); run verify_candidates and let the maintainer explicitly Approve.",
        }))
    }

    /// Deterministically synthesizes (or repairs) verified fallback signatures for one goal
    /// against `--exe`, verifies the goal immediately, and persists `<project>/goals.json`.
    ///
    /// # Errors
    /// Returns an error if `--exe` was not provided, the goal or its candidate RVA is missing,
    /// or no unique signature could be verified against the PE image.
    pub fn auto_sig_goal(&mut self, goal_id: &str) -> Result<Value, String> {
        self.reload_goals()?;
        let Some(ref bytes) = self.exe_bytes else {
            return Err("auto-sig requires --exe <game.exe> matching the project build".into());
        };
        let img = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
        let goal_snapshot = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?
            .clone();
        let cand_snapshot = goal_snapshot
            .candidate
            .as_ref()
            .ok_or_else(|| format!("goal '{goal_id}' has no candidate attached yet"))?;
        let target_rva = cand_snapshot
            .rva
            .ok_or_else(|| format!("goal '{goal_id}' candidate has no RVA/offset yet"))?;
        let before = cand_snapshot.signatures.len();

        let synthesized = synthesize_candidate_signatures(
            &img,
            Some(&self.index),
            cand_snapshot.kind,
            target_rva,
            cand_snapshot.fn_rva,
            &goal_snapshot.evidence,
            &cand_snapshot.signatures,
        )?;
        let sig_kinds: Vec<&'static str> = synthesized.iter().map(signature_kind_name).collect();
        let after = synthesized.len();

        if let Some(goal_mut) = self.catalog.get_mut(goal_id) {
            if let Some(cand_mut) = goal_mut.candidate.as_mut() {
                cand_mut.signatures = synthesized;
            }
        }
        let verify = self.catalog.verify_goal(goal_id, &img, &self.build)?;
        self.save_goals()?;

        let updated = self
            .catalog
            .get(goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
        let assess = self.catalog.assess(updated);

        Ok(json!({
            "build": self.build,
            "goal_id": goal_id,
            "kind": updated.kind.as_str(),
            "rva": format!("0x{target_rva:X}"),
            "signatures_before": before,
            "signatures_after": after,
            "signature_kinds": sig_kinds,
            "verified": verify.ok,
            "errors": verify.errors,
            "assessment": assess,
        }))
    }

    /// Deterministically synthesizes (or repairs) and verifies signatures for every unverified
    /// `Lead` or `ObservedLive` goal that has a candidate RVA attached.
    ///
    /// Never modifies `Pending`, `Approved`, or `Held` goals.
    ///
    /// # Errors
    /// Returns an error if `--exe` was not provided or the PE image fails to parse.
    pub fn auto_sig_all_leads(&mut self) -> Result<Value, String> {
        self.reload_goals()?;
        let target_ids: Vec<String> = self
            .catalog
            .goals
            .iter()
            .filter(|g| {
                matches!(g.status, GoalStatus::Lead | GoalStatus::ObservedLive)
                    && g.candidate.as_ref().and_then(|c| c.rva).is_some()
                    && !self.catalog.assess(g).locator_verified_on_build
            })
            .map(|g| g.id.clone())
            .collect();
        self.auto_sig_targets(target_ids)
    }

    /// Like [`Self::auto_sig_all_leads`], for the goals in `ids` only, in that order. Goals
    /// that are unknown, have no candidate RVA, or are not `Lead` or `ObservedLive` are
    /// skipped silently, so the caller (the Autopilot first pass) chooses what to work on
    /// and the same tool code runs, records its replication attempt and attests it.
    ///
    /// # Errors
    /// Returns an error if `--exe` was not provided or the PE image fails to parse.
    pub fn auto_sig_goals(&mut self, ids: &[String]) -> Result<Value, String> {
        self.reload_goals()?;
        let targets = ids
            .iter()
            .filter(|id| {
                self.catalog.get(id).is_some_and(|g| {
                    matches!(g.status, GoalStatus::Lead | GoalStatus::ObservedLive)
                        && g.candidate.as_ref().and_then(|c| c.rva).is_some()
                })
            })
            .cloned()
            .collect();
        self.auto_sig_targets(targets)
    }

    fn auto_sig_targets(&mut self, target_ids: Vec<String>) -> Result<Value, String> {
        let Some(ref bytes) = self.exe_bytes else {
            return Err("auto-sig requires --exe <game.exe> matching the project build".into());
        };
        let img = PeImage::from_file_bytes(bytes).map_err(|e| e.to_string())?;
        // This code path synthesizes and verifies the signatures, so it attests its own runs.
        let attested_by = Attestation::tool(tool_names::AUTO_SIG, env!("CARGO_PKG_VERSION"))?;

        let mut results = Vec::with_capacity(target_ids.len());
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        for id in target_ids {
            let goal_snapshot = match self.catalog.get(&id) {
                Some(g) => g.clone(),
                None => continue,
            };
            let Some(cand_snapshot) = goal_snapshot.candidate.as_ref() else {
                continue;
            };
            let Some(target_rva) = cand_snapshot.rva else {
                continue;
            };
            let before = cand_snapshot.signatures.len();
            match synthesize_candidate_signatures(
                &img,
                Some(&self.index),
                cand_snapshot.kind,
                target_rva,
                cand_snapshot.fn_rva,
                &goal_snapshot.evidence,
                &cand_snapshot.signatures,
            ) {
                Ok(synthesized) => {
                    let sig_kinds: Vec<&'static str> =
                        synthesized.iter().map(signature_kind_name).collect();
                    let after = synthesized.len();
                    if let Some(goal_mut) = self.catalog.get_mut(&id) {
                        if let Some(cand_mut) = goal_mut.candidate.as_mut() {
                            cand_mut.signatures = synthesized;
                        }
                    }
                    let verify = self.catalog.verify_goal(&id, &img, &self.build)?;
                    if verify.ok {
                        succeeded += 1;
                    } else {
                        failed += 1;
                    }
                    let unique_kinds: BTreeSet<&str> = sig_kinds.iter().copied().collect();
                    let _ = record_replication_attempt(
                        &self.project_dir,
                        NewReplicationAttempt {
                            goal_id: id.clone(),
                            strategy: ReplicationStrategy::OrthogonalSignature,
                            hypothesis: format!(
                                "Synthesized fallback signatures for 0x{target_rva:X} should resolve uniquely on the exact build."
                            ),
                            command: format!("goals auto-sig --goal {id}"),
                            outcome: if verify.ok && unique_kinds.len() >= 2 {
                                ReplicationOutcome::Confirmed
                            } else if verify.ok {
                                ReplicationOutcome::Inconclusive
                            } else {
                                ReplicationOutcome::Failed
                            },
                            summary: if verify.ok {
                                format!(
                                    "Verified {after} signature(s) across {} kind(s): {}.",
                                    unique_kinds.len(),
                                    unique_kinds.into_iter().collect::<Vec<_>>().join(", ")
                                )
                            } else {
                                format!("Signature verification failed: {}", verify.errors.join("; "))
                            },
                            evidence_refs: vec![format!("fn:0x{target_rva:08X}")],
                            suggested_human_test: if !verify.ok {
                                Some(format!(
                                    "Inspect 0x{target_rva:X} and verify whether a live watchpoint or trace locates a cleaner anchor."
                                ))
                            } else {
                                None
                            },
                            attested_by: attested_by.clone(),
                        },
                    );
                    results.push(json!({
                        "goal_id": id,
                        "rva": format!("0x{target_rva:X}"),
                        "signatures_before": before,
                        "signatures_after": after,
                        "signature_kinds": sig_kinds,
                        "verified": verify.ok,
                        "errors": verify.errors,
                    }));
                }
                Err(err) => {
                    failed += 1;
                    results.push(json!({
                        "goal_id": id,
                        "rva": format!("0x{target_rva:X}"),
                        "signatures_before": before,
                        "signatures_after": before,
                        "verified": false,
                        "errors": [err],
                    }));
                }
            }
        }
        self.save_goals()?;

        Ok(json!({
            "build": self.build,
            "processed": results.len(),
            "verified": succeeded,
            "failed": failed,
            "results": results,
            "counts": self.catalog.counts(),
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
                    "2. Attach a verified locator with propose_candidate (`auto_sig: true`) or `goals propose --auto-sig` and run verify_candidates / `goals verify`.",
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

    /// Evaluates one goal (or all open goals) through the deterministic 4-stage judgement engine.
    ///
    /// # Errors
    /// Returns an error if `goals.json` or `approvals/replications.jsonl` cannot be read, or if
    /// `goal_id` is unknown.
    pub fn judge_goals(&mut self, args: &Value) -> Result<Value, String> {
        self.reload_goals()?;
        let goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let replications = read_replications(&self.project_dir)?;
        let judgements = judge_catalog(&self.catalog, &replications, goal_id)?;
        let mut by_tier: BTreeMap<&'static str, usize> = BTreeMap::new();
        for j in &judgements {
            *by_tier.entry(j.tier.as_str()).or_default() += 1;
        }
        Ok(json!({
            "build": self.build,
            "revision": self.revision,
            "evaluated": judgements.len(),
            "by_tier": by_tier,
            "judgements": judgements,
        }))
    }

    /// Logs one autonomous self-replication or falsification attempt into `<project>/approvals/replications.jsonl`.
    ///
    /// The attempt is attested `caller`: the CLI's `--by` label or the MCP client's `agent:`
    /// label. A logged attempt is the caller's claim, so it is an asserted road that the judge
    /// lists but never counts; only tool code that ran a check writes a `tool:` attempt.
    ///
    /// # Errors
    /// Fails closed on unknown goals, invalid strategy/outcome, unsafe/empty text fields, a
    /// `tool:` or `model:` `caller`, or an `attested_by` / `recorded_by` argument that names
    /// anyone but `caller` (`tool:`, `auto:` and `model:` always refused).
    pub fn record_replication(
        &mut self,
        args: &Value,
        caller: &Attestation,
    ) -> Result<Value, String> {
        let attested_by = caller_attestation(caller, args, "record_replication")?;
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?.to_owned();
        let strategy = ReplicationStrategy::parse(str_arg(args, "strategy")?)?;
        let hypothesis = str_arg(args, "hypothesis")?.to_owned();
        let command = str_arg(args, "command")?.to_owned();
        let outcome = ReplicationOutcome::parse(str_arg(args, "outcome")?)?;
        let summary = str_arg(args, "summary")?.to_owned();
        let evidence_refs: Vec<String> = match args.get("evidence_refs") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| "evidence_refs entries must be strings".to_owned())
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("evidence_refs must be an array of strings".into()),
        };
        let suggested_human_test = args
            .get("suggested_human_test")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let attempt = record_replication_attempt(
            &self.project_dir,
            NewReplicationAttempt {
                goal_id: goal_id.clone(),
                strategy,
                hypothesis,
                command,
                outcome,
                summary,
                evidence_refs,
                suggested_human_test,
                attested_by,
            },
        )?;
        let replications = read_replications(&self.project_dir)?;
        let goal = self
            .catalog
            .get(&goal_id)
            .ok_or_else(|| format!("unknown goal '{goal_id}'"))?;
        let updated_judgement = crate::approvals::judge_goal(&self.catalog, goal, &replications);
        Ok(json!({
            "attempt": attempt,
            "judgement": updated_judgement,
        }))
    }

    /// Runs the deterministic 4-stage judge and submits a validated approval request to
    /// `<project>/approvals/requests.jsonl` (or bounces back with concrete research/replication steps).
    ///
    /// # Errors
    /// Fails closed on unknown/approved goals, invalid request kind/rivals, missing testing
    /// suggestions when escalating to `NeedsHumanJudgement`, or a `requested_by`,
    /// `attested_by` or `recorded_by` argument that names anyone but `requested_by`.
    pub fn request_approval(&mut self, args: &Value, requested_by: &str) -> Result<Value, String> {
        // The request is signed by the surface that sends it; a label argument naming
        // anyone else is refused, as `caller_attestation` refuses one.
        for key in ["requested_by", "attested_by", "recorded_by"] {
            match args.get(key) {
                None | Some(Value::Null) => {}
                Some(Value::String(raw)) if raw == requested_by => {}
                Some(other) => {
                    return Err(format!(
                        "request_approval: {key} {other} does not match the caller '{requested_by}'; a request is signed by the surface that sends it"
                    ))
                }
            }
        }
        self.reload_goals()?;
        let goal_id = str_arg(args, "goal_id")?.to_owned();
        let kind = match args.get("kind").and_then(Value::as_str) {
            Some(raw) => ApprovalRequestKind::parse(raw)?,
            None => ApprovalRequestKind::ApproveGoal,
        };
        let summary = str_arg(args, "summary")?.to_owned();
        let counterevidence = args
            .get("counterevidence")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let testing_suggestions: Vec<String> = match args.get("testing_suggestions") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| "testing_suggestions entries must be strings".to_owned())
                })
                .collect::<Result<_, _>>()?,
            Some(_) => return Err("testing_suggestions must be an array of strings".into()),
        };
        let rival_options: Vec<RivalOption> = match args.get("rival_options") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    let rva = v.get("rva").and_then(parse_rva_value).ok_or_else(|| {
                        "each rival_option requires a hex or integer 'rva'".to_owned()
                    })?;
                    let label = v
                        .get("label")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "each rival_option requires a string 'label'".to_owned())?
                        .to_owned();
                    let summary = v
                        .get("summary")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "each rival_option requires a string 'summary'".to_owned())?
                        .to_owned();
                    Ok(RivalOption {
                        rva,
                        label,
                        summary,
                    })
                })
                .collect::<Result<_, String>>()?,
            Some(_) => return Err("rival_options must be an array of objects".into()),
        };

        let outcome = submit_approval_request(
            &self.project_dir,
            SubmitApprovalRequest {
                goal_id,
                kind,
                summary,
                counterevidence,
                rival_options,
                testing_suggestions,
                requested_by: requested_by.to_owned(),
            },
        )?;
        serde_json::to_value(&outcome).map_err(|e| format!("serialize approval outcome: {e}"))
    }

    /// Reads pending and decided approval queue items from `<project>/approvals/`.
    ///
    /// # Errors
    /// Fails closed if the approval queue files are malformed or symlinked.
    pub fn check_approvals(&mut self, args: &Value) -> Result<Value, String> {
        self.reload_goals()?;
        let pending_only = args
            .get("pending_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let filter_req_id = args
            .get("request_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut snap = load_approval_queue(&self.project_dir)?;
        if let Some(req_id) = filter_req_id {
            snap.pending_clear.retain(|r| r.id == req_id);
            snap.pending_needs_decision.retain(|r| r.id == req_id);
            snap.stale_requests.retain(|r| r.id == req_id);
            snap.decided.retain(|d| d.request.id == req_id);
        }
        if pending_only {
            snap.decided.clear();
            snap.stale_requests.clear();
        }
        serde_json::to_value(&snap).map_err(|e| format!("serialize approval queue: {e}"))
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
    let auto_sig_hint = if exe_path.is_some() {
        format!(
            "   `{bin} goals propose --project \"{proj}\" --goal <goal_id> --kind function --rva <0xRVA>{exe_flag} --auto-sig --evidence-kind static_anchor --source-ref fn:0x<RVA> --summary \"<why>\" --counterevidence \"<rival candidate checked or falsification test>\" --by agent:<your-name> --json`\n\
               `{bin} goals verify --project \"{proj}\" --goal <goal_id>{exe_flag} --json`\n\
               (Tip: `--auto-sig` deterministically synthesizes verified patterns, repaired `string_ref` offsets, vtable slots, and RIP-relative `data` locators without exposing raw EXE bytes; for PowerShell, prefer `--auto-sig` or `--sig-string \"<exact>\"` over nested JSON quotes. You can also run `{bin} goals auto-sig --project \"{proj}\"{exe_flag} --all-leads --json`.)"
        )
    } else {
        format!(
            "   `{bin} goals propose --project \"{proj}\" --goal <goal_id> --kind function --rva <0xRVA> --sig-string \"<unique_string>\" --evidence-kind static_anchor --source-ref fn:0x<RVA> --summary \"<why>\" --counterevidence \"<rival candidate checked or falsification test>\" --by agent:<your-name> --json`\n\
               (Tip: avoid nested JSON quotes in PowerShell by using `--sig-string` or `--sig-file`; the maintainer will run `goals auto-sig --all-leads` or Desktop's Auto-generate signature to synthesize exact offsets, patterns, and RIP-relative `data` locators.)"
        )
    };

    format!(
        "You are helping discover and verify modding goals for a Sledgehammer project using the local CLI (zero MCP setup required).\n\
\n\
Project: `{proj}`\n\
{privacy_line}\n\
\n\
Hard rules:\n\
- NEVER inspect raw game EXE bytes, run disassembly/strings tools directly on the EXE, or open benchmark answer keys (`*_addresses.json`, `oracle.json`).\n\
- Only use the `sledgehammer-discover goals` commands below (append `--help` to any subcommand for its exact flags).\n\
- Every candidate proposal must cite verifiable evidence (`--source-ref` and `--summary`) AND a non-trivial `--counterevidence` check (naming a rival candidate you ruled out or a concrete falsification test). Proposals only move a goal to `Lead` (or `Held` on conflict); only the maintainer can run `goals approve`.\n\
- Work in prerequisite order: solve unblocked goals (`blocked_by: []`) first so their verified RVAs unblock dependent goals.\n\
- Pass `--by agent:<your-name>` on `goals propose` and `goals replication-log`: what you log is recorded as your claim. Only checks that tool code runs (`goals decompile`, `goals auto-sig`, `goals verify`, `goals watch promote`, `goals trace confirm`) count toward High Confidence Ready; `tool:`, `auto:` and `model:` labels are refused.\n\
\n\
Workflow commands:\n\
1. List open goals (unblocked goals appear first; use `--ready-only` to hide blocked goals):\n\
   `{bin} goals list --project \"{proj}\"`\n\
2. Read one goal's evidence packet, prerequisite RVAs, and suggested anchors:\n\
   `{bin} goals brief --project \"{proj}\" --goal <goal_id>{redact_flag} --json`\n\
3. Search balanced anchors (API boundaries, RTTI, strings, registries, reflection):\n\
   `{bin} goals search --project \"{proj}\" --query <term_or_rva>{redact_flag} --json`\n\
4. Inspect a candidate function (callers, callees, globals, strings, static flow summary):\n\
   `{bin} goals inspect --project \"{proj}\" --rva <0xRVA>{exe_flag}{redact_flag} --json`\n\
5. Slice sibling struct fields on a function or RTTI class:\n\
   `{bin} goals struct-slice --project \"{proj}\" --rva <0xRVA> --base-reg 1{exe_flag}{redact_flag} --json`\n\
6. Optional deeper static P-Code check (cached `structure/2`, zero C output; requires local Ghidra toolchain + `--exe`):\n\
   `{bin} goals decompile --project \"{proj}\" --rva <0xRVA>{exe_flag}{redact_flag} --goal <goal_id> --json`\n\
7. Propose a candidate locator (`Pending` -> `Lead` only) and verify it deterministically:\n\
{auto_sig_hint}\n\
8. Run the 4-stage self-replication judge before interrupting the human, self-verify if requested, and queue ready or escalated requests for Desktop's live Approval Inbox:\n\
   `{bin} goals judge --project \"{proj}\" --goal <goal_id> --json`\n\
   `{bin} goals replication-log --project \"{proj}\" --goal <goal_id> --strategy <strategy> --hypothesis \"<what>\" --command \"<cmd>\" --outcome <confirmed|inconclusive|failed> --summary \"<result>\" [--testing-suggestion \"<plain-English test>\"] --by agent:<your-name> --json`\n\
   `{bin} goals approval-request --project \"{proj}\" --goal <goal_id> --summary \"<why ready or what needs a decision>\" [--testing-suggestion \"<test>\"] --json`\n\
   `{bin} goals approvals --project \"{proj}\" --request-id <req_id> --wait --json`\n\
9. For gameplay goals that need runtime confirmation (subject to engine-pack hazards), print the plan or use guided watchpoints / differential action traces (for Day-1 `field_offset` sync, include `--field-owner <Class> --field-type <i32|f32|...>` on `goals propose` or promote via `goals watch promote`):\n\
   `{bin} goals plan --project \"{proj}\" --goal <goal_id>{exe_flag} --json`\n\
   `{bin} goals watch status --project \"{proj}\"{exe_flag} --json`\n\
   `{bin} goals trace readiness --project \"{proj}\" --recordings \"<dir>\" --goal <goal_id> --json`\n\
   `{bin} goals export-preview --project \"{proj}\" --json`\n\
\n\
Tip: run `{bin} skill install --target agents` once to install the full bundled Sledgehammer progressive-disclosure skill (`SKILL.md`, `reference.md`, `examples.md`) for Claude Code, Codex, or Antigravity.\n\
\n\
Start by listing the goals, pick the highest-priority unblocked `pending` goal with strong static anchors, investigate it, and report verified `Lead` candidates ready for maintainer review."
    )
}

/// Synthesizes (and/or repairs) deterministic, verified [`Signature`] locators for a candidate
/// target on `image` without exposing raw executable bytes to external models.
///
/// * For [`TargetKind::Function`]: repairs mid-function `StringRef` offsets (e.g. `offset: 0`
///   supplied by an offline agent), mines sole-owner ASCII strings and primary RTTI vtable slots
///   from `index` when available, and adds a unique masked byte [`Signature::Pattern`] fallback.
/// * For [`TargetKind::Data`] and [`TargetKind::Vtable`]: finds RIP-relative x64 instructions
///   referencing `target_rva` (prioritizing `fn_hint`, cited `fn:0x...` evidence, and indexed
///   global writers/readers before scanning code sections) and emits unique masked
///   [`Signature::Pattern`] locators with [`RipOperand`].
/// * For [`TargetKind::FieldOffset`]: preserves verified field locators or synthesizes a unique
///   [`Signature::FieldInsn`] from `fn_hint`, or from the cited functions without one, when
///   unambiguous.
///
/// Every returned signature is verified to satisfy `sig.resolve(image) == Ok(Rva(target_rva))`
/// and `kind.check(image, Rva(target_rva)).is_ok()`.
///
/// # Errors
/// Returns an error if `target_rva` fails `kind.check(image, Rva(target_rva))` or if no unique
/// verified signature could be synthesized for the target.
pub fn synthesize_candidate_signatures(
    image: &PeImage<'_>,
    index: Option<&ModuleIndex>,
    kind: TargetKind,
    target_rva: u32,
    fn_hint: Option<u32>,
    evidence: &[EvidenceItem],
    existing: &[Signature],
) -> Result<Vec<Signature>, String> {
    let target = Rva(target_rva);
    kind.check(image, target).map_err(|e| {
        format!(
            "candidate {} 0x{target_rva:X} is invalid on this image: {e}",
            kind.as_str()
        )
    })?;

    let mut out: Vec<Signature> = Vec::new();
    let push_verified = |out: &mut Vec<Signature>, sig: Signature| -> bool {
        if sig.resolve(image) == Ok(target)
            && check_reach(image, &sig).is_ok()
            && !out.contains(&sig)
        {
            out.push(sig);
            true
        } else {
            false
        }
    };

    // 1. Keep any existing signatures that already resolve cleanly to `target`, and repair
    //    mis-aligned `StringRef` offsets for Function targets.
    for sig in existing {
        if push_verified(&mut out, sig.clone()) {
            continue;
        }
        if kind == TargetKind::Function {
            if let Some(repaired) = repair_one_function_string_ref(image, index, target_rva, sig) {
                push_verified(&mut out, repaired);
            }
        }
    }

    match kind {
        TargetKind::Function => {
            // 2. Mine a sole-owner ASCII StringRef from the indexed catalog if none attached yet.
            let has_string_ref = out.iter().any(|s| matches!(s, Signature::StringRef { .. }));
            if !has_string_ref {
                if let Some(idx) = index {
                    let mut string_cands: Vec<&sledgehammer_index::catalog::CatalogString> = idx
                        .harvest
                        .catalog
                        .strings
                        .iter()
                        .filter(|s| {
                            !s.wide
                                && s.text.len() >= 4
                                && s.uses.len() == 1
                                && s.uses[0].function == Some(target)
                        })
                        .collect();
                    string_cands
                        .sort_by(|a, b| b.text.len().cmp(&a.text.len()).then(a.text.cmp(&b.text)));
                    for s in string_cands.into_iter().take(6) {
                        let lea_rva = s.uses[0].insn.0;
                        let Ok(offset) = i32::try_from(i64::from(target_rva) - i64::from(lea_rva))
                        else {
                            continue;
                        };
                        let sig = Signature::StringRef {
                            string: s.text.clone(),
                            offset,
                            rip: None,
                        };
                        if push_verified(&mut out, sig) {
                            break;
                        }
                    }
                }
            }

            // 3. Use the name the game registers this function under, if it does.
            let has_registered = out
                .iter()
                .any(|s| matches!(s, Signature::RegisteredName { .. }));
            if let Some(idx) = index.filter(|_| !has_registered) {
                let proposals = sledgehammer_index::registered::propose_registered(
                    image,
                    &idx.harvest.catalog,
                    &[target],
                );
                if let Some(p) = proposals.into_iter().flatten().next() {
                    push_verified(&mut out, p.signature);
                }
            }

            // 4. Mine a primary RTTI VtableSlot if this function sits in a known RTTI vtable.
            let has_vtable = out
                .iter()
                .any(|s| matches!(s, Signature::VtableSlot { .. }));
            if !has_vtable {
                if let Some(idx) = index {
                    'rtti: for class in &idx.harvest.catalog.classes {
                        for vt in &class.vtables {
                            if vt.offset != 0 {
                                continue;
                            }
                            for (slot, &slot_target) in vt.slots.iter().enumerate() {
                                if slot_target == target {
                                    let Ok(slot_u32) = u32::try_from(slot) else {
                                        continue;
                                    };
                                    let sig = Signature::VtableSlot {
                                        type_name: class.decorated.clone(),
                                        slot: slot_u32,
                                    };
                                    if push_verified(&mut out, sig) {
                                        break 'rtti;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 5. Synthesize a unique masked byte pattern (prologue or interior window).
            let has_pattern = out.iter().any(|s| matches!(s, Signature::Pattern { .. }));
            if !has_pattern {
                if let Ok((sig, _, _)) =
                    sledgehammer_index::discover::unique_pattern_in(image, target)
                {
                    push_verified(&mut out, sig);
                }
            }
        }
        TargetKind::Data | TargetKind::Vtable => {
            if out.len() < 2 {
                let synthesized = synthesize_rip_data_patterns(
                    image,
                    index,
                    target_rva,
                    fn_hint,
                    evidence,
                    2usize.saturating_sub(out.len()),
                );
                for sig in synthesized {
                    push_verified(&mut out, sig);
                }
            }
        }
        TargetKind::FieldOffset => {
            if out.is_empty() {
                if let Some(sig) =
                    synthesize_field_insn_signature(image, target_rva, fn_hint, evidence)
                {
                    push_verified(&mut out, sig);
                }
            }
        }
    }

    if out.is_empty() {
        return Err(format!(
            "could not synthesize a unique verified signature for {} 0x{target_rva:X}",
            kind.as_str()
        ));
    }

    Ok(out)
}

fn signature_kind_name(sig: &Signature) -> &'static str {
    match sig {
        Signature::Pattern { rip: Some(_), .. } => "pattern_rip",
        Signature::Pattern { rip: None, .. } => "pattern",
        Signature::StringRef { .. } => "string_ref",
        Signature::VtableSlot { .. } => "vtable_slot",
        Signature::FieldDisp { .. } => "field_disp",
        Signature::FieldInsn { .. } => "field_insn",
        Signature::RegisteredName { .. } => "registered_name",
    }
}

fn repair_function_string_refs(
    image: &PeImage<'_>,
    index: Option<&ModuleIndex>,
    kind: TargetKind,
    target_rva: u32,
    signatures: &[Signature],
) -> Vec<Signature> {
    if kind != TargetKind::Function {
        return signatures.to_vec();
    }
    signatures
        .iter()
        .map(|sig| {
            if sig.resolve(image) == Ok(Rva(target_rva)) {
                sig.clone()
            } else {
                repair_one_function_string_ref(image, index, target_rva, sig)
                    .unwrap_or_else(|| sig.clone())
            }
        })
        .collect()
}

fn repair_one_function_string_ref(
    image: &PeImage<'_>,
    index: Option<&ModuleIndex>,
    target_rva: u32,
    sig: &Signature,
) -> Option<Signature> {
    let Signature::StringRef {
        string, rip: None, ..
    } = sig
    else {
        return None;
    };
    let lea_rva = sig.anchor(image)?.ok()?;
    let target = Rva(target_rva);
    // Any string reaches any function by some offset, so the offset only means something when
    // the function itself uses the string.
    let in_function = same_function(image, lea_rva, target).unwrap_or_else(|| {
        index.is_some_and(|idx| {
            idx.harvest.catalog.strings.iter().any(|s| {
                !s.wide
                    && s.text == *string
                    && s.uses
                        .iter()
                        .any(|u| u.function == Some(target) && u.insn == lea_rva)
            })
        }) || (lea_rva.0 >= target_rva && lea_rva.0 - target_rva <= 0x20_000)
    });
    if !in_function {
        return None;
    }
    let offset = i32::try_from(i64::from(target_rva) - i64::from(lea_rva.0)).ok()?;
    let repaired = Signature::StringRef {
        string: string.clone(),
        offset,
        rip: None,
    };
    (repaired.resolve(image) == Ok(target)).then_some(repaired)
}

fn collect_hint_functions(
    index: Option<&ModuleIndex>,
    target_rva: u32,
    fn_hint: Option<u32>,
    evidence: &[EvidenceItem],
) -> Vec<u32> {
    let mut hints: Vec<u32> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    let mut push = |rva: u32| -> usize {
        if rva > 0 && seen.insert(rva) {
            hints.push(rva);
        }
        hints.len()
    };

    if let Some(f) = fn_hint {
        push(f);
    }
    for ev in evidence {
        for r in extract_fn_rvas_from_text(&ev.source_ref) {
            push(r);
        }
        for r in extract_fn_rvas_from_text(&ev.summary) {
            push(r);
        }
    }
    if let Some(idx) = index {
        // Writers first (singleton initializers/constructors tend to be unique and stable).
        for &(fn_rva, global_rva) in &idx.harvest.graph.global_writes {
            if global_rva == target_rva && push(fn_rva) >= 64 {
                return hints;
            }
        }
        for &(fn_rva, global_rva) in &idx.harvest.graph.globals {
            if global_rva == target_rva && push(fn_rva) >= 64 {
                return hints;
            }
        }
    }
    hints
}

fn extract_fn_rvas_from_text(text: &str) -> Vec<u32> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut pos = 0;
    while pos + 5 < bytes.len() {
        let matched = bytes[pos..].starts_with(b"fn:0x") || bytes[pos..].starts_with(b"fn:0X");
        if matched {
            let start = pos + 5;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            if end > start {
                if let Ok(rva) = u32::from_str_radix(&text[start..end], 16) {
                    out.push(rva);
                }
            }
            pos = end;
        } else {
            pos += 1;
        }
    }
    out
}

#[derive(Clone, Copy)]
struct RipSite {
    insn_rva: u32,
    fn_start: Option<u32>,
    fn_end: Option<u32>,
    prev_boundaries: [Option<u32>; 4],
    disp_at: u8,
    insn_len: u8,
}

fn find_rip_sites_in_function(image: &PeImage<'_>, fn_start: u32, target_rva: u32) -> Vec<RipSite> {
    if !image.is_code(u64::from(fn_start)) {
        return Vec::new();
    }
    let rf_end = image
        .runtime_function_for(fn_start)
        .filter(|rf| rf.begin == fn_start && rf.end > fn_start)
        .map(|rf| rf.end);
    let max_len = rf_end.map_or(4096usize, |e| {
        (e.saturating_sub(fn_start) as usize).min(65_536)
    });
    let Some(bytes) = code_slice_up_to(image, fn_start, max_len) else {
        return Vec::new();
    };
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(fn_start), DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut recent: Vec<u32> = Vec::new();
    let mut out = Vec::new();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let Ok(ip) = u32::try_from(insn.ip()) else {
            break;
        };
        let off = (ip.saturating_sub(fn_start)) as usize;
        if rf_end.is_none() && bytes.get(off) == Some(&0xCC) {
            break;
        }
        if insn.is_ip_rel_memory_operand() && insn.ip_rel_memory_address() == u64::from(target_rva)
        {
            let co = decoder.get_constant_offsets(&insn);
            if co.has_displacement() && co.displacement_size() == 4 {
                if let (Ok(disp_at), Ok(insn_len)) = (
                    u8::try_from(co.displacement_offset()),
                    u8::try_from(insn.len()),
                ) {
                    let mut prev = [None; 4];
                    for (slot, &b) in prev.iter_mut().zip(recent.iter().rev().take(4)) {
                        *slot = Some(b);
                    }
                    out.push(RipSite {
                        insn_rva: ip,
                        fn_start: Some(fn_start),
                        fn_end: rf_end,
                        prev_boundaries: prev,
                        disp_at,
                        insn_len,
                    });
                }
            }
        }
        recent.push(ip);
    }
    out
}

fn scan_code_for_rip_sites(image: &PeImage<'_>, target_rva: u32, cap: usize) -> Vec<RipSite> {
    let mut candidate_insns: Vec<u32> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();

    // 1. Reuse fast LEA scanner first.
    let targets = HashSet::from([target_rva]);
    if let Some(leas) =
        sledgehammer_index::discover::lea_refs_to(image, &targets).remove(&target_rva)
    {
        for r in leas {
            if seen.insert(r) {
                candidate_insns.push(r);
                if candidate_insns.len() >= cap {
                    break;
                }
            }
        }
    }

    // 2. Also scan common RIP-relative MOV/CMP/ADD/TEST forms (`[REX] op ModRM(rip) disp32`).
    if candidate_insns.len() < cap {
        'sections: for (section, bytes) in image.code_sections() {
            if bytes.len() < 6 {
                continue;
            }
            for i in 0..=(bytes.len() - 6) {
                let b = bytes[i];
                let (has_rex, at) = if (0x40..=0x4F).contains(&b) {
                    (true, i + 1)
                } else {
                    (false, i)
                };
                if at + 6 > bytes.len() {
                    continue;
                }
                let op = bytes[at];
                let modrm = bytes[at + 1];
                if !matches!(op, 0x8B | 0x89 | 0x8D | 0x3B | 0x39 | 0x85 | 0x03 | 0x2B)
                    || (modrm & 0xC7) != 0x05
                {
                    continue;
                }
                let disp = i32::from_le_bytes([
                    bytes[at + 2],
                    bytes[at + 3],
                    bytes[at + 4],
                    bytes[at + 5],
                ]);
                let insn_len = if has_rex { 7i64 } else { 6i64 };
                let insn_rva = i64::from(section.virtual_address) + i as i64;
                if insn_rva + insn_len + i64::from(disp) == i64::from(target_rva) {
                    if let Ok(r) = u32::try_from(insn_rva) {
                        if seen.insert(r) {
                            candidate_insns.push(r);
                            if candidate_insns.len() >= cap {
                                break 'sections;
                            }
                        }
                    }
                }
            }
        }
    }

    let mut sites = Vec::new();
    let mut visited_fns: HashSet<u32> = HashSet::new();
    for insn_rva in candidate_insns {
        if let Some(owner) = image.function_start(insn_rva) {
            if visited_fns.insert(owner.0) {
                sites.extend(find_rip_sites_in_function(image, owner.0, target_rva));
            }
        } else if let Some(bytes) = code_slice_up_to(image, insn_rva, 16) {
            let mut decoder =
                Decoder::with_ip(64, bytes, u64::from(insn_rva), DecoderOptions::NONE);
            let insn = decoder.decode();
            if !insn.is_invalid()
                && insn.is_ip_rel_memory_operand()
                && insn.ip_rel_memory_address() == u64::from(target_rva)
            {
                let co = decoder.get_constant_offsets(&insn);
                if co.has_displacement() && co.displacement_size() == 4 {
                    if let (Ok(disp_at), Ok(insn_len)) = (
                        u8::try_from(co.displacement_offset()),
                        u8::try_from(insn.len()),
                    ) {
                        sites.push(RipSite {
                            insn_rva,
                            fn_start: None,
                            fn_end: None,
                            prev_boundaries: [None; 4],
                            disp_at,
                            insn_len,
                        });
                    }
                }
            }
        }
    }
    sites
}

fn synthesize_rip_data_patterns(
    image: &PeImage<'_>,
    index: Option<&ModuleIndex>,
    target_rva: u32,
    fn_hint: Option<u32>,
    evidence: &[EvidenceItem],
    want: usize,
) -> Vec<Signature> {
    if want == 0 {
        return Vec::new();
    }
    let mut found: Vec<Signature> = Vec::new();
    let mut used_fns: HashSet<u32> = HashSet::new();

    let mut try_sites = |sites: &[RipSite], found: &mut Vec<Signature>| {
        for site in sites {
            if found.len() >= want {
                break;
            }
            if let Some(f) = site.fn_start {
                if used_fns.contains(&f) {
                    continue;
                }
            }
            if let Some(sig) = build_unique_rip_pattern(image, *site, target_rva) {
                if !found.contains(&sig) {
                    if let Some(f) = site.fn_start {
                        used_fns.insert(f);
                    }
                    found.push(sig);
                }
            }
        }
    };

    // Fast path: decode prioritized hint functions (fn_hint, cited evidence, indexed globals).
    for hint_fn in collect_hint_functions(index, target_rva, fn_hint, evidence) {
        if found.len() >= want {
            break;
        }
        let sites = find_rip_sites_in_function(image, hint_fn, target_rva);
        try_sites(&sites, &mut found);
    }

    // Fallback: scan code sections for RIP-relative LEA/MOV references if still needed.
    if found.len() < want {
        let sites = scan_code_for_rip_sites(image, target_rva, 64);
        try_sites(&sites, &mut found);
    }

    found
}

fn build_unique_rip_pattern(
    image: &PeImage<'_>,
    site: RipSite,
    target_rva: u32,
) -> Option<Signature> {
    let mut starts: Vec<u32> = vec![site.insn_rva];
    for b in site.prev_boundaries.into_iter().flatten() {
        if b < site.insn_rva && site.insn_rva.saturating_sub(b) <= 48 && !starts.contains(&b) {
            starts.push(b);
        }
    }
    if let Some(f) = site.fn_start {
        if f < site.insn_rva && site.insn_rva.saturating_sub(f) <= 48 && !starts.contains(&f) {
            starts.push(f);
        }
    }

    let target = Rva(target_rva);
    let rip = Some(RipOperand {
        disp_at: site.disp_at,
        insn_len: site.insn_len,
    });

    for win_start in starts {
        let rel_insn = site.insn_rva.saturating_sub(win_start) as usize;
        let min_needed = rel_insn + usize::from(site.insn_len);
        let max_avail = site.fn_end.map_or(128usize, |e| {
            (e.saturating_sub(win_start) as usize).min(128)
        });
        if max_avail < min_needed {
            continue;
        }
        let Ok(offset) = i32::try_from(rel_insn) else {
            continue;
        };
        let disp_range =
            (rel_insn + usize::from(site.disp_at))..(rel_insn + usize::from(site.disp_at) + 4);

        let mut lengths: Vec<usize> = [12, 16, 24, 32, 48, 64, 96, 128]
            .into_iter()
            .filter(|&l| l >= min_needed && l <= max_avail)
            .collect();
        if max_avail >= min_needed && max_avail > *lengths.last().unwrap_or(&0) {
            lengths.push(max_avail);
        }

        for len in lengths {
            let Some(code) = code_slice_up_to(image, win_start, len) else {
                break;
            };
            if code.len() < min_needed {
                continue;
            }
            let Some(pat_str) = iced_wildcard_pattern(code, win_start, disp_range.clone()) else {
                continue;
            };
            let Ok(pattern) = BytePattern::parse(&pat_str) else {
                continue;
            };
            let sig = Signature::Pattern {
                pattern,
                offset,
                rip,
            };
            if sig.resolve(image) == Ok(target) {
                return Some(sig);
            }
        }
    }
    None
}

fn iced_wildcard_pattern(
    code: &[u8],
    start_rva: u32,
    force_wild: std::ops::Range<usize>,
) -> Option<String> {
    let force_end = force_wild.end;
    let mut wild = vec![false; code.len()];
    for b in wild.get_mut(force_wild)? {
        *b = true;
    }

    let mut decoder = Decoder::with_ip(64, code, u64::from(start_rva), DecoderOptions::NONE);
    let mut insn = Instruction::default();
    let mut decoded_end = 0usize;

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            break;
        }
        let off = (insn.ip().saturating_sub(u64::from(start_rva))) as usize;
        let ilen = insn.len();
        if off + ilen > code.len() {
            break;
        }
        // Stop before inter-function `int 3` padding once past the forced RIP displacement.
        if code[off..off + ilen] == [0xCC] && off >= force_end {
            break;
        }
        let offsets = decoder.get_constant_offsets(&insn);
        if insn.is_ip_rel_memory_operand() && offsets.has_displacement() {
            let s = off + offsets.displacement_offset();
            let e = (s + offsets.displacement_size()).min(off + ilen);
            if let Some(span) = wild.get_mut(s..e) {
                span.fill(true);
            }
        }
        if matches!(
            insn.op0_kind(),
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        ) {
            let mut masked = false;
            if offsets.has_displacement() {
                let s = off + offsets.displacement_offset();
                let e = (s + offsets.displacement_size()).min(off + ilen);
                if let Some(span) = wild.get_mut(s..e) {
                    span.fill(true);
                    masked = true;
                }
            }
            if offsets.has_immediate() {
                let s = off + offsets.immediate_offset();
                let e = (s + offsets.immediate_size()).min(off + ilen);
                if let Some(span) = wild.get_mut(s..e) {
                    span.fill(true);
                    masked = true;
                }
            }
            if !masked && ilen > 1 {
                let op_len = if code[off] == 0x0F && ilen > 2 { 2 } else { 1 };
                if let Some(span) = wild.get_mut(off + op_len..off + ilen) {
                    span.fill(true);
                }
            }
        }
        decoded_end = off + ilen;
    }

    let used = decoded_end.max(force_end).min(code.len());
    let mut parts: Vec<String> = (0..used)
        .map(|i| {
            if wild[i] {
                "??".to_owned()
            } else {
                format!("{:02X}", code[i])
            }
        })
        .collect();
    while parts.last().is_some_and(|p| p == "??") {
        parts.pop();
    }
    let concrete = parts.iter().filter(|p| p.as_str() != "??").count();
    if concrete < 6 {
        return None;
    }
    Some(parts.join(" "))
}

fn synthesize_field_insn_signature(
    image: &PeImage<'_>,
    field_offset: u32,
    fn_hint: Option<u32>,
    evidence: &[EvidenceItem],
) -> Option<Signature> {
    // A function the evidence only mentions can use the same offset of another structure, so
    // it stands in only while nobody says which function the field was seen in.
    let cited = if fn_hint.is_some() { &[] } else { evidence };
    let hints = collect_hint_functions(None, 0, fn_hint, cited);
    let target = Rva(field_offset);
    for fn_start in hints {
        let Ok((
            Signature::Pattern {
                pattern,
                offset: 0,
                rip: None,
            },
            _,
        )) = sledgehammer_index::discover::unique_pattern_at(image, Rva(fn_start))
        else {
            continue;
        };
        let rf_end = image
            .runtime_function_for(fn_start)
            .filter(|rf| rf.begin == fn_start && rf.end > fn_start)
            .map(|rf| rf.end);
        let max_len = rf_end.map_or(2048usize, |e| (e - fn_start) as usize);
        let Some(bytes) = code_slice_up_to(image, fn_start, max_len.min(8192)) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(64, bytes, u64::from(fn_start), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut matches: Vec<(u16, u8)> = Vec::new();
        let mut idx = 0u16;
        while decoder.can_decode() && idx <= sledgehammer_scan::sig::MAX_FIELD_INSN_INDEX {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                break;
            }
            let base = insn.memory_base();
            if !insn.is_ip_rel_memory_operand()
                && base != Register::None
                && base != Register::RSP
                && insn.memory_displacement64() == u64::from(field_offset)
            {
                if let Some(reg_id) = iced_reg_to_x64_index(base) {
                    matches.push((idx, reg_id));
                }
            }
            idx = idx.saturating_add(1);
        }
        if let [(insn_index, base_reg)] = matches.as_slice() {
            let sig = Signature::FieldInsn {
                pattern: Some(pattern),
                string: None,
                type_name: None,
                slot: None,
                offset: 0,
                insn_index: *insn_index,
                base_reg: Some(*base_reg),
            };
            if sig.resolve(image) == Ok(target) {
                return Some(sig);
            }
        }
    }
    None
}

fn code_slice_up_to<'a>(image: &'a PeImage<'a>, rva: u32, max_len: usize) -> Option<&'a [u8]> {
    for (section, bytes) in image.code_sections() {
        let start = section.virtual_address;
        let end = start.saturating_add(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        if rva >= start && rva < end {
            let off = (rva - start) as usize;
            let take = max_len.min(bytes.len().saturating_sub(off));
            if take > 0 {
                return Some(&bytes[off..off + take]);
            }
        }
    }
    None
}

const fn iced_reg_to_x64_index(reg: Register) -> Option<u8> {
    match reg {
        Register::RAX => Some(0),
        Register::RCX => Some(1),
        Register::RDX => Some(2),
        Register::RBX => Some(3),
        Register::RSP => Some(4),
        Register::RBP => Some(5),
        Register::RSI => Some(6),
        Register::RDI => Some(7),
        Register::R8 => Some(8),
        Register::R9 => Some(9),
        Register::R10 => Some(10),
        Register::R11 => Some(11),
        Register::R12 => Some(12),
        Register::R13 => Some(13),
        Register::R14 => Some(14),
        Register::R15 => Some(15),
        _ => None,
    }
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

/// Who a CLI or MCP call is recorded as: `surface`, the CLI's `--by` label or the MCP client's
/// `agent:` label. A label inside the caller's own arguments (`attested_by`, `recorded_by`)
/// goes through [`parse_untrusted`] and must name that same caller, so no argument can raise a
/// record to `tool:` or speak for someone else.
fn caller_attestation(
    surface: &Attestation,
    args: &Value,
    what: &str,
) -> Result<Attestation, String> {
    if surface.is_tool() || surface.form() == crate::attest::AttestationForm::Model {
        return Err(format!(
            "{what}: '{surface}' cannot record through a CLI or MCP call; those record the caller's claim (agent: or person:)"
        ));
    }
    for key in ["attested_by", "recorded_by"] {
        let raw = match args.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(raw)) => raw,
            Some(_) => return Err(format!("{what}: {key} must be a string label")),
        };
        let claimed = parse_untrusted(raw).map_err(|e| format!("{what}: {key} refused: {e}"))?;
        if claimed != *surface {
            return Err(format!(
                "{what}: {key} '{claimed}' does not match the caller '{surface}'; the CLI sets it with --by, and an MCP client is recorded as its own agent: label"
            ));
        }
    }
    Ok(surface.clone())
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("{key} (non-empty string) is required"))
}

/// An optional RVA argument: absent or `null` is `None`, and anything else must be an RVA,
/// so a mistyped address is refused instead of dropped.
fn optional_rva_arg(args: &Value, key: &str) -> Result<Option<u32>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_rva_value(v)
            .map(Some)
            .ok_or_else(|| format!("{key} must be a hex RVA like 0x14200 or an integer")),
    }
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

fn primary_api_for_hit(hit: &sledgehammer_index::api_anchors::ApiAnchorHit) -> &str {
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
    use crate::goals::{GoalCatalog, StarterPackId};
    use sledgehammer_index::api_anchors::ApiAnchorHit;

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

    #[test]
    fn cli_and_mcp_callers_record_only_their_own_claims() {
        let agent = Attestation::agent("claude-code").unwrap();
        let none = json!({});
        assert_eq!(caller_attestation(&agent, &none, "t").unwrap(), agent);
        let same = json!({ "attested_by": "agent:claude-code", "recorded_by": null });
        assert_eq!(caller_attestation(&agent, &same, "t").unwrap(), agent);

        // A caller's own arguments can never claim a tool check, a model approval, or someone
        // else's word.
        for (args, expected) in [
            (
                json!({ "attested_by": "tool:goals-decompile@0.0.0" }),
                "claims a tool check",
            ),
            (
                json!({ "recorded_by": " Auto:auto_sig" }),
                "claims a tool check",
            ),
            (
                json!({ "attested_by": "model:claude-opus-5-5" }),
                "claims a model approval",
            ),
            (
                json!({ "attested_by": "person:owner" }),
                "does not match the caller",
            ),
            (
                json!({ "recorded_by": "agent:codex" }),
                "does not match the caller",
            ),
            (
                json!({ "attested_by": ["agent:claude-code"] }),
                "must be a string label",
            ),
        ] {
            let err = caller_attestation(&agent, &args, "t").unwrap_err();
            assert!(err.contains(expected), "{args}: {err}");
        }

        // The surfaces themselves can only be agents or persons.
        for surface in [
            Attestation::tool(tool_names::VERIFY, env!("CARGO_PKG_VERSION")).unwrap(),
            Attestation::model("claude-opus-5-5").unwrap(),
        ] {
            let err = caller_attestation(&surface, &none, "t").unwrap_err();
            assert!(
                err.contains("cannot record through a CLI or MCP call"),
                "{err}"
            );
        }
        let person = Attestation::person("cli").unwrap();
        assert_eq!(
            caller_attestation(&person, &json!({ "attested_by": "cli" }), "t").unwrap(),
            person
        );
    }
}
