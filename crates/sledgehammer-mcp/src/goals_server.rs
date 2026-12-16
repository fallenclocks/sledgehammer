//! Unified Goal-Driven MCP Server (`sledgehammer-mcp --goals-project <dir>`).
//!
//! Operates in two clean modes:
//!
//! 1. **Offline Discovery Mode (default):** Exposes 9 narrow, hypothesis-driven tools
//!    (`goals_list`, `goal_brief`, `anchor_search`, `function_inspect`, `struct_slice`,
//!    `propose_candidate`, `verify_candidates`, `plan_live_check`, `export_preview`)
//!    over a verified Sledgehammer project and its private `<project>/goals.json`.
//! 2. **Live Guided Session Mode (`--live`):** Explicit opt-in that delegates safe
//!    runtime tools (`live_pack_run`, `live_registries`, `live_scan`, `live_candidates`,
//!    `live_watch`, `live_hits`, `live_promote_watchpoint`, plus `session_*` when
//!    `--directions` is supplied) to an inner [`Session`]. Automatically refused when
//!    any attached engine pack declares `refuse_discovery_probes` for the title.
//!    Promoting a hardware watchpoint automatically records `Observed Live` evidence on
//!    the matching goal and runs static `struct_slice` fan-out to surface sibling fields.
//!
//! **Context & Privacy Contract:**
//! * Local strings, RTTI class names, and registry names are enabled by default for
//!   local dev sessions with an explicit provider-sharing notice in `initialize`, and
//!   can be masked at any time via `--redact` (counts, RVAs, and citations only).
//! * Hard-excluded regardless of `--redact`: raw EXE/code bytes, disassembly dumps,
//!   benchmark answer keys (`*_addresses.json`, `oracle.json`), and private recordings
//!   or screenshots unless explicitly invoked via directed `session_*` tools in `--live`
//!   mode.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sledgehammer_discover::{
    activity::{Client, Scope, Tool},
    api_anchors::{build_api_anchors, AnchorOptions, ApiAnchorReport},
    cfg,
    engine_pack::{
        apply::PackRun,
        identify::{identify, InstallFacts},
        Effect, Pack,
    },
    explorer::anchor_queue::{
        self, active_snapshot, AnchorQueueOptions, AnchorQueueReport, AnchorSignal,
    },
    flow::{self, Limits},
    goals::{
        open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance, Goal,
        GoalCandidate, GoalCatalog, GoalSource, GoalStatus, Playbook,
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
use sledgehammer_scan::{
    rtti::undecorate_type_name, sig::Signature, HookPreference, PeImage, Rva, TargetKind,
};

use crate::{directed, live, LiveLink, Session};

/// Notice returned in `initialize` whenever local project names/strings are enabled.
pub const LOCAL_CONTEXT_PRIVACY_NOTICE: &str = "Local dev context is ON: this server shares this project's RTTI class names, referenced strings, and registry names with your connected MCP client (which may transmit them to its cloud model provider). Start with --redact for counts and citations only. Raw EXE bytes, disassembly dumps, and benchmark answer keys are always excluded.";

/// Notice returned in `initialize` when `--redact` is active.
pub const REDACTED_PRIVACY_NOTICE: &str = "Redacted mode is ON (--redact): game strings, RTTI names, registry names, and field labels are masked; responses contain structural counts, RVAs, and citations only. Raw EXE bytes, disassembly dumps, and benchmark answer keys are always excluded.";

/// The 9 narrow Offline Discovery tools exposed in `--goals-project` mode.
pub const OFFLINE_TOOL_NAMES: &[&str] = &[
    "goals_list",
    "goal_brief",
    "anchor_search",
    "function_inspect",
    "struct_slice",
    "propose_candidate",
    "verify_candidates",
    "plan_live_check",
    "export_preview",
];

/// Safe runtime tools added when `--live` is explicitly enabled and no pack hazard refuses probes.
pub const LIVE_TOOL_NAMES: &[&str] = &[
    "live_status",
    "live_pack_run",
    "live_registries",
    "live_scan",
    "live_candidates",
    "live_watch",
    "live_hits",
    "live_promote_watchpoint",
];

/// Directed session tools added when `--live` and `--directions` are both active.
pub const SESSION_TOOL_NAMES: &[&str] = &[
    "session_brief",
    "session_look",
    "session_confirm",
    "session_next",
    "session_act",
    "session_score",
    "session_end",
];

const USAGE: &str = "expected <project> [--exe <game.exe>] [--redact] [--live [--live-pipe <name>] [--free-play]] [--pack <pack.json>]... [--directions <directions.json>] [--title <id>] [--install <dir>] [--desktop-activity codex|claude|antigravity|local-check] [--describe | --client-config codex|claude|antigravity]";

/// Configuration for launching a [`GoalsServer`].
#[derive(Debug, Clone)]
pub struct GoalsConfig {
    /// Path to the private Sledgehammer project directory (from `sledgehammer-discover run`).
    pub project_dir: PathBuf,
    /// Optional path to the exact game executable matching the project's `main_sha256`.
    pub exe_path: Option<PathBuf>,
    /// When `true`, masks game strings, RTTI names, registry names, and field labels.
    pub redact: bool,
    /// Explicit opt-in for Live Guided Session tools (`--live`).
    pub live: bool,
    /// Optional recorder live-link pipe name (default `sledgehammer-live`).
    pub live_pipe: Option<String>,
    /// Optional engine packs for hazard checks and live pack walks.
    pub packs: Vec<PathBuf>,
    /// Optional `sledgehammer.run-directions/1` file for directed sessions.
    pub directions: Option<PathBuf>,
    /// Optional explicit title ID for engine-pack hazard matching.
    pub title: Option<String>,
    /// Optional game install directory for engine-pack recognition clues.
    pub install: Option<PathBuf>,
    /// Opt-in free-play flag forwarded only when `--live` is active.
    pub free_play: bool,
    /// Optional Desktop activity client label (`--desktop-activity`).
    pub activity_client: Option<Client>,
}

impl GoalsConfig {
    /// Creates an Offline Discovery configuration for `project_dir`.
    #[must_use]
    pub fn offline(project_dir: PathBuf) -> Self {
        Self {
            project_dir,
            exe_path: None,
            redact: false,
            live: false,
            live_pipe: None,
            packs: Vec::new(),
            directions: None,
            title: None,
            install: None,
            free_play: false,
            activity_client: None,
        }
    }
}

/// Unified Goal-Driven MCP server backed by a verified Sledgehammer project.
pub struct GoalsServer {
    project_dir: PathBuf,
    build: String,
    revision: String,
    report_sha256: Option<String>,
    redact: bool,
    live_requested: bool,
    probes_refused: Option<String>,
    activity_client: Option<Client>,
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
    live_session: Option<Session>,
    callers_by_rva: BTreeMap<u32, Vec<u32>>,
    callees_by_rva: BTreeMap<u32, Vec<u32>>,
    globals_read_by_rva: BTreeMap<u32, Vec<u32>>,
    globals_written_by_rva: BTreeMap<u32, Vec<u32>>,
}

/// Checks whether a user-supplied file path points to a benchmark answer key or oracle
/// that is hard-excluded from MCP sessions.
fn is_forbidden_answer_key_path(path: &Path) -> bool {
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

impl GoalsServer {
    /// Opens a Goal-Driven MCP server for `config`, failing closed on mismatched EXEs,
    /// invalid projects, forbidden answer-key inputs, or invalid packs/directions.
    ///
    /// # Errors
    /// Returns an error if the project cannot be opened, `--exe` mismatches the project build,
    /// or `--live` is requested without `--exe`.
    pub fn open(config: GoalsConfig) -> Result<Self, String> {
        for p in config
            .packs
            .iter()
            .chain(config.directions.iter())
            .chain(config.exe_path.iter())
        {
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

        let anchor_queue: AnchorQueueReport = match load_sidecar("anchor-queue.json")? {
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("anchor-queue: {e}"))?
            }
            None => anchor_queue::query(&project_dir, AnchorQueueOptions::default())
                .unwrap_or_else(|_| AnchorQueueReport {
                    schema: anchor_queue::ANCHOR_QUEUE_SCHEMA.to_owned(),
                    build: project.main_sha256.clone(),
                    include_middleware: false,
                    include_unanchored: false,
                    counts: anchor_queue::AnchorQueueCounts::default(),
                    next_step: None,
                    items: Vec::new(),
                }),
        };

        let (catalog, reconciled) = open_or_init_project(&project_dir)?;
        if reconciled.build_changed
            || reconciled.revision_changed
            || !project_dir
                .join(sledgehammer_discover::goals::GOALS_FILENAME)
                .exists()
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

        // Load engine packs and evaluate discovery-probe hazards up front so both Offline
        // (`plan_live_check`) and Live (`--live`) strictly honor `refuse_discovery_probes`.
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

        let live_session = if config.live {
            if probes_refused.is_some() {
                // Automatically refuse live probes without failing offline tools.
                None
            } else {
                let Some(ref bytes) = exe_bytes else {
                    return Err(
                        "--live requires --exe <game.exe> matching the project build".into(),
                    );
                };
                let mut session = Session::open(bytes, None)?;
                if let Some(ref pipe) = config.live_pipe {
                    session.set_live_link(crate::pipe_link(pipe.clone()));
                }
                if config.free_play {
                    session.allow_free_play();
                }
                if !loaded_packs.is_empty() {
                    session.apply_pack_hazards(
                        &loaded_packs,
                        &exe_name,
                        config.title.as_deref(),
                        config.install.as_deref(),
                    )?;
                    if let Some(why) = session.probes_refused() {
                        probes_refused = Some(why.to_owned());
                    }
                }
                if probes_refused.is_some() {
                    None
                } else {
                    if let Some(ref dir_path) = config.directions {
                        let bytes = std::fs::read(dir_path)
                            .map_err(|e| format!("--directions {}: {e}", dir_path.display()))?;
                        session.direct(&bytes, &exe_name, &loaded_packs)?;
                    }
                    Some(session)
                }
            }
        } else {
            None
        };

        // Pre-index callgraph and global read/write maps once for instant O(log n) inspection.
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
            redact: config.redact,
            live_requested: config.live,
            probes_refused,
            activity_client: config.activity_client,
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
            live_session,
            callers_by_rva,
            callees_by_rva,
            globals_read_by_rva,
            globals_written_by_rva,
        })
    }

    /// Replaces the live-link transport on the inner live session (for deterministic tests).
    pub fn set_live_link(&mut self, link: LiveLink) {
        if let Some(session) = &mut self.live_session {
            session.set_live_link(link);
        }
    }

    /// `true` when Live Guided Session tools are currently active (not refused by pack hazards).
    #[must_use]
    pub fn is_live_active(&self) -> bool {
        self.live_session.is_some() && self.probes_refused.is_none()
    }

    /// Reason why `--live` probes were refused by an engine-pack hazard, if any.
    #[must_use]
    pub fn probes_refused(&self) -> Option<&str> {
        self.probes_refused.as_deref()
    }

    /// Active mode label (`"offline"` or `"live"`).
    #[must_use]
    pub fn mode_label(&self) -> &'static str {
        if self.is_live_active() {
            "live"
        } else {
            "offline"
        }
    }

    /// Desktop activity scope when `--desktop-activity` was requested.
    #[must_use]
    pub fn desktop_activity(&self) -> Option<(Scope, Client)> {
        let client = self.activity_client?;
        Some((
            Scope::new(
                &self.project_dir,
                &self.build,
                &self.revision,
                self.report_sha256.as_deref(),
            )?,
            client,
        ))
    }

    /// Maps an advertised tool name into Desktop's public activity categories.
    #[must_use]
    pub fn activity_tool(&self, name: &str) -> Option<Tool> {
        if self.advertises(name) {
            Some(match name {
                "plan_live_check" => Tool::NextExperiment,
                "goal_brief" | "function_inspect" | "struct_slice" => Tool::ExplainEvidence,
                _ => Tool::Research,
            })
        } else {
            None
        }
    }

    /// `true` when `name` is in the active server's advertised tool list.
    #[must_use]
    pub fn advertises(&self, name: &str) -> bool {
        if OFFLINE_TOOL_NAMES.contains(&name) {
            return true;
        }
        if self.is_live_active() {
            if LIVE_TOOL_NAMES.contains(&name) {
                return true;
            }
            if self
                .live_session
                .as_ref()
                .is_some_and(|s| s.directed.is_some())
                && SESSION_TOOL_NAMES.contains(&name)
            {
                return true;
            }
        }
        false
    }

    /// Returns the JSON array of tool definitions advertised by this server.
    #[must_use]
    pub fn tools(&self) -> Value {
        let mut list = offline_tools(self.redact);
        if self.is_live_active() {
            if let Some(session) = &self.live_session {
                if let Value::Array(live_all) = live::tools(true) {
                    for mut tool in live_all {
                        let name = tool["name"].as_str().unwrap_or("");
                        if LIVE_TOOL_NAMES.contains(&name) {
                            if name == "live_promote_watchpoint" {
                                if let Some(props) = tool
                                    .pointer_mut("/inputSchema/properties")
                                    .and_then(Value::as_object_mut)
                                {
                                    props.insert(
                                        "goal_id".into(),
                                        json!({
                                            "type": "string",
                                            "description": "Optional goal ID in goals.json to update to Observed Live (defaults to matching `id`). Also runs static struct_slice fan-out to surface sibling fields."
                                        }),
                                    );
                                }
                            }
                            list.push(tool);
                        }
                    }
                }
                if let Some(ref dir) = session.directed {
                    list.extend(directed::tools(dir));
                }
            }
        }
        Value::Array(list)
    }

    /// Handles one JSON-RPC 2.0 MCP message. Notifications return `None`.
    pub fn handle(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id")?;
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
        let result = match method {
            "initialize" => Ok(self.initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tools() })),
            "tools/call" => Ok(self.call(&params)),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
            Err((code, message)) => {
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
            }
        })
    }

    fn initialize(&self, params: &Value) -> Value {
        let mode = if self.is_live_active() {
            "goals-live"
        } else {
            "goals-offline"
        };
        let tools = self.tools();
        let mut init = crate::initialize(params, mode, &tools);
        init["serverInfo"]["build"] = json!(self.build);
        init["serverInfo"]["revision"] = json!(self.revision);
        init["serverInfo"]["mode"] = json!(self.mode_label());
        init["serverInfo"]["redacted"] = json!(self.redact);
        init["serverInfo"]["live_requested"] = json!(self.live_requested);
        init["serverInfo"]["live_active"] = json!(self.is_live_active());
        if let Some(why) = &self.probes_refused {
            init["serverInfo"]["live_refused_reason"] = json!(why);
        }
        let notice = if self.redact {
            REDACTED_PRIVACY_NOTICE
        } else {
            LOCAL_CONTEXT_PRIVACY_NOTICE
        };
        init["serverInfo"]["privacy_notice"] = json!(notice);
        let extra = if self.is_live_active() {
            "Live Guided Session tools are active. Promoting a watchpoint records Observed Live evidence on the matching goal and automatically returns static sibling struct fields."
        } else if let Some(why) = &self.probes_refused {
            why.as_str()
        } else {
            "Offline Discovery Mode is active (9 tools). Start with goals_list -> goal_brief -> anchor_search -> function_inspect / struct_slice -> propose_candidate -> verify_candidates. Proposals only move goals to Lead; only the maintainer can Approve."
        };
        init["instructions"] = json!(format!("{extra} {notice}"));
        init
    }

    fn call(&mut self, params: &Value) -> Value {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        if (name.starts_with("live_") || name.starts_with("session_")) && !self.is_live_active() {
            let msg = if let Some(why) = &self.probes_refused {
                format!("live tool '{name}' refused by engine-pack hazard: {why}")
            } else {
                format!(
                    "live tool '{name}' is unavailable in Offline Discovery Mode (restart with --live and --exe <game.exe>)"
                )
            };
            return json!({
                "content": [{ "type": "text", "text": msg }],
                "isError": true,
            });
        }

        let out = match name {
            "goals_list" => self.tool_goals_list(&args),
            "goal_brief" => self.tool_goal_brief(&args),
            "anchor_search" => self.tool_anchor_search(&args),
            "function_inspect" => self.tool_function_inspect(&args),
            "struct_slice" => self.tool_struct_slice(&args),
            "propose_candidate" => self.tool_propose_candidate(&args),
            "verify_candidates" => self.tool_verify_candidates(&args),
            "plan_live_check" => self.tool_plan_live_check(&args),
            "export_preview" => self.tool_export_preview(),
            "live_promote_watchpoint" => self.tool_live_promote_watchpoint(&args),
            other if self.advertises(other) => self.delegate_live_tool(other, &args),
            other => Err(format!("unknown or disabled tool '{other}'")),
        };

        match out {
            Ok(mut v) => {
                let picture = v.as_object_mut().and_then(|o| o.remove("jpeg_base64"));
                let mut content = vec![json!({ "type": "text", "text": v.to_string() })];
                if let Some(data) = picture {
                    content
                        .push(json!({ "type": "image", "data": data, "mimeType": "image/jpeg" }));
                }
                json!({ "content": content, "structuredContent": v })
            }
            Err(e) => json!({
                "content": [{ "type": "text", "text": e }],
                "isError": true,
            }),
        }
    }

    fn reload_goals(&mut self) -> Result<(), String> {
        let (catalog, _) = open_or_init_project(&self.project_dir)?;
        self.catalog = catalog;
        Ok(())
    }

    fn redact_text(&self, text: &str) -> String {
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

    // -------------------------------------------------------------------------
    // Offline Discovery Tools (9 tools)
    // -------------------------------------------------------------------------

    fn tool_goals_list(&mut self, args: &Value) -> Result<Value, String> {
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
            "mode": self.mode_label(),
            "redacted": self.redact,
            "live_refused_reason": self.probes_refused,
            "counts": self.catalog.counts(),
            "goals": goals,
        }))
    }

    fn tool_goal_brief(&mut self, args: &Value) -> Result<Value, String> {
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
            if item.signals.iter().any(|s| preferred_signals.contains(s)) {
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

    fn tool_anchor_search(&self, args: &Value) -> Result<Value, String> {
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

        // 1. Anchor queue items (balanced structural leads; hides middleware by default).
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

        // 2. API boundary anchors when searching by category or query.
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

        // 3. RTTI classes, referenced strings, registries, and reflection clusters (when query given
        //    and not redacted, or matched by RVA).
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
                        sledgehammer_discover::catalog::EntryName::Text(t) => t.clone(),
                        sledgehammer_discover::catalog::EntryName::Hash(h) => {
                            format!("hash_{h:016X}")
                        }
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
                            sledgehammer_discover::engine_pack::recipe::Cell::Text(t)
                                if t.to_ascii_lowercase().contains(q) =>
                            {
                                Some(t.as_str())
                            }
                            _ => None,
                        });
                        let rva_hit = row.iter().find_map(|c| match c {
                            sledgehammer_discover::engine_pack::recipe::Cell::Rva(r) => Some(*r),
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

    fn tool_function_inspect(&self, args: &Value) -> Result<Value, String> {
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

        // Static flow/CFG summary (no raw disassembly bytes or mnemonics).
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

    fn tool_struct_slice(&self, args: &Value) -> Result<Value, String> {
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

    fn compute_struct_slice(
        &self,
        owner: Option<&str>,
        fn_rva: Option<u32>,
        base_reg: Option<u8>,
        insn_rva: Option<u32>,
        limit: usize,
    ) -> Result<Value, String> {
        // Grouped by (deref_path, offset) -> FieldSliceAccumulator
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

        // Helper to analyze one function via cfg + flow without emitting raw disassembly.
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

            // If we have an exact watched instruction RVA, resolve which argument register owns it.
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

            // Also include any live-structures.json sites for this function.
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

        // Owner RTTI class lookup: analyze up to 24 virtual methods on `RCX` (`owner == 0`)
        // and fold in any static reflection clusters matching that class.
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

    fn tool_propose_candidate(&mut self, args: &Value) -> Result<Value, String> {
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
                .map_or_else(|| format!("mcp-prop-{}", i + 1), str::to_owned);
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
        save_to_project(&self.project_dir, &self.catalog)?;
        let assess = self.catalog.assess(&updated);
        Ok(json!({
            "goal_id": updated.id,
            "status": updated.status.as_str(),
            "hold_reason": updated.hold_reason,
            "assessment": assess,
            "note": "Saved to goals.json. AI proposals only reach Lead (or Held on conflict); run verify_candidates and let the maintainer explicitly Approve.",
        }))
    }

    fn tool_verify_candidates(&mut self, args: &Value) -> Result<Value, String> {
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
        save_to_project(&self.project_dir, &self.catalog)?;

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

    fn tool_plan_live_check(&mut self, args: &Value) -> Result<Value, String> {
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
                    "1. Use anchor_search (api_category: render/file_io/input/audio) and function_inspect to locate the caller above the OS/GPU boundary.",
                    "2. Attach a unique Pattern or StringRef locator with propose_candidate and run verify_candidates.",
                    "3. Optionally confirm in a short live recording that the function executes on every frame or asset load."
                ],
            }),
        };

        Ok(json!({
            "goal_id": goal.id,
            "status": goal.status.as_str(),
            "playbook": goal.playbook.as_str(),
            "live_allowed": true,
            "live_currently_active": self.is_live_active(),
            "plan": plan,
        }))
    }

    fn tool_export_preview(&mut self) -> Result<Value, String> {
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

    // -------------------------------------------------------------------------
    // Live Guided Session Delegation + Watchpoint -> Goal & struct_slice Fan-Out
    // -------------------------------------------------------------------------

    fn delegate_live_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let session = self
            .live_session
            .as_mut()
            .ok_or("live session is not active")?;
        let mut reply = match name {
            "live_status" => session.live_status()?,
            "live_scan" => session.live_scan(args)?,
            "live_candidates" => session.live_candidates(args)?,
            "live_watch" => session.live_watch(args)?,
            "live_hits" => session.live_hits()?,
            "live_registries" => session.live_registries(args)?,
            "live_pack_run" => session.live_pack_run(args)?,
            "session_brief" => session.session_brief(args)?,
            "session_look" => session.session_look(args)?,
            "session_confirm" => session.session_confirm(args)?,
            "session_next" => session.session_next()?,
            "session_act" => session.session_act(args)?,
            "session_score" => session.session_score(args)?,
            "session_end" => session.session_end()?,
            other => return Err(format!("unsupported live tool '{other}'")),
        };
        if self.redact {
            match name {
                "live_registries" => redact_live_registries_value(&mut reply),
                "live_hits" => redact_live_hits_value(&mut reply),
                _ => {}
            }
        }
        Ok(reply)
    }

    fn tool_live_promote_watchpoint(&mut self, args: &Value) -> Result<Value, String> {
        let explicit_goal_id = args
            .get("goal_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let id_arg = args.get("id").and_then(Value::as_str).map(str::to_owned);

        let mut forwarded = args.clone();
        if let Some(obj) = forwarded.as_object_mut() {
            obj.remove("goal_id");
        }

        let mut promoted = {
            let session = self
                .live_session
                .as_mut()
                .ok_or("live session is not active")?;
            session.live_promote_watchpoint(&forwarded)?
        };

        let fn_rva = promoted.get("fn_rva").and_then(parse_rva_value);
        let insn_rva = promoted.get("insn_rva").and_then(parse_rva_value);
        let offset_bytes = promoted
            .get("offset_bytes")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let hit_count = promoted
            .pointer("/locator/hits")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let owner_class = promoted
            .pointer("/locator/owner_class")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let sig: Option<Signature> = promoted
            .get("signature")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let base_reg = match &sig {
            Some(Signature::FieldInsn { base_reg, .. }) => *base_reg,
            _ => None,
        };

        // 1. Automatically attach `Observed Live` evidence to matching goal in goals.json!
        self.reload_goals()?;
        let target_goal_id = explicit_goal_id.or_else(|| {
            id_arg
                .as_deref()
                .filter(|id| self.catalog.get(id).is_some())
                .map(str::to_owned)
        });
        let goal_update = if let Some(goal_id) = target_goal_id {
            if let Some(goal) = self.catalog.get(&goal_id) {
                let goal_kind = goal.kind;
                let candidate_update = match (goal_kind, offset_bytes, &sig) {
                    (TargetKind::FieldOffset, Some(off), Some(signature)) => Some(GoalCandidate {
                        kind: TargetKind::FieldOffset,
                        rva: Some(off),
                        fn_rva,
                        signatures: vec![signature.clone()],
                        contract: None,
                        icf_shared: false,
                        hook_mechanism: None,
                        verified_build: None,
                        verification_errors: Vec::new(),
                    }),
                    _ => None,
                };
                let ev_summary = format!(
                    "Hardware watchpoint hit {hit_count}x at {} (fn {}, offset +0x{:X}).",
                    promoted["insn_rva"].as_str().unwrap_or("?"),
                    promoted["fn_rva"].as_str().unwrap_or("?"),
                    offset_bytes.unwrap_or(0),
                );
                let ev_item = EvidenceItem {
                    id: format!(
                        "wp:{}:0x{:X}",
                        promoted["id"].as_str().unwrap_or(&goal_id),
                        insn_rva.unwrap_or(0)
                    ),
                    kind: EvidenceKind::LiveWatchpoint,
                    stance: EvidenceStance::Supporting,
                    summary: ev_summary,
                    source_ref: format!(
                        "watchpoint:fn:0x{:08X}@0x{:X}",
                        fn_rva.unwrap_or(0),
                        insn_rva.unwrap_or(0)
                    ),
                    build: self.build.clone(),
                    project_revision: Some(self.revision.clone()),
                    target_value: offset_bytes,
                    stale: false,
                };
                match self
                    .catalog
                    .record_live_observation(&goal_id, candidate_update, ev_item)
                {
                    Ok(updated) => {
                        let status_str = updated.status.as_str().to_owned();
                        save_to_project(&self.project_dir, &self.catalog)?;
                        Some(json!({
                            "goal_id": goal_id,
                            "status": status_str,
                            "saved": true,
                        }))
                    }
                    Err(e) => Some(json!({
                        "goal_id": goal_id,
                        "saved": false,
                        "warning": e,
                    })),
                }
            } else {
                Some(json!({
                    "goal_id": goal_id,
                    "saved": false,
                    "warning": format!("goal '{goal_id}' not found in goals.json"),
                }))
            }
        } else {
            None
        };

        // 2. Automatic static `struct_slice` fan-out from the watched instruction & owner class!
        let sibling_slice = if fn_rva.is_some() || (!self.redact && owner_class.is_some()) {
            let owner_for_slice = if self.redact {
                None
            } else {
                owner_class.as_deref()
            };
            self.compute_struct_slice(owner_for_slice, fn_rva, base_reg, insn_rva, 48)
                .ok()
        } else {
            None
        };

        if self.redact {
            if let Some(loc) = promoted.get_mut("locator").and_then(Value::as_object_mut) {
                if let Some(oc) = loc
                    .get("owner_class")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    loc.insert(
                        "owner_class".into(),
                        json!(self.redact_text(&undecorate_type_name(&oc))),
                    );
                }
            }
            if let Some(sig_obj) = promoted.get_mut("signature").and_then(Value::as_object_mut) {
                for key in ["type_name", "string"] {
                    if sig_obj.get(key).is_some_and(Value::is_string) {
                        sig_obj.insert(key.into(), json!("[redacted]"));
                    }
                }
            }
        }

        if let Some(obj) = promoted.as_object_mut() {
            if let Some(update) = goal_update {
                obj.insert("goal_update".into(), update);
            }
            if let Some(slice) = sibling_slice {
                obj.insert("sibling_fields".into(), slice);
            }
        }

        Ok(promoted)
    }
}

/// CLI entry point for `sledgehammer-mcp --goals-project <dir> [...]`.
///
/// Returns `Ok(Some(server))` to start serving JSON-RPC on stdio, or `Ok(None)` when
/// `--describe` or `--client-config` printed its output and exited cleanly.
///
/// # Errors
/// Fails closed on invalid arguments, forbidden answer-key paths, or project mismatches.
pub fn launch(args: &[String]) -> Result<Option<GoalsServer>, String> {
    let (project, rest) = args.split_first().ok_or_else(|| USAGE.to_owned())?;
    let mut config = GoalsConfig::offline(PathBuf::from(project));
    let mut describe = false;
    let mut client_config: Option<String> = None;
    let mut activity_label: Option<String> = None;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--exe" => {
                i += 1;
                config.exe_path =
                    Some(PathBuf::from(rest.get(i).ok_or("--exe needs a file path")?));
            }
            "--redact" => config.redact = true,
            "--live" => config.live = true,
            "--live-pipe" => {
                i += 1;
                config.live_pipe =
                    Some(rest.get(i).ok_or("--live-pipe needs a pipe name")?.clone());
            }
            "--free-play" => config.free_play = true,
            "--pack" => {
                i += 1;
                config.packs.push(PathBuf::from(
                    rest.get(i).ok_or("--pack needs a file path")?,
                ));
            }
            "--directions" => {
                i += 1;
                config.directions = Some(PathBuf::from(
                    rest.get(i).ok_or("--directions needs a file path")?,
                ));
            }
            "--title" => {
                i += 1;
                config.title = Some(rest.get(i).ok_or("--title needs a title ID")?.clone());
            }
            "--install" => {
                i += 1;
                config.install = Some(PathBuf::from(
                    rest.get(i).ok_or("--install needs a directory path")?,
                ));
            }
            "--desktop-activity" => {
                i += 1;
                let label = rest
                    .get(i)
                    .ok_or("--desktop-activity needs codex|claude|antigravity|local-check")?;
                let client = match label.as_str() {
                    "codex" => Client::Codex,
                    "claude" => Client::Claude,
                    "antigravity" => Client::Antigravity,
                    "local-check" => Client::LocalCheck,
                    _ => return Err(USAGE.to_owned()),
                };
                config.activity_client = Some(client);
                activity_label = Some(label.clone());
            }
            "--describe" => describe = true,
            "--client-config" => {
                i += 1;
                client_config = Some(
                    rest.get(i)
                        .ok_or("--client-config needs codex|claude|antigravity")?
                        .clone(),
                );
            }
            other => return Err(format!("unexpected argument '{other}' ({USAGE})")),
        }
        i += 1;
    }

    if config.free_play && !config.live {
        return Err("--free-play requires --live".into());
    }

    let server = GoalsServer::open(config.clone())?;

    if describe {
        println!("{}", server.initialize(&Value::Null)["serverInfo"]);
        return Ok(None);
    }

    if let Some(client) = client_config {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let command = exe.to_str().ok_or("non-UTF-8 executable path")?;
        let project_str = server
            .project_dir
            .to_str()
            .ok_or("non-UTF-8 project path")?;
        if command
            .chars()
            .chain(project_str.chars())
            .any(char::is_control)
        {
            return Err("invalid control character in path".into());
        }
        let mut cli_args: Vec<String> = vec!["--goals-project".into(), project_str.into()];
        if let Some(ref exe_path) = config.exe_path {
            let abs = exe_path.canonicalize().unwrap_or_else(|_| exe_path.clone());
            cli_args.push("--exe".into());
            cli_args.push(abs.display().to_string());
        }
        if config.redact {
            cli_args.push("--redact".into());
        }
        if config.live {
            cli_args.push("--live".into());
        }
        if config.free_play {
            cli_args.push("--free-play".into());
        }
        if let Some(ref pipe) = config.live_pipe {
            cli_args.push("--live-pipe".into());
            cli_args.push(pipe.clone());
        }
        for pack in &config.packs {
            let abs = pack.canonicalize().unwrap_or_else(|_| pack.clone());
            cli_args.push("--pack".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref dir) = config.directions {
            let abs = dir.canonicalize().unwrap_or_else(|_| dir.clone());
            cli_args.push("--directions".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref title) = config.title {
            cli_args.push("--title".into());
            cli_args.push(title.clone());
        }
        if let Some(ref install) = config.install {
            let abs = install.canonicalize().unwrap_or_else(|_| install.clone());
            cli_args.push("--install".into());
            cli_args.push(abs.display().to_string());
        }
        if let Some(ref label) = activity_label {
            if label != &client {
                return Err("--desktop-activity label must match --client-config client".into());
            }
            cli_args.push("--desktop-activity".into());
            cli_args.push(label.clone());
        }
        if cli_args.iter().any(|a| a.chars().any(char::is_control)) {
            return Err("invalid control character in argument".into());
        }
        let args_json = json!(cli_args);
        match client.as_str() {
            "codex" => println!(
                "[mcp_servers.sledgehammer_goals]\ncommand = {}\nargs = {args_json}",
                json!(command)
            ),
            "antigravity" => println!(
                "{}",
                json!({"mcpServers":{"sledgehammer_goals":{"command":command,"args":args_json}}})
            ),
            "claude" => println!(
                "{}",
                json!({"mcpServers":{"sledgehammer_goals":{"type":"stdio","command":command,"args":args_json}}})
            ),
            _ => return Err("expected --client-config codex|claude|antigravity".into()),
        }
        return Ok(None);
    }

    Ok(Some(server))
}

fn offline_tools(redact: bool) -> Vec<Value> {
    let context_note = if redact {
        " Redacted mode is active: game strings/names are masked."
    } else {
        ""
    };
    vec![
        json!({
            "name": "goals_list",
            "description": format!("List project goals with unambiguous 5-state status (pending, lead, observed_live, approved, held), missing evidence, conflicts, staleness, and recommended next_check.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "status": { "type": "string", "enum": ["pending", "lead", "observed_live", "approved", "held"] },
                    "playbook": { "type": "string", "enum": ["registry_mine", "static_api", "action_trace", "value_watchpoint"] },
                    "source": { "type": "string", "enum": ["framework_wish", "framework_screen_value", "framework_table_key", "starter_pack", "custom"] }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "goal_brief",
            "description": format!("Return the full cited evidence packet (supporting, contradictory, and stale citations), candidate locator, verification errors, and suggested starting anchors for one goal.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string", "description": "Exact goal ID from goals_list." }
                },
                "required": ["goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "anchor_search",
            "description": format!("Search the balanced anchor queue, PE API boundaries, RTTI classes, referenced strings, registries, and static reflection clusters. Hides library::* middleware by default.{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Substring or hex RVA (0x...) to search." },
                    "signal": { "type": "string", "description": "Filter by anchor signal (watchpoint, live_pack, live_registry, engine_pack, registrar, registry_target, reflection_cluster, api_boundary, string_global_write, vtable_method)." },
                    "api_category": { "type": "string", "enum": ["render", "file_io", "input", "audio", "network", "window_lifecycle", "other"] },
                    "include_middleware": { "type": "boolean", "description": "Include matched library::* middleware (default false)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 50 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "function_inspect",
            "description": format!("Inspect one function RVA: callers, callees, globals read/written, strings, RTTI vtable slots, API boundary hops, watchpoints, and static field-access summary (no raw code bytes or disassembly).{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rva": { "description": "Function RVA as hex string (0x14200) or integer." }
                },
                "required": ["rva"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "struct_slice",
            "description": format!("Extract static field reads/writes and reflection/structure offsets for an RTTI owner class or a (function_rva, base_reg/insn_rva) receiver register (no raw code bytes or disassembly).{context_note}"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "owner": { "type": "string", "description": "RTTI class name (disabled in --redact mode)." },
                    "function_rva": { "description": "Function RVA to analyze statically." },
                    "base_reg": { "type": "integer", "minimum": 0, "maximum": 15, "description": "Optional x64 register index (1=RCX, 2=RDX, 8=R8, 9=R9)." },
                    "insn_rva": { "description": "Optional instruction RVA whose base owner should be sliced." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "propose_candidate",
            "description": "Attach a candidate locator (Function/Data/Vtable/FieldOffset + signatures) and cited evidence to a goal in goals.json. Moves Pending -> Lead only (auto-holds on conflict; never approves or silently reopens Held).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" },
                    "kind": { "type": "string", "enum": ["function", "data", "vtable", "field_offset"] },
                    "rva": { "description": "Proposed RVA or field offset (hex string or integer)." },
                    "fn_rva": { "description": "Containing function RVA for field_offset locators." },
                    "signatures": { "type": "array", "items": { "type": "object" }, "description": "sledgehammer-scan Signature objects." },
                    "contract": { "type": "string" },
                    "icf_shared": { "type": "boolean" },
                    "hook_mechanism": { "type": "string", "enum": ["inline_prologue", "intra_func_call_site", "rdata_vtable_slot", "instance_shadow_vtable"] },
                    "evidence": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "string" },
                                "kind": { "type": "string", "enum": ["ai_proposal", "static_anchor", "engine_pack_disk"] },
                                "summary": { "type": "string" },
                                "source_ref": { "type": "string" }
                            },
                            "required": ["summary", "source_ref"]
                        }
                    }
                },
                "required": ["goal_id", "evidence"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "verify_candidates",
            "description": "Deterministically resolve candidate locators for one goal or all goals against the exact project EXE, reporting uniqueness, signature conflicts, and /OPT:ICF hook safety.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string", "description": "Optional single goal ID; omit to verify all goals with candidates." }
                },
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "openWorldHint": false }
        }),
        json!({
            "name": "plan_live_check",
            "description": "Generate a concrete live-verification recipe (watchpoint steps, run-directions trial plan, or live registry walk) for a goal, respecting active engine-pack hazards.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "goal_id": { "type": "string" }
                },
                "required": ["goal_id"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
        json!({
            "name": "export_preview",
            "description": "Read-only preview of what currently Approved bindings vs. Held tombstones will emit on export, plus readiness warnings.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }),
    ]
}

fn redact_live_registries_value(value: &mut Value) {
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

fn redact_live_hits_value(value: &mut Value) {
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

fn redact_goal_for_output(goal: &mut Goal) {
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

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("{key} (non-empty string) is required"))
}

fn parse_hex_or_dec_u32(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse().ok()
    }
}

fn parse_rva_value(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|u| u32::try_from(u).ok()),
        Value::String(s) => parse_hex_or_dec_u32(s),
        _ => None,
    }
}

fn parse_rva_arg(args: &Value, key: &str) -> Result<u32, String> {
    args.get(key)
        .and_then(parse_rva_value)
        .ok_or_else(|| format!("{key} (hex RVA like 0x14200 or integer) is required"))
}

fn parse_target_kind(raw: &str) -> Result<TargetKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "function" => Ok(TargetKind::Function),
        "data" => Ok(TargetKind::Data),
        "vtable" => Ok(TargetKind::Vtable),
        "field_offset" => Ok(TargetKind::FieldOffset),
        other => Err(format!("unknown target kind '{other}'")),
    }
}

/// Maps x64 register encoding (0=RAX, 1=RCX, 2=RDX, 8=R8, 9=R9) to Windows x64
/// parameter index (`0..=3`) used by `sledgehammer_discover::flow`.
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
