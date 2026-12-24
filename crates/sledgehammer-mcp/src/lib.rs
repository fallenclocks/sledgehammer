//! An MCP tool server over one game image: the AI handoff of the discovery pipeline.
//!
//! Rules name what the image states outright (see
//! [`sledgehammer_discover::naming::rule_names`]), and its own assertions and logs name some
//! functions (see [`sledgehammer_discover::self_names`]). Everything else goes to an AI model,
//! which connects to this server over stdio and works through it:
//!
//! 1. `overview` says how much is named and how.
//! 2. `next_unnamed` lists unnamed functions whose context says the most.
//! 3. `function_context` shows one function's strings, registry names, vtable slots,
//!    callers, callees and shared globals, with the names already known.
//! 4. `propose_name` records a name as [`Evidence::AiProposed`]. A proposal never
//!    replaces a name with better evidence; the verify stage later upgrades names it
//!    confirms in the running game.
//!
//! Better than one function at a time, where the program suits it: `list_pieces` shows the
//! source files the program was made from in one line each, `piece_context` one of them
//! whole, and `propose_names` names its functions together (see the `pieces` module).
//!
//! Trace activity is an observation only. A proposed name cannot assign an ABI,
//! override a registry entry or promote itself to a stronger grade.
//!
//! With gameplay traces loaded (see `sledgehammer-trace`), the model also gets
//! `trace_leads`, `trace_episodes`, `trace_contrast`, `trace_around`,
//! `trace_events` (moments in unmarked play) and `trace_timeline`: what ran
//! while the player did what. A trace association cannot certify a role.
//!
//! To run its own experiments, the model writes a play script (timed key presses with
//! markers) and checks it with `check_play_script`; the developer replays it overnight
//! with the self-test harness (`-Scenario record -PlayScript`), and the resulting trace
//! comes back through `--trace`.
//!
//! While the developer plays with the recorder running, the `live_*` tools talk to the
//! game over the recorder's live link. Observed hits remain leads for review.
//!
//! In an AI-run session (the developer starts the recording with `-AiSession`) the
//! model also sees and plays the game itself: `live_screenshot` returns a picture of
//! the game window, `live_trace` loads the trace while it grows, `live_end` ends the
//! session, and with `--free-play` `live_play` replays a short script of the model's
//! own (see the `ai_session` module for the limits the game keeps).
//!
//! With the game's run directions (`--directions`) the model runs such a session
//! through the `session_*` tools instead: it looks, says which state of the
//! directions the picture shows, and sends listed actions one at a time, each
//! recorded with its verdict in a private journal and scored per wish (see the
//! `directed` module for what those tools keep).
//!
//! Every answer is compact JSON meant for a model, not a person.
//!
//! The server reads files and runs no game code; the live tools ask the recorder inside
//! the game, and `live_write` changes the running game's memory on request (single
//! player, developer only). Its answers hold the game's strings and names: run it on the developer's own machine, with a model the developer chose.

mod ai_session;
pub mod assistant;
pub mod autopilot;
mod directed;
mod evidence;
pub mod game;
pub mod goals_server;
mod harvest_tool;
mod known_screens;
mod live;
mod live_driver;
mod pieces;
mod read_screen;
mod recipe;
pub mod research;
pub use ai_session::LIVE_TRACE;
pub use directed::{Journal, TrialRecord, Verdict, JOURNAL_SCHEMA, LEAD_MS, MAX_MISSES, MAX_TRIES};
pub use harvest_tool::HARVEST_TOOL_NAMES;
pub use live::{pipe_link, LiveLink};
pub use live_driver::LIVE_SESSION_TOOL_NAMES;
pub use recipe::RECIPE_TOOL_NAMES;

use std::path::PathBuf;

use serde_json::{json, Value};
use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog::{harvest, Catalog};
use sledgehammer_discover::live::Harvest;
use sledgehammer_discover::naming::{
    file_sha256, rule_names, unnamed_by_richness, ContextIndex, Evidence, NameBook, NameRecord,
    Offer,
};
use sledgehammer_discover::self_names;
use sledgehammer_scan::{PeImage, Rva};
use sledgehammer_trace::query::{key_code, key_name, was_seen};
use sledgehammer_trace::{
    around_by, contrast_by, episodes, has_leaf, timeline, Count, Episode, Trace, Trigger,
};

/// MCP protocol version this server implements when the client asks for none it knows.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Added to the server's instructions when run directions are bound.
const DIRECTED_INSTRUCTIONS: &str = "This server has run directions for the game (the session_* tools): start with session_brief and follow its loop. Look, say which state the picture shows, take the action session_next names, and judge the picture each action answers with before the next one. Answer unknown rather than guess, and stop and tell the developer when the tools say so.";

/// Default and largest page sizes for list tools.
const DEFAULT_LIMIT: usize = 20;
const MAX_LIMIT: usize = 200;

/// One loaded image and its discovery state.
pub struct Session {
    catalog: Catalog,
    graph: CallGraph,
    index: ContextIndex,
    book: NameBook,
    names_path: Option<PathBuf>,
    names_digest: Option<String>,
    exe_sha256: String,
    exe_bytes: Vec<u8>,
    /// The source files of the program, for the piece tools.
    pieces: pieces::Cut,
    traces: Vec<(String, Trace, Vec<Episode>)>,
    /// How the harvest in use was taken, when it came from the running game.
    harvest_source: Option<String>,
    /// Files skipped while loading, and why (shown in `overview`).
    notes: Vec<String>,
    /// The live link to the running game.
    live: live::Live,
    /// A discovery project of this build, for the evidence tools.
    project: Option<evidence::Attached>,
    /// Why the `live_*` tools are refused, when an engine-pack hazard forbids discovery
    /// probes in this game.
    probes_refused: Option<String>,
    /// Engine packs that recognise this EXE, for `live_pack_run`.
    packs: Vec<sledgehammer_discover::engine_pack::Pack>,
    /// The model may send play scripts of its own in an AI session (`--free-play`).
    pub(crate) free_play: bool,
    /// The run directions of a directed session (`--directions`), and how it stands.
    directed: Option<directed::Directed>,
    /// Messages for the client that answer no request, sent after the next reply.
    notifications: Vec<Value>,
}

/// What [`scan_recordings`] found in a folder of self-test runs.
#[derive(Default)]
pub struct Recordings {
    /// Traces of this build, labelled by their path under the folder, oldest run first.
    pub traces: Vec<(String, Trace)>,
    /// Every harvest of this build, merged into one.
    pub harvest: Option<Harvest>,
    /// How many harvest files were merged.
    pub harvest_files: usize,
    /// Files left out, and why.
    pub skipped: Vec<String>,
}

/// Finds every trace (`*.shtrace`) and in-game harvest (`harvest-*.json`) under `dir`
/// (normally `local\selftest` of the self-test bundle), keeps those of the EXE with
/// `exe_sha256`, and merges the harvests (see
/// [`sledgehammer_discover::live::Harvest::merge`]). Run folders are named by date, so
/// path order is time order.
///
/// A wrapper over [`sledgehammer_discover::recordings::import`]: copies of one file are
/// loaded once, and a trace whose header names no build is isolated (listed in
/// `skipped`; load it explicitly with `--trace` to inspect it).
#[must_use]
pub fn scan_recordings(dir: &std::path::Path, exe_sha256: &str) -> Recordings {
    use sledgehammer_discover::recordings::{import, Identity};

    let found = import(dir, Some(exe_sha256));
    let mut out = Recordings {
        harvest_files: found.harvests.len(),
        ..Recordings::default()
    };
    let mut skipped: Vec<(String, String)> = found
        .skipped
        .iter()
        .map(|s| (s.locator.clone(), format!("{}: {}", s.locator, s.detail)))
        .collect();
    for (s, t) in found.sessions.into_iter().zip(found.traces) {
        if s.identity == Identity::Verified {
            out.traces.push((s.locator, t));
        } else {
            skipped.push((
                s.locator.clone(),
                format!(
                    "{}: build identity missing; isolated (load it with --trace to inspect)",
                    s.locator
                ),
            ));
        }
    }
    skipped.sort();
    out.skipped = skipped.into_iter().map(|(_, m)| m).collect();
    out.harvest = found.combined;
    out
}

impl Session {
    /// Harvests `exe_bytes`, applies the rules and merges any saved name book.
    ///
    /// # Errors
    /// The bytes are not a PE32+ image, or the name book cannot be read for this build.
    pub fn open(exe_bytes: &[u8], names_path: Option<PathBuf>) -> Result<Self, String> {
        let image = PeImage::from_file_bytes(exe_bytes).map_err(|e| e.to_string())?;
        let exe_sha256 = file_sha256(exe_bytes);
        let saved = match &names_path {
            Some(path) => match std::fs::read(path) {
                Ok(bytes) => {
                    let book = NameBook::open(&bytes, &exe_sha256)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    Some((book, file_sha256(&bytes)))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{}: {e}", path.display())),
            },
            None => None,
        };
        let catalog = harvest(&image);
        let graph = CallGraph::build(&image);
        let index = ContextIndex::new(&catalog);
        let mut rules = rule_names(&catalog, &exe_sha256)?;
        for record in self_names::learn(&image, &exe_sha256).records() {
            rules.offer(record);
        }
        let (book, names_digest) = if let Some((mut book, digest)) = saved {
            for record in rules.names.into_values() {
                book.offer(record);
            }
            (book, Some(digest))
        } else {
            (rules, None)
        };
        Ok(Self {
            catalog,
            graph,
            index,
            book,
            names_path,
            names_digest,
            exe_sha256,
            exe_bytes: exe_bytes.to_vec(),
            pieces: pieces::Cut::default(),
            traces: Vec::new(),
            harvest_source: None,
            notes: Vec::new(),
            live: live::Live::default(),
            probes_refused: None,
            packs: Vec::new(),
            project: None,
            free_play: false,
            directed: None,
            notifications: Vec::new(),
        })
    }

    /// Replaces the harvest of the EXE file with one taken inside the running game (see
    /// [`sledgehammer_discover::live`]), for EXEs whose code is protected on disk. The
    /// rules run again on it; names already in the book keep their place unless the new
    /// evidence is better.
    ///
    /// # Errors
    /// The harvest is of another format or another EXE.
    pub fn use_harvest(&mut self, harvest: Harvest) -> Result<(), String> {
        harvest.check(&self.exe_sha256)?;
        let rules = rule_names(&harvest.catalog, &self.exe_sha256)?;
        self.graph = harvest.call_graph();
        self.catalog = harvest.catalog;
        self.index = ContextIndex::new(&self.catalog);
        for record in rules.names.into_values() {
            self.book.offer(record);
        }
        self.harvest_source = Some(harvest.taken);
        Ok(())
    }

    /// Adds a gameplay trace, labelled `label` (usually its file name).
    ///
    /// # Errors
    /// The trace was recorded on a different EXE.
    pub fn add_trace(&mut self, label: &str, trace: Trace) -> Result<(), String> {
        if !trace.exe_sha256.is_empty() && !trace.exe_sha256.eq_ignore_ascii_case(&self.exe_sha256)
        {
            return Err(format!(
                "{label}: recorded on EXE {} but this is {}",
                trace.exe_sha256, self.exe_sha256
            ));
        }
        let eps = episodes(&trace);
        self.traces.push((label.to_owned(), trace, eps));
        Ok(())
    }

    /// Loads the trace of the AI session in progress, replacing the copy loaded
    /// before. Returns its index among the loaded traces.
    fn put_live_trace(&mut self, trace: Trace) -> Result<usize, String> {
        if !trace.exe_sha256.is_empty() && !trace.exe_sha256.eq_ignore_ascii_case(&self.exe_sha256)
        {
            return Err(format!(
                "the session's trace was recorded on EXE {} but this is {}",
                trace.exe_sha256, self.exe_sha256
            ));
        }
        let eps = episodes(&trace);
        let entry = (LIVE_TRACE.to_owned(), trace, eps);
        if let Some(i) = self.traces.iter().position(|(l, ..)| l == LIVE_TRACE) {
            self.traces[i] = entry;
            return Ok(i);
        }
        let listed_before = self.lists_trace_tools();
        self.traces.push(entry);
        if !listed_before {
            // The trace tools appear with the first trace: tell the client to ask again.
            self.notifications
                .push(json!({ "jsonrpc": "2.0", "method": "notifications/tools/list_changed" }));
        }
        Ok(self.traces.len() - 1)
    }

    /// The trace tools are listed once a trace is loaded, and from the start when the
    /// model plays itself, freely or by run directions: it loads the session's trace
    /// with `live_trace` or `session_score`.
    fn lists_trace_tools(&self) -> bool {
        !self.traces.is_empty() || self.free_play || self.directed.is_some()
    }

    /// Messages for the client that answer no request (the tool list changed), to
    /// send after the reply to the request that caused them.
    pub fn take_notifications(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.notifications)
    }

    /// Applies the hazards of the engine packs that recognise this EXE. When one
    /// refuses discovery probes (or all work), every `live_*` tool answers with the
    /// reason instead of reaching the game. A title a recognising pack does not list
    /// refuses probes too.
    ///
    /// `install` is the game's folder, for file signals; `title` overrides the match by
    /// the EXE's file name.
    ///
    /// # Errors
    /// The EXE cannot be parsed, the folder cannot be listed, or `title` is not a title
    /// of a pack that applies.
    pub fn apply_pack_hazards(
        &mut self,
        packs: &[sledgehammer_discover::engine_pack::Pack],
        exe_name: &str,
        title: Option<&str>,
        install: Option<&std::path::Path>,
    ) -> Result<sledgehammer_discover::engine_pack::identify::IdentifyReport, String> {
        use sledgehammer_discover::engine_pack::identify::{identify, InstallFacts};
        use sledgehammer_discover::engine_pack::Effect;
        let image = sledgehammer_scan::PeImage::from_file_bytes(&self.exe_bytes)
            .map_err(|e| e.to_string())?;
        let mut facts = InstallFacts::from_image(&image, &self.catalog);
        if let Some(root) = install {
            facts.add_install(root)?;
        }
        let report = identify(
            &self.exe_bytes,
            &image,
            &facts,
            install.is_some(),
            packs,
            exe_name,
            title,
        )?;
        self.packs = packs
            .iter()
            .filter(|p| report.applies.contains(&p.id))
            .cloned()
            .collect();
        for m in &report.packs {
            if m.effects.contains(&Effect::RefuseAll)
                || m.effects.contains(&Effect::RefuseDiscoveryProbes)
            {
                let title = m.title.as_deref().map_or_else(
                    || "a title it does not list".to_owned(),
                    |t| format!("title {t}"),
                );
                self.probes_refused = Some(format!(
                    "the live_* tools are refused: engine pack {} forbids discovery probes in this game ({title})",
                    m.pack
                ));
            }
        }
        Ok(report)
    }

    /// Why the `live_*` tools are refused, if they are.
    #[must_use]
    pub fn probes_refused(&self) -> Option<&str> {
        self.probes_refused.as_deref()
    }

    /// Lowercase hex SHA-256 of the EXE.
    #[must_use]
    pub fn exe_sha256(&self) -> &str {
        &self.exe_sha256
    }

    /// Adds a line to `overview`'s notes (for example a file that was skipped).
    pub fn add_note(&mut self, note: String) {
        self.notes.push(note);
    }

    /// The current name book.
    #[must_use]
    pub const fn names(&self) -> &NameBook {
        &self.book
    }

    /// Attach a discovery project (see `sledgehammer-discover run`) whose main
    /// executable is this image, enabling the evidence tools.
    ///
    /// # Errors
    /// The project cannot be opened, or it belongs to a different build.
    pub fn attach_project(&mut self, dir: PathBuf, exe: Vec<u8>) -> Result<(), String> {
        let project = sledgehammer_discover::project::Project::open(&dir)?;
        if project.main_sha256 != self.exe_sha256 || file_sha256(&exe) != self.exe_sha256 {
            return Err("the project belongs to a different build".into());
        }
        self.project = Some(evidence::Attached { dir, exe });
        Ok(())
    }

    fn tools(&self) -> Value {
        let mut tools = tool_list(
            self.lists_trace_tools(),
            self.live.can_promote(),
            self.free_play,
        );
        if let (Some(_), Some(list), Value::Array(more)) =
            (&self.project, tools.as_array_mut(), evidence::tools())
        {
            list.extend(more);
        }
        if let (Some(dir), Some(list)) = (&self.directed, tools.as_array_mut()) {
            list.extend(directed::tools(dir));
        }
        tools
    }

    /// Handles one JSON-RPC message. Returns the response, or `None` for notifications.
    pub fn handle(&mut self, msg: &Value) -> Option<Value> {
        let id = msg.get("id").cloned();
        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
        let params = msg.get("params").cloned().unwrap_or(Value::Null);
        let id = id?;
        let result = match method {
            "initialize" => {
                let mut v = initialize(&params, "developer", &self.tools());
                // `live_trace` can add the trace tools in the middle of a session.
                v["capabilities"]["tools"]["listChanged"] = json!(true);
                if self.directed.is_some() {
                    let text = v["instructions"].as_str().unwrap_or_default().to_owned();
                    v["instructions"] = json!(format!("{text} {DIRECTED_INSTRUCTIONS}"));
                }
                Ok(v)
            }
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

    fn call(&mut self, params: &Value) -> Value {
        let name = params.get("name").and_then(Value::as_str).unwrap_or("");
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if let Some(answer) = self
            .project
            .as_ref()
            .and_then(|p| evidence::call(p, name, &args))
        {
            return match answer {
                Ok(v) => json!({
                    "content": [{ "type": "text", "text": v.to_string() }],
                    "structuredContent": v,
                }),
                Err(e) => json!({ "content": [{ "type": "text", "text": e }], "isError": true }),
            };
        }
        let out = match name {
            // A session is a probe like any other: the hazard that refuses the live
            // tools refuses the session tools with them.
            probe
                if (probe.starts_with("live_") || probe.starts_with("session_"))
                    && self.probes_refused.is_some() =>
            {
                Err(self.probes_refused.clone().unwrap_or_default())
            }
            "overview" => Ok(self.overview()),
            "next_unnamed" => Ok(self.next_unnamed(&args)),
            "function_context" => self.function_context(&args),
            "search_strings" => self.search_strings(&args),
            "search_names" => self.search_names(&args),
            "propose_name" => self.propose_name(&args),
            "list_pieces" => self.list_pieces(&args),
            "piece_context" => self.piece_context(&args),
            "propose_names" => self.propose_names(&args),
            "set_signature" => Err(
                "model-supplied signatures are disabled. Use audit_consistency for review only"
                    .into(),
            ),
            "check_play_script" => check_play_script(&args),
            "trace_episodes" => self.trace_episodes(&args),
            "trace_contrast" => self.trace_contrast(&args),
            "trace_around" => self.trace_around(&args),
            "trace_leads" => self.trace_leads(&args),
            "trace_timeline" => self.trace_timeline(&args),
            "trace_events" => self.trace_events(&args),
            "trace_occurrences" => self.trace_occurrences(&args),
            "live_status" => self.live_status(),
            "live_scan" => self.live_scan(&args),
            "live_candidates" => self.live_candidates(&args),
            "live_write" => self.live_write(&args),
            "live_watch" => self.live_watch(&args),
            "live_hits" => self.live_hits(),
            "live_registries" => self.live_registries(&args),
            "live_pack_run" => self.live_pack_run(&args),
            "live_screenshot" => self.live_screenshot(&args),
            "live_wait_settled" => self.live_wait_settled(&args),
            "live_play" => self.live_play(&args),
            "live_play_status" => self.live_play_status(&args),
            "live_focus_game" => self.live_focus_game(),
            "live_hud_watch" => self.live_hud_watch(&args),
            "live_feed_burst" => self.live_feed_burst(&args),
            "live_react" => self.live_react(&args),
            "live_steer" => self.live_steer(&args),
            "live_trace" => self.live_trace(),
            "live_end" => self.live_end(),
            "session_brief" => self.session_brief(&args),
            "session_look" => self.session_look(&args),
            "session_confirm" => self.session_confirm(&args),
            "session_next" => self.session_next(),
            "session_act" => self.session_act(&args),
            "session_score" => self.session_score(&args),
            "session_end" => self.session_end(),
            "live_probe_object" if self.live.can_promote() => self.live_probe_object(&args),
            "live_probe_object" => Err(
                "live_probe_object requires an active or configured live session (live_status / --live-pipe / set_live_link)"
                    .into(),
            ),
            "live_probe_diff" if self.live.can_promote() => self.live_probe_diff(&args),
            "live_probe_diff" => Err(
                "live_probe_diff requires an active or configured live session (live_status / --live-pipe / set_live_link)"
                    .into(),
            ),
            "live_pointer_path" if self.live.can_promote() => self.live_pointer_path(&args),
            "live_pointer_path" => Err(
                "live_pointer_path requires an active or configured live session (live_status / --live-pipe / set_live_link)"
                    .into(),
            ),
            "live_promote_watchpoint" if self.live.can_promote() => {
                self.live_promote_watchpoint(&args)
            }
            "live_promote_watchpoint" => Err(
                "live_promote_watchpoint requires an active or configured live session (live_status / --live-pipe / set_live_link)"
                    .into(),
            ),
            other => Err(format!("unknown tool '{other}'")),
        };
        match out {
            Ok(mut v) => {
                // Pictures go to the model as MCP image blocks, never as raw base64 JSON text.
                let images = extract_mcp_images(&mut v);
                let mut content = vec![json!({ "type": "text", "text": v.to_string() })];
                content.extend(images);
                json!({ "content": content, "structuredContent": v })
            }
            Err(e) => json!({
                "content": [{ "type": "text", "text": e }],
                "isError": true,
            }),
        }
    }

    fn overview(&self) -> Value {
        let counts = self.catalog.counts();
        let by_evidence: serde_json::Map<String, Value> = self
            .book
            .counts()
            .into_iter()
            .map(|(e, n)| (evidence_name(e), json!(n)))
            .collect();
        json!({
            "harvest": self.harvest_source.as_deref().unwrap_or("the EXE file on disk"),
            "notes": self.notes,
            "functions_in_call_graph": self.graph.functions().len(),
            "call_edges": self.graph.call_edges(),
            "named": self.book.names.len(),
            "named_by_evidence": by_evidence,
            "catalog": counts,
            "traces": self.traces.iter().map(|(l, t, e)| {
                let seen = seen_functions(t);
                json!({
                    "label": l,
                    "duration_ms": t.duration_ms(),
                    "episodes": e.len(),
                    "functions_seen": seen.len(),
                    "unnamed_seen": seen.iter().filter(|r| self.needs_name(Rva(**r))).count(),
                    "truncated": t.truncated,
                })
            }).collect::<Vec<_>>(),
            "workflow": if self.traces.is_empty() {
                "list_pieces -> piece_context -> propose_names to read whole source files, or next_unnamed -> function_context -> propose_name where list_pieces says that the program does not suit it; names with better evidence are never replaced"
            } else {
                "trace_leads -> function_context -> trace_around or trace_contrast to investigate. A hit is not proof of meaning. Propose only ai_proposed labels and test competing explanations independently."
            },
        })
    }

    fn next_unnamed(&self, args: &Value) -> Value {
        let (limit, offset) = page(args);
        let ranked = unnamed_by_richness(&self.index, &self.graph, &self.book);
        let total = ranked.len();
        let items: Vec<Value> = ranked
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|(rva, score)| {
                let ctx = self.index.context(rva, &self.graph, &self.book);
                let hint: Vec<&str> = ctx
                    .strings
                    .iter()
                    .map(String::as_str)
                    .chain(ctx.callers.iter().filter_map(|n| n.name.as_deref()))
                    .chain(ctx.callees.iter().filter_map(|n| n.name.as_deref()))
                    .take(4)
                    .collect();
                json!({ "rva": hex(rva), "score": score, "hint": hint })
            })
            .collect();
        json!({ "total": total, "offset": offset, "items": items })
    }

    fn function_context(&self, args: &Value) -> Result<Value, String> {
        let rva = rva_arg(args)?;
        let ctx = self.index.context(rva, &self.graph, &self.book);
        let mut v = serde_json::to_value(ctx).map_err(|e| e.to_string())?;
        if let Some(described) = self.book.descriptions.get(&rva.0) {
            v["description"] = json!(described);
        }
        if let Some(project) = &self.project {
            let key = format!("{}+0x{:X}", self.exe_sha256, rva.0);
            let packet = sledgehammer_discover::evidence::function_evidence(
                &project.dir,
                &key,
                &sledgehammer_discover::evidence::Page::default(),
            );
            v["project_evidence"] = match packet {
                Ok(p) => serde_json::to_value(p).map_err(|e| e.to_string())?,
                Err(e) => serde_json::to_value(e).map_err(|e| e.to_string())?,
            };
        }
        if !self.traces.is_empty() {
            v["trace_presence"] = self
                .traces
                .iter()
                .map(|(label, t, _)| {
                    let ran = t
                        .windows
                        .iter()
                        .filter(|w| w.hits.binary_search_by_key(&rva.0, |h| h.0).is_ok())
                        .count();
                    #[allow(clippy::cast_precision_loss)]
                    let share = if t.windows.is_empty() { 0.0 } else { ran as f64 / t.windows.len() as f64 };
                    json!({ "trace": label, "windows": ran, "share": (share * 1000.0).round() / 1000.0 })
                })
                .collect();
        }
        Ok(v)
    }

    fn search_strings(&self, args: &Value) -> Result<Value, String> {
        let query = str_arg(args, "query")?.to_ascii_lowercase();
        let (limit, _) = page(args);
        let items: Vec<Value> = self
            .catalog
            .strings
            .iter()
            .filter(|s| s.text.to_ascii_lowercase().contains(&query))
            .take(limit)
            .map(|s| {
                let functions: Vec<Value> = s
                    .uses
                    .iter()
                    .filter_map(|u| u.function)
                    .map(|f| json!({ "rva": hex(f), "name": self.book.get(f).map(|n| &n.name) }))
                    .collect();
                json!({ "text": s.text, "functions": functions })
            })
            .collect();
        Ok(json!({ "items": items }))
    }

    fn search_names(&self, args: &Value) -> Result<Value, String> {
        let query = str_arg(args, "query")?.to_ascii_lowercase();
        let (limit, _) = page(args);
        let items: Vec<Value> = self
            .book
            .names
            .values()
            .filter(|n| n.name.to_ascii_lowercase().contains(&query))
            .take(limit)
            .map(|n| json!({ "rva": hex(n.rva), "name": n.name, "evidence": evidence_name(n.evidence) }))
            .collect();
        Ok(json!({ "items": items }))
    }

    /// The checks that every proposed name goes through.
    fn proposal(&self, args: &Value) -> Result<NameRecord, String> {
        let rva = rva_arg(args)?;
        let name = str_arg(args, "name")?.trim().to_owned();
        if name.is_empty() || name.len() > 200 || name.chars().any(char::is_control) {
            return Err("name must be 1 to 200 printable characters".into());
        }
        let confidence = args
            .get("confidence")
            .and_then(Value::as_f64)
            .ok_or("confidence (0.0 to 1.0) is required")?;
        if !(0.0..=1.0).contains(&confidence) {
            return Err("confidence must be between 0.0 and 1.0".into());
        }
        if self.graph.callers(rva).is_empty()
            && self.graph.callees(rva).is_empty()
            && self.book.get(rva).is_none()
            && !self.traces.iter().any(|(_, t, _)| was_seen(t, rva.0))
            && !self.live.seen.contains(&rva.0)
        {
            return Err(format!("{} is not a known function", hex(rva)));
        }
        if args.get("signature").is_some() {
            return Err("proposals cannot assign a signature".into());
        }
        if args.get("evidence").is_some_and(|v| v != "ai_proposed") {
            return Err("only ai_proposed is permitted. Activity cannot certify a role".into());
        }
        let mut notes = Vec::new();
        if let Some(r) = args.get("reasoning").and_then(Value::as_str) {
            notes.push(r.chars().take(500).collect());
        }
        Ok(NameRecord {
            rva,
            name,
            evidence: Evidence::AiProposed,
            #[allow(clippy::cast_possible_truncation)]
            confidence: confidence as f32,
            notes,
            signature: None,
            alias: None,
        })
    }

    fn propose_name(&mut self, args: &Value) -> Result<Value, String> {
        let proposal = self.proposal(args)?;
        let (rva, name) = (proposal.rva, proposal.name.clone());
        let confidence = proposal.confidence;
        let method = name.rsplit("::").next().unwrap_or(&name).to_owned();
        let mut book = self.book.clone();
        let outcome = book.offer(proposal);
        if outcome != Offer::Kept {
            book.descriptions.remove(&rva.0);
        }
        // Overrides of the same virtual method: the same name with their own class, as
        // an AI proposal with less confidence. Better names stay.
        let mut overrides = Vec::new();
        if args.get("apply_to_overrides").and_then(Value::as_bool) == Some(true) {
            for o in self.index.overrides(rva) {
                let class = self.index.primary_class(o).unwrap_or_else(|| "?".into());
                let proposed = format!("{class}::{method}");
                let out = book.offer(NameRecord {
                    rva: o,
                    name: proposed.clone(),
                    evidence: Evidence::AiProposed,
                    confidence: confidence * 0.8,
                    notes: vec![format!("override family of {} ({name})", hex(rva))],
                    signature: None,
                    alias: None,
                });
                overrides.push(json!({ "rva": hex(o), "name": proposed, "outcome": out }));
            }
        }
        self.save(book)?;
        let current = self.book.get(rva).map(|n| {
            json!({
                "name": n.name,
                "evidence": evidence_name(n.evidence),
                "alias": n.alias.as_ref().map(|a| json!({ "name": a.name, "evidence": evidence_name(a.evidence) })),
            })
        });
        let mut out = json!({ "outcome": outcome, "current": current });
        if !overrides.is_empty() {
            out["overrides"] = json!(overrides);
        } else if !self.index.overrides(rva).is_empty() {
            out["hint"] = json!(format!(
                "{} other override(s) of this virtual method; propose again with apply_to_overrides: true to name them too",
                self.index.overrides(rva).len()
            ));
        }
        Ok(out)
    }

    fn trace(&self, args: &Value) -> Result<&(String, Trace, Vec<Episode>), String> {
        if self.traces.is_empty() {
            return Err("no trace loaded (start the server with --trace <file>)".into());
        }
        let i = args.get("trace").and_then(Value::as_u64).unwrap_or(0);
        usize::try_from(i)
            .ok()
            .and_then(|i| self.traces.get(i))
            .ok_or_else(|| format!("trace {i} is not loaded"))
    }

    fn named(&self, rva: u32) -> Value {
        let n = self.book.get(Rva(rva));
        let mut v = json!({
            "rva": hex(Rva(rva)),
            "name": n.map(|n| &n.name),
            "evidence": n.map(|n| evidence_name(n.evidence)),
        });
        if let Some(a) = n.and_then(|n| n.alias.as_ref()) {
            v["alias"] = json!(a.name);
        }
        v
    }

    /// `true` when `rva` has no name, or only a placeholder (`hash_…`, `Class::vfN`)
    /// with no alias yet.
    fn needs_name(&self, rva: Rva) -> bool {
        self.book.get(rva).is_none_or(NameRecord::needs_meaning)
    }

    fn rates(&self, list: &[sledgehammer_trace::Contrast]) -> Vec<Value> {
        list.iter()
            .map(|c| {
                let mut v = self.named(c.rva);
                v["a"] = json!((c.a * 100.0).round() / 100.0);
                v["b"] = json!((c.b * 100.0).round() / 100.0);
                v
            })
            .collect()
    }

    fn trace_episodes(&self, args: &Value) -> Result<Value, String> {
        let (_, _, eps) = self.trace(args)?;
        let (limit, offset) = page(args);
        let items: Vec<Value> = eps
            .iter()
            .skip(offset)
            .take(limit)
            .map(|e| json!({ "id": e.id, "start_ms": e.start, "end_ms": e.end, "keys": e.keys, "events": e.events }))
            .collect();
        Ok(json!({ "total": eps.len(), "items": items }))
    }

    fn trace_contrast(&self, args: &Value) -> Result<Value, String> {
        let (_, trace, eps) = self.trace(args)?;
        let ids = |key: &str| -> Result<Option<Vec<usize>>, String> {
            match args.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|v| {
                        v.as_u64()
                            .and_then(|i| usize::try_from(i).ok())
                            .filter(|i| *i < eps.len())
                            .ok_or_else(|| format!("bad episode id {v}"))
                    })
                    .collect::<Result<Vec<_>, _>>()
                    .map(Some),
                Some(v) => Err(format!("{key} must be a list of episode ids, not {v}")),
            }
        };
        let a = ids("a")?.ok_or("a (episode ids) is required")?;
        let b = ids("b")?.unwrap_or_else(|| (0..eps.len()).filter(|i| !a.contains(i)).collect());
        if a.is_empty() || b.is_empty() {
            return Err("a and b each need at least one episode".into());
        }
        let ranges = |ids: &[usize]| {
            ids.iter()
                .map(|&i| eps[i].windows.clone())
                .collect::<Vec<_>>()
        };
        #[allow(clippy::cast_possible_truncation)]
        let count = count_arg(args, trace)?;
        let default_min = match count {
            Count::Stack => 0.5,
            Count::Leaf => 0.25,
        };
        let min = args
            .get("min_rate")
            .and_then(Value::as_f64)
            .unwrap_or(default_min) as f32;
        let (limit, _) = page(args);
        let list = contrast_by(trace, &ranges(&a), &ranges(&b), min, limit, count);
        Ok(json!({ "a": a, "b": b, "count": count_word(count), "functions": self.rates(&list) }))
    }

    /// Moments where the amount of distinct code running changes, found without keys or
    /// markers; with `at_ms`, the raw review of one moment beside its neighbors.
    fn trace_events(&self, args: &Value) -> Result<Value, String> {
        use sledgehammer_trace::transitions::{detect, review, Params};

        let (_, trace, _) = self.trace(args)?;
        let count = count_arg(args, trace)?;
        let (limit, _) = page(args);
        if let Some(at) = args.get("at_ms").and_then(Value::as_u64) {
            let span = args.get("span_ms").and_then(Value::as_u64).unwrap_or(3000);
            let r = review(trace, at, span, Some(count), limit);
            let list = |v: &[sledgehammer_trace::transitions::Presence]| {
                v.iter()
                    .map(|p| {
                        let mut n = self.named(p.rva);
                        n["before"] = json!(p.rates[0]);
                        n["during"] = json!(p.rates[1]);
                        n["after"] = json!(p.rates[2]);
                        n
                    })
                    .collect::<Vec<_>>()
            };
            return Ok(json!({
                "count": count_word(r.count),
                "stack_fallback": r.stack_fallback,
                "spans_ms": r.spans,
                "windows": r.windows,
                "distinct": r.distinct,
                "rising": list(&r.rising),
                "falling": list(&r.falling),
                "inputs": r.inputs,
                "events": r.events,
            }));
        }
        let mut p = Params::default();
        if let Some(m) = args.get("min_score").and_then(Value::as_f64) {
            p.min_score = m;
        }
        if args.get("limit").is_some() {
            p.limit = limit;
        }
        let d = detect(trace, Some(count), &p);
        serde_json::to_value(&d).map_err(|e| e.to_string())
    }

    /// Functions that run after labelled brief actions and not after matched controls,
    /// counted once per occurrence.
    fn trace_occurrences(&self, args: &Value) -> Result<Value, String> {
        use sledgehammer_trace::occurrence::{score, Label, Params};

        let (label, trace, _) = self.trace(args)?;
        let raw = args
            .get("labels")
            .and_then(Value::as_array)
            .ok_or("labels (array) is required")?;
        let mut labels = Vec::with_capacity(raw.len());
        for l in raw {
            let mut l = l.clone();
            if let Some(o) = l.as_object_mut() {
                o.insert("trace".into(), json!(label));
            }
            labels.push(serde_json::from_value::<Label>(l).map_err(|e| format!("label: {e}"))?);
        }
        let mut p = Params::default();
        if let Some(v) = args.get("before_ms").and_then(Value::as_u64) {
            p.before_ms = v;
        }
        if let Some(v) = args.get("after_ms").and_then(Value::as_u64) {
            p.after_ms = v;
        }
        p.limit = page(args).0;
        let o = score(&[(label.as_str(), trace)], &labels, &p);
        let mut v = serde_json::to_value(&o).map_err(|e| e.to_string())?;
        if let Some(list) = v.get_mut("functions").and_then(Value::as_array_mut) {
            for f in list {
                if let Some(rva) = f.get("rva").and_then(Value::as_u64) {
                    let named = self.named(u32::try_from(rva).unwrap_or_default());
                    f["rva"] = named["rva"].clone();
                    f["name"] = named["name"].clone();
                    f["evidence"] = named["evidence"].clone();
                }
            }
        }
        Ok(v)
    }

    /// Where to start in a trace: for each set of keys held long enough, the unnamed
    /// functions that run far more while it is held than during play with none of those
    /// keys; for each key tapped a few times, the unnamed functions that start after it.
    fn trace_leads(&self, args: &Value) -> Result<Value, String> {
        let (_, trace, eps) = self.trace(args)?;
        let count = count_arg(args, trace)?;
        // Leaf rates are lower across the board: a function is the innermost one in
        // fewer windows than it is anywhere on the stack.
        let min_held = match count {
            Count::Stack => 0.5,
            Count::Leaf => 0.25,
        };
        let per = args
            .get("per_group")
            .and_then(Value::as_u64)
            .map_or(5, |v| usize::try_from(v).unwrap_or(5))
            .clamp(1, 20);
        let min_windows = args
            .get("min_windows")
            .and_then(Value::as_u64)
            .map_or(20, |v| usize::try_from(v).unwrap_or(20))
            .max(1);
        let unnamed =
            |list: Vec<sledgehammer_trace::Contrast>| -> Vec<sledgehammer_trace::Contrast> {
                list.into_iter()
                    .filter(|c| self.needs_name(Rva(c.rva)))
                    .take(per)
                    .collect()
            };
        // Episodes grouped by the keys held.
        let mut groups: std::collections::BTreeMap<Vec<String>, Vec<std::ops::Range<usize>>> =
            std::collections::BTreeMap::new();
        for e in eps {
            let mut k = e.keys.clone();
            k.sort();
            k.dedup();
            groups.entry(k).or_default().push(e.windows.clone());
        }
        let keyless: Vec<_> = groups.get(&Vec::new()).cloned().unwrap_or_default();
        let mut held: Vec<(usize, Value)> = Vec::new();
        for (keys, ranges) in &groups {
            let windows: usize = ranges.iter().map(ExactSizeIterator::len).sum();
            if keys.is_empty() || windows < min_windows {
                continue;
            }
            // Baseline: play while none of these keys is held, so what all movement
            // shares cancels out; keyless stretches only when there is no such play.
            let mut base: Vec<_> = eps
                .iter()
                .filter(|e| !e.keys.is_empty() && e.keys.iter().all(|k| !keys.contains(k)))
                .map(|e| e.windows.clone())
                .collect();
            if base.is_empty() {
                base.clone_from(&keyless);
            }
            if base.is_empty() {
                continue;
            }
            let list = unnamed(contrast_by(trace, ranges, &base, min_held, 400, count));
            if !list.is_empty() {
                held.push((
                    windows,
                    json!({
                        "keys": keys.join("+"),
                        "episodes": ranges.len(),
                        "windows": windows,
                        "functions": self.rates(&list),
                    }),
                ));
            }
        }
        held.sort_by_key(|(w, _)| std::cmp::Reverse(*w));
        held.truncate(15);
        // Keys tapped at least three times.
        let mut presses: std::collections::BTreeMap<u32, usize> = std::collections::BTreeMap::new();
        for i in trace.inputs.iter().filter(|i| i.down) {
            *presses.entry(i.key).or_default() += 1;
        }
        let mut tapped: Vec<(u32, usize)> = presses.into_iter().filter(|(_, n)| *n >= 3).collect();
        tapped.sort_by_key(|(k, n)| (std::cmp::Reverse(*n), *k));
        let mut taps = Vec::new();
        for (key, n) in tapped.into_iter().take(15) {
            let r = around_by(trace, &Trigger::Key(key), 1000, 500, 400, count);
            let list = unnamed(r.functions);
            if !list.is_empty() {
                taps.push(
                    json!({ "key": key_name(key), "presses": n, "functions": self.rates(&list) }),
                );
            }
        }
        Ok(json!({
            "count": count_word(count),
            "held": held.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            "taps": taps,
            "legend": "count leaf = rates of being the function actually running (sharper), stack = anywhere on the stack (includes callers). held: a = share of windows with these keys held in which it ran, b = share during play with none of them. taps: a = share of the 500 ms after a press, b = the 1000 ms before. Leads only. A controlled comparison can test the association, never prove the function name",
        }))
    }

    fn trace_around(&self, args: &Value) -> Result<Value, String> {
        let (_, trace, _) = self.trace(args)?;
        let trigger = if let Some(k) = args.get("key").and_then(Value::as_str) {
            Trigger::Key(key_code(k).ok_or_else(|| format!("unknown key {k}"))?)
        } else if let Some(kind) = args.get("event").and_then(Value::as_str) {
            let detail = args.get("detail").and_then(Value::as_str).unwrap_or("");
            Trigger::Event(kind.to_owned(), detail.to_owned())
        } else {
            return Err("give key (like SPACE or W) or event (like load)".into());
        };
        let before = args
            .get("before_ms")
            .and_then(Value::as_u64)
            .unwrap_or(1000);
        let after = args.get("after_ms").and_then(Value::as_u64).unwrap_or(500);
        let (limit, _) = page(args);
        let count = count_arg(args, trace)?;
        let r = around_by(trace, &trigger, before, after, limit, count);
        Ok(json!({
            "count": count_word(count),
            "trigger": match &trigger { Trigger::Key(k) => key_name(*k), Trigger::Event(k, d) => format!("{k} {d}").trim().to_owned() },
            "occurrences": r.occurrences,
            "functions": self.rates(&r.functions),
            "legend": "a = share of windows after the trigger in which it ran, b = before",
        }))
    }

    fn trace_timeline(&self, args: &Value) -> Result<Value, String> {
        let (_, trace, eps) = self.trace(args)?;
        let rva = rva_arg(args)?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .map_or(50, |v| usize::try_from(v).unwrap_or(50))
            .clamp(1, MAX_LIMIT);
        let points = timeline(trace, rva.0, limit);
        let in_episodes: Vec<usize> = eps
            .iter()
            .filter(|e| points.iter().any(|(t, _)| *t >= e.start && *t < e.end))
            .map(|e| e.id)
            .collect();
        Ok(json!({
            "function": self.named(rva.0),
            "points": points.iter().map(|(t, c)| json!([t, c])).collect::<Vec<_>>(),
            "episodes": in_episodes,
            "legend": "points are [ms, samples]",
        }))
    }

    // Publish the in-memory change only after persistence succeeds. A stale
    // session must not keep a rejected edit or overwrite a newer file.
    fn save(&mut self, book: NameBook) -> Result<(), String> {
        if let Some(path) = &self.names_path {
            self.names_digest =
                Some(book.save(path, &self.exe_sha256, self.names_digest.as_deref())?);
        }
        self.book = book;
        Ok(())
    }
}

fn check_play_script(args: &Value) -> Result<Value, String> {
    let script = args.get("script").ok_or("script is required")?;
    let text = match script {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let t = sledgehammer_recorder::script::parse(&text)?;
    Ok(json!({
        "ok": true,
        "name": t.name,
        "actions": t.actions.len(),
        "markers": t.markers,
        "duration_s": t.duration_ms as f64 / 1000.0,
        "next": "save it as a .json file; the developer runs Record-<game>.cmd -PlayScript <file> (overnight is fine) and loads the trace with --trace; then use trace_around with event=script and detail=<marker>",
    }))
}

fn initialize(params: &Value, mode: &str, tools: &Value) -> Value {
    let allowed: Vec<_> = tools
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| &t["name"])
        .collect();
    let asked = params.get("protocolVersion").and_then(Value::as_str);
    let version = match asked {
        Some(v @ ("2024-11-05" | "2025-03-26" | "2025-06-18" | "2025-11-25")) => v,
        _ => PROTOCOL_VERSION,
    };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": {} },
        "serverInfo": { "name": "sledgehammer-mcp", "version": env!("CARGO_PKG_VERSION"),
        "mode": mode, "sourceRevision": env!("SH_SOURCE_REVISION"),
        "schemaDigest": file_sha256(tools.to_string().as_bytes()), "allowedTools": allowed },
        "instructions": "Names functions in one game image. Start with overview, then list_pieces, which cuts the program into its source files: open one with piece_context, read it whole and name its functions with propose_names. When it says that the program does not suit this, loop: next_unnamed, function_context, propose_name. Propose only names the context supports; set confidence honestly. Registry and RTTI names are already filled in and outrank proposals. When gameplay traces are loaded, start from trace_leads instead: on a protected EXE the static context is thin and the traces are the main evidence. While the developer plays with the recorder running, the live_* tools find a value the player can change (ammo, health, money) with live_scan and catch the functions that write it with live_watch and live_hits: the quickest exact evidence for gameplay features. In an AI session (the developer started the recording with -AiSession) you see the game with live_screenshot, read the growing trace with live_trace and end with live_end; when live_play is listed you also play it yourself: look first, put a marker before each action, look again, then check the trace. The developer can hold your input at any time; when a play reports it is waiting, ask them.",
    })
}

fn tool_list(traces: bool, include_promote: bool, free_play: bool) -> Value {
    let rva = json!({ "type": "string", "description": "Function RVA, hex like 0x1A2B30" });
    let limit = json!({ "type": "integer", "minimum": 1, "maximum": MAX_LIMIT });
    let mut tools = json!([
        {
            "name": "overview",
            "description": "Counts: functions, call edges, names by evidence grade, catalog totals.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "next_unnamed",
            "description": "Unnamed functions with the most informative context first, each with a short hint (strings and named neighbours).",
            "inputSchema": { "type": "object", "properties": { "limit": limit, "offset": { "type": "integer", "minimum": 0 } } }
        },
        {
            "name": "function_context",
            "description": "One function: its name, strings, registry names, vtable slots, callers, callees (named first, tail calls included) and the globals it shares with named functions, with who writes each.",
            "inputSchema": { "type": "object", "properties": { "rva": rva }, "required": ["rva"] }
        },
        {
            "name": "search_strings",
            "description": "Code-referenced strings containing the query (case-insensitive), with the functions that use them.",
            "inputSchema": { "type": "object", "properties": { "query": { "type": "string" }, "limit": limit }, "required": ["query"] }
        },
        {
            "name": "search_names",
            "description": "Named functions whose name contains the query (case-insensitive).",
            "inputSchema": { "type": "object", "properties": { "query": { "type": "string" }, "limit": limit }, "required": ["query"] }
        },
        {
            "name": "propose_name",
            "description": "Record a name for a function as an AI proposal. Kept only if the function has no name with better evidence; a placeholder name (hash_… from a registry, Class::vfN from a vtable) keeps its grade and takes the proposal as its alias (what it does). Saved immediately.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rva": rva,
                    "name": { "type": "string", "description": "Like Ped::SetHealth or SpawnVehicle" },
                    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
                    "reasoning": { "type": "string", "description": "One or two sentences: which context supports the name" },
                    "apply_to_overrides": { "type": "boolean", "description": "Also name the other overrides of this virtual method (function_context lists them) as <TheirClass>::<method>, with less confidence" },
                    "evidence": { "type": "string", "enum": ["ai_proposed"] }
                },
                "required": ["rva", "name", "confidence"]
            }
        }
    ]);
    let check = json!({
        "name": "check_play_script",
        "description": "Validate a play script before the developer replays it into the game while recording. Steps (exactly one action each): wait_ms; press (key or A+B combo, optional ms, default 80); hold (key, ms required); mouse_move [dx,dy]; click left|right; marker (label written to the trace as a script event); repeat N with steps. Keys: W, SPACE, SHIFT, CTRL, E, F5, MOUSE_LEFT... Plan experiments as marker + action + quiet wait, repeated 5-10 times, so trace_around can average them.",
        "inputSchema": { "type": "object", "properties": { "script": { "type": "object", "description": "{\"name\":\"jump\",\"steps\":[{\"wait_ms\":3000},{\"repeat\":8,\"steps\":[{\"marker\":\"jump\"},{\"press\":\"SPACE\"},{\"wait_ms\":2000}]}]}" } }, "required": ["script"] }
    });
    if let (Some(a), Value::Array(b)) = (tools.as_array_mut(), pieces::tools(&rva, &limit)) {
        a.extend(b);
        a.push(check);
    }
    if let (Some(a), Value::Array(b)) = (tools.as_array_mut(), live::tools(include_promote)) {
        a.extend(b);
        a.extend(ai_session::tools(free_play));
    }
    if traces {
        let trace = json!({ "type": "integer", "minimum": 0, "description": "Which loaded trace (default 0)" });
        let count = json!({ "type": "string", "enum": ["auto", "leaf", "stack"], "description": "leaf: rates of being the function actually running (sharper; newer traces only). stack: anywhere on the stack, callers included. auto (default): leaf when the trace has it" });
        let more = json!([
            {
                "name": "trace_leads",
                "description": "Start here with a trace. For each set of keys held long enough, the unnamed functions that run far more while it is held than during other play; for each key tapped a few times, the unnamed functions that start right after it. Leads to check, not names.",
                "inputSchema": { "type": "object", "properties": { "trace": trace, "count": count, "per_group": { "type": "integer", "minimum": 1, "maximum": 20 }, "min_windows": { "type": "integer", "minimum": 1, "description": "Least 100 ms windows a key set needs (default 20)" } } }
            },
            {
                "name": "trace_episodes",
                "description": "Stretches of steady play in a gameplay trace: time span, keys held, events (loads, markers, script steps).",
                "inputSchema": { "type": "object", "properties": { "trace": trace, "limit": limit, "offset": { "type": "integer", "minimum": 0 } } }
            },
            {
                "name": "trace_contrast",
                "description": "Functions that run in episodes a but rarely in episodes b (default: all other episodes), ranked, with names.",
                "inputSchema": { "type": "object", "properties": {
                    "trace": trace,
                    "a": { "type": "array", "items": { "type": "integer" } },
                    "b": { "type": "array", "items": { "type": "integer" } },
                    "min_rate": { "type": "number", "minimum": 0, "maximum": 1 },
                    "count": count,
                    "limit": limit
                }, "required": ["a"] }
            },
            {
                "name": "trace_around",
                "description": "Functions that start running right after a key press or an event, averaged over every occurrence.",
                "inputSchema": { "type": "object", "properties": {
                    "trace": trace,
                    "key": { "type": "string", "description": "Key name like SPACE, W, MOUSE_LEFT, PAD_0" },
                    "event": { "type": "string", "description": "Event kind like load, marker, script" },
                    "detail": { "type": "string" },
                    "before_ms": { "type": "integer", "minimum": 0 },
                    "after_ms": { "type": "integer", "minimum": 1 },
                    "count": count,
                    "limit": limit
                } }
            },
            {
                "name": "trace_events",
                "description": "Moments in unmarked play where the number of distinct functions running per second changes sharply (no key or marker needed): time, median counts before and after, direction, score, uncertainty (the change can lie up to 2 s earlier) and nearby inputs or markers. Unknown events stay unnamed. With at_ms, compares [at_ms, at_ms+span_ms) with the spans before and after and lists functions that rise or fall there.",
                "inputSchema": { "type": "object", "properties": {
                    "trace": trace,
                    "count": count,
                    "min_score": { "type": "number", "minimum": 0, "description": "Least |log2((after+1)/(before+1))| (default 1)" },
                    "at_ms": { "type": "integer", "minimum": 0 },
                    "span_ms": { "type": "integer", "minimum": 1, "description": "Review span (default 3000)" },
                    "limit": limit
                } }
            },
            {
                "name": "trace_occurrences",
                "description": "Score brief actions by occurrence: for labelled moments (positive, matched_negative, confounder, unknown; each with t_ms and a cohort), which functions run in the after_ms after positives (counted once per occurrence) and not after controls. score = positive rate - highest control cohort rate. Without controls: insufficient_controls, counts only. One positive is exploratory; stack-only traces never certify. Dropped trials are counted by reason. Co-occurrence, not calls.",
                "inputSchema": { "type": "object", "properties": {
                    "trace": trace,
                    "labels": { "type": "array", "items": { "type": "object", "properties": {
                        "t_ms": { "type": "integer", "minimum": 0 },
                        "role": { "type": "string", "enum": ["positive", "matched_negative", "confounder", "unknown"] },
                        "cohort": { "type": "string" },
                        "source": { "type": "string", "enum": ["marker", "recollection", "detector"] },
                        "instant": { "type": "string", "enum": ["key_down", "key_up", "state_change", "visible_confirmation"] },
                        "uncertainty_ms": { "type": "integer", "minimum": 0 }
                    }, "required": ["t_ms", "role"] } },
                    "before_ms": { "type": "integer", "minimum": 0, "description": "Default 1000" },
                    "after_ms": { "type": "integer", "minimum": 1, "description": "Default 500" },
                    "limit": limit
                }, "required": ["labels"] }
            },
            {
                "name": "trace_timeline",
                "description": "When one function ran during the trace, and in which episodes.",
                "inputSchema": { "type": "object", "properties": { "trace": trace, "rva": rva, "limit": limit }, "required": ["rva"] }
            }
        ]);
        if let (Some(a), Value::Array(b)) = (tools.as_array_mut(), more) {
            a.extend(b);
        }
    }
    tools
}

fn evidence_name(e: Evidence) -> String {
    serde_json::to_value(e)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn hex(rva: Rva) -> String {
    format!("{:#x}", rva.0)
}

fn page(args: &Value) -> (usize, usize) {
    let get = |k: &str| {
        args.get(k)
            .and_then(Value::as_u64)
            .map(|v| usize::try_from(v).unwrap_or(usize::MAX))
    };
    (
        get("limit").unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
        get("offset").unwrap_or(0),
    )
}

fn str_arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{key} (string) is required"))
}

/// Every function RVA that ran in at least one window of `t`.
fn seen_functions(t: &Trace) -> std::collections::BTreeSet<u32> {
    t.windows
        .iter()
        .flat_map(|w| w.hits.iter().map(|h| h.0))
        .collect()
}

fn rva_arg(args: &Value) -> Result<Rva, String> {
    let v = args.get("rva").ok_or("rva is required")?;
    let parsed = match v {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Value::String(s) => {
            let s = s.trim();
            s.strip_prefix("0x")
                .or_else(|| s.strip_prefix("0X"))
                .map_or_else(|| s.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
        }
        _ => None,
    };
    parsed.map(Rva).ok_or_else(|| format!("bad rva {v}"))
}

/// The `count` argument: `auto` (default) reads leaf counts when the trace has them.
fn count_arg(args: &Value, trace: &Trace) -> Result<Count, String> {
    match args.get("count").and_then(Value::as_str).unwrap_or("auto") {
        "auto" => Ok(if has_leaf(trace) {
            Count::Leaf
        } else {
            Count::Stack
        }),
        "stack" => Ok(Count::Stack),
        "leaf" if has_leaf(trace) => Ok(Count::Leaf),
        "leaf" => {
            Err("this trace has no leaf counts (recorded before they were added); use stack".into())
        }
        other => Err(format!("count must be auto, leaf or stack, not {other}")),
    }
}

const fn count_word(count: Count) -> &'static str {
    match count {
        Count::Stack => "stack",
        Count::Leaf => "leaf",
    }
}

/// Strips inline `jpeg_base64` fields from top-level replies (`live_screenshot`) or
/// burst frame arrays (`live_feed_burst`) and converts them into MCP `image` content blocks.
pub(crate) fn extract_mcp_images(v: &mut Value) -> Vec<Value> {
    let mut images = Vec::new();
    if let Some(data) = v.as_object_mut().and_then(|o| o.remove("jpeg_base64")) {
        if data.is_string() {
            images.push(json!({ "type": "image", "data": data, "mimeType": "image/jpeg" }));
        }
    }
    if let Some(frames) = v.get_mut("frames").and_then(Value::as_array_mut) {
        for frame in frames {
            if let Some(data) = frame.as_object_mut().and_then(|o| o.remove("jpeg_base64")) {
                if data.is_string() {
                    images.push(json!({ "type": "image", "data": data, "mimeType": "image/jpeg" }));
                }
            }
        }
    }
    images
}
