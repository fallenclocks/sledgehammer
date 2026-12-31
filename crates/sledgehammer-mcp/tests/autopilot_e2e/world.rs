//! The fixture world: the generated game the MCP autopilot tests use (`tests/autopilot.rs`),
//! its indexed project, the answer key, and a mission whose `claude` is this program.
//!
//! The game is a tiny PE: a map function that references a unique string, writes a global
//! and calls a helper; two functions with identical bodies; and a packed-looking code
//! section. The project starts with four goals the fake model knows about:
//!
//! | Goal | Answer | Before the run | What the tools can do |
//! | --- | --- | --- | --- |
//! | `ui.map.open` | the map function | pending | settle it: anchors, signatures and a rival check (structural roads only) |
//! | `core.frame_tick` | the helper | observed live: a tool-attested watchpoint from an earlier live session | a structural road, and the first pass finds no second signature family and no rival to rule out, and those inconclusive checks leave it to a person |
//! | `core.save_load` | none | an agent's lead on one of the twin functions | nothing: the twins cannot be told apart offline (the first pass verifies a longer signature on the first twin; its rival check is inconclusive) |
//! | `core.asset_loader` | none | an agent's lead inside the packed section | nothing: the fence refuses the packed section |
//!
//! The run's first pass works on these goals before the model's first session.
//!
//! Every other starter goal stays pending with nothing to go on.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_discover::attest::{tool_names, Attestation};
use sledgehammer_discover::goals::{
    open_or_init_project, save_to_project, EvidenceItem, EvidenceKind, EvidenceStance,
    GoalCandidate, StarterPackId,
};
use sledgehammer_discover::goals_ops::synthesize_candidate_signatures;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_scan::sig::Signature;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::{PeImage, TargetKind};

/// The game's file name.
pub const EXE: &str = "TestGame.exe";
/// The goal deterministic tools settle with structural roads.
pub const MAP_GOAL: &str = "ui.map.open";
/// The goal a live session located with a watchpoint (a structural road).
pub const LIVE_GOAL: &str = "core.frame_tick";
/// The goal whose lead sits on one of two identical functions.
pub const TWIN_GOAL: &str = "core.save_load";
/// The goal whose lead sits inside the packed section.
pub const PACKED_GOAL: &str = "core.asset_loader";
/// The unique string the map function references.
pub const MAP_STRING: &str = "OpenWorldMapDialog";
/// The agent label the fake model's MCP client name gives it.
pub const AGENT: &str = "agent:claude-code";

/// Where things are in the game.
#[derive(Debug, Clone, Copy)]
pub struct Fixture {
    /// The map function: the answer of [`MAP_GOAL`].
    pub fn_map_open: u32,
    /// The helper the map function calls: the answer of [`LIVE_GOAL`].
    pub fn_helper: u32,
    /// The first of the twin functions.
    pub fn_twin_1: u32,
    /// The second of the twin functions.
    pub fn_twin_2: u32,
    /// The packed section.
    pub packed_rva: u32,
}

impl Fixture {
    /// The fixture's layout, without building the game.
    #[must_use]
    pub fn layout() -> Self {
        game_bytes().1
    }

    /// The answer key: the right address of each goal that has one.
    #[must_use]
    pub fn answer(&self, goal: &str) -> Option<u32> {
        match goal {
            MAP_GOAL => Some(self.fn_map_open),
            LIVE_GOAL => Some(self.fn_helper),
            _ => None,
        }
    }

    /// The address inside the packed section that the packed goal's lead points at.
    #[must_use]
    pub const fn packed_lead(&self) -> u32 {
        self.packed_rva + 0x40
    }
}

/// Bytes as random as compressed or encrypted code (xorshift64).
fn noise(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        out.extend_from_slice(&seed.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// The body both twin functions share.
const TWIN_BODY: [u8; 14] = [
    0x48, 0x83, 0xEC, 0x38, 0xB8, 0x99, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x38, 0xC3,
];

/// The game of `tests/autopilot.rs`, byte for byte.
fn game_bytes() -> (Vec<u8>, Fixture) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);
    let packed_rva = section_rva(4);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let map_str_rva = rdata.put(0x200, b"OpenWorldMapDialog\0");
    let data = Blob::data(data_rva, 0x1000);
    let global_rva = data_rva + 0x40;
    let mut text = Blob::code(text_rva, 0x2000);

    let fn_helper = text_rva + 0x160;
    let body_helper = [
        0xB8, 0x78, 0x56, 0x34, 0x12, 0x35, 0x0F, 0x0F, 0x0F, 0x0F, 0xC3,
    ];
    text.put(0x160, &body_helper);

    let fn_map_open = text_rva + 0x100;
    let mut body_map = vec![0x48, 0x83, 0xEC, 0x28];
    let str_disp = (i64::from(map_str_rva) - i64::from(fn_map_open + 11)) as i32;
    body_map.extend_from_slice(&[0x48, 0x8D, 0x05]);
    body_map.extend_from_slice(&str_disp.to_le_bytes());
    let glob_disp = (i64::from(global_rva) - i64::from(fn_map_open + 17)) as i32;
    body_map.extend_from_slice(&[0x89, 0x05]);
    body_map.extend_from_slice(&glob_disp.to_le_bytes());
    let call_disp = (i64::from(fn_helper) - i64::from(fn_map_open + 22)) as i32;
    body_map.push(0xE8);
    body_map.extend_from_slice(&call_disp.to_le_bytes());
    body_map.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x100, &body_map);

    let fn_twin_1 = text_rva + 0x280;
    let fn_twin_2 = text_rva + 0x2C0;
    text.put(0x280, &TWIN_BODY);
    text.put(0x2C0, &TWIN_BODY);

    let entries = [
        (fn_map_open, fn_map_open + body_map.len() as u32),
        (fn_helper, fn_helper + body_helper.len() as u32),
        (fn_twin_1, fn_twin_1 + TWIN_BODY.len() as u32),
        (fn_twin_2, fn_twin_2 + TWIN_BODY.len() as u32),
    ];
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .section(".packed", SCN_CODE, noise(0x2000, 0x9E37_79B9_7F4A_7C15))
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    (
        bytes,
        Fixture {
            fn_map_open,
            fn_helper,
            fn_twin_1,
            fn_twin_2,
            packed_rva,
        },
    )
}

/// A candidate for a function goal.
fn function_candidate(rva: u32, signatures: Vec<Signature>, counter: &str) -> GoalCandidate {
    GoalCandidate {
        kind: TargetKind::Function,
        rva: Some(rva),
        fn_rva: None,
        signatures,
        contract: None,
        field_spec: None,
        icf_shared: false,
        hook_mechanism: None,
        verified_build: None,
        verification_errors: Vec::new(),
        counterevidence: Some(counter.to_owned()),
    }
}

/// One supporting evidence item at `rva`.
fn evidence(
    id: &str,
    kind: EvidenceKind,
    summary: &str,
    rva: u32,
    build: &str,
    by: Attestation,
) -> EvidenceItem {
    EvidenceItem {
        id: id.to_owned(),
        kind,
        stance: EvidenceStance::Supporting,
        summary: summary.to_owned(),
        source_ref: if kind == EvidenceKind::LiveWatchpoint {
            format!("watchpoint:fn:0x{rva:08X}@0x{rva:X}")
        } else {
            format!("fn:0x{rva:08X}")
        },
        build: build.to_owned(),
        project_revision: None,
        target_value: Some(rva),
        stale: false,
        attested_by: Some(by),
    }
}

/// A world: the game, its project with the seeded goals, and a mission.
pub struct World {
    _tmp: tempfile::TempDir,
    /// The world's folder.
    pub root: PathBuf,
    /// Where things are in the game.
    pub fx: Fixture,
}

impl World {
    /// Builds a world whose mission plays `mode` (`[model] lead = "fake-<mode>"`), with
    /// `model_extra` lines in `[model]` and `settings` lines in `[settings]`.
    ///
    /// With `SLEDGEHAMMER_E2E_KEEP` set, the world's folder is kept for a look afterwards.
    #[must_use]
    pub fn new(model: &str, model_extra: &str, settings: &str) -> Self {
        let mut tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        if std::env::var_os("SLEDGEHAMMER_E2E_KEEP").is_some() {
            tmp.disable_cleanup(true);
            eprintln!("world of {model} kept at {}", root.display());
        }
        let fx = build(&root);
        let world = Self {
            _tmp: tmp,
            root,
            fx,
        };
        world.write_mission(model, model_extra, settings);
        world
    }

    /// Creates a fresh world directory containing only the game EXE and mission file,
    /// ready to receive a copy of a pristine project directory.
    #[must_use]
    pub fn clone_shell(&self, model: &str, model_extra: &str, settings: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let game = root.join("game");
        fs::create_dir_all(&game).unwrap();
        fs::copy(self.exe(), game.join(EXE)).unwrap();
        let world = Self {
            _tmp: tmp,
            root,
            fx: self.fx,
        };
        world.write_mission(model, model_extra, settings);
        world
    }

    /// The project folder.
    #[must_use]
    pub fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    /// The game's EXE.
    #[must_use]
    pub fn exe(&self) -> PathBuf {
        self.root.join("game").join(EXE)
    }

    /// Writes `autopilot.toml`.
    pub fn write_mission(&self, model: &str, model_extra: &str, settings: &str) {
        let claude = std::env::current_exe().unwrap();
        // These fixtures check the model's decisions and journal, including the
        // number of failed calls. A locally installed decompiler must not add
        // steps or timeouts to either the original run or its recovery workers.
        fs::write(
            self.root.join("autopilot.toml"),
            format!(
                "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n\
                 [model]\nbackend = \"claude-code\"\nlead = {model:?}\nclaude = {:?}\n{model_extra}\n\
                 [settings]\nskip_auto_decompile = true\n{settings}\n",
                self.exe().to_str().unwrap(),
                self.project().to_str().unwrap(),
                claude.to_str().unwrap(),
            ),
        )
        .unwrap();
    }

    /// The mission.
    #[must_use]
    pub fn mission(&self) -> Mission {
        Mission::load(&self.root.join("autopilot.toml")).unwrap()
    }

    /// A new run with `id`; `None` when the crash seam fired while creating it.
    ///
    /// # Panics
    /// The run cannot be created for any other reason.
    #[must_use]
    pub fn create_run(&self, opts: &RunOptions) -> Option<Run> {
        match Run::create(&self.mission(), opts) {
            Ok(run) => Some(run),
            Err(e) if e == sledgehammer_autopilot::journal::CRASHED => None,
            Err(e) => panic!("cannot create the run: {e}"),
        }
    }
}

/// The harness options: the real MCP server binary sits next to the "harness".
#[must_use]
pub fn run_options(id: &str) -> RunOptions {
    let tools = Path::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .parent()
        .unwrap()
        .to_path_buf();
    let mut o = RunOptions::new(tools);
    o.min_free_bytes = 0;
    o.run_id = Some(id.to_owned());
    o
}

/// Builds `root/game/TestGame.exe` and the indexed project `root/project` with its goals.
fn build(root: &Path) -> Fixture {
    let (bytes, fx) = game_bytes();
    let game = root.join("game");
    let project = root.join("project");
    fs::create_dir_all(&game).unwrap();
    let exe = game.join(EXE);
    fs::write(&exe, &bytes).unwrap();
    let mut opts = OfflineOptions {
        root: game.clone(),
        out: project.clone(),
        ..OfflineOptions::default()
    };
    opts.index.exe = Some(exe.clone());
    opts.index.exe_only = true;
    run_offline(&opts, || false, |_| {}).unwrap();
    let (mut catalog, _) = open_or_init_project(&project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog
        .add_custom_goal(
            Some(MAP_GOAL),
            "Open World Map",
            "Opens the world map UI dialog",
            None,
            None,
        )
        .unwrap();

    let build = file_sha256(&bytes);
    let img = PeImage::from_file_bytes(&bytes).unwrap();
    let agent = Attestation::agent("earlier-session").unwrap();

    // An earlier live session saw the frame tick at the helper: a tool-attested watchpoint.
    let signatures = synthesize_candidate_signatures(
        &img,
        None,
        TargetKind::Function,
        fx.fn_helper,
        None,
        &[],
        &[],
    )
    .unwrap();
    catalog
        .record_live_observation(
            LIVE_GOAL,
            Some(function_candidate(
                fx.fn_helper,
                signatures,
                "Checked the map function that calls it; it runs once per map open, not once per frame.",
            )),
            evidence(
                &format!("wp:{LIVE_GOAL}:0x{:X}", fx.fn_helper),
                EvidenceKind::LiveWatchpoint,
                "A hardware watchpoint hit here once per frame in an earlier live session.",
                fx.fn_helper,
                &build,
                Attestation::tool(tool_names::WATCH_PROMOTE, env!("CARGO_PKG_VERSION")).unwrap(),
            ),
        )
        .unwrap();

    // An agent's lead on the first twin: its pattern matches both twins.
    let twin_pattern: Signature = serde_json::from_value(json!({
        "kind": "pattern",
        "pattern": TWIN_BODY.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" "),
    }))
    .unwrap();
    catalog
        .propose_lead(
            TWIN_GOAL,
            function_candidate(
                fx.fn_twin_1,
                vec![twin_pattern],
                "The second twin has the same body; nothing offline tells them apart yet.",
            ),
            vec![evidence(
                "ev-twin",
                EvidenceKind::StaticAnchor,
                "The function's constant looks like a save slot count.",
                fx.fn_twin_1,
                &build,
                agent.clone(),
            )],
        )
        .unwrap();

    // An agent's lead inside the packed section.
    catalog
        .propose_lead(
            PACKED_GOAL,
            function_candidate(
                fx.packed_lead(),
                Vec::new(),
                "The readable code has no file reads at all, so the loader must sit in the packed section.",
            ),
            vec![evidence(
                "ev-packed",
                EvidenceKind::StaticAnchor,
                "Guessed from the section layout.",
                fx.packed_lead(),
                &build,
                agent,
            )],
        )
        .unwrap();
    save_to_project(&project, &catalog).unwrap();
    fx
}

/// Add a synthetic held-out observation after the first run found the map candidate.
pub fn confirm_map(world: &World) {
    let (mut catalog, _) = open_or_init_project(&world.project()).unwrap();
    let rva = world.fx.fn_map_open;
    let observation = evidence(
        &format!("trace-heldout:{MAP_GOAL}:0x{rva:X}"),
        EvidenceKind::LiveDifferential,
        "Held-out map actions distinguished the candidate from idle and menu actions.",
        rva,
        &catalog.build,
        Attestation::tool(tool_names::TRACE_CONFIRM_BOUND, env!("CARGO_PKG_VERSION")).unwrap(),
    );
    catalog
        .record_live_observation(MAP_GOAL, None, observation)
        .unwrap();
    save_to_project(&world.project(), &catalog).unwrap();
}
