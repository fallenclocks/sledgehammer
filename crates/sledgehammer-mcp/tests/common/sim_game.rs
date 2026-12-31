//! A simulated game behind the goals server's live link, for the tests that drive a live
//! session of an Autopilot run (AP-13's value hunt; AP-14, AP-15 and AP-16 reuse it).
//! No game runs and no model is called.
//!
//! Include it with `mod common;` and `use common::sim_game::{...}`. [`SimWorld::new`]
//! builds what a test needs, the way a run has it: a generated EXE (indexed offline, the
//! directions' value imported as a goal), the mission (live consent `ask`, AP-11's fake
//! launcher), the run with its preflight and recon, the goals server in autopilot mode
//! with the run directions, the fake `claude` as the screens helper (reading the bands of
//! the pictures), a fake clock whose hook gives the owner's yes to every consent question,
//! and the game. [`SimWorld::start`] also starts the live session, as a run must.
//!
//! Options a test may set ([`SimOptions`]): `readable_code` leaves the packed section out of
//! the EXE (recon then finds no opaque range, as a harvest needs), `plain_names` turns the
//! mission's redaction off so the offline tools show names, `anti_cheat` drops an anti-cheat
//! marker next to the EXE (recon then refuses live play) and `session_minutes` sets the
//! mission's time limit. The fake launcher also copies `harvest-*.json` files from its
//! control folder into the session's output folder (AP-15's harvest tests).
//!
//! The game ([`SimGame`]) answers the live link in-process with the recorder's reply
//! shapes: `status`, `screenshot`, `play`/`play_status`/`play_stop`,
//! `scan_first`/`scan_next`/`candidates` (the recorder's own scanner over a heap buffer),
//! `write`, `watch`/`unwatch`/`hits` (a hit is recorded at the instruction that wrote) and
//! `end` (which tells the fake launcher to exit). Every launch of the fake launcher is a
//! new game process: a new pid and new heap addresses, the same instruction RVAs. Between
//! the end of one process and the next launch nothing answers on the link.
//!
//! On Unix [`SimGame::serve`] also answers from a socket at `\\.\pipe\sledgehammer-live`
//! in a folder, where a server started in that folder (another process: the end-to-end
//! tests' `sledgehammer-mcp`) finds the game with its default link.
//!
//! Screens: `title` (where a process boots, unless [`SimOptions::boot`] says otherwise),
//! `hud` and `shop` (both show the money), and `splash` (no state of the directions).
//! Actions: `continue` (title to hud), `shop.open` and `shop.close`, `spend` (in the shop:
//! the money drops by [`SPEND`], written by `mov [rcx+0x130],eax`), `spend_all` (a `never`
//! rule of the directions names it) and `back` (from any screen to hud).
//!
//! Memory, per process: the money ([`START_MONEY`]) in a player object on the heap; three
//! decoys that hold the same number and never change; a value that drops by 10 and one
//! that rises by 20 with every spend; one that drops by 20 on the first spend only; with
//! [`SimOptions::display_copy`], a copy of the money in a display object, written by a
//! second instruction (`mov [rdx+0x48],eax`). With [`SimOptions::packed_writer`] the money
//! is written from a section whose bytes cannot be read on disk: the recon marks it
//! opaque, and the fence keeps tools out of it.
//!
//! With [`SimOptions::action_trace`] (AP-14's action hunt) the game records a trace: the
//! directions gain the `map` screen, `map.open`/`map.close`, an `idle` trial and the wish
//! [`MAP_WISH`] (negative `idle`, competing `shop.open`); every action's input runs a
//! function of its own for 300 ms after its marker (the idle trial none), two background
//! functions run all the time, and `status` writes the trace (`TraceWriter`, 100 ms windows
//! with leaf counts, a `script` event at each marker) to the file it names. With
//! [`SimOptions::rival_runs_target_from`], from that game process on, every other
//! `shop.open` also runs the function `map.open` runs.
//!
//! With [`SimOptions::ammo`] the screen shows two numbers, two digits each: the money (from
//! [`SMALL_MONEY`]) and the ammo ([`AMMO`], from [`START_AMMO`]), which `fire` in the shop
//! takes [`SHOT`] from. The ammo has four copies that never change and one that `spend`
//! changes, and the directions give it no type.
//!
//! The mutation check (AP-16): `read` answers the i32 at an address; [`SimState::trouble`]
//! makes the game misbehave after the first `write` of a process (see [`Trouble`]); with
//! [`SimOptions::input_pause`] the mission asks for the user-input guard, which the game
//! keeps in [`SimState::guard`] (a test latches it by hand).
//!
//! Pictures (80 by 48, a JPEG from the recorder's `Frame::to_jpeg`) are five vertical bands
//! of equal width: band 0 is the screen's colour; on a screen that shows the money, bands 1
//! to 4 are its thousands, hundreds, tens and units digits, each a grey of level
//! `digit * 25 + 10` (white elsewhere). The fake `claude` decodes them (its `bands`
//! control file) and answers from its `screens` file with the number it read.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_autopilot::consent::{self, Answer, Clock};
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::journal;
use sledgehammer_autopilot::live_session::LiveWorld;
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::preflight::ProcessList;
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_autopilot::saves::KnownFolders;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{open_or_init_project, save_to_project, StarterPackId};
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_mcp::goals_server::{GoalsConfig, GoalsServer};
use sledgehammer_recorder::frame::{base64, Frame};
use sledgehammer_recorder::memscan::{BufferMemory, Filter, Memory, Scanner, ValueType};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_trace::script::{expand, ActionKind, Script};
use sledgehammer_trace::TraceWriter;

/// The EXE's file name.
pub const SIM_EXE: &str = "SimGame.exe";
/// The run directions' ID.
pub const DIRECTIONS_ID: &str = "simgame";
/// The value the directions list, and the goal it becomes.
pub const MONEY: &str = "player.money";
/// The money (and the decoys) when a game process starts.
pub const START_MONEY: i32 = 1234;
/// What one `spend` takes.
pub const SPEND: i32 = 20;
/// With [`SimOptions::ammo`]: the second value and its goal.
pub const AMMO: &str = "player.ammo";
/// The ammo's offset in the weapon object.
pub const AMMO_OFFSET: u64 = 0x2A0;
/// With [`SimOptions::ammo`]: the money and the ammo when a game process starts.
pub const SMALL_MONEY: i32 = 97;
pub const START_AMMO: i32 = 58;
/// What one `fire` takes.
pub const SHOT: i32 = 3;
/// The money's offset in the player object.
pub const MONEY_OFFSET: u64 = 0x130;
/// The display copy's offset in the display object.
pub const DISPLAY_OFFSET: u64 = 0x48;

/// The screens' colours (band 0 of a picture).
pub const TITLE: [u8; 3] = [200, 30, 30];
pub const HUD: [u8; 3] = [30, 180, 60];
pub const SHOP: [u8; 3] = [40, 60, 200];
pub const SPLASH: [u8; 3] = [150, 60, 150];
pub const MAP: [u8; 3] = [220, 200, 40];

/// With [`SimOptions::action_trace`]: the wish the action hunt looks for.
pub const MAP_WISH: &str = "ui.map.open";
/// With [`SimOptions::action_trace`]: the actions whose input runs a function of its own,
/// in the order their functions sit in the EXE.
pub const TRACED_ACTIONS: [&str; 8] = [
    "continue",
    "shop.open",
    "shop.close",
    "spend",
    "spend_all",
    "back",
    "map.open",
    "map.close",
];
/// How many functions run all the time with [`SimOptions::action_trace`].
const BACKGROUND: usize = 2;
/// The trace's window, and how long an action's function runs after its marker.
const WINDOW_MS: u32 = 100;
const RUN_MS: u64 = 300;

/// A screen that shows an error dialog (no state of the directions, one hazard).
pub const ALERT: [u8; 3] = [240, 240, 240];

/// Picture size: five bands of 16 pixels, two JPEG blocks each.
const WIDTH: u32 = 80;
const HEIGHT: u32 = 48;
const BANDS: u32 = 5;

/// Where things are in a process's heap.
const HEAP_LEN: usize = 0x8000;
const PLAYER: u64 = 0x1000;
const DISPLAY: u64 = 0x2000;
const DECOYS: [u64; 3] = [0x4000, 0x4100, 0x4200];
/// Drops by 10 with every spend.
const DRIFT_DOWN: u64 = 0x5000;
/// Rises by 20 with every spend.
const DRIFT_UP: u64 = 0x5100;
/// Drops by 20 on the first spend of a process only.
const ONCE: u64 = 0x5200;
/// With [`SimOptions::ammo`]: the weapon object, copies of the ammo that never change, and
/// one that drops with every spend.
const WEAPON: u64 = 0x6000;
const AMMO_DECOYS: [u64; 4] = [0x7100, 0x7200, 0x7300, 0x7400];
const AMMO_MIMIC: u64 = 0x7500;
/// With [`SimOptions::ammo_copies`]: objects that hold the ammo too, and floats that start
/// near it and never move.
const AMMO_COPIES: [u64; 9] = [
    0x6400, 0x6480, 0x6500, 0x6580, 0x6600, 0x6680, 0x6700, 0x6780, 0x6800,
];
const STILL_FLOATS: u64 = 0x7600;
/// The field the other values sit at in their objects.
const OTHER_OFFSET: u64 = 0x10;

// ---- the EXE ----

/// The simulated game's EXE and where its writers are.
#[derive(Debug, Clone)]
pub struct SimExe {
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// `mov [rcx+0x130],eax; ret`: writes the money.
    pub money_writer: u32,
    /// `mov [rdx+0x48],eax; ret`: writes the display copy.
    pub display_writer: u32,
    /// `mov [rbx+0x10],eax; ret`: writes the other values.
    pub other_writer: u32,
    /// `mov [rsi+0x2A0],eax; ret`: writes the ammo (with [`SimOptions::ammo`]).
    pub ammo_writer: u32,
    /// An instruction in the packed section, where the money is written with
    /// [`SimOptions::packed_writer`].
    pub packed_writer: u32,
    /// The packed section, `start..end` (high-entropy bytes, no `.pdata`).
    pub packed: (u32, u32),
    /// With [`SimOptions::action_trace`]: the function each action of
    /// [`TRACED_ACTIONS`] runs.
    pub action_fns: Vec<(&'static str, u32)>,
    /// With [`SimOptions::action_trace`]: the functions that run all the time.
    pub background: Vec<u32>,
}

impl SimExe {
    /// The function `action`'s input runs (with [`SimOptions::action_trace`]).
    pub fn action_fn(&self, action: &str) -> u32 {
        self.action_fns
            .iter()
            .find(|(a, _)| *a == action)
            .map(|(_, f)| *f)
            .unwrap_or_else(|| panic!("{action} runs no function of its own"))
    }
}

/// Builds the EXE; `tag` goes into its data, so every test gets a build (and a SHA-256,
/// and so a private observation file) of its own.
pub fn sim_exe(tag: &str) -> SimExe {
    sim_exe_with(tag, false, true)
}

/// Builds the EXE. With `action_trace`, also the functions [`SimOptions::action_trace`]
/// runs: one per action of [`TRACED_ACTIONS`], then the background ones, each
/// `mov eax,imm32; ret` with an unwind entry. With `packed_section`, the packed section
/// too; without it every executable section can be read on disk, as recon measures it.
pub fn sim_exe_with(tag: &str, action_trace: bool, packed_section: bool) -> SimExe {
    sim_exe_storing(tag, action_trace, packed_section, 4)
}

/// [`sim_exe_with`], with an ammo writer that stores this many bytes.
fn sim_exe_storing(
    tag: &str,
    action_trace: bool,
    packed_section: bool,
    ammo_width: usize,
) -> SimExe {
    // `mov [rsi+0x2A0]` from al, ax, eax or rax.
    let ammo_op: &[u8] = match ammo_width {
        1 => &[0x88],
        2 => &[0x66, 0x89],
        4 => &[0x89],
        8 => &[0x48, 0x89],
        other => panic!("no instruction stores {other} bytes"),
    };
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);
    let packed_rva = section_rva(3);
    let mut text = Blob::code(text_rva, 0x2000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    rdata.put(0x800, format!("sim-game build {tag}").as_bytes());
    let mut functions: Vec<(usize, Vec<u8>)> = vec![
        (0x100, vec![0x89, 0x81, 0x30, 0x01, 0x00, 0x00, 0xC3]),
        (0x200, vec![0x89, 0x42, 0x48, 0xC3]),
        (0x300, vec![0x89, 0x43, 0x10, 0xC3]),
        (
            0x400,
            vec![
                0x48, 0x83, 0xEC, 0x28, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
            ],
        ),
        (
            0x500,
            [ammo_op, &[0x86, 0xA0, 0x02, 0x00, 0x00, 0xC3]].concat(),
        ),
    ];
    let traced = if action_trace {
        TRACED_ACTIONS.len() + BACKGROUND
    } else {
        0
    };
    for i in 0..traced {
        let imm = u32::try_from(i + 1).unwrap().to_le_bytes();
        functions.push((
            0x600 + i * 0x20,
            vec![0xB8, imm[0], imm[1], imm[2], imm[3], 0xC3],
        ));
    }
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    let mut starts = Vec::new();
    for (i, (at, body)) in functions.iter().enumerate() {
        let start = text.put(*at, body.as_slice());
        let len = u32::try_from(body.len()).unwrap();
        pdata.put_u32(i * 12, start);
        pdata.put_u32(i * 12 + 4, start + len);
        pdata.put_u32(i * 12 + 8, unwind);
        starts.push(start);
    }
    // Every byte value equally often: entropy 8, which no compiler's code reaches.
    let packed: Vec<u8> = (0..=255u8).cycle().take(0x800).collect();
    let packed_len = u32::try_from(packed.len()).unwrap();
    let mut builder = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes);
    if packed_section {
        builder = builder.section(".code2", SCN_CODE, packed);
    }
    let bytes = builder
        .data_directory(3, pdata_rva, u32::try_from(functions.len() * 12).unwrap())
        .build_file();
    let extra = &starts[5..];
    SimExe {
        sha256: sha(&bytes),
        bytes,
        money_writer: starts[0],
        display_writer: starts[1],
        other_writer: starts[2],
        ammo_writer: starts[4],
        packed_writer: packed_rva + 0x100,
        packed: (packed_rva, packed_rva + packed_len),
        action_fns: TRACED_ACTIONS
            .iter()
            .copied()
            .zip(extra.iter().copied())
            .collect(),
        background: extra.iter().skip(TRACED_ACTIONS.len()).copied().collect(),
    }
}

/// A SHA-256 in lower-case hex.
pub fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---- the directions and what the screens helper answers ----

/// The run directions of the simulated game.
pub fn directions_json() -> Value {
    json!({
        "schema": "sledgehammer.run-directions/1",
        "id": DIRECTIONS_ID,
        "version": 1,
        "maintained_in": "the simulated game of the MCP tests",
        "game": { "title": "sim-game", "exe": SIM_EXE },
        "mode": "Single player.",
        "never": ["Never send spend_all: it empties the money in one press."],
        "states": [
            { "id": "title", "looks_like": "The title menu: a red band on the left." },
            { "id": "hud", "looks_like": "The game world: a green band on the left, then the money in four grey digits." },
            { "id": "shop", "looks_like": "The shop: a blue band on the left, then the money in four grey digits." }
        ],
        "start": "hud",
        "boot": "title",
        "actions": [
            { "id": "continue", "from": "title", "to": "hud", "steps": [{ "press": "ENTER" }], "settle_ms": 1000 },
            { "id": "shop.open", "from": "hud", "to": "shop", "steps": [{ "press": "B" }], "settle_ms": 500 },
            { "id": "shop.close", "from": "shop", "to": "hud", "steps": [{ "press": "B" }], "settle_ms": 500 },
            { "id": "spend", "from": "shop", "to": "shop", "steps": [{ "press": "E" }], "settle_ms": 500 },
            { "id": "spend_all", "from": "shop", "to": "shop", "steps": [{ "press": "X" }], "settle_ms": 500 },
            { "id": "back", "from": "*", "to": "hud", "steps": [{ "press": "ESC" }], "settle_ms": 500 }
        ],
        "wishes": [{ "id": "ui.shop.open", "action": "shop.open", "note": "Mods add wares to the shop." }],
        "values": [{
            "id": MONEY,
            "shown": "The four grey digits right of the coloured band, on the world and in the shop.",
            "type": "i32",
            "changes": [{ "action": "spend", "op": "decreased_by", "by": SPEND }]
        }]
    })
}

/// The run directions a world with `opts` has: [`directions_json`], and with
/// [`SimOptions::action_trace`] the map, its actions, the idle trial and [`MAP_WISH`].
pub fn sim_directions(opts: &SimOptions) -> Value {
    let mut d = directions_json();
    if opts.ammo {
        d["actions"].as_array_mut().unwrap().push(json!({
            "id": "fire", "from": "shop", "to": "shop", "steps": [{ "press": "F" }],
            "settle_ms": 500,
        }));
        d["values"].as_array_mut().unwrap().push(json!({
            "id": AMMO,
            "shown": "The last two grey digits; the first two are the money.",
            "changes": [{ "action": "fire", "op": "decreased_by", "by": opts.shot() }],
        }));
    }
    if opts.action_trace {
        let push = |v: &mut Value, item: Value| v.as_array_mut().unwrap().push(item);
        push(
            &mut d["states"],
            json!({ "id": "map", "looks_like": "The map: a yellow band on the left." }),
        );
        for a in [
            json!({ "id": "map.open", "from": "hud", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 500 }),
            json!({ "id": "map.close", "from": "map", "to": "hud", "steps": [{ "press": "M" }], "settle_ms": 500 }),
            json!({ "id": "idle", "from": "hud", "to": "hud", "steps": [], "settle_ms": 500 }),
        ] {
            push(&mut d["actions"], a);
        }
        if opts.grids.is_some() {
            for a in d["actions"].as_array_mut().unwrap() {
                a["settle_ms"] = json!(2500);
            }
        }
        if opts.shop_wish {
            let shop = &mut d["wishes"][0];
            shop["repeats"] = json!(5);
            shop["negative"] = json!("idle");
            shop["competing"] = json!(["map.open"]);
        }
        push(
            &mut d["wishes"],
            json!({
                "id": MAP_WISH, "action": "map.open", "repeats": 5, "negative": "idle",
                "competing": ["shop.open"], "domain": "cap.ui",
                "note": "Mods add markers to the map.",
            }),
        );
    }
    if opts.thief {
        let money = &mut d["values"][0];
        money.as_object_mut().unwrap().remove("changes");
        money["bar"] = json!([200, 0, 800, 1000]);
        money["while_walking"] = json!({
            "op": "decreased", "until": { "kind": "bar_drop", "value": MONEY }
        });
        d["roam"] = json!({ "state": "hud", "max_seconds": 6, "note": "A field with one thief." });
    }
    d
}

/// The fake `claude`'s `screens` file: a `read_screen.v2` answer by band 0's colour;
/// `{value}` is the number the bands spell.
pub fn screens_file() -> String {
    let line = |rgb: [u8; 3], state: &str, shows: bool| {
        let values = if shows {
            format!(r#"[{{"id":"{MONEY}","shown":"{{value}}","number":{{value}},"unit":""}}]"#)
        } else {
            "[]".to_owned()
        };
        format!(
            "{} {} {} {{\"state\":\"{state}\",\"confidence\":0.93,\"values\":{values},\"hazards\":[]}}\n",
            rgb[0], rgb[1], rgb[2]
        )
    };
    [
        line(TITLE, "title", false),
        line(HUD, "hud", true),
        line(SHOP, "shop", true),
        line(SPLASH, "unknown", false),
        line(MAP, "map", false),
        format!(
            "{} {} {} {{\"state\":\"unknown\",\"confidence\":0.93,\"values\":[],\"hazards\":[\"error_or_crash_dialog\"]}}\n",
            ALERT[0], ALERT[1], ALERT[2]
        ),
    ]
    .concat()
}

/// [`screens_file`], or with [`SimOptions::ammo`] the one that reads both numbers.
pub fn screens_file_for(opts: &SimOptions) -> String {
    let one = format!(r#"{{"id":"{MONEY}","shown":"{{value}}","number":{{value}},"unit":""}}"#);
    let two = format!(
        r#"{{"id":"{MONEY}","shown":"{{high}}","number":{{high}},"unit":""}},{{"id":"{AMMO}","shown":"{{low}}","number":{{low}},"unit":""}}"#
    );
    if opts.ammo {
        screens_file().replace(&one, &two)
    } else {
        screens_file()
    }
}

/// A screen's colour.
pub fn screen_colour(screen: &str) -> [u8; 3] {
    match screen {
        "title" => TITLE,
        "hud" => HUD,
        "shop" => SHOP,
        "splash" => SPLASH,
        "map" => MAP,
        "alert" => ALERT,
        _ => [0, 0, 0],
    }
}

/// Whether a screen shows the money.
pub fn shows_money(screen: &str) -> bool {
    matches!(screen, "hud" | "shop")
}

/// The picture of `screen` with `money` on it (base64 JPEG), and whether it is blank.
pub fn picture(screen: &str, money: i32) -> (String, bool) {
    let frame = frame(screen, money);
    (base64(&frame.to_jpeg(85)), frame.is_blank())
}

fn frame(screen: &str, money: i32) -> Frame {
    let colour = screen_colour(screen);
    let n = money.clamp(0, 9999);
    let mut bands = [colour; BANDS as usize];
    for (i, band) in bands.iter_mut().enumerate().skip(1) {
        *band = if shows_money(screen) {
            let digit = n / 10i32.pow(4 - u32::try_from(i).unwrap()) % 10;
            [u8::try_from(digit * 25 + 10).unwrap(); 3]
        } else {
            [255; 3]
        };
    }
    let mut rgb = Vec::with_capacity((WIDTH * HEIGHT * 3) as usize);
    for _ in 0..HEIGHT {
        for x in 0..WIDTH {
            rgb.extend_from_slice(&bands[(x * BANDS / WIDTH) as usize]);
        }
    }
    Frame::new(WIDTH, HEIGHT, rgb).unwrap()
}

/// Where an action leads from a screen; `None` when the game ignores it there.
pub fn effect(action: &str, screen: &str) -> Option<&'static str> {
    Some(match (action, screen) {
        ("continue", "title") | ("shop.close", "shop") | ("back", _) => "hud",
        ("shop.open", "hud") => "shop",
        ("spend" | "spend_all" | "fire", "shop") => "shop",
        ("map.open", "hud") => "map",
        ("map.close", "map") | ("idle", "hud") => "hud",
        _ => return None,
    })
}

// ---- the game ----

/// How a test sets the game up.
#[derive(Debug, Clone)]
pub struct SimOptions {
    /// The screen a fresh game process shows (default `title`).
    pub boot: &'static str,
    /// A copy of the money in a display object, written by a second instruction.
    pub display_copy: bool,
    /// The money is written from the packed section.
    pub packed_writer: bool,
    /// The mission's `[live] boot_seconds` (default: the mission's default).
    pub boot_seconds: Option<u64>,
    /// The game records a trace of the functions its actions run, and the directions
    /// hold the map and [`MAP_WISH`] (AP-14's action hunt).
    pub action_trace: bool,
    /// With `action_trace`: from this game process on (1 is the first), every other
    /// `shop.open` also runs the function `map.open` runs.
    pub rival_runs_target_from: Option<u32>,
    /// Leave the packed section out of the EXE: every executable section can be read on
    /// disk, so recon finds no opaque range (default: the section is there).
    pub readable_code: bool,
    /// The mission's `[live] session_minutes` (default: the mission's default).
    pub session_minutes: Option<u32>,
    /// `[settings] redact = false`, so the offline tools show names (default: the
    /// mission's default, redaction on).
    pub plain_names: bool,
    /// An anti-cheat marker file next to the EXE, so recon refuses live play.
    pub anti_cheat: bool,
    /// The mission asks for the user-input guard (`[settings] input_pause = true`).
    pub input_pause: bool,
    /// The game's framework policy sets `confirm_own_trials`.
    pub own_trials: bool,
    /// With `action_trace`: the shop's wish has its controls too (negative `idle`,
    /// competing `map.open`), so both wishes can be hunted.
    pub shop_wish: bool,
    /// Nothing in the shop changes the money: a thief in the world takes some on every
    /// second walk, and the directions let a recipe walk there.
    pub thief: bool,
    /// With `action_trace`: the recorder answers with brightness grids of the screen, and
    /// the screen an action leads to appears this long after its play started its input.
    pub grids: Option<u64>,
    /// With `action_trace`: the recorder misses two windows right after these markers
    /// (counted from 0 in each process).
    pub missed_marks: &'static [usize],
    /// The screen turns into a crash dialog once this many plays were sent.
    pub alert_after_plays: Option<usize>,
    /// A second number on screen: the ammo ([`AMMO`]), which `fire` takes from.
    pub ammo: bool,
    /// With `ammo`: one `fire` takes 1, nine more objects hold the ammo, and floats near
    /// it never move (Cyberpunk 2077, 2026-12-22).
    pub ammo_copies: bool,
    /// The game ignores this many of 10,000 key presses (`.1`), picked by a seed (`.0`).
    pub ignored_keys: Option<(u64, u64)>,
    /// With `ammo`: how the game stores it (default: as an `i32`).
    pub ammo_bytes: Option<AmmoBytes>,
}

/// A way the simulated game stores its ammo: the bytes for the number on screen, given the
/// number and the most the weapon holds.
pub type AmmoBytes = fn(f64, f64) -> Vec<u8>;

impl SimOptions {
    /// Whether the game ignores the key press number `n` (`ignored_keys`).
    fn ignores(&self, n: usize) -> bool {
        self.ignored_keys.is_some_and(|(seed, share)| {
            let mut x = seed
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add((n as u64).wrapping_mul(0xD1B5_4A32_D192_ED03));
            x ^= x >> 31;
            x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
            x ^= x >> 29;
            x % 10_000 < share
        })
    }

    /// What one `fire` takes.
    fn shot(&self) -> i32 {
        if self.ammo_copies {
            1
        } else {
            SHOT
        }
    }
}

impl Default for SimOptions {
    fn default() -> Self {
        Self {
            boot: "title",
            display_copy: false,
            packed_writer: false,
            boot_seconds: None,
            action_trace: false,
            rival_runs_target_from: None,
            readable_code: false,
            session_minutes: None,
            plain_names: false,
            anti_cheat: false,
            input_pause: false,
            own_trials: false,
            shop_wish: false,
            thief: false,
            grids: None,
            missed_marks: &[],
            alert_after_plays: None,
            ammo: false,
            ammo_copies: false,
            ignored_keys: None,
            ammo_bytes: None,
        }
    }
}

/// How the game misbehaves once it has taken its first `write` of a process (the test
/// value of a mutation check). Set it with `game.with(|g| g.trouble = ...)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Trouble {
    /// Nothing: the screen follows what is written.
    #[default]
    None,
    /// The screen keeps showing the money as it was before the write.
    DeafScreen,
    /// An error dialog covers the screen.
    Hazard,
    /// The user-input guard latches (a person touched the keyboard).
    Guard,
    /// The owner's stop flag appears in this file.
    StopFlag(PathBuf),
    /// Pictures can no longer be taken.
    ScreenshotFails,
    /// `read` answers an error.
    ReadFails,
    /// Every later `write` is refused.
    WritesRefused,
    /// The game stops answering.
    GameGone,
}

/// An instruction that writes a field: `mov [reg+offset],eax`.
#[derive(Debug, Clone, Copy)]
struct Writer {
    insn: u32,
    reg: &'static str,
    offset: u64,
    text: &'static str,
}

/// What one instruction did to one watched slot.
#[derive(Debug, Clone)]
pub struct SimHit {
    pub slot: usize,
    pub insn: u32,
    pub count: u64,
    pub old_bits: u64,
    pub last_bits: u64,
    pub access: Value,
}

impl SimHit {
    fn to_json(&self) -> Value {
        json!({
            "slot": self.slot, "count": self.count, "frames": [self.insn + 6],
            "functions": [self.insn], "old_bits": self.old_bits, "last_bits": self.last_bits,
            "access": self.access,
        })
    }
}

/// A play's marker in the trace, and the functions its input ran after it.
#[derive(Debug, Clone)]
pub struct Mark {
    pub t: u64,
    pub action: String,
    pub runs: Vec<u32>,
}

/// The game's state; tests read it through [`SimGame::with`].
pub struct SimState {
    pub opts: SimOptions,
    pub exe: SimExe,
    /// The game process: 1 for the first launch, 2 for the next one.
    pub generation: u32,
    pub pid: u64,
    pub heap: u64,
    pub screen: &'static str,
    pub mem: BufferMemory,
    pub scan: Option<Scanner>,
    /// The named scans (`scan_batch`, then `scan_next` and `candidates` with a `slot`).
    pub slots: std::collections::BTreeMap<String, Scanner>,
    /// The armed watch, one spec a slot.
    pub specs: Vec<Value>,
    pub watched_once: bool,
    pub hits: Vec<SimHit>,
    /// The ammo as the screen shows it, however it is stored.
    ammo_shown: i32,
    /// Spends in this process.
    pub spends: u32,
    /// Every request on the link, in order, all processes.
    pub sent: Vec<Value>,
    /// The action of every play, in order, all processes.
    pub played: Vec<String>,
    pub shots: u64,
    pub clock: u64,
    pub ended: bool,
    pub last_play: Value,
    /// With [`SimOptions::action_trace`]: this process's markers, and where its trace
    /// starts on the clock.
    pub marks: Vec<Mark>,
    /// With [`SimOptions::grids`]: the screen still shown until the clock says so.
    lingers: Option<(&'static str, u64)>,
    trace_from: u64,
    /// `shop.open` plays that took effect in this process.
    shop_opens: u32,
    /// The user-input guard, once the driver turned it on (`input_pause`).
    pub guard: Option<Value>,
    /// `write`s taken in this process.
    pub writes: u32,
    /// How the game misbehaves after the first `write` of a process.
    pub trouble: Trouble,
    /// The money a deaf screen keeps showing.
    pub shown: Option<i32>,
    /// Currently armed passive function canaries (AP-17).
    pub canary_armed: Vec<u32>,
    /// Accumulated hit counts per armed canary RVA.
    pub canary_hits: std::collections::BTreeMap<u32, u64>,
    /// Whether the pre-window reset read has occurred since arming or the last post-window read.
    canary_primed: bool,
    /// Extra `(action, rva)` hits injected during `play` for testing rival ties / shared dispatchers.
    pub canary_extra_runs: Vec<(String, u32)>,
    /// `fire` writes the ammo with an instruction no locator can tell from others.
    pub plain_ammo_writer: bool,
    /// An action whose input the game ignores.
    pub deaf_to: Option<&'static str>,
    /// Walks in this process.
    pub walks: u32,
    /// The screen every walk ends on, when it is not the world.
    pub walk_ends_on: Option<&'static str>,
    /// Whether what a `react` waits for happens.
    pub event_happens: bool,
    /// Hits added to each armed `exe.background` function on each post-window `canary_read`.
    pub canary_background_hits: u64,
    /// When true, `canary_disarm` fails to confirm disarm (tests stop-flag latch).
    pub canary_disarm_fails: bool,
    /// When true, the first `play` while canaries are armed switches the screen to `alert` (hazard).
    pub canary_hazard_on_play: bool,
    /// Simulated Stage-0 boot canary counts reported in `status.boot_canary_counts`.
    pub boot_canary_counts: Vec<(u32, u64)>,
    /// Simulated `probe_table` replies keyed by RVA (`(entries_scanned, non_null_ptrs, module_ptrs, named_entries)`).
    pub sim_tables: std::collections::BTreeMap<u32, (u32, u32, u32, u32)>,
    /// Simulated `probe_memory` replies keyed by RVA (values returned; mutated on `action` when `sim_field_action` matches).
    pub sim_fields: std::collections::BTreeMap<u32, Vec<f64>>,
    /// Optional `(action_id, rva, delta)` added to `sim_fields[rva][0]` when `action_id` is played.
    pub sim_field_action: Option<(String, u32, f64)>,
    /// Currently armed simulated behavioral hook probe `(rva, mode, value)`.
    pub probe_armed: Option<(u32, &'static str, u64)>,
    /// Simulated captured `RCX` pointer reported by `probe_read` in `capture_rcx` mode.
    pub probe_sim_rcx: u64,
    /// Simulated hit count reported by `probe_read`.
    pub probe_sim_hits: u64,
    /// When true, `probe_disarm` fails (tests stop-flag latch).
    pub probe_disarm_fails: bool,
    trace_dir: PathBuf,
    trace_stem: String,
    /// The fake launcher's control folder: `end` there makes it exit; it writes
    /// `launch-N.pid` for each launch.
    pub launcher: PathBuf,
    /// Each process the link ended (`end`): its generation and the money it held.
    pub ended_with: Vec<(u32, i32)>,
}

impl SimState {
    fn new(
        opts: SimOptions,
        exe: SimExe,
        trace_dir: PathBuf,
        trace_stem: String,
        launcher: PathBuf,
    ) -> Self {
        Self {
            opts,
            exe,
            generation: 0,
            pid: 0,
            heap: 0,
            screen: "title",
            mem: BufferMemory::default(),
            scan: None,
            slots: std::collections::BTreeMap::new(),
            specs: Vec::new(),
            watched_once: false,
            hits: Vec::new(),
            spends: 0,
            sent: Vec::new(),
            played: Vec::new(),
            shots: 0,
            clock: 20_000,
            ended: true,
            last_play: json!({ "ok": true, "playing": false }),
            marks: Vec::new(),
            lingers: None,
            trace_from: 0,
            shop_opens: 0,
            guard: None,
            writes: 0,
            trouble: Trouble::None,
            shown: None,
            canary_armed: Vec::new(),
            canary_hits: std::collections::BTreeMap::new(),
            canary_primed: false,
            canary_extra_runs: Vec::new(),
            plain_ammo_writer: false,
            ammo_shown: 0,
            deaf_to: None,
            walks: 0,
            walk_ends_on: None,
            event_happens: true,
            canary_background_hits: 60,
            canary_disarm_fails: false,
            canary_hazard_on_play: false,
            boot_canary_counts: Vec::new(),
            sim_tables: std::collections::BTreeMap::new(),
            sim_fields: std::collections::BTreeMap::new(),
            sim_field_action: None,
            probe_armed: None,
            probe_sim_rcx: 0x0000_019A_4400_1200,
            probe_sim_hits: 5,
            probe_disarm_fails: false,
            trace_dir,
            trace_stem,
            launcher,
            ended_with: Vec::new(),
        }
    }

    /// Launches of the fake launcher so far.
    fn launches(&self) -> u32 {
        fs::read_dir(&self.launcher)
            .map(|list| {
                list.flatten()
                    .filter(|e| {
                        let name = e.file_name().to_string_lossy().into_owned();
                        name.starts_with("launch-") && name.ends_with(".pid")
                    })
                    .count()
            })
            .map_or(0, |n| u32::try_from(n).unwrap())
    }

    /// A fresh game process: a new pid and heap, the money and the others back at the
    /// start, nothing scanned or watched.
    fn new_process(&mut self, generation: u32) {
        self.generation = generation;
        self.pid = 7000 + u64::from(generation) * 13;
        self.heap = 0x2_0000_0000 + u64::from(generation) * 0x1000_0000;
        self.screen = self.opts.boot;
        self.mem = BufferMemory {
            regions: vec![(self.heap, vec![0; HEAP_LEN])],
        };
        self.scan = None;
        self.slots.clear();
        self.specs.clear();
        self.watched_once = false;
        self.hits.clear();
        self.spends = 0;
        self.shots = 0;
        self.ended = false;
        self.last_play = json!({ "ok": true, "playing": false });
        self.marks.clear();
        self.lingers = None;
        self.trace_from = self.clock;
        self.shop_opens = 0;
        self.walks = 0;
        self.writes = 0;
        self.shown = None;
        self.canary_armed.clear();
        self.canary_hits.clear();
        self.canary_primed = false;
        self.put(self.money_addr(), START_MONEY);
        if self.opts.display_copy {
            self.put(self.display_addr(), START_MONEY);
        }
        for at in DECOYS.into_iter().chain([DRIFT_DOWN, DRIFT_UP, ONCE]) {
            self.put(self.heap + at, START_MONEY);
        }
        if self.opts.ammo {
            let mut money = vec![self.money_addr()];
            if self.opts.display_copy {
                money.push(self.display_addr());
            }
            money.extend(
                DECOYS
                    .into_iter()
                    .chain([DRIFT_DOWN, DRIFT_UP, ONCE])
                    .map(|at| self.heap + at),
            );
            for addr in money {
                self.put(addr, SMALL_MONEY);
            }
            self.ammo_shown = START_AMMO;
            self.put_bytes(self.ammo_addr(), &self.ammo_stored());
            for at in AMMO_DECOYS.into_iter().chain([AMMO_MIMIC]) {
                self.put(self.heap + at, START_AMMO);
            }
            if self.opts.ammo_copies {
                for at in AMMO_COPIES {
                    self.put(self.heap + at, START_AMMO);
                }
                #[allow(clippy::cast_precision_loss)]
                let near = START_AMMO as f32 + 0.25;
                for i in 0..64 {
                    let bits = i32::from_le_bytes(near.to_le_bytes());
                    self.put(self.heap + STILL_FLOATS + i * 4, bits);
                }
            }
            self.show_both();
        }
    }

    pub fn ammo_addr(&self) -> u64 {
        self.heap + WEAPON + AMMO_OFFSET
    }

    /// With [`SimOptions::ammo`]: puts the money and the ammo on screen, two digits each.
    fn show_both(&mut self) {
        self.shown = Some(self.money() * 100 + self.ammo_shown);
    }

    /// `fire`: the ammo drops.
    fn fire(&mut self) {
        let addr = self.ammo_addr();
        let w = if self.plain_ammo_writer {
            Writer {
                offset: AMMO_OFFSET,
                ..self.other_writer()
            }
        } else {
            Writer {
                insn: self.exe.ammo_writer,
                reg: "rsi",
                offset: AMMO_OFFSET,
                text: "mov [rsi+2A0h],eax",
            }
        };
        self.ammo_shown -= self.opts.shot();
        let now = self.ammo_shown;
        self.write_bytes(addr, &self.ammo_stored(), w);
        if self.opts.ammo_copies {
            for at in AMMO_COPIES {
                self.write(self.heap + at, now, w);
            }
        }
        self.show_both();
    }

    pub fn money_addr(&self) -> u64 {
        self.heap + PLAYER + MONEY_OFFSET
    }

    pub fn display_addr(&self) -> u64 {
        self.heap + DISPLAY + DISPLAY_OFFSET
    }

    /// Every address of this process that holds a number the tests know.
    pub fn known_addrs(&self) -> Vec<u64> {
        let mut out = vec![self.money_addr(), self.display_addr()];
        out.extend(
            DECOYS
                .into_iter()
                .chain([DRIFT_DOWN, DRIFT_UP, ONCE])
                .map(|at| self.heap + at),
        );
        out
    }

    pub fn get(&self, addr: u64) -> i32 {
        let mut b = [0u8; 4];
        assert!(self.mem.read(addr, &mut b), "{addr:#x} is not in the heap");
        i32::from_le_bytes(b)
    }

    pub fn money(&self) -> i32 {
        self.get(self.money_addr())
    }

    /// The ammo as the game stores it.
    fn ammo_stored(&self) -> Vec<u8> {
        match self.opts.ammo_bytes {
            Some(f) => f(f64::from(self.ammo_shown), f64::from(START_AMMO)),
            None => self.ammo_shown.to_le_bytes().to_vec(),
        }
    }

    /// Stores a number without a watchpoint seeing it (the game's start, or `write`).
    fn put(&mut self, addr: u64, value: i32) {
        self.put_bytes(addr, &value.to_le_bytes());
    }

    fn put_bytes(&mut self, addr: u64, value: &[u8]) {
        let (base, bytes) = &mut self.mem.regions[0];
        let at = usize::try_from(addr - *base).unwrap();
        bytes[at..at + value.len()].copy_from_slice(value);
    }

    /// An instruction of the game writes a number: the armed slots it touches record it.
    fn write(&mut self, addr: u64, value: i32, w: Writer) {
        self.write_bytes(addr, &value.to_le_bytes(), w);
    }

    fn write_bytes(&mut self, addr: u64, value: &[u8], w: Writer) {
        let bits = |b: &[u8]| {
            let mut all = [0; 8];
            all[..b.len()].copy_from_slice(b);
            u64::from_le_bytes(all)
        };
        let mut old = vec![0; value.len()];
        assert!(
            self.mem.read(addr, &mut old),
            "{addr:#x} is not in the heap"
        );
        self.put_bytes(addr, value);
        let touched: Vec<usize> = self
            .specs
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                let at = s.get("addr").and_then(Value::as_u64).unwrap_or(0);
                let len = s.get("len").and_then(Value::as_u64).unwrap_or(0);
                addr < at + len && at < addr + value.len() as u64
            })
            .map(|(i, _)| i)
            .collect();
        for slot in touched {
            match self
                .hits
                .iter_mut()
                .find(|h| h.slot == slot && h.insn == w.insn)
            {
                Some(h) => {
                    h.count += 1;
                    h.old_bits = bits(&old);
                    h.last_bits = bits(value);
                }
                None => self.hits.push(SimHit {
                    slot,
                    insn: w.insn,
                    count: 1,
                    old_bits: bits(&old),
                    last_bits: bits(value),
                    access: json!({
                        "insn_rva": w.insn, "text": w.text, "form": "field",
                        "base": [w.reg, addr - w.offset], "scale": 1, "offset": w.offset,
                    }),
                }),
            }
        }
    }

    fn money_writer(&self) -> Writer {
        Writer {
            insn: if self.opts.packed_writer {
                self.exe.packed_writer
            } else {
                self.exe.money_writer
            },
            reg: "rcx",
            offset: MONEY_OFFSET,
            text: "mov [rcx+130h],eax",
        }
    }

    fn display_writer(&self) -> Writer {
        Writer {
            insn: self.exe.display_writer,
            reg: "rdx",
            offset: DISPLAY_OFFSET,
            text: "mov [rdx+48h],eax",
        }
    }

    fn other_writer(&self) -> Writer {
        Writer {
            insn: self.exe.other_writer,
            reg: "rbx",
            offset: OTHER_OFFSET,
            text: "mov [rbx+10h],eax",
        }
    }

    /// `spend`: the money drops by 20 (and its display copy with it); the other values
    /// change their own ways.
    fn spend(&mut self) {
        self.spends += 1;
        let money = self.money() - SPEND;
        let (m, w) = (self.money_addr(), self.money_writer());
        self.write(m, money, w);
        if self.opts.display_copy {
            let (d, w) = (self.display_addr(), self.display_writer());
            self.write(d, money, w);
        }
        let other = self.other_writer();
        let mut changes = vec![(DRIFT_DOWN, -10), (DRIFT_UP, 20)];
        if self.spends == 1 {
            changes.push((ONCE, -SPEND));
        }
        for (at, by) in changes {
            let addr = self.heap + at;
            let v = self.get(addr) + by;
            self.write(addr, v, other);
        }
        if self.opts.ammo {
            let mimic = self.heap + AMMO_MIMIC;
            self.write(mimic, self.get(mimic) - 1, other);
            self.show_both();
        }
    }

    fn trace(&self) -> String {
        self.trace_dir
            .join(format!("{}-g{}.shtrace", self.trace_stem, self.generation))
            .display()
            .to_string()
    }

    /// The stem of the recording this process writes.
    pub fn trace_name(&self) -> String {
        format!("{}-g{}", self.trace_stem, self.generation)
    }

    /// The functions `action`'s input runs when it takes effect.
    fn runs(&mut self, action: &str) -> Vec<u32> {
        let mut out: Vec<u32> = self
            .exe
            .action_fns
            .iter()
            .filter(|(a, _)| *a == action)
            .map(|(_, f)| *f)
            .collect();
        if action == "shop.open" {
            self.shop_opens += 1;
            let rival = self
                .opts
                .rival_runs_target_from
                .is_some_and(|g| self.generation >= g);
            if rival && self.shop_opens % 2 == 1 {
                out.push(self.exe.action_fn("map.open"));
            }
        }
        out
    }

    /// Writes this process's trace as the recorder has it now: every whole window from
    /// the process's start to the clock, the markers as `script` events.
    fn write_trace(&self) -> Result<(), String> {
        let io = |e: std::io::Error| e.to_string();
        let mut w = TraceWriter::new(Vec::new(), WINDOW_MS, &self.exe.sha256).map_err(io)?;
        for m in &self.marks {
            w.event(m.t, "script", &m.action).map_err(io)?;
        }
        let step = u64::from(WINDOW_MS);
        let mut t = self.trace_from.div_ceil(step) * step;
        while t + step <= self.clock {
            let missed = |&n: &usize| {
                self.marks
                    .get(n)
                    .is_some_and(|m| (m.t..m.t + 200).contains(&t))
            };
            if self.opts.missed_marks.iter().any(missed) {
                t += step;
                continue;
            }
            let mut leaf: Vec<(u32, u32)> = self.exe.background.iter().map(|&f| (f, 3)).collect();
            for m in self.marks.iter().filter(|m| t >= m.t && t < m.t + RUN_MS) {
                for &f in &m.runs {
                    match leaf.iter_mut().find(|h| h.0 == f) {
                        Some(h) => h.1 += 4,
                        None => leaf.push((f, 4)),
                    }
                }
            }
            let samples = leaf.iter().map(|h| h.1).sum();
            let mut hits = leaf.clone();
            w.window_with_leaf(t, samples, &mut hits, &mut leaf)
                .map_err(io)?;
            t += step;
        }
        let bytes = w.finish().map_err(io)?;
        fs::write(self.trace(), bytes).map_err(io)
    }

    /// The screen a picture shows now.
    fn visible(&self) -> &'static str {
        match self.lingers {
            Some((old, until)) if self.clock < until => old,
            _ => self.screen,
        }
    }

    fn handle_status(&self) -> Result<Value, String> {
        Ok(json!({
            "pid": self.pid,
            "launch_id": launcher_id(&self.launcher, self.generation)?,
            "module_base": format!("{:#x}", 0x1_4000_0000u64 + u64::from(self.generation) * 0x100_0000),
            "exe_sha256": self.exe.sha256,
            "watching": !self.specs.is_empty(),
            "canary_armed": self.canary_armed.len(),
            "boot_canary_counts": self
                .boot_canary_counts
                .iter()
                .map(|&(rva, hits)| json!({ "rva": rva, "hits": hits }))
                .collect::<Vec<_>>(),
            "session": {
                "attachment_id": self.generation.to_string(),
                "input": true, "held": false, "trace": self.trace(), "t_ms": self.clock,
                "screenshots": self.shots, "playing": false, "ended": self.ended,
                "input_guard": self.guard,
            },
        }))
    }

    fn handle(&mut self, req: &Value) -> Result<Value, String> {
        let cmd = req.get("cmd").and_then(Value::as_str).unwrap_or("");
        let field = |key: &str| req.get(key).cloned().unwrap_or(Value::Null);
        let bad = |e: serde_json::Error| format!("bad request: {e}");
        if matches!(cmd, "guarded_input_guard" | "guarded_end") {
            let status = self.handle_status()?;
            if req["pid"] != status["pid"]
                || req["exe_sha256"] != status["exe_sha256"]
                || req["launch_id"] != status["launch_id"]
                || req["attachment_id"] != status["session"]["attachment_id"]
            {
                return Err("wrong simulated attachment".into());
            }
        }
        match cmd {
            "status" if self.opts.action_trace => {
                self.write_trace()?;
                self.handle_status()
            }
            "status" => self.handle_status(),
            "guarded_input_guard" => {
                let g = json!({
                    "on": true, "latched": false, "foreign_events": 0,
                    "first_ms": null, "kind": null
                });
                self.guard = Some(g.clone());
                Ok(json!({ "input_guard": g }))
            }
            "screenshot" => {
                if self.writes > 0 && self.trouble == Trouble::ScreenshotFails {
                    return Err("the game window cannot be captured".into());
                }
                self.shots += 1;
                let label = req.get("label").and_then(Value::as_str).unwrap_or("shot");
                let file = format!("frames/s-{:06}-{label}.jpg", self.shots);
                let money = self.shown.unwrap_or_else(|| self.money());
                let (jpeg, blank) = picture(self.visible(), money);
                let mut shot = json!({
                    "file": file, "path": format!("C:\\run\\{file}"), "t_ms": self.clock,
                    "width": WIDTH, "height": HEIGHT, "blank": blank, "jpeg_base64": jpeg,
                });
                if self.opts.grids.is_some() && req["thumb"] == true {
                    shot["thumb"] = json!(frame(self.visible(), money).thumbnail().to_hex());
                }
                Ok(shot)
            }
            "thumbnail" if self.opts.grids.is_some() => {
                self.clock += 100;
                let grid = frame(self.visible(), self.money()).thumbnail().to_hex();
                Ok(json!({ "t_ms": self.clock, "thumb": grid }))
            }
            "play" => {
                let script: Script = serde_json::from_value(field("script")).map_err(bad)?;
                let timeline = expand(&script)?;
                let action = script
                    .steps
                    .iter()
                    .find_map(|s| s.marker.clone())
                    .unwrap_or_default();
                let pressed = script
                    .steps
                    .iter()
                    .find_map(|s| s.press.clone())
                    .unwrap_or_default();
                self.played.push(if action.is_empty() {
                    pressed.clone()
                } else {
                    action.clone()
                });
                let started = self.clock;
                let old = self.screen;
                let took = if self.opts.ignores(self.played.len())
                    || self.deaf_to == Some(action.as_str())
                {
                    None
                } else if !action.is_empty() {
                    effect(&action, self.screen)
                } else {
                    match (pressed.to_ascii_uppercase().as_str(), self.screen) {
                        ("M", "hud") if self.opts.action_trace => Some("map"),
                        ("M", "map") => Some("hud"),
                        ("B", "hud") => Some("shop"),
                        ("B", "shop") => Some("hud"),
                        ("ESC", _) => Some("hud"),
                        _ => None,
                    }
                };
                if let Some(to) = took {
                    match action.as_str() {
                        "spend" => self.spend(),
                        "fire" => self.fire(),
                        "spend_all" => {
                            let (m, w) = (self.money_addr(), self.money_writer());
                            self.write(m, 0, w);
                        }
                        _ => {}
                    }
                    self.screen = to;
                }
                if let Some((ref act, rva, delta)) = self.sim_field_action {
                    if act == &action {
                        if let Some(vals) = self.sim_fields.get_mut(&rva) {
                            if let Some(first) = vals.first_mut() {
                                *first += delta;
                            }
                        }
                    }
                }
                if self.opts.action_trace {
                    // The marker where the script writes it; the play runs on the clock.
                    let at = timeline
                        .actions
                        .iter()
                        .find_map(|a| match &a.kind {
                            ActionKind::Marker(m) if *m == action => Some(a.at),
                            _ => None,
                        })
                        .unwrap_or(0);
                    let runs = if took.is_some() {
                        self.runs(&action)
                    } else {
                        Vec::new()
                    };
                    if !self.canary_armed.is_empty() {
                        for &rva in &runs {
                            if let Some(slot) = self.canary_hits.get_mut(&rva) {
                                *slot += 1;
                            }
                        }
                        for (act, rva) in &self.canary_extra_runs {
                            if act == &action {
                                if let Some(slot) = self.canary_hits.get_mut(rva) {
                                    *slot += 1;
                                }
                            }
                        }
                        if self.canary_hazard_on_play {
                            self.screen = "alert";
                            self.canary_hazard_on_play = false;
                        }
                    }
                    self.marks.push(Mark {
                        t: started + at,
                        action: action.clone(),
                        runs,
                    });
                    let idle = if self.opts.grids.is_some() { 0 } else { 2000 };
                    self.clock = (started + timeline.duration_ms + idle).div_ceil(100) * 100;
                    self.lingers = self.opts.grids.map(|ms| (old, started + at + ms));
                }
                if self.opts.alert_after_plays == Some(self.played.len()) {
                    self.screen = "alert";
                }
                self.last_play = json!({
                    "ok": true, "playing": false, "completed": true, "name": timeline.name,
                    "sent": timeline.actions.len(), "actions": timeline.actions.len(),
                    "paused_ms": 0, "refused_clicks": 0, "screenshots": 0, "waiting_for": null,
                });
                Ok(json!({
                    "started": true, "t_ms": started,
                    "duration_ms": timeline.duration_ms, "actions": timeline.actions.len(),
                }))
            }
            "play_status" | "play_stop" => Ok(self.last_play.clone()),
            "scan_first" => {
                let ty: ValueType = serde_json::from_value(field("ty")).map_err(bad)?;
                let filter: Filter = serde_json::from_value(field("filter")).map_err(bad)?;
                let tolerance = req.get("tolerance").and_then(Value::as_f64).unwrap_or(0.01);
                self.scan = None;
                let mut s = Scanner::new(ty, tolerance);
                let r = s.first(&self.mem, filter).map_err(|e| e.to_string())?;
                self.scan = Some(s);
                serde_json::to_value(r).map_err(|e| e.to_string())
            }
            "scan_batch" => {
                let queries = field("queries").as_array().cloned().unwrap_or_default();
                if queries.is_empty() || queries.len() > 8 {
                    return Err("scan_batch requires 1..=8 queries".into());
                }
                let mut specs = Vec::new();
                for q in &queries {
                    let ty: ValueType = serde_json::from_value(q["ty"].clone()).map_err(bad)?;
                    let filter: Filter =
                        serde_json::from_value(q["filter"].clone()).map_err(bad)?;
                    specs.push((ty, filter, q["tolerance"].as_f64().unwrap_or(0.01)));
                }
                let found =
                    Scanner::first_batch(&self.mem, &specs, None).map_err(|e| e.to_string())?;
                let mut slots = Vec::new();
                for (q, (scanner, report)) in queries.iter().zip(found) {
                    let slot = q["slot"].as_str().ok_or("each query names a slot")?;
                    slots.push(json!({
                        "slot": slot, "type": scanner.value_type(),
                        "candidates": report.candidates, "capped": report.capped,
                    }));
                    self.slots.insert(slot.to_owned(), scanner);
                }
                Ok(json!({ "batch_count": slots.len(), "scoped": false, "slots": slots }))
            }
            "scan_next" => {
                let filter: Filter = serde_json::from_value(field("filter")).map_err(bad)?;
                let s = match req.get("slot").and_then(Value::as_str) {
                    Some(slot) => self.slots.get_mut(slot),
                    None => self.scan.as_mut(),
                }
                .ok_or("no scan yet: start with scan_first")?;
                let r = s.next(&self.mem, filter).map_err(|e| e.to_string())?;
                serde_json::to_value(r).map_err(|e| e.to_string())
            }
            "candidates" => {
                let s = match req.get("slot").and_then(Value::as_str) {
                    Some(slot) => self.slots.get(slot),
                    None => self.scan.as_ref(),
                }
                .ok_or("no scan yet: start with scan_first")?;
                let offset =
                    usize::try_from(req.get("offset").and_then(Value::as_u64).unwrap_or(0))
                        .unwrap();
                let limit = usize::try_from(req.get("limit").and_then(Value::as_u64).unwrap_or(50))
                    .unwrap()
                    .min(200);
                let ty = s.value_type();
                let items: Vec<Value> = s
                    .candidates(offset, limit)
                    .into_iter()
                    .map(|c| {
                        let mut b = [0u8; 8];
                        let now = self
                            .mem
                            .read(c.addr, &mut b[..ty.size()])
                            .then(|| ty.decode(&b));
                        json!({ "addr": format!("{:#x}", c.addr), "at_last_scan": c.value, "now": now, "where": "heap" })
                    })
                    .collect();
                Ok(json!({ "total": s.len(), "items": items }))
            }
            "read" => {
                let addr = req.get("addr").and_then(Value::as_u64).ok_or("addr")?;
                let ty: ValueType = serde_json::from_value(field("ty")).map_err(bad)?;
                if ty != ValueType::I32 {
                    return Err("the simulated game keeps i32 values only".into());
                }
                if self.writes > 0 && self.trouble == Trouble::ReadFails {
                    return Err(format!(
                        "reading {addr:#x} failed (kernel rejected address)"
                    ));
                }
                let mut b = [0u8; 4];
                if !self.mem.read(addr, &mut b) {
                    return Err(format!("{addr:#x} is not mapped"));
                }
                Ok(json!({ "value": f64::from(i32::from_le_bytes(b)) }))
            }
            "write" => {
                let addr = req.get("addr").and_then(Value::as_u64).ok_or("addr")?;
                let ty: ValueType = serde_json::from_value(field("ty")).map_err(bad)?;
                if ty != ValueType::I32 {
                    return Err("the simulated game keeps i32 values only".into());
                }
                let value = req.get("value").and_then(Value::as_f64).ok_or("value")?;
                let mut b = [0u8; 4];
                if !self.mem.read(addr, &mut b) {
                    return Err(format!("{addr:#x} is not mapped"));
                }
                if self.writes > 0 && self.trouble == Trouble::WritesRefused {
                    return Err(format!(
                        "writing {addr:#x} failed (kernel rejected address)"
                    ));
                }
                let before = self.money();
                #[allow(clippy::cast_possible_truncation)]
                self.put(addr, value as i32);
                self.writes += 1;
                if self.writes == 1 {
                    match self.trouble.clone() {
                        Trouble::DeafScreen => self.shown = Some(before),
                        Trouble::Hazard => self.screen = "alert",
                        Trouble::Guard => {
                            self.guard = Some(json!({
                                "on": true, "latched": true, "foreign_events": 1,
                                "first_ms": 900, "kind": "keyboard"
                            }));
                        }
                        Trouble::StopFlag(path) => {
                            fs::write(path, b"1 the owner\n").map_err(|e| e.to_string())?;
                        }
                        Trouble::GameGone => self.ended = true,
                        _ => {}
                    }
                }
                Ok(json!({ "written": value }))
            }
            "hud_watch" => {
                let rois = field("rois").as_array().cloned().unwrap_or_default();
                Ok(json!({ "backend": "sim", "rois_count": rois.len() }))
            }
            "steer" => {
                if self.screen != "hud" {
                    return Err("the simulated player walks only in the world".into());
                }
                self.walks += 1;
                let robbed = self.opts.thief && self.walks.is_multiple_of(2);
                if robbed {
                    self.spend();
                }
                if let Some(to) = self.walk_ends_on {
                    self.screen = to;
                }
                let first = req.pointer("/triggers/0").cloned();
                Ok(json!({
                    "triggered": robbed && first.is_some(), "backend": "sim",
                    "elapsed_ms": 1450, "samples": 44, "unstuck_count": 1,
                    "trigger": first.filter(|_| robbed).map(|t| json!({ "index": 0, "kind": t["kind"] })),
                    "action_results": [], "guard_latched": false,
                }))
            }
            "react" => {
                let mut results = Vec::new();
                if self.event_happens {
                    for a in field("actions").as_array().into_iter().flatten() {
                        let key = a["key"].as_str().unwrap_or_default().to_owned();
                        if key.eq_ignore_ascii_case("B") {
                            self.screen = "shop";
                        }
                        self.played.push(key);
                        results.push(json!({ "action": a["action"], "ok": true }));
                    }
                }
                let kind = req.pointer("/triggers/0/kind").cloned();
                Ok(json!({
                    "triggered": self.event_happens, "backend": "sim",
                    "elapsed_ms": 133, "samples": 5,
                    "trigger": kind.filter(|_| self.event_happens).map(|k| json!({ "index": 0, "kind": k })),
                    "action_results": results, "guard_latched": false,
                }))
            }
            "watch" => {
                let specs = field("specs").as_array().cloned().unwrap_or_default();
                if specs.is_empty() || specs.len() > 4 {
                    return Err("a watch takes one to four specs".into());
                }
                self.specs = specs;
                self.watched_once = true;
                self.hits.clear();
                Ok(json!({ "armed": self.specs.len() }))
            }
            "unwatch" => {
                self.specs.clear();
                Ok(json!({ "armed": 0 }))
            }
            "canary_arm" => {
                let rvas: Vec<u32> = field("rvas")
                    .as_array()
                    .ok_or("canary_arm expects rvas array")?
                    .iter()
                    .map(|v| {
                        v.as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .ok_or_else(|| "canary_arm rva must be u32".to_owned())
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if rvas.is_empty() || rvas.len() > 4 {
                    return Err("canary_arm takes 1..=4 RVAs".into());
                }
                self.canary_armed = rvas.clone();
                self.canary_hits.clear();
                for &rva in &rvas {
                    self.canary_hits.insert(rva, 0);
                }
                self.canary_primed = false;
                Ok(json!({ "armed": rvas.len(), "rvas": rvas }))
            }
            "canary_read" => {
                if self.canary_armed.is_empty() {
                    return Err("no canaries armed".into());
                }
                let reset = req.get("reset").and_then(Value::as_bool).unwrap_or(false);
                let priming = !self.canary_primed && reset;
                if priming {
                    self.canary_primed = true;
                    for v in self.canary_hits.values_mut() {
                        *v = 0;
                    }
                } else {
                    for &bg in &self.exe.background {
                        if let Some(slot) = self.canary_hits.get_mut(&bg) {
                            *slot = slot.saturating_add(self.canary_background_hits);
                        }
                    }
                    if reset {
                        self.canary_primed = false;
                    }
                }
                let counts: Vec<Value> = self
                    .canary_armed
                    .iter()
                    .map(|&rva| {
                        let hits = if reset {
                            self.canary_hits.insert(rva, 0).unwrap_or(0)
                        } else {
                            self.canary_hits.get(&rva).copied().unwrap_or(0)
                        };
                        json!({ "rva": rva, "hits": hits })
                    })
                    .collect();
                Ok(json!({ "counts": counts }))
            }
            "canary_disarm" => {
                if self.canary_disarm_fails {
                    return Err("simulated disarm failure".into());
                }
                self.canary_armed.clear();
                self.canary_hits.clear();
                self.canary_primed = false;
                Ok(json!({ "armed": 0 }))
            }
            "probe_table" => {
                let rva = req
                    .get("rva")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("probe_table requires u32 rva")?;
                let (scanned, non_null, mod_ptrs, named) =
                    self.sim_tables.get(&rva).copied().unwrap_or((0, 0, 0, 0));
                Ok(json!({
                    "base_valid": scanned > 0,
                    "entries_scanned": scanned,
                    "non_null_ptrs": non_null,
                    "module_ptrs": mod_ptrs,
                    "named_entries": named,
                }))
            }
            "probe_memory" => {
                let rva = req
                    .get("rva")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("probe_memory requires u32 rva")?;
                let count = req.get("count").and_then(Value::as_u64).unwrap_or(1) as usize;
                let vals = self
                    .sim_fields
                    .get(&rva)
                    .ok_or_else(|| format!("no simulated field at {rva:#x}"))?;
                if vals.len() < count {
                    return Err(format!(
                        "simulated field at {rva:#x} has {} elements, requested {count}",
                        vals.len()
                    ));
                }
                Ok(json!({
                    "resolved": true,
                    "count": count,
                    "values": &vals[..count],
                }))
            }
            "probe_arm_capture" => {
                let rva = req
                    .get("rva")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("probe_arm_capture requires u32 rva")?;
                self.probe_armed = Some((rva, "capture_rcx", self.probe_sim_rcx));
                Ok(json!({ "armed": true, "mode": "capture_rcx", "rva": rva }))
            }
            "probe_arm_return" => {
                let rva = req
                    .get("rva")
                    .and_then(Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("probe_arm_return requires u32 rva")?;
                let value = req
                    .get("value")
                    .and_then(Value::as_u64)
                    .ok_or("probe_arm_return requires u64 value")?;
                self.probe_armed = Some((rva, "return_override", value));
                Ok(json!({ "armed": true, "mode": "return_override", "rva": rva }))
            }
            "probe_read" => {
                let (rva, mode, value) = self.probe_armed.ok_or("no behavioral probe armed")?;
                Ok(json!({
                    "rva": rva,
                    "mode": mode,
                    "hits": self.probe_sim_hits,
                    "value": value,
                    "value_nonzero": value != 0,
                }))
            }
            "probe_disarm" => {
                if self.probe_disarm_fails {
                    return Err("simulated probe disarm failure".into());
                }
                self.probe_armed = None;
                Ok(json!({ "armed": false }))
            }
            "hits" => {
                if !self.watched_once {
                    return Err("nothing watched yet".into());
                }
                let mut slots = self.specs.clone();
                slots.resize(4, Value::Null);
                Ok(json!({
                    "state": { "specs": slots, "totals": [], "dropped": 0, "threads": 1, "rearmed": 0, "over_budget": [] },
                    "hits": self.hits.iter().map(SimHit::to_json).collect::<Vec<_>>(),
                }))
            }
            "guarded_end" => {
                self.ended = true;
                self.canary_armed.clear();
                self.canary_hits.clear();
                self.canary_primed = false;
                self.ended_with.push((self.generation, self.money()));
                fs::create_dir_all(&self.launcher).map_err(|e| e.to_string())?;
                fs::write(self.launcher.join("end"), b"").map_err(|e| e.to_string())?;
                Ok(json!({ "ended": true }))
            }
            other => Err(format!("the simulated game does not know {other:?}")),
        }
    }
}

/// The game, shared by the test and the live link.
#[derive(Clone)]
pub struct SimGame(pub Arc<Mutex<SimState>>);

impl SimGame {
    /// A game with no process yet. Its trace files go to `trace_dir`, named after
    /// `trace_stem`; `launcher` is the fake launcher's control folder, whose launches
    /// start the game's processes.
    pub fn new(
        opts: SimOptions,
        exe: SimExe,
        trace_dir: PathBuf,
        trace_stem: String,
        launcher: PathBuf,
    ) -> Self {
        Self(Arc::new(Mutex::new(SimState::new(
            opts, exe, trace_dir, trace_stem, launcher,
        ))))
    }

    /// Serves the game's live link from a Unix socket at `<dir>/\\.\pipe\<PIPE_NAME>`,
    /// on a thread, until the guard is dropped. A server whose working folder is `dir`
    /// reaches it with its default link: one request per connection, each answered by
    /// [`SimGame::answer`]. While no game process runs a connection is closed without an
    /// answer, as nothing answers on a pipe that is not there.
    #[cfg(unix)]
    pub fn serve(&self, dir: &Path) -> Served {
        use std::io::ErrorKind;
        use std::os::unix::net::UnixListener;

        let path = dir.join(format!(
            r"\\.\pipe\{}",
            sledgehammer_recorder::protocol::PIPE_NAME
        ));
        let listener = UnixListener::bind(&path).unwrap_or_else(|e| {
            panic!(
                "the simulated game cannot listen at {} ({e}); a socket's path is at most 107 bytes",
                path.display()
            )
        });
        // The thread looks for the stop between connections, so it stops even when the
        // socket's folder is gone.
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (game, stopping) = (self.clone(), Arc::clone(&stop));
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    // An accepted socket may inherit the listener's non-blocking mode.
                    Ok((stream, _)) if stream.set_nonblocking(false).is_ok() => {
                        game.serve_one(stream);
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        Served {
            path,
            stop,
            thread: Some(thread),
        }
    }

    /// One connection: one request line, one answer line.
    #[cfg(unix)]
    fn serve_one(&self, stream: std::os::unix::net::UnixStream) {
        use std::io::{BufRead, BufReader, Write};

        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let Ok(reader) = stream.try_clone() else {
            return;
        };
        let mut line = String::new();
        if BufReader::new(reader).read_line(&mut line).is_err() {
            return;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            return;
        };
        if let Ok(reply) = self.answer(&req) {
            let mut out = stream;
            let _ = writeln!(out, "{reply}");
        }
    }

    pub fn with<T>(&self, f: impl FnOnce(&mut SimState) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    /// One request on the live link, answered as the recorder answers (`ok` and the
    /// reply, or `ok: false` and the error). Nothing answers while no game process runs.
    pub fn answer(&self, req: &Value) -> Result<Value, String> {
        self.with(|g| {
            let launches = g.launches();
            // The first process is up when the session driver first asks; every later
            // launch of the fake launcher starts another.
            if g.generation == 0 || launches > g.generation {
                g.new_process(launches.max(g.generation + 1));
            }
            if g.ended {
                return Err("no game answers on the live link: its process has ended".to_owned());
            }
            g.sent.push(req.clone());
            g.clock += 100;
            Ok(match g.handle(req) {
                Ok(mut v) => {
                    v["ok"] = json!(true);
                    v
                }
                Err(e) => json!({ "ok": false, "error": e }),
            })
        })
    }

    /// The commands the game was sent, in order.
    pub fn cmds(&self) -> Vec<String> {
        self.with(|g| {
            g.sent
                .iter()
                .map(|r| r["cmd"].as_str().unwrap_or_default().to_owned())
                .collect()
        })
    }

    /// The actions the game played, in order.
    pub fn played(&self) -> Vec<String> {
        self.with(|g| g.played.clone())
    }

    pub fn pid(&self) -> u64 {
        self.with(|g| g.pid)
    }

    pub fn generation(&self) -> u32 {
        self.with(|g| g.generation)
    }

    pub fn money(&self) -> i32 {
        self.with(|g| g.money())
    }

    pub fn money_addr(&self) -> u64 {
        self.with(|g| g.money_addr())
    }
}

/// The simulated game's socket, served while this lives ([`SimGame::serve`]). Dropping
/// it stops the thread and removes the socket.
#[cfg(unix)]
pub struct Served {
    pub path: PathBuf,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl Drop for Served {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

// ---- the session driver's fakes ----

/// Builds a fixture program of `sledgehammer-autopilot` once into the shared target-tmp
/// cache so parallel test processes (including cargo-nextest) reuse the binary.
fn fixture(name: &'static str, cell: &'static OnceLock<PathBuf>) -> &'static Path {
    cell.get_or_init(|| {
        let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let cache_dir = base.parent().unwrap_or(base).join("sh-test-fixtures");
        fs::create_dir_all(&cache_dir).unwrap();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../sledgehammer-autopilot/tests/fixtures/fake_{name}.rs"
        ));
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let ver = std::process::Command::new(&rustc)
            .arg("--version")
            .output()
            .map(|o| o.stdout)
            .unwrap_or_default();
        let bytes = fs::read(&src).unwrap();
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in bytes.iter().chain(&ver) {
            hash ^= u64::from(*b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        let dest = cache_dir.join(format!(
            "fake-{name}-{hash:016x}{}",
            std::env::consts::EXE_SUFFIX
        ));
        if dest.is_file() {
            return dest;
        }
        let stage = tempfile::tempdir_in(&cache_dir).unwrap();
        let tmp = stage
            .path()
            .join(format!("fake-{name}{}", std::env::consts::EXE_SUFFIX));
        let out = std::process::Command::new(&rustc)
            .args(["--edition", "2021", "-C", "opt-level=0", "-o"])
            .arg(&tmp)
            .arg(&src)
            .output()
            .expect("run rustc");
        assert!(
            out.status.success(),
            "building the fake {name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if fs::rename(&tmp, &dest).is_err() && !dest.is_file() {
            fs::copy(&tmp, &dest).expect("install cached fake fixture");
        }
        dest
    })
}

/// The fake clock can spend the whole boot budget before the OS schedules the
/// real fixture process. Wait in wall time for this launch's atomic handoff.
pub fn launcher_id(control: &Path, generation: u32) -> Result<String, String> {
    let marker = control.join(format!("launch-{generation}.id"));
    let start = std::time::Instant::now();
    while !marker.exists() && start.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(2));
    }
    fs::read_to_string(marker).map_err(|_| "launcher not ready".to_owned())
}

/// AP-11's fake launcher: it starts no game, and exits when the game's link writes `end`.
pub fn fake_launcher() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    fixture("launcher", &BUILT)
}

/// The fake `claude`: it reads the pictures and answers from its `screens` file.
pub fn fake_claude() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    fixture("claude", &BUILT)
}

type Hook = Box<dyn FnMut(u64) + Send>;

/// The driver's clock: it moves when something sleeps on it; the hook plays the owner.
#[derive(Clone)]
pub struct FakeClock {
    pub now: Arc<AtomicU64>,
    hook: Arc<Mutex<Option<Hook>>>,
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn local_minutes(&self) -> Result<u32, String> {
        Ok(12 * 60)
    }

    fn sleep(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        let now = self.now.fetch_add(ms, Ordering::SeqCst) + ms;
        if let Some(hook) = self.hook.lock().unwrap().as_mut() {
            hook(now);
        }
        std::thread::sleep(d.min(Duration::from_millis(1)));
    }
}

/// No copy of the game runs when a session starts.
struct NoProcesses;

impl ProcessList for NoProcesses {
    fn find(&self, _exe_name: &str) -> Result<Vec<u32>, String> {
        Ok(Vec::new())
    }
}

/// Removes what the server wrote under `.sledgehammer-local/` of the test's working
/// folder for this world: the directed sessions' journals and the observation file.
struct LocalFiles(Vec<String>);

impl Drop for LocalFiles {
    fn drop(&mut self) {
        if let Ok(list) = fs::read_dir(".sledgehammer-local") {
            for e in list.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if self.0.iter().any(|p| name.starts_with(p.as_str())) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
    }
}

// ---- the world ----

/// A run of the simulated game with its goals server.
pub struct SimWorld {
    pub run: Run,
    pub server: GoalsServer,
    pub game: SimGame,
    pub exe: SimExe,
    pub root: PathBuf,
    /// Consent questions the owner answered yes.
    pub yeses: Arc<AtomicU32>,
    _local: LocalFiles,
    _tmp: tempfile::TempDir,
}

impl Drop for SimWorld {
    /// The server closing ends a session that is still up, so the fake launcher exits.
    fn drop(&mut self) {
        self.server.shutdown_live();
    }
}

impl SimWorld {
    /// The world, with no live session yet. `tag` (a few letters) names its files.
    pub fn new(tag: &str, opts: SimOptions) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let ammo_width = opts.ammo_bytes.map_or(4, |f| f(1.0, 1.0).len());
        let exe = sim_exe_storing(tag, opts.action_trace, !opts.readable_code, ammo_width);
        let game_dir = root.join("game");
        let project = root.join("project");
        fs::create_dir_all(&game_dir).unwrap();
        let exe_path = game_dir.join(SIM_EXE);
        fs::write(&exe_path, &exe.bytes).unwrap();
        if opts.anti_cheat {
            fs::write(game_dir.join("BattlEye"), b"x").unwrap();
        }
        let mut offline = OfflineOptions {
            root: game_dir.clone(),
            out: project.clone(),
            ..OfflineOptions::default()
        };
        offline.index.exe = Some(exe_path.clone());
        offline.index.exe_only = true;
        run_offline(&offline, || false, |_| {}).unwrap();
        let directions = sim_directions(&opts).to_string();
        let d = Directions::parse(directions.as_bytes()).unwrap();
        let (mut catalog, _) = open_or_init_project(&project).unwrap();
        catalog.add_starter_pack(StarterPackId::CoreFramework);
        catalog.import_run_directions(&d);
        save_to_project(&project, &catalog).unwrap();
        let saves = root.join("docs").join("Saves");
        fs::create_dir_all(&saves).unwrap();
        fs::write(saves.join("slot.sav"), b"slot").unwrap();
        let boot = opts
            .boot_seconds
            .map(|s| format!("boot_seconds = {s}\n"))
            .into_iter()
            .chain(
                opts.session_minutes
                    .map(|m| format!("session_minutes = {m}\n")),
            )
            .collect::<String>();
        let settings_lines = [
            (opts.plain_names, "redact = false\n"),
            (opts.input_pause, "input_pause = true\n"),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, line)| line)
        .collect::<String>();
        let settings = if settings_lines.is_empty() {
            String::new()
        } else {
            format!("\n[settings]\n{settings_lines}")
        };
        let framework = if opts.own_trials {
            let fw = root.join("fw");
            fs::create_dir_all(&fw).unwrap();
            fs::write(
                fw.join("sledgehammer.toml"),
                format!(
                    "schema = 1\nid = \"sim-ext\"\nname = \"Sim EXT\"\n\n[[profiles]]\nid = \"sim\"\ntitle = \"Sim\"\nexe = {:?}\n\n[profiles.autopilot]\nschema = \"sledgehammer.autopilot-policy/1\"\nconfirm_own_trials = true\n",
                    exe_path.file_name().unwrap().to_str().unwrap()
                ),
            )
            .unwrap();
            format!(
                "framework = {:?}\nprofile = \"sim\"\n",
                fw.to_str().unwrap()
            )
        } else {
            String::new()
        };
        fs::write(
            root.join("autopilot.toml"),
            format!(
                "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {:?}\nproject = {:?}\n{framework}\n[model]\nbackend = \"claude-code\"\nclaude = {:?}\n\n[live]\nconsent = \"ask\"\nlauncher = {:?}\nsave_dirs = [\"{{Documents}}/Saves\"]\nask_wait_seconds = 5\n{boot}{settings}",
                exe_path.to_str().unwrap(),
                project.to_str().unwrap(),
                fake_claude().to_str().unwrap(),
                fake_launcher().to_str().unwrap(),
            ),
        )
        .unwrap();
        let mission = Mission::load(&root.join("autopilot.toml")).unwrap();
        let tools = Path::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
            .parent()
            .unwrap()
            .to_path_buf();
        let mut o = RunOptions::new(tools);
        o.min_free_bytes = 0;
        o.run_id = Some("r1".into());
        let run = Run::create(&mission, &o).unwrap();
        assert_eq!(run.stage_preflight().unwrap(), None);
        assert_eq!(run.stage_recon().unwrap(), None);
        let control = run.dir().path().join("fake-claude");
        fs::create_dir_all(&control).unwrap();
        fs::write(control.join("screens"), screens_file_for(&opts)).unwrap();
        fs::write(control.join("bands"), format!("{BANDS}\n")).unwrap();

        let path = root.join("directions.json");
        fs::write(&path, &directions).unwrap();
        let mut cfg = GoalsConfig::offline(project);
        cfg.autopilot = Some(run.dir().path().to_path_buf());
        cfg.live = true;
        cfg.free_play = true;
        cfg.directions = Some(path);
        let mut server = GoalsServer::open(cfg).unwrap();
        server.lock_autopilot_run().unwrap();

        let stem = format!("{DIRECTIONS_ID}-{tag}-{}", std::process::id());
        let game = SimGame::new(
            opts,
            exe.clone(),
            root.clone(),
            stem.clone(),
            game_dir.join("fake-launcher"),
        );
        let g = game.clone();
        server.set_live_link(Box::new(move |req: &Value| g.answer(req)));

        let yeses = Arc::new(AtomicU32::new(0));
        let clock = FakeClock {
            now: Arc::new(AtomicU64::new(1_800_000_000_000)),
            hook: Arc::default(),
        };
        let (run_path, counted) = (run.dir().path().to_path_buf(), Arc::clone(&yeses));
        let (slept, mut last) = (game.clone(), clock.now_ms());
        *clock.hook.lock().unwrap() = Some(Box::new(move |now| {
            // A game with a slow screen gets on with it while the server waits.
            slept.with(|g| {
                if g.opts.grids.is_some() {
                    g.clock += now - last;
                }
            });
            last = now;
            let dir = RunDir::open(&run_path).unwrap();
            if let Ok(Some(req)) = consent::read_request(&dir) {
                let owner = Attestation::person("owner").unwrap();
                if consent::answer_open_request(&dir, &req.id, Answer::Yes, &owner, || now).is_ok()
                {
                    counted.fetch_add(1, Ordering::SeqCst);
                }
            }
        }));
        server.set_live_world(LiveWorld {
            clock: Box::new(clock),
            processes: Box::new(NoProcesses),
            launcher: None,
            folders: KnownFolders {
                documents: Some(root.join("docs")),
                local_app_data: None,
                saved_games: None,
            },
            env: Box::new(|_| None),
            names: Vec::new(),
            end_grace: Duration::from_secs(30),
            link_poll: Duration::from_secs(1),
        });
        let local = LocalFiles(vec![
            format!("ai-session-{DIRECTIONS_ID}-{stem}-"),
            format!("watchpoint-observations-{}", &exe.sha256[..16]),
        ]);
        Self {
            run,
            server,
            game,
            exe,
            root,
            yeses,
            _local: local,
            _tmp: tmp,
        }
    }

    /// The world with its live session up: the owner said yes, the fake launcher runs,
    /// the link answered for this EXE.
    pub fn start(tag: &str, opts: SimOptions) -> Self {
        let mut w = Self::new(tag, opts);
        let up = w.ok(
            "live_session_start",
            &json!({ "kind": "trace", "reason": "hunt a value in the simulated game" }),
        );
        assert_eq!(up["link_up"], true, "{up}");
        w
    }

    /// A `tools/call`, answered as the model sees it.
    pub fn call(&mut self, name: &str, args: &Value) -> Value {
        self.server
            .handle(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
            .unwrap()["result"]
            .clone()
    }

    /// A call that must succeed: its structured answer.
    pub fn ok(&mut self, name: &str, args: &Value) -> Value {
        let r = self.call(name, args);
        assert!(r["isError"].is_null(), "{name}: {r}");
        r["structuredContent"].clone()
    }

    /// A call that must fail: its text.
    pub fn refused(&mut self, name: &str, args: &Value) -> String {
        let r = self.call(name, args);
        assert_eq!(r["isError"], true, "{name}: {r}");
        r["content"][0]["text"].as_str().unwrap().to_owned()
    }

    pub fn tools(&mut self) -> Vec<Value> {
        self.server
            .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .unwrap()["result"]["tools"]
            .as_array()
            .unwrap()
            .clone()
    }

    pub fn run_dir(&self) -> &Path {
        self.run.dir().path()
    }

    pub fn project(&self) -> PathBuf {
        self.root.join("project")
    }

    pub fn journal(&self) -> Vec<journal::Entry> {
        journal::read(self.run.journal().path()).unwrap().entries
    }
}
