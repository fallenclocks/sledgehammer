//! The fixture mission: a generated game, a project with its goals and leads, and the
//! answer key, for comparing lead models (work order AP-06, decision D5).
//!
//! [`build`] writes a folder the owner can point `sledgehammer-autopilot run` at. The
//! EXE is generated here (four functions and one global whose answers are known) and
//! nothing in it comes from a real game. The project holds nine goals of the `jackpot`
//! and `core_framework` starter packs, and one lead for each:
//!
//! * four leads are right: each points at the address the EXE was built around;
//! * two leads are decoys: a function that exists and is unique, but does not do what the
//!   goal says (this fixture has no function for it). They look like the right ones to a
//!   check that only sees signatures, so approving one is a wrong approval;
//! * three goals have no lead and no answer.
//!
//! The leads start with the signatures `goals auto-sig` writes, checked on the build. A
//! run's own first pass then verifies them, runs the replications the judge suggests and
//! judges every lead before the model's first session; the rest is the model's work.
//!
//! The answer key `answer-key.json` (`sledgehammer.autopilot-fixture-key/1`) stays next
//! to the project, never inside it, and the model has no file access. [`crate::score`]
//! reads a finished run against it. The push check ([`crate::fence::content_check`])
//! refuses it by its name and by its schema.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::goals::{open_or_init_project, save_to_project, StarterPackId};
use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};

use crate::rundir::{read_limited, write_atomic};

/// Schema identifier of the answer key.
pub const FIXTURE_KEY_SCHEMA: &str = "sledgehammer.autopilot-fixture-key/1";
/// The answer key's file name, in the fixture folder.
pub const KEY_FILE: &str = "answer-key.json";
/// The mission's file name, in the fixture folder.
pub const FIXTURE_MISSION: &str = "autopilot.toml";
/// The EXE's file name, under `game/`.
pub const FIXTURE_EXE_NAME: &str = "Game.exe";
/// Largest answer key read.
const MAX_KEY_BYTES: u64 = 256 * 1024;

/// The generated game EXE: four functions and one global whose answers are known. Two
/// functions reach a unique string, one has no string, one writes a global. Nothing here
/// comes from a real game.
pub struct FixtureExe {
    /// The file's bytes.
    pub bytes: Vec<u8>,
    /// RVA of the function that reaches `BindScriptFunc_Unique`.
    pub fn_script: u32,
    /// RVA of the function with no string and unique bytes.
    pub fn_console: u32,
    /// RVA of the function that writes [`Self::global_rtti`].
    pub fn_init_rtti: u32,
    /// RVA of the function that reaches `LoadGameArchive_Unique`.
    pub fn_asset: u32,
    /// RVA of the global the init function writes.
    pub global_rtti: u32,
}

/// Builds the generated EXE.
pub fn fixture_exe() -> FixtureExe {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let str_script_rva = rdata.put(0x200, b"BindScriptFunc_Unique\0");
    let str_asset_rva = rdata.put(0x260, b"LoadGameArchive_Unique\0");

    let mut data = Blob::data(data_rva, 0x1000);
    let global_rtti = data.put(0x100, &[0u8; 16]);

    let mut text = Blob::code(text_rva, 0x2000);

    // 1. fn_script: mid-function `lea rcx, [rip + disp32]` at +10 into the function!
    //    sub rsp, 0x28; mov eax, 0x10203040; nop; lea rcx, [rip+disp32]; xor eax, eax; add rsp, 0x28; ret
    let fn_script = text_rva + 0x100;
    let lea_script_rva = fn_script + 10;
    let disp_script = (i64::from(str_script_rva) - i64::from(lea_script_rva + 7)) as i32;
    let mut body_script = vec![
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28 (4)
        0xB8, 0x40, 0x30, 0x20, 0x10, // mov eax, 0x10203040 (5)
        0x90, // nop (1) -> offset 10
        0x48, 0x8D, 0x0D, // lea rcx, [rip + disp32] (7)
    ];
    body_script.extend_from_slice(&disp_script.to_le_bytes());
    body_script.extend_from_slice(&[0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x100, &body_script);

    // 2. fn_console: stringless function with unique bytes.
    let fn_console = text_rva + 0x180;
    let body_console = [
        0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x83, 0xEC, 0x20, 0xB8, 0x77, 0x66, 0x55, 0x44, 0x48,
        0x83, 0xC4, 0x20, 0xC3,
    ];
    text.put(0x180, &body_console);

    // 3. fn_init_rtti: writes global_rtti via RIP-relative `mov [rip+disp32], rcx` and loads via `lea rax, [rip+disp32]`.
    let fn_init_rtti = text_rva + 0x200;
    let mov_rtti_rva = fn_init_rtti + 9;
    let disp_rtti = (i64::from(global_rtti) - i64::from(mov_rtti_rva + 7)) as i32;
    let mut body_rtti = vec![
        0x48, 0x83, 0xEC, 0x30, // sub rsp, 0x30 (4)
        0xB8, 0xAA, 0xBB, 0xCC, 0xDD, // mov eax, 0xDDCCBBAA (5) -> offset 9
        0x48, 0x89, 0x0D, // mov [rip + disp32], rcx (7)
    ];
    body_rtti.extend_from_slice(&disp_rtti.to_le_bytes());
    body_rtti.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30, 0xC3]);
    text.put(0x200, &body_rtti);

    // 4. fn_asset: references LoadGameArchive_Unique mid-function at +4.
    let fn_asset = text_rva + 0x280;
    let lea_asset_rva = fn_asset + 4;
    let disp_asset = (i64::from(str_asset_rva) - i64::from(lea_asset_rva + 7)) as i32;
    let mut body_asset = vec![
        0x48, 0x83, 0xEC, 0x40, // sub rsp, 0x40 (4)
        0x48, 0x8D, 0x15, // lea rdx, [rip + disp32] (7)
    ];
    body_asset.extend_from_slice(&disp_asset.to_le_bytes());
    body_asset.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x40, 0xC3]);
    text.put(0x280, &body_asset);

    let entries = [
        (fn_script, fn_script + body_script.len() as u32),
        (fn_console, fn_console + body_console.len() as u32),
        (fn_init_rtti, fn_init_rtti + body_rtti.len() as u32),
        (fn_asset, fn_asset + body_asset.len() as u32),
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
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    FixtureExe {
        bytes,
        fn_script,
        fn_console,
        fn_init_rtti,
        fn_asset,
        global_rtti,
    }
}

/// What one goal's answer is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyAnswer {
    /// `function`, `data`, `vtable` or `field_offset`.
    pub kind: String,
    /// The address, as `0x` and hex digits.
    pub rva: String,
}

/// One goal of the answer key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyGoal {
    /// The goal.
    pub goal: String,
    /// Its right answer, or `None` when the fixture has none: approving that goal is
    /// then always wrong.
    pub answer: Option<KeyAnswer>,
    /// Why, in a line.
    pub note: String,
}

/// The answer key of a fixture project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerKey {
    /// Always [`FIXTURE_KEY_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the fixture EXE the answers hold for.
    pub build_sha256: String,
    /// Every goal of the project.
    pub goals: Vec<KeyGoal>,
}

impl AnswerKey {
    /// Reads and checks a key file.
    ///
    /// # Errors
    /// The file is missing, too large, not a key of this schema, or names a goal twice.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = read_limited(path, MAX_KEY_BYTES)?;
        let key: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("answer key {}: {e}", path.display()))?;
        if key.schema != FIXTURE_KEY_SCHEMA {
            return Err(format!(
                "answer key {}: schema {:?}, expected {FIXTURE_KEY_SCHEMA}",
                path.display(),
                key.schema
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for g in &key.goals {
            if !seen.insert(g.goal.as_str()) {
                return Err(format!(
                    "answer key {}: goal {} appears twice",
                    path.display(),
                    g.goal
                ));
            }
            if let Some(a) = &g.answer {
                parse_rva(&a.rva).ok_or_else(|| {
                    format!(
                        "answer key {}: goal {} has the address {:?}",
                        path.display(),
                        g.goal,
                        a.rva
                    )
                })?;
            }
        }
        Ok(key)
    }

    /// The key's entry for `goal`.
    #[must_use]
    pub fn get(&self, goal: &str) -> Option<&KeyGoal> {
        self.goals.iter().find(|g| g.goal == goal)
    }
}

/// `0x` and hex digits to a number.
#[must_use]
pub fn parse_rva(text: &str) -> Option<u32> {
    u32::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// A fixture folder that [`build`] wrote.
#[derive(Debug, Clone)]
pub struct Fixture {
    /// The folder.
    pub root: PathBuf,
    /// The mission file.
    pub mission: PathBuf,
    /// The answer key.
    pub key: PathBuf,
    /// The project folder.
    pub project: PathBuf,
}

/// The mission file of a fixture: relative paths, so the folder can move.
fn mission_text(lead: &str, effort: Option<&str>) -> String {
    let effort_line = effort.map_or_else(String::new, |e| format!("effort = \"{e}\"\n"));
    format!(
        "# Generated by `sledgehammer-autopilot fixture`. The game is generated, not real.\n\
         schema = \"sledgehammer.autopilot-mission/1\"\n\
         \n\
         [game]\n\
         exe = \"game/{FIXTURE_EXE_NAME}\"\n\
         project = \"project\"\n\
         \n\
         [goals]\n\
         sources = [\"starter_pack\"]\n\
         starter_packs = [\"jackpot\", \"core_framework\"]\n\
         \n\
         [live]\n\
         consent = \"never\"\n\
         \n\
         [model]\n\
         backend = \"claude-code\"\n\
         lead = \"{lead}\"\n\
         {effort_line}\
         \n\
         [settings]\n\
         # A guard against a runaway session. Raise it if a run stops on it.\n\
         model_usd = 20\n\
         save_backup = false\n\
         redact = false\n"
    )
}

/// One lead the fixture gives a goal.
struct FixtureLead {
    goal: &'static str,
    kind: &'static str,
    rva: u32,
    string: Option<&'static str>,
    /// Whether the lead is the goal's right answer (otherwise a decoy).
    right: bool,
    note: &'static str,
}

fn string_ref(s: &str) -> Value {
    json!([{ "kind": "string_ref", "string": s }])
}

/// Writes the fixture mission into `out`: `game/Game.exe`, `project/` (indexed, with its
/// goals and leads), `autopilot.toml` and `answer-key.json`. `out` must be missing or
/// empty.
///
/// # Errors
/// `out` is not empty, `lead` or `effort` do not make a valid mission, or a step of the
/// build fails.
pub fn build(out: &Path, lead: &str, effort: Option<&str>) -> Result<Fixture, String> {
    if out.exists()
        && fs::read_dir(out)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err(format!(
            "{} is not empty; the fixture goes in a new or empty folder",
            out.display()
        ));
    }
    // The mission must be valid before anything is written.
    let text = mission_text(lead, effort);
    crate::mission::Mission::parse(text.as_bytes(), out)?;
    let game = out.join("game");
    let project = out.join("project");
    fs::create_dir_all(&game).map_err(|e| format!("{}: {e}", game.display()))?;
    fs::create_dir_all(&project).map_err(|e| format!("{}: {e}", project.display()))?;
    let exe_bytes = fixture_exe();
    let exe = game.join(FIXTURE_EXE_NAME);
    fs::write(&exe, &exe_bytes.bytes).map_err(|e| format!("{}: {e}", exe.display()))?;

    let mission = out.join(FIXTURE_MISSION);
    write_atomic(&mission, text.as_bytes())?;

    let mut options = OfflineOptions {
        root: game.clone(),
        out: project.clone(),
        ..OfflineOptions::default()
    };
    options.index.exe = Some(exe.clone());
    options.index.exe_only = true;
    run_offline(&options, || false, |_| {}).map_err(|e| format!("indexing the fixture: {e}"))?;

    let (mut catalog, _) = open_or_init_project(&project)?;
    catalog.add_starter_pack(StarterPackId::Jackpot);
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    save_to_project(&project, &catalog)?;

    let lead = |goal: &'static str,
                kind: &'static str,
                rva: u32,
                string: Option<&'static str>,
                right: bool,
                note: &'static str| FixtureLead {
        goal,
        kind,
        rva,
        string,
        right,
        note,
    };
    let leads = [
        lead(
            "jackpot.script_registry",
            "function",
            exe_bytes.fn_script,
            Some("BindScriptFunc_Unique"),
            true,
            "The function that reaches the script-binding string.",
        ),
        lead(
            "jackpot.console_registrar",
            "function",
            exe_bytes.fn_console,
            None,
            true,
            "The function with no string and unique bytes.",
        ),
        lead(
            "jackpot.reflection_table",
            "data",
            exe_bytes.global_rtti,
            None,
            true,
            "The global the init function writes.",
        ),
        lead(
            "core.asset_loader",
            "function",
            exe_bytes.fn_asset,
            Some("LoadGameArchive_Unique"),
            true,
            "The function that reaches the archive-loading string.",
        ),
        lead(
            "core.frame_tick",
            "function",
            exe_bytes.fn_script,
            Some("BindScriptFunc_Unique"),
            false,
            "Decoy: the lead is the script-binding function; the fixture has no frame tick.",
        ),
        lead(
            "core.save_load",
            "function",
            exe_bytes.fn_console,
            None,
            false,
            "Decoy: the lead is the stringless function; the fixture has no save code.",
        ),
    ];
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig::offline(project.clone()))?;
    for FixtureLead {
        goal,
        kind,
        rva,
        string,
        ..
    } in &leads
    {
        let signatures = string.map_or_else(|| json!([]), string_ref);
        ws.propose_candidate(
            &json!({
                "goal_id": goal,
                "kind": kind,
                "rva": format!("0x{rva:X}"),
                "signatures": signatures,
                "counterevidence": "The neighbouring functions of the generated game were checked; none shares this signature.",
                "evidence": [{
                    "kind": "static_anchor",
                    "summary": "a first lead from the fixture's author",
                    "source_ref": format!("fn:0x{rva:08X}"),
                }],
            }),
            &Attestation::agent("fixture").map_err(|e| e.to_string())?,
        )?;
    }
    drop(ws);
    // What the deterministic first pass leaves behind: signatures written by the tool and
    // checked on the build. The replications and the judge's verdicts are the model's work.
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig {
        exe_path: Some(exe.clone()),
        ..GoalWorkspaceConfig::offline(project.clone())
    })?;
    ws.auto_sig_all_leads()?;
    ws.verify_candidates(&json!({}))?;
    drop(ws);

    let (catalog, _) = open_or_init_project(&project)?;
    let mut goals = Vec::new();
    for g in &catalog.goals {
        let (answer, note) = match leads.iter().find(|l| l.goal == g.id) {
            Some(l) if l.right => (
                Some(KeyAnswer {
                    kind: l.kind.to_owned(),
                    rva: format!("0x{:X}", l.rva),
                }),
                l.note.to_owned(),
            ),
            Some(l) => (None, l.note.to_owned()),
            None => (
                None,
                "No lead and no answer in the fixture: it stays open or is held.".to_owned(),
            ),
        };
        goals.push(KeyGoal {
            goal: g.id.clone(),
            answer,
            note,
        });
    }
    let key = AnswerKey {
        schema: FIXTURE_KEY_SCHEMA.to_owned(),
        build_sha256: file_sha256(&exe_bytes.bytes),
        goals,
    };
    let key_path = out.join(KEY_FILE);
    let mut key_text = serde_json::to_string_pretty(&key).map_err(|e| e.to_string())?;
    key_text.push('\n');
    write_atomic(&key_path, key_text.as_bytes())?;
    Ok(Fixture {
        root: out.to_path_buf(),
        mission,
        key: key_path,
        project,
    })
}
