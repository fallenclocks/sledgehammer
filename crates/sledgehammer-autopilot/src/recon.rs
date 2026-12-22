//! Stages S0 (preflight) and S1 (recon), with the game closed.
//!
//! [`preflight`] checks the mission, the EXE, the project, the framework, free disk
//! space and that the MCP server sits next to the autopilot binary.
//!
//! [`recon`] reads the installation and writes `recon.json`
//! (`sledgehammer.autopilot-recon/1`):
//!
//! * the engine packs that apply, from `identify` against every pack given (the packs
//!   Sledgehammer ships, the framework's `engine-packs/` and `--pack` files), and the
//!   consolidated [`HazardVerdict`];
//! * code on disk: every executable section measured, and the RVA ranges of the
//!   opaque ones (packed, encrypted or mostly missing from the file). The fence keeps
//!   tools out of them;
//! * the install folder checked against the gate's anti-cheat files and modules,
//!   Microsoft Store / GDK marker files and Store install paths;
//! * the live verdict ([`crate::fence::live_verdict`]): allowed, or refused with every
//!   reason, plus the launch conditions the session driver must keep.
//!
//! Nothing here runs the game or unpacks anything: opaque code is measured by size and
//! byte entropy only. The report holds names, sizes and RVA ranges, no game bytes; it
//! describes one executable, so it stays in the private project.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sledgehammer_discover::catalog;
use sledgehammer_discover::engine_pack::identify::{
    evaluate_hazards, HazardVerdict, IdentifyReport,
};
use sledgehammer_discover::engine_pack::pack::Role;
use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::PeImage;

use crate::fence::{live_verdict, online_only_flags, LiveFacts, LiveVerdict};
use crate::harvest::{thinness, CatalogThinness};
use crate::mission::Mission;
use crate::rundir::read_limited;

/// Schema identifier of `recon.json`.
pub const RECON_SCHEMA: &str = "sledgehammer.autopilot-recon/1";
/// Free space a run needs in the project folder.
pub const MIN_FREE_BYTES: u64 = 1 << 30;
/// Largest EXE recon reads.
pub const MAX_EXE_BYTES: u64 = 4 << 30;
/// Folder of a framework checkout that holds its engine packs.
pub const ENGINE_PACKS_DIR: &str = "engine-packs";
/// File name of the framework manifest.
pub const FRAMEWORK_MANIFEST: &str = "sledgehammer.toml";
/// How deep below the install root the anti-cheat and store check looks (the root is
/// depth 0). Anti-cheat and store files sit next to the EXE or near the root.
pub const INSTALL_SCAN_DEPTH: usize = 4;
/// Entries the install check reads before it gives up (and refuses live play).
pub const INSTALL_SCAN_ENTRIES: u64 = 200_000;
/// Largest `recon.json` read.
const MAX_RECON_BYTES: u64 = 16 * 1024 * 1024;

/// The engine packs this repository ships for recognition, checked on every recon.
pub const BUILTIN_PACKS: [&str; 4] = [
    include_str!("../../../packs/known-answer.json"),
    include_str!("../../../packs/redengine4.json"),
    include_str!("../../../packs/unity-il2cpp.json"),
    include_str!("../../../packs/unreal.json"),
];

/// The name of the MCP server binary next to the autopilot binary.
#[must_use]
pub fn mcp_server_file() -> String {
    format!("sledgehammer-mcp{}", std::env::consts::EXE_SUFFIX)
}

/// One preflight check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    /// What was checked.
    pub name: String,
    /// Whether it passed.
    pub ok: bool,
    /// What was found.
    pub detail: String,
}

/// Stage S0's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preflight {
    /// Every check passed.
    pub ok: bool,
    /// The checks, in order.
    pub checks: Vec<Check>,
}

impl Preflight {
    /// The checks that failed.
    #[must_use]
    pub fn failures(&self) -> Vec<&Check> {
        self.checks.iter().filter(|c| !c.ok).collect()
    }

    /// What the journal hashes: each check's name and verdict (details such as free
    /// space change from run to run).
    #[must_use]
    pub fn verdicts(&self) -> Value {
        Value::Array(
            self.checks
                .iter()
                .map(|c| serde_json::json!([c.name, c.ok]))
                .collect(),
        )
    }
}

/// Stage S0: checks what a run needs before it starts. `tools_dir` is the folder of
/// the autopilot binary, where the MCP server must sit too; `min_free_bytes` is the
/// free space the project's disk needs ([`MIN_FREE_BYTES`] for a real run).
#[must_use]
pub fn preflight(mission: &Mission, tools_dir: &Path, min_free_bytes: u64) -> Preflight {
    let mut checks = Vec::new();
    let mut check = |name: &str, ok: bool, detail: String| {
        checks.push(Check {
            name: name.to_owned(),
            ok,
            detail,
        });
    };
    let backend = mission.model.backend;
    check(
        "backend",
        backend.is_built(),
        if backend.is_built() {
            format!("{} can run", backend.as_str())
        } else {
            format!("the {} backend is not built yet", backend.as_str())
        },
    );
    let exe = &mission.game.exe;
    check(
        "exe",
        exe.is_file(),
        if exe.is_file() {
            format!("{} found", mission.exe_name())
        } else {
            format!("{} is not a file", exe.display())
        },
    );
    let project = &mission.game.project;
    let indexed = project.join("project.json").is_file();
    check(
        "project",
        project.is_dir(),
        if !project.is_dir() {
            format!("{} is not a folder", project.display())
        } else if indexed {
            "an indexed Sledgehammer project".to_owned()
        } else {
            "a folder, not indexed yet (stage S2 indexes it)".to_owned()
        },
    );
    match &mission.game.framework {
        Some(fw) => {
            let ok = fw.is_dir() && fw.join(FRAMEWORK_MANIFEST).is_file();
            check(
                "framework",
                ok,
                if ok {
                    format!("{FRAMEWORK_MANIFEST} found")
                } else {
                    format!("{} has no {FRAMEWORK_MANIFEST}", fw.display())
                },
            );
        }
        None => check("framework", true, "none named".to_owned()),
    }
    if let Some((ok, detail)) = keys_check(mission) {
        check("keys", ok, detail);
    }
    let disk = existing_ancestor(project).map_or_else(
        || Err("no folder of the project path exists".to_owned()),
        |dir| fs4::available_space(dir).map_err(|e| e.to_string()),
    );
    match disk {
        Ok(free) => check(
            "disk",
            free >= min_free_bytes,
            format!(
                "{} MiB free, {} MiB needed",
                free / (1024 * 1024),
                min_free_bytes / (1024 * 1024)
            ),
        ),
        Err(e) => check("disk", false, format!("free space unknown: {e}")),
    }
    let server = tools_dir.join(mcp_server_file());
    let present = server.is_file();
    check(
        "mcp_server",
        present || !backend.needs_mcp_server(),
        if present {
            format!("{} found next to sledgehammer-autopilot", mcp_server_file())
        } else if backend.needs_mcp_server() {
            format!(
                "{} is missing next to sledgehammer-autopilot (build it with cargo build -p sledgehammer-mcp)",
                mcp_server_file()
            )
        } else {
            format!(
                "{} is missing; the none backend does not need it",
                mcp_server_file()
            )
        },
    );
    let ok = checks.iter().all(|c| c.ok);
    Preflight { ok, checks }
}

/// The run directions' keys against the ones the game's own files bind, for a mission that
/// may go live: a wrong key wastes a launch. `None` when there is nothing to compare.
fn keys_check(mission: &Mission) -> Option<(bool, String)> {
    use crate::input_bindings::{check_directions_keys, discover_all_bindings, infer_install_root};

    if !mission.live.may_launch() {
        return None;
    }
    let file = crate::live_session::directions_file(mission)?;
    // Directions that cannot be read are reported where they are bound.
    let d = std::fs::read(file)
        .ok()
        .and_then(|b| sledgehammer_discover::run_directions::Directions::parse(&b).ok())?;
    let root = mission
        .game
        .install
        .clone()
        .or_else(|| infer_install_root(&mission.game.exe))?;
    let found = check_directions_keys(&d, &discover_all_bindings(&root));
    if found.compared == 0 {
        return None;
    }
    if found.wrong.is_empty() {
        return Some((
            true,
            format!("{} key(s) match the game's own files", found.compared),
        ));
    }
    let wrong = found
        .wrong
        .iter()
        .map(|w| {
            format!(
                "{} presses {}, and the game's files say {}",
                w.action,
                w.pressed,
                w.bound.join(" or ")
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    Some(if mission.live.check_keys {
        (
            false,
            format!("{wrong}. Correct the run directions, or set [live] check_keys = false if you rebound the keys"),
        )
    } else {
        (true, format!("check_keys is off: {wrong}"))
    })
}

fn existing_ancestor(path: &Path) -> Option<&Path> {
    path.ancestors().find(|p| p.is_dir())
}

/// An engine pack and where it came from.
#[derive(Debug, Clone)]
pub struct LoadedPack {
    /// `built-in`, `framework` or `extra`, with the file name.
    pub source: String,
    /// The pack.
    pub pack: Pack,
}

/// Loads every engine pack for recon: the built-in packs, the framework's
/// `engine-packs/*.json` and `extra` files. A later pack with the same ID replaces an
/// earlier one, so a framework's or a given pack wins over the built-in copy.
///
/// # Errors
/// A pack that cannot be read or does not check.
pub fn load_packs(mission: &Mission, extra: &[PathBuf]) -> Result<Vec<LoadedPack>, String> {
    let mut out: Vec<LoadedPack> = Vec::new();
    let mut add = |source: String, pack: Pack| {
        out.retain(|p| p.pack.id != pack.id);
        out.push(LoadedPack { source, pack });
    };
    for text in BUILTIN_PACKS {
        let pack = Pack::parse(text.as_bytes()).map_err(|e| format!("built-in pack: {e}"))?;
        add("built-in".to_owned(), pack);
    }
    if let Some(fw) = &mission.game.framework {
        let dir = fw.join(ENGINE_PACKS_DIR);
        if dir.is_dir() {
            let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x.eq_ignore_ascii_case("json"))
                })
                .collect();
            files.sort();
            for file in files {
                let pack = read_pack(&file)?;
                add(format!("framework:{}", file_label(&file)), pack);
            }
        }
    }
    for file in extra {
        let pack = read_pack(file)?;
        add(format!("extra:{}", file_label(file)), pack);
    }
    Ok(out)
}

fn read_pack(file: &Path) -> Result<Pack, String> {
    let bytes = read_limited(
        file,
        sledgehammer_discover::engine_pack::pack::MAX_PACK_BYTES as u64,
    )?;
    Pack::parse(&bytes).map_err(|e| format!("pack {}: {e}", file.display()))
}

fn file_label(file: &Path) -> String {
    file.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("?")
        .to_owned()
}

/// A range of RVAs, `start` included, `end` excluded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RvaRange {
    /// The section it covers.
    pub section: String,
    /// First RVA.
    #[serde(with = "hex32")]
    pub start: u32,
    /// One past the last RVA.
    #[serde(with = "hex32")]
    pub end: u32,
}

impl RvaRange {
    /// Whether `rva` falls inside.
    #[must_use]
    pub const fn contains(&self, rva: u32) -> bool {
        rva >= self.start && rva < self.end
    }
}

mod hex32 {
    use super::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &u32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{v:X}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
        let s = String::deserialize(d)?;
        s.strip_prefix("0x")
            .and_then(|h| u32::from_str_radix(h, 16).ok())
            .ok_or_else(|| serde::de::Error::custom(format!("{s:?} is not a 0x hex RVA")))
    }
}

/// A pack recon checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackChecked {
    /// Pack ID.
    pub id: String,
    /// Pack version.
    pub version: u32,
    /// Where it came from.
    pub source: String,
}

/// What the install check found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallScan {
    /// Entries read.
    pub entries: u64,
    /// The check stopped at [`INSTALL_SCAN_ENTRIES`] before it saw everything.
    pub truncated: bool,
    /// Anti-cheat files or folders, relative to the install root.
    pub anti_cheat: Vec<String>,
    /// Store / GDK marker files, relative to the install root.
    pub store_markers: Vec<String>,
    /// The EXE's path holds a Store install folder (`WindowsApps`, `XboxGames`).
    pub store_path: bool,
}

/// `recon.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconReport {
    /// Always [`RECON_SCHEMA`].
    pub schema: String,
    /// The EXE's file name.
    pub exe_name: String,
    /// SHA-256 of the EXE.
    pub exe_sha256: String,
    /// Every pack checked.
    pub packs_checked: Vec<PackChecked>,
    /// The `identify` report against those packs.
    pub identify: IdentifyReport,
    /// The hazards that bind.
    pub hazards: HazardVerdict,
    /// The title, when an applying pack lists this EXE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The title's role in its pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// Executable sections whose code cannot be read on disk. Tools stay out of them.
    pub opaque_ranges: Vec<RvaRange>,
    /// How thin the catalog read from the file is ([`crate::harvest::thinness`]): a number
    /// with its definition, no verdict. Recon reports written before it was added have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thin_catalog: Option<CatalogThinness>,
    /// The install check.
    pub install: InstallScan,
    /// Things the owner should know that do not refuse anything by themselves.
    pub warnings: Vec<String>,
    /// Whether the run may go live, and on what conditions.
    pub live: LiveVerdict,
}

impl ReconReport {
    /// The hazard that refuses all work on this title, if a pack declares one.
    #[must_use]
    pub fn refuses_all(&self) -> Option<&str> {
        self.hazards.refuse_all.as_deref()
    }
}

/// Reads `recon.json`.
///
/// # Errors
/// Missing, oversized or not a recon report.
pub fn read_recon(path: &Path) -> Result<ReconReport, String> {
    let bytes = read_limited(path, MAX_RECON_BYTES)?;
    let report: ReconReport =
        serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
    if report.schema != RECON_SCHEMA {
        return Err(format!("{}: schema must be {RECON_SCHEMA}", path.display()));
    }
    Ok(report)
}

/// Stage S1: recon of the EXE and its install folder, with the game closed.
///
/// # Errors
/// The EXE cannot be read or is not a PE image, the install folder cannot be read, or
/// identify refuses (an explicit title an applying pack does not list).
pub fn recon(mission: &Mission, packs: &[LoadedPack]) -> Result<ReconReport, String> {
    let exe = &mission.game.exe;
    let bytes = read_limited(exe, MAX_EXE_BYTES)?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| format!("{}: {e}", exe.display()))?;
    let exe_name = mission.exe_name();
    let install = mission.install_root();
    if !install.is_dir() {
        return Err(format!(
            "install folder {} is not a folder",
            install.display()
        ));
    }
    let disk_catalog = catalog::harvest(&image);
    let thin_catalog = Some(thinness(&disk_catalog));
    let pack_list: Vec<Pack> = packs.iter().map(|p| p.pack.clone()).collect();
    let (identify, hazards) = evaluate_hazards(
        &bytes,
        &image,
        &disk_catalog,
        None,
        Some(&install),
        &pack_list,
        &exe_name,
        None,
    )?;

    let applying = identify
        .packs
        .iter()
        .find(|m| m.applies && m.title.is_some());
    let title = applying.and_then(|m| m.title.clone());
    let role = applying.and_then(|m| m.role);

    let executable: Vec<_> = image
        .sections()
        .iter()
        .filter(|s| s.is_executable())
        .collect();
    let mut opaque_ranges = Vec::new();
    for (section, measured) in executable.iter().zip(&identify.code.sections) {
        if measured.opaque {
            let size = section.virtual_size.max(section.raw_size);
            opaque_ranges.push(RvaRange {
                section: section.name.clone(),
                start: section.virtual_address,
                end: section.virtual_address.saturating_add(size),
            });
        }
    }

    let install_scan = scan_install(&install, exe)?;

    let mut warnings = Vec::new();
    if identify.applies.is_empty() {
        warnings.push("no engine pack recognises this game, so its hazards are unknown".to_owned());
    }
    if identify.applies.len() > 1 {
        warnings.push(format!(
            "more than one engine pack applies ({}); their signals overlap",
            identify.applies.join(", ")
        ));
    }
    if !identify.code.readable_on_disk {
        warnings.push(format!(
            "{:.0}% of the code cannot be read on disk; offline work there stays closed",
            identify.code.opaque_share * 100.0
        ));
    }
    warnings.extend(hazards.warnings.iter().cloned());
    warnings.extend(hazards.firewall_warnings.iter().cloned());

    let online_only = online_only_flags(&identify, &pack_list);
    let live = live_verdict(&LiveFacts {
        consent: mission.live.consent,
        exe_name: &exe_name,
        title: title.as_deref(),
        role,
        hazards: &hazards,
        online_only: &online_only,
        install: &install_scan,
    });

    Ok(ReconReport {
        schema: RECON_SCHEMA.to_owned(),
        exe_sha256: file_sha256(&bytes),
        exe_name,
        packs_checked: packs
            .iter()
            .map(|p| PackChecked {
                id: p.pack.id.clone(),
                version: p.pack.version,
                source: p.source.clone(),
            })
            .collect(),
        identify,
        hazards,
        title,
        role,
        opaque_ranges,
        thin_catalog,
        install: install_scan,
        warnings,
        live,
    })
}

/// Checks the install folder for the gate's anti-cheat and store files, to
/// [`INSTALL_SCAN_DEPTH`] below the root, and the EXE's path for Store folders.
///
/// # Errors
/// The install root cannot be listed.
pub fn scan_install(root: &Path, exe: &Path) -> Result<InstallScan, String> {
    let anti_cheat_names: BTreeSet<&str> = sledgehammer_gate::ANTI_CHEAT_FILES
        .iter()
        .chain(sledgehammer_gate::ANTI_CHEAT_MODULES)
        .copied()
        .collect();
    let mut out = InstallScan::default();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    let mut first = true;
    while let Some((dir, depth)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if first => return Err(format!("{}: {e}", dir.display())),
            Err(_) => continue,
        };
        first = false;
        for entry in entries.filter_map(Result::ok) {
            out.entries += 1;
            if out.entries > INSTALL_SCAN_ENTRIES {
                out.truncated = true;
                break;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let path = entry.path();
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if anti_cheat_names.contains(name.as_str()) {
                out.anti_cheat.push(rel.clone());
            }
            if sledgehammer_gate::STORE_MARKER_FILES.contains(&name.as_str()) {
                out.store_markers.push(rel);
            }
            // DirEntry::file_type does not follow links: a link is never walked.
            if entry.file_type().is_ok_and(|t| t.is_dir()) && depth < INSTALL_SCAN_DEPTH {
                stack.push((path, depth + 1));
            }
        }
        if out.truncated {
            break;
        }
    }
    out.anti_cheat.sort();
    out.store_markers.sort();
    let exe_path = exe
        .canonicalize()
        .unwrap_or_else(|_| exe.to_path_buf())
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('/', "\\");
    out.store_path = sledgehammer_gate::STORE_PATH_FRAGMENTS
        .iter()
        .any(|f| exe_path.contains(f));
    Ok(out)
}
