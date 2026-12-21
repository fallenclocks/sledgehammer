//! Unified zero-touch live Autopilot setup from any `--game-dir` folder.
//!
//! Automatically detects whether a game installation lives inside a Steam library (by
//! scanning `steamapps/appmanifest_*.acf` for a matching `installdir`) or is a standalone
//! executable, writes a per-project self-test `.psd1` profile, synthesizes a schema-valid
//! bootstrap `directions.json` (when none is supplied), and writes a validated
//! `autopilot/mission.toml` (`consent = "ask"` when a selftest bundle is present, never
//! auto-launching the game).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::explore_ui::build_draft_directions;
use crate::input_bindings::{discover_input_bindings, seed_directions_with_bindings};
use crate::mission::{Consent, Mission, MISSION_SCHEMA};
use crate::rundir::{write_atomic, write_json_atomic};

/// Maximum Steam `.acf` manifest file size inspected during AppID detection.
const MAX_ACF_BYTES: u64 = 64 * 1024;
/// Subdirectory under `<project>` where live Autopilot artifacts are written.
pub const LIVE_AUTOPILOT_DIR: &str = "autopilot";
/// Generated self-test game profile filename inside `<project>/autopilot/`.
pub const GENERATED_PROFILE_FILE: &str = "profile.psd1";
/// Generated bootstrap directions filename inside `<project>/autopilot/`.
pub const GENERATED_DIRECTIONS_FILE: &str = "directions.json";
/// Generated Autopilot live mission filename inside `<project>/autopilot/`.
pub const GENERATED_MISSION_FILE: &str = "mission.toml";

/// Options controlling live Autopilot preparation for a `--game-dir` project.
#[derive(Debug, Clone, Default)]
pub struct LiveSetupOptions<'a> {
    /// Explicit path to the self-test bundle (`selftest.ps1` + `bin/`). When `None`,
    /// [`detect_selftest_dir`] searches standard relative locations.
    pub selftest_dir: Option<&'a Path>,
    /// Existing `sledgehammer.run-directions/1` file to bind. When `None`, a valid
    /// bootstrap `directions.json` is written inside `<project>/autopilot/`.
    pub directions_path: Option<&'a Path>,
    /// Live consent written into `mission.toml` when a selftest bundle is available
    /// (default [`Consent::Ask`]).
    pub consent: Option<Consent>,
}

/// Generated files and launch metadata returned by [`prepare_live_setup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveSetupResult {
    /// Path to the generated validated `mission.toml`.
    pub mission_path: PathBuf,
    /// Path to the generated `.psd1` self-test game profile.
    pub profile_path: PathBuf,
    /// Path to the bound `directions.json` (supplied or freshly bootstrapped).
    pub directions_path: PathBuf,
    /// Detected launch mode written into `profile.psd1` (`"steam"` or `"exe"`).
    pub launch_via: String,
    /// Detected Steam AppID when `launch_via == "steam"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_app_id: Option<String>,
    /// Resolved selftest directory bound in `mission.toml`, if found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selftest_dir: Option<PathBuf>,
    /// Effective consent written into `mission.toml`.
    pub consent: String,
    /// Ready-to-run Autopilot command arguments (never executed automatically).
    pub run_argv: Vec<String>,
    /// Optional owner note (e.g. if no selftest bundle was located automatically).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Attempts to detect a game's Steam AppID by inspecting `../../appmanifest_*.acf`
/// relative to `install_root` (i.e. `<steam>/steamapps/common/<GameDir>`).
#[must_use]
pub fn detect_steam_app_id(install_root: &Path) -> Option<String> {
    let dir_name = install_root.file_name()?.to_str()?;
    let common = install_root.parent()?;
    if !common.file_name()?.to_str()?.eq_ignore_ascii_case("common") {
        return None;
    }
    let steamapps = common.parent()?;
    let entries = fs::read_dir(steamapps).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("appmanifest_") || !name_str.ends_with(".acf") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > MAX_ACF_BYTES {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some((appid, installdir)) = parse_acf_identity(&text) {
            if installdir.eq_ignore_ascii_case(dir_name) {
                return Some(appid);
            }
        }
    }
    None
}

/// Extracts `("appid", "installdir")` from Valve KeyValues `.acf` text.
fn parse_acf_identity(text: &str) -> Option<(String, String)> {
    let mut appid = None;
    let mut installdir = None;
    for line in text.lines() {
        let mut parts = line.split('"');
        let Some(_) = parts.next() else { continue };
        let Some(key) = parts.next() else { continue };
        let Some(_) = parts.next() else { continue };
        let Some(val) = parts.next() else { continue };
        if key.eq_ignore_ascii_case("appid")
            && !val.is_empty()
            && val.bytes().all(|b| b.is_ascii_digit())
        {
            appid = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("installdir") && !val.trim().is_empty() {
            installdir = Some(val.trim().to_owned());
        }
    }
    Some((appid?, installdir?))
}

/// Searches standard local locations for a Sledgehammer self-test directory containing
/// `selftest.ps1`.
#[must_use]
pub fn detect_selftest_dir() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("scripts").join("selftest"));
        candidates.push(cwd.join("selftest"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("selftest"));
            candidates.push(dir.join("scripts").join("selftest"));
            if let Some(root) = dir.parent().and_then(Path::parent) {
                candidates.push(root.join("scripts").join("selftest"));
            }
        }
    }
    for dir in candidates {
        if dir.join("selftest.ps1").is_file() {
            return Some(clean_windows_path(&dir.canonicalize().unwrap_or(dir)));
        }
    }
    None
}

fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

/// Strips the Windows verbatim path prefix (`\\?\` or `\\?\UNC\`) so generated
/// `mission.toml` and `profile.psd1` paths remain compatible with PowerShell tools
/// (`Import-PowerShellDataFile`, `selftest.ps1`). No-op on non-Windows paths.
#[must_use]
pub fn clean_windows_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

/// Scans `<selftest_dir>/games/*.psd1` for a bundled profile whose `ExeRel` matches
/// `exe_rel` (case-insensitively) and returns its safe launch `Args = @(...)` (for example
/// launcher-skip flags), so auto-generated `profile.psd1` files inherit known launcher skips
/// without hardcoding game titles in Sledgehammer.
#[must_use]
pub fn detect_bundled_profile_args(selftest_dir: &Path, exe_rel: &Path) -> Vec<String> {
    let want_rel = exe_rel.to_string_lossy().replace('/', "\\");
    let games_dir = selftest_dir.join("games");
    let Ok(rd) = fs::read_dir(&games_dir) else {
        return Vec::new();
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("psd1") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some((profile_rel, args)) = parse_psd1_exe_and_args(&text) {
            if profile_rel.eq_ignore_ascii_case(&want_rel) {
                return args;
            }
        }
    }
    Vec::new()
}

fn parse_psd1_exe_and_args(text: &str) -> Option<(String, Vec<String>)> {
    let mut exe_rel = None;
    let mut args = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=') {
            let key = lhs.trim();
            let val = rhs.trim();
            if key.eq_ignore_ascii_case("ExeRel") {
                if let Some(s) = val.strip_prefix('\'').and_then(|r| r.split('\'').next()) {
                    exe_rel = Some(s.replace('/', "\\"));
                }
            } else if key.eq_ignore_ascii_case("Args") {
                if let Some(inner) = val.strip_prefix("@(").and_then(|r| r.split(')').next()) {
                    let mut rest = inner;
                    while let Some(after_open) = rest.split_once('\'') {
                        if let Some((item, tail)) = after_open.1.split_once('\'') {
                            if !item.is_empty() {
                                args.push(item.to_owned());
                            }
                            rest = tail;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }
    Some((exe_rel?, args))
}

/// Renders a clean PowerShell `.psd1` self-test profile for `install_root` + `exe_rel`.
#[must_use]
pub fn render_profile_psd1(name: &str, exe_rel: &Path, steam_app_id: Option<&str>) -> String {
    render_profile_psd1_with_args(name, exe_rel, steam_app_id, &[])
}

/// Like [`render_profile_psd1`], with explicit launch arguments (`Args = @(...)`).
#[must_use]
pub fn render_profile_psd1_with_args(
    name: &str,
    exe_rel: &Path,
    steam_app_id: Option<&str>,
    launch_args: &[String],
) -> String {
    let exe_win = exe_rel.to_string_lossy().replace('/', "\\");
    let launch_via = if steam_app_id.is_some() {
        "steam"
    } else {
        "exe"
    };
    let steam_line = match steam_app_id {
        Some(id) => format!("    SteamAppId    = '{}'\n", ps_escape(id)),
        None => String::new(),
    };
    let args_expr = if launch_args.is_empty() {
        "@()".to_owned()
    } else {
        let items: Vec<String> = launch_args
            .iter()
            .map(|a| format!("'{}'", ps_escape(a)))
            .collect();
        format!("@({})", items.join(", "))
    };
    format!(
        "# Auto-generated Sledgehammer self-test profile (local private file)\n\
         @{{\n\
         \x20   Name          = '{name}'\n\
         {steam_line}\
         \x20   ExeRel        = '{exe_win}'\n\
         \x20   LaunchVia     = '{launch_via}'\n\
         \x20   Args          = {args_expr}\n\
         \n\
         \x20   Timeouts = @{{\n\
         \x20       StartSeconds     = 120\n\
         \x20       NoBootSeconds    = 180\n\
         \x20       NoFramesSeconds  = 300\n\
         \x20       HangSeconds      = 90\n\
         \x20       TotalMinutes     = 20\n\
         \x20       CrashWaitSeconds = 120\n\
         \x20   }}\n\
         \x20   LiveFrames            = 1200\n\
         \x20   FaultAfterFrames      = 300\n\
         \x20   Stage1FallbackSeconds = 240\n\
         }}\n",
        name = ps_escape(name),
        exe_win = ps_escape(&exe_win),
    )
}

/// Generates `<project>/autopilot/profile.psd1`, bootstrap `directions.json` (if needed),
/// and a validated `mission.toml` so any `--game-dir` project can transition seamlessly
/// into live Autopilot verification with one command.
///
/// Never launches the game.
///
/// # Errors
/// Returns an error if paths are non-UTF-8, the directions file fails validation, or
/// generated files cannot be written or validated through [`Mission::parse`].
pub fn prepare_live_setup(
    install_root: &Path,
    exe_path: &Path,
    project_dir: &Path,
    opts: &LiveSetupOptions<'_>,
) -> Result<LiveSetupResult, String> {
    let install_abs = clean_windows_path(
        &std::path::absolute(install_root).map_err(|e| format!("install path: {e}"))?,
    );
    let exe_abs =
        clean_windows_path(&std::path::absolute(exe_path).map_err(|e| format!("exe path: {e}"))?);
    let project_abs = clean_windows_path(
        &std::path::absolute(project_dir).map_err(|e| format!("project path: {e}"))?,
    );

    let exe_rel = exe_abs
        .strip_prefix(&install_abs)
        .unwrap_or_else(|_| Path::new(exe_abs.file_name().unwrap_or_default()));
    let exe_name = exe_abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("game.exe");
    let title = install_abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("game");

    let autopilot_dir = project_abs.join(LIVE_AUTOPILOT_DIR);
    fs::create_dir_all(&autopilot_dir)
        .map_err(|e| format!("cannot create {}: {e}", autopilot_dir.display()))?;

    // 1. Resolve selftest bundle directory (if available) so bundled launch Args can be reused.
    let selftest_dir = match opts.selftest_dir {
        Some(explicit) => {
            let abs = clean_windows_path(
                &std::path::absolute(explicit).map_err(|e| format!("selftest path: {e}"))?,
            );
            if !abs.join("selftest.ps1").is_file() {
                return Err(format!(
                    "selftest directory {} does not contain selftest.ps1",
                    abs.display()
                ));
            }
            Some(clean_windows_path(&abs.canonicalize().unwrap_or(abs)))
        }
        None => detect_selftest_dir(),
    };

    // 2. Detect Steam AppID (or standalone exe) and write profile.psd1.
    let steam_app_id = detect_steam_app_id(&install_abs);
    let launch_via = if steam_app_id.is_some() {
        "steam".to_owned()
    } else {
        "exe".to_owned()
    };
    let launch_args = selftest_dir
        .as_deref()
        .map(|d| detect_bundled_profile_args(d, exe_rel))
        .unwrap_or_default();
    let profile_path = autopilot_dir.join(GENERATED_PROFILE_FILE);
    let psd1 = render_profile_psd1_with_args(title, exe_rel, steam_app_id.as_deref(), &launch_args);
    write_atomic(&profile_path, psd1.as_bytes())?;

    // 3. Bind supplied directions or write a validated bootstrap directions.json seeded
    //    with any safe shipped engine keybindings found in `install_abs`.
    let directions_path = match opts.directions_path {
        Some(p) => {
            let abs = clean_windows_path(
                &std::path::absolute(p).map_err(|e| format!("directions path: {e}"))?,
            );
            let bytes = fs::read(&abs)
                .map_err(|e| format!("cannot read directions {}: {e}", abs.display()))?;
            sledgehammer_discover::run_directions::Directions::parse(&bytes)
                .map_err(|e| format!("invalid directions {}: {e}", abs.display()))?;
            abs
        }
        None => {
            let path = autopilot_dir.join(GENERATED_DIRECTIONS_FILE);
            if !path.is_file() {
                let draft = build_draft_directions(title, exe_name, "hud", 700, &[])?;
                let bindings = discover_input_bindings(&install_abs);
                let seeded = seed_directions_with_bindings(&draft, &bindings, 700).unwrap_or(draft);
                write_json_atomic(&path, &seeded)?;
            }
            path
        }
    };

    // 4. Build and validate mission.toml.
    let (consent, note) = match selftest_dir {
        Some(_) => (opts.consent.unwrap_or(Consent::Ask), None),
        None => (
            Consent::Never,
            Some(
                "No selftest.ps1 bundle was found automatically; pass --selftest <dir> or set [live] selftest and consent = \"ask\" in mission.toml before live launches."
                    .to_owned(),
            ),
        ),
    };

    let mut live_obj = serde_json::Map::new();
    live_obj.insert("consent".into(), json!(consent.as_str()));
    live_obj.insert(
        "directions".into(),
        json!(directions_path
            .to_str()
            .ok_or("expected UTF-8 directions path")?),
    );
    if let Some(ref st) = selftest_dir {
        live_obj.insert(
            "selftest".into(),
            json!(st.to_str().ok_or("expected UTF-8 selftest path")?),
        );
        live_obj.insert(
            "game_profile".into(),
            json!(profile_path.to_str().ok_or("expected UTF-8 profile path")?),
        );
    }

    let mission_val = json!({
        "schema": MISSION_SCHEMA,
        "game": {
            "exe": exe_abs.to_str().ok_or("expected UTF-8 exe path")?,
            "project": project_abs.to_str().ok_or("expected UTF-8 project path")?,
            "install": install_abs.to_str().ok_or("expected UTF-8 install path")?,
        },
        "goals": {
            "sources": ["starter_pack", "engine_pack"],
            "starter_packs": ["jackpot", "core_framework"],
        },
        "live": serde_json::Value::Object(live_obj),
        "model": {
            "backend": "claude-code",
            "lead": "claude-opus-5-5",
            "screens": "claude-haiku-5-5",
            "breadth": "claude-haiku-5-5",
        },
        "settings": {
            "save_backup": false,
            "redact": false,
        },
        "package": {
            "sync": "preview",
        },
    });
    let toml_text = toml::to_string_pretty(&mission_val).map_err(|e| e.to_string())?;
    // Fail closed if generated mission does not pass strict Mission::parse validation!
    Mission::parse(toml_text.as_bytes(), &autopilot_dir)?;

    let mission_path = autopilot_dir.join(GENERATED_MISSION_FILE);
    write_atomic(&mission_path, toml_text.as_bytes())?;

    let autopilot_bin = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.parent().map(|d| {
                d.join(format!(
                    "sledgehammer-autopilot{}",
                    std::env::consts::EXE_SUFFIX
                ))
            })
        })
        .filter(|p| p.is_file())
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_else(|| "sledgehammer-autopilot".to_owned());

    let run_argv = vec![
        autopilot_bin,
        "run".into(),
        "--mission".into(),
        mission_path.display().to_string(),
        "--new".into(),
    ];

    Ok(LiveSetupResult {
        mission_path,
        profile_path,
        directions_path,
        launch_via,
        steam_app_id,
        selftest_dir,
        consent: consent.as_str().to_owned(),
        run_argv,
        note,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_discover::run_directions::Directions;
    use tempfile::tempdir;

    #[test]
    fn detects_steam_app_id_from_matching_appmanifest_acf() {
        let tmp = tempdir().unwrap();
        let steamapps = tmp.path().join("steamapps");
        let game_dir = steamapps.join("common").join("Sample Game");
        fs::create_dir_all(&game_dir).unwrap();
        fs::write(
            steamapps.join("appmanifest_998877.acf"),
            "\"AppState\"\n{\n\t\"appid\"\t\t\"998877\"\n\t\"installdir\"\t\t\"Sample Game\"\n}\n",
        )
        .unwrap();

        assert_eq!(detect_steam_app_id(&game_dir), Some("998877".to_owned()));
    }

    #[test]
    fn standalone_game_generates_valid_profile_directions_and_mission() {
        let tmp = tempdir().unwrap();
        let game_dir = tmp.path().join("MyStandaloneGame");
        let exe_dir = game_dir.join("bin").join("x64");
        fs::create_dir_all(&exe_dir).unwrap();
        let exe = exe_dir.join("Game.exe");
        fs::write(&exe, b"MZ").unwrap();

        let selftest = tmp.path().join("selftest");
        fs::create_dir_all(&selftest).unwrap();
        fs::write(selftest.join("selftest.ps1"), b"# stub").unwrap();

        let project = tmp.path().join("project");
        fs::create_dir_all(&project).unwrap();

        let res = prepare_live_setup(
            &game_dir,
            &exe,
            &project,
            &LiveSetupOptions {
                selftest_dir: Some(&selftest),
                directions_path: None,
                consent: None,
            },
        )
        .unwrap();

        assert_eq!(res.launch_via, "exe");
        assert_eq!(res.steam_app_id, None);
        assert_eq!(res.consent, "ask");
        assert!(res.profile_path.is_file());
        assert!(res.directions_path.is_file());
        assert!(res.mission_path.is_file());

        let psd1 = fs::read_to_string(&res.profile_path).unwrap();
        assert!(psd1.contains("LaunchVia     = 'exe'"), "{psd1}");
        assert!(
            psd1.contains("ExeRel        = 'bin\\x64\\Game.exe'"),
            "{psd1}"
        );

        // Generated directions and mission must both parse cleanly.
        let dir_bytes = fs::read(&res.directions_path).unwrap();
        let d = Directions::parse(&dir_bytes).unwrap();
        assert_eq!(d.boot_skip, vec!["back"]);

        let m = Mission::load(&res.mission_path).unwrap();
        assert_eq!(m.live.consent, Consent::Ask);
        assert_eq!(m.live.game_profile.as_deref(), res.profile_path.to_str());
        let raw_toml = fs::read_to_string(&res.mission_path).unwrap();
        assert!(
            !raw_toml.contains(r"\\?\"),
            "mission.toml must not contain Windows verbatim prefix: {raw_toml}"
        );
    }

    #[test]
    fn clean_windows_path_strips_verbatim_prefixes() {
        assert_eq!(
            clean_windows_path(Path::new(r"\\?\C:\Games\Sample\Game.exe")),
            PathBuf::from(r"C:\Games\Sample\Game.exe")
        );
        assert_eq!(
            clean_windows_path(Path::new(r"\\?\UNC\server\share\Game.exe")),
            PathBuf::from(r"\\server\share\Game.exe")
        );
        assert_eq!(
            clean_windows_path(Path::new(r"C:\Games\Sample\Game.exe")),
            PathBuf::from(r"C:\Games\Sample\Game.exe")
        );
    }

    #[test]
    fn live_setup_inherits_bundled_profile_args_and_seeds_shipped_input_bindings() {
        let tmp = tempfile::tempdir().unwrap();
        let game_dir = tmp.path().join("SampleRPG");
        let exe = game_dir
            .join("Binaries")
            .join("Win64")
            .join("SampleRPG.exe");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"MZ").unwrap();
        let cfg_dir = game_dir.join("Config");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join("DefaultInput.ini"),
            "+ActionMappings=(ActionName=\"OpenInventory\",bAlt=False,Key=I)\n\
             +ActionMappings=(ActionName=\"Reload\",bAlt=False,Key=R)\n",
        )
        .unwrap();

        let selftest = tmp.path().join("selftest");
        fs::create_dir_all(selftest.join("games")).unwrap();
        fs::write(selftest.join("selftest.ps1"), b"# stub").unwrap();
        fs::write(
            selftest.join("games").join("sample.psd1"),
            "@{\n    ExeRel = 'Binaries\\Win64\\SampleRPG.exe'\n    Args = @('--launcher-skip', '-windowed')\n}\n",
        )
        .unwrap();

        let project = tmp.path().join("project");
        fs::create_dir_all(&project).unwrap();
        let res = prepare_live_setup(
            &game_dir,
            &exe,
            &project,
            &LiveSetupOptions {
                selftest_dir: Some(&selftest),
                directions_path: None,
                consent: None,
            },
        )
        .unwrap();

        let psd1 = fs::read_to_string(&res.profile_path).unwrap();
        assert!(
            psd1.contains("Args          = @('--launcher-skip', '-windowed')"),
            "{psd1}"
        );
        let d = Directions::parse(&fs::read(&res.directions_path).unwrap()).unwrap();
        assert!(d.states.iter().any(|s| s.id == "inventory"));
        assert!(d.actions.iter().any(|a| a.id == "ui.inventory.open"));
        assert!(d.actions.iter().any(|a| a.id == "gameplay.reload"));
    }
}
