//! Read-only routing and profile checks. Called on a worker, including during preflight.
use super::{path, Form};
use crate::imports::checker::Binding;
use crate::profiles::{self, Profile};
use serde_json::{json, Value};
use sledgehammer_discover::{
    catalog,
    engine_pack::{
        identify::{code_on_disk, evaluate_hazards},
        pack::{Effect, Signal},
        Pack,
    },
    live::Harvest,
    live_registry::{LiveRegistriesReport, LIVE_REGISTRIES_SCHEMA},
    offline,
    project::{IndexOptions, Project, MAX_HARVEST_BYTES},
    run_directions::Directions,
};
use std::{
    env, fs,
    path::{Component, Path, PathBuf},
};

pub enum Route {
    Project(PathBuf),
    Choices(Vec<Setup>),
    Setup(Box<Setup>),
}
pub struct Setup {
    pub(super) form: Form,
    pub(super) kind: &'static str,
}

impl Setup {
    pub fn executable_choice(&self) -> Option<(&Path, &Path)> {
        if self.kind != "executable-choice" {
            return None;
        }
        Some((self.form.install.as_deref()?, Path::new(&self.form.exe)))
    }

    pub fn choice_label(&self) -> String {
        if let Some((_, relative)) = self.executable_choice() {
            return relative.display().to_string();
        }
        let Some(p) = &self.form.profile else {
            return "Custom project".into();
        };
        let mode = if p.mode.is_empty() {
            String::new()
        } else {
            format!(" · {}", p.mode)
        };
        format!("{} · {}{mode} ({})", p.framework_name, p.title, p.slug)
    }
}

/// Visible, non-binding engine suggestion derived from the selected EXE and install folder clues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineHint {
    pub pack_id: String,
    pub label: String,
    pub pack_path: Option<PathBuf>,
    pub matched_clues: Vec<String>,
    pub refuses_probes: bool,
    pub refusal_note: Option<String>,
}

/// Read-only on-disk code coverage summary for a selected EXE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCodeStatus {
    pub readable_on_disk: bool,
    pub opaque_percent: u8,
    pub runtime_functions: usize,
}

/// Hazard preview for opt-in in-memory harvest / live-registry capture in Step 1.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HarvestHazardStatus {
    pub refusal: Option<String>,
    pub firewall_warnings: Vec<String>,
    pub warnings: Vec<String>,
}

/// Prior saved project for the same game executable with a different build hash (Patch Update Mode).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorProject {
    pub dir: PathBuf,
    pub exe: String,
    pub build_short: String,
}

pub(super) fn projects_root() -> Option<PathBuf> {
    ["LOCALAPPDATA", "USERPROFILE", "HOME"]
        .into_iter()
        .filter_map(env::var_os)
        .map(PathBuf::from)
        .find(|p| p.is_absolute())
        .map(|p| p.join("Sledgehammer").join("Projects"))
}

fn destination(slug: &str) -> String {
    projects_root()
        .map(|p| p.join(slug).display().to_string())
        .unwrap_or_default()
}

pub(crate) fn slug_for_exe(exe: &Path) -> String {
    let stem = exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("game")
        .to_ascii_lowercase();
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
            last_dash = false;
        } else if !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let slug = slug.trim_matches('-');
    if slug.is_empty() {
        "game".to_owned()
    } else {
        slug.chars().take(40).collect()
    }
}

/// Measures on-disk code readability from already-loaded PE bytes.
pub(crate) fn disk_code_from_bytes(bytes: &[u8]) -> Option<DiskCodeStatus> {
    let image = sledgehammer_scan::PeImage::from_file_bytes(bytes).ok()?;
    let cov = code_on_disk(&image);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let opaque_percent = (cov.opaque_share * 100.0).round().clamp(0.0, 100.0) as u8;
    Some(DiskCodeStatus {
        readable_on_disk: cov.readable_on_disk,
        opaque_percent,
        runtime_functions: cov.runtime_functions,
    })
}

/// Measures on-disk code readability for an EXE file without running any game code.
#[allow(dead_code)]
pub(crate) fn inspect_disk_code(exe: &Path) -> Option<DiskCodeStatus> {
    let bytes =
        offline::read_private_input_with_limit(exe, IndexOptions::default().max_bytes).ok()?;
    disk_code_from_bytes(&bytes)
}

fn ps_single_quote(p: &Path) -> String {
    let raw = p.display().to_string();
    let escaped = raw.replace(['\r', '\n'], " ").replace('\'', "''");
    format!("'{escaped}'")
}

/// Builds the opt-in single-boot PowerShell harvest command. Callers must enforce
/// engine-pack hazard checks before displaying or copying this command.
pub(crate) fn single_boot_harvest_command(exe: &Path, pack: Option<&Path>) -> String {
    let mut cmd = format!(
        ".\\scripts\\live-session.ps1 -Exe {} -HarvestOnly",
        ps_single_quote(exe)
    );
    if let Some(pack) = pack {
        cmd.push_str(&format!(" -EnginePack {}", ps_single_quote(pack)));
    }
    cmd
}

fn empty_catalog() -> catalog::Catalog {
    catalog::Catalog {
        format: catalog::CATALOG_FORMAT,
        image: catalog::ImageSummary::default(),
        classes: Vec::new(),
        strings: Vec::new(),
        registries: Vec::new(),
        registration_sites: None,
        imports: Vec::new(),
    }
}

fn packs_need_disk_catalog(packs: &[Pack]) -> bool {
    packs.iter().any(|p| {
        p.recognise
            .iter()
            .any(|s| matches!(s, Signal::RttiContains { .. } | Signal::ImageString { .. }))
    })
}

fn collect_all_packs(selected: Option<&Path>) -> Result<Vec<Pack>, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut packs = Vec::new();
    if let Some(path) = selected {
        let key = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        seen.insert(key);
        let bytes = offline::read_private_input(path)?;
        packs.push(Pack::parse(&bytes)?);
    }
    for file in known_pack_paths() {
        let key = std::path::absolute(&file).unwrap_or_else(|_| file.clone());
        if !seen.insert(key) {
            continue;
        }
        if let Ok(pack) = offline::read_private_input(&file).and_then(|b| Pack::parse(&b)) {
            packs.push(pack);
        }
    }
    Ok(packs)
}

fn infer_search_root(exe: &Path, install_dir: Option<&Path>) -> Option<PathBuf> {
    let dir = install_dir.or_else(|| exe.parent())?;
    let mut search_root = dir.to_path_buf();
    // Many games place the EXE in `bin/x64/Game.exe`; look up to 2 parents up when `bin` is present.
    if search_root
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("x64") || n.eq_ignore_ascii_case("win64"))
    {
        if let Some(p) = search_root.parent() {
            search_root = p.to_path_buf();
        }
    }
    if search_root
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("bin") || n.eq_ignore_ascii_case("binaries"))
    {
        if let Some(p) = search_root.parent() {
            search_root = p.to_path_buf();
        }
    }
    Some(search_root)
}

/// Fast Step 1 preview of engine-pack hazards for opt-in in-memory harvest / live registries.
/// Authoritative fail-closed enforcement also runs on the worker thread in [`preflight`].
pub(crate) fn inspect_harvest_hazards(
    exe: &Path,
    install: Option<&Path>,
    pack_override: Option<&Path>,
    bytes_opt: Option<&[u8]>,
) -> HarvestHazardStatus {
    let Ok(packs) = collect_all_packs(pack_override) else {
        return HarvestHazardStatus::default();
    };
    if packs.is_empty() {
        return HarvestHazardStatus::default();
    }
    let owned_bytes;
    let bytes = match bytes_opt {
        Some(b) => b,
        None => {
            match offline::read_private_input_with_limit(exe, IndexOptions::default().max_bytes) {
                Ok(b) => {
                    owned_bytes = b;
                    &owned_bytes
                }
                Err(_) => return HarvestHazardStatus::default(),
            }
        }
    };
    inspect_harvest_hazards_with_packs(exe, install, bytes, &packs, pack_override.is_some())
}

fn inspect_harvest_hazards_with_packs(
    exe: &Path,
    install: Option<&Path>,
    bytes: &[u8],
    packs: &[Pack],
    explicit_pack: bool,
) -> HarvestHazardStatus {
    let mut status = HarvestHazardStatus::default();
    let Some(exe_name) = exe.file_name().and_then(|n| n.to_str()) else {
        return status;
    };
    let lower_names: Vec<String> = install
        .map(Path::to_owned)
        .or_else(|| infer_search_root(exe, None))
        .map(|root| {
            collect_install_names(&root)
                .into_iter()
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();

    // 1. Run exact image/import (and bounded catalog) evaluation through `evaluate_hazards`.
    if let Ok(image) = sledgehammer_scan::PeImage::from_file_bytes(bytes) {
        let disk_catalog = if packs_need_disk_catalog(packs)
            && (explicit_pack || bytes.len() <= 16 * 1024 * 1024)
        {
            catalog::harvest(&image)
        } else {
            empty_catalog()
        };
        if let Ok((_, verdict)) = evaluate_hazards(
            bytes,
            &image,
            &disk_catalog,
            None,
            None,
            packs,
            exe_name,
            None,
        ) {
            if let Err(reason) = verdict.check_live_or_harvest() {
                status.refusal = Some(reason);
            }
            status.firewall_warnings.extend(verdict.firewall_warnings);
            status.warnings.extend(verdict.warnings);
        }
    }

    // 2. Also fold bounded install-folder suffix/extension & title-name clues so packs
    //    that recognise via `install_file` / `install_extension` gate Step 1 immediately
    //    without blocking the UI thread on a full recursive directory scan.
    for pack in packs {
        let matched_title = pack
            .titles
            .iter()
            .find(|t| !t.exe.is_empty() && t.exe.eq_ignore_ascii_case(exe_name));
        let mut score = 0u32;
        for sig in &pack.recognise {
            match sig {
                Signal::InstallFile { suffix, weight } => {
                    let suf = suffix.to_ascii_lowercase();
                    let file_tail = suf.rsplit('/').next().unwrap_or(&suf);
                    if lower_names
                        .iter()
                        .any(|n| n == file_tail || n.ends_with(&suf))
                    {
                        score = score.saturating_add(*weight);
                    }
                }
                Signal::InstallExtension {
                    ext,
                    min_files,
                    weight,
                } => {
                    let dot_ext = format!(".{}", ext.to_ascii_lowercase());
                    let count = lower_names.iter().filter(|n| n.ends_with(&dot_ext)).count();
                    if u32::try_from(count).unwrap_or(u32::MAX) >= *min_files {
                        score = score.saturating_add(*weight);
                    }
                }
                _ => {}
            }
        }
        let applies = score >= pack.min_recognition || matched_title.is_some();
        if !applies {
            continue;
        }
        let effects = pack.effects_for(matched_title.map(|t| t.id.as_str()));
        let matching_reasons = |effect: Effect| -> Vec<String> {
            pack.hazards
                .iter()
                .filter(|h| {
                    h.effect == effect
                        && h.titles
                            .iter()
                            .any(|t| t == "*" || matched_title.is_some_and(|m| m.id == *t))
                })
                .map(|h| format!("{} ({}): {}", pack.id, h.id, h.reason))
                .collect()
        };
        if effects.contains(&Effect::RefuseAll) && status.refusal.is_none() {
            let details = matching_reasons(Effect::RefuseAll);
            status.refusal = Some(if details.is_empty() {
                format!(
                    "engine pack '{}' refuses all operations for '{}'",
                    pack.id, exe_name
                )
            } else {
                format!(
                    "engine pack '{}' refuses all operations: {}",
                    pack.id,
                    details.join("; ")
                )
            });
        } else if effects.contains(&Effect::RefuseDiscoveryProbes) && status.refusal.is_none() {
            let details = matching_reasons(Effect::RefuseDiscoveryProbes);
            status.refusal = Some(if matched_title.is_none() {
                format!(
                    "engine pack '{}' recognises this installation but does not list '{}' in its titles; live probes and in-memory harvests are refused by default",
                    pack.id, exe_name
                )
            } else if details.is_empty() {
                format!(
                    "engine pack '{}' forbids live discovery probes and in-memory harvests for '{}'",
                    pack.id, exe_name
                )
            } else {
                format!(
                    "engine pack '{}' forbids live discovery probes and in-memory harvests: {}",
                    pack.id,
                    details.join("; ")
                )
            });
        }
        if effects.contains(&Effect::RequireFirewallBlock) {
            for msg in matching_reasons(Effect::RequireFirewallBlock) {
                if !status.firewall_warnings.contains(&msg) {
                    status.firewall_warnings.push(msg);
                }
            }
        }
        if effects.contains(&Effect::Warn) {
            for msg in matching_reasons(Effect::Warn) {
                if !status.warnings.contains(&msg) {
                    status.warnings.push(msg);
                }
            }
        }
    }
    status
}

/// Computes an auto-managed private project path `<Projects>/<game-slug>-<sha8>` and measured build SHA-256
/// from already-loaded executable bytes.
pub(crate) fn managed_destination_for_exe_bytes(
    exe: &Path,
    bytes: Option<&[u8]>,
) -> (String, Option<String>) {
    let slug = slug_for_exe(exe);
    let sha = bytes.map(sledgehammer_discover::naming::file_sha256);
    let folder = match sha.as_deref().and_then(|h| h.get(..8)) {
        Some(short) => format!("{slug}-{short}"),
        None => slug,
    };
    (destination(&folder), sha)
}

/// Computes an auto-managed private project path `<Projects>/<game-slug>-<sha8>` and measured build SHA-256.
#[cfg(test)]
pub(crate) fn managed_destination_for_exe(exe: &Path) -> (String, Option<String>) {
    let bytes = fs::read(exe).ok();
    managed_destination_for_exe_bytes(exe, bytes.as_deref())
}

fn known_pack_paths() -> Vec<PathBuf> {
    let mut paths = std::collections::BTreeSet::new();
    for profile in profiles::catalog().into_iter().flatten() {
        if let Some(p) = profile.engine_pack {
            paths.insert(p);
        }
    }
    let mut candidate_dirs = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidate_dirs.push(dir.join("packs"));
            if let Some(parent) = dir.parent().and_then(Path::parent) {
                candidate_dirs.push(parent.join("packs"));
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidate_dirs.push(cwd.join("packs"));
    }
    for dir in candidate_dirs {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.take(64).flatten() {
                let p = entry.path();
                if p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                    && p.is_file()
                {
                    paths.insert(p);
                }
            }
        }
    }
    paths.into_iter().collect()
}

fn collect_install_names(root: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut queue = std::collections::VecDeque::from([(root.to_path_buf(), 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        if names.len() >= 256 {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.take(128).flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            names.push(name);
            if names.len() >= 256 {
                break;
            }
            if depth < 2
                && fs::symlink_metadata(&path)
                    .is_ok_and(|m| m.is_dir() && !sledgehammer_discover::inventory::linked(&m))
            {
                queue.push_back((path, depth + 1));
            }
        }
    }
    names
}

/// Suggests an engine family from the selected EXE and surrounding install clues without
/// silently overwriting user settings or coupling the suggestion to the measured build hash.
pub(crate) fn detect_engine_hint(exe: &Path, install_dir: Option<&Path>) -> Option<EngineHint> {
    let search_root = infer_search_root(exe, install_dir)?;
    engine_hint_at(exe, &search_root)
}

fn engine_hint_at(exe: &Path, search_root: &Path) -> Option<EngineHint> {
    let exe_name = exe.file_name()?.to_string_lossy().into_owned();
    let install_names = collect_install_names(search_root);
    let lower_names: Vec<String> = install_names
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    // 1. Check installed/local engine packs first so pack title/suffix clues and hazards stay accurate.
    for pack_path in known_pack_paths() {
        let Ok(bytes) = offline::read_private_input(&pack_path) else {
            continue;
        };
        let Ok(pack) = Pack::parse(&bytes) else {
            continue;
        };
        let mut clues = Vec::new();
        let matched_title = pack
            .titles
            .iter()
            .find(|t| !t.exe.is_empty() && t.exe.eq_ignore_ascii_case(&exe_name));
        if matched_title.is_some() {
            clues.push(exe_name.clone());
        }
        for sig in &pack.recognise {
            if let sledgehammer_discover::engine_pack::pack::Signal::InstallFile {
                suffix, ..
            } = sig
            {
                let suf = suffix.to_ascii_lowercase();
                if lower_names.iter().any(|n| n.ends_with(&suf)) {
                    let label = format!("*{suffix}");
                    if !clues.contains(&label) {
                        clues.push(label);
                    }
                }
            }
        }
        if !clues.is_empty() {
            let refuses_probes = pack.hazards.iter().any(|h| {
                matches!(h.effect, Effect::RefuseAll | Effect::RefuseDiscoveryProbes)
                    && matched_title.is_none_or(|t| {
                        h.titles.is_empty() || h.titles.iter().any(|id| id == &t.id)
                    })
            }) || matched_title.is_none();
            let refusal_note = refuses_probes.then(|| {
                "Engine pack declares live discovery probe refusal or unlisted title; Offline Discovery stays available.".to_owned()
            });
            return Some(EngineHint {
                label: pack.id.clone(),
                pack_id: pack.id,
                pack_path: Some(pack_path),
                matched_clues: clues,
                refuses_probes,
                refusal_note,
            });
        }
    }

    // 2. Fallback well-known engine-family file clues (informational suggestion only).
    if lower_names.iter().any(|n| n.ends_with(".archive")) {
        return Some(EngineHint {
            pack_id: "redengine4".into(),
            label: "REDengine 4".into(),
            pack_path: None,
            matched_clues: vec![exe_name, "*.archive files".into()],
            refuses_probes: false,
            refusal_note: None,
        });
    }
    if lower_names
        .iter()
        .any(|n| n == "unityplayer.dll" || n == "gameassembly.dll")
    {
        let mut clues = vec![exe_name];
        if lower_names.iter().any(|n| n == "unityplayer.dll") {
            clues.push("UnityPlayer.dll".into());
        }
        if lower_names.iter().any(|n| n == "gameassembly.dll") {
            clues.push("GameAssembly.dll (IL2CPP)".into());
        }
        return Some(EngineHint {
            pack_id: "unity".into(),
            label: "Unity".into(),
            pack_path: None,
            matched_clues: clues,
            refuses_probes: false,
            refusal_note: None,
        });
    }
    if lower_names.iter().any(|n| n.ends_with(".pak"))
        && lower_names
            .iter()
            .any(|n| n.contains("unreal") || n == "engine")
    {
        return Some(EngineHint {
            pack_id: "unreal".into(),
            label: "Unreal Engine".into(),
            pack_path: None,
            matched_clues: vec![exe_name, "*.pak + Engine folder".into()],
            refuses_probes: false,
            refusal_note: None,
        });
    }
    None
}

/// Finds existing saved projects under `root` matching the same EXE basename with a different build hash.
pub(crate) fn find_prior_projects_in(
    root: &Path,
    exe_name: &str,
    current_sha256: Option<&str>,
) -> Vec<PriorProject> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(root) else {
        return found;
    };
    for entry in entries.take(64).flatten() {
        let dir = entry.path();
        if !dir.is_dir() || !dir.join("project.json").is_file() {
            continue;
        }
        let Ok(project) = Project::open(&dir) else {
            continue;
        };
        if current_sha256.is_some_and(|sha| sha.eq_ignore_ascii_case(&project.main_sha256)) {
            continue;
        }
        if has_main(&project, exe_name) {
            let short = project
                .main_sha256
                .get(..8)
                .unwrap_or(&project.main_sha256)
                .to_owned();
            found.push(PriorProject {
                dir,
                exe: exe_name.to_owned(),
                build_short: short,
            });
        }
    }
    found.sort_by(|a, b| a.dir.cmp(&b.dir));
    found
}

pub(crate) fn find_prior_projects(
    exe_name: &str,
    current_sha256: Option<&str>,
) -> Vec<PriorProject> {
    projects_root()
        .map(|root| find_prior_projects_in(&root, exe_name, current_sha256))
        .unwrap_or_default()
}

pub(super) const MISSING_PAIR: &str =
    "This profile needs both files. Reopen its manifest or choose Custom project for other inputs.";
fn validate_context(f: &Form) -> Result<(usize, usize), String> {
    if f.missing_pair() {
        return Err(MISSING_PAIR.into());
    }
    let read = |file: &Path, index: usize| {
        let bytes = offline::read_private_input(file).map_err(|_| {
            format!(
                "Cannot read {}. Choose an accessible JSON file up to 16 MiB.",
                file.display()
            )
        })?;
        if let Some(profile) = &f.profile {
            if !profile.pins.as_ref().is_some_and(|pair| {
                pair[index] == sledgehammer_discover::naming::file_sha256(&bytes)
            }) {
                return Err("Selected files differ from the framework profile. Reopen its manifest or use Custom.".to_string());
            }
        }
        Ok::<_, String>(bytes)
    };
    let d = path(&f.directions)
        .map(|file| {
            Directions::parse(&read(&file, 1)?).map_err(|e| format!("Invalid run directions. {e}"))
        })
        .transpose()?;
    let pack = path(&f.pack)
        .map(|file| Pack::parse(&read(&file, 0)?).map_err(|e| format!("Invalid engine pack. {e}")))
        .transpose()?;
    if let (Some(d), Some(pack)) = (&d, &pack) {
        d.check_pack(pack)?;
    }
    let counts = d.as_ref().map_or((0, 0), |d| {
        (
            d.wishes.len(),
            d.wishes.iter().filter(|w| w.action.is_none()).count(),
        )
    });
    if let Some(p) = &f.profile {
        if d.is_some() != pack.is_some()
            || d.is_some_and(|d| {
                !p.game.is_empty() && d.game.title != p.game
                    || !d.game.exe.eq_ignore_ascii_case(&p.exe)
            })
            || pack.is_some_and(|pack| {
                !pack.titles.iter().any(|t| {
                    (p.game.is_empty() || t.id == p.game)
                        && (t.exe.eq_ignore_ascii_case(&p.exe)
                            || (p.provisional && t.exe.is_empty()))
                })
            })
        {
            return Err(format!(
                "Choose matching directions and engine pack for {}.",
                p.exe
            ));
        }
    } else if let (Some(d), Some(exe)) = (d, path(&f.exe)) {
        if !named(&exe, &d.game.exe) {
            return Err(format!("These directions expect {}.", d.game.exe));
        }
    }
    Ok(counts)
}
fn named(file: &Path, name: &str) -> bool {
    file.file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(name))
}
fn compatible_pins(report: &Value, profile: &Profile) -> bool {
    let Ok(Some(binding)) = Binding::read(&report["offline_run"]) else {
        return false;
    };
    if !binding.accepts(profile) {
        return false;
    }
    match binding {
        Binding::Guided(_) => true,
        Binding::Legacy(_) => binding
            .matching(profiles::catalog(), &profile.exe)
            .is_some_and(|other| {
                other.slug == profile.slug && other.framework_id == profile.framework_id
            }),
    }
}
fn matching_project(dir: &Path, profile: &Profile) -> bool {
    let Ok(project) = Project::open(dir) else {
        return false;
    };
    crate::imports::checker::indexed(&project, &profile.exe)
        && matches!(crate::data::manifest(dir,&project),Ok(Some((_,report,_))) if compatible_pins(&report,profile))
}
fn has_main(project: &Project, exe: &str) -> bool {
    project.sources.iter().any(|s| {
        s.sha256.as_ref() == Some(&project.main_sha256) && named(Path::new(&s.locator), exe)
    })
}
fn check_file(file: &Path, profile: Option<&Profile>) -> Result<u64, String> {
    if let Some(p) = profile {
        if !named(file, &p.exe) {
            return Err(format!("Choose {} for {}.", p.exe, p.title));
        }
    }
    if !file
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err("Choose the game's .exe file.".into());
    }
    let meta = fs::symlink_metadata(file).map_err(|_| "Choose an accessible game executable.")?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > IndexOptions::default().max_bytes {
        return Err("Choose a regular, nonempty executable up to 512 MiB.".into());
    }
    Ok(meta.len())
}
fn build(
    profile: Option<Profile>,
    kind: &'static str,
    game: Option<&Path>,
) -> Result<Setup, String> {
    build_with_suggestion(profile, kind, game, None, Profile::suggested_exe)
}
fn build_with_suggestion(
    profile: Option<Profile>,
    kind: &'static str,
    game: Option<&Path>,
    install: Option<&Path>,
    suggest: impl FnOnce(&Profile) -> Option<PathBuf>,
) -> Result<Setup, String> {
    let mut form = Form {
        out: destination(profile.as_ref().map_or("custom", |p| p.slug.as_str())),
        exe_only: profile.is_some() || game.is_some(),
        from_framework: kind == "framework",
        profile,
        ..Default::default()
    };
    let mut selected = game.map(Path::to_owned);
    if let Some(p) = &form.profile {
        if selected.is_none() {
            selected = suggest(p);
        }
        if let (Some(d), Some(pack)) = (&p.directions, &p.engine_pack) {
            form.directions = d.display().to_string();
            form.pack = pack.display().to_string();
            form.counts = p.counts;
            form.framework = Some(p.root.clone());
        }
        form.missing_companion = p.check && !p.companion_available();
        form.existing = path(&form.out)
            .filter(|dir| dir.join("project.json").is_file() && matching_project(dir, p));
    }
    if let Some(file) = selected {
        match check_file(&file, form.profile.as_ref()) {
            Ok(size) => form.size = Some(size),
            Err(_) if game.is_none() => {
                form.invalid_suggestion = true;
                return Ok(Setup { form, kind });
            }
            Err(reason) => return Err(reason),
        }
        form.exe = file.display().to_string();
        let parent = file.parent().ok_or("Choose a file inside a game folder.")?;
        form.install = install.map(Path::to_owned);
        form.handoff = install.and_then(|root| {
            super::FolderHandoff::new(
                root,
                &file,
                env::current_exe().ok()?.parent()?,
                &projects_root()?.join("games"),
            )
        });
        form.root = install.unwrap_or(parent).display().to_string();
        let exe_bytes =
            offline::read_private_input_with_limit(&file, IndexOptions::default().max_bytes).ok();
        let (managed_out, exe_sha) = managed_destination_for_exe_bytes(&file, exe_bytes.as_deref());
        if form.profile.is_none() {
            if !managed_out.is_empty() {
                form.out = managed_out;
                if let Some(dir) = path(&form.out) {
                    if dir.join("project.json").is_file() {
                        if let Ok(existing_proj) = Project::open(&dir) {
                            if exe_sha
                                .as_deref()
                                .is_some_and(|h| existing_proj.main_sha256.eq_ignore_ascii_case(h))
                            {
                                form.existing = Some(dir);
                            }
                        }
                    }
                }
            }
            form.engine_hint = match install {
                Some(root) => engine_hint_at(&file, root),
                None => detect_engine_hint(&file, Some(parent)),
            };
        }
        form.disk_code = exe_bytes.as_deref().and_then(disk_code_from_bytes);
        form.harvest_hazards = inspect_harvest_hazards(
            &file,
            install,
            path(&form.pack).as_deref(),
            exe_bytes.as_deref(),
        );
        if let Some(exe_name) = file.file_name().and_then(|n| n.to_str()) {
            form.prior_projects = find_prior_projects(exe_name, exe_sha.as_deref());
        }
    }
    Ok(Setup { form, kind })
}
fn choose(mut options: Vec<Setup>) -> Result<Route, String> {
    match options.len() {
        0 => Err("No matching profile.".into()),
        1 => Ok(Route::Setup(Box::new(options.remove(0)))),
        _ => Ok(Route::Choices(options)),
    }
}
pub fn cards() -> Vec<Result<Value, String>> {
    profiles::catalog()
        .into_iter()
        .map(|entry| Ok(describe_setup(&build(Some(entry?), "game", None)?)))
        .collect()
}
pub fn preset(slug: &str) -> Result<Route, String> {
    if slug == "custom" {
        return choose(vec![build(None, "custom", None)?]);
    }
    let p=profiles::catalog().into_iter().flatten().find(|p|p.slug==slug)
        .ok_or("Unknown or ambiguous profile. Check the framework manifests or open a framework directory.")?;
    choose(vec![build(Some(p), "game", None)?])
}

fn resembles_project(root: &Path, manifest: &Path) -> bool {
    if root.join(".sledgehammer-project").exists() {
        return true;
    }
    if let Ok(bytes) = offline::read_private_input_with_limit(manifest, 4096) {
        if let Ok(header) = serde_json::from_slice::<Value>(&bytes) {
            if header["reader"] == "disk-v1"
                || (header.get("main_sha256").is_some() && header.get("revision").is_some())
            {
                return true;
            }
        } else if bytes
            .windows(b"\"disk-v1\"".len())
            .any(|w| w == b"\"disk-v1\"")
        {
            return true;
        }
    }
    let revisions = root.join("revisions");
    // Do not enumerate directories redirected by a symlink or a Windows junction.
    let plain_directory = |path: &Path| {
        fs::symlink_metadata(path).is_ok_and(|meta| {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if meta.file_attributes() & 0x400 != 0 {
                    return false;
                }
            }
            meta.is_dir()
        })
    };
    if !plain_directory(root) || !plain_directory(&revisions) {
        return false;
    }
    fs::read_dir(revisions).is_ok_and(|entries| {
        entries.take(128).flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(sledgehammer_scan::is_valid_sha256)
                && sledgehammer_discover::inventory::open_file(
                    root,
                    &Path::new("revisions")
                        .join(entry.file_name())
                        .join("sources.jsonl"),
                )
                .is_ok()
        })
    })
}
pub fn classify(input: &Path) -> Result<Route, String> {
    classify_drop(input, None)
}
pub fn classify_drop(input: &Path, active: Option<Profile>) -> Result<Route, String> {
    classify_with(input, active, profiles::catalog)
}
fn classify_with(
    input: &Path,
    active: Option<Profile>,
    catalog: impl FnOnce() -> Vec<Result<Profile, String>>,
) -> Result<Route, String> {
    let absolute = std::path::absolute(input).map_err(|_| "Choose a valid local path.")?;
    let input = absolute.as_path();
    let explicit = input.is_file() && named(input, "project.json");
    let root = if explicit || (input.is_file() && named(input, profiles::MANIFEST)) {
        input.parent().ok_or("Choose the project folder.")?
    } else {
        input
    };
    if root.is_dir() {
        let manifest = root.join("project.json");
        if manifest.exists() {
            match Project::open(root) {
                Ok(_) => return Ok(Route::Project(root.to_owned())),
                Err(e) if resembles_project(root, &manifest) => {
                    return Err(format!(
                        "Cannot open the saved Sledgehammer project. Check its manifest and revisions. {e}"
                    ));
                }
                Err(_) if explicit => {
                    return Err(
                        "Desktop could not identify this project.json as a saved Sledgehammer project. Choose the framework directory or game folder.".into(),
                    );
                }
                // Another application's manifest does not identify this directory.
                Err(_) => {}
            }
        }
        let marker = root.join(".sledgehammer-project");
        if marker.exists() {
            if offline::read_private_input_with_limit(&marker, 1).as_deref() != Ok(b"1") {
                return Err("Invalid project marker. Choose another project folder.".into());
            }
            let form = Form {
                interrupted: true,
                out: root.display().to_string(),
                exe_only: true,
                ..Default::default()
            };
            return Ok(Route::Setup(Box::new(Setup {
                form,
                kind: "interrupted",
            })));
        }
        if root
            .join(profiles::MANIFEST)
            .try_exists()
            .map_err(|_| "Cannot inspect the framework manifest.")?
        {
            return choose(
                profiles::load(root)?
                    .into_iter()
                    .map(|p| build(Some(p), "framework", None))
                    .collect::<Result<_, _>>()?,
            );
        }
    }
    // An opened checkout need not be installed. Its game takes precedence only
    // after saved projects and explicit framework manifests have been handled.
    if let Some(profile) = active {
        let folder = input.is_dir();
        if matches_input(input, folder, &profile.exe) {
            return match_game(input, std::iter::once(profile));
        }
        if profile
            .exclude_exes
            .iter()
            .any(|name| matches_input(input, folder, name))
        {
            return Err(format!(
                "This is a launcher. Choose {} for {}.",
                profile.exe, profile.title
            ));
        }
        if folder {
            return Err(format!(
                "Choose the folder containing {} for this setup. Open another game separately.",
                profile.exe
            ));
        }
    }
    match_game(input, catalog().into_iter().flatten())
}

fn matches_input(input: &Path, folder: bool, name: &str) -> bool {
    if folder {
        input.join(name).is_file()
    } else {
        named(input, name)
    }
}

fn match_game(input: &Path, profiles: impl Iterator<Item = Profile>) -> Result<Route, String> {
    let folder = input.is_dir();
    let is_exe = input.is_file()
        && input
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"));
    let mut options = Vec::new();
    let mut launcher = None;
    let mut excluded = std::collections::BTreeSet::new();
    let mut invalid = None;
    for p in profiles {
        if folder {
            excluded.extend(p.exclude_exes.iter().map(|name| name.to_ascii_lowercase()));
        }
        if p.exclude_exes
            .iter()
            .any(|name| matches_input(input, folder, name))
        {
            launcher = Some(format!(
                "This is a launcher. Choose {} for {}.",
                p.exe, p.title
            ));
        }
        let file = if folder {
            input.join(&p.exe)
        } else {
            input.to_owned()
        };
        if (folder && file.is_file()) || (is_exe && named(input, &p.exe)) {
            match build(Some(p), "game", Some(&file)) {
                Ok(setup) => options.push(setup),
                Err(reason) => invalid = Some(format!("{}: {reason}", file.display())),
            }
        }
    }
    if !options.is_empty() {
        return choose(options);
    }
    if let Some(message) = invalid {
        return Err(message);
    }
    if folder {
        return unregistered_folder(input, &excluded, launcher);
    }
    if let Some(message) = launcher {
        return Err(message);
    }
    if is_exe {
        return choose(vec![build(None, "custom", Some(input))?]);
    }
    Err("Choose a saved project, a framework directory with sledgehammer.toml, or a game executable. For other folders, choose Custom project.".into())
}

fn unregistered_folder(
    root: &Path,
    excluded: &std::collections::BTreeSet<String>,
    launcher: Option<String>,
) -> Result<Route, String> {
    use sledgehammer_discover::inventory::{game_selection, scan};
    // No output exists yet. The parent is outside the traversal and cannot
    // accidentally hide a candidate inside the installation.
    let parent = root
        .parent()
        .ok_or("Choose a game folder inside the drive.")?;
    if root
        .canonicalize()
        .map_err(|_| "Cannot open the game folder.")?
        .parent()
        .is_none()
    {
        return Err("Choose a game folder inside the drive.".into());
    }
    let mut entries = scan(root, parent)?;
    entries.retain(|entry| {
        !entry
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| excluded.contains(&name.to_ascii_lowercase()))
    });
    let selection = game_selection(root, &entries, None)?;
    let Some(relative) = selection.selected else {
        if selection.candidates.is_empty() {
            return Err(launcher.unwrap_or_else(|| "No compatible x64 executable found. Choose the game installation folder or open the game executable directly.".into()));
        }
        if selection.candidates.len() == 1 {
            return Err(format!(
                "{} looks like a helper. Open the game executable directly.",
                selection.candidates[0].path.display()
            ));
        }
        return executable_choices(root, selection.candidates.into_iter().map(|c| c.path));
    };
    selected_executable(root, &relative)
}

// Setup and AI handoff require UTF-8. Skip unsupported paths without
// converting a remaining candidate (possibly a helper) into an automatic pick.
fn executable_choices(
    root: &Path,
    paths: impl IntoIterator<Item = PathBuf>,
) -> Result<Route, String> {
    let choices: Vec<_> = paths
        .into_iter()
        .filter_map(|path| path.into_os_string().into_string().ok())
        .map(|exe| Setup {
            kind: "executable-choice",
            form: Form {
                install: Some(root.to_owned()),
                exe,
                ..Default::default()
            },
        })
        .collect();
    if choices.is_empty() {
        return Err("No executable has a supported UTF-8 path. Choose another game folder.".into());
    }
    Ok(Route::Choices(choices))
}

pub fn selected_executable(root: &Path, relative: &Path) -> Result<Route, String> {
    sledgehammer_discover::inventory::open_file(root, relative).map_err(|e| e.to_string())?;
    let exe = root.join(relative);
    let setup = build_with_suggestion(
        None,
        "custom",
        Some(&exe),
        Some(root),
        Profile::suggested_exe,
    )?;
    choose(vec![setup])
}

pub fn describe(route: &Route) -> Value {
    match route {
        Route::Project(dir) => {
            json!({
                "kind": "project",
                "title": "Saved project",
                "destination": dir,
                "ready": true,
                "next": "Open saved report."
            })
        }
        Route::Choices(options)
            if options
                .first()
                .is_some_and(|s| s.executable_choice().is_some()) =>
        {
            json!({
                "kind":"needs_exe", "ready":false,
                "candidate_count":options.len(),
                "candidates":options.iter().take(8).map(Setup::choice_label).collect::<Vec<_>>(),
                "next":"Choose an executable in Desktop to review setup."
            })
        }
        Route::Choices(options) => json!({
            "kind":"choices", "ready":false,
            "profiles":options.iter().map(describe_setup).collect::<Vec<_>>(),
            "next":"Choose a profile for this input."
        }),
        Route::Setup(s) => describe_setup(s),
    }
}
fn describe_setup(s: &Setup) -> Value {
    let f = &s.form;
    let profile = f.profile.as_ref();
    let exe = path(&f.exe)
        .and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_else(|| profile.map_or("", |p| p.exe.as_str()).into());
    let next = if s.kind == "interrupted" {
        "Choose the original game file and explicitly select Resume."
    } else if f.existing.is_some() {
        "Open the saved project or select Resume."
    } else if f.missing_pair() {
        MISSING_PAIR
    } else if profile.is_none() && !f.exe_only && f.root.is_empty() {
        "Choose an input folder or select EXE only."
    } else if (f.exe_only || profile.is_some()) && f.exe.is_empty() {
        "Choose the installed game executable."
    } else if f.out.is_empty() {
        "Choose a private project folder."
    } else {
        "Review the destination and start the offline run."
    };
    json!({
        "kind": s.kind,
        "title": profile.map_or("Custom setup", |p| p.title.as_str()),
        "exe": exe,
        "size_bytes": f.size,
        "destination": f.out,
        "context": f.framework.is_some(),
        "missing_companion": f.missing_companion,
        "missing_pair": f.missing_pair(),
        "requests": f.counts.0,
        "unscripted": f.counts.1,
        "provisional": profile.is_some_and(|p|p.provisional),
        "slug": profile.map_or("custom", |p|p.slug.as_str()),
        "framework_id": profile.map(|p|&p.framework_id),
        "framework_name": profile.map(|p|&p.framework_name),
        "mode": profile.map(|p|&p.mode),
        "theme": profile.map(|p|&p.theme),
        "installed": profile.is_some_and(|p|p.installed),
        "check": profile.is_some_and(|p|p.check),
        "diagnostics": profile.is_some_and(|p|p.diagnostics),
        "sync": profile.and_then(|p| p.sync.as_ref()).map(|sync| json!({
            "protocol": sync.protocol,
            "library": sync.library,
            "table_path": sync.table_path,
            "requirements": sync.requirements,
            "branch_prefix": sync.branch_prefix,
        })),
        "scope": if f.exe_only { "exe-only" } else { "folder" },
        "ready": !f.interrupted && f.options().is_ok(),
        "next": next,
        "existing_project": f.existing
    })
}

pub(super) fn resolved(dir: &Path) -> Result<PathBuf, String> {
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Choose a folder without '..' components.".into());
    }
    let mut base = std::path::absolute(dir).map_err(|_| "Choose a valid local folder.")?;
    let mut tail = Vec::new();
    while !base
        .try_exists()
        .map_err(|_| "Cannot access this folder.")?
    {
        tail.push(base.file_name().ok_or("Invalid folder.")?.to_owned());
        base.pop();
    }
    if !base.is_dir() {
        return Err("Choose a directory, not a file.".into());
    }
    let mut real = base
        .canonicalize()
        .map_err(|_| "Choose an accessible folder.")?;
    real.extend(tail.into_iter().rev());
    Ok(real)
}
/// Enforces hazards across the explicitly selected pack (if any) AND every engine pack
/// Desktop knows (profiles + `packs/*.json`).
///
/// * `refuse_all` always stops the run — a project without a pack cannot bypass it.
/// * `refuse_discovery_probes` (and unlisted titles of a recognizing pack) stops any run
///   that attaches `--harvest` or `--live-registries`, while leaving offline disk-only
///   indexing available.
/// * Harvest and live-registry inputs are also verified against the selected EXE build
///   SHA-256 and merged into `evaluate_hazards` so packed binaries cannot evade pack
///   recognition signals that only appear in memory.
fn check_pack_hazards_and_harvest(_f: &Form, o: &offline::Options) -> Result<(), String> {
    const MAX_LIVE_REG_BYTES: u64 = 64 << 20;
    let uses_harvest = o.index.harvest.is_some() || o.live_registries.is_some();
    let packs = collect_all_packs(o.engine_pack.as_deref())?;
    if !uses_harvest && packs.is_empty() {
        return Ok(());
    }
    let exe = match &o.index.exe {
        Some(exe) => exe.clone(),
        None => {
            use sledgehammer_discover::inventory::{scan, select_exe};
            match scan(&o.root, &o.out).and_then(|e| select_exe(&o.root, &e, None)) {
                Ok(exe) => exe,
                Err(e) if uses_harvest => return Err(e),
                Err(_) => return Ok(()),
            }
        }
    };
    let file = o.root.join(&exe);
    let bytes = offline::read_private_input_with_limit(&file, o.index.max_bytes)?;
    let exe_sha = sledgehammer_discover::naming::file_sha256(&bytes);

    let parsed_harvest = if let Some(ref harvest_path) = o.index.harvest {
        let h_bytes = offline::read_private_input_with_limit(harvest_path, MAX_HARVEST_BYTES)
            .map_err(|e| format!("Cannot read in-memory harvest file: {e}"))?;
        let harvest: Harvest = serde_json::from_slice(&h_bytes)
            .map_err(|e| format!("Invalid in-memory harvest JSON: {e}"))?;
        harvest
            .check(&exe_sha)
            .map_err(|e| format!("In-memory harvest does not match this executable build: {e}"))?;
        Some(harvest)
    } else {
        None
    };

    if let Some(ref reg_path) = o.live_registries {
        let r_bytes = offline::read_private_input_with_limit(reg_path, MAX_LIVE_REG_BYTES)
            .map_err(|e| format!("Cannot read live registries file: {e}"))?;
        let reg: LiveRegistriesReport = serde_json::from_slice(&r_bytes)
            .map_err(|e| format!("Invalid live registries JSON: {e}"))?;
        if reg.schema != LIVE_REGISTRIES_SCHEMA {
            return Err(format!(
                "Unsupported live registries schema '{}' (expected '{}').",
                reg.schema, LIVE_REGISTRIES_SCHEMA
            ));
        }
        reg.validate_for(&exe_sha)
            .map_err(|e| format!("Live registries do not match this executable build: {e}"))?;
    }

    if packs.is_empty() {
        return Ok(());
    }
    check_hazards_by(
        &packs,
        &bytes,
        parsed_harvest.as_ref().map(|h| &h.catalog),
        &o.root,
        &file.file_name().unwrap_or_default().to_string_lossy(),
        uses_harvest,
    )
}

fn check_hazards_by(
    packs: &[Pack],
    bytes: &[u8],
    harvest_catalog: Option<&catalog::Catalog>,
    root: &Path,
    name: &str,
    uses_harvest: bool,
) -> Result<(), String> {
    let Ok(image) = sledgehammer_scan::PeImage::from_file_bytes(bytes) else {
        return Ok(());
    };
    let disk_catalog = if packs_need_disk_catalog(packs) {
        catalog::harvest(&image)
    } else {
        empty_catalog()
    };
    let install_root = root.is_dir().then_some(root);
    let (_, verdict) = evaluate_hazards(
        bytes,
        &image,
        &disk_catalog,
        harvest_catalog,
        install_root,
        packs,
        name,
        None,
    )?;
    verdict.check_offline()?;
    if uses_harvest {
        verdict.check_live_or_harvest()?;
    }
    Ok(())
}

#[cfg(test)]
fn refuse_all_by(packs: &[Pack], bytes: &[u8], root: &Path, name: &str) -> Result<(), String> {
    check_hazards_by(packs, bytes, None, root, name, false)
}
pub(super) fn preflight(f: &Form, o: &mut offline::Options) -> Result<(), String> {
    let root = resolved(&o.root)?;
    let out = resolved(&o.out)?;
    if let Some(p) = &f.profile {
        let exe = o
            .index
            .exe
            .as_deref()
            .ok_or("Choose the game executable.")?;
        if exe.parent() != Some(o.root.as_path()) {
            return Err("Use the selected executable's folder as the input folder.".into());
        }
        let framework = resolved(&p.root)?;
        if [&root, &out]
            .iter()
            .any(|dir| dir.starts_with(&framework) || framework.starts_with(dir))
        {
            return Err(
                "Keep the game, framework and private project in separate directories.".into(),
            );
        }
        let current = profiles::load(&p.root)?
            .into_iter()
            .find(|item| item.slug == p.slug);
        let mut expected = p.clone();
        expected.installed = false;
        if current.as_ref() != Some(&expected) {
            return Err("The framework changed. Reopen its manifest before continuing.".into());
        }
    }
    for file in [&o.directions, &o.engine_pack].into_iter().flatten() {
        let parent = file.parent().ok_or("Choose a local profile file.")?;
        let framework = if named(parent, "engine-packs") || named(parent, "run-directions") {
            parent.parent().unwrap_or(parent)
        } else {
            parent
        };
        let framework = resolved(framework)?;
        if [&root, &out]
            .iter()
            .any(|dir| dir.starts_with(&framework) || framework.starts_with(dir))
        {
            return Err("Keep the framework, game and private project in separate folders.".into());
        }
    }
    if out.starts_with(&root) || root.starts_with(&out) {
        return Err("Keep the game and private project in separate folders.".into());
    }
    validate_context(f)?;
    check_pack_hazards_and_harvest(f, o)?;
    let saved = out.join("project.json").is_file();
    if f.existing.is_some() && !saved {
        return Err("The saved project moved. Reopen it or choose a new folder.".into());
    }
    if (out.join(".sledgehammer-project").exists() || saved) && !o.resume {
        return Err("This project already exists. Select Resume or choose an empty folder.".into());
    }
    if saved && !o.index.exe_only && o.index.exe.is_none() {
        // Resolve and pin only for an explicitly requested full-folder resume.
        use sledgehammer_discover::inventory::{scan, select_exe};
        let entries = scan(&o.root, &o.out)?;
        o.index.exe = Some(select_exe(&o.root, &entries, None)?);
    }
    if let Some(exe) = &o.index.exe {
        let file = o.root.join(exe);
        let size = check_file(&file, f.profile.as_ref())?;
        if f.size.is_some_and(|n| n != size) {
            return Err("The game file changed. Select it again.".into());
        }
        if f.exe_only || f.profile.is_some() || saved {
            let bytes = offline::read_private_input_with_limit(&file, o.index.max_bytes)?;
            if saved {
                let project = Project::open(&out)
                    .map_err(|_| "Cannot verify the saved project. Choose a new project folder.")?;
                if let Some(report) = crate::data::resume_manifest(&out, &project)? {
                    let compatible = match &f.profile {
                        Some(profile) => compatible_pins(&report, profile),
                        None => report["offline_run"].get("framework").is_none(),
                    };
                    if !compatible {
                        return Err("The saved project uses different framework inputs or a different profile. Reopen the original profile or choose a new project folder.".into());
                    }
                }
                if !has_main(
                    &project,
                    &file.file_name().unwrap_or_default().to_string_lossy(),
                ) || sledgehammer_discover::naming::file_sha256(&bytes) != project.main_sha256
                {
                    return Err("This executable differs from the saved build. Select the original file or choose a new project folder for this build.".into());
                }
            }
            sledgehammer_scan::PeImage::from_file_bytes(&bytes)
                .map_err(|_| "Choose a valid Windows game executable.")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn demo(id: &str) -> Profile {
        Profile {
            slug: id.into(),
            framework_id: "sample".into(),
            framework_name: "Sample".into(),
            exe: format!("{id}.exe"),
            title: id.into(),
            exclude_exes: vec!["Launch.exe".into()],
            ..Default::default()
        }
    }
    fn installation(root: &Path) -> Result<Route, String> {
        classify_with(root, None, || vec![Ok(demo("demo"))])
    }
    #[test]
    fn checkout_profile_handles_folder_drops_without_a_catalog() {
        let tmp = tempfile::tempdir().unwrap();
        let source = tmp.path().join("source");
        let game = tmp.path().join("game");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&game).unwrap();
        let manifest = source.join(profiles::MANIFEST);
        fs::write(
            &manifest,
            r#"schema=1
id="external"
name="Studio"
[[profiles]]
id="third"
title="Sample"
exe="Sample.exe"
exclude_exes=["Launch.exe"]
"#,
        )
        .unwrap();
        let Route::Setup(opened) = classify_with(&manifest, None, Vec::new).unwrap() else {
            panic!()
        };
        let mut runner = super::super::Runner::default();
        runner.configure(opened);
        runner.form.recordings = "keep".into();
        let active = runner.drop_profile().map(|p| *p);
        fs::write(game.join("Launch.exe"), b"fixture").unwrap();
        assert!(classify_with(&game, active.clone(), Vec::new)
            .err()
            .unwrap()
            .contains("launcher"));
        let file = game.join("Sample.exe");
        fs::write(&file, b"").unwrap();
        assert!(classify_with(&game, active.clone(), Vec::new).is_err());
        assert!(runner.form.exe.is_empty());
        fs::write(&file, b"fixture").unwrap();
        for path in [&game, &file] {
            let Route::Setup(next) = classify_with(path, active.clone(), || {
                panic!("active match must precede catalog")
            })
            .unwrap() else {
                panic!()
            };
            runner.configure_drop(next).unwrap();
            assert_eq!(runner.form.profile, active);
            assert_eq!(runner.form.exe, file.display().to_string());
            assert_eq!(runner.form.recordings, "keep");
        }
        fs::copy(manifest, game.join(profiles::MANIFEST)).unwrap();
        let Route::Setup(next) = classify_with(&game, active, Vec::new).unwrap() else {
            panic!()
        };
        assert_eq!(next.kind, "framework");
    }

    #[test]
    fn broken_suggestion_does_not_block_profile_selection() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("bad.exe");
        fs::write(&file, b"").unwrap();
        let bad = build_with_suggestion(Some(demo("bad")), "framework", None, None, |_| {
            Some(file.clone())
        })
        .unwrap();
        assert!(
            bad.form.invalid_suggestion
                && bad.form.exe.is_empty()
                && bad.form.root.is_empty()
                && bad.form.size.is_none()
        );
        assert!(build(Some(demo("bad")), "game", Some(&file)).is_err());
        let good = build(Some(demo("good")), "framework", None).unwrap();
        assert!(matches!(choose(vec![bad,good]),Ok(Route::Choices(v)) if v.len()==2));
    }
    #[test]
    fn broken_game_does_not_mask_valid_siblings() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(root.join("broken.exe"), b"").unwrap();
        let route = || match_game(root, ["broken", "first", "second"].into_iter().map(demo));
        let err = route().err().unwrap();
        assert!(err.contains("broken.exe") && err.contains("nonempty"));
        fs::write(root.join("first.exe"), b"fixture").unwrap();
        assert!(matches!(route(),Ok(Route::Setup(s)) if s.form.exe.ends_with("first.exe")));
        fs::write(root.join("second.exe"), b"fixture").unwrap();
        assert!(matches!(route(),Ok(Route::Choices(v)) if v.len()==2));
    }
    #[test]
    fn rejects_oversized_and_mismatched_files() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("demo.exe");
        fs::write(&file, b"fixture").unwrap();
        assert!(check_file(&file, Some(&demo("other"))).is_err());
        fs::File::create(&file)
            .unwrap()
            .set_len(IndexOptions::default().max_bytes + 1)
            .unwrap();
        assert!(classify(&file).is_err());
        assert!(preset("unknown").is_err());
    }
    #[test]
    fn nested_folder_keeps_install_boundary_and_profile_priority() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Example");
        let game = root.join("Example/Binaries/Win64/Example-Win64-Shipping.exe");
        fs::create_dir_all(game.parent().unwrap()).unwrap();
        let bytes = sledgehammer_scan::testing::call_graph_game().file;
        let launcher = root.join("Launch.exe");
        fs::write(&launcher, &bytes).unwrap();
        assert!(installation(&launcher).err().unwrap().contains("launcher"));
        assert!(installation(&root).err().unwrap().contains("launcher"));
        fs::write(&game, &bytes).unwrap();
        let Route::Setup(unregistered) = installation(&root).unwrap() else {
            panic!()
        };
        assert_eq!(path(&unregistered.form.exe).unwrap(), game);
        fs::write(root.join("Launcher.exe"), &bytes).unwrap();
        let Route::Setup(mut setup) = installation(&root).unwrap() else {
            panic!()
        };
        assert!(setup.form.exe_only && setup.form.profile.is_none());
        assert_eq!(path(&setup.form.exe).unwrap(), game);
        setup.form.existing = None;
        setup.form.out = root.join("reports").display().to_string();
        assert!(setup.form.options().is_err());
        setup.form.out = tmp.path().join("reports").display().to_string();
        let mut options = setup.form.options().unwrap();
        assert_eq!(options.root, root);
        preflight(&setup.form, &mut options).unwrap();
        assert!(!options.out.exists());
        fs::write(root.join("demo.exe"), bytes).unwrap();
        let registered = installation(&root).unwrap();
        assert_eq!(describe(&registered)["slug"], "demo");
        let Route::Setup(registered) = registered else {
            panic!()
        };
        assert!(registered.form.handoff.is_none() && registered.form.install.is_none());
    }

    #[test]
    fn relative_folder_selects_the_same_absolute_game() {
        // Avoid changing the process working directory while other tests run.
        let cwd = env::current_dir().unwrap();
        let tmp = tempfile::tempdir_in(&cwd).unwrap();
        let root = tmp.path().join("Game folder");
        let relative = root.strip_prefix(&cwd).unwrap();
        let game = root.join("bin/Example.exe");
        fs::create_dir_all(game.parent().unwrap()).unwrap();
        fs::write(&game, sledgehammer_scan::testing::call_graph_game().file).unwrap();
        for input in [relative, root.as_path()] {
            let Route::Setup(setup) = classify_with(input, None, Vec::new).unwrap() else {
                panic!()
            };
            assert_eq!(setup.form.install.as_deref(), Some(root.as_path()));
            assert_eq!(path(&setup.form.exe).unwrap(), game);
        }
    }

    #[test]
    #[cfg(any(windows, unix))]
    fn ambiguous_folder_skips_unrepresentable_paths_without_auto_selecting() {
        #[cfg(windows)]
        let invalid = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&[0xd800])
        };
        #[cfg(unix)]
        let invalid = {
            use std::os::unix::ffi::OsStringExt;
            std::ffi::OsString::from_vec(vec![0xff])
        };
        let root = Path::new("install");
        let bad = PathBuf::from(invalid).join("Game.exe");
        let good = Path::new("bin/Helper.exe");
        let Route::Choices(options) =
            executable_choices(root, [bad.clone(), good.to_owned()]).unwrap()
        else {
            panic!("owner must choose")
        };
        assert_eq!(options.len(), 1);
        assert_eq!(options[0].executable_choice(), Some((root, good)));
        assert!(executable_choices(root, [bad]).is_err());
    }

    #[test]
    fn ambiguous_folder_names_relative_choices() {
        let tmp = tempfile::tempdir().unwrap();
        let bytes = sledgehammer_scan::testing::call_graph_game().file;
        let bin = tmp.path().join("bin");
        fs::create_dir(&bin).unwrap();
        for index in 0..12 {
            fs::write(bin.join(format!("Game{index:02}.exe")), &bytes).unwrap();
        }
        let route = installation(tmp.path()).unwrap();
        let preview = describe(&route);
        assert_eq!(preview["candidate_count"], 12);
        assert_eq!(preview["candidates"].as_array().unwrap().len(), 8);
        assert!(!preview
            .to_string()
            .contains(&tmp.path().display().to_string()));
        let Route::Choices(choices) = route else {
            panic!()
        };
        let (root, relative) = choices[11].executable_choice().unwrap();
        assert_eq!(root, tmp.path());
        assert_eq!(relative, Path::new("bin/Game11.exe"));
        let Route::Setup(setup) = selected_executable(root, relative).unwrap() else {
            panic!()
        };
        assert_eq!(setup.form.install.as_deref(), Some(root));
        assert_eq!(Path::new(&setup.form.exe), root.join(relative));
        assert_eq!(fs::read_dir(&bin).unwrap().count(), 12);
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    #[test]
    fn routes_are_read_only_and_prefer_saved_projects() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(installation(root).is_err());
        fs::write(root.join("Launch.exe"), b"launcher").unwrap();
        assert!(installation(root).is_err());
        fs::write(root.join("demo.exe"), b"fixture").unwrap();
        let game = describe(&installation(root).unwrap());
        assert_eq!(game["exe"], "demo.exe");
        assert_eq!(game["scope"], "exe-only");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
        fs::write(root.join(".sledgehammer-project"), b"1").unwrap();
        assert_eq!(describe(&classify(root).unwrap())["kind"], "interrupted");
        fs::write(root.join("project.json"), b"{}").unwrap();
        assert!(installation(root).is_err());
    }
    #[test]
    fn unrelated_manifest_does_not_hide_game_but_damaged_projects_do() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let manifest = root.join("project.json");
        let foreign = br#"{"name":"unrelated"}"#;
        fs::write(&manifest, foreign).unwrap();
        fs::write(root.join("demo.exe"), b"fixture").unwrap();
        assert_eq!(describe(&installation(root).unwrap())["kind"], "game");
        assert!(classify(&manifest)
            .err()
            .unwrap()
            .contains("framework directory"));
        assert_eq!(fs::read(&manifest).unwrap(), foreign);
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
        fs::create_dir(root.join("cache")).unwrap();
        fs::create_dir(root.join("revisions")).unwrap();
        assert_eq!(describe(&installation(root).unwrap())["kind"], "game");
        fs::write(&manifest, br#"{"reader":"disk-v1"}"#).unwrap();
        assert!(installation(root).is_err());
        fs::write(&manifest, b"broken").unwrap();
        let rev = root.join("revisions").join("a".repeat(64));
        fs::create_dir_all(&rev).unwrap();
        fs::write(rev.join("sources.jsonl"), b"").unwrap();
        assert!(installation(root).is_err());
    }
    #[test]
    fn verified_export_without_marker_wins_over_game() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _) = crate::fixture::fixture(tmp.path(), 0);
        fs::remove_file(project.join(".sledgehammer-project")).unwrap();
        fs::write(project.join("demo.exe"), b"fixture").unwrap();
        assert!(matches!(classify(&project), Ok(Route::Project(_))));
        assert!(!project.join(".sledgehammer-project").exists());
    }
    #[test]
    fn malformed_profile_is_not_a_game_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::write(
            root.join(profiles::MANIFEST),
            r#"schema = 1
id="example"
name="Example"
[[profiles]]
id="demo"
title="Demo"
exe="demo.exe"
directions="dirs/profile.json"
engine_pack="packs/engine.json"
"#,
        )
        .unwrap();
        let (d, p) = (
            root.join("dirs/profile.json"),
            root.join("packs/engine.json"),
        );
        fs::create_dir(d.parent().unwrap()).unwrap();
        fs::create_dir(p.parent().unwrap()).unwrap();
        fs::write(d, b"{}").unwrap();
        fs::write(p, b"{}").unwrap();
        fs::write(root.join("demo.exe"), b"fixture").unwrap();
        assert!(installation(root).is_err());
    }
    #[test]
    fn a_known_pack_that_refuses_a_title_stops_a_project_without_a_pack() {
        let pack = |effect: &str| {
            Pack::parse(
                format!(
                    r#"{{"schema":"sledgehammer.engine-pack/1","id":"engine","version":1,
"maintained_in":"test","recognise":[{{"signal":"install_file","suffix":"marker.dat","weight":1}}],
"min_recognition":1,"sources":[],"hashes":[],"recipes":[],
"hazards":[{{"id":"h","titles":["*"],"effect":"{effect}","reason":"test","origin":"own"}}],
"titles":[{{"id":"t","exe":"game.exe","role":"target","note":"x"}}],"oracles":[]}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };
        let tmp = tempfile::tempdir().unwrap();
        let exe = sledgehammer_scan::testing::sample_game(0, false, false)
            .builder
            .build_file();
        let run = |packs: &[Pack]| refuse_all_by(packs, &exe, tmp.path(), "game.exe");
        run(&[pack("refuse_all")]).unwrap(); // marker absent: the pack does not apply
        fs::write(tmp.path().join("marker.dat"), b"x").unwrap();
        assert!(run(&[pack("refuse_all")]).is_err());
        run(&[pack("refuse_discovery_probes")]).unwrap(); // reading files is not a probe
        run(&[]).unwrap();
    }
    #[test]
    fn explicit_checkout_and_shared_exe_offer_choices() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let manifest = root.join(profiles::MANIFEST);
        fs::write(
            &manifest,
            r#"schema=1
id="studio"
name="Studio"
[[profiles]]
id="one"
title="City"
exe="City.exe"
mode="Story"
[[profiles]]
id="two"
title="City"
exe="City.exe"
mode="Sandbox"
"#,
        )
        .unwrap();
        for source in [root, manifest.as_path()] {
            let route = classify(source).unwrap();
            let info = describe(&route);
            assert_eq!(info["kind"], "choices");
            assert_eq!(info["profiles"][0]["installed"], false);
            assert_eq!(info["profiles"][1]["slug"], "two");
            assert_eq!(info["profiles"][1]["context"], false);
            let Route::Choices(choices) = route else {
                panic!()
            };
            assert_ne!(choices[0].choice_label(), choices[1].choice_label());
        }
        let exe = root.join("City.exe");
        fs::write(&exe, b"fixture").unwrap();
        let options = match_game(&exe, profiles::load(root).unwrap().into_iter()).unwrap();
        assert_eq!(describe(&options)["kind"], "choices");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    }
    #[test]
    fn saved_pair_must_match_and_diagnostics_need_no_program() {
        let mut p = demo("demo");
        p.diagnostics = true;
        assert!(
            !build(Some(p.clone()), "framework", None)
                .unwrap()
                .form
                .missing_companion
        );
        let report = json!({"offline_run":{"framework":{"framework_id":"sample","profile_id":"demo"},"stages":{"index":true,"publish":true},"inputs_sha256":{"engine_pack":"a".repeat(64),"directions":"b".repeat(64)}}});
        assert!(!compatible_pins(&report, &p));
        p.pins = Some(["a".repeat(64), "b".repeat(64)]);
        assert!(compatible_pins(&report, &p));
        p.pins = Some(["one".into(), "different".into()]);
        assert!(!compatible_pins(&report, &p));
    }

    #[test]
    fn disk_only_framework_is_separate_and_revalidated() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("framework");
        fs::create_dir(&dir).unwrap();
        let src="schema=1\nid='studio'\nname='Example'\n[[profiles]]\nid='sample'\ntitle='Sample'\nexe='sample.exe'";
        fs::write(dir.join(profiles::MANIFEST), src).unwrap();
        let Route::Setup(setup) = classify(&dir).unwrap() else {
            panic!()
        };
        let mut f = setup.form;
        f.exe = tmp.path().join("game/sample.exe").display().to_string();
        f.out = dir.join("private").display().to_string();
        assert!(preflight(&f, &mut f.options().unwrap())
            .unwrap_err()
            .contains("separate"));
        f.out = tmp.path().join("output").display().to_string();
        fs::write(
            dir.join(profiles::MANIFEST),
            src.replace("Example", "Changed"),
        )
        .unwrap();
        assert!(preflight(&f, &mut f.options().unwrap())
            .unwrap_err()
            .contains("changed"));
        assert!(!dir.join("private").exists());
    }

    #[test]
    fn saved_project_needs_resume_and_forgets_shortcut_on_destination_change() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _) = crate::fixture::fixture(tmp.path(), 0);
        let form = Form {
            root: tmp.path().join("source").display().to_string(),
            out: project.display().to_string(),
            existing: Some(project.clone()),
            ..Default::default()
        };
        let route = Route::Setup(Box::new(Setup {
            form,
            kind: "custom",
        }));
        let meta = describe(&route);
        assert_eq!(meta["existing_project"], json!(project));
        assert_eq!(meta["ready"], false);
        let Route::Setup(s) = route else {
            unreachable!()
        };
        let mut runner = super::super::Runner::default();
        runner.configure(s);
        let f = &mut runner.form;
        assert!(f.options().is_err());
        f.resume = true;
        let mut options = f.options().unwrap();
        assert!(options.recordings.is_none());
        preflight(f, &mut options).unwrap();
        assert_eq!(options.index.exe.as_deref(), Some(Path::new("sample.exe")));
        f.out = "other".into();
        f.destination_changed();
        assert!(!f.resume && f.existing.is_none());
    }
    #[test]
    fn same_name_changed_build_cannot_resume() {
        let tmp = tempfile::tempdir().unwrap();
        let (out, _) = crate::fixture::fixture(tmp.path(), 0);
        let exe = tmp.path().join("source/sample.exe");
        let form = Form {
            exe_only: true,
            exe: exe.display().to_string(),
            out: out.display().to_string(),
            resume: true,
            ..Default::default()
        };
        let report = fs::read(out.join("report.html")).unwrap();
        let mut options = form.options().unwrap();
        preflight(&form, &mut options).unwrap();
        let mut changed = fs::read(&exe).unwrap();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(exe, changed).unwrap();
        assert!(preflight(&form, &mut options)
            .unwrap_err()
            .contains("new project folder"));
        assert_eq!(fs::read(out.join("report.html")).unwrap(), report);
        assert!(!out.join(".writer.lock").exists());
    }
    #[test]
    fn guided_drop_preserves_inputs_and_rejects_conflicts() {
        let mut profile = demo("demo");
        profile.pins = Some(["a".repeat(64), "b".repeat(64)]);
        assert!(!profile.companion_available());
        let mut runner = super::super::Runner::default();
        let form = Form {
            profile: Some(profile.clone()),
            exe_only: true,
            out: "private".into(),
            recordings: "recordings".into(),
            resume: true,
            ..Default::default()
        };
        assert!(form.missing_pair());
        assert!(validate_context(&form).is_err());
        runner.configure(Box::new(Setup {
            form,
            kind: "framework",
        }));
        runner.form.pack = "engine.json".into();
        runner.form.directions = "demo.json".into();
        assert!(!runner.form.missing_pair());
        let game = |p: Profile| {
            Box::new(Setup {
                form: Form {
                    exe: p.exe.clone(),
                    profile: Some(p),
                    ..Default::default()
                },
                kind: "game",
            })
        };
        runner.configure_drop(game(profile)).unwrap();
        assert!(!runner.form.resume);
        assert!(runner.configure_drop(game(demo("other"))).is_err());
        assert_eq!(runner.form.exe, "demo.exe");
        assert_eq!(runner.form.out, "private");
        assert_eq!(runner.form.recordings, "recordings");
        assert_eq!(runner.form.pack, "engine.json");
        assert_eq!(runner.form.directions, "demo.json");
    }
    #[test]
    fn custom_file_preserves_scope_and_resets_stale_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let (project, _) = crate::fixture::fixture(tmp.path(), 0);
        assert!(matches!(
            classify(&project.join("project.json")),
            Ok(Route::Project(_))
        ));
        let Route::Setup(s) = classify(&tmp.path().join("source/sample.exe")).unwrap() else {
            panic!()
        };
        let mut runner = super::super::Runner::default();
        runner.form.resume = true;
        runner.form.observations = "old".into();
        runner.configure(s);
        let options = runner.form.options().unwrap();
        assert!(options.index.exe_only && !options.resume && options.index.observations.is_none());
        assert!(!matching_project(&project, &demo("sample")));
        assert!(!matching_project(&project, &demo("demo")));
    }

    #[test]
    fn guided_folder_uses_only_the_selected_parent_and_preserves_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let mut profile = demo("demo");
        profile.pins = Some(["a".repeat(64), "b".repeat(64)]);
        let game = tmp.path().join("game");
        let mut form = Form {
            profile: Some(profile.clone()),
            root: tmp.path().join("unrelated").display().to_string(),
            exe: game.join("demo.exe").display().to_string(),
            out: tmp.path().join("private").display().to_string(),
            pack: "engine.json".into(),
            directions: "demo.json".into(),
            recordings: "captures".into(),
            observations: "combined.json".into(),
            ..Default::default()
        };
        for exe_only in [true, false] {
            form.exe_only = exe_only;
            let mut options = form.options().unwrap();
            assert_eq!(options.root, game);
            assert_eq!(options.index.exe_only, exe_only);
            assert_eq!(options.index.exe, Some(game.join("demo.exe")));
            assert_eq!(options.recordings.as_deref(), Some(Path::new("captures")));
            assert_eq!(
                options.index.observations.as_deref(),
                Some(Path::new("combined.json"))
            );
            let identity = options.framework.as_ref().unwrap();
            assert_eq!(identity.framework_id, profile.framework_id);
            assert_eq!(identity.profile_id, profile.slug);
            assert_eq!(identity.pins, profile.pins);
            options.root = tmp.path().join("unrelated");
            assert!(preflight(&form, &mut options)
                .unwrap_err()
                .contains("selected executable's folder"));
            form.exe = game.join("other.exe").display().to_string();
            assert!(form.options().unwrap_err().contains("demo.exe"));
            form.exe = game.join("demo.exe").display().to_string();
        }
    }

    #[test]
    fn guided_disk_report_keeps_identity_without_paths_or_pair() {
        let tmp = tempfile::tempdir().unwrap();
        let (source_project, _) = crate::fixture::fixture(tmp.path(), 0);
        let dir = tmp.path().join("framework");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(profiles::MANIFEST),"schema=1\nid='studio'\nname='Studio'\n[[profiles]]\nid='one'\ntitle='First'\nexe='sample.exe'\n[[profiles]]\nid='two'\ntitle='Second'\nexe='sample.exe'").unwrap();
        let list = profiles::load(&dir).unwrap();
        let out = tmp.path().join("guided");
        let mut form = Form {
            profile: Some(list[0].clone()),
            exe_only: true,
            exe: tmp.path().join("source/sample.exe").display().to_string(),
            out: out.display().to_string(),
            ..Default::default()
        };
        let mut options = form.options().unwrap();
        preflight(&form, &mut options).unwrap();
        offline::run(&options, || false, |_| {}).unwrap();
        let project = Project::open(&out).unwrap();
        let (_, report, _) = crate::data::manifest(&out, &project).unwrap().unwrap();
        assert_eq!(
            report["offline_run"]["framework"],
            json!({"framework_id":"studio","profile_id":"one"})
        );
        assert!(matching_project(&out, &list[0]));
        assert!(!matching_project(&out, &list[1]));
        assert!(!matching_project(&source_project, &list[0]));
        let binding = Binding::read(&report["offline_run"]).unwrap().unwrap();
        assert_eq!(
            binding
                .matching(list.iter().cloned().map(Ok).collect(), "sample.exe")
                .as_ref(),
            Some(&list[0])
        );
        form.resume = true;
        preflight(&form, &mut form.options().unwrap()).unwrap();
        form.profile = Some(list[1].clone());
        assert!(preflight(&form, &mut form.options().unwrap())
            .unwrap_err()
            .contains("different profile"));
    }

    #[test]
    fn managed_destination_engine_hint_and_prior_project_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let (prior_dir, _) = crate::fixture::fixture(tmp.path(), 0);
        let prior_project = Project::open(&prior_dir).unwrap();

        // Auto-managed destination appends <game-slug>-<sha8> from the measured EXE hash.
        let sample_exe = tmp.path().join("source/sample.exe");
        let (dest, sha) = managed_destination_for_exe(&sample_exe);
        let sha = sha.expect("measured SHA-256");
        assert_eq!(sha, prior_project.main_sha256);
        let expected_suffix = format!("sample-{}", &sha[..8]);
        assert!(
            dest.ends_with(&expected_suffix) || dest.is_empty(),
            "unexpected managed destination: {dest}"
        );

        // Prior project lookup skips the identical build hash and finds older builds of the same EXE.
        let same =
            find_prior_projects_in(tmp.path(), "sample.exe", Some(&prior_project.main_sha256));
        assert!(same.is_empty());
        let prior = find_prior_projects_in(tmp.path(), "sample.exe", Some("ffffffff"));
        assert_eq!(prior.len(), 1);
        assert_eq!(prior[0].dir, prior_dir);
        assert_eq!(prior[0].build_short, prior_project.main_sha256[..8]);
        assert!(find_prior_projects_in(tmp.path(), "other.exe", Some("ffffffff")).is_empty());

        // Engine hint detection inspects surrounding folder clues (kept separate from measured build hash).
        let unity_dir = tmp.path().join("unity-game");
        fs::create_dir(&unity_dir).unwrap();
        let unity_exe = unity_dir.join("SyntheticTitle.exe");
        fs::write(&unity_exe, b"stub").unwrap();
        fs::write(unity_dir.join("UnityPlayer.dll"), b"stub").unwrap();
        fs::write(unity_dir.join("GameAssembly.dll"), b"stub").unwrap();
        let hint = detect_engine_hint(&unity_exe, None).expect("unity hint");
        assert_eq!(hint.pack_id, "unity");
        assert!(hint
            .matched_clues
            .iter()
            .any(|c| c.contains("UnityPlayer.dll")));
        assert!(hint
            .matched_clues
            .iter()
            .any(|c| c.contains("GameAssembly.dll")));

        // Unrecognized folder returns None cleanly instead of guessing.
        let plain_dir = tmp.path().join("plain-game");
        fs::create_dir(&plain_dir).unwrap();
        let plain_exe = plain_dir.join("Plain.exe");
        fs::write(&plain_exe, b"stub").unwrap();
        assert!(detect_engine_hint(&plain_exe, None).is_none());
    }

    #[test]
    fn packed_pe_detection_harvest_command_and_hazard_gating() {
        let fx = sledgehammer_scan::testing::call_graph_game();
        let clear = disk_code_from_bytes(&fx.file).expect("unpacked PE status");
        assert!(clear.readable_on_disk);
        assert!(clear.runtime_functions > 0);

        // Scramble .text and .rdata to simulate a packed EXE on disk.
        let img = sledgehammer_scan::PeImage::from_file_bytes(&fx.file).unwrap();
        let mut packed = fx.file.clone();
        let mut state = 0xD1B5_4A32_D192_ED03u64;
        for sec in img.sections() {
            if sec.name == ".text" || sec.name == ".rdata" {
                let start = sec.raw_offset as usize;
                let end = start + sec.raw_size as usize;
                for b in &mut packed[start..end] {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    *b = (state & 0xFF) as u8;
                }
            }
        }
        let opaque = disk_code_from_bytes(&packed).expect("packed PE status");
        assert!(!opaque.readable_on_disk);
        assert!(opaque.opaque_percent >= 50);

        // Single-boot PowerShell helper uses safe single-quoted arguments.
        let cmd = single_boot_harvest_command(
            Path::new(r"C:\Games\O'Malley's Game\Game.exe"),
            Some(Path::new(r"C:\packs\engine.json")),
        );
        assert!(cmd.contains("-HarvestOnly"));
        assert!(cmd.contains("O''Malley''s Game"));
        assert!(cmd.contains("-EnginePack 'C:\\packs\\engine.json'"));

        // Hazard gating: refuse_discovery_probes allows offline disk-only but blocks harvest,
        // and a packed EXE cannot evade RTTI signals revealed by the harvest catalog.
        let tmp = tempfile::tempdir().unwrap();
        let exe_path = tmp.path().join("Packed.exe");
        fs::write(&exe_path, &packed).unwrap();
        fs::write(tmp.path().join("engine.marker"), b"x").unwrap();

        let make_pack = |signal: &str, effect: &str, title_exe: &str| {
            Pack::parse(
                format!(
                    r#"{{"schema":"sledgehammer.engine-pack/1","id":"guard","version":1,
"maintained_in":"test","recognise":[{signal}],
"min_recognition":1,"sources":[],"hashes":[],"recipes":[],
"hazards":[{{"id":"h1","titles":["t1"],"effect":"{effect}","reason":"policy","origin":"own"}}],
"titles":[{{"id":"t1","exe":"{title_exe}","role":"target","note":"x"}}],"oracles":[]}}"#
                )
                .as_bytes(),
            )
            .unwrap()
        };

        let probe_pack = make_pack(
            r#"{"signal":"install_file","suffix":"engine.marker","weight":1}"#,
            "refuse_discovery_probes",
            "Packed.exe",
        );
        check_hazards_by(
            std::slice::from_ref(&probe_pack),
            &packed,
            None,
            tmp.path(),
            "Packed.exe",
            false,
        )
        .unwrap();
        assert!(check_hazards_by(
            std::slice::from_ref(&probe_pack),
            &packed,
            None,
            tmp.path(),
            "Packed.exe",
            true
        )
        .is_err());
        let preview =
            inspect_harvest_hazards_with_packs(&exe_path, None, &packed, &[probe_pack], true);
        assert!(preview.refusal.is_some());

        // Unlisted title of a recognizing pack refuses harvest.
        let unlisted_pack = make_pack(
            r#"{"signal":"install_file","suffix":"engine.marker","weight":1}"#,
            "warn",
            "Other.exe",
        );
        assert!(check_hazards_by(
            &[unlisted_pack],
            &packed,
            None,
            tmp.path(),
            "Packed.exe",
            true
        )
        .is_err());

        // Packed EXE whose RTTI signal only appears in memory (harvest catalog) is still caught.
        let rtti_pack = make_pack(
            r#"{"signal":"rtti_contains","needle":"Actor","min_classes":1,"weight":1}"#,
            "refuse_discovery_probes",
            "Packed.exe",
        );
        let decrypted_catalog = catalog::harvest(&img);
        assert!(check_hazards_by(
            &[rtti_pack],
            &packed,
            Some(&decrypted_catalog),
            tmp.path(),
            "Packed.exe",
            true
        )
        .is_err());
    }
}
