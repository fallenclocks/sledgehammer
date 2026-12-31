//! Directory entry point for the offline harness and redacted goal tools.

pub mod capabilities;
mod files;
pub mod modules;
mod progress;
mod session;

pub use progress::Feedback;
use progress::{Owner, Phase};

use crate::{
    fence::Fence,
    harness::{Run, RunOptions, PACKS_DIR},
    mission::{self, Mission},
    policy,
    recon::{self, ReconReport},
    report,
    rundir::{write_atomic, Flag, RunDir, RunStatus, GAME_HANDOFF},
};
use serde_json::{json, Value};
use sledgehammer_discover::{
    anchor_queue::AnchorSignal,
    approvals::load_approval_queue,
    goal_carry,
    goals::{load_from_project, GoalStatus},
    inventory,
    naming::{file_sha256, reader_sha256},
    project::{ledger_id, read_private, IndexOptions, Ledger, Project},
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// Relative to the caller. Supply a workspace outside the install when running from it.
pub const DEFAULT_WORKSPACE: &str = ".sledgehammer-local/games";

/// Redacted game selection and startup response schema.
pub const GAME_SCHEMA: &str = "sledgehammer.game/1";

/// Selection and, when successful, a checked offline project.
pub struct Preparation {
    /// Bounded, root-relative response suitable for the redacted server.
    pub summary: Value,
    /// Available only after the first pass finished.
    pub ready: Option<ReadyGame>,
    pub(crate) local: Value,
}

/// Inputs for attaching the offline goals server.
pub struct ReadyGame {
    /// Fixed offline settings.
    pub mission: Mission,
    /// Current build and protection boundaries.
    pub recon: ReconReport,
    /// Journal and report location.
    pub run_dir: RunDir,
    set: modules::ModuleSet,
    report: modules::ModuleReport,
    revision: String,
    unreal: Value,
}

fn plain_tree(path: &Path) -> io::Result<()> {
    let mut dirs = vec![path.to_owned()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let child = entry?.path();
            let meta = fs::symlink_metadata(&child)?;
            if inventory::linked(&meta) || !(meta.is_file() || meta.is_dir()) {
                return Err(io::Error::other(
                    "unexpected link or special file in game project",
                ));
            }
            if meta.is_dir() {
                dirs.push(child);
            }
        }
    }
    Ok(())
}

// Resolve the existing prefix before appending missing components. Never create
// a directory as a side effect of checking containment.
fn output(root: &Path, base: &Path, name: &str) -> io::Result<PathBuf> {
    if base
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(io::Error::other(
            "workspace must not contain parent components",
        ));
    }
    let mut path = std::path::absolute(base)?.join(name);
    let mut missing = Vec::new();
    loop {
        match fs::symlink_metadata(&path) {
            Ok(m) if inventory::linked(&m) || !m.is_dir() => {
                return Err(io::Error::other("expected a plain workspace directory"))
            }
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(
                    path.file_name()
                        .ok_or_else(|| io::Error::other("invalid workspace path"))?
                        .to_owned(),
                );
                path.pop();
            }
            Err(e) => return Err(e),
        }
    }
    // Reject links in ancestors too, even if their targets currently look safe.
    for parent in path.ancestors() {
        if inventory::linked(&fs::symlink_metadata(parent)?) {
            return Err(io::Error::other("linked workspace ancestor"));
        }
    }
    path = path.canonicalize()?;
    if path.starts_with(root) {
        return Err(io::Error::other(
            "workspace must be outside the installation",
        ));
    }
    path.extend(missing.into_iter().rev());
    if root.starts_with(&path) {
        return Err(io::Error::other(
            "project must not contain the installation",
        ));
    }
    Ok(path)
}

fn offline(root: &Path, exe: &Path, project: &Path) -> Result<Mission, String> {
    let text = toml::to_string(&json!({
        "schema": mission::MISSION_SCHEMA,
        "game": {
            "exe": exe.to_str().ok_or("expected a UTF-8 executable path")?,
            "project": project.to_str().ok_or("expected a UTF-8 project path")?,
            "install": root.to_str().ok_or("expected a UTF-8 installation path")?,
        },
        "goals": {
            "sources": ["starter_pack", "engine_pack"],
            "starter_packs": ["jackpot", "core_framework"],
        },
        "live": {"consent": "never"},
        "model": {"backend": "none", "lead": "caller", "screens": "offline", "breadth": "offline"},
        "settings": {"redact": true},
        "package": {"sync": "off"},
        "policy": {"model_may_approve": [], "consent_ceiling": "never"},
    }))
    .map_err(|e| e.to_string())?;
    Mission::parse(text.as_bytes(), root)
}

fn halted(dir: &RunDir) -> Result<Option<&'static str>, String> {
    let flags = dir.flags();
    let state = dir.read_state()?.status;
    Ok(if flags.stop || state == RunStatus::Stopped {
        Some("stopped")
    } else if flags.pause || state == RunStatus::Paused {
        Some("paused")
    } else {
        None
    })
}

// Pair publication with RunDir::set_flag. A delayed flag writer follows the
// handoff; earlier flags are copied before the successor can become resumable.
pub(crate) fn transfer_halt(previous: &RunDir, successor: &RunDir) -> Result<(), String> {
    write_atomic(
        &successor.path().join(GAME_HANDOFF),
        previous.id().as_bytes(),
    )?;
    if let Some(status) = halted(previous)? {
        let flag = if status == "stopped" {
            Flag::Stop
        } else {
            Flag::Pause
        };
        successor.set_flag(flag, "owner request during game recovery")?;
    }
    Ok(())
}

fn note_halt(summary: &mut Value, status: &str, dir: &RunDir) -> Result<(), String> {
    let flags = dir.flags();
    let state = dir.read_state()?;
    if let Some(fields) = summary.as_object_mut() {
        for key in [
            "inventory",
            "companions",
            "unreal",
            "focus",
            "next_argv",
            "files",
        ] {
            fields.remove(key);
        }
    }
    summary["halt_cause"] = json!(if flags.stop {
        "owner_stop"
    } else if status == "paused" && flags.pause {
        "owner_pause"
    } else {
        match state.stage.as_str() {
            "S0" => "preflight",
            "S1" => "recon",
            "S2" => "index",
            "S3" => "load_goals",
            "S4" => "offline_checks",
            _ => "harness_rule",
        }
    });
    summary["actionable_count"] = json!(0);
    summary["status"] = json!(status);
    summary["next_goals"] = json!([]);
    summary["next_action"] = if status == "paused" {
        json!("The run is paused. Wait for the owner to review the pause and resume it.")
    } else {
        json!("The run stopped. Ask the owner to review the local run state and journal before any further work.")
    };
    Ok(())
}

fn build_digest(root: &Path, relative: &Path) -> Result<String, String> {
    let file = inventory::open_file(root, relative).map_err(|e| e.to_string())?;
    let limit = IndexOptions::default().max_bytes.min(recon::MAX_EXE_BYTES);
    if file.metadata().map_err(|e| e.to_string())?.len() > limit {
        return Err(format!(
            "selected executable exceeds the offline index limit of {limit} bytes"
        ));
    }
    reader_sha256(file, limit).map_err(|e| e.to_string())
}

fn folder_project(root: &Path, exe: &Path, build: &str, base: &Path) -> Result<PathBuf, String> {
    let key = file_sha256(
        serde_json::to_vec(&(root, exe, build))
            .map_err(|e| e.to_string())?
            .as_slice(),
    );
    output(root, base, &key[..24]).map_err(|e| e.to_string())
}

// Owner controls must target the current build's own generated run copy.
pub(crate) fn owner_session(m: &Mission, dir: &RunDir, source: &Path) -> Result<(), String> {
    let source = std::path::absolute(source).map_err(|e| e.to_string())?;
    for component in source.ancestors() {
        if inventory::linked(&fs::symlink_metadata(component).map_err(|e| e.to_string())?) {
            return Err("linked mission path".into());
        }
    }
    let root = m.install_root();
    let exe = &m.game.exe;
    let project = &m.game.project;
    let base = project.parent().ok_or("invalid game workspace")?;
    let relative = exe
        .strip_prefix(&root)
        .map_err(|_| "invalid installation")?;
    let build = build_digest(&root, relative)?;
    let set =
        modules::ModuleSet::discover(&root, relative, &build).map_err(|_| "invalid companions")?;
    if folder_project(&root, exe, set.digest(), base)? != *project
        || offline(&root, exe, project)? != *m
        || existing(m)?.as_ref() != Some(dir)
        || source.canonicalize().map_err(|e| e.to_string())? != dir.mission_path()
        || recon::read_recon(&dir.recon_path())?.exe_sha256 != build
    {
        return Err("expected the current game run's mission.toml".into());
    }
    Ok(())
}

fn existing(m: &Mission) -> Result<Option<RunDir>, String> {
    let project = &m.game.project;
    if !project.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    plain_tree(project).map_err(|e| e.to_string())?;
    // The writer publishes progress before the harness creates its first run.
    // Do not mistake a status-only directory for an interrupted index.
    if project.join(progress::FOLDER).is_dir()
        && fs::read_dir(project.join("autopilot"))
            .map_err(|e| e.to_string())?
            .count()
            == 1
        && fs::read_dir(project).map_err(|e| e.to_string())?.count() == 1
    {
        return Ok(None);
    }
    let incomplete =
        "incomplete game bootstrap; leave these files intact and choose a separate --workspace";
    let mut dir = RunDir::latest(project)
        .map_err(|e| format!("{incomplete}: {e}"))?
        .ok_or(incomplete)?;
    if dir.game_number().is_none() {
        let live_mission = project
            .join(crate::live_setup::LIVE_AUTOPILOT_DIR)
            .join(crate::live_setup::GENERATED_MISSION_FILE);
        if live_mission.is_file() {
            dir = RunDir::latest_game(project)?.ok_or("unexpected run in the game workspace")?;
        } else {
            return Err("unexpected run in the game workspace".into());
        }
    }
    if !dir.mission_path().is_file()
        || !dir.state_path().is_file()
        || !policy::run_policy_path(&dir).is_file()
        || !dir.journal_path().is_file()
    {
        return Err(incomplete.into());
    }
    if Mission::load(&dir.mission_path())? != *m
        || dir.path().join(PACKS_DIR).exists()
        || policy::read_run_policy(&dir)? != policy::run_policy(m)?
    {
        return Err("existing run does not match the offline game mission".into());
    }
    Ok(Some(dir))
}

// Only the indexer may reuse module objects. It verifies their contents on
// resume. Gate that path on the original game mission, build and journal stage.
fn interrupted_index(project: &Path, dir: &RunDir, build: &str) -> Result<bool, String> {
    if project
        .join(".writer.lock")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        return Err(format!("{} has a .writer.lock. Wait for the active indexer to finish. If it crashed, have the owner verify the writer is gone before clearing a stale lock, or choose a separate --workspace.",project.display()));
    }
    if project
        .join("project.json")
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        let p = Project::open(project)?;
        if p.main_sha256 != build {
            return Err("interrupted project build mismatch".into());
        }
        p.verify_search_objects(project)?;
        return Ok(false);
    }
    let invalid = "unverified index checkpoint; use a separate --workspace";
    if load_from_project(project)?.is_some() {
        return Err(invalid.into());
    }
    let marker = Path::new(".sledgehammer-project");
    if !project
        .join(marker)
        .try_exists()
        .map_err(|e| e.to_string())?
    {
        let mut items = fs::read_dir(project).map_err(|e| e.to_string())?;
        if items.any(|item| !item.is_ok_and(|e| e.file_name() == "autopilot")) {
            return Err(invalid.into());
        }
        return Ok(false);
    }
    if dir.read_state()?.stage != "S2"
        || read_private(project, marker, 1).ok().as_deref() != Some(b"1")
        || recon::read_recon(&dir.recon_path())?.exe_sha256 != build
    {
        return Err(invalid.into());
    }
    let ledger = Ledger::load(project)?;
    if ledger.state(&ledger_id("decode", build)).is_some() {
        return Ok(true);
    }
    // The process can exit before it declares the first decode job.
    for name in ["cache", "objects", "revisions"] {
        match fs::read_dir(project.join(name)) {
            Ok(mut entries) => {
                if entries.next().is_some() {
                    return Err(invalid.into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(false)
}

/// Select a game and run the deterministic first pass, or reuse its finished project.
///
/// # Errors
/// Invalid paths, an incompatible existing project, or harness and I/O errors.
pub fn prepare(
    root: &Path,
    exe: Option<&Path>,
    workspace: Option<&Path>,
) -> Result<Preparation, String> {
    prepare_page(root, exe, workspace, None)
}

/// Select a game with `None`. An explicit zero-based offset only lists ambiguous
/// candidates, even when a changed installation now has one clear choice.
///
/// # Errors
/// As for [prepare], or an offset outside an ambiguous candidate list.
pub fn prepare_page(
    root: &Path,
    exe: Option<&Path>,
    workspace: Option<&Path>,
    offset: Option<usize>,
) -> Result<Preparation, String> {
    prepare_page_pinned(root, exe, workspace, offset, None)
}

/// Redacted diagnostic for an expired game session.
pub const STALE_SESSION: &str = "Offline session changed. Reopen the game folder.";

/// Prepare only the installation previously selected by this client.
/// # Errors
/// Rejects a changed or missing selection before opening the project.
pub fn prepare_page_pinned(
    root: &Path,
    exe: Option<&Path>,
    workspace: Option<&Path>,
    offset: Option<usize>,
    expected_digest: Option<&str>,
) -> Result<Preparation, String> {
    prepare_with_feedback(
        root,
        exe,
        workspace,
        offset,
        expected_digest,
        &Feedback::default(),
    )
}

/// Same checked folder workflow for terminal and AI callers. Observers cannot
/// change goals, resume a pause, or approve anything.
///
/// # Errors
/// As for [prepare_page_pinned], including failures writing a private report.
pub fn prepare_with_feedback(
    root: &Path,
    exe: Option<&Path>,
    workspace: Option<&Path>,
    offset: Option<usize>,
    expected_digest: Option<&str>,
    feedback: &Feedback,
) -> Result<Preparation, String> {
    feedback.start();
    let base = workspace.unwrap_or_else(|| Path::new(DEFAULT_WORKSPACE));
    let canonical = root.canonicalize().map_err(|e| e.to_string())?;
    if canonical.parent().is_none() {
        return Err("choose an installation folder, not a volume root".into());
    }
    let entries = inventory::scan(root, base)?;
    let root = canonical;
    let selection = inventory::game_selection(&root, &entries, exe)?;
    let count = selection.candidates.len();
    if offset.is_some_and(|n| selection.selected.is_some() || n >= count) {
        return Err("candidate offset outside the ambiguous candidate list".into());
    }
    let offset = offset.unwrap_or_default();
    let end = (offset + 12).min(count);
    let next = (selection.selected.is_none() && end < count).then_some(end);
    let candidates: Vec<_> = selection.candidates[offset..end]
        .iter()
        .map(|c| {
            if c.path.as_os_str().len() > 512 {
                json!({"path":null,"size":c.size,"reasons":["path exceeds the supported length"]})
            } else {
                json!(c)
            }
        })
        .collect();
    let action = if count == 0 {
        "Choose an installation directory containing a compatible x64 game executable.".to_owned()
    } else if let Some(n) = next {
        format!("Choose a relative --exe or request more candidates with --candidate-offset {n}.")
    } else {
        "Choose a candidate and repeat with --exe and its relative path.".to_owned()
    };
    let mut result = Preparation {
        summary: json!({
            "schema": GAME_SCHEMA,
            "status": if selection.candidates.is_empty() {"no_exe"} else {"needs_exe"},
            "next_action": action,
            "candidate_offset":offset,
            "next_offset":next,
            "selected": selection.selected,
            "reason": selection.reason,
            "candidates": candidates,
            "candidate_count": selection.candidates.len(),
        }),
        ready: None,
        local: json!({}),
    };
    let Some(relative) = selection.selected else {
        if expected_digest.is_some() {
            return Err(STALE_SESSION.into());
        }
        return Ok(result);
    };
    if relative.as_os_str().len() > 512 {
        return Err("selected path too long".into());
    }
    let home = sledgehammer_discover::first_look::home(&root, &entries, &relative);
    let elsewhere = (home != relative).then(|| code_elsewhere(&home));
    let build = build_digest(&root, &relative)?;
    let set =
        modules::ModuleSet::discover(&root, &relative, &build).map_err(|_| "invalid companions")?;
    if expected_digest.is_some_and(|d| d != set.digest()) {
        return Err(STALE_SESSION.into());
    }
    result.summary["installation_digest"] = json!(set.digest());
    let exe = root.join(relative);
    let project = folder_project(&root, &exe, set.digest(), base)?;
    let mission = offline(&root, &exe, &project)?;
    let Some(owner) = Owner::acquire(&project, feedback)? else {
        result.summary["status"] = json!("preparing");
        result.summary["attached"] = json!(true);
        result.summary["progress"] = feedback.snapshot();
        result.summary["next_action"] =
            json!("The offline worker is active. Follow its progress or poll again.");
        result.local = json!({"discovery": progress::viewer_path(&project).ok()});
        return Ok(result);
    };
    owner.stage(Phase::Indexing)?;
    let mut opts = RunOptions::new(crate::cli::tools_dir()?);
    opts.run_id = Some("game-1".into());
    let prior = existing(&mission)?;
    let mut fresh = prior.is_none();
    // A crashed harness may have only partially journaled a step. Keep its
    // journal intact and repeat the idempotent first pass under a new lock.
    let dir = match prior {
        Some(dir) if dir.read_state()?.status == RunStatus::Running && halted(&dir)?.is_none() => {
            let _lock = dir.try_lock()?.ok_or("game run already active")?;
            let _mcp = dir.try_lock_mcp()?.ok_or("game tools already active")?;
            if halted(&dir)?.is_some()
                || dir.read_state()?.status != RunStatus::Running
                || RunDir::latest(&project)?.as_ref() != Some(&dir)
            {
                return Err("game run state changed; retry".into());
            }
            let resume_index = interrupted_index(&project, &dir, &build)?;
            if load_from_project(&project)?.is_some_and(|cat| cat.build != build) {
                return Err("interrupted goal build mismatch".into());
            }
            let next = dir
                .game_number()
                .and_then(|n| n.checked_add(1))
                .ok_or("invalid game run number")?;
            opts.run_id = Some(format!("game-{next}"));
            // Checkpoint verification can take long enough for an owner to
            // signal the old run. Keep it current if that already happened.
            if halted(&dir)?.is_some() {
                dir
            } else {
                if dir.read_state()?.status != RunStatus::Running
                    || RunDir::latest(&project)?.as_ref() != Some(&dir)
                {
                    return Err("game run state changed; retry".into());
                }
                let mut run = Run::create_game_successor(&mission, &opts, &dir)?;
                run.resume_index = resume_index;
                run.drive()?;
                fresh = true;
                run.dir().clone()
            }
        }
        Some(dir) => dir,
        None => {
            let run = Run::create(&mission, &opts)?;
            run.drive()?;
            run.dir().clone()
        }
    };
    result.local = json!({"project":project,"exe":exe,"run":dir.path(),"discovery":progress::viewer_path(&project).ok()});
    result.summary["build"] = json!(build);
    if let Some(status) = halted(&dir)? {
        let report = dir.path().join(report::REPORT_MD);
        if report.is_file() {
            result.local["report"] = json!(report);
        }
        let flags = dir.flags();
        result.local["halt_reason"] = if flags.stop {
            json!("Owner stop flag is set.")
        } else if status == "paused" && flags.pause {
            json!("Owner pause flag is set.")
        } else {
            json!(dir.read_state()?.reason)
        };
        note_halt(&mut result.summary, status, &dir)?;
        owner.finish(&mut result.summary)?;
        return Ok(result);
    }
    if dir.read_state()?.status != RunStatus::Finished {
        return Err(
            "unexpected or interrupted run; use a separate workspace to start again".into(),
        );
    }
    let recon = if fresh {
        recon::read_recon(&dir.recon_path())?
    } else {
        // Never trust saved protection boundaries after the installation has changed.
        recon::recon(&mission, &recon::load_packs(&mission, &[])?)?
    };
    if recon.exe_sha256 != build || recon.refuses_all().is_some() {
        return Err("build changed or recon refused offline work".into());
    }
    let indexed = Project::open(&project)?;
    if indexed.main_sha256 != build {
        return Err("project build mismatch".into());
    }
    // Projects made before this record existed get one while their build is current.
    if let Err(e) = goal_carry::save_missing_baseline(&project, &exe, &build) {
        eprintln!("Could not save the record for carrying approvals: {e}");
    }
    let main = indexed.main_index(&project)?;
    result.summary["index"] =
        json!({"functions":main.functions.len(),"classes":main.harvest.catalog.classes.len()});
    if recon.identify.code.readable_on_disk
        && recon.opaque_ranges.is_empty()
        && should_scan_unreal(&recon.identify.applies)
    {
        result.summary["unreal"] = modules::unreal_clues(&main);
    }
    drop(main);
    indexed.verify_search_objects(&project)?;
    result.summary["engine_packs"] = json!(recon.identify.applies);
    result.summary["warnings"] = json!(elsewhere
        .iter()
        .chain(&recon.warnings)
        .take(8)
        .map(|s| s.chars().take(240).collect::<String>())
        .collect::<Vec<_>>());
    result.summary["readable_on_disk"] = json!(recon.identify.code.readable_on_disk);
    result.summary["opaque_ranges"] = json!(recon.opaque_ranges.len());
    if halted(&dir)?.is_some() {
        return Err("offline work halted".into());
    }
    owner.stage(Phase::Companions)?;
    let report = set.analyze().map_err(|_| "companion analysis failed")?;

    let ready = ReadyGame {
        set,
        report,
        revision: indexed.revision,
        unreal: result.summary["unreal"].take(),
        mission,
        recon,
        run_dir: dir,
    };
    refresh_summary(&mut result.summary, &ready)?;
    if result.summary["status"] != "ready" {
        owner.finish(&mut result.summary)?;
        return Ok(result);
    }
    let results = files::collect(&ready, &owner, &home, &result.summary);
    if let Some(status) = halted(&ready.run_dir)? {
        note_halt(&mut result.summary, status, &ready.run_dir)?;
        owner.finish(&mut result.summary)?;
        return Ok(result);
    }
    result.summary["files"] = results?;
    owner.stage(Phase::Reporting)?;
    result.local["inventory"] = json!(project.join(capabilities::FILE));
    ready.require_active()?;
    report::write(&ready.run_dir, &crate::helper::user_names())?;
    result.local["report"] = json!(ready.run_dir.path().join(report::REPORT_MD));
    owner.finish(&mut result.summary)?;
    result.ready = Some(ready);
    Ok(result)
}

/// Without this, a project of a small starter program looks as ready as any other.
fn code_elsewhere(home: &Path) -> String {
    let shown = home.to_string_lossy();
    let shown = if shown.len() > 120 {
        "a library"
    } else {
        &shown
    };
    format!(
        "The main program only starts the game. Its code seems to be in {shown}, which this \
         project does not index. Give that file to types, classes and who-uses."
    )
}

fn should_scan_unreal(matched_packs: &[String]) -> bool {
    matched_packs.is_empty()
        || matched_packs
            .iter()
            .any(|pack| pack.eq_ignore_ascii_case("unreal"))
}

// The pass report is optional input, never evidence. Only deserialize known
// signals and rebuild each address from its integer value before displaying it.
fn anchor_hints(ready: &ReadyGame) -> Option<std::collections::BTreeMap<String, Value>> {
    let bytes = read_private(
        ready.run_dir.path(),
        Path::new(crate::playbook::FIRST_PASS_FILE),
        2 << 20,
    )
    .ok()?;
    let report: Value = serde_json::from_slice(&bytes).ok()?;
    if report["schema"] != crate::playbook::FIRST_PASS_SCHEMA
        || report["build"] != ready.recon.exe_sha256
        || report["run_id"] != ready.run_dir.id()
    {
        return None;
    }
    let mut hints = std::collections::BTreeMap::new();
    for goal in report["goals"].as_array()? {
        let Some(id) = goal["id"].as_str() else {
            continue;
        };
        let Some(items) = goal["suggested_anchors"].as_array() else {
            continue;
        };
        let hint = items.iter().take(8).find_map(|item| {
            let raw = item["rva"].as_str()?.strip_prefix("0x")?;
            let rva = u32::from_str_radix(raw, 16).ok()?;
            if rva == 0
                || ready
                    .recon
                    .opaque_ranges
                    .iter()
                    .any(|range| range.contains(rva))
            {
                return None;
            }
            let signals: Vec<_> = item["signals"]
                .as_array()?
                .iter()
                .take(8)
                .filter_map(|s| serde_json::from_value::<AnchorSignal>(s.clone()).ok())
                .collect();
            (!signals.is_empty()).then(|| json!({"rva":format!("0x{rva:X}"),"signals":signals}))
        });
        if let Some(hint) = hint {
            hints.insert(id.to_owned(), hint);
        }
    }
    Some(hints)
}

/// Recompute the next steps from the current catalog without indexing again.
///
/// # Errors
/// The project catalog or approval queue is missing, stale or unreadable.
pub fn refresh_summary(summary: &mut Value, ready: &ReadyGame) -> Result<(), String> {
    if let Some(status) = halted(&ready.run_dir)? {
        note_halt(summary, status, &ready.run_dir)?;
        return Ok(());
    }
    let inventory = ready.inventory()?;
    summary["inventory"] = inventory.summary();
    summary["companions"] = ready.report.summary();
    if ready.unreal.is_null() {
        if let Some(obj) = summary.as_object_mut() {
            obj.remove("unreal");
        }
    } else {
        summary["unreal"] = ready.unreal.clone();
    }
    let project = &ready.mission.game.project;
    let cat = load_from_project(project)?.ok_or("missing game goals")?;
    if cat.build != ready.recon.exe_sha256 {
        return Err("goal build mismatch".into());
    }
    let queue = load_approval_queue(project)?;
    let fence = Fence::new(&ready.mission, &ready.recon, project);
    let mut open: Vec<_> = cat
        .goals
        .iter()
        .filter(|g| {
            matches!(
                g.status,
                GoalStatus::Pending | GoalStatus::Lead | GoalStatus::ObservedLive
            ) && cat.blocked_by(g).is_empty()
                && fence.check_goal(g).is_ok()
                && !queue
                    .pending_clear
                    .iter()
                    .chain(&queue.pending_needs_decision)
                    .any(|r| r.goal_id == g.id)
        })
        .collect();
    let hints = anchor_hints(ready).unwrap_or_default();
    let hint = |g: &sledgehammer_discover::goals::Goal| {
        if g.status == GoalStatus::Pending && g.candidate.is_none() {
            hints.get(&g.id)
        } else {
            None
        }
    };
    open.sort_by_key(|g| (g.candidate.is_none(), hint(g).is_none()));
    if let Some(fields) = summary.as_object_mut() {
        fields.remove("halt_cause");
    }
    summary["status"] = json!("ready");
    summary["counts"] = json!(cat.counts());
    let pending = queue.pending_clear.len() + queue.pending_needs_decision.len();
    summary["pending_owner_requests"] = json!(pending);
    summary["actionable_count"] = json!(open.len());
    summary["next_action"] = json!(if !open.is_empty() {
        "Read goal_brief for the first goal. Check hints against independent evidence with anchor_search and function_inspect. Cite sources and a concrete rival check before propose_candidate. Run verify_candidates and judge_goal, then request_approval only when eligible. Skip protected code. Stop when evidence runs out or owner review is required."
    } else if pending > 0 {
        "Stop and wait for the owner to review pending requests."
    } else {
        "Stop. No unfenced, unblocked goals remain for offline work."
    });
    summary["next_goals"] = Value::Array(
        open.iter()
            .take(12)
            .map(|g| {
                json!({
                    "id": g.id,
                    "status": g.status.as_str(),
                    "kind": g.kind.as_str(),
                    "playbook": g.playbook.as_str(),
                    "anchor_hint": hint(g),
                    "tool": "goal_brief",
                    "arguments": {"goal_id": g.id}
                })
            })
            .collect(),
    );
    if let Some(status) = halted(&ready.run_dir)? {
        note_halt(summary, status, &ready.run_dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{CrashAt, CRASHED};

    #[test]
    fn successor_has_owner_halt_before_its_first_journal_write() {
        for flag in [Flag::Pause, Flag::Stop] {
            let tmp = tempfile::tempdir().unwrap();
            let base = tmp.path().canonicalize().unwrap();
            let root = base.join("install");
            let project = base.join("project");
            let mission = offline(&root, &root.join("Game.exe"), &project).unwrap();
            let mut opts = RunOptions::new(base);
            opts.run_id = Some("game-1".into());
            let previous = Run::create(&mission, &opts).unwrap();
            let _mcp = previous.dir().try_lock_mcp().unwrap().unwrap();
            previous.dir().set_flag(Flag::Pause, "owner").unwrap();
            if flag == Flag::Stop {
                previous.dir().set_flag(Flag::Stop, "owner").unwrap();
            }
            opts.run_id = Some("game-2".into());
            opts.crash_at = Some(CrashAt { seq: 1, torn: true });
            let error = Run::create_game_successor(&mission, &opts, previous.dir()).unwrap_err();
            assert_eq!(error, CRASHED);
            drop(previous);
            let latest = existing(&mission).unwrap().unwrap();
            assert_eq!(latest.id(), "game-2");
            assert_eq!(
                halted(&latest).unwrap(),
                Some(if flag == Flag::Stop {
                    "stopped"
                } else {
                    "paused"
                })
            );
            assert_eq!(
                fs::read(latest.path().join(GAME_HANDOFF)).unwrap(),
                b"game-1"
            );
            assert!(!latest.recon_path().exists());
        }
    }

    #[test]
    fn unreal_scan_runs_only_for_unmatched_or_unreal_packs() {
        assert!(should_scan_unreal(&[]));
        assert!(should_scan_unreal(&["unreal".to_owned()]));
        assert!(should_scan_unreal(&["Unreal".to_owned()]));
        assert!(!should_scan_unreal(&["redengine4".to_owned()]));
        assert!(!should_scan_unreal(&["unity-il2cpp".to_owned()]));
        assert!(!should_scan_unreal(&["forzatech".to_owned()]));
    }
}
