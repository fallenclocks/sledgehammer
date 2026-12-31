//! The deterministic first pass: what the `none` backend does after recon, and what the
//! `claude-code` backend does before the lead model's first session, so a model run starts
//! from it (stages S2 to S4 of the playbook).
//!
//! It chains what the CLI does by hand, with no model and no live step:
//!
//! * **S2 index.** Indexes the EXE the way `sledgehammer-discover run` does (the same
//!   library entry point, [`sledgehammer_discover::offline::run`]). A project folder that
//!   already holds a project of the same build is reused; one that holds another build's
//!   project is refused, because indexing over it would orphan its goals.
//! * **S3 load goals.** Loads the mission's goal sources with the goal operations the CLI
//!   uses: framework wishes and screen values (`run-directions` of the profile), table
//!   keys (the profile's `[profiles.sync]` requirements, else its address table), the
//!   starter packs. Running it twice adds nothing twice. Engine packs list no goals
//!   today, so `engine_pack` names a source that currently yields none.
//! * **S3 carry approvals**, only when there is an older build's project to carry from
//!   ([`CARRY_STEP`], [`goal_carry`]): an approval moves when two independent roads agree
//!   on its new place. The step never ends the run.
//! * **S4 offline solve**, per open goal (pending, lead or observed live; held and approved
//!   goals are the owner's) in the project's dependency order, in this fixed order:
//!   1. `anchors`: a goal with no candidate gets the ranked anchor suggestions of
//!      `goals brief`, as RVAs and signals only, written to `first-pass.json` for a
//!      model or a person. The pass never turns a suggestion into a lead: a lead needs
//!      cited evidence and a counter-check that only a reader of the code can write.
//!   2. `auto_sig`: a lead whose candidate is unverified, or has fewer than two signature
//!      families, gets synthesized signatures (`goals auto-sig`), once per candidate and
//!      build.
//!   3. `verify`: every candidate's signatures must resolve to its RVA, uniquely.
//!   4. `decompile`: only where a cached Ghidra toolchain exists, the goal is a verified
//!      function lead without Ghidra evidence, and the fence allows.
//!   5. the tool-run replications ([`tool_run_replications`]): the struct slice, the
//!      orthogonal-signature check and the rival elimination, each only when the judge
//!      suggests it, each a step of its own (see `docs/AUTOPILOT-REFERENCE.md`).
//!   6. `judge`: the deterministic readiness judge.
//!
//! Every step is journaled `started` and then `done`, `failed` or `refused`, with the
//! digests of its inputs and outputs. A step the journal shows `done` with the same
//! inputs is skipped on resume. A step whose tool could not run is `failed` and the pass
//! goes on with the next goal; a check that ran and found "no" (a signature that is not
//! unique, say) is a `done` step with that answer, so honest negatives never trip the
//! harness's five-misses stop rule. The fence applies to every goal: nothing runs on an
//! RVA inside an opaque range. The stop and pause rules are checked between goals.
//!
//! Inputs of a step name what the step works on (goal, candidate RVA, build, sources),
//! never what it changes, so they are the same before and after the step ran.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};
use sledgehammer_discover::approvals::{
    judge_catalog, read_replications, ReplicationAttempt, ReplicationStrategy,
};
use sledgehammer_discover::attest::tool_names;
use sledgehammer_discover::goal_carry;
use sledgehammer_discover::goals::{
    load_from_project, open_or_init_project, save_to_project, EvidenceKind, EvidenceStance, Goal,
    GoalCatalog, GoalStatus, StarterPackId, GOALS_FILENAME,
};
use sledgehammer_discover::goals_ops::{
    is_forbidden_answer_key_path, GoalWorkspace, GoalWorkspaceConfig,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{self, read_private_input_with_limit};
use sledgehammer_discover::policy::CarryOnPatch;
use sledgehammer_discover::project::{IndexOptions, Project};
use sledgehammer_discover::run_directions::Directions;
use sledgehammer_discover::toolchain;
use sledgehammer_scan::{PeImage, TargetKind};

use crate::fence::{Fence, ToolCall};
use crate::game::capabilities::prior_projects;
use crate::harness::{Run, RunEnd, PLAYBOOK_STEP};
use crate::journal::{hash_value, NewEntry, Status, StepKey};
use crate::mission::{GoalSource, Mission};
use crate::policy::read_run_policy;
use crate::recon::{ReconReport, FRAMEWORK_MANIFEST};
use crate::rundir::write_json_atomic;

/// Schema identifier of `first-pass.json`.
pub const FIRST_PASS_SCHEMA: &str = "sledgehammer.autopilot-first-pass/1";
/// File name of the first-pass report in the run folder.
pub const FIRST_PASS_FILE: &str = "first-pass.json";
/// S2: index the EXE, or reuse the project of the same build.
pub const INDEX_STEP: &str = "index";
/// S3: load the goal sources into `goals.json`.
pub const LOAD_GOALS_STEP: &str = "load_goals";
/// S3: carry the approvals of the previous build that two independent roads place.
pub const CARRY_STEP: &str = "carry_approvals";
/// S4: ranked anchor suggestions for a goal with no candidate.
pub const ANCHORS_STEP: &str = "anchors";
/// S4: synthesize a second signature family (`goals auto-sig`).
pub const AUTO_SIG_STEP: &str = "auto_sig";
/// S4: resolve every signature of the candidate (`goals verify`).
pub const VERIFY_STEP: &str = "verify";
/// S4: cached Ghidra P-Code extraction (`goals decompile`).
pub const DECOMPILE_STEP: &str = "decompile";
/// S4: the deterministic readiness judge (`goals judge`).
pub const JUDGE_STEP: &str = "judge";
/// S4: a goal the fence keeps the tools off.
pub const FENCE_STEP: &str = "fence";
/// The steps of S4 in the order they run for one goal.
pub const GOAL_STEPS: [&str; 5] = [
    ANCHORS_STEP,
    AUTO_SIG_STEP,
    VERIFY_STEP,
    DECOMPILE_STEP,
    JUDGE_STEP,
];
/// Largest framework file the first pass reads.
const MAX_FRAMEWORK_FILE: u64 = 16 << 20;
/// Anchor suggestions kept per goal.
const MAX_ANCHORS: usize = 8;
/// Longest note of a step.
const NOTE_CHARS: usize = 300;

/// What a step did, for the journal.
#[derive(Debug, Clone)]
struct StepResult {
    status: Status,
    outputs: Value,
    note: Option<String>,
}

impl StepResult {
    fn done(outputs: Value, note: impl Into<String>) -> Self {
        Self {
            status: Status::Done,
            outputs,
            note: Some(note.into()),
        }
    }

    fn refused(note: impl Into<String>) -> Self {
        Self {
            status: Status::Refused,
            outputs: json!({ "refused": true }),
            note: Some(note.into()),
        }
    }
}

/// How one step went in this process.
#[derive(Debug, Clone, PartialEq)]
enum StepRun {
    /// The journal already shows it done with these inputs.
    Skipped,
    /// It ran and ended with this status.
    Ran(Status),
    /// Its tool could not run.
    Failed(String),
}

fn clip(text: &str) -> String {
    text.chars().take(NOTE_CHARS).collect()
}

/// Runs `f` as one journaled step, or skips it when the journal shows it `done` with
/// the same stage, step, goal and inputs.
fn run_step(
    run: &Run,
    stage: &str,
    step: &str,
    goal: Option<&str>,
    inputs: &Value,
    f: impl FnOnce() -> Result<StepResult, String>,
) -> Result<StepRun, String> {
    let digest = hash_value(inputs);
    let key = StepKey {
        stage: stage.to_owned(),
        step: step.to_owned(),
        tool: None,
        goal: goal.map(str::to_owned),
        inputs: Some(digest.clone()),
    };
    if run
        .summary()?
        .work()
        .iter()
        .any(|w| w.key == key && w.status == Status::Done)
    {
        return Ok(StepRun::Skipped);
    }
    let started = run.journal().append(
        NewEntry::new(stage, step, Status::Started)
            .goal(goal)
            .inputs(digest),
    )?;
    let t0 = Instant::now();
    let ms = || u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    match f() {
        Ok(result) => {
            let mut entry = NewEntry::ending(&started, result.status)
                .outputs(hash_value(&result.outputs))
                .ms(ms());
            if let Some(note) = &result.note {
                entry = entry.note(clip(note));
            }
            run.journal().append(entry)?;
            Ok(StepRun::Ran(result.status))
        }
        Err(why) => {
            run.journal().append(
                NewEntry::ending(&started, Status::Failed)
                    .note(clip(&why))
                    .ms(ms()),
            )?;
            Ok(StepRun::Failed(why))
        }
    }
}

/// The files a framework profile names, read for one run of the first pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameworkPaths {
    /// The framework's own ID from its manifest.
    pub framework_id: String,
    /// The profile used.
    pub profile_id: String,
    /// The profile's run directions.
    pub directions: Option<PathBuf>,
    /// The profile's engine pack.
    pub engine_pack: Option<PathBuf>,
    /// The file table keys are read from: the sync profile's requirements, else its
    /// address table.
    pub table: Option<PathBuf>,
    /// Which key of `[profiles.sync]` `table` came from.
    pub table_kind: Option<&'static str>,
}

/// A relative path inside the framework checkout: no root, no `..`, no backslash.
fn framework_file(root: &Path, rel: &str, what: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if rel.is_empty()
        || p.is_absolute()
        || rel.contains('\\')
        || p.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(format!(
            "{FRAMEWORK_MANIFEST}: {what} {rel:?} must be a relative path inside the framework"
        ));
    }
    let file = root.join(p);
    if is_forbidden_answer_key_path(&file) {
        return Err(format!(
            "{FRAMEWORK_MANIFEST}: {what} {rel:?} names an answer key, which no run reads"
        ));
    }
    Ok(file)
}

/// Reads the framework manifest and picks the mission's profile. `None` without a
/// framework.
///
/// # Errors
/// The manifest cannot be read or parsed, the profile is missing or ambiguous, or a
/// path in it leaves the framework.
pub fn framework_paths(mission: &Mission) -> Result<Option<FrameworkPaths>, String> {
    let Some(root) = &mission.game.framework else {
        return Ok(None);
    };
    let bytes = read_private_input_with_limit(&root.join(FRAMEWORK_MANIFEST), 1 << 20)
        .map_err(|e| format!("{}: {e}", root.join(FRAMEWORK_MANIFEST).display()))?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("{FRAMEWORK_MANIFEST} must be valid UTF-8"))?;
    let doc: toml::Table =
        toml::from_str(text).map_err(|e| format!("{FRAMEWORK_MANIFEST}: {e}"))?;
    let framework_id = doc
        .get("id")
        .and_then(toml::Value::as_str)
        .ok_or_else(|| format!("{FRAMEWORK_MANIFEST}: id is missing"))?
        .to_owned();
    let profiles: Vec<&toml::Table> = doc
        .get("profiles")
        .and_then(toml::Value::as_array)
        .map(|a| a.iter().filter_map(toml::Value::as_table).collect())
        .unwrap_or_default();
    let id_of = |t: &toml::Table| t.get("id").and_then(toml::Value::as_str).map(str::to_owned);
    let profile = match &mission.game.profile {
        Some(want) => profiles
            .iter()
            .find(|p| id_of(p).as_deref() == Some(want.as_str()))
            .ok_or_else(|| format!("{FRAMEWORK_MANIFEST} has no profile {want:?}"))?,
        None if profiles.len() == 1 => &profiles[0],
        None => {
            return Err(format!(
                "{FRAMEWORK_MANIFEST} declares {} profiles; set [game] profile in the mission",
                profiles.len()
            ))
        }
    };
    let profile_id =
        id_of(profile).ok_or_else(|| format!("{FRAMEWORK_MANIFEST}: a profile has no id"))?;
    let rel = |t: &toml::Table, key: &str| -> Result<Option<PathBuf>, String> {
        t.get(key)
            .map(|v| {
                let s = v.as_str().ok_or_else(|| {
                    format!("{FRAMEWORK_MANIFEST}: profile {profile_id:?} {key} must be a string")
                })?;
                framework_file(root, s, key)
            })
            .transpose()
    };
    let directions = rel(profile, "directions")?;
    let engine_pack = rel(profile, "engine_pack")?;
    let (table, table_kind) = match profile.get("sync").and_then(toml::Value::as_table) {
        Some(sync) => match (rel(sync, "requirements")?, rel(sync, "table_path")?) {
            (Some(file), _) => (Some(file), Some("requirements")),
            (None, Some(file)) => (Some(file), Some("table_path")),
            (None, None) => (None, None),
        },
        None => (None, None),
    };
    Ok(Some(FrameworkPaths {
        framework_id,
        profile_id,
        directions,
        engine_pack,
        table,
        table_kind,
    }))
}

/// The framework files S3 reads.
struct FrameworkFiles {
    paths: FrameworkPaths,
    directions: Option<Vec<u8>>,
    table: Option<Vec<u8>>,
}

impl FrameworkFiles {
    fn read(paths: FrameworkPaths, sources: &[GoalSource]) -> Result<Self, String> {
        let read = |file: &Option<PathBuf>| -> Result<Option<Vec<u8>>, String> {
            file.as_deref()
                .map(|p| {
                    read_private_input_with_limit(p, MAX_FRAMEWORK_FILE)
                        .map_err(|e| format!("{}: {e}", p.display()))
                })
                .transpose()
        };
        let wants_directions = sources.contains(&GoalSource::FrameworkWish)
            || sources.contains(&GoalSource::FrameworkScreenValue);
        let directions = if wants_directions {
            read(&paths.directions)?
        } else {
            None
        };
        let table = if sources.contains(&GoalSource::FrameworkTableKey) {
            read(&paths.table)?
        } else {
            None
        };
        Ok(Self {
            paths,
            directions,
            table,
        })
    }

    fn digest(&self) -> Value {
        let sha = |b: &Option<Vec<u8>>| b.as_deref().map(file_sha256);
        json!({
            "framework": self.paths.framework_id,
            "profile": self.paths.profile_id,
            "directions": sha(&self.directions),
            "table": sha(&self.table),
        })
    }
}

/// What S3 would add or change, as counts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LoadReport {
    /// Goals added.
    pub added: usize,
    /// Goals whose wording was refreshed.
    pub updated: usize,
    /// Goals that already existed.
    pub skipped_existing: usize,
    /// What each source did, in words.
    pub sources: Vec<String>,
}

impl LoadReport {
    fn add(&mut self, r: &sledgehammer_discover::goals::ImportReport, what: &str) {
        self.added += r.added;
        self.updated += r.updated;
        self.skipped_existing += r.skipped_existing;
        self.sources.push(format!(
            "{what}: {} added, {} refreshed, {} already there",
            r.added, r.updated, r.skipped_existing
        ));
    }
}

/// Applies the mission's goal sources to `catalog` in memory.
fn apply_sources(
    catalog: &mut GoalCatalog,
    mission: &Mission,
    files: Option<&FrameworkFiles>,
) -> Result<LoadReport, String> {
    let mut report = LoadReport::default();
    let sources = &mission.goals.sources;
    if let Some(f) = files {
        if catalog.framework_id.is_none() {
            catalog.framework_id = Some(f.paths.framework_id.clone());
        }
        let wish = sources.contains(&GoalSource::FrameworkWish);
        let value = sources.contains(&GoalSource::FrameworkScreenValue);
        if wish || value {
            let bytes = f.directions.as_deref().ok_or_else(|| {
                format!(
                    "profile {:?} names no run directions, so framework wishes and screen values have nothing to read",
                    f.paths.profile_id
                )
            })?;
            let mut directions = Directions::parse(bytes)?;
            if !wish {
                directions.wishes.clear();
            }
            if !value {
                directions.values.clear();
            }
            let r = catalog.import_run_directions(&directions);
            report.add(&r, "framework wishes and screen values");
        }
        if sources.contains(&GoalSource::FrameworkTableKey) {
            match f.table.as_deref() {
                Some(bytes) => {
                    let r = catalog.import_framework_table_bytes(bytes)?;
                    report.add(&r, "framework table keys");
                }
                None => report.sources.push(
                    "framework table keys: the profile declares no [profiles.sync] requirements or table_path, so there are none"
                        .to_owned(),
                ),
            }
        }
    }
    if sources.contains(&GoalSource::StarterPack) {
        for name in &mission.goals.starter_packs {
            let pack = StarterPackId::parse_id(name)
                .ok_or_else(|| format!("starter pack {name:?} is unknown"))?;
            let r = catalog.add_starter_pack(pack);
            report.add(&r, &format!("starter pack {name}"));
        }
    }
    if sources.contains(&GoalSource::EnginePack) {
        report.sources.push(
            "engine pack goals: engine packs list no goals today, so there are none".to_owned(),
        );
    }
    Ok(report)
}

/// The steps of S2 that the project folder needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProjectState {
    /// No project yet: S2 indexes the EXE.
    Missing,
    /// A project of this build exists: S2 reuses it.
    SameBuild,
    /// A project of another build exists: S2 refuses.
    OtherBuild {
        /// The first 12 hex digits of its build.
        build: String,
    },
    /// The folder holds a project that cannot be read.
    Unreadable {
        /// Why.
        reason: String,
    },
}

/// What the project folder holds, for the EXE with digest `exe_sha256`.
#[must_use]
pub fn project_state(project: &Path, exe_sha256: &str) -> ProjectState {
    if !project.join("project.json").exists() {
        return ProjectState::Missing;
    }
    match Project::open(project) {
        Ok(p) if p.main_sha256 == exe_sha256 => ProjectState::SameBuild,
        Ok(p) => ProjectState::OtherBuild {
            build: p.main_sha256.chars().take(12).collect(),
        },
        Err(reason) => ProjectState::Unreadable { reason },
    }
}

/// The marker file that tells the indexer a folder may hold a project.
const PROJECT_MARKER: &str = ".sledgehammer-project";

/// The run folder lives inside the project folder, so by the time S2 runs the folder
/// is no longer empty and the indexer would refuse it. When the only thing in it is
/// the autopilot's own `autopilot` folder, mark it as a project folder, as the indexer
/// does for an empty one. Anything else in the folder is left for the indexer to judge.
fn mark_own_folder(project: &Path) -> Result<(), String> {
    let marker = project.join(PROJECT_MARKER);
    if marker.exists() {
        return Ok(());
    }
    let mut names = Vec::new();
    for entry in std::fs::read_dir(project).map_err(|e| format!("{}: {e}", project.display()))? {
        names.push(entry.map_err(|e| e.to_string())?.file_name());
    }
    if names.iter().all(|n| n == "autopilot") {
        std::fs::write(&marker, b"1").map_err(|e| format!("{}: {e}", marker.display()))?;
    }
    Ok(())
}

fn index_project(
    run: &Run,
    recon: &ReconReport,
    paths: &Result<Option<FrameworkPaths>, String>,
) -> Result<StepResult, String> {
    let mission = run.mission();
    let project = &mission.game.project;
    match project_state(project, &recon.exe_sha256) {
        ProjectState::SameBuild => {
            let saved =
                goal_carry::save_missing_baseline(project, &mission.game.exe, &recon.exe_sha256);
            return Ok(StepResult::done(
                json!({ "build": recon.exe_sha256 }),
                match saved {
                    Ok(_) => "reused the project of this build".to_owned(),
                    Err(e) => format!(
                        "reused the project of this build; no record for carrying approvals: {e}"
                    ),
                },
            ))
        }
        ProjectState::OtherBuild { build } => {
            return Err(format!(
                "the project folder holds the project of another build ({build}); this mission's EXE is {}. Use a new project folder for this build, or the old EXE",
                &recon.exe_sha256[..12]
            ))
        }
        ProjectState::Unreadable { reason } => {
            return Err(format!(
                "the project folder holds a project that cannot be read: {reason}"
            ))
        }
        ProjectState::Missing => {}
    }
    let framework = paths.clone()?;
    let mut options = offline::Options {
        root: mission.install_root(),
        out: project.clone(),
        resume: run.resume_index,
        ..offline::Options::default()
    };
    options.index = IndexOptions {
        exe_only: true,
        exe: Some(mission.game.exe.clone()),
        ..IndexOptions::default()
    };
    if let Some(f) = &framework {
        // Both or neither, as a framework profile declares them.
        if let (Some(pack), Some(directions)) = (&f.engine_pack, &f.directions) {
            options.engine_pack = Some(pack.clone());
            options.directions = Some(directions.clone());
        }
    }
    mark_own_folder(project)?;
    let flags = run.dir();
    let outcome = offline::run(
        &options,
        || {
            let f = flags.flags();
            f.stop || f.pause
        },
        |_| {},
    )?;
    let after = Project::open(project)?;
    if after.main_sha256 != recon.exe_sha256 {
        return Err("the new project's build is not the EXE recon read".to_owned());
    }
    let s = &outcome.run.index;
    Ok(StepResult::done(
        // Like a reused project's, so a step cut before its `done` line and run again
        // after the project was written ends the same.
        json!({ "build": after.main_sha256 }),
        format!("indexed: {} modules, {} functions", s.modules, s.functions),
    ))
}

/// Writes `goals.json` only when its bytes change.
fn save_if_changed(project: &Path, catalog: &GoalCatalog) -> Result<bool, String> {
    let mut bytes = serde_json::to_vec_pretty(catalog).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    let on_disk = std::fs::read(project.join(GOALS_FILENAME)).ok();
    if on_disk.as_deref() == Some(bytes.as_slice()) {
        return Ok(false);
    }
    save_to_project(project, catalog)?;
    Ok(true)
}

fn load_goals(
    run: &Run,
    files: Result<Option<FrameworkFiles>, String>,
) -> Result<StepResult, String> {
    let mission = run.mission();
    let project = &mission.game.project;
    let files = files?;
    let (mut catalog, _) = open_or_init_project(project)?;
    let report = apply_sources(&mut catalog, mission, files.as_ref())?;
    let saved = save_if_changed(project, &catalog)?;
    let counts = catalog.counts();
    // What the step reports in its output is the same whether it ran once or ran again
    // after a cut; what it changed this time goes in the note.
    let ids: Vec<&str> = catalog.goals.iter().map(|g| g.id.as_str()).collect();
    Ok(StepResult::done(
        json!({ "total": counts.total, "goals": ids }),
        format!(
            "{} goals ({} added, {} refreshed); {}",
            counts.total,
            report.added,
            report.updated,
            if saved {
                "goals.json written"
            } else {
                "goals.json unchanged"
            }
        ),
    ))
}

/// The projects of older builds whose approvals this run may carry, newest first: the one
/// the mission names, or in folder mode the earlier projects of the same game.
fn carry_sources(run: &Run) -> Result<Vec<PathBuf>, String> {
    let policy = read_run_policy(run.dir())?.effective;
    if policy.carry_on_patch == CarryOnPatch::Off {
        return Ok(Vec::new());
    }
    let game = &run.mission().game;
    if let Some(from) = &game.carry_from {
        return Ok(vec![from.clone()]);
    }
    Ok(match (&game.install, run.dir().game_number()) {
        (Some(install), Some(_)) => prior_projects(&game.project, install, &game.exe)
            .map(|p| p.dir)
            .collect(),
        _ => Vec::new(),
    })
}

/// Carries approvals from each of `sources` in turn. A goal that a newer project approved,
/// held or worked on is settled there, so an older project has no say in it.
fn carry_approvals(
    run: &Run,
    recon: &ReconReport,
    sources: &[PathBuf],
) -> Result<StepResult, String> {
    let game = &run.mission().game;
    let build = recon.exe_sha256.as_str();
    let bytes = std::fs::read(&game.exe).map_err(|e| format!("{}: {e}", game.exe.display()))?;
    if file_sha256(&bytes) != build {
        return Err("the EXE changed since recon".into());
    }
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
    let fence = Fence::new(run.mission(), recon, &game.project);
    let allow = |goal: &Goal| fence.check_goal(goal).map_err(|r| r.to_string());

    let mut settled = BTreeSet::new();
    let mut total: Option<goal_carry::Report> = None;
    let mut problems = Vec::new();
    for from in sources {
        let options = goal_carry::Options {
            from: Some(from),
            skip: &settled,
            allow: &allow,
            ..goal_carry::Options::default()
        };
        match goal_carry::carry(&game.project, &image, build, &options) {
            Ok(report) => match total.as_mut() {
                Some(t) => t.append(report),
                None => total = Some(report),
            },
            Err(e) => problems.push(e),
        }
        // Without this project's goals nothing older can be trusted to be still wanted.
        let Ok(Some(catalog)) = load_from_project(from) else {
            break;
        };
        settled.extend(
            catalog
                .goals
                .into_iter()
                .filter(|g| g.status != GoalStatus::Pending || g.candidate.is_some())
                .map(|g| g.id),
        );
    }
    let Some(report) = total else {
        return Err(problems.join("; "));
    };
    report.save(&game.project)?;
    let ids: Vec<&String> = report
        .copied
        .iter()
        .chain(report.carried.iter().map(|c| &c.goal_id))
        .collect();
    let mut note = format!(
        "{} approvals carried, {} left on hold",
        report.carried.len() + report.copied.len(),
        report.left.len()
    );
    for problem in problems {
        note.push_str("; ");
        note.push_str(&problem);
    }
    Ok(StepResult::done(json!({ "carried": ids }), note))
}

/// Whether a step will run for a goal, and why not when it will not.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    Run,
    Skip(&'static str),
}

/// What the decisions of S4 read besides the goal.
struct Context<'a> {
    build: &'a str,
    // None when the mission opts out. Probe at most once per pass and only
    // for a verified function that still needs decompilation.
    toolchain: Option<&'a OnceCell<bool>>,
    replications: &'a [ReplicationAttempt],
}

fn candidate_rva(goal: &Goal) -> Option<u32> {
    goal.candidate.as_ref().and_then(|c| c.rva)
}

fn has_candidate_signatures(goal: &Goal) -> bool {
    goal.candidate
        .as_ref()
        .is_some_and(|c| !c.signatures.is_empty())
}

/// How many kinds of signature the goal's candidate has.
fn signature_families(goal: &Goal) -> usize {
    let mut kinds: Vec<String> = goal
        .candidate
        .iter()
        .flat_map(|c| &c.signatures)
        .filter_map(|s| {
            serde_json::to_value(s)
                .ok()?
                .get("kind")?
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    kinds.sort();
    kinds.dedup();
    kinds.len()
}

fn is_open(goal: &Goal) -> bool {
    matches!(
        goal.status,
        GoalStatus::Pending | GoalStatus::Lead | GoalStatus::ObservedLive
    )
}

fn has_prior_auto_sig(goal: &Goal, ctx: &Context<'_>) -> bool {
    ctx.replications.iter().any(|r| {
        r.goal_id == goal.id
            && r.build == ctx.build
            && r.strategy == ReplicationStrategy::OrthogonalSignature
            && r.candidate_rva == candidate_rva(goal)
            && r.attested_by
                .as_ref()
                .is_some_and(|a| a.name() == tool_names::AUTO_SIG)
    })
}

fn anchors_decision(goal: &Goal) -> Decision {
    if goal.candidate.is_some() {
        Decision::Skip("the goal has a candidate already")
    } else {
        Decision::Run
    }
}

fn auto_sig_decision(goal: &Goal, verified: bool, ctx: &Context<'_>) -> Decision {
    if !matches!(goal.status, GoalStatus::Lead | GoalStatus::ObservedLive) {
        return Decision::Skip("only a lead or an observed goal has a candidate to sign");
    }
    if candidate_rva(goal).is_none() {
        return Decision::Skip("the candidate has no RVA yet");
    }
    if has_prior_auto_sig(goal, ctx) {
        return Decision::Skip("auto-sig already ran for this candidate on this build");
    }
    if verified && signature_families(goal) >= 2 {
        return Decision::Skip("verified, with two signature families");
    }
    Decision::Run
}

fn verify_decision(goal: &Goal) -> Decision {
    if has_candidate_signatures(goal) || candidate_rva(goal).is_some() {
        Decision::Run
    } else {
        Decision::Skip("the goal has no candidate to verify")
    }
}

fn decompile_decision(goal: &Goal, verified: bool, ctx: &Context<'_>) -> Decision {
    let Some(installed) = ctx.toolchain else {
        return Decision::Skip("the mission skips automatic decompilation");
    };
    if goal.kind != TargetKind::Function || candidate_rva(goal).is_none() {
        return Decision::Skip("only a function candidate with an RVA is decompiled");
    }
    if !verified {
        return Decision::Skip("the candidate is not verified on this build");
    }
    if has_ghidra_evidence(goal) {
        return Decision::Skip("the goal has Ghidra evidence already");
    }
    if !*installed.get_or_init(|| toolchain::status(None).is_ok_and(|s| s.installed)) {
        return Decision::Skip("no cached Ghidra toolchain");
    }
    Decision::Run
}

fn has_ghidra_evidence(goal: &Goal) -> bool {
    goal.evidence.iter().any(|e| {
        e.kind == EvidenceKind::GhidraPcode && e.stance == EvidenceStance::Supporting && !e.stale
    })
}

/// The plan's one line for the tool-run replications (which of them run depends on what
/// the judge suggests when the pass gets there).
const REPLICATIONS_PLAN_STEP: &str = "replications";

fn replications_decision(goal: &Goal) -> Decision {
    if candidate_rva(goal).is_some() {
        Decision::Run
    } else {
        Decision::Skip("no candidate to replicate")
    }
}

fn judge_decision(goal: &Goal) -> Decision {
    if goal.candidate.is_some() {
        Decision::Run
    } else {
        Decision::Skip("no candidate: the judge's answer is needs_more_research")
    }
}

/// The fence's answer for the RVAs a goal's tools would touch.
fn fence_refusal(fence: &Fence, goal: &Goal) -> Option<String> {
    fence.check_goal(goal).err().map(|r| r.to_string())
}

/// S4: the tool-run struct slice (`run_replication`).
pub const REPLICATE_STRUCT_SLICE_STEP: &str = "replicate_struct_slice";
/// S4: the tool-run orthogonal-signature check (`run_replication`).
pub const REPLICATE_SIGNATURES_STEP: &str = "replicate_signatures";
/// S4: the tool-run rival elimination (`run_replication`).
pub const REPLICATE_RIVALS_STEP: &str = "replicate_rivals";

/// The tool-run replication strategies in the fixed order the first pass runs them: the
/// step, the strategy and the tool name that attests it. P-Code is not here: the
/// `decompile` step already runs it where a Ghidra toolchain exists.
const REPLICATIONS: [(&str, ReplicationStrategy, &str); 3] = [
    (
        REPLICATE_STRUCT_SLICE_STEP,
        ReplicationStrategy::StructSlice,
        tool_names::REPLICATE_STRUCT_SLICE,
    ),
    (
        REPLICATE_SIGNATURES_STEP,
        ReplicationStrategy::OrthogonalSignature,
        tool_names::REPLICATE_SIGNATURES,
    ),
    (
        REPLICATE_RIVALS_STEP,
        ReplicationStrategy::RivalElimination,
        tool_names::REPLICATE_RIVALS,
    ),
];

/// Whether a tool already recorded this strategy for this candidate on this build.
fn has_tool_attempt(
    replications: &[ReplicationAttempt],
    goal: &str,
    build: &str,
    rva: Option<u32>,
    strategy: ReplicationStrategy,
    tool: &str,
) -> bool {
    replications.iter().any(|r| {
        r.goal_id == goal
            && r.build == build
            && r.strategy == strategy
            && r.candidate_rva == rva
            && r.attested_by.as_ref().is_some_and(|a| a.name() == tool)
    })
}

/// The tool-run replications. It runs after the deterministic tools and before the
/// judge, once per open goal that has a candidate, so the judge sees what the
/// replications record.
///
/// It asks the judge which replications the goal still needs, and runs the offline ones
/// it suggests (struct slice, orthogonal signature, rival elimination) in that fixed
/// order. Each is `ws.run_replication`, which writes the attempt through
/// `record_replication_attempt` with a `tool:` attestation, and each is a journaled step
/// of its own: skipped on resume when the journal shows it done with the same inputs. A
/// strategy that cannot run on the goal records nothing and the step says why. The result
/// of a replication is the tool's: this function never writes one.
///
/// # Errors
/// Only a run journal that cannot be written; a tool that cannot run is a `failed` step.
pub fn tool_run_replications(run: &Run, ws: &mut GoalWorkspace, goal: &str) -> Result<(), String> {
    let build = ws.build().to_owned();
    let current = snapshot(ws, goal)?;
    if candidate_rva(&current).is_none() {
        return Ok(());
    }
    let judged = ws.judge_goals(&json!({ "goal_id": goal }))?;
    let suggested: Vec<String> = judged["judgements"][0]["suggested_replications"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["strategy"].as_str().map(str::to_owned))
        .collect();
    for (step, strategy, tool) in REPLICATIONS {
        let cut = interrupted(run, step, goal)?;
        if !suggested.iter().any(|s| s == strategy.as_str()) && !cut {
            continue;
        }
        let current = snapshot(ws, goal)?;
        let rva = candidate_rva(&current);
        let prior = has_tool_attempt(
            &read_replications(project_of(run))?,
            goal,
            &build,
            rva,
            strategy,
            tool,
        );
        if prior && !cut {
            continue;
        }
        run_step(
            run,
            "S4",
            step,
            Some(goal),
            &goal_inputs(&current, &build, step),
            || {
                if prior {
                    return Ok(StepResult::done(
                        json!({ "recorded": true }),
                        "the replication had run before the step was cut",
                    ));
                }
                let report = ws.run_replication(goal, strategy, &[])?;
                Ok(StepResult::done(
                    json!({ "recorded": report.recorded, "outcome": report.outcome }),
                    format!(
                        "{}: {}",
                        report.outcome.map_or("not available", |o| o.as_str()),
                        report.summary
                    ),
                ))
            },
        )?;
    }
    Ok(())
}

/// What `goals brief` suggests for a goal, as RVAs and signals only, outside the fence's
/// opaque ranges.
fn suggested_anchors(
    ws: &mut GoalWorkspace,
    fence: &Fence,
    goal: &str,
) -> Result<Vec<Value>, String> {
    let brief = ws.goal_brief(&json!({ "goal_id": goal }))?;
    let mut out = Vec::new();
    for item in brief
        .get("suggested_anchors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let rva = item.get("rva").cloned().unwrap_or(Value::Null);
        let args = json!({ "rva": rva });
        let call = ToolCall {
            tool: "first_pass",
            args: &args,
            live: false,
            rva_is_offset: false,
        };
        if fence.check(&call).is_ok() {
            out.push(json!({ "rva": rva, "signals": item.get("signals").cloned().unwrap_or(Value::Null) }));
        }
        if out.len() >= MAX_ANCHORS {
            break;
        }
    }
    Ok(out)
}

fn hex(rva: Option<u32>) -> Value {
    rva.map_or(Value::Null, |r| json!(format!("0x{r:X}")))
}

/// The stable identity of the work on a goal, shared by its steps.
fn goal_inputs(goal: &Goal, build: &str, step: &str) -> Value {
    json!({
        "step": step,
        "goal": goal.id,
        "kind": goal.kind.as_str(),
        "build": build,
        "candidate_rva": hex(candidate_rva(goal)),
    })
}

fn verified_on_build(ws: &mut GoalWorkspace, id: &str) -> bool {
    let cat = ws.catalog_mut();
    cat.get(id)
        .is_some_and(|g| cat.assess(g).locator_verified_on_build)
}

fn snapshot(ws: &mut GoalWorkspace, id: &str) -> Result<Goal, String> {
    ws.catalog_mut()
        .get(id)
        .cloned()
        .ok_or_else(|| format!("goal {id:?} is gone from goals.json"))
}

/// Stops the run for a failure the pass cannot go on from, unless a flag halts it first.
fn fatal(run: &Run, what: &str, why: &str) -> Result<Option<RunEnd>, String> {
    if let Some(halt) = run.halt_check()? {
        return run.halt(&halt).map(Some);
    }
    run.stop_with(format!("first pass: {what} failed: {why}"))
}

/// Runs the deterministic first pass (stages S2 to S4). `Some` when the run ended there.
///
/// # Errors
/// The journal, `state.json` or a run file cannot be written, or recon's report is gone.
/// A tool that fails ends only its own step.
pub fn first_pass(run: &Run) -> Result<Option<RunEnd>, String> {
    if run.summary()?.finished("S2", PLAYBOOK_STEP, Status::Done) {
        return Ok(None);
    }
    run.set_stage("S2")?;
    let mission = run.mission();
    let recon = run.recon()?;
    let started =
        run.journal()
            .append(
                NewEntry::new("S2", PLAYBOOK_STEP, Status::Started).inputs(hash_value(
                    &serde_json::to_value(mission).map_err(|e| e.to_string())?,
                )),
            )?;
    let t0 = Instant::now();
    let paths = framework_paths(mission);

    // S2 index.
    let inputs = json!({ "step": INDEX_STEP, "build": recon.exe_sha256,
        "framework": paths.as_ref().ok().and_then(|p| p.as_ref().map(|p| (&p.framework_id, &p.profile_id))) });
    let index = run_step(run, "S2", INDEX_STEP, None, &inputs, || {
        index_project(run, &recon, &paths)
    })?;
    if let StepRun::Failed(why) = &index {
        return fatal(run, "the index", why);
    }
    if let Some(halt) = run.halt_check()? {
        return run.halt(&halt).map(Some);
    }

    // S3 load goals.
    run.set_stage("S3")?;
    let files = paths.and_then(|p| {
        p.map(|p| FrameworkFiles::read(p, &mission.goals.sources))
            .transpose()
    });
    let inputs = json!({
        "step": LOAD_GOALS_STEP,
        "build": recon.exe_sha256,
        "sources": mission.goals.sources,
        "starter_packs": mission.goals.starter_packs,
        "files": match &files { Ok(Some(f)) => f.digest(), Ok(None) => Value::Null, Err(e) => json!({ "error": e }) },
    });
    let loaded = run_step(run, "S3", LOAD_GOALS_STEP, None, &inputs, || {
        load_goals(run, files)
    })?;
    if let StepRun::Failed(why) = &loaded {
        return fatal(run, "loading goals", why);
    }
    if let Some(halt) = run.halt_check()? {
        return run.halt(&halt).map(Some);
    }

    // S3 carry approvals. The run goes on without them when it fails.
    let sources = carry_sources(run)?;
    if !sources.is_empty() {
        let inputs = json!({ "step": CARRY_STEP, "build": recon.exe_sha256, "from": sources });
        run_step(run, "S3", CARRY_STEP, None, &inputs, || {
            carry_approvals(run, &recon, &sources)
        })?;
        if let Some(halt) = run.halt_check()? {
            return run.halt(&halt).map(Some);
        }
    }

    // S4 offline solve.
    run.set_stage("S4")?;
    if let Some(end) = solve(run, &recon)? {
        return Ok(Some(end));
    }
    let report = build_report(run, &recon)?;
    write_json_atomic(&run.dir().path().join(FIRST_PASS_FILE), &report)?;
    if let Ok(Some(catalog)) = load_from_project(&mission.game.project) {
        let install_root = crate::input_bindings::infer_install_root(&mission.game.exe);
        let bindings = install_root
            .as_deref()
            .map(crate::input_bindings::discover_input_bindings)
            .unwrap_or_default();
        let directions = run_directions(mission);
        let plan = crate::keystone::build_keystone_plan(&catalog, directions.as_ref(), &bindings);
        let _ = write_json_atomic(
            &run.dir().path().join(crate::keystone::KEYSTONE_PLAN_FILE),
            &plan,
        );
    }
    run.journal().append(
        NewEntry::ending(&started, Status::Done)
            .outputs(hash_value(&json!({ "goals": report["counts"] })))
            .note(format!(
                "first pass over {} goals; report in {FIRST_PASS_FILE}",
                report["counts"]["total"]
            ))
            .ms(u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)),
    )?;
    Ok(None)
}

/// The run directions a mission plays by ([`directions_file`](crate::live_session::directions_file));
/// `None` when there are none, or they are invalid.
pub(crate) fn run_directions(mission: &Mission) -> Option<Directions> {
    let bytes = std::fs::read(crate::live_session::directions_file(mission)?).ok()?;
    Directions::parse(&bytes).ok()
}

/// S4 over every open goal. `Some` when the run ended between goals.
fn solve(run: &Run, recon: &ReconReport) -> Result<Option<RunEnd>, String> {
    let mission = run.mission();
    let project = &mission.game.project;
    let fence = Fence::new(mission, recon, project);
    let mut ws = match GoalWorkspace::open(GoalWorkspaceConfig {
        redact: mission.settings.redact,
        exe_path: Some(mission.game.exe.clone()),
        ..GoalWorkspaceConfig::offline(project.clone())
    }) {
        Ok(ws) => ws,
        Err(e) => return fatal(run, "opening the project", &e),
    };
    let toolchain = (!mission.settings.skip_auto_decompile).then(OnceCell::new);
    let build = recon.exe_sha256.as_str();
    let order: Vec<String> = {
        let cat = ws.catalog_mut();
        cat.topological_order()
            .unwrap_or_else(|_| cat.goals.iter().map(|g| g.id.clone()).collect())
    };
    for id in order {
        if let Some(halt) = run.halt_check()? {
            return run.halt(&halt).map(Some);
        }
        let Some(goal) = ws.catalog_mut().get(&id).cloned() else {
            continue;
        };
        if !is_open(&goal) {
            continue;
        }
        solve_goal(run, &mut ws, &fence, build, toolchain.as_ref(), &goal)?;
    }
    Ok(None)
}

fn solve_goal(
    run: &Run,
    ws: &mut GoalWorkspace,
    fence: &Fence,
    build: &str,
    toolchain: Option<&OnceCell<bool>>,
    goal: &Goal,
) -> Result<(), String> {
    let id = goal.id.as_str();
    if let Some(why) = fence_refusal(fence, goal) {
        run_step(
            run,
            "S4",
            FENCE_STEP,
            Some(id),
            &goal_inputs(goal, build, FENCE_STEP),
            || Ok(StepResult::refused(why)),
        )?;
        return Ok(());
    }

    if anchors_decision(goal) == Decision::Run {
        run_step(
            run,
            "S4",
            ANCHORS_STEP,
            Some(id),
            &goal_inputs(goal, build, ANCHORS_STEP),
            || {
                let anchors = suggested_anchors(ws, fence, id)?;
                Ok(StepResult::done(
                    json!({ "anchors": anchors }),
                    format!("{} suggested anchors, none proposed", anchors.len()),
                ))
            },
        )?;
    }

    // auto_sig.
    ws.reload_goals()?;
    let replications = read_replications(project_of(run))?;
    let verified = verified_on_build(ws, id);
    let current = snapshot(ws, id)?;
    let ctx = Context {
        build,
        toolchain,
        replications: &replications,
    };
    // A step that started and never ended runs again, even when its tool already did
    // its work before the cut: it then closes the step without running the tool twice.
    let cut_auto_sig = interrupted(run, AUTO_SIG_STEP, id)?;
    if auto_sig_decision(&current, verified, &ctx) == Decision::Run || cut_auto_sig {
        let prior = has_prior_auto_sig(&current, &ctx);
        run_step(
            run,
            "S4",
            AUTO_SIG_STEP,
            Some(id),
            &goal_inputs(&current, build, AUTO_SIG_STEP),
            || {
                let note = if prior {
                    "auto-sig had run before the step was cut".to_owned()
                } else {
                    let out = ws.auto_sig_goals(&[id.to_owned()])?;
                    let r = &out["results"][0];
                    format!(
                        "signatures {} -> {}",
                        r["signatures_before"], r["signatures_after"]
                    )
                };
                // The output is the same whether the tool ran now or before a cut.
                let after = snapshot(ws, id)?;
                let verified = verified_on_build(ws, id);
                Ok(StepResult::done(
                    json!({ "verified": verified, "families": signature_families(&after) }),
                    format!("{note}; verified: {verified}"),
                ))
            },
        )?;
    }

    // verify.
    let current = snapshot(ws, id)?;
    if verify_decision(&current) == Decision::Run {
        run_step(
            run,
            "S4",
            VERIFY_STEP,
            Some(id),
            &goal_inputs(&current, build, VERIFY_STEP),
            || {
                let out = ws.verify_candidates(&json!({ "goal_id": id }))?;
                let r = out["results"].get(0).cloned().unwrap_or(Value::Null);
                let ok = r["ok"].as_bool().unwrap_or(false);
                Ok(StepResult::done(
                    json!({ "ok": ok, "resolved": r["resolved_value"], "errors": r["errors"] }),
                    if ok {
                        "verified: every signature resolves to the candidate".to_owned()
                    } else {
                        format!("not verified: {}", r["errors"])
                    },
                ))
            },
        )?;
    }

    // decompile.
    let verified = verified_on_build(ws, id);
    let current = snapshot(ws, id)?;
    let cut_decompile = interrupted(run, DECOMPILE_STEP, id)?;
    if decompile_decision(&current, verified, &ctx) == Decision::Run || cut_decompile {
        if let Some(rva) = candidate_rva(&current) {
            let have = has_ghidra_evidence(&current);
            run_step(
                run,
                "S4",
                DECOMPILE_STEP,
                Some(id),
                &goal_inputs(&current, build, DECOMPILE_STEP),
                || {
                    if !have {
                        ws.decompile_target(
                            &json!({ "rva": format!("0x{rva:X}"), "goal_id": id }),
                        )?;
                    }
                    Ok(StepResult::done(
                        json!({ "attached": true }),
                        "decompile receipt attached",
                    ))
                },
            )?;
        }
    }

    // The tool-run replications the judge suggests.
    tool_run_replications(run, ws, id)?;

    // judge.
    let current = snapshot(ws, id)?;
    if judge_decision(&current) == Decision::Run {
        run_step(
            run,
            "S4",
            JUDGE_STEP,
            Some(id),
            &goal_inputs(&current, build, JUDGE_STEP),
            || {
                let out = ws.judge_goals(&json!({ "goal_id": id }))?;
                let j = out["judgements"].get(0).cloned().unwrap_or(Value::Null);
                Ok(StepResult::done(
                    json!({ "tier": j["tier"], "roads": j["corroboration_roads"] }),
                    format!("tier {}", j["tier"]),
                ))
            },
        )?;
    }
    Ok(())
}

/// Whether the journal holds a `started` line of this step for this goal that never ended.
fn interrupted(run: &Run, step: &str, goal: &str) -> Result<bool, String> {
    Ok(run
        .summary()?
        .open_steps()
        .iter()
        .any(|e| e.stage == "S4" && e.step == step && e.goal.as_deref() == Some(goal)))
}

fn project_of(run: &Run) -> &Path {
    &run.mission().game.project
}

/// `first-pass.json`: where each goal ended up, and what the pass did for it.
fn build_report(run: &Run, recon: &ReconReport) -> Result<Value, String> {
    let mission = run.mission();
    let project = &mission.game.project;
    let catalog = load_from_project(project)?.ok_or_else(|| "goals.json is missing".to_owned())?;
    let replications = read_replications(project)?;
    let tiers: std::collections::BTreeMap<String, String> =
        judge_catalog(&catalog, &replications, None)?
            .into_iter()
            .map(|j| (j.goal_id, j.tier.as_str().to_owned()))
            .collect();
    let summary = run.summary()?;
    let fence = Fence::new(mission, recon, project);
    let mut ws = GoalWorkspace::open(GoalWorkspaceConfig {
        redact: true,
        exe_path: Some(mission.game.exe.clone()),
        ..GoalWorkspaceConfig::offline(project.clone())
    })?;
    let mut goals = Vec::new();
    for goal in &catalog.goals {
        let assess = catalog.assess(goal);
        let steps: Vec<Value> = summary
            .work()
            .iter()
            .filter(|w| w.key.goal.as_deref() == Some(goal.id.as_str()) && w.key.stage == "S4")
            .map(|w| json!({ "step": w.key.step, "status": w.status }))
            .collect();
        let anchors = if goal.candidate.is_none() && is_open(goal) {
            suggested_anchors(&mut ws, &fence, &goal.id).unwrap_or_default()
        } else {
            Vec::new()
        };
        goals.push(json!({
            "id": goal.id,
            "status": goal.status.as_str(),
            "source": goal.source.kind_name(),
            "candidate_rva": hex(candidate_rva(goal)),
            "verified_on_build": assess.locator_verified_on_build,
            "signature_families": signature_families(goal),
            "tier": tiers.get(&goal.id),
            "carried_from": goal.approval.as_ref().and_then(|a| a.carried.as_ref()).map(|c| &c.from_build),
            "steps": steps,
            "suggested_anchors": anchors,
        }));
    }
    Ok(json!({
        "schema": FIRST_PASS_SCHEMA,
        "run_id": run.dir().id(),
        "build": recon.exe_sha256,
        "counts": catalog.counts(),
        "goals": goals,
    }))
}

/// One goal's planned steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlannedStep {
    /// The step.
    pub step: &'static str,
    /// Whether it would run from the goal's state now.
    pub runs: bool,
    /// Why it would not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why_not: Option<&'static str>,
}

fn planned(step: &'static str, d: Decision) -> PlannedStep {
    match d {
        Decision::Run => PlannedStep {
            step,
            runs: true,
            why_not: None,
        },
        Decision::Skip(why) => PlannedStep {
            step,
            runs: false,
            why_not: Some(why),
        },
    }
}

/// What `plan` shows of the first pass, which the `none` and `claude-code` backends run
/// after recon: its steps, per goal, from the project as it is now (and the goals S3
/// would add). Reads only: no project, no goal and no run file changes.
#[must_use]
pub fn plan(mission: &Mission, recon: Option<&ReconReport>) -> Value {
    let mut problems: Vec<String> = Vec::new();
    let Some(recon) = recon else {
        return json!({
            "backend": mission.model.backend.as_str(),
            "stages": stage_lines(),
            "goals": "unknown until recon works",
            "problems": ["recon failed, so the first pass cannot be planned"],
        });
    };
    let project = &mission.game.project;
    let state = project_state(project, &recon.exe_sha256);
    let mut index = match &state {
        ProjectState::Missing => "would index the EXE into the project folder".to_owned(),
        ProjectState::SameBuild => "would reuse the project of this build".to_owned(),
        ProjectState::OtherBuild { build } => {
            format!("would refuse: the project folder holds another build ({build})")
        }
        ProjectState::Unreadable { reason } => format!("would refuse: {reason}"),
    };
    let mut catalog = match state {
        ProjectState::SameBuild => open_or_init_project(project).map(|(c, _)| c),
        _ => GoalCatalog::new_with_defaults(&recon.exe_sha256, None),
    };
    let mut load = LoadReport::default();
    let paths = framework_paths(mission);
    if let Err(e) = &paths {
        problems.push(e.clone());
    }
    if let Ok(cat) = catalog.as_mut() {
        let files = paths.and_then(|p| {
            p.map(|p| FrameworkFiles::read(p, &mission.goals.sources))
                .transpose()
        });
        match files.and_then(|f| apply_sources(cat, mission, f.as_ref())) {
            Ok(r) => load = r,
            Err(e) => problems.push(e),
        }
    }
    let catalog = match catalog {
        Ok(c) => c,
        Err(e) => {
            index = format!("{index}; goals cannot be read: {e}");
            return json!({
                "backend": mission.model.backend.as_str(),
                "stages": stage_lines(),
                "index": index,
                "problems": [e],
            });
        }
    };
    let replications = read_replications(project).unwrap_or_default();
    let toolchain = (!mission.settings.skip_auto_decompile).then(OnceCell::new);
    let ctx = Context {
        build: &recon.exe_sha256,
        toolchain: toolchain.as_ref(),
        replications: &replications,
    };
    let fence = Fence::new(mission, recon, project);
    let mut goals = Vec::new();
    for goal in &catalog.goals {
        if !is_open(goal) {
            goals.push(json!({
                "id": goal.id,
                "status": goal.status.as_str(),
                "steps": [],
                "note": "approved and held goals are the owner's: the pass leaves them alone",
            }));
            continue;
        }
        let verified = catalog.assess(goal).locator_verified_on_build;
        let steps = if let Some(why) = fence_refusal(&fence, goal) {
            json!({ "fence": why })
        } else {
            json!([
                planned(ANCHORS_STEP, anchors_decision(goal)),
                planned(AUTO_SIG_STEP, auto_sig_decision(goal, verified, &ctx)),
                planned(VERIFY_STEP, verify_decision(goal)),
                planned(DECOMPILE_STEP, decompile_decision(goal, verified, &ctx)),
                planned(REPLICATIONS_PLAN_STEP, replications_decision(goal)),
                planned(JUDGE_STEP, judge_decision(goal)),
            ])
        };
        goals.push(json!({
            "id": goal.id,
            "status": goal.status.as_str(),
            "steps": steps,
        }));
    }
    json!({
        "backend": mission.model.backend.as_str(),
        "stages": stage_lines(),
        "index": index,
        "load_goals": load,
        "goals": goals,
        "problems": problems,
    })
}

/// The stages of the first pass, in order.
fn stage_lines() -> Vec<&'static str> {
    vec![
        "S2 index: index the EXE, or reuse the project of the same build",
        "S3 goals: load wishes, table keys, screen values and starter packs (idempotent)",
        "S4 per open goal: anchors (no candidate), auto-sig, verify, decompile (cached toolchain only), tool-run replications (struct slice, orthogonal signature, rival elimination: the ones the judge suggests), judge",
    ]
}
