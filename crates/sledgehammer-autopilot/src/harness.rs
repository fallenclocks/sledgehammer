//! Drives one run through its stages and resumes it from its journal.
//!
//! A run is S0 (preflight), S1 (recon), then the work of its backend, then the finish.
//! Each harness stage is journaled `started` before it runs and `done` or `failed`
//! after; a stage the journal shows done is skipped on resume, and one that started
//! and never ended runs again. Between stages the harness applies the stop rules
//! ([`crate::stop`]); a halt pauses or stops the run and records why in `state.json`.
//!
//! The work after recon is by backend. With `none` it is the deterministic first pass
//! (stages S2 to S4, [`crate::playbook`]); with `claude-code` it is the same first pass,
//! then the lead model's sessions through the MCP server ([`crate::lead`]) on what it
//! left. A first pass that ends the run starts no session.
//!
//! Only one process drives a run: [`Run::create`] and [`Run::open`] take the run lock.

use std::path::{Path, PathBuf};
use std::time::Instant;

use serde::Serialize;
use serde_json::{json, Value};

use crate::journal::{
    self, hash_value, Journal, NewEntry, Status, Summary, RESUME_STEP, RUN_STAGE,
};
use crate::mission::{Backend, Mission};
use crate::recon::{self, LoadedPack, ReconReport, MIN_FREE_BYTES};
use crate::rundir::{
    read_limited, write_atomic, write_json_atomic, Flag, RunDir, RunLock, RunState, RunStatus,
    STATE_SCHEMA,
};
use crate::stop::{self, Halt, StopInputs};

/// Stage S0's step.
pub const PREFLIGHT_STEP: &str = "preflight";
/// Stage S1's step.
pub const RECON_STEP: &str = "recon";
/// The step that starts a run.
pub const START_STEP: &str = "start";
/// The step that records a halt.
pub const HALT_STEP: &str = "halt";
/// The step that finishes a run.
pub const FINISH_STEP: &str = "finish";
/// The deterministic first pass (work order AP-04), which the `none` and `claude-code`
/// backends run after recon.
pub const PLAYBOOK_STEP: &str = "playbook";
/// The lead model's session of a model backend (work order AP-05).
pub const LEAD_SESSION_STEP: &str = "lead_session";
/// Folder in a run that keeps the extra engine packs given when it started.
pub const PACKS_DIR: &str = "packs";

/// How a run is driven.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// The folder of the autopilot binary, where the MCP server must sit too.
    pub tools_dir: PathBuf,
    /// Extra engine packs for recon. Only a new run takes them; they are copied into
    /// the run so a resume uses the same packs.
    pub extra_packs: Vec<PathBuf>,
    /// The ID of a new run; a fresh time-based ID when `None`.
    pub run_id: Option<String>,
    /// Free space the project's disk needs.
    pub min_free_bytes: u64,
    /// A test seam: the journal of this process dies at a line.
    #[doc(hidden)]
    pub crash_at: Option<journal::CrashAt>,
}

impl RunOptions {
    /// Options for the autopilot binary in `tools_dir`.
    #[must_use]
    pub fn new(tools_dir: PathBuf) -> Self {
        Self {
            tools_dir,
            extra_packs: Vec::new(),
            run_id: None,
            min_free_bytes: MIN_FREE_BYTES,
            crash_at: None,
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "end", rename_all = "snake_case")]
pub enum RunEnd {
    /// It ran to its end.
    Finished,
    /// It paused; `run` resumes it.
    Paused {
        /// Why.
        reason: String,
    },
    /// It stopped; it is not resumed.
    Stopped {
        /// Why.
        reason: String,
    },
}

impl RunEnd {
    /// The process exit code for this end: 0 finished, 2 paused or stopped.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Finished => 0,
            Self::Paused { .. } | Self::Stopped { .. } => 2,
        }
    }
}

/// A harness stage: `Some` when the run ended there.
type Stage = fn(&Run) -> Result<Option<RunEnd>, String>;

/// One run, driven by this process.
#[derive(Debug)]
pub struct Run {
    dir: RunDir,
    mission: Mission,
    journal: Journal,
    tools_dir: PathBuf,
    min_free_bytes: u64,
    // Set only after game startup verifies an interrupted S2 checkpoint.
    pub(crate) resume_index: bool,
    _lock: RunLock,
}

impl Run {
    /// Creates a new run of `mission`: the run folder, the goal states before the run
    /// (`goals-at-start.json`, [`crate::report::write_goals_at_start`]), the mission copy,
    /// the run's policy (`policy.json`), `state.json`, the extra packs and the journal's
    /// first line.
    ///
    /// # Errors
    /// The mission's policy loosens the framework's or its consent exceeds the policy's
    /// ceiling ([`crate::policy::run_policy`]), the project's `goals.json` cannot be read,
    /// the run folder cannot be made, a pack does not check, or a file cannot be written.
    pub fn create(mission: &Mission, opts: &RunOptions) -> Result<Self, String> {
        Self::create_inner(mission, opts, None)
    }

    // The caller holds both locks on the interrupted game run.
    pub(crate) fn create_game_successor(
        mission: &Mission,
        opts: &RunOptions,
        previous: &RunDir,
    ) -> Result<Self, String> {
        Self::create_inner(mission, opts, Some(previous))
    }

    fn create_inner(
        mission: &Mission,
        opts: &RunOptions,
        previous: Option<&RunDir>,
    ) -> Result<Self, String> {
        let mut packs = Vec::new();
        for file in &opts.extra_packs {
            let bytes = read_limited(
                file,
                sledgehammer_discover::engine_pack::pack::MAX_PACK_BYTES as u64,
            )?;
            sledgehammer_discover::engine_pack::Pack::parse(&bytes)
                .map_err(|e| format!("pack {}: {e}", file.display()))?;
            packs.push((file, bytes));
        }
        let mission_toml = mission.to_toml()?;
        let policy = crate::policy::run_policy(mission)?;
        // The goals as they stand before the run's first step. The report compares the end
        // with them; a resumed run keeps this first record.
        let goals_at_start = crate::report::goals_before_run(&mission.game.project)?;
        let dir = RunDir::create(&mission.game.project, opts.run_id.as_deref())?;
        let lock = dir
            .try_lock()?
            .ok_or_else(|| format!("run {} is locked by another process", dir.id()))?;
        crate::report::write_goals_at_start(&dir, goals_at_start.as_ref())?;
        if !packs.is_empty() {
            let packs_dir = dir.path().join(PACKS_DIR);
            std::fs::create_dir(&packs_dir).map_err(|e| format!("{}: {e}", packs_dir.display()))?;
            for (i, (file, bytes)) in packs.iter().enumerate() {
                let name = file
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("pack.json");
                write_atomic(&packs_dir.join(format!("{:02}-{name}", i + 1)), bytes)?;
            }
        }
        write_atomic(&dir.mission_path(), mission_toml.as_bytes())?;
        crate::policy::write_run_policy(&dir, &policy)?;
        // A crash before this completes must leave an incomplete bootstrap,
        // never a resumable successor without its predecessor's owner flags.
        if let Some(previous) = previous {
            crate::game::transfer_halt(previous, &dir)?;
        }
        let now = crate::now_ms();
        dir.write_state(&RunState {
            schema: STATE_SCHEMA.to_owned(),
            run_id: dir.id().to_owned(),
            status: RunStatus::Running,
            stage: RUN_STAGE.to_owned(),
            reason: None,
            created_ms: now,
            updated_ms: now,
            finished_ms: None,
        })?;
        let mut journal = Journal::new(dir.journal_path());
        journal.set_crash_at(opts.crash_at);
        let run = Self {
            journal,
            dir,
            mission: mission.clone(),
            tools_dir: opts.tools_dir.clone(),
            min_free_bytes: opts.min_free_bytes,
            resume_index: false,
            _lock: lock,
        };
        run.journal.append(
            NewEntry::new(RUN_STAGE, START_STEP, Status::Done).note(format!(
                "run {} of {} with the {} backend",
                run.dir.id(),
                run.mission.exe_name(),
                run.mission.model.backend.as_str()
            )),
        )?;
        Ok(run)
    }

    /// Opens a paused or interrupted run to resume it: takes the run lock, reads the
    /// mission copy, clears the `pause` flag and journals the resume (dropping a torn
    /// last line first).
    ///
    /// # Errors
    /// Another process drives the run, the run is stopped or finished, or its files
    /// cannot be read.
    pub fn open(dir: RunDir, opts: &RunOptions) -> Result<Self, String> {
        let lock = dir.try_lock()?.ok_or_else(|| {
            format!(
                "run {} is being driven by another sledgehammer-autopilot process",
                dir.id()
            )
        })?;
        let mission =
            Mission::load(&dir.mission_path()).map_err(|e| format!("run {}: {e}", dir.id()))?;
        // A run keeps the policy it started with; one from before policies gets it now.
        if !crate::policy::run_policy_path(&dir).is_file() {
            let policy = crate::policy::run_policy(&mission)
                .map_err(|e| format!("run {}: {e}", dir.id()))?;
            crate::policy::write_run_policy(&dir, &policy)?;
        }
        let mut state = dir.read_state()?;
        if !state.status.resumable() {
            return Err(format!(
                "run {} is {}; start a new run",
                dir.id(),
                state.status.as_str()
            ));
        }
        let before = Summary::of(&journal::read(&dir.journal_path())?);
        dir.clear_flag(Flag::Pause)?;
        state.status = RunStatus::Running;
        state.reason = None;
        state.updated_ms = crate::now_ms();
        dir.write_state(&state)?;
        let mut journal = Journal::new(dir.journal_path());
        journal.set_crash_at(opts.crash_at);
        let run = Self {
            journal,
            dir,
            mission,
            tools_dir: opts.tools_dir.clone(),
            min_free_bytes: opts.min_free_bytes,
            resume_index: false,
            _lock: lock,
        };
        let open = before.open_steps().len();
        run.journal.append(
            NewEntry::new(RUN_STAGE, RESUME_STEP, Status::Done).note(format!(
                "resumed after line {}; {open} step(s) had started and not ended{}",
                before.last_seq,
                if before.torn.is_some() {
                    "; the last line was torn"
                } else {
                    ""
                }
            )),
        )?;
        Ok(run)
    }

    /// The run folder.
    #[must_use]
    pub const fn dir(&self) -> &RunDir {
        &self.dir
    }

    /// The mission (the run's copy).
    #[must_use]
    pub const fn mission(&self) -> &Mission {
        &self.mission
    }

    /// The journal.
    #[must_use]
    pub const fn journal(&self) -> &Journal {
        &self.journal
    }

    /// A test seam: the journal of this process dies at a line ([`journal::CrashAt`]).
    #[doc(hidden)]
    pub fn set_crash_at(&mut self, at: Option<journal::CrashAt>) {
        self.journal.set_crash_at(at);
    }

    /// The journal read back and summed up.
    ///
    /// # Errors
    /// The journal cannot be read or is corrupt.
    pub fn summary(&self) -> Result<Summary, String> {
        Ok(Summary::of(&journal::read(self.journal.path())?))
    }

    /// The recon report, once stage S1 wrote it.
    ///
    /// # Errors
    /// `recon.json` is missing or invalid.
    pub fn recon(&self) -> Result<ReconReport, String> {
        recon::read_recon(&self.dir.recon_path())
    }

    /// Drives the run from wherever its journal says it is to its end or a halt.
    ///
    /// # Errors
    /// A file cannot be read or written, or the backend is not built.
    pub fn drive(&self) -> Result<RunEnd, String> {
        let stages: [Stage; 3] = [Self::stage_preflight, Self::stage_recon, Self::stage_work];
        for stage in stages {
            if let Some(halt) = self.halt_check()? {
                return self.halt(&halt);
            }
            if let Some(end) = stage(self)? {
                return Ok(end);
            }
        }
        if let Some(halt) = self.halt_check()? {
            return self.halt(&halt);
        }
        self.finish()
    }

    /// The first stop or pause rule that holds now.
    ///
    /// # Errors
    /// The journal cannot be read.
    pub fn halt_check(&self) -> Result<Option<Halt>, String> {
        let summary = self.summary()?;
        let recon = self.recon().ok();
        Ok(stop::check(&StopInputs {
            cap_usd: self.mission.settings.model_usd,
            summary: &summary,
            flags: self.dir.flags(),
            recon_hazard: recon.as_ref().and_then(ReconReport::refuses_all),
        }))
    }

    /// Pauses or stops the run for `halt`, and journals why.
    ///
    /// # Errors
    /// The journal or `state.json` cannot be written.
    pub fn halt(&self, halt: &Halt) -> Result<RunEnd, String> {
        let reason = halt.reason();
        self.journal
            .append(NewEntry::new(RUN_STAGE, HALT_STEP, Status::Done).note(reason.clone()))?;
        if halt.is_pause() {
            self.set_status(RunStatus::Paused, Some(&reason))?;
            Ok(RunEnd::Paused { reason })
        } else {
            self.set_status(RunStatus::Stopped, Some(&reason))?;
            Ok(RunEnd::Stopped { reason })
        }
    }

    /// Finishes the run.
    ///
    /// # Errors
    /// The journal or `state.json` cannot be written.
    pub fn finish(&self) -> Result<RunEnd, String> {
        self.journal
            .append(NewEntry::new(RUN_STAGE, FINISH_STEP, Status::Done))?;
        self.set_status(RunStatus::Finished, Some("the run reached its end"))?;
        Ok(RunEnd::Finished)
    }

    pub(crate) fn stop_with(&self, reason: String) -> Result<Option<RunEnd>, String> {
        self.journal
            .append(NewEntry::new(RUN_STAGE, HALT_STEP, Status::Done).note(reason.clone()))?;
        self.set_status(RunStatus::Stopped, Some(&reason))?;
        Ok(Some(RunEnd::Stopped { reason }))
    }

    /// Pauses the run (`run` resumes it) with `reason`; the caller journals why.
    pub(crate) fn pause_with(&self, reason: String) -> Result<RunEnd, String> {
        self.set_status(RunStatus::Paused, Some(&reason))?;
        Ok(RunEnd::Paused { reason })
    }

    /// The folder of the autopilot and MCP programs.
    #[must_use]
    pub fn tools_dir(&self) -> &Path {
        &self.tools_dir
    }

    fn set_status(&self, status: RunStatus, reason: Option<&str>) -> Result<(), String> {
        let mut state = self.dir.read_state()?;
        let now = crate::now_ms();
        state.status = status;
        state.reason = reason.map(str::to_owned);
        state.updated_ms = now;
        state.finished_ms =
            matches!(status, RunStatus::Stopped | RunStatus::Finished).then_some(now);
        self.dir.write_state(&state)
    }

    pub(crate) fn set_stage(&self, stage: &str) -> Result<(), String> {
        let mut state = self.dir.read_state()?;
        if state.stage != stage {
            state.stage = stage.to_owned();
            state.updated_ms = crate::now_ms();
            self.dir.write_state(&state)?;
        }
        Ok(())
    }

    fn mission_value(&self) -> Result<Value, String> {
        serde_json::to_value(&self.mission).map_err(|e| e.to_string())
    }

    /// Stage S0, preflight. Skipped when the journal shows it done; a failed
    /// preflight stops the run.
    ///
    /// # Errors
    /// The journal or `state.json` cannot be written.
    pub fn stage_preflight(&self) -> Result<Option<RunEnd>, String> {
        if self.summary()?.finished("S0", PREFLIGHT_STEP, Status::Done) {
            return Ok(None);
        }
        self.set_stage("S0")?;
        let started = self.journal.append(
            NewEntry::new("S0", PREFLIGHT_STEP, Status::Started)
                .inputs(hash_value(&self.mission_value()?)),
        )?;
        let t0 = Instant::now();
        let pre = recon::preflight(&self.mission, &self.tools_dir, self.min_free_bytes);
        let outputs = hash_value(&pre.verdicts());
        if pre.ok {
            self.journal.append(
                NewEntry::ending(&started, Status::Done)
                    .outputs(outputs)
                    .ms(elapsed_ms(t0)),
            )?;
            return Ok(None);
        }
        let why = pre
            .failures()
            .iter()
            .map(|c| format!("{}: {}", c.name, c.detail))
            .collect::<Vec<_>>()
            .join("; ");
        self.journal.append(
            NewEntry::ending(&started, Status::Failed)
                .outputs(outputs)
                .note(why.clone())
                .ms(elapsed_ms(t0)),
        )?;
        self.stop_with(format!("preflight failed: {why}"))
    }

    /// The engine packs recon reads: built-in, the framework's and the run's own.
    ///
    /// # Errors
    /// A pack cannot be read or does not check.
    pub fn packs(&self) -> Result<Vec<LoadedPack>, String> {
        let dir = self.dir.path().join(PACKS_DIR);
        let mut extra = Vec::new();
        if dir.is_dir() {
            for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
                let path = entry.map_err(|e| e.to_string())?.path();
                if path.extension().and_then(|x| x.to_str()) == Some("json") {
                    extra.push(path);
                }
            }
        }
        extra.sort();
        recon::load_packs(&self.mission, &extra)
    }

    /// Stage S1, recon with the game closed. Writes `recon.json`; skipped when the
    /// journal shows it done. A failed recon stops the run, and so does a pack that
    /// refuses all work on the title (at the next halt check).
    ///
    /// # Errors
    /// The journal or a run file cannot be written, or recon finished earlier and its
    /// report is gone.
    pub fn stage_recon(&self) -> Result<Option<RunEnd>, String> {
        if self.summary()?.finished("S1", RECON_STEP, Status::Done) {
            // The report was written before the stage was journaled done.
            self.recon()?;
            return Ok(None);
        }
        self.set_stage("S1")?;
        let packs = self.packs()?;
        let pack_list: Vec<Value> = packs
            .iter()
            .map(|p| json!([p.pack.id, p.pack.version, p.source]))
            .collect();
        let started =
            self.journal
                .append(
                    NewEntry::new("S1", RECON_STEP, Status::Started).inputs(hash_value(
                        &json!({ "mission": self.mission_value()?, "packs": pack_list }),
                    )),
                )?;
        let t0 = Instant::now();
        match recon::recon(&self.mission, &packs) {
            Ok(report) => {
                write_json_atomic(&self.dir.recon_path(), &report)?;
                let value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
                let mut entry = NewEntry::ending(&started, Status::Done)
                    .outputs(hash_value(&value))
                    .ms(elapsed_ms(t0));
                if let Some(why) = report.live.refused_because() {
                    entry = entry.note(format!("live play refused: {why}"));
                }
                self.journal.append(entry)?;
                Ok(None)
            }
            Err(e) => {
                self.journal.append(
                    NewEntry::ending(&started, Status::Failed)
                        .note(e.clone())
                        .ms(elapsed_ms(t0)),
                )?;
                self.stop_with(format!("recon failed: {e}"))
            }
        }
    }

    /// The work after recon, by backend: `none` runs the deterministic first pass
    /// ([`crate::playbook::first_pass`]); `claude-code` runs the same first pass and then,
    /// unless the first pass ended the run, the lead model's sessions
    /// ([`crate::lead::drive`]) on what it left.
    ///
    /// # Errors
    /// The `api` and `local` backends (not built yet), or the journal cannot be
    /// written.
    pub fn stage_work(&self) -> Result<Option<RunEnd>, String> {
        match self.mission.model.backend {
            Backend::None => crate::playbook::first_pass(self),
            Backend::ClaudeCode => match crate::playbook::first_pass(self)? {
                Some(end) => Ok(Some(end)),
                None => crate::lead::drive(self),
            },
            other => Err(format!(
                "the {} backend is not built yet; use none or claude-code",
                other.as_str()
            )),
        }
    }
}

fn elapsed_ms(t0: Instant) -> u64 {
    u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The run that `run` resumes: the newest run when it is running or paused.
///
/// # Errors
/// The runs folder or the newest run's state cannot be read.
pub fn resumable_run(project: &Path) -> Result<Option<RunDir>, String> {
    let Some(dir) = RunDir::latest(project)? else {
        return Ok(None);
    };
    // A run whose folder holds no state yet died while it was being made.
    if !dir.state_path().exists() || !dir.mission_path().exists() {
        return Ok(None);
    }
    Ok(dir.read_state()?.status.resumable().then_some(dir))
}
