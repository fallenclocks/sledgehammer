// Ported from fable-ext: crates/fablex-stage/src/runtime.rs @ fb986d3
//
// Only the stage machine is ported: the Stage 0 / Stage 1 split, the gate re-check before
// Stage 1, the fallback timer with its generation counter, and the render-thread rule that
// a Present never waits on the runtime lock. Everything fable-ext does inside each stage
// (mods, Lua, co-saves, overlay, FX codes) stays in fable-ext and runs in its `Framework`.

//! Staged boot for frameworks that link Sledgehammer.
//!
//! * **Stage 0** runs at bootstrap, called from the core DLL's bootstrap export once the
//!   proxy has left the loader lock. It checks the executable filter, runs the
//!   single-player safety gate, probes the build identity, then calls
//!   [`Framework::stage0`] (logging, crashwatch, hooks). It may run on any thread.
//! * **Stage 1** runs at the first `Present`, on the game's render thread. It re-checks the
//!   gate (anti-cheat modules and online sessions can appear after Stage 0) and then calls
//!   [`Framework::stage1`], the framework's own init. If no `Present` arrives within
//!   [`BootOptions::stage1_fallback`], a timer thread runs Stage 1 anyway.
//! * Every later `Present` calls [`Framework::tick`].
//! * When the game calls `ExitProcess`, [`Framework::shutdown`] runs.
//!
//! The `Present` and `ExitProcess` calls arrive through `sledgehammer-io`: after Stage 0,
//! the boot registers [`StagedBoot::on_present`] and [`StagedBoot::on_process_exit`] as
//! the frame and exit callbacks in [`sledgehammer_io::frame`] (turn that off with
//! [`BootOptions::io_callbacks`]). The framework installs the hooks themselves in its
//! [`Framework::stage0`], with [`sledgehammer_io::swapchain::install`] and its own
//! hook backend.
//!
//! The gate never loosens within a process. When a re-check is stricter than the verdict in
//! force, the boot moves to [`BootStage::Disarmed`] and calls [`Framework::disarm`], and the
//! framework is never called again except for [`Framework::shutdown`].
//!
//! A framework keeps one [`StagedBoot`] for the life of the process, usually in a
//! `static OnceLock<Arc<StagedBoot<MyFramework>>>`. Nothing here returns player-facing codes: the framework maps
//! [`BootError`], [`BootEvent`] and gate reasons to its own messages.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use sledgehammer_abi::ShStatus;
use sledgehammer_gate::{self as gate, GateInputs, GateProfile, OnlineState, Verdict};
use sledgehammer_io::frame;

use crate::build_id::{probe_build_identity, BuildIdentity};
use crate::exe_filter::{ExeFilter, ExeRefusal};

/// Default for [`BootOptions::stage1_fallback`].
pub const DEFAULT_STAGE1_FALLBACK: Duration = Duration::from_secs(30);

/// How often the fallback timer thread checks whether it is still needed.
const FALLBACK_POLL: Duration = Duration::from_millis(200);

/// How long [`StagedBoot::on_process_exit`] waits for a frame in flight before giving up.
const EXIT_LOCK_WAIT: Duration = Duration::from_secs(2);

/// Stack size of the Stage 1 fallback thread. Stage 1 is a framework's whole init (script
/// VMs, plugin loads), which can need more than a spawned thread's default 2 MiB; the
/// render thread that runs it after a `Present` has the game's own, larger stack.
pub const STAGE1_FALLBACK_STACK_SIZE: usize = 8 * 1024 * 1024;

/// Boot progress, as [`StagedBoot::stage`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum BootStage {
    /// Not booted, refused at Stage 0, or shut down.
    NotBooted = 0,
    /// Stage 0 done; waiting for the first `Present`.
    Stage0 = 1,
    /// Stage 1 done; the framework ticks on every `Present`.
    Running = 2,
    /// A gate re-check refused after Stage 0. The framework was told to disarm.
    Disarmed = 3,
    /// A framework callback panicked. The framework is not called again.
    Faulted = 4,
}

impl BootStage {
    const fn from_raw(raw: u8) -> Self {
        match raw {
            1 => Self::Stage0,
            2 => Self::Running,
            3 => Self::Disarmed,
            4 => Self::Faulted,
            _ => Self::NotBooted,
        }
    }
}

/// What started Stage 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage1Trigger {
    /// The first `Present` ([`StagedBoot::on_present`]).
    Present,
    /// A manual tick from a host without a `Present` hook ([`StagedBoot::tick`]).
    Tick,
    /// No `Present` within [`BootOptions::stage1_fallback`].
    FallbackTimer,
    /// [`StagedBoot::stage1`], for tools and tests.
    Explicit,
}

impl Stage1Trigger {
    /// Stable lowercase name for logs and self-test results.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Tick => "tick",
            Self::FallbackTimer => "fallback-timer",
            Self::Explicit => "explicit",
        }
    }
}

/// Which gate check produced a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateCheck {
    /// At bootstrap, before any hook.
    Stage0,
    /// Before Stage 1.
    Stage1,
    /// After [`StagedBoot::notify_online`].
    OnlineChange,
}

/// What Stage 0 hands the framework.
#[derive(Debug, Clone, Copy)]
pub struct Stage0Context<'a> {
    /// Path of the game executable.
    pub exe_path: &'a Path,
    /// Build identity of that executable.
    pub identity: &'a BuildIdentity,
    /// The gate verdict (armed, possibly with warnings).
    pub verdict: &'a Verdict,
    /// Which path booted the proxy (`iat`, `export-stub`, `fallback-thread`), read from
    /// [`BootOptions::boot_path_env`].
    pub boot_path: Option<&'a str>,
}

/// Something worth a log line. The framework turns these into its own log format and codes.
#[derive(Debug, Clone, Copy)]
pub enum BootEvent<'a> {
    /// The executable filter refused this process. Nothing else runs.
    NotThisExe(&'a ExeRefusal),
    /// The gate refused to arm.
    GateRefused {
        /// Which check.
        check: GateCheck,
        /// The verdict, with its findings.
        verdict: &'a Verdict,
    },
    /// The gate armed but has warnings.
    GateWarnings {
        /// Which check.
        check: GateCheck,
        /// The verdict, with its findings.
        verdict: &'a Verdict,
    },
    /// [`Framework::stage0`] returned an error.
    Stage0Failed(&'a str),
    /// Stage 0 finished; waiting for the first `Present`.
    Stage0Complete,
    /// No `Present` arrived in time; Stage 1 runs from the fallback timer.
    Stage1Fallback {
        /// How long the timer waited.
        after: Duration,
    },
    /// Stage 1 is starting.
    Stage1Started(Stage1Trigger),
    /// Stage 1 finished.
    Stage1Complete(Stage1Trigger),
    /// A gate re-check refused; [`Framework::disarm`] is about to run.
    Disarmed {
        /// Which check.
        check: GateCheck,
        /// The stricter verdict now in force.
        verdict: &'a Verdict,
    },
    /// A framework callback panicked.
    FrameworkPanicked {
        /// Which callback (`stage0`, `stage1`, `tick`, `disarm`).
        callback: &'static str,
    },
    /// The runtime shut down.
    Shutdown,
}

/// The framework's side of the staged boot.
///
/// Every method runs under the boot's lock, so they never run at the same time. A panic in
/// any of them is caught: the boot moves to [`BootStage::Faulted`] and the framework is
/// not called again. Only [`Framework::event`] and [`Framework::shutdown`] are different: a
/// panic there is caught and changes nothing else. Don't call [`StagedBoot`] methods other than
/// [`StagedBoot::on_present`] from inside these callbacks: they wait for the same lock.
pub trait Framework: Send + 'static {
    /// Stage 0 work after the gate armed: logging, crashwatch, hooks. Should return quickly.
    ///
    /// An error leaves the boot in [`BootStage::NotBooted`]. Undo anything done before it.
    fn stage0(&mut self, cx: &Stage0Context<'_>) -> Result<(), String>;

    /// The framework's own init, after the Stage 1 gate re-check. Runs on the render thread
    /// when triggered by a `Present`.
    fn stage1(&mut self, trigger: Stage1Trigger);

    /// One frame, after Stage 1. Called from the `Present` hook: never block here.
    fn tick(&mut self, dt_seconds: f32) {
        let _ = dt_seconds;
    }

    /// A gate re-check refused after Stage 0: remove hooks and stop running mods.
    ///
    /// The boot has already stopped calling [`Framework::tick`], so `Present` hooks that
    /// stay installed do nothing for the framework.
    fn disarm(&mut self, verdict: &Verdict) {
        let _ = verdict;
    }

    /// The process is exiting or the framework asked to shut down.
    fn shutdown(&mut self) {}

    /// A boot event to log.
    fn event(&mut self, event: &BootEvent<'_>) {
        let _ = event;
    }
}

/// Gathers [`GateInputs`] for a check: `(exe_path, profile, online)`.
pub type GateProbe = Box<dyn Fn(&Path, &GateProfile, OnlineState) -> GateInputs + Send + Sync>;

/// The framework's boot settings.
pub struct BootOptions {
    /// Kill switches and gate policy.
    pub gate: GateProfile,
    /// Executables to boot in.
    pub exe_filter: ExeFilter,
    /// Run Stage 1 anyway when no `Present` arrives this long after Stage 0. `None` turns
    /// the fallback off. Default [`DEFAULT_STAGE1_FALLBACK`].
    pub stage1_fallback: Option<Duration>,
    /// Folder for the build identity cache. `None` hashes the EXE on every boot.
    pub build_cache_dir: Option<PathBuf>,
    /// Environment variable the proxy sets to the boot path it took (the proxy config's
    /// `boot_path_env`).
    pub boot_path_env: Option<String>,
    /// The game executable. `None` uses the current process's executable.
    pub exe_path: Option<PathBuf>,
    /// How gate inputs are gathered. `None` probes the current process
    /// ([`sledgehammer_gate::probe`]); tests and tools pass their own.
    pub gate_probe: Option<GateProbe>,
    /// After Stage 0, register [`StagedBoot::on_present`] and
    /// [`StagedBoot::on_process_exit`] as the process-wide frame and exit callbacks in
    /// [`sledgehammer_io::frame`]. Default `true`. Turn it off when the framework drives
    /// the boot from its own hooks or from [`StagedBoot::tick`].
    pub io_callbacks: bool,
}

impl Default for BootOptions {
    fn default() -> Self {
        Self {
            gate: GateProfile::default(),
            exe_filter: ExeFilter::default(),
            stage1_fallback: Some(DEFAULT_STAGE1_FALLBACK),
            build_cache_dir: None,
            boot_path_env: None,
            exe_path: None,
            gate_probe: None,
            io_callbacks: true,
        }
    }
}

impl std::fmt::Debug for BootOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootOptions")
            .field("gate", &self.gate)
            .field("exe_filter", &self.exe_filter)
            .field("stage1_fallback", &self.stage1_fallback)
            .field("build_cache_dir", &self.build_cache_dir)
            .field("boot_path_env", &self.boot_path_env)
            .field("exe_path", &self.exe_path)
            .field("gate_probe", &self.gate_probe.as_ref().map(|_| "custom"))
            .field("io_callbacks", &self.io_callbacks)
            .finish()
    }
}

/// Why a stage didn't run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootError {
    /// The executable filter refused this process.
    NotThisExe(ExeRefusal),
    /// The gate refused to arm. The verdict's mode says whether passive recon is allowed.
    GateRefused(Verdict),
    /// [`Framework::stage0`] failed.
    Framework(String),
    /// A framework callback panicked.
    Panicked,
    /// Stage 1 was requested before Stage 0.
    NotBooted,
    /// The boot is disarmed or faulted; nothing runs until the game restarts.
    Stopped(BootStage),
}

impl BootError {
    /// The [`ShStatus`] that matches this error.
    #[must_use]
    pub fn status(&self) -> ShStatus {
        match self {
            Self::NotThisExe(_) | Self::NotBooted => ShStatus::NotFound,
            Self::GateRefused(_) | Self::Stopped(BootStage::Disarmed) => {
                ShStatus::SinglePlayerGateTripped
            }
            Self::Panicked | Self::Stopped(_) => ShStatus::SehFaultCaught,
            Self::Framework(_) => ShStatus::InvalidArgument,
        }
    }
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotThisExe(r) => write!(f, "not booting in this executable: {r}"),
            Self::GateRefused(v) => write!(f, "the safety gate refused to arm: {v}"),
            Self::Framework(e) => write!(f, "framework Stage 0 failed: {e}"),
            Self::Panicked => f.write_str("a framework callback panicked"),
            Self::NotBooted => f.write_str("Stage 0 has not run"),
            Self::Stopped(stage) => write!(f, "the runtime is stopped ({stage:?})"),
        }
    }
}

impl std::error::Error for BootError {}

struct State<F> {
    framework: F,
    /// The verdict in force. Kept across shutdown so the gate never loosens in a process.
    verdict: Option<Verdict>,
    exe_path: Option<PathBuf>,
    identity: Option<BuildIdentity>,
    stage1_trigger: Option<Stage1Trigger>,
    ticks: u64,
}

impl<F: Framework> State<F> {
    /// Hands the framework an event to log. A panic while logging goes no further: these
    /// calls come from the game's own threads, and a lost log line must not keep the hooks
    /// from coming out.
    fn tell(&mut self, event: &BootEvent<'_>) {
        let _ = catch_unwind(AssertUnwindSafe(|| self.framework.event(event)));
    }
}

/// The two-stage boot of one framework in one process.
pub struct StagedBoot<F: Framework> {
    opts: BootOptions,
    stage: AtomicU8,
    /// Bumped on every Stage 0 and shutdown, so a stale fallback timer does nothing.
    generation: AtomicU64,
    state: Mutex<State<F>>,
}

impl<F: Framework> std::fmt::Debug for StagedBoot<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedBoot")
            .field("stage", &self.stage())
            .field("opts", &self.opts)
            .finish_non_exhaustive()
    }
}

impl<F: Framework> StagedBoot<F> {
    /// A boot that hasn't run yet.
    #[must_use]
    pub fn new(opts: BootOptions, framework: F) -> Arc<Self> {
        Arc::new(Self {
            opts,
            stage: AtomicU8::new(BootStage::NotBooted as u8),
            generation: AtomicU64::new(0),
            state: Mutex::new(State {
                framework,
                verdict: None,
                exe_path: None,
                identity: None,
                stage1_trigger: None,
                ticks: 0,
            }),
        })
    }

    /// Current stage. Lock-free.
    #[must_use]
    pub fn stage(&self) -> BootStage {
        BootStage::from_raw(self.stage.load(Ordering::Acquire))
    }

    /// The gate verdict in force, once Stage 0 has checked it.
    #[must_use]
    pub fn verdict(&self) -> Option<Verdict> {
        self.lock().verdict.clone()
    }

    /// The build identity probed in Stage 0.
    #[must_use]
    pub fn identity(&self) -> Option<BuildIdentity> {
        self.lock().identity.clone()
    }

    /// What started Stage 1, once it has run.
    #[must_use]
    pub fn stage1_trigger(&self) -> Option<Stage1Trigger> {
        self.lock().stage1_trigger
    }

    /// Frames ticked since Stage 1.
    #[must_use]
    pub fn ticks(&self) -> u64 {
        self.lock().ticks
    }

    /// Runs `f` with the framework, under the boot's lock.
    pub fn with_framework<R>(&self, f: impl FnOnce(&mut F) -> R) -> R {
        f(&mut self.lock().framework)
    }

    /// Stage 0. Idempotent: `Ok` when Stage 0 or Stage 1 already ran.
    pub fn stage0(self: &Arc<Self>) -> Result<(), BootError> {
        let mut st = self.lock();
        match self.stage() {
            BootStage::Stage0 | BootStage::Running => return Ok(()),
            stage @ (BootStage::Disarmed | BootStage::Faulted) => {
                return Err(BootError::Stopped(stage))
            }
            BootStage::NotBooted => {}
        }

        let exe_path = self
            .opts
            .exe_path
            .clone()
            .or_else(|| std::env::current_exe().ok())
            .unwrap_or_default();
        let exe_name = exe_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Err(refusal) = self.opts.exe_filter.check(&exe_name) {
            // Not the game: stay completely passive.
            st.tell(&BootEvent::NotThisExe(&refusal));
            return Err(BootError::NotThisExe(refusal));
        }

        let inputs = self.probe(&exe_path, OnlineState::Unknown);
        let verdict = match &st.verdict {
            Some(previous) => gate::recheck(previous, &inputs).verdict,
            None => gate::evaluate(&inputs),
        };
        st.verdict = Some(verdict.clone());
        st.exe_path = Some(exe_path.clone());
        if !verdict.is_armed() {
            st.tell(&BootEvent::GateRefused {
                check: GateCheck::Stage0,
                verdict: &verdict,
            });
            return Err(BootError::GateRefused(verdict));
        }
        if verdict.warnings().next().is_some() {
            st.tell(&BootEvent::GateWarnings {
                check: GateCheck::Stage0,
                verdict: &verdict,
            });
        }

        let identity = probe_build_identity(&exe_path, self.opts.build_cache_dir.as_deref());
        let boot_path = self
            .opts
            .boot_path_env
            .as_deref()
            .and_then(|var| std::env::var(var).ok())
            .filter(|v| !v.is_empty());
        let cx = Stage0Context {
            exe_path: &exe_path,
            identity: &identity,
            verdict: &verdict,
            boot_path: boot_path.as_deref(),
        };
        match catch_unwind(AssertUnwindSafe(|| st.framework.stage0(&cx))) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                st.tell(&BootEvent::Stage0Failed(&e));
                return Err(BootError::Framework(e));
            }
            Err(_) => {
                self.fault(&mut st, "stage0");
                return Err(BootError::Panicked);
            }
        }
        st.identity = Some(identity);
        st.stage1_trigger = None;
        st.ticks = 0;

        // Stage and generation change only under the lock, so a Present or fallback timer
        // that takes the lock next always sees Stage 0 and never races it backwards.
        let generation = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.set_stage(BootStage::Stage0);
        st.tell(&BootEvent::Stage0Complete);
        drop(st);

        if self.opts.io_callbacks {
            self.attach_io_callbacks();
        }
        if let Some(after) = self.opts.stage1_fallback.filter(|d| !d.is_zero()) {
            self.spawn_stage1_fallback(generation, after);
        }
        Ok(())
    }

    /// Stage 1 now, without waiting for a `Present` (tools and tests). Idempotent.
    pub fn stage1(&self) -> Result<(), BootError> {
        let mut st = self.lock();
        self.stage1_locked(&mut st, Stage1Trigger::Explicit)
    }

    /// Call from the framework's `Present` callback on the render thread.
    ///
    /// Runs Stage 1 on the first call after Stage 0, then ticks the framework. Never waits
    /// on the boot's lock: if another thread holds it, this frame is skipped.
    pub fn on_present(&self, dt_seconds: f32) {
        if !matches!(self.stage(), BootStage::Stage0 | BootStage::Running) {
            return;
        }
        let mut st = match self.state.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        if self.stage() == BootStage::Stage0
            && self.stage1_locked(&mut st, Stage1Trigger::Present).is_err()
        {
            return;
        }
        self.tick_locked(&mut st, dt_seconds);
    }

    /// One frame for hosts without a `Present` hook. Runs Stage 1 first if needed.
    ///
    /// Unlike [`StagedBoot::on_present`] this waits for the lock.
    pub fn tick(&self, dt_seconds: f32) -> ShStatus {
        let mut st = self.lock();
        if self.stage() == BootStage::Stage0 {
            if let Err(e) = self.stage1_locked(&mut st, Stage1Trigger::Tick) {
                return e.status();
            }
        }
        match self.stage() {
            BootStage::Running => {
                self.tick_locked(&mut st, dt_seconds);
                if self.stage() == BootStage::Faulted {
                    ShStatus::SehFaultCaught
                } else {
                    ShStatus::Ok
                }
            }
            BootStage::NotBooted => ShStatus::NotFound,
            stage => BootError::Stopped(stage).status(),
        }
    }

    /// Tells the gate the engine's online state changed. Returns `true` when the
    /// framework was disarmed by this call.
    pub fn notify_online(&self, online: OnlineState) -> bool {
        let mut st = self.lock();
        if !matches!(self.stage(), BootStage::Stage0 | BootStage::Running) {
            return false;
        }
        self.recheck_locked(&mut st, GateCheck::OnlineChange, online)
    }

    /// Shuts the framework down. A stale fallback timer does nothing afterwards, and the
    /// `sledgehammer-io` callbacks are removed. The gate verdict stays in force if Stage 0
    /// runs again.
    pub fn shutdown(&self) {
        let mut st = self.lock();
        self.shutdown_locked(&mut st);
    }

    /// Call when the game calls `ExitProcess` (the boot registers this with
    /// `sledgehammer-io`). Gives a frame in flight up to two seconds to finish, then shuts
    /// down. If the lock is still busy after that, it returns without shutting down rather
    /// than hang the exit.
    pub fn on_process_exit(&self) {
        let deadline = Instant::now() + EXIT_LOCK_WAIT;
        let mut st = loop {
            match self.state.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(p)) => break p.into_inner(),
                Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(TryLockError::WouldBlock) => return,
            }
        };
        self.shutdown_locked(&mut st);
    }

    /// Registers this boot's `Present` and `ExitProcess` handlers with `sledgehammer-io`.
    /// Stage 0 does this itself when [`BootOptions::io_callbacks`] is set.
    pub fn attach_io_callbacks(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        frame::set_frame_callback(Some(Arc::new(move |dt| {
            if let Some(boot) = weak.upgrade() {
                boot.on_present(dt);
            }
        })));
        let weak = Arc::downgrade(self);
        frame::set_exit_callback(Some(Arc::new(move || {
            if let Some(boot) = weak.upgrade() {
                boot.on_process_exit();
            }
        })));
    }

    fn shutdown_locked(&self, st: &mut MutexGuard<'_, State<F>>) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        let stage = self.stage();
        if stage == BootStage::NotBooted {
            return;
        }
        if self.opts.io_callbacks {
            frame::set_frame_callback(None);
        }
        if stage != BootStage::Faulted {
            let _ = catch_unwind(AssertUnwindSafe(|| st.framework.shutdown()));
        }
        st.tell(&BootEvent::Shutdown);
        // A disarmed or faulted runtime stays stopped until the game restarts.
        if matches!(stage, BootStage::Stage0 | BootStage::Running) {
            self.set_stage(BootStage::NotBooted);
        }
    }

    fn stage1_locked(
        &self,
        st: &mut MutexGuard<'_, State<F>>,
        trigger: Stage1Trigger,
    ) -> Result<(), BootError> {
        match self.stage() {
            BootStage::Running => return Ok(()),
            BootStage::NotBooted => return Err(BootError::NotBooted),
            stage @ (BootStage::Disarmed | BootStage::Faulted) => {
                return Err(BootError::Stopped(stage))
            }
            BootStage::Stage0 => {}
        }
        // Anti-cheat modules and online sessions can appear after Stage 0: check again
        // before the framework's own init.
        if self.recheck_locked(st, GateCheck::Stage1, OnlineState::Unknown) {
            return Err(BootError::Stopped(BootStage::Disarmed));
        }
        st.tell(&BootEvent::Stage1Started(trigger));
        if catch_unwind(AssertUnwindSafe(|| st.framework.stage1(trigger))).is_err() {
            self.fault(st, "stage1");
            return Err(BootError::Panicked);
        }
        st.stage1_trigger = Some(trigger);
        self.set_stage(BootStage::Running);
        st.tell(&BootEvent::Stage1Complete(trigger));
        Ok(())
    }

    fn tick_locked(&self, st: &mut MutexGuard<'_, State<F>>, dt_seconds: f32) {
        if self.stage() != BootStage::Running {
            return;
        }
        if catch_unwind(AssertUnwindSafe(|| st.framework.tick(dt_seconds))).is_err() {
            self.fault(st, "tick");
            return;
        }
        st.ticks += 1;
    }

    /// Re-runs the gate against the verdict in force. Returns `true` if it disarmed.
    fn recheck_locked(
        &self,
        st: &mut MutexGuard<'_, State<F>>,
        check: GateCheck,
        online: OnlineState,
    ) -> bool {
        let exe_path = st.exe_path.clone().unwrap_or_default();
        let inputs = self.probe(&exe_path, online);
        let fresh = match &st.verdict {
            Some(previous) => gate::recheck(previous, &inputs),
            None => {
                let verdict = gate::evaluate(&inputs);
                gate::Recheck {
                    must_disarm: !verdict.is_armed(),
                    verdict,
                }
            }
        };
        st.verdict = Some(fresh.verdict.clone());
        if !fresh.must_disarm {
            return false;
        }
        self.set_stage(BootStage::Disarmed);
        st.tell(&BootEvent::Disarmed {
            check,
            verdict: &fresh.verdict,
        });
        if catch_unwind(AssertUnwindSafe(|| st.framework.disarm(&fresh.verdict))).is_err() {
            self.fault(st, "disarm");
        }
        true
    }

    fn fault(&self, st: &mut MutexGuard<'_, State<F>>, callback: &'static str) {
        self.set_stage(BootStage::Faulted);
        st.tell(&BootEvent::FrameworkPanicked { callback });
    }

    fn spawn_stage1_fallback(self: &Arc<Self>, generation: u64, after: Duration) {
        let boot = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("sledgehammer-stage1-fallback".to_owned())
            .stack_size(STAGE1_FALLBACK_STACK_SIZE)
            .spawn(move || {
                let deadline = Instant::now() + after;
                while Instant::now() < deadline {
                    std::thread::sleep(FALLBACK_POLL.min(after));
                    if !boot.fallback_still_needed(generation) {
                        return;
                    }
                }
                let mut st = boot.lock();
                if !boot.fallback_still_needed(generation) {
                    return;
                }
                st.tell(&BootEvent::Stage1Fallback { after });
                let _ = boot.stage1_locked(&mut st, Stage1Trigger::FallbackTimer);
            });
        // If the thread can't start, Stage 1 still runs at the first Present or tick.
        drop(spawned);
    }

    fn fallback_still_needed(&self, generation: u64) -> bool {
        self.generation.load(Ordering::Acquire) == generation && self.stage() == BootStage::Stage0
    }

    fn probe(&self, exe_path: &Path, online: OnlineState) -> GateInputs {
        match &self.opts.gate_probe {
            Some(probe) => probe(exe_path, &self.opts.gate, online),
            None => gate::probe(exe_path, &self.opts.gate, online),
        }
    }

    /// Only call while holding the lock.
    fn set_stage(&self, stage: BootStage) {
        self.stage.store(stage as u8, Ordering::Release);
    }

    fn lock(&self) -> MutexGuard<'_, State<F>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}
