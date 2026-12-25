//! The test framework: what the core does at each boot stage (Windows only).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sledgehammer_hook::{CanaryBank, HookBackend, MinHookBackend};
use sledgehammer_io::files::{self, FileHookOptions, HookState};
use sledgehammer_io::frame;
use sledgehammer_io::swapchain::{self, SwapchainEvent, SwapchainHookConfig};
use sledgehammer_recorder::os_events::{OsEventTap, SaveFolders};
use sledgehammer_recorder::protocol::CanaryCount;
use sledgehammer_recorder::script::{self as play_script, Timeline};
use sledgehammer_recorder::shots::{Shooter, Shot, DEFAULT_MAX_SIDE, DEFAULT_QUALITY};
use sledgehammer_recorder::{
    AudioConfig, AudioError, AudioRecorder, EventSink, Harvester, LiveServer, PlayOptions, Player,
    Recorder, RecorderConfig, SessionLink,
};
use sledgehammer_rt::{BootError, BootEvent, Framework, GateCheck, Stage0Context, Stage1Trigger};
use sledgehammer_seh::crashwatch::{self, Session};

use crate::checks::{self, *};
use crate::plan::{Part, Plan, Scenario};
use crate::policy::{SelftestRedirects, ORIGINAL_FILE, REDIRECTED_TEXT, REDIRECT_DIR};
use crate::results::{ResultsLog, Status};

/// Pause: drops a marker while recording, and starts a play script.
const PAUSE_KEY: u32 = 0x13;

/// Detail of the primitives cases in a process without the host's fixtures.
const NO_FIXTURES: &str =
    "no primitives fixtures in this process: only the dummy host exports them";

/// How long the exit of the game waits for a play script to let go of its keys.
const RELEASE_WAIT: Duration = Duration::from_millis(250);

/// What the developer reads when an AI session starts.
const SESSION_STARTED: &str = "an AI may play and take pictures over the live link until it ends the session or the recording's time limit passes; press Pause in the game to hold its input, and again to release it";

/// Detail of the cases for a part this launch runs without.
const LEFT_OUT: &str = "left out by the plan";

/// How long the crash watcher may take to start before `crashwatch.watcher` fails.
const WATCHER_GRACE: Duration = Duration::from_secs(20);

/// Swapchains the game created after the hooks went in.
static CREATED: AtomicU64 = AtomicU64::new(0);
/// `Present` events since the hooks went in.
static PRESENTS: AtomicU64 = AtomicU64::new(0);

fn on_swapchain_event(e: &SwapchainEvent) {
    match e {
        SwapchainEvent::Created { .. } => {
            CREATED.fetch_add(1, Ordering::AcqRel);
        }
        SwapchainEvent::Present { .. } => {
            PRESENTS.fetch_add(1, Ordering::AcqRel);
        }
        _ => {}
    }
}

/// The core's state, owned by the staged boot.
pub(crate) struct TestCore {
    root: PathBuf,
    plan: Plan,
    plan_error: Option<String>,
    /// Opened on the first line, so an executable the filter refuses writes nothing.
    log: Option<ResultsLog>,
    boot_path: Option<String>,
    session: Option<Session>,
    policy: Arc<SelftestRedirects>,
    /// Hooked from the `creation` detour or the `probe` swapchain.
    present_path: &'static str,
    /// Until the watcher's handshake is in or this passes, `crashwatch.watcher` waits.
    watcher_deadline: Option<Instant>,
    ticks: u64,
    done: bool,
    /// Record scenario: the background recorder, kept running after the checks finish.
    recorder: Option<Recorder>,
    /// Record scenario: the play script, read at Stage 1 and replayed after the checks.
    script: Option<Timeline>,
    player: Option<Player>,
    /// Record scenario: the in-process harvest, when the plan asks for one.
    harvester: Option<Harvester>,
    live: Option<LiveServer>,
    /// Record scenario: synchronized microphone narration capture, when enabled.
    audio: Option<AudioRecorder>,
    /// Game EXE SHA-256 captured during Stage 0.
    exe_sha256: Option<String>,
    /// Crash scenario: one patch of each mechanism, kept in until the fault.
    ledger_set: Option<crate::primitives::LedgerSet>,
    /// Record scenario: the tap that notes saves and loads, when the plan names save
    /// folders.
    os_tap: Option<Arc<OsEventTap>>,
    /// The operating-system labels were written (once per launch).
    os_events_done: bool,
    /// Record scenario: takes the pictures of an AI session and of a play script's
    /// `screenshot` steps.
    shooter: Option<Arc<Shooter>>,
    /// Record scenario: an AI session is attached to the live link and has not ended.
    ai_session: bool,
    /// Record scenario (`watch_only` + `ai_session`): deadline when no sampler enforces `record_seconds`.
    ai_session_deadline: Option<Instant>,
    /// The check picture of an AI session, taken off the frame thread.
    shot_check: Option<std::thread::JoinHandle<Result<Shot, String>>>,
    /// Stage-0 boot canaries armed during startup and automatically disarmed at Stage 1.
    boot_canary: Option<(u64, CanaryBank)>,
    /// Final hit counts captured from `boot_canary` at Stage 1 (first Present).
    boot_canary_counts: Vec<CanaryCount>,
}

impl TestCore {
    pub(crate) fn new(root: PathBuf, plan: Plan, plan_error: Option<String>) -> Self {
        let policy = Arc::new(SelftestRedirects::new(&root));
        Self {
            root,
            plan,
            plan_error,
            log: None,
            boot_path: None,
            session: None,
            policy,
            present_path: "probe",
            watcher_deadline: None,
            ticks: 0,
            done: false,
            recorder: None,
            script: None,
            player: None,
            harvester: None,
            live: None,
            audio: None,
            exe_sha256: None,
            ledger_set: None,
            os_tap: None,
            os_events_done: false,
            shooter: None,
            ai_session: false,
            ai_session_deadline: None,
            shot_check: None,
            boot_canary: None,
            boot_canary_counts: Vec::new(),
        }
    }

    /// The results log, writing the launch's first lines on first use.
    fn log(&mut self) -> &mut ResultsLog {
        if self.log.is_none() {
            let mut log = ResultsLog::open(&self.root, &self.plan.nonce);
            log.run_start(self.plan.scenario.id(), checks::cases(self.plan.scenario));
            match &self.plan_error {
                None => log.case(PLAN_READ, Status::Pass, self.plan.scenario.id(), 0),
                Some(e) => log.case(PLAN_READ, Status::Fail, e, 0),
            }
            let boot_path = std::env::var("SLEDGEHAMMER_PROXY_BOOT")
                .ok()
                .filter(|v| !v.is_empty());
            let (status, detail) = checks::boot_path(self.plan.scenario, boot_path.as_deref());
            log.case(BOOT_PROXY, status, &detail, 0);
            self.boot_path = boot_path;
            self.log = Some(log);
        }
        self.log.as_mut().expect("opened above")
    }

    fn case(&mut self, id: &str, status: Status, detail: &str) {
        let frame = self.ticks;
        self.log().case(id, status, detail, frame);
    }

    fn finish(&mut self) {
        self.disarm_boot_canaries();
        if self.done {
            return;
        }
        self.done = true;
        let frame = self.ticks;
        self.log().done(frame);
    }

    /// Called by the bootstrap export after Stage 0 refused.
    pub(crate) fn after_refusal(&mut self, err: &BootError) {
        match err {
            BootError::NotThisExe(_) => return,
            BootError::GateRefused(_) if self.plan.scenario == Scenario::GateRefusal => {
                let points = swapchain::hooked_points();
                let file_hook = files::status().create_file_w;
                let ok = points.is_empty() && file_hook == HookState::Off;
                let detail =
                    format!("swapchain hooks: {points:?}; CreateFileW hook: {file_hook:?}");
                self.case(GATE_NOTHING_HOOKED, Status::from_ok(ok), &detail);
            }
            // The gate's event already wrote the failed case.
            BootError::GateRefused(_) => {}
            // `stage0` already wrote why it refused to boot.
            BootError::Framework(_) if self.plan.scenario == Scenario::GateRefusal => {}
            other => {
                let detail = format!("Stage 0 failed: {other}");
                self.case("boot.stage0", Status::Fail, &detail);
            }
        }
        self.finish();
    }

    fn stage0_hooks(&mut self) {
        // Crashwatch first, so a fault in the hooks below is already captured.
        if self.plan.leaves_out(Part::CrashWatcher) {
            self.case(CRASHWATCH_START, Status::Skip, LEFT_OUT);
            self.case(CRASHWATCH_WATCHER, Status::Skip, LEFT_OUT);
        } else {
            self.start_crashwatch();
        }

        if let Err(e) = SelftestRedirects::write_fixtures(&self.root) {
            let detail = format!("cannot write the redirect fixtures: {e}");
            self.case(FILES_REDIRECT, Status::Fail, &detail);
        }

        let backend: Arc<dyn HookBackend> = Arc::new(MinHookBackend);
        if self.plan.leaves_out(Part::SwapchainHooks) {
            self.case(HOOKS_SWAPCHAIN, Status::Skip, LEFT_OUT);
        } else {
            self.install_swapchain_hooks(backend.clone());
        }
        if self.plan.leaves_out(Part::FileHooks) {
            self.case(HOOKS_FILES, Status::Skip, LEFT_OUT);
        } else {
            self.install_file_hooks(backend);
        }
        if self.plan.scenario == Scenario::Record && !self.plan.boot_canaries.is_empty() {
            self.arm_boot_canaries();
        }
    }

    fn start_crashwatch(&mut self) {
        let mut cw = crashwatch::Config::new(self.root.join("_runtime/crashes"));
        cw.search_dirs = vec![self.root.join("_bin")];
        match Session::start(&cw) {
            Ok(session) => {
                self.session = Some(session);
                self.watcher_deadline = Some(Instant::now() + WATCHER_GRACE);
                self.case(CRASHWATCH_START, Status::Pass, "session started");
            }
            Err(e) => {
                self.case(CRASHWATCH_START, Status::Fail, &e.to_string());
                self.case(CRASHWATCH_WATCHER, Status::Fail, "no crashwatch session");
            }
        }
    }

    fn install_swapchain_hooks(&mut self, backend: Arc<dyn HookBackend>) {
        swapchain::swapchain_events().register(0, Arc::new(on_swapchain_event));
        let config = SwapchainHookConfig {
            exit_process: !self.plan.leaves_out(Part::ExitHook),
            ..SwapchainHookConfig::default()
        };
        match swapchain::install(backend, &config) {
            Ok(report) => {
                let hooked: Vec<&str> = report.hooked.iter().map(|p| p.name()).collect();
                if report.failed.is_empty() {
                    self.case(HOOKS_SWAPCHAIN, Status::Pass, &hooked.join(", "));
                } else {
                    let failed: Vec<String> = report
                        .failed
                        .iter()
                        .map(|(p, e)| format!("{p}: {e}"))
                        .collect();
                    self.case(HOOKS_SWAPCHAIN, Status::Fail, &failed.join("; "));
                }
            }
            Err(e) => self.case(HOOKS_SWAPCHAIN, Status::Fail, &e.to_string()),
        }
    }

    fn install_file_hooks(&mut self, backend: Arc<dyn HookBackend>) {
        let mut policy: Arc<dyn files::RedirectPolicy> = self.policy.clone();
        if self.plan.scenario == Scenario::Record && !self.plan.record_save_dirs.is_empty() {
            // In front of the redirects, changing nothing: notes saves and loads.
            let tap = Arc::new(OsEventTap::new(
                policy,
                SaveFolders::new(&self.plan.record_save_dirs),
            ));
            self.os_tap = Some(tap.clone());
            policy = tap;
        }
        match files::install(backend, policy, FileHookOptions::default()) {
            Ok(status) => {
                let ok = status.create_file_w == HookState::Installed;
                let detail = format!(
                    "CreateFileW {:?}, DirectStorage {:?}",
                    status.create_file_w, status.direct_storage
                );
                self.case(HOOKS_FILES, Status::from_ok(ok), &detail);
            }
            Err(e) => self.case(HOOKS_FILES, Status::Fail, &e.to_string()),
        }
        frame::frame_hooks().register(
            10,
            Arc::new(|_| {
                files::poll_late_directstorage();
            }),
        );
    }

    #[allow(unsafe_code)]
    fn arm_boot_canaries(&mut self) {
        use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows_sys::Win32::System::Memory::{
            VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE, PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
            PAGE_NOCACHE, PAGE_WRITECOMBINE,
        };
        // SAFETY: Null module handle queries the main game EXE base.
        let base = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
        if base == 0 {
            return;
        }
        // SAFETY: PE headers of the loaded main EXE are mapped and readable.
        let size = unsafe {
            let nt = base + u64::from((base as *const u8).add(0x3C).cast::<u32>().read_unaligned());
            u64::from((nt as *const u8).add(0x50).cast::<u32>().read_unaligned())
        };
        let mut targets = Vec::new();
        for &rva in &self.plan.boot_canaries {
            if rva == 0 || u64::from(rva) >= size {
                continue;
            }
            let addr = base + u64::from(rva);
            let mut mbi = std::mem::MaybeUninit::<MEMORY_BASIC_INFORMATION>::zeroed();
            // SAFETY: Querying virtual page protection of a candidate address in this process.
            let ok = unsafe {
                VirtualQuery(
                    addr as *const core::ffi::c_void,
                    mbi.as_mut_ptr(),
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if ok == 0 {
                continue;
            }
            // SAFETY: VirtualQuery succeeded and populated `mbi`.
            let mbi = unsafe { mbi.assume_init() };
            if mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) != 0 {
                continue;
            }
            let prot = mbi.Protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
            if matches!(
                prot,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            ) {
                #[allow(clippy::cast_possible_truncation)]
                targets.push(addr as usize);
            }
        }
        if targets.is_empty() {
            return;
        }
        let mut bank = CanaryBank::new();
        if bank.arm(&targets).is_ok() {
            self.boot_canary = Some((base, bank));
        }
    }

    fn disarm_boot_canaries(&mut self) {
        if let Some((base, mut bank)) = self.boot_canary.take() {
            // A canary that cannot be taken off runs the original code from here on, and
            // dropping the bank tries again.
            let seen = bank.read(false);
            let counts = bank
                .disarm_all()
                .unwrap_or(seen)
                .into_iter()
                .map(|(va, hits)| CanaryCount {
                    rva: u32::try_from((va as u64).saturating_sub(base)).unwrap_or(0),
                    hits,
                })
                .collect();
            self.boot_canary_counts = counts;
        }
    }

    fn stage1_checks(&mut self, trigger: Stage1Trigger) {
        self.disarm_boot_canaries();
        self.present_path = if CREATED.load(Ordering::Acquire) > 0 {
            "creation"
        } else {
            "probe"
        };
        let (status, detail) = checks::stage1_trigger(trigger);
        let detail = format!("{detail}; Present hooked from the {}", self.present_path);
        self.case(BOOT_STAGE1, status, &detail);

        self.poll_watcher();

        if self.plan.scenario == Scenario::Crash {
            return;
        }
        if self.plan.scenario == Scenario::Record {
            if let Some(tap) = &self.os_tap {
                tap.arm();
            }
            self.start_recorder();
            return;
        }
        if self.plan.scenario == Scenario::Primitives {
            self.run_primitives();
            return;
        }

        let path = self.root.join(REDIRECT_DIR).join(ORIGINAL_FILE);
        let (status, detail) = match std::fs::read_to_string(&path) {
            Ok(text) if text == REDIRECTED_TEXT => (
                Status::Pass,
                "original.txt read back as redirected.txt".to_string(),
            ),
            Ok(text) => (
                Status::Fail,
                format!(
                    "original.txt was not redirected (read {} bytes)",
                    text.len()
                ),
            ),
            Err(e) => (Status::Fail, format!("cannot read original.txt: {e}")),
        };
        self.case(FILES_REDIRECT, status, &detail);

        let value = sledgehammer_seh::guarded(c"sledgehammer_selftest", c"guarded_call", -1, || 7);
        // Keep the deliberate panic's message out of the game's stderr.
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let caught =
            sledgehammer_seh::guarded(c"sledgehammer_selftest", c"guarded_panic", -2, || {
                std::panic::panic_any("deliberate panic inside a guarded call")
            });
        std::panic::set_hook(hook);
        let ok = value == 7 && caught == -2;
        let detail = format!("returned {value} (want 7); panic returned {caught} (want -2)");
        self.case(SEH_GUARDED_CALL, Status::from_ok(ok), &detail);
    }

    /// Primitives scenario: the four checks on the host's fixtures. Each case is written
    /// as started first, so a fault names the check that caused it.
    fn run_primitives(&mut self) {
        use crate::primitives::{self, Fixtures};
        let ids = [
            PRIMITIVES_SESSION,
            PRIMITIVES_CALL_SITE,
            PRIMITIVES_VTABLE_COPY,
            PRIMITIVES_SLOT_GUARDS,
        ];
        let fx = match Fixtures::find() {
            Ok(Some(fx)) => fx,
            Ok(None) => {
                for id in ids {
                    self.case(id, Status::Skip, NO_FIXTURES);
                }
                return;
            }
            Err(e) => {
                for id in ids {
                    self.case(id, Status::Fail, &e);
                }
                return;
            }
        };
        let sha = self.exe_sha256.clone();
        self.case(
            PRIMITIVES_SESSION,
            Status::Started,
            "booting sessions over the live image",
        );
        let (status, detail) = primitives::session(&fx, sha.as_deref());
        self.case(PRIMITIVES_SESSION, status, &detail);
        self.case(
            PRIMITIVES_CALL_SITE,
            Status::Started,
            "hooking a call site under load",
        );
        let (status, detail) = primitives::call_site(&fx);
        self.case(PRIMITIVES_CALL_SITE, status, &detail);
        self.case(
            PRIMITIVES_VTABLE_COPY,
            Status::Started,
            "hooking one object's vtable",
        );
        let (status, detail) = primitives::vtable_copy(&fx);
        self.case(PRIMITIVES_VTABLE_COPY, status, &detail);
        self.case(
            PRIMITIVES_SLOT_GUARDS,
            Status::Started,
            "guarding two slots from two threads",
        );
        let (status, detail) = primitives::slot_guards(&fx);
        self.case(PRIMITIVES_SLOT_GUARDS, status, &detail);
    }

    /// Crash scenario: one patch of each mechanism and the ledger snapshot, before the
    /// fault. The harness judges `crash.patch_ledger` from the report.
    fn prepare_patch_ledger(&mut self) {
        use crate::primitives::{self, Fixtures};
        let (status, detail) = match (Fixtures::find(), &self.session) {
            (Ok(None), _) => (Status::Skip, NO_FIXTURES.to_string()),
            (Err(e), _) => (Status::Fail, e),
            (Ok(Some(_)), None) => (Status::Fail, "no crashwatch session".to_string()),
            (Ok(Some(fx)), Some(session)) => match primitives::ledger_set(&fx, session) {
                Ok((set, expect)) => {
                    self.ledger_set = Some(set);
                    (Status::Started, expect)
                }
                Err(e) => (Status::Fail, e),
            },
        };
        self.case(CRASH_PATCH_LEDGER, status, &detail);
    }

    /// Record scenario: starts the background recorder writing
    /// `_runtime/traces/<nonce>.shtrace`.
    fn start_recorder(&mut self) {
        let out = self
            .root
            .join("_runtime/traces")
            .join(format!("{}.shtrace", self.plan.nonce));
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(e) => {
                self.case(RECORD_STARTED, Status::Fail, &format!("no EXE path: {e}"));
                return;
            }
        };
        if self.plan.record_harvest_seconds > 0 {
            let secs = self.plan.record_harvest_seconds;
            let file = self
                .root
                .join("_runtime/harvest")
                .join(format!("{}.json", self.plan.nonce));
            let every = Some(Duration::from_secs(self.plan.record_harvest_every_seconds))
                .filter(|d| !d.is_zero());
            let dir = self.root.join("_runtime/harvest");
            let options = sledgehammer_recorder::HarvestOptions {
                structure_out: self
                    .plan
                    .record_structure
                    .then(|| dir.join(format!("{}.structure.json", self.plan.nonce))),
                max_structure_functions: self.plan.record_structure_max_functions,
                address_db_out: self
                    .plan
                    .record_address_db
                    .then(|| dir.join(format!("{}.address-db.json", self.plan.nonce))),
                live_registries_out: self
                    .plan
                    .record_live_registries
                    .then(|| dir.join(format!("{}.live-registries.json", self.plan.nonce))),
                snapshot_out: self
                    .plan
                    .record_snapshot
                    .then(|| dir.join(format!("{}.snapshot.json", self.plan.nonce))),
                max_passes: self.harvest_passes(),
            };
            let harvest_res = Harvester::start_with_options(
                file,
                options,
                exe.clone(),
                Duration::from_secs(secs),
                every,
            );
            match harvest_res {
                Ok(h) => self.harvester = Some(h),
                Err(e) => self.case(
                    RECORD_HARVEST,
                    Status::Fail,
                    &format!("could not start: {e}"),
                ),
            }
        }
        if self.plan.harvest_only {
            self.case(
                RECORD_STARTED,
                Status::Pass,
                "harvest-only mode: skipped 1 kHz stack sampler; running single-boot in-process harvest",
            );
            return;
        }
        if self.plan.leaves_out(Part::LiveLink) {
            self.case(RECORD_LIVE, Status::Skip, LEFT_OUT);
            self.case(
                RECORD_STARTED,
                Status::Pass,
                "watch-only mode without the live link: nothing is recorded",
            );
            return;
        }
        match LiveServer::start_with_launch_id(
            sledgehammer_recorder::protocol::PIPE_NAME,
            exe.clone(),
            self.plan.autopilot_launch.clone(),
        ) {
            Ok(l) => {
                if !self.boot_canary_counts.is_empty() {
                    l.set_boot_canary_counts(self.boot_canary_counts.clone());
                }
                self.live = Some(l);
                let detail = format!(
                    "\\\\.\\pipe\\{} open for the MCP live_* tools",
                    sledgehammer_recorder::protocol::PIPE_NAME
                );
                self.case(RECORD_LIVE, Status::Pass, &detail);
            }
            Err(e) => self.case(RECORD_LIVE, Status::Fail, &format!("could not start: {e}")),
        }
        if self.plan.watch_only {
            if self.live.is_some() {
                if self.plan.ai_session {
                    let traces_dir = self.root.join("_runtime/traces");
                    let _ = std::fs::create_dir_all(&traces_dir);
                    self.shooter = Some(Arc::new(Shooter::new(
                        traces_dir,
                        &self.plan.nonce,
                        Instant::now(),
                    )));
                }
                let detail = if self.plan.ai_session {
                    format!(
                        "watch-only AI session: opened live watchpoint & AI session pipe ({} s); skipped 1 kHz stack sampler",
                        self.plan.record_seconds
                    )
                } else {
                    "watch-only mode: opened live watchpoint pipe; skipped 1 kHz stack sampler"
                        .to_string()
                };
                self.case(RECORD_STARTED, Status::Pass, &detail);
            } else {
                self.case(
                    RECORD_STARTED,
                    Status::Fail,
                    "watch-only mode: live watchpoint pipe failed to start",
                );
            }
            return;
        }
        let mut cfg = RecorderConfig::new(out.clone(), exe);
        cfg.window_ms = self.plan.record_window_ms;
        cfg.exe_sha256 = self.exe_sha256.clone();
        if self.plan.record_seconds > 0 {
            cfg.duration = Some(Duration::from_secs(self.plan.record_seconds));
        }
        if let Some(name) = self.plan.play_script.clone() {
            let path = self.root.join("_selftest").join(&name);
            match std::fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|text| play_script::parse(&text))
            {
                Ok(t) => self.script = Some(t),
                Err(e) => {
                    self.case(RECORD_SCRIPT, Status::Fail, &format!("{name}: {e}"));
                }
            }
        }
        match Recorder::start(cfg) {
            Ok(r) => {
                if self.plan.record_audio {
                    let traces_dir = self.root.join("_runtime/traces");
                    let wav_path = traces_dir.join(format!("{}.wav", self.plan.nonce));
                    let sync_path = traces_dir.join(format!("{}.audio.json", self.plan.nonce));
                    let exe_sha = self.exe_sha256.clone().unwrap_or_default();
                    let mut audio_cfg = AudioConfig::default_for(&wav_path, exe_sha, 0);
                    audio_cfg.sync_path = sync_path.clone();
                    audio_cfg.sample_rate_hz = self.plan.record_audio_sample_rate;
                    match r.wait_started(Duration::from_secs(2)) {
                        None => {
                            self.case(
                                RECORD_AUDIO,
                                Status::Skip,
                                "recorder trace clock did not initialize within 2s; skipping narration audio",
                            );
                        }
                        Some(started) => match AudioRecorder::start(audio_cfg, Some(started)) {
                            Ok(audio) => {
                                let detail = format!(
                                    "recording {} ({} Hz mono PCM16; sidecar {}, trace_start_ms={})",
                                    wav_path.display(),
                                    self.plan.record_audio_sample_rate,
                                    sync_path.display(),
                                    audio.trace_start_ms(),
                                );
                                r.events().push(
                                    "narration_audio",
                                    &format!(
                                        "{}.wav @ {} ms",
                                        self.plan.nonce,
                                        audio.trace_start_ms()
                                    ),
                                );
                                self.audio = Some(audio);
                                self.case(RECORD_AUDIO, Status::Pass, &detail);
                            }
                            Err(AudioError::NoInputDevice) => {
                                self.case(
                                    RECORD_AUDIO,
                                    Status::Skip,
                                    "no audio input device available; continuing without narration audio",
                                );
                            }
                            Err(e) => {
                                self.case(
                                    RECORD_AUDIO,
                                    Status::Skip,
                                    &format!(
                                        "audio capture unavailable ({e}); continuing without narration audio"
                                    ),
                                );
                            }
                        },
                    }
                }
                let wants_pictures =
                    self.plan.ai_session || self.script.as_ref().is_some_and(|t| t.screenshots > 0);
                if wants_pictures {
                    // Pictures carry the trace's time, so they wait for its clock.
                    if let Some(started) = r.wait_started(Duration::from_secs(2)) {
                        self.shooter = Some(Arc::new(Shooter::new(
                            self.root.join("_runtime/traces"),
                            &self.plan.nonce,
                            started,
                        )));
                    }
                }
                self.recorder = Some(r);
                let detail = format!(
                    "writing {} ({} ms windows, {}); press Pause to drop a marker",
                    out.display(),
                    self.plan.record_window_ms,
                    if self.plan.record_seconds > 0 {
                        format!("{} s", self.plan.record_seconds)
                    } else {
                        "until the game exits".to_string()
                    }
                );
                self.case(RECORD_STARTED, Status::Pass, &detail);
            }
            Err(e) => self.case(RECORD_STARTED, Status::Fail, &format!("{e}")),
        }
    }

    /// Record scenario, AI session: lets the live link answer `play`, `screenshot` and
    /// `end`. It starts once the recording's own checks are settled, so nothing an AI
    /// does (ending the session at once, for one) can change them. A failure is written
    /// as the session's result, so the harness closes the game instead of waiting for
    /// an AI that cannot reach it.
    fn attach_ai_session(&mut self) {
        let trace = if self.plan.watch_only {
            PathBuf::new()
        } else {
            self.root
                .join("_runtime/traces")
                .join(format!("{}.shtrace", self.plan.nonce))
        };
        let events = if self.plan.watch_only {
            Some(EventSink::default())
        } else {
            self.recorder.as_ref().map(Recorder::events)
        };
        let (status, detail) = match (events, self.shooter.clone(), self.live.as_mut()) {
            (None, _, _) => (Status::Fail, "the recorder did not start".to_string()),
            (_, None, _) => (
                Status::Fail,
                "the recorder's clock did not start within 2 s, so pictures would have no time"
                    .to_string(),
            ),
            (_, _, None) => (Status::Fail, "the live link is not open".to_string()),
            (Some(events), Some(shooter), Some(live)) => {
                let link = SessionLink {
                    events: events.clone(),
                    trace,
                    shooter,
                    input: true,
                };
                match live.attach_session(link) {
                    Ok(()) => {
                        self.ai_session = true;
                        if self.plan.watch_only {
                            self.ai_session_deadline = Some(
                                Instant::now() + Duration::from_secs(self.plan.record_seconds),
                            );
                        }
                        events.push("session", "an AI session started");
                        (Status::Started, SESSION_STARTED.to_string())
                    }
                    Err(e) => (Status::Fail, format!("could not start: {e}")),
                }
            }
        };
        self.case(RECORD_SESSION, status, &detail);
    }

    /// Record scenario, AI session: takes one picture as a check, off the frame thread
    /// (the copy and the JPEG take tens of milliseconds).
    fn start_shot_check(&mut self) {
        let Some(shooter) = self.shooter.clone() else {
            return;
        };
        let spawned = std::thread::Builder::new()
            .name("sledgehammer-shot-check".into())
            .spawn(move || shooter.shoot("selfcheck", DEFAULT_MAX_SIDE, DEFAULT_QUALITY, false));
        match spawned {
            Ok(t) => self.shot_check = Some(t),
            Err(e) => {
                let (status, detail) = checks::screenshot(Err(&e.to_string()));
                self.case(RECORD_SCREENSHOT, status, &detail);
            }
        }
    }

    fn poll_shot_check(&mut self) {
        if !self.shot_check.as_ref().is_some_and(|t| t.is_finished()) {
            return;
        }
        let Some(t) = self.shot_check.take() else {
            return;
        };
        let shot = t
            .join()
            .unwrap_or_else(|_| Err("the picture thread panicked".to_string()));
        let (status, detail) = checks::screenshot(
            shot.as_ref()
                .map(|s| (s.width, s.height, s.bytes, s.blank))
                .map_err(String::as_str),
        );
        self.case(RECORD_SCREENSHOT, status, &detail);
    }

    /// Record scenario, AI session: once the AI has ended the session or the
    /// recording's time limit has passed, stops the input and the recorder and reports
    /// it; the harness then closes the game.
    fn poll_session(&mut self) {
        if !self.ai_session {
            return;
        }
        let Some(live) = &self.live else { return };
        let ended_by_ai = live.session_ended();
        let active = if self.plan.watch_only {
            self.ai_session_deadline
                .is_some_and(|deadline| Instant::now() < deadline)
        } else {
            self.recorder.as_ref().is_some_and(Recorder::is_running)
        };
        if !ended_by_ai && active {
            return;
        }
        self.ai_session = false;
        self.ai_session_deadline = None;
        // No more plays or pictures, and no key stays down.
        live.end_session();
        let (plays, screenshots) = live.session_counts();
        // Not at process exit: join both, so the trace and the audio are complete
        // before the harness closes the game.
        if let Some(r) = &self.recorder {
            r.request_stop();
        }
        let _ = self.audio.take().map(AudioRecorder::stop);
        let failed = match self.recorder.take().map(Recorder::stop) {
            Some(Err(e)) => Some(e.to_string()),
            _ => None,
        };
        self.finish_os_events();
        let (status, detail) =
            checks::session_end(ended_by_ai, failed.as_deref(), plays, screenshots);
        self.case(RECORD_SESSION, status, &detail);
    }

    /// Record scenario: reports the frames and whether the recorder is sampling, then
    /// writes `done`. The recorder keeps going until its time limit or the game exits.
    /// A play script and an AI session start here, after the recording's own checks.
    fn finish_record(&mut self) {
        let (status, detail) = checks::present_frames(
            self.ticks,
            PRESENTS.load(Ordering::Acquire),
            self.present_path,
        );
        self.case(PRESENT_FRAMES, status, &detail);
        let (status, detail) = if self.plan.harvest_only {
            (
                Status::Skip,
                "harvest-only mode: 1 kHz stack sampler disabled".to_string(),
            )
        } else if self.plan.watch_only {
            (
                Status::Skip,
                "watch-only mode: 1 kHz stack sampler disabled".to_string(),
            )
        } else {
            match &self.recorder {
                Some(r) => {
                    let s = r.stats();
                    checks::record_sampling(s.samples, s.game_samples, s.windows)
                }
                None => (Status::Fail, "the recorder is not running".to_string()),
            }
        };
        self.case(RECORD_SAMPLING, status, &detail);
        self.finish();
        if self.plan.harvest_only {
            self.case(
                RECORD_SCRIPT,
                Status::Skip,
                "harvest-only mode: no play script",
            );
            return;
        }
        if self.plan.watch_only {
            self.case(
                RECORD_SCRIPT,
                Status::Skip,
                if self.plan.ai_session {
                    "no play script: an AI plays over the live link (watch-only)"
                } else {
                    "watch-only mode: no play script"
                },
            );
            if self.plan.ai_session {
                self.attach_ai_session();
            }
            if self.ai_session {
                self.start_shot_check();
            }
            return;
        }
        self.start_script();
        if self.plan.ai_session {
            self.attach_ai_session();
        }
        if self.ai_session {
            self.start_shot_check();
        }
    }

    /// Record scenario: replays the play script, if the plan has one.
    fn start_script(&mut self) {
        let Some(t) = self.script.take() else {
            if self.plan.play_script.is_none() {
                self.case(
                    RECORD_SCRIPT,
                    Status::Skip,
                    if self.plan.ai_session {
                        "no play script: an AI plays over the live link"
                    } else {
                        "no play script: recording free play"
                    },
                );
            }
            return;
        };
        let Some(rec) = &self.recorder else {
            self.case(RECORD_SCRIPT, Status::Fail, "the recorder is not running");
            return;
        };
        let start_key = if self.plan.play_start_now {
            None
        } else {
            Some(PAUSE_KEY)
        };
        let detail = format!(
            "'{}': {} actions, {} markers, {} s; {}",
            t.name,
            t.actions.len(),
            t.markers,
            t.duration_ms / 1000,
            if start_key.is_some() {
                "starts when Pause is pressed in the game"
            } else {
                "playing now"
            }
        );
        let options = PlayOptions {
            start_key,
            shooter: self.shooter.clone(),
            ..PlayOptions::default()
        };
        match Player::start_with(t, rec.events(), options) {
            Ok(p) => {
                self.player = Some(p);
                self.case(RECORD_SCRIPT, Status::Started, &detail);
            }
            Err(e) => self.case(RECORD_SCRIPT, Status::Fail, &format!("{e}")),
        }
    }

    /// Record scenario: once the play script has ended, reports it and stops the
    /// recorder; the harness then closes the game.
    fn poll_script(&mut self) {
        if !self.player.as_ref().is_some_and(Player::is_finished) {
            return;
        }
        let Some(p) = self.player.take() else { return };
        let out = p.stop();
        let detail = format!(
            "{} actions sent, {} s paused while the game was not in focus{}{}",
            out.actions,
            out.paused_ms / 1000,
            if out.screenshots > 0 {
                format!(", {} pictures taken", out.screenshots)
            } else {
                String::new()
            },
            if out.refused_clicks > 0 {
                format!(
                    ", {} clicks not sent (the pointer was outside the game window)",
                    out.refused_clicks
                )
            } else {
                String::new()
            }
        );
        // Not at process exit: join both, so the trace and the audio are complete
        // before the harness closes the game.
        if let Some(r) = &self.recorder {
            r.request_stop();
        }
        let _ = self.audio.take().map(AudioRecorder::stop);
        if let Some(r) = self.recorder.take() {
            let _ = r.stop();
        }
        self.finish_os_events();
        self.case(RECORD_SCRIPT, Status::from_ok(out.completed), &detail);
    }

    /// Called by the dummy host after its final Present. Unlike ExitProcess,
    /// this thread can join the pipe workers and wait for the trace footer.
    pub(crate) fn finish_cohost(&mut self) -> Result<(), String> {
        if let Some(live) = self.live.take() {
            live.end_session();
            drop(live); // LiveServer::drop stops and joins both workers.
        }
        let recorder = self.recorder.take().ok_or("missing recorder")?;
        recorder.request_stop();
        let _ = self.audio.take().map(AudioRecorder::stop);
        recorder.stop().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn stop_recording(&mut self) {
        let started = Instant::now();
        let recorder = self.recorder.take();
        if let Some(r) = &recorder {
            r.request_stop();
        }
        // Audio Drop signals and waits at most two seconds. Give the sampler
        // the remainder of that same budget. Never join in ExitProcess.
        drop(self.audio.take());
        while recorder.as_ref().is_some_and(Recorder::is_running)
            && started.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Record scenario: writes the operating-system labels next to the trace and
    /// reports what they point at. Once per launch: when the play script ends, or at
    /// exit without one.
    fn finish_os_events(&mut self) {
        if self.os_events_done {
            return;
        }
        let Some(tap) = self.os_tap.clone() else {
            return;
        };
        self.os_events_done = true;
        let out = self
            .root
            .join("_runtime/traces")
            .join(format!("{}.os-events.json", self.plan.nonce));
        let (status, detail) = match tap.write(&out, self.exe_sha256.clone()) {
            Ok(doc) => match crate::primitives::lifecycle_fixture() {
                Ok(fixture) => checks::os_events(&doc, fixture.as_ref()),
                Err(e) => (Status::Fail, e),
            },
            Err(e) => (
                Status::Fail,
                format!("cannot write the operating-system labels: {e}"),
            ),
        };
        self.case(RECORD_OS_EVENTS, status, &detail);
    }

    /// Harvest passes until the harvest ends (0: until the game does).
    fn harvest_passes(&self) -> u32 {
        let least = u32::from(self.plan.harvest_only);
        self.plan.record_harvest_passes.max(least)
    }

    /// Record scenario: reports each harvest pass as it finishes.
    fn poll_harvest(&mut self) {
        let Some(h) = &self.harvester else { return };
        let results = h.drain();
        let finished = h.is_finished();
        // The harness closes a harvest-only game once this case settles.
        let ends = |r: &Result<sledgehammer_recorder::HarvestSummary, String>| {
            !self.plan.harvest_only || r.as_ref().map_or(true, |s| s.pass >= self.harvest_passes())
        };
        let settled: Vec<bool> = results.iter().map(ends).collect();
        if self.plan.harvest_only && !self.done && settled.contains(&true) {
            self.finish_record();
        }
        for (r, settled) in results.into_iter().zip(settled) {
            match r {
                Ok(s) => {
                    let snapshot = s.snapshot.as_ref();
                    let snapshot = snapshot.map_or(String::new(), |p| format!("; snapshot: {p}"));
                    let live_reg_note = match &s.live_registries {
                        Some(lr) => format!(
                            ", {} live registry groups ({} entries)",
                            lr.groups, lr.entries
                        ),
                        None => String::new(),
                    };
                    let detail = format!(
                        "pass {}: {} strings, {} classes, {} registries{}, {} call edges (added {} strings, {} call edges); {} MB copied ({} KB unreadable) in {} s{snapshot}",
                        s.pass,
                        s.strings,
                        s.classes,
                        s.registries,
                        live_reg_note,
                        s.call_edges,
                        s.added.strings,
                        s.added.call_edges,
                        s.image_bytes >> 20,
                        s.unreadable_bytes >> 10,
                        s.millis / 1000
                    );
                    let status = if settled {
                        Status::Pass
                    } else {
                        Status::Started
                    };
                    self.case(RECORD_HARVEST, status, &detail);
                }
                Err(e) => self.case(RECORD_HARVEST, Status::Fail, &e),
            }
        }
        if finished {
            self.harvester = None;
        }
    }

    /// Settles `crashwatch.watcher` once the watcher's handshake is in, or fails it when
    /// the grace runs out. Returns `true` once settled.
    fn poll_watcher(&mut self) -> bool {
        let Some(deadline) = self.watcher_deadline else {
            return true;
        };
        let alive = self.session.as_ref().is_some_and(Session::watcher_alive);
        if alive {
            self.case(
                CRASHWATCH_WATCHER,
                Status::Pass,
                "sledgehammer-crashwatch.exe is running",
            );
        } else if Instant::now() >= deadline {
            let detail = format!(
                "the watcher did not start within {} s: no crash dump will be written",
                WATCHER_GRACE.as_secs()
            );
            self.case(CRASHWATCH_WATCHER, Status::Fail, &detail);
        } else {
            return false;
        }
        self.watcher_deadline = None;
        true
    }

    fn finish_live(&mut self) {
        let (status, detail) = checks::present_frames(
            self.ticks,
            PRESENTS.load(Ordering::Acquire),
            self.present_path,
        );
        self.case(PRESENT_FRAMES, status, &detail);
        let (status, detail) =
            checks::game_opens(self.policy.game_opens(), self.plan.expect_game_opens);
        self.case(FILES_GAME_OPENS, status, &detail);
        self.finish();
    }
}

impl Framework for TestCore {
    fn stage0(&mut self, cx: &Stage0Context<'_>) -> Result<(), String> {
        let warnings = cx.verdict.warnings().count();
        let detail = if warnings == 0 {
            "armed".to_string()
        } else {
            format!("armed with {warnings} warning(s): {}", cx.verdict)
        };
        if self.plan.scenario == Scenario::GateRefusal {
            self.case(
                GATE_STAGE0,
                Status::Fail,
                &format!("{detail}, but the plan expects a refusal"),
            );
            // Undo nothing: no hooks were installed. Refuse so the boot stays passive.
            return Err("gate-refusal scenario: the gate armed".into());
        }
        self.case(GATE_STAGE0, Status::Pass, &detail);

        let info = &cx.identity.info;
        self.exe_sha256 = info.exe_sha256.clone();
        let (status, detail) = match &info.exe_sha256 {
            Some(sha) => (
                Status::Pass,
                format!(
                    "sha256 {}…, version '{}', steam app {} build {}{}",
                    sha.get(..16).unwrap_or(sha),
                    info.exe_version,
                    info.steam_app_id,
                    info.steam_build_id,
                    if cx.identity.hash_from_cache {
                        ", cached"
                    } else {
                        ""
                    }
                ),
            ),
            None => (Status::Fail, "the game EXE could not be hashed".to_string()),
        };
        self.case(BUILD_IDENTITY, status, &detail);

        self.stage0_hooks();
        Ok(())
    }

    fn stage1(&mut self, trigger: Stage1Trigger) {
        self.stage1_checks(trigger);
    }

    fn tick(&mut self, _dt_seconds: f32) {
        self.ticks += 1;
        if let Some(session) = &self.session {
            session.reassert_filter();
        }
        let ticks = self.ticks;
        if ticks.is_multiple_of(self.plan.heartbeat_frames) {
            self.log().heartbeat(ticks);
        }
        // The fault and the end of the run wait for the watcher check to settle.
        if !self.poll_watcher() {
            return;
        }
        match self.plan.scenario {
            Scenario::Crash if ticks >= self.plan.fault_after_frames => {
                self.prepare_patch_ledger();
                self.case(CRASH_GUARDED_FAULT, Status::Started, "faulting on purpose");
                crate::fault::deliberate_fault();
            }
            Scenario::Full | Scenario::LateBoot if ticks >= self.plan.live_frames && !self.done => {
                self.finish_live();
            }
            Scenario::Primitives if ticks >= self.plan.live_frames && !self.done => {
                let (status, detail) = checks::present_frames(
                    self.ticks,
                    PRESENTS.load(Ordering::Acquire),
                    self.present_path,
                );
                self.case(PRESENT_FRAMES, status, &detail);
                self.finish();
            }
            Scenario::Record if ticks >= self.plan.live_frames && !self.done => {
                self.finish_record();
                self.poll_harvest();
            }
            Scenario::Record => {
                self.poll_harvest();
                self.poll_script();
                self.poll_shot_check();
                self.poll_session();
            }
            _ => {}
        }
    }

    fn disarm(&mut self, verdict: &sledgehammer_gate::Verdict) {
        let detail = format!("a gate re-check disarmed the runtime: {verdict}");
        self.case("gate.recheck", Status::Fail, &detail);
        self.finish();
    }

    fn shutdown(&mut self) {
        // Before anything else: no key or button an AI or a script holds stays down
        // once the game is gone.
        if let Some(live) = &self.live {
            live.end_session();
        }
        if let Some(p) = &self.player {
            let _ = p.stop_within(RELEASE_WAIT);
        }
        self.stop_recording();
        drop(self.player.take());
        drop(self.harvester.take());
        self.finish_os_events();
        let ticks = self.ticks;
        if self.log.is_some() {
            self.log().shutdown(ticks);
        }
    }

    fn event(&mut self, event: &BootEvent<'_>) {
        match event {
            BootEvent::GateRefused { check, verdict } => {
                let (status, detail) = match (check, &self.plan.simulate_anti_cheat_module) {
                    (GateCheck::Stage0, Some(module)) => checks::gate_refusal(verdict, module),
                    _ => (Status::Fail, format!("the gate refused: {verdict}")),
                };
                let id = if *check == GateCheck::Stage0 {
                    GATE_STAGE0
                } else {
                    "gate.recheck"
                };
                self.case(id, status, &detail);
            }
            BootEvent::FrameworkPanicked { callback } => {
                let detail = format!("the {callback} callback panicked");
                self.case("runtime.panic", Status::Fail, &detail);
            }
            _ => {}
        }
    }
}

impl Drop for TestCore {
    fn drop(&mut self) {
        self.stop_recording();
    }
}
