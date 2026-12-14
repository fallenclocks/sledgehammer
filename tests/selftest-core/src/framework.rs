//! The test framework: what the core does at each boot stage (Windows only).

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sledgehammer_hook::{HookBackend, MinHookBackend};
use sledgehammer_io::files::{self, FileHookOptions, HookState};
use sledgehammer_io::frame;
use sledgehammer_io::swapchain::{self, SwapchainEvent, SwapchainHookConfig};
use sledgehammer_recorder::os_events::{OsEventTap, SaveFolders};
use sledgehammer_recorder::script::{self as play_script, Timeline};
use sledgehammer_recorder::{
    AudioConfig, AudioError, AudioRecorder, Harvester, LiveServer, Player, Recorder, RecorderConfig,
};
use sledgehammer_rt::{BootError, BootEvent, Framework, GateCheck, Stage0Context, Stage1Trigger};
use sledgehammer_seh::crashwatch::{self, Session};

use crate::checks::{self, *};
use crate::plan::{Plan, Scenario};
use crate::policy::{SelftestRedirects, ORIGINAL_FILE, REDIRECTED_TEXT, REDIRECT_DIR};
use crate::results::{ResultsLog, Status};

/// Pause: drops a marker while recording, and starts a play script.
const PAUSE_KEY: u32 = 0x13;

/// Detail of the primitives cases in a process without the host's fixtures.
const NO_FIXTURES: &str =
    "no primitives fixtures in this process: only the dummy host exports them";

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

        if let Err(e) = SelftestRedirects::write_fixtures(&self.root) {
            let detail = format!("cannot write the redirect fixtures: {e}");
            self.case(FILES_REDIRECT, Status::Fail, &detail);
        }

        let backend: Arc<dyn HookBackend> = Arc::new(MinHookBackend);
        swapchain::swapchain_events().register(0, Arc::new(on_swapchain_event));
        match swapchain::install(backend.clone(), &SwapchainHookConfig::default()) {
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

    fn stage1_checks(&mut self, trigger: Stage1Trigger) {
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
        match LiveServer::start(sledgehammer_recorder::protocol::PIPE_NAME, exe.clone()) {
            Ok(l) => {
                self.live = Some(l);
                let detail = format!(
                    "\\\\.\\pipe\\{} open for the MCP live_* tools",
                    sledgehammer_recorder::protocol::PIPE_NAME
                );
                self.case(RECORD_LIVE, Status::Pass, &detail);
            }
            Err(e) => self.case(RECORD_LIVE, Status::Fail, &format!("could not start: {e}")),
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

    /// Record scenario: reports the frames and whether the recorder is sampling, then
    /// writes `done`. The recorder keeps going until its time limit or the game exits.
    fn finish_record(&mut self) {
        let (status, detail) = checks::present_frames(
            self.ticks,
            PRESENTS.load(Ordering::Acquire),
            self.present_path,
        );
        self.case(PRESENT_FRAMES, status, &detail);
        let (status, detail) = match &self.recorder {
            Some(r) => {
                let s = r.stats();
                checks::record_sampling(s.samples, s.game_samples, s.windows)
            }
            None => (Status::Fail, "the recorder is not running".to_string()),
        };
        self.case(RECORD_SAMPLING, status, &detail);
        self.finish();
        self.start_script();
    }

    /// Record scenario: replays the play script, if the plan has one.
    fn start_script(&mut self) {
        let Some(t) = self.script.take() else {
            if self.plan.play_script.is_none() {
                self.case(
                    RECORD_SCRIPT,
                    Status::Skip,
                    "no play script: recording free play",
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
        match Player::start(t, rec.events(), start_key) {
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
            "{} actions sent, {} s paused while the game was not in focus",
            out.actions,
            out.paused_ms / 1000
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

    /// Record scenario: reports each harvest pass as it finishes.
    fn poll_harvest(&mut self) {
        let Some(h) = &self.harvester else { return };
        let results = h.drain();
        let finished = h.is_finished();
        for r in results {
            match r {
                Ok(s) => {
                    let detail = format!(
                        "pass {}: {} strings, {} classes, {} registries, {} call edges (added {} strings, {} call edges); {} MB copied ({} KB unreadable) in {} s",
                        s.pass,
                        s.strings,
                        s.classes,
                        s.registries,
                        s.call_edges,
                        s.added.strings,
                        s.added.call_edges,
                        s.image_bytes >> 20,
                        s.unreadable_bytes >> 10,
                        s.millis / 1000
                    );
                    self.case(RECORD_HARVEST, Status::Pass, &detail);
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
