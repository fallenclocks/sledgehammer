//! Staged boot state machine, driven by a recording framework and a scripted gate.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sledgehammer_abi::ShStatus;
use sledgehammer_gate::{GateInputs, GateProfile, OnlineState, SafetyMode, Verdict};
use sledgehammer_rt::{
    BootError, BootEvent, BootOptions, BootStage, ExeFilter, ExeRefusal, Framework, GateCheck,
    Stage0Context, Stage1Trigger, StagedBoot,
};

/// What the scripted gate sees: modules loaded and launch arguments, changeable mid-test.
#[derive(Default)]
struct World {
    modules: Mutex<Vec<String>>,
    args: Mutex<Vec<String>>,
}

impl World {
    fn load_module(&self, name: &str) {
        self.modules.lock().unwrap().push(name.to_owned());
    }
}

#[derive(Default)]
struct Log {
    calls: Mutex<Vec<String>>,
}

impl Log {
    fn push(&self, s: impl Into<String>) {
        self.calls.lock().unwrap().push(s.into());
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
    fn count(&self, prefix: &str) -> usize {
        self.calls()
            .iter()
            .filter(|c| c.starts_with(prefix))
            .count()
    }
}

#[derive(Default)]
struct Recorder {
    log: Arc<Log>,
    fail_stage0: bool,
    panic_in_tick: bool,
    /// Panic on events whose log line starts with this.
    panic_on_event: Option<&'static str>,
    sleep_in_tick: Option<Duration>,
}

impl Framework for Recorder {
    fn stage0(&mut self, cx: &Stage0Context<'_>) -> Result<(), String> {
        self.log.push(format!(
            "stage0 exe={} boot_path={} sha={}",
            cx.exe_path.file_name().unwrap().to_string_lossy(),
            cx.boot_path.unwrap_or("-"),
            cx.identity.info.exe_sha256.is_some()
        ));
        if self.fail_stage0 {
            Err("no hooks".to_owned())
        } else {
            Ok(())
        }
    }
    fn stage1(&mut self, trigger: Stage1Trigger) {
        self.log.push(format!("stage1 {}", trigger.id()));
    }
    fn tick(&mut self, _dt: f32) {
        assert!(!self.panic_in_tick, "tick panic");
        if let Some(d) = self.sleep_in_tick {
            std::thread::sleep(d);
        }
        self.log.push("tick");
    }
    fn disarm(&mut self, verdict: &Verdict) {
        self.log.push(format!("disarm {:?}", verdict.mode));
    }
    fn shutdown(&mut self) {
        self.log.push("shutdown");
    }
    fn event(&mut self, event: &BootEvent<'_>) {
        let name = match event {
            BootEvent::NotThisExe(_) => "event not-this-exe".to_owned(),
            BootEvent::GateRefused { check, .. } => format!("event gate-refused {check:?}"),
            BootEvent::GateWarnings { check, .. } => format!("event gate-warnings {check:?}"),
            BootEvent::Stage0Failed(e) => format!("event stage0-failed {e}"),
            BootEvent::Stage0Complete => "event stage0-complete".to_owned(),
            BootEvent::Stage1Fallback { .. } => "event stage1-fallback".to_owned(),
            BootEvent::Stage1Started(t) => format!("event stage1-started {}", t.id()),
            BootEvent::Stage1Complete(t) => format!("event stage1-complete {}", t.id()),
            BootEvent::Disarmed { check, .. } => format!("event disarmed {check:?}"),
            BootEvent::FrameworkPanicked { callback } => format!("event panicked {callback}"),
            BootEvent::Shutdown => "event shutdown".to_owned(),
        };
        let panics = self.panic_on_event.is_some_and(|p| name.starts_with(p));
        self.log.push(name);
        assert!(!panics, "event panic");
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    exe: PathBuf,
    world: Arc<World>,
}

impl Fixture {
    fn new(exe_name: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join(exe_name);
        std::fs::write(&exe, b"MZ not really a game").unwrap();
        Self {
            _dir: dir,
            exe,
            world: Arc::new(World::default()),
        }
    }

    fn options(&self) -> BootOptions {
        let world = Arc::clone(&self.world);
        BootOptions {
            exe_path: Some(self.exe.clone()),
            stage1_fallback: None,
            io_callbacks: false,
            gate_probe: Some(Box::new(
                move |exe: &Path, profile: &GateProfile, online: OnlineState| GateInputs {
                    exe_path: exe.to_path_buf(),
                    loaded_modules: world.modules.lock().unwrap().clone(),
                    launch_args: world.args.lock().unwrap().clone(),
                    kill_switch: profile.read_kill_switch(),
                    online,
                    policy: profile.policy.clone(),
                    ..GateInputs::default()
                },
            )),
            ..BootOptions::default()
        }
    }
}

fn boot(opts: BootOptions) -> (Arc<StagedBoot<Recorder>>, Arc<Log>) {
    let log = Arc::new(Log::default());
    let fw = Recorder {
        log: Arc::clone(&log),
        ..Recorder::default()
    };
    (StagedBoot::new(opts, fw), log)
}

#[test]
fn stage0_then_first_present_runs_stage1_and_ticks() {
    let fx = Fixture::new("Game.exe");
    let (b, log) = boot(fx.options());
    assert_eq!(b.stage(), BootStage::NotBooted);
    // A Present before Stage 0 does nothing.
    b.on_present(0.016);
    assert!(log.calls().is_empty());

    b.stage0().unwrap();
    assert_eq!(b.stage(), BootStage::Stage0);
    assert!(b.verdict().unwrap().is_armed());
    assert!(b.identity().unwrap().info.exe_sha256.is_some());
    // Idempotent.
    b.stage0().unwrap();
    assert_eq!(log.count("stage0 "), 1);

    b.on_present(0.016);
    b.on_present(0.016);
    assert_eq!(b.stage(), BootStage::Running);
    assert_eq!(b.stage1_trigger(), Some(Stage1Trigger::Present));
    assert_eq!(b.ticks(), 2);
    assert_eq!(
        log.calls(),
        [
            "stage0 exe=Game.exe boot_path=- sha=true",
            "event stage0-complete",
            "event stage1-started present",
            "stage1 present",
            "event stage1-complete present",
            "tick",
            "tick",
        ]
    );
}

#[test]
fn helper_processes_and_unlisted_exes_stay_passive() {
    let fx = Fixture::new("CrashReportClient.exe");
    let (b, log) = boot(fx.options());
    assert!(matches!(
        b.stage0(),
        Err(BootError::NotThisExe(ExeRefusal::HelperProcess { .. }))
    ));
    assert_eq!(b.stage(), BootStage::NotBooted);
    assert_eq!(log.calls(), ["event not-this-exe"]);

    let fx = Fixture::new("Launcher.exe");
    let mut opts = fx.options();
    opts.exe_filter = ExeFilter::only(["Game.exe"]);
    let (b, _) = boot(opts);
    let err = b.stage0().unwrap_err();
    assert_eq!(err.status(), ShStatus::NotFound);
}

#[test]
fn gate_refusal_at_stage0_never_calls_the_framework() {
    let fx = Fixture::new("Game.exe");
    fx.world.load_module("EasyAntiCheat_x64.dll");
    let (b, log) = boot(fx.options());
    let err = b.stage0().unwrap_err();
    assert_eq!(err.status(), ShStatus::SinglePlayerGateTripped);
    let BootError::GateRefused(v) = err else {
        panic!("expected a gate refusal");
    };
    assert_eq!(v.mode, SafetyMode::Disabled);
    assert_eq!(b.stage(), BootStage::NotBooted);
    assert_eq!(log.calls(), ["event gate-refused Stage0"]);
    b.on_present(0.016);
    assert_eq!(b.tick(0.016), ShStatus::NotFound);
    assert_eq!(log.count("stage"), 0);
}

#[test]
fn online_launch_flag_refuses() {
    let fx = Fixture::new("Game.exe");
    fx.world.args.lock().unwrap().push("-online".into());
    let (b, _) = boot(fx.options());
    assert!(matches!(b.stage0(), Err(BootError::GateRefused(_))));
}

#[test]
fn anti_cheat_after_stage0_disarms_before_stage1() {
    let fx = Fixture::new("Game.exe");
    let (b, log) = boot(fx.options());
    b.stage0().unwrap();
    fx.world.load_module("BEClient_x64.dll");
    b.on_present(0.016);
    assert_eq!(b.stage(), BootStage::Disarmed);
    assert_eq!(log.count("stage1"), 0);
    assert_eq!(log.count("tick"), 0);
    assert!(log.calls().contains(&"event disarmed Stage1".to_owned()));
    assert!(log.calls().contains(&"disarm Disabled".to_owned()));
    assert_eq!(b.tick(0.016), ShStatus::SinglePlayerGateTripped);

    // The gate never loosens: the module going away changes nothing, even after a
    // shutdown and a new Stage 0.
    fx.world.modules.lock().unwrap().clear();
    b.on_present(0.016);
    assert_eq!(b.stage(), BootStage::Disarmed);
    b.shutdown();
    assert_eq!(b.stage(), BootStage::Disarmed);
    assert!(matches!(
        b.stage0(),
        Err(BootError::Stopped(BootStage::Disarmed))
    ));
}

#[test]
fn a_log_handler_that_panics_does_not_stop_the_disarm() {
    let fx = Fixture::new("Game.exe");
    let (b, log) = boot(fx.options());
    b.with_framework(|f| f.panic_on_event = Some("event disarmed"));
    b.stage0().unwrap();
    b.on_present(0.016);
    assert_eq!(b.stage(), BootStage::Running);

    fx.world.load_module("EasyAntiCheat_x64.dll");
    assert!(b.notify_online(OnlineState::Unknown));
    assert_eq!(log.count("event disarmed"), 1);
    assert_eq!(log.count("disarm "), 1, "the hooks must still come out");
    assert_eq!(b.stage(), BootStage::Disarmed);
}

#[test]
fn a_log_handler_that_panics_never_reaches_the_game_or_stops_the_boot() {
    let fx = Fixture::new("Game.exe");
    let (b, log) = boot(fx.options());
    // Every event of a normal run.
    b.with_framework(|f| f.panic_on_event = Some("event "));
    b.stage0().unwrap();
    b.on_present(0.016);
    assert_eq!(b.stage(), BootStage::Running);
    assert_eq!((log.count("stage1 "), log.count("tick")), (1, 1));
    b.shutdown();
    assert_eq!(b.stage(), BootStage::NotBooted);
    for event in ["stage0-c", "stage1-s", "stage1-c", "shutdown"] {
        assert_eq!(log.count(&format!("event {event}")), 1, "{event}");
    }

    // Stage 1 started by the timer, on its own thread.
    let mut opts = fx.options();
    opts.stage1_fallback = Some(Duration::from_millis(1));
    let (b, _) = boot(opts);
    b.with_framework(|f| f.panic_on_event = Some("event stage1-fallback"));
    b.stage0().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while b.stage() != BootStage::Running && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(b.stage(), BootStage::Running);

    // The refusals keep their own answer.
    fx.world.load_module("BEClient_x64.dll");
    let (b, _) = boot(fx.options());
    b.with_framework(|f| f.panic_on_event = Some("event gate-refused"));
    assert!(matches!(b.stage0(), Err(BootError::GateRefused(_))));
}

#[test]
fn online_session_while_running_disarms() {
    let fx = Fixture::new("Game.exe");
    let (b, log) = boot(fx.options());
    b.stage0().unwrap();
    b.on_present(0.016);
    assert!(!b.notify_online(OnlineState::Offline));
    assert_eq!(b.stage(), BootStage::Running);
    assert!(b.notify_online(OnlineState::Online));
    assert_eq!(b.stage(), BootStage::Disarmed);
    assert!(log
        .calls()
        .contains(&"event disarmed OnlineChange".to_owned()));
    let ticks = log.count("tick");
    b.on_present(0.016);
    assert_eq!(log.count("tick"), ticks);
}

#[test]
fn kill_switch_file_refuses_and_stays_refused() {
    let fx = Fixture::new("Game.exe");
    let switch = fx.exe.with_file_name("DISABLE");
    std::fs::write(&switch, b"").unwrap();
    let mut opts = fx.options();
    opts.gate.kill_switch_files = vec![switch.clone()];
    let (b, _) = boot(opts);
    assert!(matches!(b.stage0(), Err(BootError::GateRefused(_))));
    // Deleting the switch doesn't arm this process.
    std::fs::remove_file(&switch).unwrap();
    assert!(matches!(b.stage0(), Err(BootError::GateRefused(_))));
}

#[test]
fn framework_stage0_error_leaves_the_boot_unbooted() {
    let fx = Fixture::new("Game.exe");
    let log = Arc::new(Log::default());
    let b = StagedBoot::new(
        fx.options(),
        Recorder {
            log: Arc::clone(&log),
            fail_stage0: true,
            ..Recorder::default()
        },
    );
    assert_eq!(
        b.stage0().unwrap_err(),
        BootError::Framework("no hooks".into())
    );
    assert_eq!(b.stage(), BootStage::NotBooted);
    assert!(log
        .calls()
        .contains(&"event stage0-failed no hooks".to_owned()));
}

#[test]
fn a_panicking_tick_faults_and_stops_calling_the_framework() {
    let fx = Fixture::new("Game.exe");
    let log = Arc::new(Log::default());
    let b = StagedBoot::new(
        fx.options(),
        Recorder {
            log: Arc::clone(&log),
            panic_in_tick: true,
            ..Recorder::default()
        },
    );
    b.stage0().unwrap();
    b.on_present(0.016);
    assert_eq!(b.stage(), BootStage::Faulted);
    assert!(log.calls().contains(&"event panicked tick".to_owned()));
    assert_eq!(b.tick(0.016), ShStatus::SehFaultCaught);
    b.shutdown();
    assert_eq!(
        log.count("shutdown"),
        0,
        "a faulted framework is not called"
    );
}

#[test]
fn manual_tick_runs_stage1_for_hosts_without_present() {
    let fx = Fixture::new("Game.exe");
    let (b, _) = boot(fx.options());
    assert_eq!(b.tick(0.0), ShStatus::NotFound);
    b.stage0().unwrap();
    assert_eq!(b.tick(0.0), ShStatus::Ok);
    assert_eq!(b.stage1_trigger(), Some(Stage1Trigger::Tick));
    assert_eq!(b.ticks(), 1);
}

#[test]
fn explicit_stage1_needs_stage0() {
    let fx = Fixture::new("Game.exe");
    let (b, log) = boot(fx.options());
    assert_eq!(b.stage1().unwrap_err(), BootError::NotBooted);
    b.stage0().unwrap();
    b.stage1().unwrap();
    b.stage1().unwrap();
    assert_eq!(log.count("stage1 explicit"), 1);
}

fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

#[test]
fn fallback_timer_runs_stage1_without_a_present() {
    let fx = Fixture::new("Game.exe");
    let mut opts = fx.options();
    opts.stage1_fallback = Some(Duration::from_millis(50));
    let (b, log) = boot(opts);
    b.stage0().unwrap();
    assert!(wait_for(|| b.stage() == BootStage::Running));
    assert_eq!(b.stage1_trigger(), Some(Stage1Trigger::FallbackTimer));
    assert!(log.calls().contains(&"event stage1-fallback".to_owned()));
}

#[test]
fn a_shutdown_cancels_the_fallback_timer() {
    let fx = Fixture::new("Game.exe");
    let mut opts = fx.options();
    opts.stage1_fallback = Some(Duration::from_millis(100));
    let (b, log) = boot(opts);
    b.stage0().unwrap();
    b.shutdown();
    assert_eq!(b.stage(), BootStage::NotBooted);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(log.count("stage1"), 0);
    assert_eq!(log.count("shutdown"), 1);
}

#[test]
fn present_never_waits_for_the_lock() {
    let fx = Fixture::new("Game.exe");
    let log = Arc::new(Log::default());
    let b = StagedBoot::new(
        fx.options(),
        Recorder {
            log: Arc::clone(&log),
            sleep_in_tick: Some(Duration::from_millis(500)),
            ..Recorder::default()
        },
    );
    b.stage0().unwrap();
    b.stage1().unwrap();

    // A slow manual tick holds the lock; a Present meanwhile returns at once.
    let started = Arc::new(AtomicBool::new(false));
    let worker = {
        let b = Arc::clone(&b);
        let started = Arc::clone(&started);
        std::thread::spawn(move || {
            b.with_framework(|_| started.store(true, Ordering::SeqCst));
            b.tick(0.0)
        })
    };
    assert!(wait_for(|| started.load(Ordering::SeqCst)));
    std::thread::sleep(Duration::from_millis(50));
    let t = Instant::now();
    b.on_present(0.016);
    assert!(t.elapsed() < Duration::from_millis(250));
    assert_eq!(worker.join().unwrap(), ShStatus::Ok);
}

#[test]
fn boot_path_comes_from_the_proxy_environment_variable() {
    let fx = Fixture::new("Game.exe");
    let var = "SLEDGEHAMMER_RT_TEST_BOOT_PATH";
    std::env::set_var(var, "iat");
    let mut opts = fx.options();
    opts.boot_path_env = Some(var.to_owned());
    let (b, log) = boot(opts);
    b.stage0().unwrap();
    assert!(log.calls()[0].contains("boot_path=iat"));
}

#[test]
fn stopped_errors_map_to_status_values() {
    assert_eq!(
        BootError::Stopped(BootStage::Disarmed).status(),
        ShStatus::SinglePlayerGateTripped
    );
    assert_eq!(
        BootError::Stopped(BootStage::Faulted).status(),
        ShStatus::SehFaultCaught
    );
    let _ = GateCheck::Stage0;
}

#[test]
fn present_and_exit_arrive_through_sledgehammer_io() {
    use sledgehammer_io::frame;
    let _serial = frame::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = Fixture::new("Game.exe");
    let mut opts = fx.options();
    opts.io_callbacks = true;
    let (b, log) = boot(opts);

    // Nothing is registered before Stage 0.
    frame::on_present();
    assert!(log.calls().is_empty());

    b.stage0().unwrap();
    frame::on_present();
    frame::on_present();
    assert_eq!(b.stage(), BootStage::Running);
    assert_eq!(b.stage1_trigger(), Some(Stage1Trigger::Present));
    assert_eq!(b.ticks(), 2);

    frame::on_process_exit();
    assert_eq!(b.stage(), BootStage::NotBooted);
    assert_eq!(log.count("shutdown"), 1);
    // The frame callback is gone after the shutdown.
    frame::on_present();
    assert_eq!(b.ticks(), 2);
    frame::set_exit_callback(None);
}
