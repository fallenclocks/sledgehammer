//! The live session driver on generated fixtures: consent, the preflight, save backups and
//! the whole session, with a fake launcher program, a fake clock, a fake process list and
//! a fake live link. No game runs, and nothing here launches one.

use crate::common;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{fake_launcher, hazard, marker_pack, title, World};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_autopilot::consent::{self, Clock};
use sledgehammer_autopilot::fence::LaunchCondition;
use sledgehammer_autopilot::journal::{self, Journal, Status, Summary, CRASH_STEP};
use sledgehammer_autopilot::launch::{SelfTestLauncher, SessionKind};
use sledgehammer_autopilot::live_session::{
    self, end_reason, GameLink, LiveDriver, LiveError, LiveWorld, RunContext, SessionRecord,
    LIVE_STAGE,
};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::preflight::ProcessList;
use sledgehammer_autopilot::recon::{self, LoadedPack, ReconReport};
use sledgehammer_autopilot::rundir::{try_lock_at, RunDir};
use sledgehammer_autopilot::saves::{self, BackupError, KnownFolders, SaveDir};
use sledgehammer_autopilot::trust::{self, SupervisedVerdict, TrustEvent};
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::engine_pack::Pack;

// ---- the fakes ----

type Hook = Box<dyn FnMut(u64) + Send>;

struct ClockState {
    now: AtomicU64,
    minutes: AtomicU32,
    next_minutes: Mutex<Option<u32>>,
    hook: Mutex<Option<Hook>>,
}

/// A clock the test moves: `sleep` adds to its time (and waits a little for real, so the
/// fake launcher can keep up).
#[derive(Clone)]
struct FakeClock(Arc<ClockState>);

impl FakeClock {
    fn new() -> Self {
        Self(Arc::new(ClockState {
            now: AtomicU64::new(1_800_000_000_000),
            minutes: AtomicU32::new(12 * 60),
            next_minutes: Mutex::new(None),
            hook: Mutex::new(None),
        }))
    }

    fn advance(&self, ms: u64) {
        self.0.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn set_local(&self, hour: u32, minute: u32) {
        self.0.minutes.store(hour * 60 + minute, Ordering::SeqCst);
    }

    /// Runs `hook` on every sleep, with the time after it.
    fn on_sleep(&self, hook: impl FnMut(u64) + Send + 'static) {
        *self.0.hook.lock().unwrap() = Some(Box::new(hook));
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.now.load(Ordering::SeqCst)
    }

    fn local_minutes(&self) -> Result<u32, String> {
        let minutes = self.0.minutes.load(Ordering::SeqCst);
        if let Some(next) = self.0.next_minutes.lock().unwrap().take() {
            self.0.minutes.store(next, Ordering::SeqCst);
        }
        Ok(minutes)
    }

    fn sleep(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        let now = self.0.now.fetch_add(ms, Ordering::SeqCst) + ms;
        if let Some(hook) = self.0.hook.lock().unwrap().as_mut() {
            hook(now);
        }
        std::thread::sleep(d.min(Duration::from_millis(1)));
    }
}

/// A process list the test fills.
#[derive(Clone, Default)]
struct FakeProcesses(Arc<Mutex<Vec<u32>>>);

impl FakeProcesses {
    fn set(&self, pids: &[u32]) {
        *self.0.lock().unwrap() = pids.to_vec();
    }
}

impl ProcessList for FakeProcesses {
    fn find(&self, _exe_name: &str) -> Result<Vec<u32>, String> {
        Ok(self.0.lock().unwrap().clone())
    }
}

/// The game's live link: `status` fails `up_after` times, then answers with `sha` and
/// `pid`; `end` tells the fake launcher to exit.
struct FakeLink {
    launch: usize,
    processes: FakeProcesses,
    generation: u32,
    replace_on_enable: bool,
    change_marker: Option<Option<String>>,
    replace_on_end: bool,
    unrelated: bool,
    omit_ack: bool,
    attach_after: usize,
    control: PathBuf,
    sha: String,
    up_after: usize,
    pid: u32,
    statuses: usize,
    ends: usize,
    /// What the recorder does with `input_guard`.
    guard_mode: GuardFake,
    /// The guard's state the status reports (`on`, `latched`, ...): a test latches it.
    guard: Arc<Mutex<Value>>,
    /// `input_guard` requests received.
    guard_asks: usize,
    /// Every request the driver sent, in order.
    seen: Vec<String>,
}

/// How the fake recorder answers `input_guard`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GuardFake {
    /// An old recorder: it does not know the command.
    Old,
    /// A recorder whose hook cannot be installed.
    HookFails,
    /// A recorder with the guard.
    Works,
}

impl FakeLink {
    fn verify_recipient(&self, req: &Value) -> Result<Option<String>, String> {
        let launch_id = self.launch_id()?;
        if req["pid"] != self.pid
            || req["exe_sha256"] != self.sha
            || req["attachment_id"] != json!(self.generation.to_string())
            || req["launch_id"] != json!(launch_id)
        {
            return Err("different recipient".into());
        }
        Ok(launch_id)
    }
    fn launch_id(&self) -> Result<Option<String>, String> {
        if !self.processes.0.lock().unwrap().is_empty() {
            if let Some(initial) = &self.change_marker {
                return Ok(if self.statuses == 1 {
                    initial.clone()
                } else {
                    Some("y".repeat(32))
                });
            }
            return Ok(None);
        }
        if self.unrelated {
            return Ok(Some("x".repeat(32)));
        }
        let file = self.control.join(format!("launch-{}.id", self.launch));
        let start = Instant::now();
        while !file.exists() && start.elapsed() < Duration::from_secs(2) {
            std::thread::yield_now();
        }
        fs::read_to_string(file)
            .map(Some)
            .map_err(|e| e.to_string())
    }
}

impl GameLink for FakeLink {
    fn request(&mut self, req: &Value) -> Result<Value, String> {
        self.seen
            .push(req["cmd"].as_str().unwrap_or_default().to_owned());
        match req["cmd"].as_str() {
            Some("guarded_input_guard") => {
                if self.replace_on_enable {
                    self.generation += 1;
                }
                self.verify_recipient(req)?;
                self.guard_asks += 1;
                Ok(match self.guard_mode {
                    GuardFake::Old => {
                        json!({ "ok": false, "error": "bad request: unknown variant `guarded_input_guard`" })
                    }
                    GuardFake::HookFails => json!({
                        "ok": false,
                        "error": "the keyboard hook could not be installed (SetWindowsHookExW failed)"
                    }),
                    GuardFake::Works => {
                        let mut g = self.guard.lock().unwrap();
                        g["on"] = json!(true);
                        json!({ "ok": true, "input_guard": *g })
                    }
                })
            }
            Some("status") => {
                self.statuses += 1;
                if self.statuses > self.up_after {
                    let mut st = json!({ "ok": true, "exe_sha256": self.sha, "pid": self.pid });
                    if self.guard_mode == GuardFake::Works {
                        st["session"] =
                            json!({ "input_guard": *self.guard.lock().unwrap(), "playing": false });
                    }
                    st["launch_id"] = json!(self.launch_id()?);
                    st["session"]["attachment_id"] = json!(self.generation.to_string());
                    st["session"]["ended"] = json!(false);
                    if self.statuses <= self.attach_after {
                        st["session"] = Value::Null;
                    }
                    Ok(st)
                } else {
                    Err("the live link's pipe is not there yet".into())
                }
            }
            Some("guarded_end") => {
                if self.replace_on_end {
                    self.generation += 1;
                }
                let launch_id = self.verify_recipient(req)?;
                if self.omit_ack {
                    return Ok(json!({"ok": true}));
                }
                if launch_id.is_some() {
                    self.launch += 1;
                }
                self.ends += 1;
                fs::create_dir_all(&self.control).unwrap();
                fs::write(self.control.join("end"), b"").unwrap();
                Ok(json!({ "ok": true, "ended": true }))
            }
            other => Err(format!("unexpected request {other:?}")),
        }
    }
}

// ---- the fixture ----

struct Live {
    w: World,
    mission: Mission,
    recon: ReconReport,
    dir: RunDir,
    journal: Journal,
    clock: FakeClock,
    procs: FakeProcesses,
    docs: PathBuf,
    control: PathBuf,
}

/// `[live]` lines: `consent`, the fake launcher, one save folder in the fake Documents,
/// short waits, and `more`.
fn live_lines(consent: &str, more: &str) -> String {
    format!(
        "[live]\nconsent = \"{consent}\"\n{}launcher = {:?}\nsave_dirs = [\"{{Documents}}/Game/Saves\"]\nask_wait_seconds = 5\nboot_seconds = 10\n{more}",
        if consent == "standing" {
            "quiet_hours = \"01:00-07:00\"\n"
        } else {
            ""
        },
        fake_launcher().to_str().unwrap()
    )
}

impl Live {
    fn new(exe: &str, consent: &str) -> Self {
        Self::with(exe, &live_lines(consent, ""), &[], &[])
    }

    /// A world with mission lines `lines`, `install` files and extra `packs`, recon run.
    fn with(exe: &str, lines: &str, install: &[&str], packs: &[(&str, String)]) -> Self {
        let w = World::new(exe);
        w.write_mission(lines);
        for f in install {
            w.install_file(f);
        }
        let mission = w.mission();
        let mut loaded = recon::load_packs(&mission, &[]).unwrap();
        for (name, text) in packs {
            loaded.push(LoadedPack {
                source: format!("extra:{name}"),
                pack: Pack::parse(text.as_bytes()).unwrap(),
            });
        }
        let recon = recon::recon(&mission, &loaded).unwrap();
        let dir = RunDir::create(&mission.game.project, Some("run-1")).unwrap();
        let journal = Journal::new(dir.journal_path());
        let docs = w.root.join("docs");
        let saves = docs.join("Game").join("Saves");
        fs::create_dir_all(saves.join("slot1")).unwrap();
        fs::write(saves.join("profile.sav"), b"profile bytes").unwrap();
        fs::write(saves.join("slot1").join("auto.sav"), vec![7u8; 4096]).unwrap();
        let control = w.game.join("fake-launcher");
        Self {
            w,
            mission,
            recon,
            dir,
            journal,
            clock: FakeClock::new(),
            procs: FakeProcesses::default(),
            docs,
            control,
        }
    }

    fn world(&self) -> LiveWorld {
        LiveWorld {
            clock: Box::new(self.clock.clone()),
            processes: Box::new(self.procs.clone()),
            launcher: None,
            folders: KnownFolders {
                documents: Some(self.docs.clone()),
                local_app_data: None,
                saved_games: None,
            },
            env: Box::new(|_| None),
            names: vec!["someone".to_owned()],
            end_grace: Duration::from_secs(30),
            link_poll: Duration::from_secs(1),
        }
    }

    fn driver(&self) -> LiveDriver {
        LiveDriver::new(self.world())
    }

    fn ctx(&self) -> RunContext<'_> {
        RunContext {
            dir: &self.dir,
            mission: &self.mission,
            recon: &self.recon,
            journal: &self.journal,
        }
    }

    /// A link whose `status` answers after `up_after` failures.
    fn link(&self, up_after: usize) -> FakeLink {
        FakeLink {
            launch: self.launches() + 1,
            processes: self.procs.clone(),
            generation: 1,
            replace_on_enable: false,
            change_marker: None,
            replace_on_end: false,
            unrelated: false,
            omit_ack: false,
            attach_after: 0,
            control: self.control.clone(),
            sha: self.recon.exe_sha256.clone(),
            up_after,
            pid: 4242,
            statuses: 0,
            ends: 0,
            guard_mode: GuardFake::Old,
            guard: Arc::new(Mutex::new(json!({
                "on": false, "latched": false, "foreign_events": 0, "first_ms": null, "kind": null
            }))),
            guard_asks: 0,
            seen: Vec::new(),
        }
    }

    /// Writes a control file of the fake launcher.
    fn control(&self, name: &str, text: &str) {
        fs::create_dir_all(&self.control).unwrap();
        fs::write(self.control.join(name), text).unwrap();
    }

    /// The owner answers the open request on the clock's next sleep, as Desktop does: a
    /// plain JSON file. Returns the requests seen.
    fn answer_on_sleep(&self, answer: &'static str, by: &'static str) -> Arc<Mutex<Vec<Value>>> {
        self.answer_with(move |request, now| {
            json!({ "request_id": request["id"], "answer": answer, "by": by, "at_ms": now })
        })
    }

    /// Like [`Self::answer_on_sleep`], with the answer `make` writes.
    fn answer_with(
        &self,
        mut make: impl FnMut(&Value, u64) -> Value + Send + 'static,
    ) -> Arc<Mutex<Vec<Value>>> {
        let seen: Arc<Mutex<Vec<Value>>> = Arc::default();
        let log = Arc::clone(&seen);
        let run = self.dir.path().to_path_buf();
        self.clock.on_sleep(move |now| {
            let answer = run.join(consent::ANSWER_FILE);
            if answer.exists() {
                return;
            }
            let Ok(text) = fs::read_to_string(run.join(consent::REQUEST_FILE)) else {
                return;
            };
            let request: Value = serde_json::from_str(&text).unwrap();
            log.lock().unwrap().push(request.clone());
            let mut reply = make(&request, now);
            reply["schema"] = json!(consent::CONSENT_ANSWER_SCHEMA);
            fs::write(&answer, serde_json::to_vec(&reply).unwrap()).unwrap();
        });
        seen
    }

    /// Waits until the fake launcher has written launch `n`'s arguments: the driver may
    /// see the game's link before the launcher process got that far.
    fn wait_launch(&self, n: usize) {
        let t0 = Instant::now();
        while !self.control.join(format!("launch-{n}.args")).exists() {
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "launch {n} never ran"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Launches so far.
    fn launches(&self) -> usize {
        fs::read_dir(&self.control).map_or(0, |d| {
            d.filter_map(Result::ok)
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().into_owned();
                    n.starts_with("launch-") && n.ends_with(".args")
                })
                .count()
        })
    }

    fn launch_args(&self, n: usize) -> Vec<String> {
        self.wait_launch(n);
        fs::read_to_string(self.control.join(format!("launch-{n}.args")))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn records(&self) -> Vec<SessionRecord> {
        live_session::read_records(&self.dir).unwrap()
    }

    fn entries(&self) -> Vec<journal::Entry> {
        journal::read(&self.dir.journal_path()).unwrap().entries
    }

    /// The live stage's journal lines: step, status and note.
    fn live_lines(&self) -> Vec<(String, Status, String)> {
        self.entries()
            .into_iter()
            .filter(|e| e.stage == LIVE_STAGE)
            .map(|e| (e.step, e.status, e.note.unwrap_or_default()))
            .collect()
    }

    fn steps(&self) -> Vec<String> {
        self.live_lines().into_iter().map(|(s, _, _)| s).collect()
    }

    /// Appends the owner's verdict on a supervised run of this game to the trust ledger.
    fn supervised(&self, verdict: SupervisedVerdict) {
        let (ledger, game) = live_session::trust_target(&self.dir, &self.mission).unwrap();
        let by = Attestation::person("owner").unwrap();
        let event = TrustEvent::supervised(
            &game,
            &self.mission.game.project,
            "run-0",
            verdict,
            &by,
            None,
        );
        trust::append(&ledger, &event).unwrap();
    }
}

/// `expected` appears in `steps` in this order (other steps may come between).
fn assert_in_order(steps: &[String], expected: &[&str]) {
    let mut at = 0;
    for want in expected {
        match steps[at..].iter().position(|s| s == want) {
            Some(i) => at += i + 1,
            None => panic!("{want} missing after step {at} in {steps:?}"),
        }
    }
}

fn refused(r: Result<Value, LiveError>) -> String {
    match r {
        Err(LiveError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn failed(r: Result<Value, LiveError>) -> String {
    match r {
        Err(LiveError::Failed(why)) => why,
        other => panic!("expected a failure, got {other:?}"),
    }
}

/// Polls the driver until the session is over (the fake launcher runs in real time).
fn wait_until_down(l: &Live, d: &mut LiveDriver, link: &mut FakeLink) -> Value {
    let t0 = Instant::now();
    loop {
        let st = d.status(&l.ctx(), link).unwrap();
        if st["up"] == false {
            return st;
        }
        assert!(t0.elapsed() < Duration::from_secs(30), "still up: {st}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---- consent ----

#[test]
fn consent_never_launches_nothing() {
    let l = Live::new("Game.exe", "never");
    let mut d = l.driver();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "look around", &mut l.link(0)));
    assert!(why.contains("consent is never"), "{why}");
    assert_eq!(l.launches(), 0);
    assert!(l.records().is_empty());
    assert!(!l.dir.path().join(consent::REQUEST_FILE).exists());
    let lines = l.live_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(
        (lines[0].0.as_str(), lines[0].1),
        ("preflight", Status::Refused)
    );
}

#[test]
fn ask_yes_launches_records_and_ends_the_whole_session() {
    let l = Live::new("Game.exe", "ask");
    let seen = l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(2);
    let up = d
        .start(
            &l.ctx(),
            SessionKind::Trace,
            "map the save menu; the notes sit in /home/someone/notes.txt",
            &mut link,
        )
        .unwrap();
    assert_eq!(up["session"], 1, "{up}");
    assert_eq!(up["link_up"], true, "{up}");
    assert_eq!(up["consent"]["basis"], "ask");
    assert_eq!(up["consent"]["answer"], "yes");
    assert_eq!(up["consent"]["by"], "person:owner");
    assert_eq!(d.active_session(), Some(1));

    // The request the owner saw: Desktop's fields, the reason masked.
    let request = seen.lock().unwrap()[0].clone();
    for key in [
        "id",
        "created_ms",
        "expires_ms",
        "session",
        "kind",
        "game",
        "reason",
        "launch_conditions",
        "basis",
    ] {
        assert!(request.get(key).is_some(), "request lacks {key}: {request}");
    }
    assert_eq!(request["schema"], consent::CONSENT_REQUEST_SCHEMA);
    assert_eq!(request["kind"], "trace");
    assert_eq!(request["basis"], "ask");
    assert_eq!(
        request["expires_ms"].as_u64().unwrap() - request["created_ms"].as_u64().unwrap(),
        5000
    );
    let reason = request["reason"].as_str().unwrap();
    assert!(
        !reason.contains("/home") && !reason.contains("someone"),
        "{reason}"
    );
    // Both files went into live/ once answered.
    assert!(!l.dir.path().join(consent::REQUEST_FILE).exists());
    assert!(!l.dir.path().join(consent::ANSWER_FILE).exists());
    let id = request["id"].as_str().unwrap();
    let live = live_session::live_dir(&l.dir);
    assert!(live.join(format!("consent-{id}.request.json")).is_file());
    assert!(live.join(format!("consent-{id}.answer.json")).is_file());

    // One launch, with the launcher's arguments.
    l.wait_launch(1);
    assert_eq!(l.launches(), 1);
    let out = live.join("out-1");
    assert_eq!(
        l.launch_args(1),
        vec![
            "--exe".to_owned(),
            l.w.exe.to_str().unwrap().to_owned(),
            "--kind".to_owned(),
            "trace".to_owned(),
            "--minutes".to_owned(),
            "20".to_owned(),
            "--out".to_owned(),
            out.to_str().unwrap().to_owned(),
        ]
    );

    // The session record, as Desktop reads it.
    let raw: Value =
        serde_json::from_slice(&fs::read(live_session::record_path(&l.dir, 1)).unwrap()).unwrap();
    for key in [
        "n",
        "kind",
        "consent",
        "preflight",
        "backup",
        "launcher",
        "selftest_out",
        "launch_conditions",
        "started_ms",
        "link_up_ms",
        "ended_ms",
        "end_reason",
        "crashed",
    ] {
        assert!(raw.get(key).is_some(), "record lacks {key}: {raw}");
    }
    assert_eq!(raw["schema"], live_session::LIVE_SESSION_SCHEMA);
    assert!(
        raw["ended_ms"].is_null() && raw["end_reason"].is_null(),
        "{raw}"
    );
    assert_eq!(raw["selftest_out"], "live/out-1");
    assert_eq!(raw["launcher"]["kind"], "program");
    assert_eq!(raw["game_pid"], 4242);
    let rec = &l.records()[0];
    assert!(rec.link_up_ms.is_some() && rec.started_ms.is_some());
    assert!(rec.preflight.iter().all(|f| f.ok), "{:?}", rec.preflight);
    assert_eq!(rec.consent.request_id.as_deref(), Some(id));
    assert!(!rec.reason.contains("someone"), "{}", rec.reason);

    // The backup it made first.
    let backup = rec.backup.id.clone().expect("a backup");
    let m = saves::read_manifest(&l.dir, &backup).unwrap();
    assert_eq!((m.total_files, m.session), (2, Some(1)));

    // Status, then the end.
    let st = d.status(&l.ctx(), &mut link).unwrap();
    assert_eq!(st["up"], true, "{st}");
    // Two seconds of boot went by.
    assert_eq!(st["minutes_left"], 19, "{st}");
    let ended = d
        .end(&l.ctx(), &mut link, end_reason::ENDED, "mapped the menu")
        .unwrap();
    assert_eq!(ended["end_reason"], "ended", "{ended}");
    assert_eq!(ended["crashed"], false);
    assert_eq!(ended["exit_code"], 0, "{ended}");
    assert_eq!(link.ends, 1);
    assert_eq!(d.active_session(), None);
    let rec = &l.records()[0];
    assert_eq!(rec.end_reason.as_deref(), Some("ended"));
    assert!(rec.ended_ms.is_some() && !rec.crashed);
    assert_eq!(rec.end_note.as_deref(), Some("mapped the menu"));

    // The journal tells the whole story, and the lock is free again.
    assert_in_order(
        &l.steps(),
        &[
            "preflight",
            "consent_requested",
            "consent_answered",
            "preflight",
            "save_backup",
            "launch",
            "link_up",
            "game_exit",
            "session_end",
        ],
    );
    assert!(l
        .live_lines()
        .iter()
        .all(|(_, s, n)| *s == Status::Done && !n.contains("someone") && !n.contains("menu")));
    let summary = Summary::of(&journal::read(&l.dir.journal_path()).unwrap());
    assert_eq!(summary.crashes, 0);
    assert!(try_lock_at(&live.join(live_session::SESSION_LOCK_FILE))
        .unwrap()
        .is_some());
    // Nothing is up: a second end is refused.
    let why = refused(d.end(&l.ctx(), &mut link, end_reason::ENDED, "again"));
    assert!(why.contains("no live session"), "{why}");
}

#[test]
fn ask_no_and_no_answer_launch_nothing() {
    // No.
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("no", "person:owner");
    let mut d = l.driver();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "look", &mut l.link(0)));
    assert!(why.contains("said no"), "{why}");
    assert_eq!(l.launches(), 0);
    assert!(l.records().is_empty());
    let last = l.live_lines().last().cloned().unwrap();
    assert_eq!(
        (last.0.as_str(), last.1),
        ("consent_answered", Status::Refused)
    );

    // No answer: the request lapses after ask_wait_seconds.
    let l = Live::new("Game.exe", "ask");
    let mut d = l.driver();
    let t0 = l.clock.now_ms();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "look", &mut l.link(0)));
    assert!(why.contains("lapsed"), "{why}");
    assert!(l.clock.now_ms() - t0 >= 5000);
    assert_eq!(l.launches(), 0);
    assert!(!l.dir.path().join(consent::REQUEST_FILE).exists());
    assert_in_order(&l.steps(), &["consent_requested", "consent_answered"]);
}

#[test]
fn stale_or_foreign_answers_are_refused() {
    // An answer left from an older request is removed before the new one is written; it
    // is never read as the answer.
    let l = Live::new("Game.exe", "ask");
    fs::write(
        l.dir.path().join(consent::ANSWER_FILE),
        r#"{"request_id":"c1-1","answer":"yes","by":"person:owner","at_ms":1}"#,
    )
    .unwrap();
    let mut d = l.driver();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "look", &mut l.link(0)));
    assert!(why.contains("lapsed"), "{why}");
    assert_eq!(l.launches(), 0);

    // An answer to another request, from a tool, from a model, a bare label, or given
    // after the request expired: refused.
    type Make = fn(&Value, u64) -> Value;
    let cases: [(Make, &str); 6] = [
        (
            |_, now| json!({ "request_id": "c9-9", "answer": "yes", "by": "person:owner", "at_ms": now }),
            "not c1-",
        ),
        (
            |r, now| json!({ "request_id": r["id"], "answer": "yes", "by": "tool:desktop@1", "at_ms": now }),
            "tool check",
        ),
        (
            |r, now| json!({ "request_id": r["id"], "answer": "yes", "by": "model:claude-opus-5-5", "at_ms": now }),
            "model approval",
        ),
        (
            |r, now| json!({ "request_id": r["id"], "answer": "yes", "by": "agent:claude-code", "at_ms": now }),
            "only a person",
        ),
        (
            |r, now| json!({ "request_id": r["id"], "answer": "yes", "by": "owner", "at_ms": now }),
            "person",
        ),
        (
            |r, _| json!({ "request_id": r["id"], "answer": "yes", "by": "person:owner", "at_ms": r["expires_ms"].as_u64().unwrap() + 1 }),
            "after it expired",
        ),
    ];
    for (make, says) in cases {
        let l = Live::new("Game.exe", "ask");
        l.answer_with(make);
        let mut d = l.driver();
        let why = refused(d.start(&l.ctx(), SessionKind::Trace, "look", &mut l.link(0)));
        assert!(why.contains(says), "{says}: {why}");
        assert_eq!(l.launches(), 0, "{why}");
    }
}

#[test]
fn standing_consent_launches_unasked_only_inside_quiet_hours_after_a_supervised_pass() {
    // Inside the hours, after a pass: no question.
    let l = Live::new("Game.exe", "standing");
    l.supervised(SupervisedVerdict::Pass);
    l.clock.set_local(2, 30);
    let seen = l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(0);
    let up = d
        .start(&l.ctx(), SessionKind::Watch, "watch the ammo", &mut link)
        .unwrap();
    assert_eq!(up["consent"]["basis"], "standing", "{up}");
    assert!(up["consent"]["request_id"].is_null());
    assert!(seen.lock().unwrap().is_empty(), "the owner was asked");
    assert!(l.launch_args(1).contains(&"watch".to_owned()));
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();

    // Attach is always asked, even then.
    l.procs.set(&[4242]);
    let up = d
        .start(
            &l.ctx(),
            SessionKind::Attach,
            "look at the running game",
            &mut link,
        )
        .unwrap();
    assert_eq!(
        up["consent"]["basis"],
        "standing, but attach is always asked"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
    l.procs.set(&[]);
    // No launcher took that end.
    fs::remove_file(l.control.join("end")).unwrap();

    // Outside the hours: asked.
    l.clock.set_local(12, 0);
    let up = d
        .start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(up["consent"]["basis"], "standing outside quiet hours");
    assert_eq!(seen.lock().unwrap().len(), 2);
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();

    // A later failed supervised run takes the pass back: asked again, inside the hours.
    l.supervised(SupervisedVerdict::Fail);
    l.clock.set_local(3, 0);
    let up = d
        .start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(up["consent"]["basis"], "standing without a supervised run");
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();

    // And with no supervised run at all.
    let l = Live::new("Game.exe", "standing");
    l.clock.set_local(2, 0);
    let seen = l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(0);
    let up = d
        .start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(up["consent"]["basis"], "standing without a supervised run");
    assert_eq!(
        seen.lock().unwrap()[0]["basis"],
        "standing without a supervised run"
    );
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
}

#[test]
fn never_live_titles_and_refuse_all_packs_never_start_even_with_standing_consent() {
    let pack = marker_pack(
        "fixture",
        &title("fixture-game", "Game.exe", "target"),
        &hazard("everything", r#""*""#, "refuse_all"),
    );
    for l in [
        Live::with("ForzaHorizon6.exe", &live_lines("standing", ""), &[], &[]),
        Live::with(
            "Game.exe",
            &live_lines("standing", ""),
            &["engine.marker"],
            &[("refuse-all.json", pack)],
        ),
    ] {
        l.supervised(SupervisedVerdict::Pass);
        l.clock.set_local(2, 0);
        let seen = l.answer_on_sleep("yes", "person:owner");
        let mut d = l.driver();
        let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut l.link(0)));
        assert!(why.contains("live verdict"), "{why}");
        assert_eq!(l.launches(), 0);
        assert!(seen.lock().unwrap().is_empty());
        assert!(l.records().is_empty());
        assert_eq!(l.steps(), vec!["preflight".to_owned()]);
    }
}

#[test]
fn rdr2_carries_its_story_mode_condition_into_the_request_and_the_record() {
    let l = Live::new("RDR2.exe", "ask");
    let seen = l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(0);
    let up = d
        .start(
            &l.ctx(),
            SessionKind::Trace,
            "story mission trace",
            &mut link,
        )
        .unwrap();
    let story = serde_json::to_value(LaunchCondition::StoryModeOnly).unwrap();
    let request = seen.lock().unwrap()[0].clone();
    for conditions in [
        &request["launch_conditions"],
        &up["launch_conditions"],
        &serde_json::to_value(&l.records()[0].launch_conditions).unwrap(),
    ] {
        assert!(
            conditions.as_array().unwrap().contains(&story),
            "{conditions}"
        );
    }
    assert!(up["next"].as_str().unwrap().contains("Story Mode"));
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
}

// ---- the preflight ----

#[test]
fn anti_cheat_files_added_after_recon_refuse_the_launch() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    l.w.install_file("EasyAntiCheat/settings.json");
    let mut d = l.driver();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut l.link(0)));
    assert!(
        why.contains("anti-cheat") && why.contains("new since recon"),
        "{why}"
    );
    assert_eq!(l.launches(), 0);
    assert!(l.records().is_empty());
    assert!(l
        .live_lines()
        .iter()
        .any(|(s, st, n)| s == "preflight" && *st == Status::Refused && n.starts_with("install:")));
}

#[test]
fn a_running_copy_refuses_a_launch_and_attach_needs_exactly_one() {
    let l = Live::new("Game.exe", "ask");
    let seen = l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(0);
    link.pid = 777;

    l.procs.set(&[777]);
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link));
    assert!(
        why.contains("single_instance") && why.contains("already runs"),
        "{why}"
    );
    assert_eq!(l.launches(), 0);

    for pids in [&[][..], &[777, 778][..]] {
        l.procs.set(pids);
        let why = refused(d.start(&l.ctx(), SessionKind::Attach, "attach", &mut link));
        assert!(
            why.contains("single_instance") && why.contains("attach"),
            "{why}"
        );
    }

    // Exactly one copy: attach launches nothing, backs up the saves, finds the game.
    l.procs.set(&[777]);
    let up = d
        .start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
        .unwrap();
    assert_eq!(up["launcher"], "attach", "{up}");
    assert_eq!(up["game_pid"], 777);
    assert_eq!(up["consent"]["basis"], "ask");
    assert_eq!(seen.lock().unwrap().len(), 4);
    assert_eq!(l.launches(), 0);
    let rec = l.records().pop().unwrap();
    assert!(rec.launcher.command.is_empty() && rec.selftest_out.is_none());
    assert!(rec.backup.id.is_some());
    // The end sends the link end and leaves the owner's game alone.
    let ended = d
        .end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
    assert_eq!(link.ends, 1);
    assert!(
        ended["note"].as_str().unwrap().contains("owner's to close"),
        "{ended}"
    );

    // A game that closes during an attach ends the session as a crash.
    let up = d
        .start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
        .unwrap();
    assert_eq!(up["session"], 2);
    l.procs.set(&[]);
    let st = d.status(&l.ctx(), &mut link).unwrap();
    assert_eq!(st["up"], false);
    assert_eq!(st["last_session"]["end_reason"], "crash");
}

#[test]
fn the_self_test_is_started_with_its_own_arguments() {
    let l = Live::new("RDR2.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    let selftest = l.w.root.join("selftest");
    fs::create_dir_all(selftest.join("bin")).unwrap();
    fs::write(selftest.join("selftest.ps1"), b"# not run").unwrap();
    let mut world = l.world();
    world.launcher = Some(Box::new(SelfTestLauncher {
        shell: fake_launcher().to_path_buf(),
        selftest: selftest.clone(),
        game_profile: "rdr2".into(),
    }));
    let mut d = LiveDriver::new(world);
    let mut link = l.link(1);
    let up = d
        .start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(up["launcher"], "selftest");
    assert_eq!(up["selftest_out"], "live/selftest-1");
    let args = l.launch_args(1).join(" ");
    let out = live_session::live_dir(&l.dir).join("selftest-1");
    for want in [
        format!("-File {}", selftest.join("selftest.ps1").display()),
        "-Game rdr2".to_owned(),
        format!("-GameDir {}", l.w.game.display()),
        format!("-OutDir {}", out.display()),
        "-Scenario record -RecordMinutes 20 -HarvestSeconds 0 -AiSession".to_owned(),
        "-NoOpen -NoTranscribe".to_owned(),
    ] {
        // The fake launcher must receive drive or UNC paths usable by PowerShell 5.1.
        #[cfg(windows)]
        let want = want.replace(r"\\?\UNC\", r"\\").replace(r"\\?\", "");
        assert!(args.contains(&want), "{want} not in {args}");
    }
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();

    // A self-test without its script refuses in the preflight.
    fs::remove_file(selftest.join("selftest.ps1")).unwrap();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link));
    assert!(why.contains("launcher:"), "{why}");
    assert_eq!(l.launches(), 1);
}

// ---- saves ----

#[test]
fn a_backup_records_every_file_and_restores_with_hashes() {
    let l = Live::new("Game.exe", "ask");
    let saves_dir = l.docs.join("Game").join("Saves");
    let mut dirs = vec![
        SaveDir {
            given: "{Documents}/Game/Saves".into(),
            expanded: Ok(saves_dir.clone()),
        },
        SaveDir {
            given: "{Documents}/Nothing".into(),
            expanded: Ok(l.docs.join("Nothing")),
        },
        SaveDir {
            given: "%NOPE%/x".into(),
            expanded: Err("%NOPE% is not set".into()),
        },
    ];
    assert!(saves::backup(&l.dir, &dirs, None, 1_000).is_err());
    dirs.pop();
    let m = saves::backup(&l.dir, &dirs, None, 1_000).unwrap();
    assert_eq!(m.schema, saves::SAVE_BACKUP_SCHEMA);
    assert_eq!((m.total_files, m.total_bytes), (2, 13 + 4096));
    assert!(m.folders[0].found && !m.folders[1].found);
    let profile = m.folders[0]
        .files
        .iter()
        .find(|f| f.path == "profile.sav")
        .unwrap();
    assert_eq!(profile.sha256, sha_hex(b"profile bytes"));
    assert!(m.folders[0]
        .files
        .iter()
        .any(|f| f.path == "slot1/auto.sav"));
    assert_eq!(saves::list(&l.dir).unwrap()[0].id, m.id);

    // The owner played on: one file changed, one gone, one new.
    fs::write(saves_dir.join("profile.sav"), b"newer").unwrap();
    fs::remove_file(saves_dir.join("slot1").join("auto.sav")).unwrap();
    fs::write(saves_dir.join("extra.sav"), b"kept").unwrap();

    // Not while the game runs.
    let running = FakeProcesses::default();
    running.set(&[9]);
    let err = saves::restore(&l.dir, &m.id, &dirs, "Game.exe", &running, 2_000).unwrap_err();
    assert!(err.contains("close the game"), "{err}");
    assert_eq!(fs::read(saves_dir.join("profile.sav")).unwrap(), b"newer");

    let r = saves::restore(
        &l.dir,
        &m.id,
        &dirs,
        "Game.exe",
        &FakeProcesses::default(),
        2_000,
    )
    .unwrap();
    assert_eq!((r.files, r.replaced), (2, 1));
    assert_eq!(
        fs::read(saves_dir.join("profile.sav")).unwrap(),
        b"profile bytes"
    );
    assert_eq!(
        fs::read(saves_dir.join("slot1").join("auto.sav")).unwrap(),
        vec![7u8; 4096]
    );
    assert_eq!(fs::read(saves_dir.join("extra.sav")).unwrap(), b"kept");
    let aside = l.dir.path().join(r.replaced_dir.unwrap());
    assert!(aside.starts_with(l.dir.path().join("saves")));
    assert_eq!(
        fs::read(aside.join("0").join("profile.sav")).unwrap(),
        b"newer"
    );
    assert_eq!(r.skipped.len(), 1);

    // A damaged backup restores nothing.
    let copy = saves::saves_root(&l.dir)
        .join(&m.id)
        .join("0")
        .join("profile.sav");
    fs::write(&copy, b"tampered").unwrap();
    fs::write(saves_dir.join("profile.sav"), b"newest").unwrap();
    let err = saves::restore(
        &l.dir,
        &m.id,
        &dirs,
        "Game.exe",
        &FakeProcesses::default(),
        3_000,
    )
    .unwrap_err();
    assert!(err.contains("SHA-256") || err.contains("sha"), "{err}");
    assert_eq!(fs::read(saves_dir.join("profile.sav")).unwrap(), b"newest");
}

#[test]
fn saves_over_four_gib_refuse_the_backup_and_the_launch() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    let big = l.docs.join("Game").join("Saves").join("huge.sav");
    // A sparse file: no disk space is used.
    fs::File::create(&big)
        .unwrap()
        .set_len(saves::MAX_BACKUP_BYTES + 1)
        .unwrap();
    let dirs = saves::save_dirs(&l.mission, &l.world().folders, &|_| None);
    match saves::backup(&l.dir, &dirs, None, 1) {
        Err(BackupError::TooLarge(why)) => {
            assert!(why.contains("GiB") || why.contains("MiB"), "{why}")
        }
        other => panic!("expected the cap, got {other:?}"),
    }
    assert!(saves::list(&l.dir).unwrap().iter().all(|b| !b.complete));

    let mut d = l.driver();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut l.link(0)));
    assert!(why.contains("cap of a save backup"), "{why}");
    assert_eq!(l.launches(), 0);
    assert!(l.records().is_empty());
}

// ---- the session ----

#[test]
fn a_game_that_dies_early_is_a_crash() {
    // Before its live link comes up.
    let l = Live::with(
        "Game.exe",
        &live_lines("ask", "").replace("boot_seconds = 10", "boot_seconds = 3600"),
        &[],
        &[],
    );
    l.answer_on_sleep("yes", "person:owner");
    l.control("exit_ms", "0");
    l.control("exit_code", "3");
    let mut d = l.driver();
    let why = failed(d.start(
        &l.ctx(),
        SessionKind::Trace,
        "trace",
        &mut l.link(usize::MAX),
    ));
    assert!(why.contains("crash"), "{why}");
    let rec = &l.records()[0];
    assert_eq!(rec.end_reason.as_deref(), Some("crash"));
    assert!(rec.crashed);
    assert_eq!(rec.exit_code, Some(3));
    assert!(rec.link_up_ms.is_none());
    let summary = Summary::of(&journal::read(&l.dir.journal_path()).unwrap());
    assert_eq!(summary.crashes, 1);

    // After it: the next status notices.
    fs::remove_file(l.control.join("exit_ms")).unwrap();
    let mut link = l.link(0);
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    l.control("die", "7");
    let st = wait_until_down(&l, &mut d, &mut link);
    assert_eq!(st["last_session"]["end_reason"], "crash", "{st}");
    assert_eq!(st["last_session"]["crashed"], true);
    let rec = &l.records()[1];
    assert_eq!(rec.exit_code, Some(7));
    let crash = l
        .live_lines()
        .into_iter()
        .filter(|(s, _, _)| s == CRASH_STEP)
        .collect::<Vec<_>>();
    assert_eq!(crash.len(), 2);
    assert!(crash[1].2.contains("exit code 7"), "{crash:?}");
    assert_eq!(
        Summary::of(&journal::read(&l.dir.journal_path()).unwrap()).crashes,
        2
    );
}

#[test]
fn the_time_limit_ends_a_session_and_a_harvest_ends_itself() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    // The launcher is a real process and the clock is not: 30 s of grace are over after
    // 120 short sleeps, before a busy machine has let the launcher start and exit.
    let mut world = l.world();
    world.end_grace = Duration::from_secs(3600);
    let mut d = LiveDriver::new(world);
    let mut link = l.link(0);
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    l.clock.advance(20 * 60_000);
    let st = d.status(&l.ctx(), &mut link).unwrap();
    assert_eq!(st["up"], false, "{st}");
    assert_eq!(st["last_session"]["end_reason"], "time_limit");
    assert_eq!(link.ends, 1);
    assert_eq!(l.records()[0].exit_code, Some(0));

    // A harvest opens no live link and ends when the launcher exits well.
    l.control("exit_ms", "150");
    let mut quiet = l.link(usize::MAX);
    let up = d
        .start(&l.ctx(), SessionKind::Harvest, "harvest", &mut quiet)
        .unwrap();
    assert_eq!(up["link_up"], false, "{up}");
    assert_eq!(quiet.statuses, 0);
    assert!(l.launch_args(2).contains(&"harvest".to_owned()));
    let st = wait_until_down(&l, &mut d, &mut quiet);
    assert_eq!(st["last_session"]["end_reason"], "harvest_finished", "{st}");
    assert_eq!(st["last_session"]["crashed"], false);
}

#[test]
fn a_failed_harvest_spawn_reserves_its_output_before_retry() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    let mut driver = l.driver();
    let mut link = l.link(usize::MAX);
    let live = live_session::live_dir(&l.dir);
    // Fail launch::spawn while opening the log, after creating the session output.
    let blocked_log = live.join("session-1.log");
    fs::create_dir_all(&blocked_log).unwrap();
    let error = driver
        .start(&l.ctx(), SessionKind::Harvest, "first", &mut link)
        .unwrap_err();
    assert!(
        error.to_string().contains("launcher could not be started"),
        "{error}"
    );
    assert_eq!(
        l.records()[0].end_reason.as_deref(),
        Some(end_reason::LAUNCH_FAILED)
    );
    let stale = live.join("out-1").join("harvest-old.json");
    fs::write(&stale, b"old").unwrap();
    fs::remove_dir(blocked_log).unwrap();

    l.control("exit_ms", "150");
    let up = driver
        .start(&l.ctx(), SessionKind::Harvest, "retry", &mut link)
        .unwrap();
    assert_eq!(up["selftest_out"], "live/out-2");
    let status = wait_until_down(&l, &mut driver, &mut link);
    assert_eq!(
        status["last_session"]["end_reason"],
        end_reason::HARVEST_FINISHED
    );
    assert_eq!(fs::read(stale).unwrap(), b"old");
}

#[test]
fn a_launcher_that_ignores_end_is_ended_with_its_process_tree() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    l.control("ignore_end", "");
    l.control("linger_ms", "4000");
    let mut d = l.driver();
    let mut link = l.link(0);
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    let t0 = Instant::now();
    while !l.control.join("lingered.started").exists() {
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "the lingering copy never started"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let ended = d
        .end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
    assert!(
        ended["note"].as_str().unwrap().contains("process tree"),
        "{ended}"
    );
    assert!(ended["exit_code"].is_null());
    std::thread::sleep(Duration::from_millis(4500));
    assert!(
        !l.control.join("lingered").exists(),
        "a process of the launcher's tree outlived the end"
    );
}

#[test]
fn no_link_in_time_or_another_build_ends_the_launcher() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let why = failed(d.start(
        &l.ctx(),
        SessionKind::Trace,
        "trace",
        &mut l.link(usize::MAX),
    ));
    assert!(why.contains("no live link within 10 s"), "{why}");
    assert_eq!(l.records()[0].end_reason.as_deref(), Some("boot_timeout"));
    assert!(!l.records()[0].crashed);

    let mut other = l.link(0);
    other.sha = "0".repeat(64);
    let why = failed(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut other));
    assert!(why.contains("another build"), "{why}");
    assert_eq!(other.ends, 0, "end went to another build's game");
    assert_eq!(l.records()[1].end_reason.as_deref(), Some("wrong_build"));
    assert_eq!(l.launches(), 2);
    assert_eq!(d.active_session(), None);
}

#[test]
fn one_session_at_a_time() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(0);
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    l.wait_launch(1);
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "again", &mut link));
    assert!(why.contains("is up already"), "{why}");
    // Another driver of the same run (another server process) finds the lock held.
    let mut other = l.driver();
    let why = refused(other.start(&l.ctx(), SessionKind::Trace, "again", &mut l.link(0)));
    assert!(why.contains("another process"), "{why}");
    assert_eq!(l.launches(), 1);
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
}

#[test]
fn a_run_cut_after_the_launch_resumes_without_a_second_launch() {
    let l = Live::new("Game.exe", "ask");
    l.answer_on_sleep("yes", "person:owner");
    let mut d = l.driver();
    let mut link = l.link(0);
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    // The server dies; the launcher (and the game) run on.
    l.wait_launch(1);
    d.abandon();
    drop(d);
    l.procs.set(&[4242]);

    // The next server marks the session interrupted, and launches nothing while the game
    // runs.
    let mut d = l.driver();
    assert_eq!(d.recover(&l.ctx()).unwrap(), vec![1]);
    let rec = &l.records()[0];
    assert_eq!(rec.end_reason.as_deref(), Some("interrupted"));
    assert!(rec.ended_ms.is_some());
    assert!(d.recover(&l.ctx()).unwrap().is_empty());
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut l.link(0)));
    assert!(why.contains("already runs"), "{why}");
    assert_eq!(l.launches(), 1);
    assert_eq!(l.records().len(), 1);

    // The orphaned fake launcher is told to go.
    l.control("end", "");
    let t0 = Instant::now();
    while !l.control.join("launch-1.ended").exists() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ---- small parts ----

#[test]
fn quiet_hours_and_the_decision_table() {
    use consent::{decide, in_quiet_hours, Basis, Decision, Situation};
    use sledgehammer_autopilot::mission::Consent;
    assert!(in_quiet_hours("23:00-06:00", 23 * 60).unwrap());
    assert!(in_quiet_hours("23:00-06:00", 5 * 60 + 59).unwrap());
    assert!(!in_quiet_hours("23:00-06:00", 6 * 60).unwrap());
    assert!(in_quiet_hours("01:00-07:00", 60).unwrap());
    assert!(!in_quiet_hours("01:00-07:00", 7 * 60).unwrap());
    let clock = FakeClock::new();
    clock.set_local(2, 0);
    let s = |consent, attach, pass| Situation {
        consent,
        attach,
        quiet_hours: Some("01:00-07:00"),
        supervised_pass: pass,
    };
    assert!(matches!(
        decide(&s(Consent::Never, false, true), &clock),
        Decision::Refuse(_)
    ));
    assert_eq!(
        decide(&s(Consent::Ask, false, true), &clock),
        Decision::Ask(Basis::Ask)
    );
    assert_eq!(
        decide(&s(Consent::Standing, false, true), &clock),
        Decision::Granted(Basis::Standing)
    );
    assert_eq!(
        decide(&s(Consent::Standing, true, true), &clock),
        Decision::Ask(Basis::AttachAlwaysAsked)
    );
    assert_eq!(
        decide(&s(Consent::Standing, false, false), &clock),
        Decision::Ask(Basis::StandingWithoutSupervisedRun)
    );
    clock.set_local(9, 0);
    assert_eq!(
        decide(&s(Consent::Standing, false, true), &clock),
        Decision::Ask(Basis::StandingOutsideQuietHours)
    );
}

#[test]
fn records_from_another_run_or_schema_are_refused() {
    let l = Live::new("Game.exe", "ask");
    let live = live_session::live_dir(&l.dir);
    fs::create_dir_all(&live).unwrap();
    fs::write(live.join("session-2.json"), b"{\"schema\":\"x\"}").unwrap();
    assert!(live_session::read_records(&l.dir).is_err());
    fs::remove_file(live.join("session-2.json")).unwrap();
    // Other files in live/ are not records.
    fs::write(live.join("session-1.log"), b"launcher output").unwrap();
    assert!(live_session::read_records(&l.dir).unwrap().is_empty());
}

// ---- the harness's MCP server ----

#[test]
fn the_mcp_server_goes_live_only_when_the_verdict_allows_and_consent_is_not_never() {
    use sledgehammer_autopilot::backend::McpSpec;
    let spec = |live| McpSpec {
        server: "sledgehammer-mcp".into(),
        tools_dir: "tools".into(),
        project: "project".into(),
        run_dir: "run".into(),
        exe: "Game.exe".into(),
        install: "game".into(),
        packs: vec!["run-pack.json".into()],
        redact: false,
        live,
    };

    // consent never: no live arguments at all.
    let l = Live::new("Game.exe", "never");
    assert_eq!(
        live_session::mcp_live(&l.dir, &l.mission, &l.recon, &[]).unwrap(),
        None
    );
    let args = spec(None).args();
    assert!(
        !args.iter().any(|a| a == "--live" || a == "--free-play"),
        "{args:?}"
    );

    // ask: --live --free-play, before --autopilot.
    let l = Live::new("Game.exe", "ask");
    let live = live_session::mcp_live(&l.dir, &l.mission, &l.recon, &[])
        .unwrap()
        .expect("live arguments");
    assert_eq!(live.directions, None);
    let args = spec(Some(live)).args();
    let at = |flag: &str| args.iter().position(|a| a == flag);
    assert!(
        at("--live").unwrap() < at("--autopilot").unwrap(),
        "{args:?}"
    );
    assert!(at("--free-play").is_some());
    assert!(at("--directions").is_none());

    // Directions that name a pack the run has go with that pack.
    let pack_file = l.w.root.join("my-pack.json");
    fs::write(
        &pack_file,
        marker_pack("my-pack", &title("g", "Game.exe", "target"), ""),
    )
    .unwrap();
    let directions = l.w.root.join("directions.json");
    fs::write(&directions, r#"{"game":{"pack":"my-pack"}}"#).unwrap();
    let with = Live::with(
        "Game.exe",
        &live_lines(
            "ask",
            &format!("directions = {:?}\n", directions.to_str().unwrap()),
        ),
        &[],
        &[],
    );
    let live = live_session::mcp_live(
        &with.dir,
        &with.mission,
        &with.recon,
        std::slice::from_ref(&pack_file),
    )
    .unwrap()
    .unwrap();
    assert_eq!(live.directions.as_deref(), Some(directions.as_path()));
    assert_eq!(live.packs, vec![pack_file.clone()]);
    let args = spec(Some(live)).args();
    let dir_at = args.iter().position(|a| a == "--directions").unwrap();
    assert_eq!(args[dir_at + 1], directions.display().to_string());
    assert!(args.contains(&pack_file.display().to_string()), "{args:?}");

    // A pack found nowhere: the server starts without the directions, and says why.
    let live = live_session::mcp_live(&with.dir, &with.mission, &with.recon, &[])
        .unwrap()
        .unwrap();
    assert_eq!(live.directions, None);
    assert!(live.note.unwrap().contains("my-pack"));

    // A pack this repository ships is written into the run's live folder.
    fs::write(&directions, r#"{"game":{"pack":"redengine4"}}"#).unwrap();
    let live = live_session::mcp_live(&with.dir, &with.mission, &with.recon, &[])
        .unwrap()
        .unwrap();
    let written = live_session::live_dir(&with.dir).join("pack-redengine4.json");
    assert_eq!(live.packs, vec![written.clone()]);
    let pack: Value = serde_json::from_slice(&fs::read(&written).unwrap()).unwrap();
    assert_eq!(pack["id"], "redengine4");
}

// ---- the user-input guard ----

/// A mission with `[settings] input_pause = true`.
fn guarded(setting: bool) -> Live {
    let more = format!("[settings]\ninput_pause = {setting}\n");
    let l = Live::with("Game.exe", &live_lines("ask", &more), &[], &[]);
    l.answer_on_sleep("yes", "person:owner");
    l
}

#[test]
fn input_pause_asks_the_recorder_for_the_guard_right_after_the_link_is_up() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(1);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(link.guard_asks, 1);
    // Confirm the guard is still enabled and clean before returning.
    assert!(link
        .seen
        .ends_with(&["guarded_input_guard".into(), "status".into()]));
    assert_eq!(link.guard.lock().unwrap()["on"], true);
    assert_in_order(&l.steps(), &["link_up", "input_guard"]);
    // Nothing latched: nothing to report, nothing paused.
    assert_eq!(d.check_input_guard(&l.ctx(), &mut link).unwrap(), None);
    assert!(!l.dir.flags().pause);
    assert_eq!(d.active_session(), Some(1));
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
}

#[test]
fn without_input_pause_the_guard_is_never_asked_for_or_checked() {
    let l = guarded(false);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(link.guard_asks, 0);
    // Even a latched guard is nobody's business when the owner did not ask.
    *link.guard.lock().unwrap() = json!({"on": true, "latched": true, "kind": "mouse"});
    let seen = link.seen.len();
    assert_eq!(d.check_input_guard(&l.ctx(), &mut link).unwrap(), None);
    assert_eq!(link.seen.len(), seen, "no request was made");
    assert!(!l.steps().iter().any(|s| s == "input_guard"));
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
}

#[test]
fn a_recorder_without_the_guard_ends_the_session_before_any_input() {
    for mode in [GuardFake::Old, GuardFake::HookFails] {
        let l = guarded(true);
        let mut d = l.driver();
        let mut link = l.link(0);
        link.guard_mode = mode;
        let why = failed(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link));
        assert!(
            why.contains("input_pause") && why.contains("unavailable"),
            "{why}"
        );
        assert!(why.contains("before any input"), "{why}");
        assert_eq!(d.active_session(), None);
        assert_eq!(link.ends, 1, "the recorder is told to end");
        let rec = &l.records()[0];
        assert_eq!(rec.end_reason.as_deref(), Some("input_guard_unavailable"));
        assert!(!rec.crashed);
        let lines = l.live_lines();
        assert!(
            lines
                .iter()
                .any(|(s, st, _)| s == "input_guard" && *st == Status::Failed),
            "{lines:?}"
        );
        assert_in_order(&l.steps(), &["link_up", "input_guard", "session_end"]);
        // No request after the refusal but the end.
        assert_eq!(
            link.seen
                .iter()
                .filter(|c| *c != "status")
                .collect::<Vec<_>>(),
            ["guarded_input_guard", "guarded_end"]
        );
    }
}

#[test]
fn foreign_input_journals_pauses_the_run_and_ends_the_session() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    *link.guard.lock().unwrap() = json!({
        "on": true, "latched": true, "foreign_events": 3, "first_ms": 1500, "kind": "keyboard"
    });
    let trip = d
        .check_input_guard(&l.ctx(), &mut link)
        .unwrap()
        .expect("the latched guard is reported");
    assert_eq!(trip.kind, "keyboard");
    assert_eq!((trip.first_ms, trip.foreign_events), (Some(1500), 3));
    assert!(!trip.playing);
    assert_eq!(trip.ended["end_reason"], "foreign_input", "{}", trip.ended);
    assert_eq!(link.ends, 1);
    assert_eq!(d.active_session(), None);

    // The journal line names the device and the time, never a key.
    let lines = l.live_lines();
    let (_, status, note) = lines
        .iter()
        .find(|(s, _, _)| s == "foreign_input")
        .expect("a foreign_input line");
    assert_eq!(*status, Status::Done);
    assert!(
        note.contains("keyboard") && note.contains("1500 ms"),
        "{note}"
    );
    assert_in_order(&l.steps(), &["input_guard", "foreign_input", "session_end"]);

    // The run is paused, with the owner-facing note, and the record says why it ended.
    assert!(l.dir.flags().pause);
    let flag = fs::read_to_string(l.dir.path().join("pause")).unwrap();
    assert!(
        flag.contains("foreign input: the owner touched the controls"),
        "{flag}"
    );
    let rec = &l.records()[0];
    assert_eq!(rec.end_reason.as_deref(), Some("foreign_input"));
    assert!(!rec.crashed);
    // Not a hazard and not a crash: the stop rules do not fire.
    let summary = Summary::of(&journal::read(&l.dir.journal_path()).unwrap());
    assert_eq!(summary.crashes, 0);
}

#[test]
fn a_guard_that_is_no_longer_on_ends_the_session_fail_closed() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    link.guard.lock().unwrap()["on"] = json!(false);
    let why = refused(
        d.check_input_guard(&l.ctx(), &mut link)
            .map(|_| Value::Null),
    );
    assert!(why.contains("not on any more"), "{why}");
    assert_eq!(d.active_session(), None);
    assert_eq!(
        l.records()[0].end_reason.as_deref(),
        Some("input_guard_unavailable")
    );
}

#[test]
fn standing_permission_must_still_hold_after_backup() {
    let l = Live::new("Game.exe", "standing");
    l.supervised(SupervisedVerdict::Pass);
    l.clock.set_local(6, 59);
    *l.clock.0.next_minutes.lock().unwrap() = Some(7 * 60);
    let why = refused(
        l.driver()
            .start(&l.ctx(), SessionKind::Trace, "trace", &mut l.link(0)),
    );
    assert!(why.contains("standing consent changed"), "{why}");
    assert_eq!(l.launches(), 0);
    assert!(l.records()[0].started_ms.is_none());
}

#[test]
fn stop_during_boot_ends_the_launcher_immediately() {
    let l = Live::new("Game.exe", "standing");
    l.supervised(SupervisedVerdict::Pass);
    l.clock.set_local(2, 30);
    let stop = l.dir.path().join("stop");
    l.clock
        .on_sleep(move |_| fs::write(&stop, b"stop").unwrap());
    let mut d = l.driver();
    let mut link = l.link(usize::MAX);
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link));
    assert!(why.contains("stopped"), "{why}");
    assert_eq!(link.statuses, 1);
    assert_eq!(d.active_session(), None);
    assert!(l.records()[0].ended_ms.is_some());
}

#[test]
fn attach_never_adopts_or_ends_a_different_pid() {
    let l = guarded(false);
    l.procs.set(&[777]);
    let mut d = l.driver();
    let mut link = l.link(0);
    assert!(d
        .start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
        .is_err());
    assert_eq!(l.records()[0].game_pid, Some(777));
    assert_eq!(link.ends, 0);
    link.pid = 777;
    d.start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
        .unwrap();
    link.pid = 778;
    assert!(d
        .end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .is_err());
    assert_eq!(link.ends, 0);
    assert_eq!(d.active_session(), None);
}

#[test]
fn missing_guard_status_fails_closed_without_sending_an_unverified_end() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    link.up_after = usize::MAX;
    assert!(d.check_input_guard(&l.ctx(), &mut link).is_err());
    assert!(l.dir.flags().pause);
    assert_eq!(d.active_session(), None);
    assert_eq!(link.ends, 0);
}

#[test]
fn foreign_input_still_ends_when_pause_cannot_be_written() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    link.guard.lock().unwrap()["latched"] = json!(true);
    let pause = l.dir.path().join("pause");
    fs::create_dir(&pause).unwrap();
    let why = d
        .check_input_guard(&l.ctx(), &mut link)
        .unwrap_err()
        .to_string();
    assert!(why.contains("pause not saved"), "{why}");
    assert_eq!(link.ends, 1);
    assert_eq!(d.active_session(), None);
    fs::remove_dir(pause).unwrap();
    assert!(refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)).contains("paused"));
}

#[test]
fn a_failed_journal_does_not_prevent_a_guard_shutdown() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    link.guard.lock().unwrap()["latched"] = json!(true);
    let broken = Journal::new(l.dir.path().to_path_buf());
    let ctx = RunContext {
        journal: &broken,
        ..l.ctx()
    };
    let error = d
        .check_input_guard(&ctx, &mut link)
        .unwrap_err()
        .to_string();
    assert!(error.contains("journal"), "{error}");
    assert_eq!(link.ends, 1);
    assert!(l.dir.flags().pause);
    assert_eq!(d.active_session(), None);
}

#[test]
fn record_failure_after_spawn_releases_the_session_and_launcher() {
    let l = Live::new("Game.exe", "standing");
    l.supervised(SupervisedVerdict::Pass);
    l.clock.set_local(2, 30);
    let path = live_session::record_path(&l.dir, 1);
    l.clock.on_sleep(move |_| {
        fs::rename(&path, path.with_extension("saved")).unwrap();
        fs::create_dir(&path).unwrap();
    });
    let mut d = l.driver();
    let mut link = l.link(1);
    assert!(d
        .start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .is_err());
    assert_eq!(link.statuses, 2);
    assert_eq!(d.active_session(), None);
    assert!(
        try_lock_at(&live_session::live_dir(&l.dir).join("session.lock"))
            .unwrap()
            .is_some()
    );
}

#[test]
fn guarded_end_rejects_replacement_before_or_after_status_and_missing_ack() {
    for case in ["changed", "reconnected", "no-ack"] {
        let l = guarded(false);
        l.procs.set(&[4242]);
        let mut link = l.link(0);
        let mut d = l.driver();
        d.start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
            .unwrap();
        match case {
            "changed" => link.generation += 1,
            "reconnected" => link.replace_on_end = true,
            _ => link.omit_ack = true,
        }
        assert!(
            d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
                .is_err(),
            "{case}"
        );
        assert_eq!(link.ends, 0);
        assert_eq!(d.active_session(), None);
        assert!(!link.seen.iter().any(|cmd| cmd == "end"));
    }
}

#[test]
fn same_build_without_private_launch_handoff_is_refused() {
    let l = guarded(false);
    let mut link = l.link(0);
    link.unrelated = true;
    let mut d = l.driver();
    let why = refused(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link));
    assert!(why.contains("does not belong"), "{why}");
    assert_eq!(link.ends, 0);
    assert_eq!(d.active_session(), None);
    assert!(l.records()[0].link_up_ms.is_none());
}

#[test]
fn a_guard_latched_on_enable_refuses_startup() {
    let l = guarded(true);
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    link.guard.lock().unwrap()["latched"] = json!(true);
    let mut d = l.driver();
    assert!(d
        .start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .is_err());
    assert!(l.dir.flags().pause);
    assert_eq!(d.active_session(), None);
}

#[test]
fn startup_waits_for_the_attachment_before_enabling_and_rechecking_the_guard() {
    let l = guarded(true);
    let mut d = l.driver();
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    link.attach_after = 1;
    d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link)
        .unwrap();
    assert_eq!(
        link.seen,
        ["status", "status", "guarded_input_guard", "status"]
    );
    assert_eq!(link.guard_asks, 1);
    d.end(&l.ctx(), &mut link, end_reason::ENDED, "done")
        .unwrap();
}

#[test]
fn unattached_recorder_times_out_without_guard_or_end_and_wrong_build_refuses_immediately() {
    for wrong in [false, true] {
        let l = guarded(true);
        let mut d = l.driver();
        let mut link = l.link(0);
        link.attach_after = usize::MAX;
        link.guard_mode = GuardFake::Works;
        if wrong {
            link.sha = "0".repeat(64);
        }
        let why = failed(d.start(&l.ctx(), SessionKind::Trace, "trace", &mut link));
        if wrong {
            assert!(why.contains("another build"), "{why}");
            assert_eq!(link.statuses, 1);
        } else {
            assert!(why.contains("no live link within 10 s"), "{why}");
            assert_eq!(link.statuses, 11);
        }
        assert_eq!((link.guard_asks, link.ends), (0, 0));
        assert!(l.records()[0].link_up_ms.is_none());
        assert_eq!(d.active_session(), None);
    }
}

#[test]
fn guard_enable_reconnect_cannot_affect_the_replacement_or_fall_back() {
    let l = guarded(true);
    l.procs.set(&[4242]);
    let mut link = l.link(0);
    link.guard_mode = GuardFake::Works;
    link.replace_on_enable = true;
    let mut d = l.driver();
    assert!(d
        .start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
        .is_err());
    assert!(link.seen.iter().any(|cmd| cmd == "guarded_input_guard"));
    assert!(!link
        .seen
        .iter()
        .any(|cmd| cmd == "input_guard" || cmd == "end"));
    assert_eq!(link.guard_asks, 0);
    assert_eq!(link.ends, 0);
    assert_ne!(link.guard.lock().unwrap()["on"], true);
}

#[test]
fn owner_attach_pins_the_first_launch_marker_even_when_absent() {
    for initial in [None, Some("x".repeat(32))] {
        let l = guarded(true);
        l.procs.set(&[4242]);
        let mut link = l.link(0);
        link.guard_mode = GuardFake::Works;
        link.attach_after = 1;
        link.change_marker = Some(initial);
        let mut d = l.driver();
        assert!(d
            .start(&l.ctx(), SessionKind::Attach, "attach", &mut link)
            .is_err());
        assert_eq!(link.seen, ["status", "status"]);
        assert_eq!(link.guard_asks, 0);
        assert_eq!(link.ends, 0);
    }
}
