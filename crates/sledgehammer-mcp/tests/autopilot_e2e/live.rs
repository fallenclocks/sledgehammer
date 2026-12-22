//! Live runs end to end: the fake model's live mode ([`crate::fake_model::live`]) does a
//! whole run's live work through the real harness and server, against a game.
//!
//! * [`live_model_hunts_checks_and_harvests_in_the_simulated_game`] (Unix): the simulated
//!   game of `tests/common/sim_game.rs`, served from a Unix socket in the folder the
//!   server starts in, where its default link finds it; AP-11's fake launcher; the fake
//!   `claude` reads the pictures. The test plays the owner and answers every consent
//!   question yes.
//! * [`live_dummy_host`] (Windows, only with `SH_AUTOPILOT_DUMMY_BUNDLE`): the dummy DX12
//!   host started through the self-test bundle, as CI's step "Autopilot live run in the
//!   dummy host" runs it, with the money profile and directions of
//!   `scripts/selftest/tests/`.
//!
//! What both check: the value hunt promoted one instruction and the confirmation matched,
//! the mutation check passed and the money is back, the action hunt reached
//! pending owner review (or reported why it stopped), the harvest merged, every live
//! session ended with a reason and none crashed. The journal holds no value or address,
//! the labels stay truthful, the report builds and the run finishes. On failure the test
//! prints the journal, session records, launcher logs and what the model saw.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_autopilot::consent::{self, Answer};
use sledgehammer_autopilot::harness::{Run, RunEnd};
use sledgehammer_autopilot::harvest::{file_path, HarvestFile};
use sledgehammer_autopilot::launch::SessionKind;
use sledgehammer_autopilot::live_session::{self, SessionRecord};
use sledgehammer_autopilot::mission::Mission;
use sledgehammer_autopilot::rundir::RunDir;
use sledgehammer_discover::attest::Attestation;
use sledgehammer_discover::catalog::EntryName;
use sledgehammer_discover::goals::{open_or_init_project, save_to_project, StarterPackId};
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_discover::project::Project;
use sledgehammer_discover::run_directions::Directions;

use crate::checks::{self, Snapshot};
use crate::fake_model::{self, live::SEEN_EXT, Mode, CONTROL_FILE};
use crate::world::run_options;

/// The self-test bundle of the dummy host's run.
pub const BUNDLE_ENV: &str = "SH_AUTOPILOT_DUMMY_BUNDLE";
/// The folder that holds `dummy-dx12-host.exe`.
pub const GAME_ENV: &str = "SH_AUTOPILOT_DUMMY_GAME";
/// `0` turns the mission's input pause off for the dummy host's run.
pub const INPUT_PAUSE_ENV: &str = "SH_AUTOPILOT_DUMMY_INPUT_PAUSE";
/// The dummy host's program.
const DUMMY_EXE: &str = "dummy-dx12-host.exe";
/// The money the dummy host's profile starts with (`--money`).
const DUMMY_MONEY: i32 = 4321;
/// The value goal of both runs.
const MONEY: &str = "player.money";
/// What one spend takes, in both games.
const SPEND: i32 = 20;

// ---- the owner ----

/// The owner: answers every consent question of the run yes, and first runs `before` with
/// the session's kind (what a harvest's fake launcher needs). Stops when told or dropped.
struct Owner {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Vec<String>>>,
}

impl Owner {
    fn start(run_dir: &Path, before: impl Fn(SessionKind) + Send + 'static) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let (stopping, run_dir) = (Arc::clone(&stop), run_dir.to_path_buf());
        let thread = std::thread::spawn(move || {
            let dir = RunDir::open(&run_dir).unwrap();
            let owner = Attestation::person("owner").unwrap();
            let mut yeses = Vec::new();
            let mut answered: Option<String> = None;
            while !stopping.load(Ordering::SeqCst) {
                if let Ok(Some(req)) = consent::read_request(&dir) {
                    if answered.as_deref() != Some(req.id.as_str()) {
                        before(req.kind);
                        let now = sledgehammer_autopilot::now_ms();
                        if consent::answer_open_request(&dir, &req.id, Answer::Yes, &owner, || now)
                            .is_ok()
                        {
                            yeses.push(req.kind.as_str().to_owned());
                            answered = Some(req.id.clone());
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            yeses
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// Stops answering: the kinds of the sessions the owner said yes to, in order.
    fn finish(mut self) -> Vec<String> {
        self.stop.store(true, Ordering::SeqCst);
        self.thread
            .take()
            .map(|t| t.join().unwrap())
            .unwrap_or_default()
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---- what a run left ----

/// Prints what a failed run left, when the test panics while it lives.
struct Dump {
    run_dir: PathBuf,
}

impl Drop for Dump {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("{}", dump(&self.run_dir));
        }
    }
}

/// The run's journal, its session records, the launcher logs, the self-test's host output
/// and results, and what the fake model saw and its server said.
fn dump(run_dir: &Path) -> String {
    let mut out = format!("==== what the run left in {}\n", run_dir.display());
    let mut show = |title: String, path: &Path| {
        let text = fs::read_to_string(path).unwrap_or_else(|e| format!("({e})"));
        out.push_str(&format!("---- {title}\n{text}\n"));
    };
    show("journal.jsonl".into(), &run_dir.join("journal.jsonl"));
    let live = run_dir.join("live");
    for f in sorted_files(&live) {
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        if name.ends_with(".json") || name.ends_with(".log") {
            show(format!("live/{name}"), &f);
        }
    }
    for f in find_files(&live, &["stdout.txt", "results.jsonl"]) {
        let rel = f.strip_prefix(run_dir).unwrap_or(&f).display().to_string();
        show(rel, &f);
    }
    let records = fake_model::records(run_dir);
    for f in sorted_files(&records) {
        let name = f.file_name().unwrap().to_string_lossy().into_owned();
        if name.ends_with(SEEN_EXT) || name.ends_with(".server.log") || name == CONTROL_FILE {
            show(format!("fake-model/{name}"), &f);
        }
    }
    out
}

fn sorted_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files
}

/// Every file under `dir` with one of `names`, in path order.
fn find_files(dir: &Path, names: &[&str]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
        {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else if p.file_name().is_some_and(|n| names.iter().any(|x| n == *x)) {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

/// What the fake model saw in its live session: each call and its answer, and how each
/// part went.
fn seen(run_dir: &Path) -> Vec<Value> {
    checks::jsonl(&fake_model::records(run_dir).join(format!("1.{SEEN_EXT}")))
}

/// The answer of the last call of `step`.
fn answer(seen: &[Value], step: &str) -> Value {
    seen.iter()
        .rev()
        .find(|l| l["step"] == step)
        .map(|l| l["answer"].clone())
        .unwrap_or_else(|| panic!("the model made no {step} call"))
}

/// How `part` of the model's plan went: whether it was done, and its words.
fn part(seen: &[Value], part: &str) -> (bool, String) {
    seen.iter()
        .find(|l| l["part"] == part)
        .map(|l| {
            (
                l["ok"] == true,
                l["words"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .unwrap_or_else(|| panic!("the model left no outcome of its {part} part"))
}

/// What the first step of a recipe's answer that `f` picks found.
fn found(out: &Value, f: impl Fn(&Value) -> bool) -> Value {
    out["steps"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|s| f(s))
        .map(|s| s["found"].clone())
        .unwrap_or_else(|| panic!("no such step in {out}"))
}

/// The private result file a recipe's answer names.
fn result_file(run_dir: &Path, out: &Value) -> Value {
    let name = out["result_file"]
        .as_str()
        .unwrap_or_else(|| panic!("no result file in {out}"));
    serde_json::from_slice(&fs::read(run_dir.join(name)).unwrap()).unwrap()
}

/// The addresses a value hunt's result file holds, by pass: what each watch armed, and
/// the mutation check's address.
fn hunt_addresses(result: &Value) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for a in result["addresses"].as_array().into_iter().flatten() {
        let pass = a["pass"].as_u64().unwrap_or(0);
        for w in a["watched"].as_array().into_iter().flatten() {
            out.push((pass, hex_u64(w)));
        }
        if let Some(addr) = a.pointer("/mutation/addr").filter(|v| !v.is_null()) {
            out.push((pass, hex_u64(addr)));
        }
    }
    out
}

fn hex_u64(v: &Value) -> u64 {
    let s = v.as_str().unwrap_or_else(|| panic!("{v} is no address"));
    let digits = s.trim_start_matches("0x").trim_start_matches("0X");
    u64::from_str_radix(digits, 16).unwrap_or_else(|e| panic!("{s}: {e}"))
}

/// The mutation check's record in a result file: the original and the test value.
fn mutation(result: &Value) -> (f64, f64) {
    let m = result["addresses"]
        .as_array()
        .into_iter()
        .flatten()
        .find_map(|a| a.get("mutation"))
        .unwrap_or_else(|| panic!("no mutation record in {result}"));
    assert_eq!(m["outcome"], "passed", "{m}");
    assert_eq!(m["restored"], true, "{m}");
    (m["original"].as_f64().unwrap(), m["test"].as_f64().unwrap())
}

/// The numbers the screen showed in the run, as the model saw them: what its own
/// `read_screen` calls read, and what the recipes' reads found.
fn numbers_read(seen: &[Value]) -> Vec<i64> {
    let own = seen
        .iter()
        .filter(|l| l["tool"] == "read_screen")
        .flat_map(|l| {
            l["answer"]["values"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|v| v["number"].as_f64());
    let recipes = seen
        .iter()
        .filter(|l| l["tool"] == "run_recipe")
        .flat_map(|l| l["answer"]["steps"].as_array().cloned().unwrap_or_default())
        .filter_map(|s| s["found"]["number"].as_f64());
    let mut out: Vec<i64> = own.chain(recipes).map(|n| n as i64).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What every live run must show: readable files, truthful labels, a report, and live
/// sessions that each ended with a reason and none crashed. Answers the session records.
fn assert_live_run(run_dir: &Path, project: &Path, before: &Snapshot) -> Vec<SessionRecord> {
    checks::assert_readable(project, run_dir);
    checks::assert_truthful(project, run_dir, before, Mode::Live.model());
    let (_, md) = checks::report(run_dir);
    assert!(
        md.contains("live"),
        "the report says nothing of the live sessions"
    );
    let records = live_session::read_records(&RunDir::open(run_dir).unwrap()).unwrap();
    assert!(!records.is_empty());
    for r in &records {
        assert!(r.end_reason.is_some(), "session {} has no end reason", r.n);
        assert!(!r.crashed, "session {} crashed ({:?})", r.n, r.end_reason);
    }
    records
}

/// The journal holds no address and no value: none of `addrs` in hex anywhere, none of
/// `values` as a word of a note. A process ID is no value, though it may be the same number.
fn assert_journal_clean(run_dir: &Path, addrs: &[u64], values: &[i64]) {
    let raw = fs::read_to_string(run_dir.join("journal.jsonl"))
        .unwrap()
        .to_ascii_lowercase();
    for a in addrs {
        assert!(
            !raw.contains(&format!("{a:x}")),
            "the journal holds the address {a:#x}"
        );
    }
    for e in checks::journal_entries(run_dir) {
        let note = e.note.as_deref().unwrap_or_default();
        let words = note_words(note);
        for v in values {
            assert!(
                !words.contains(&v.to_string().as_str()),
                "the value {v} in the journal note {note:?}"
            );
        }
    }
}

/// The words of a journal note, without the number that follows `pid`.
fn note_words(note: &str) -> Vec<&str> {
    let words: Vec<&str> = note.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let is_pid = |i: usize| i > 0 && words[i - 1] == "pid";
    (0..words.len())
        .filter(|&i| !is_pid(i))
        .map(|i| words[i])
        .collect()
}

pub fn a_process_id_in_a_note_is_no_value() {
    let note = "selftest launcher started (pid 4288) for a session; the screen showed 4288";
    assert_eq!(note_words(note).iter().filter(|w| **w == "4288").count(), 1);
    assert!(!note_words("the live link answered (game pid 4288)").contains(&"4288"));
}

/// The run's mission, its run, the fake `claude`'s files and the fake model's plan.
fn create_run(root: &Path, plan: &Value, bands: usize, screens: &str) -> Run {
    let mission = Mission::load(&root.join("autopilot.toml")).unwrap();
    let run = Run::create(&mission, &run_options("r1")).unwrap();
    let run_dir = run.dir().path();
    // The screens helper's calls run in the run folder: the fake `claude` looks there.
    let helper = run_dir.join("fake-claude");
    fs::create_dir_all(&helper).unwrap();
    fs::write(helper.join("screens"), screens).unwrap();
    fs::write(helper.join("bands"), format!("{bands}\n")).unwrap();
    let records = fake_model::records(run_dir);
    fs::create_dir_all(&records).unwrap();
    fs::write(records.join(CONTROL_FILE), plan.to_string()).unwrap();
    run
}

/// Indexes `exe` into `project` with the starter goals and the directions' goals.
fn build_project(game_dir: &Path, exe: &Path, project: &Path, directions: &Directions) {
    let mut offline = OfflineOptions {
        root: game_dir.to_path_buf(),
        out: project.to_path_buf(),
        ..OfflineOptions::default()
    };
    offline.index.exe = Some(exe.to_path_buf());
    offline.index.exe_only = true;
    run_offline(&offline, || false, |_| {}).unwrap();
    let (mut catalog, _) = open_or_init_project(project).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog.import_run_directions(directions);
    save_to_project(project, &catalog).unwrap();
}

/// A temporary folder for a world, kept with `SLEDGEHAMMER_E2E_KEEP`.
fn world_dir(what: &str) -> (tempfile::TempDir, PathBuf) {
    let mut tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    if std::env::var_os("SLEDGEHAMMER_E2E_KEEP").is_some() {
        tmp.disable_cleanup(true);
        eprintln!("world of {what} kept at {}", root.display());
    }
    (tmp, root)
}

/// A TOML string.
fn toml(p: &Path) -> String {
    format!("{:?}", p.to_str().unwrap())
}

// ---- the simulated game ----

/// The simulated game behind a Unix socket, with its run's files.
#[cfg(unix)]
mod sim {
    use std::fs;
    use std::path::{Path, PathBuf};

    use sledgehammer_discover::catalog::{CatalogString, StringUse};
    use sledgehammer_discover::live::{harvest_image, Harvest};
    use sledgehammer_discover::run_directions::Directions;
    use sledgehammer_scan::testing::section_rva;
    use sledgehammer_scan::{PeImage, Rva};

    use crate::common::sim_game::{
        fake_launcher, sim_directions, sim_exe_with, Served, SimExe, SimGame, SimOptions,
        DIRECTIONS_ID, SIM_EXE,
    };
    use crate::fake_model::Mode;

    /// A name the EXE's own catalog does not hold: the harvest adds it.
    pub const HARVESTED_NAME: &str = "RegisteredWidgetClass";

    /// The world: the game's folder and project, the mission, the game and its socket.
    /// The socket goes first, before its folder.
    pub struct World {
        _served: Served,
        _tmp: tempfile::TempDir,
        pub root: PathBuf,
        pub game: SimGame,
        pub exe: SimExe,
        /// The folder the server starts in: the socket is there.
        pub link: PathBuf,
    }

    impl World {
        pub fn new() -> Self {
            let (tmp, root) = super::world_dir("the simulated live run");
            let opts = SimOptions {
                action_trace: true,
                readable_code: true,
                ..SimOptions::default()
            };
            let exe = sim_exe_with("e2e", opts.action_trace, !opts.readable_code);
            let game_dir = root.join("game");
            fs::create_dir_all(&game_dir).unwrap();
            let exe_path = game_dir.join(SIM_EXE);
            fs::write(&exe_path, &exe.bytes).unwrap();
            let directions = sim_directions(&opts).to_string();
            let directions_path = root.join("directions.json");
            fs::write(&directions_path, &directions).unwrap();
            let d = Directions::parse(directions.as_bytes()).unwrap();
            let project = root.join("project");
            super::build_project(&game_dir, &exe_path, &project, &d);
            let saves = root.join("saves");
            fs::create_dir_all(&saves).unwrap();
            fs::write(saves.join("slot.sav"), b"slot").unwrap();
            let claude = std::env::current_exe().unwrap();
            fs::write(
                root.join("autopilot.toml"),
                format!(
                    "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {}\nproject = {}\n\n\
                     [model]\nbackend = \"claude-code\"\nlead = {:?}\nclaude = {}\nsession_seconds = 600\n\n\
                     [live]\nconsent = \"ask\"\nlauncher = {}\ndirections = {}\nsave_dirs = [{}]\n\
                     ask_wait_seconds = 60\nboot_seconds = 30\n",
                    super::toml(&exe_path),
                    super::toml(&project),
                    Mode::Live.model(),
                    super::toml(&claude),
                    super::toml(fake_launcher()),
                    super::toml(&directions_path),
                    super::toml(&saves),
                ),
            )
            .unwrap();
            let game = SimGame::new(
                opts,
                exe.clone(),
                root.clone(),
                format!("{DIRECTIONS_ID}-e2e-{}", std::process::id()),
                game_dir.join("fake-launcher"),
            );
            let link = root.join("link");
            fs::create_dir_all(&link).unwrap();
            let served = game.serve(&link);
            Self {
                _served: served,
                _tmp: tmp,
                root,
                game,
                exe,
                link,
            }
        }

        pub fn project(&self) -> PathBuf {
            self.root.join("project")
        }

        /// The fake launcher's control folder.
        pub fn launcher(&self) -> PathBuf {
            self.root.join("game").join("fake-launcher")
        }
    }

    /// A harvest of `exe` that holds one name more than the file does, used by the
    /// function the money is written from.
    pub fn harvest(exe: &SimExe) -> Harvest {
        let image = PeImage::from_file_bytes(&exe.bytes).unwrap();
        let mut h = harvest_image(&image, &exe.sha256, "2026-12-19T00:00:00Z");
        h.catalog.strings.push(CatalogString {
            rva: Rva(section_rva(1) + 0x900),
            text: HARVESTED_NAME.to_owned(),
            wide: false,
            uses: vec![StringUse {
                insn: Rva(exe.money_writer),
                function: Some(Rva(exe.money_writer)),
            }],
        });
        h
    }

    /// Before the owner's yes to a harvest, the fake launcher gets the harvest file to
    /// leave in its output folder and exits 0 after 300 ms, as a self-test that took one
    /// does; before any other session it gets neither.
    pub fn before_yes(control: &Path, harvest: Vec<u8>) -> impl Fn(super::SessionKind) + Send {
        let control = control.to_path_buf();
        move |kind| {
            fs::create_dir_all(&control).unwrap();
            let files = [
                ("harvest-e2e.json", harvest.as_slice()),
                ("exit_ms", b"300".as_slice()),
                ("exit_code", b"0".as_slice()),
            ];
            for (name, bytes) in files {
                if kind.as_str() == "harvest" {
                    fs::write(control.join(name), bytes).unwrap();
                } else {
                    let _ = fs::remove_file(control.join(name));
                }
            }
        }
    }
}

/// The simulated game's run: a value hunt with its mutation check, an action hunt and a
/// harvest, all through the fake model's MCP calls, the harness and the real server.
#[cfg(unix)]
pub fn live_model_hunts_checks_and_harvests_in_the_simulated_game() {
    use crate::common::sim_game::{screens_file, MAP_WISH, START_MONEY};

    let t0 = Instant::now();
    let w = sim::World::new();
    let plan = json!({
        "server_cwd": w.link,
        "live": { "value": MONEY, "wish": MAP_WISH, "wait_s": 20 },
    });
    let run = create_run(&w.root, &plan, 5, &screens_file());
    let run_dir = run.dir().path().to_path_buf();
    let _dump = Dump {
        run_dir: run_dir.clone(),
    };
    let before = Snapshot::take(&w.project());
    let harvest = serde_json::to_vec(&sim::harvest(&w.exe)).unwrap();
    let owner = Owner::start(&run_dir, sim::before_yes(&w.launcher(), harvest));
    let end = run.drive().unwrap();
    drop(run);
    let yeses = owner.finish();

    // A normal finish, after the owner said yes to each session: two for the value hunt
    // (its confirmation runs in a fresh process), two for the action hunt (training and
    // held out), one for the harvest.
    assert_eq!(end, RunEnd::Finished);
    assert_eq!(yeses, ["trace", "trace", "trace", "trace", "harvest"]);
    let seen = seen(&run_dir);
    for p in ["value", "action", "harvest"] {
        let (ok, words) = part(&seen, p);
        assert!(ok, "the model's {p} part stopped: {words}");
    }

    // The value hunt promoted the money's writer, and a fresh game process matched it.
    let hunt = answer(&seen, "value_hunt");
    assert_eq!(hunt["outcome"], "done", "{hunt}");
    let writer = format!("{:#x}", w.exe.money_writer);
    assert_eq!(hunt["promoted"]["insn_rva"], writer, "{hunt}");
    let confirmations = hunt["confirmations"].as_array().unwrap();
    assert_eq!(confirmations.len(), 1, "{hunt}");
    assert_eq!(confirmations[0]["matched"], true);
    assert_eq!(confirmations[0]["new_process"], true);
    assert_eq!(confirmations[0]["insn_rva"], writer);
    // The narrow left the one address.
    let narrowed = found(&hunt, |s| s["pass"] == 1 && s["do"] == "narrow");
    assert_eq!(narrowed["candidates"], 1, "{hunt}");

    // The mutation check passed in the second process, and the money it held when its
    // session ended is the value the check found there.
    let check = found(&hunt, |s| s["do"] == "mutate");
    assert_eq!(check["passed"], true, "{check}");
    assert_eq!(check["restored"], true, "{check}");
    let result = result_file(&run_dir, &hunt);
    let (original, test) = mutation(&result);
    let ended = w.game.with(|g| g.ended_with.clone());
    assert_eq!(
        ended.iter().find(|(generation, _)| *generation == 2),
        Some(&(2, original as i32)),
        "{ended:?}"
    );
    let writes: Vec<f64> = w.game.with(|g| {
        g.sent
            .iter()
            .filter(|r| r["cmd"] == "write")
            .filter_map(|r| r["value"].as_f64())
            .collect()
    });
    assert_eq!(
        writes,
        [test, original],
        "the test value, then the original back"
    );

    // The held-out comparison waits for owner review.
    let action = answer(&seen, "action_hunt");
    assert_eq!(action["outcome"], "pending_owner_review", "{action}");
    let confirm = found(&action, |s| s["do"] == "confirm");
    assert_eq!(confirm["comparison_only"], true);
    assert_eq!(confirm["owner_confirmed"], false);
    assert!(confirm.get("verdict").is_none());
    let rank = found(&action, |s| s["do"] == "rank");
    assert_eq!(
        rank["candidate_rva"],
        format!("{:#x}", w.exe.action_fn("map.open"))
    );

    // The harvest merged its file, with the name the build has only at run time.
    let harvested = answer(&seen, "harvest");
    assert_eq!(harvested["harvest_files_merged"], 1, "{harvested}");
    assert!(
        harvested["after"]["strings"].as_u64() > harvested["before"]["strings"].as_u64(),
        "{harvested}"
    );

    // Five sessions, each ended with a reason, none crashed.
    let records = assert_live_run(&run_dir, &w.project(), &before);
    let kinds: Vec<&str> = records.iter().map(|r| r.kind.as_str()).collect();
    assert_eq!(kinds, ["trace", "trace", "trace", "trace", "harvest"]);

    // No value and no address in the journal: none the hunt found, none it read.
    let addrs: Vec<u64> = hunt_addresses(&result)
        .into_iter()
        .map(|(_, a)| a)
        .collect();
    assert!(addrs.len() >= 3, "{result}");
    let mut values = numbers_read(&seen);
    values.extend([i64::from(START_MONEY), original as i64, test as i64]);
    assert!(
        values.contains(&i64::from(START_MONEY - SPEND)),
        "{values:?}"
    );
    assert_journal_clean(&run_dir, &addrs, &values);
    println!(
        "live run in the simulated game: {} sessions, {:.1}s",
        records.len(),
        t0.elapsed().as_secs_f64()
    );
}

/// Away from Unix the simulated game has no socket to serve from.
#[cfg(not(unix))]
pub fn live_model_hunts_checks_and_harvests_in_the_simulated_game() {
    println!("skipped: the simulated game's live link is a Unix socket");
}

// ---- the dummy host ----

/// What the dummy host printed in one session (`record/stdout.txt` of the self-test).
#[derive(Debug, Default)]
struct HostLog {
    /// `money <n> at 0x<address>`.
    start: Option<(i32, u64)>,
    /// `spend effect at rva 0x<rva>`.
    effect_rva: Option<u64>,
    /// `money <old> -> <new>`, in order.
    changes: Vec<(i32, i32)>,
    /// `key down 0x20`.
    spaces: usize,
}

impl HostLog {
    fn parse(text: &str) -> Self {
        let mut log = Self::default();
        for line in text.lines() {
            let Some((_, rest)) = line.split_once("dummy-dx12-host: ") else {
                continue;
            };
            let rest = rest.trim();
            if let Some(m) = rest.strip_prefix("money ") {
                if let Some((n, at)) = m.split_once(" at 0x") {
                    log.start = n
                        .trim()
                        .parse()
                        .ok()
                        .zip(u64::from_str_radix(at.trim(), 16).ok());
                } else if let Some((old, new)) = m.split_once(" -> ") {
                    if let (Ok(old), Ok(new)) = (old.trim().parse(), new.trim().parse()) {
                        log.changes.push((old, new));
                    }
                }
            } else if let Some(rva) = rest.strip_prefix("spend effect at rva 0x") {
                log.effect_rva = u64::from_str_radix(rva.trim(), 16).ok();
            } else if rest.starts_with("key down 0x20") {
                log.spaces += 1;
            }
        }
        log
    }
}

/// The host's output of each session, by session number.
fn host_logs(run_dir: &Path, records: &[SessionRecord]) -> Vec<(u32, HostLog)> {
    records
        .iter()
        .filter_map(|r| {
            let out = run_dir.join(r.selftest_out.as_deref()?);
            let text: String = find_files(&out, &["stdout.txt"])
                .into_iter()
                .filter(|p| {
                    p.parent()
                        .and_then(Path::file_name)
                        .is_some_and(|n| n == "record")
                })
                .map(|p| fs::read_to_string(p).unwrap_or_default())
                .collect();
            Some((r.n, HostLog::parse(&text)))
        })
        .collect()
}

/// The dummy host's run through the self-test bundle: what CI's step "Autopilot live run
/// in the dummy host" runs. Skipped unless `SH_AUTOPILOT_DUMMY_BUNDLE` names the bundle.
pub fn live_dummy_host() {
    let Some(bundle) = std::env::var_os(BUNDLE_ENV).map(PathBuf::from) else {
        println!("skipped: needs Windows and {BUNDLE_ENV}");
        return;
    };
    if !cfg!(windows) {
        panic!("{BUNDLE_ENV} is set, and the dummy host runs on Windows only");
    }
    let game_dir = std::env::var_os(GAME_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{GAME_ENV} names the folder that holds {DUMMY_EXE}"));
    let exe = game_dir.join(DUMMY_EXE);
    assert!(exe.is_file(), "no {}", exe.display());
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf();
    let tests = checkout.join("scripts").join("selftest").join("tests");
    let profile = tests.join("dummy-autopilot.psd1");
    let directions_path = tests.join("dummy-money-directions.json");
    let directions = Directions::parse(&fs::read(&directions_path).unwrap()).unwrap();
    let wish = directions
        .wishes
        .first()
        .map(|w| w.id.clone())
        .expect("the money directions name a wish");

    let t0 = Instant::now();
    let (_tmp, root) = world_dir("the dummy host's live run");
    let project = root.join("project");
    build_project(&game_dir, &exe, &project, &directions);
    // The host registers its HUD functions only after startup. Check the real
    // offline baseline before the run, then bind the merged file to this build.
    let offline = Project::open(&project)
        .unwrap()
        .main_index(&project)
        .unwrap();
    let spend_name = EntryName::Text("DummyMoneySpendEffect".into());
    assert!(!offline
        .harvest
        .catalog
        .registries
        .iter()
        .flat_map(|r| &r.entries)
        .any(|e| e.name == spend_name));
    let build = offline.sha256;
    let saves = root.join("saves");
    fs::create_dir_all(&saves).unwrap();
    fs::write(saves.join("slot.sav"), b"slot").unwrap();
    let input_pause = std::env::var(INPUT_PAUSE_ENV).map_or(true, |v| v != "0");
    let claude = std::env::current_exe().unwrap();
    fs::write(
        root.join("autopilot.toml"),
        format!(
            "schema = \"sledgehammer.autopilot-mission/1\"\n[game]\nexe = {}\nproject = {}\n\n\
             [model]\nbackend = \"claude-code\"\nlead = {:?}\nclaude = {}\nsession_seconds = 3000\n\n\
             [live]\nconsent = \"ask\"\nselftest = {}\ngame_profile = {}\ndirections = {}\n\
             save_dirs = [{}]\nsession_minutes = 10\nask_wait_seconds = 120\nboot_seconds = 180\n\n\
             [settings]\ninput_pause = {input_pause}\n",
            toml(&exe),
            toml(&project),
            Mode::Live.model(),
            toml(&claude),
            toml(&bundle),
            toml(&profile),
            toml(&directions_path),
            toml(&saves),
        ),
    )
    .unwrap();
    // The money's screen: band 0 is the hud's green, bands 1 to 4 the money's digits.
    let screens = format!(
        "30 180 60 {{\"state\":\"hud\",\"confidence\":0.93,\"values\":[{{\"id\":\"{MONEY}\",\"shown\":\"{{value}}\",\"number\":{{value}},\"unit\":\"\"}}],\"hazards\":[]}}\n\
         * {{\"state\":\"unknown\",\"confidence\":0.93,\"values\":[],\"hazards\":[]}}\n"
    );
    // The pipe is global on Windows: the server needs no folder of its own.
    let plan = json!({ "live": { "value": MONEY, "wish": wish, "wait_s": 60 } });
    let run = create_run(&root, &plan, 5, &screens);
    let run_dir = run.dir().path().to_path_buf();
    let _dump = Dump {
        run_dir: run_dir.clone(),
    };
    let before = Snapshot::take(&project);
    let owner = Owner::start(&run_dir, |_| {});
    let end = run.drive().unwrap();
    drop(run);
    let yeses = owner.finish();
    assert_eq!(end, RunEnd::Finished);
    let records = assert_live_run(&run_dir, &project, &before);
    assert_eq!(yeses.len(), records.len(), "{yeses:?}");
    let logs = host_logs(&run_dir, &records);
    let seen = seen(&run_dir);

    // Nothing of the self-test is left in the game's folder.
    assert!(
        !game_dir.join("version.dll").exists(),
        "version.dll is left"
    );
    assert!(
        !game_dir.join("Sledgehammer").exists(),
        "Sledgehammer is left"
    );

    let mut summary = Vec::new();
    let (value_ok, value_words) = part(&seen, "value");
    if !value_ok && value_words.contains(fake_model::live::NOT_IN_FRONT) {
        // No picture: no hunt ran, and no input may have gone to the host.
        let spaces: usize = logs.iter().map(|(_, l)| l.spaces).sum();
        assert_eq!(spaces, 0, "input went to the host without a known screen");
        let sent = checks::journal_entries(&run_dir).into_iter().any(|e| {
            matches!(
                e.tool.as_deref(),
                Some("session_act" | "live_play" | "run_recipe")
            )
        });
        assert!(!sent, "a tool that sends input ran without a known screen");
        println!("::notice::No picture of the dummy host could be taken, so no hunt ran and no input was sent: {value_words}");
        summary.push("no picture (window not in front): no hunt, no input".to_owned());
    } else {
        assert!(value_ok, "the value hunt stopped: {value_words}");
        summary.push(check_value_hunt(&run_dir, &seen, &logs));
    }

    // The action hunt, when the directions allow one.
    let (action_ok, action_words) = part(&seen, "action");
    if action_ok {
        let action = answer(&seen, "action_hunt");
        let confirm = found(&action, |s| s["do"] == "confirm");
        assert_eq!(action["outcome"], "pending_owner_review");
        assert_eq!(confirm["comparison_only"], true);
        assert_eq!(confirm["owner_confirmed"], false);
        assert!(confirm.get("verdict").is_none());
        let rank = found(&action, |s| s["do"] == "rank");
        let effect = logs
            .iter()
            .find_map(|(_, l)| l.effect_rva)
            .expect("the host names its spend effect");
        assert_eq!(hex_u64(&rank["candidate_rva"]), effect, "{confirm}");
        let path = run_dir.join(confirm["experiment_file"].as_str().unwrap());
        let plan: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let freeze = found(&action, |s| s["do"] == "freeze");
        assert_eq!(plan["commitment"], freeze["commitment"]);
        assert_eq!(plan["frozen"]["prediction"]["candidate_rva"], effect);
        assert_eq!(plan["frozen"]["goal_id"], wish);
        assert_eq!(plan["test"].as_array().unwrap().len(), 1);
        summary.push("action hunt awaiting owner review".to_owned());
    } else {
        println!(
            "::notice::The action hunt for {wish} did not complete the comparison: {action_words}"
        );
        summary.push(format!("action hunt not confirmed ({action_words})"));
    }

    // The live registry must name the spend effect logged by this harvest session.
    let (harvest_ok, harvest_words) = part(&seen, "harvest");
    assert!(harvest_ok, "the harvest stopped: {harvest_words}");
    let h = answer(&seen, "harvest");
    assert!(h["harvest_files_merged"].as_u64() >= Some(1), "{h}");
    assert_eq!(h["harvest_files_skipped"], 0, "{h}");
    assert_eq!(h["earlier_harvests_merged"], 0, "{h}");
    let before = h["before"]["registries"].as_u64().unwrap();
    let after = h["after"]["registries"].as_u64().unwrap();
    assert!(after > before, "{h}");
    let effect = logs
        .iter()
        .find(|(n, _)| h["session"] == *n)
        .and_then(|(_, log)| log.effect_rva)
        .expect("the harvest host logged its spend effect");
    let merged = HarvestFile::read(&file_path(&run_dir, &build), &build).unwrap();
    assert!(
        merged
            .harvest
            .catalog
            .registries
            .iter()
            .flat_map(|r| &r.entries)
            .any(|e| e.name == spend_name && u64::from(e.target.0) == effect),
        "the harvested HUD registry must map the spend label to the host's effect"
    );
    summary.push(format!(
        "harvest merged {} file(s)",
        h["harvest_files_merged"]
    ));
    println!(
        "live_dummy_host summary: {} sessions in {:.0}s; {}",
        records.len(),
        t0.elapsed().as_secs_f64(),
        summary.join("; ")
    );
}

/// The dummy host's value hunt: the address the hunt found is where the host keeps the
/// money in each process, the spends show as `money a -> a-20`, and the mutation check's
/// test value shows and is put back.
fn check_value_hunt(run_dir: &Path, seen: &[Value], logs: &[(u32, HostLog)]) -> String {
    let hunt = answer(seen, "value_hunt");
    assert_eq!(hunt["outcome"], "done", "{hunt}");
    let insn = hunt["promoted"]["insn_rva"].clone();
    let confirmations = hunt["confirmations"].as_array().unwrap();
    assert_eq!(confirmations.len(), 1, "{hunt}");
    assert_eq!(confirmations[0]["matched"], true, "{hunt}");
    assert_eq!(confirmations[0]["insn_rva"], insn, "{hunt}");
    let check = found(&hunt, |s| s["do"] == "mutate");
    assert_eq!(check["passed"], true, "{check}");

    // Sessions 1 and 2 are the hunt's two processes: each started with the profile's
    // money, and the hunt found the money where the host says it is.
    let result = result_file(run_dir, &hunt);
    let addrs = hunt_addresses(&result);
    for (n, log) in logs.iter().take(2) {
        let (money, at) = log
            .start
            .unwrap_or_else(|| panic!("session {n}: the host printed no money line"));
        assert_eq!(money, DUMMY_MONEY, "session {n}");
        let found: Vec<u64> = addrs
            .iter()
            .filter(|(pass, _)| u64::from(*n) == *pass)
            .map(|(_, a)| *a)
            .collect();
        assert!(!found.is_empty(), "pass {n} found no address: {result}");
        assert!(
            found.iter().all(|a| *a == at),
            "session {n}: the hunt found {found:x?}, and the host keeps the money at {at:#x}"
        );
    }

    // Every change is a spend, but for the mutation check's test value and its restore.
    let (original, test) = mutation(&result);
    let (original, test) = (original as i32, test as i32);
    for (n, log) in logs.iter().take(2) {
        let mut i = 0;
        while i < log.changes.len() {
            let (old, new) = log.changes[i];
            if *n == 2 && new == test {
                assert_eq!(old, original, "session 2: the test value replaced {old}");
                assert_eq!(
                    log.changes.get(i + 1),
                    Some(&(test, original)),
                    "session 2: the next change does not restore {original}: {:?}",
                    log.changes
                );
                i += 2;
                continue;
            }
            assert_eq!(new, old - SPEND, "session {n}: {old} -> {new} is no spend");
            i += 1;
        }
    }
    let session2 = &logs.get(1).expect("the hunt's second session").1;
    assert!(
        session2.changes.contains(&(original, test)),
        "session 2 never drew the test value: {:?}",
        session2.changes
    );

    // No value and no address in the journal.
    let mut values = numbers_read(seen);
    values.extend([i64::from(DUMMY_MONEY), i64::from(original), i64::from(test)]);
    let mut all: Vec<u64> = addrs.iter().map(|(_, a)| *a).collect();
    all.extend(logs.iter().filter_map(|(_, l)| l.start.map(|(_, at)| at)));
    assert_journal_clean(run_dir, &all, &values);
    format!("value hunt promoted {insn} and matched; mutation passed and restored")
}
