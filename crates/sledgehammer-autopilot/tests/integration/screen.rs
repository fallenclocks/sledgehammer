//! Reading the screen: a helper call with a picture through the fake `claude` (command
//! line, stdin line, checked answer, refusal), the double read and its verdicts, the wait
//! for a known screen, and the owner's `read-screen` check. The pictures are generated
//! flat colours; no model is called and no game runs.

use crate::common;
use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::{
    args_of, b64, colours_of, fake_model, flat_jpeg, invocations, screens, stdin_of, World,
};
use serde_json::{json, Value};
use sledgehammer_autopilot::backend::{ModelBackend, EMPTY_MCP_FILE};
use sledgehammer_autopilot::harness::{Run, RunOptions};
use sledgehammer_autopilot::helper::{
    self, HelperAnswer, Outcome, RawHelper, READ_SCREEN_PROMPT, READ_SCREEN_SCHEMA_V2,
};
use sledgehammer_autopilot::journal::{self, Status};
use sledgehammer_autopilot::lead::{backend_of, call_helper};
use sledgehammer_autopilot::recon::mcp_server_file;
use sledgehammer_autopilot::runner::lockdown_args;
use sledgehammer_autopilot::screen::{
    double_read, wait_for_known, Ask, Eyes, Picture, ReadOutcome, MIN_GAP,
    READ_SCREEN_OUTPUT_SCHEMA,
};
use sledgehammer_discover::run_directions::Directions;

const TITLE: [u8; 3] = [200, 30, 30];
const WORLD: [u8; 3] = [30, 180, 60];
const MAP: [u8; 3] = [40, 60, 200];

fn directions_json() -> Value {
    json!({
        "schema": "sledgehammer.run-directions/1",
        "id": "mini",
        "version": 3,
        "maintained_in": "the screen tests",
        "game": { "title": "mini-rpg", "exe": "Game.exe" },
        "mode": "Single player.",
        "states": [
            { "id": "title", "looks_like": "The title menu, red." },
            { "id": "world", "looks_like": "The game world, green.", "note": "The money shows top right." },
            { "id": "map", "looks_like": "The full-screen map, blue." }
        ],
        "start": "world",
        "boot": "title",
        "actions": [
            { "id": "continue", "from": "title", "to": "world", "steps": [{ "press": "ENTER" }], "settle_ms": 3000 },
            { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 1000 },
            { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "M" }], "settle_ms": 1000 },
            { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 1000 }
        ],
        "wishes": [{ "id": "ui.map.open", "action": "map.open", "note": "Mods add map markers." }],
        "values": [
            { "id": "player.money", "shown": "Top right of the world screen.", "type": "i32" },
            { "id": "player.health", "shown": "The bar's number, bottom left.", "type": "f32" },
            { "id": "player.rank", "shown": "Under the name." }
        ]
    })
}

fn directions() -> Directions {
    Directions::parse(directions_json().to_string().as_bytes()).unwrap()
}

fn ask(values: &[&str]) -> Ask {
    let ids: Vec<String> = values.iter().map(|v| (*v).to_owned()).collect();
    Ask::new(&directions(), &ids).unwrap()
}

/// A `read_screen.v2` answer.
fn answer(state: &str, confidence: f64, values: &Value, hazards: &Value) -> Value {
    json!({ "state": state, "confidence": confidence, "values": values, "hazards": hazards })
}

fn money(n: f64) -> Value {
    json!({ "id": "player.money", "shown": format!("${n}"), "number": n, "unit": "$" })
}

fn picture(rgb: [u8; 3], file: &str) -> Picture {
    Picture {
        file: file.to_owned(),
        jpeg_base64: b64(&flat_jpeg(rgb)),
        blank: false,
    }
}

/// A world whose mission runs the fake `claude`.
fn world() -> World {
    let w = World::new("Game.exe");
    w.write_mission(&fake_model(""));
    fs::write(w.root.join(mcp_server_file()), b"").unwrap();
    w
}

fn new_run(w: &World) -> Run {
    let mut o = RunOptions::new(w.root.clone());
    o.min_free_bytes = 0;
    Run::create(&w.mission(), &o).unwrap()
}

#[test]
fn a_helper_call_with_a_picture_streams_it_in_and_reads_the_checked_answer() {
    let w = world();
    let run = new_run(&w);
    let backend = backend_of(&run).unwrap();
    let dir = run.dir().path().to_path_buf();
    screens(
        &dir,
        &format!(
            "200 30 30 {}\n",
            answer("title", 0.95, &json!([]), &json!([]))
        ),
    );
    let pic = picture(TITLE, "frames/s-000001-read-screen.jpg");
    let call = ask(&[]).call("rs-1", "claude-haiku-5-5", &pic);
    let a = call_helper(&run, backend.as_ref(), &call, Duration::from_secs(20)).unwrap();
    assert_eq!(a.outcome, Outcome::Answer, "{a:?}");
    assert_eq!(a.answer.as_ref().unwrap()["state"], "title");
    assert_eq!(a.cost_usd, Some(0.0004));

    // claude -p --input-format stream-json --output-format stream-json --verbose ...
    let args = args_of(&dir, 0);
    assert_eq!(
        args[..8],
        [
            "-p",
            "--input-format",
            "stream-json",
            "--output-format",
            "stream-json",
            "--verbose",
            "--model",
            "claude-haiku-5-5"
        ]
    );
    let i = args.iter().position(|a| a == "--json-schema").unwrap();
    let schema: Value = serde_json::from_str(&args[i + 1]).unwrap();
    let shipped: Value =
        serde_json::from_str(helper::schema(READ_SCREEN_SCHEMA_V2).unwrap()).unwrap();
    assert_eq!(schema, shipped);
    let i = args.iter().position(|a| a == "--mcp-config").unwrap();
    assert!(args[i + 1].ends_with(EMPTY_MCP_FILE));
    assert!(args.ends_with(&lockdown_args()), "{args:?}");
    assert!(!args.iter().any(|a| a == "--allowedTools"));

    // One user line: the prompt as text, then the picture.
    let sent = stdin_of(&dir, 0);
    assert_eq!(sent.matches('\n').count(), 1, "{sent}");
    assert!(sent.ends_with('\n'));
    let line: Value = serde_json::from_str(sent.trim_end()).unwrap();
    assert_eq!(line["type"], "user");
    assert_eq!(line["parent_tool_use_id"], Value::Null);
    assert_eq!(line["message"]["role"], "user");
    let content = line["message"]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2);
    assert_eq!(content[0]["type"], "text");
    let text = content[0]["text"].as_str().unwrap();
    assert!(text.starts_with(READ_SCREEN_PROMPT));
    assert!(
        text.contains("\"looks_like\": \"The title menu, red.\""),
        "{text}"
    );
    assert!(text.contains("\"boot\": true"), "{text}");
    assert_eq!(
        content[1],
        json!({ "type": "image", "source": { "type": "base64", "media_type": "image/jpeg", "data": pic.jpeg_base64 } })
    );
    // The fake decoded the very picture.
    let seen = colours_of(&dir, 0)[0];
    for (a, b) in seen.iter().zip(TITLE) {
        assert!(a.abs_diff(b) <= 3, "{seen:?}");
    }

    // The journal has the call with its cost and the picture's digest, never the picture.
    let entries = journal::read(run.journal().path()).unwrap().entries;
    let done = entries
        .iter()
        .rev()
        .find(|e| e.step == "helper_call")
        .unwrap();
    assert_eq!(
        (done.status, done.cost_usd, done.tool.as_deref()),
        (Status::Done, Some(0.0004), Some("read_screen"))
    );
    let text = fs::read_to_string(run.journal().path()).unwrap();
    assert!(!text.contains("/9j/") && !text.contains(&pic.jpeg_base64[..24]));
}

#[test]
fn an_answer_off_its_schema_is_no_answer_and_a_refusal_is_never_asked_again() {
    let w = world();
    let run = new_run(&w);
    let backend = backend_of(&run).unwrap();
    let dir = run.dir().path().to_path_buf();
    screens(
        &dir,
        "200 30 30 {\"state\":\"title\",\"confidence\":\"high\",\"values\":[],\"hazards\":[]}\n40 60 200 refuse\n",
    );
    let a = ask(&[]);
    let t = Duration::from_secs(20);
    let off = call_helper(
        &run,
        backend.as_ref(),
        &a.call("rs-1", "m", &picture(TITLE, "a.jpg")),
        t,
    )
    .unwrap();
    assert_eq!(off.outcome, Outcome::NoAnswer);
    assert!(off.reason.unwrap().contains("$.confidence"));
    let log = fs::read_to_string(run.journal().path()).unwrap();
    assert!(
        !log.contains("$.confidence"),
        "helper failure details must stay private"
    );
    let refused = call_helper(
        &run,
        backend.as_ref(),
        &a.call("rs-2", "m", &picture(MAP, "b.jpg")),
        t,
    )
    .unwrap();
    assert_eq!(refused.outcome, Outcome::Refused);
    assert_eq!(refused.cost_usd, Some(0.0002));
    assert_eq!(invocations(&dir), 2, "a refusal is not asked again");
    let ends: Vec<Status> = journal::read(run.journal().path())
        .unwrap()
        .entries
        .iter()
        .filter(|e| e.step == "helper_call" && e.status != Status::Started)
        .map(|e| e.status)
        .collect();
    assert_eq!(ends, vec![Status::Failed, Status::Refused]);

    // A picture that is not a JPEG never leaves.
    let mut bad = a.call("rs-3", "m", &picture(TITLE, "c.jpg"));
    bad.images = vec!["iVBORw0KGgo=".into()];
    assert!(call_helper(&run, backend.as_ref(), &bad, t).is_err());
    assert_eq!(invocations(&dir), 2);
}

/// Pictures and answers on a script: no process, no game.
struct Scripted {
    pictures: VecDeque<Picture>,
    answers: VecDeque<Value>,
    refuse: bool,
    shots: Vec<Instant>,
    reads: usize,
    stop_after: Option<usize>,
    stop_after_read: Option<usize>,
}

impl Scripted {
    fn new(pictures: Vec<Picture>, answers: Vec<Value>) -> Self {
        Self {
            pictures: pictures.into(),
            answers: answers.into(),
            refuse: false,
            shots: Vec::new(),
            reads: 0,
            stop_after: None,
            stop_after_read: None,
        }
    }
}

impl Eyes for Scripted {
    fn shoot(&mut self) -> Result<Picture, String> {
        self.shots.push(Instant::now());
        self.pictures.pop_front().ok_or_else(|| "no picture".into())
    }

    fn read(&mut self, ask: &Ask, picture: &Picture) -> Result<HelperAnswer, String> {
        self.reads += 1;
        let call = ask.call(&format!("rs-{}", self.reads), "m", picture);
        call.check()?;
        if self.refuse {
            return Ok(helper::finish(
                &call,
                RawHelper::Refused("no".into()),
                Some(0.0002),
            ));
        }
        let next = self.answers.pop_front().ok_or("no answer left")?;
        Ok(helper::finish(&call, RawHelper::Json(next), Some(0.001)))
    }

    fn keep_waiting(&mut self) -> Result<(), String> {
        if self.stop_after_read == Some(self.reads) {
            return Err("owner stopped during read".into());
        }
        match self.stop_after {
            Some(n) if self.shots.len() >= n => Err("the owner paused the run".into()),
            _ => Ok(()),
        }
    }
}

fn two(colours: [[u8; 3]; 2]) -> Vec<Picture> {
    vec![picture(colours[0], "s1.jpg"), picture(colours[1], "s2.jpg")]
}

#[test]
fn two_reads_that_agree_on_a_listed_state_and_its_values_confirm_it() {
    let a = ask(&["player.money", "player.health", "player.rank"]);
    let values = |m: f64, h: f64| {
        json!([
            money(m),
            { "id": "player.health", "shown": format!("{h}"), "number": h, "unit": "" },
            { "id": "player.rank", "shown": "Veteran", "number": null, "unit": "" },
            { "id": "player.unasked", "shown": "9", "number": 9, "unit": "" }
        ])
    };
    let mut eyes = Scripted::new(
        two([WORLD, WORLD]),
        vec![
            answer("world", 0.95, &values(1250.0, 87.5), &json!([])),
            answer("world", 0.9, &values(1250.0, 87.505), &json!([])),
        ],
    );
    let read = double_read(&a, &mut eyes).unwrap();
    let v = &read.verdict;
    assert!(v.agreed, "{v:?}");
    assert_eq!(v.state, "world");
    assert!((v.confidence - 0.9).abs() < 1e-9);
    // Only what was asked, from the later read.
    let ids: Vec<&str> = v.values.iter().map(|x| x.id.as_str()).collect();
    assert_eq!(ids, ["player.money", "player.health", "player.rank"]);
    assert_eq!(v.values[1].number, Some(87.505));
    assert!(v.hazards.is_empty());
    assert_eq!(read.reads.len(), 2);
    assert_eq!(read.latest.file, "s2.jpg");
    assert!((read.cost_usd() - 0.002).abs() < 1e-9);
    assert!(eyes.shots[1] - eyes.shots[0] >= MIN_GAP);

    // The boot state is a known state.
    let mut eyes = Scripted::new(
        two([TITLE, TITLE]),
        vec![
            answer("title", 0.85, &json!([]), &json!([])),
            answer("title", 0.99, &json!([]), &json!([])),
        ],
    );
    let read = double_read(&ask(&[]), &mut eyes).unwrap();
    assert!(read.verdict.agreed && read.verdict.state == "title");
}

fn verdict_of(a: &Ask, first: Value, second: Value) -> (bool, String) {
    let mut eyes = Scripted::new(two([WORLD, WORLD]), vec![first, second]);
    let read = double_read(a, &mut eyes).unwrap();
    assert_eq!(read.verdict.state == "unknown", !read.verdict.agreed);
    (read.verdict.agreed, read.verdict.why)
}

#[test]
fn reads_that_differ_confirm_nothing_and_say_why() {
    let a = ask(&["player.money"]);
    let ok = |state: &str, c: f64, m: f64| answer(state, c, &json!([money(m)]), &json!([]));
    let (agreed, why) = verdict_of(&a, ok("world", 0.95, 5.0), ok("map", 0.95, 5.0));
    assert!(
        !agreed && why.contains("disagree on the state") && !why.contains("world"),
        "{why}"
    );
    let (agreed, why) = verdict_of(&a, ok("world", 0.95, 1250.0), ok("world", 0.95, 1280.0));
    assert!(!agreed && why.contains("player.money"), "{why}");
    let (agreed, why) = verdict_of(&a, ok("world", 0.95, 5.0), ok("world", 0.6, 5.0));
    assert!(
        !agreed && why.contains("0.60") && why.contains("0.8"),
        "{why}"
    );
    let (agreed, why) = verdict_of(
        &a,
        ok("world", 0.95, 5.0),
        answer("world", 0.95, &json!([]), &json!([])),
    );
    assert!(!agreed && why.contains("not read in both"), "{why}");
    // A whole-number type takes no fraction; a float within its tolerance matches only.
    let (agreed, why) = verdict_of(&a, ok("world", 0.95, 5.5), ok("world", 0.95, 5.5));
    assert!(!agreed && why.contains("no i32"), "{why}");
    let h = ask(&["player.health"]);
    let health = |n: f64| {
        answer(
            "world",
            0.95,
            &json!([{ "id": "player.health", "shown": "x", "number": n, "unit": "" }]),
            &json!([]),
        )
    };
    assert!(verdict_of(&h, health(50.0), health(50.009)).0);
    assert!(!verdict_of(&h, health(50.0), health(50.02)).0);
    // A screen the list does not hold is unknown, whatever the helper called it.
    let (agreed, why) = verdict_of(&a, ok("inventory", 0.99, 5.0), ok("inventory", 0.99, 5.0));
    assert!(
        !agreed && why.contains("none of the listed states") && !why.contains("inventory"),
        "{why}"
    );
    let (agreed, _) = verdict_of(&a, ok("unknown", 0.99, 5.0), ok("unknown", 0.99, 5.0));
    assert!(!agreed);
}

#[test]
fn a_hazard_in_either_read_is_a_hazard_and_a_refusal_ends_the_read() {
    let a = ask(&[]);
    // In the first read: the second is never made.
    let mut eyes = Scripted::new(
        two([WORLD, WORLD]),
        vec![answer(
            "world",
            0.95,
            &json!([]),
            &json!(["online_prompt", "online_prompt"]),
        )],
    );
    let read = double_read(&a, &mut eyes).unwrap();
    assert_eq!((read.reads.len(), eyes.shots.len()), (1, 1));
    assert_eq!(read.verdict.hazards, ["online_prompt"]);
    assert!(!read.verdict.agreed && read.verdict.why.contains("online_prompt"));
    // In the second read, beside an agreed state: still a hazard, and nothing agreed.
    let mut eyes = Scripted::new(
        two([WORLD, WORLD]),
        vec![
            answer("world", 0.95, &json!([]), &json!([])),
            answer(
                "world",
                0.95,
                &json!([]),
                &json!(["store_or_purchase", "account_sign_in"]),
            ),
        ],
    );
    let read = double_read(&a, &mut eyes).unwrap();
    assert_eq!(
        read.verdict.hazards,
        ["store_or_purchase", "account_sign_in"]
    );
    assert!(!read.verdict.agreed);

    let mut eyes = Scripted::new(two([WORLD, WORLD]), Vec::new());
    eyes.refuse = true;
    let read = double_read(&a, &mut eyes).unwrap();
    assert!(read.refused() && !read.verdict.agreed);
    assert_eq!(eyes.reads, 1, "a refusal is not asked again");
    assert!(read.verdict.why.contains("refused"));

    // A flat-colour picture is not sent; it reads as unknown.
    let mut blank = picture([0, 0, 0], "black.jpg");
    blank.blank = true;
    let mut eyes = Scripted::new(vec![blank], Vec::new());
    let read = double_read(&a, &mut eyes).unwrap();
    assert_eq!(eyes.reads, 0);
    assert_eq!(read.reads[0].outcome, ReadOutcome::Blank);
    assert!(
        read.verdict.why.contains("flat colour"),
        "{:?}",
        read.verdict
    );
}

#[test]
fn a_wait_reads_again_until_the_screen_is_known_and_stops_when_told() {
    let a = ask(&[]);
    let unknown = || answer("unknown", 0.9, &json!([]), &json!([]));
    let world = || answer("world", 0.95, &json!([]), &json!([]));
    let pictures: Vec<Picture> = (0..6)
        .map(|i| picture(WORLD, &format!("s{i}.jpg")))
        .collect();
    let mut eyes = Scripted::new(
        pictures.clone(),
        vec![unknown(), unknown(), world(), unknown(), world(), world()],
    );
    let t0 = Instant::now();
    let waited = wait_for_known(&a, &mut eyes, Duration::from_secs(30)).unwrap();
    assert!(waited.last.verdict.agreed, "{waited:?}");
    assert_eq!(waited.rounds, 3);
    assert_eq!(eyes.shots.len(), 6);
    assert!((waited.cost_usd - 0.006).abs() < 1e-9);
    assert!(
        t0.elapsed() >= Duration::from_secs(4),
        "two pauses between three rounds"
    );
    let out = waited.to_json();
    assert_eq!(out["pictures"], json!(["s4.jpg", "s5.jpg"]));
    assert_eq!(out["rounds"], 3);
    assert!(out["reads"][0].get("values").is_none());

    // No wait: one double read, whatever it says.
    let mut eyes = Scripted::new(pictures.clone(), vec![unknown(), unknown()]);
    let waited = wait_for_known(&a, &mut eyes, Duration::ZERO).unwrap();
    assert_eq!((waited.rounds, waited.last.verdict.agreed), (1, false));

    // A stop between capture and dispatch keeps the second picture local.
    let mut eyes = Scripted::new(pictures, vec![unknown(); 6]);
    eyes.stop_after = Some(2);
    assert!(wait_for_known(&a, &mut eyes, Duration::from_secs(60)).is_err());
    assert_eq!(eyes.reads, 1);
}

#[test]
fn cancellation_during_the_final_helper_invalidates_agreement_but_keeps_hazards() {
    for hazard in [false, true] {
        let hazards = if hazard {
            json!(["online_prompt"])
        } else {
            json!([])
        };
        let mut eyes = Scripted::new(
            two([WORLD, WORLD]),
            vec![
                answer("world", 0.95, &json!([]), &json!([])),
                answer("world", 0.95, &json!([]), &hazards),
            ],
        );
        eyes.stop_after_read = Some(2);
        let read = wait_for_known(&ask(&[]), &mut eyes, Duration::from_secs(30));
        if hazard {
            assert_eq!(read.unwrap().last.verdict.hazards, ["online_prompt"]);
        } else {
            assert!(read.unwrap_err().contains("stopped"));
        }
        assert_eq!((eyes.shots.len(), eyes.reads), (2, 2));
    }
}

#[test]
fn a_single_round_checks_before_capture_and_before_each_send() {
    for stop in 0..=2 {
        let mut eyes = Scripted::new(
            two([WORLD, WORLD]),
            vec![answer("world", 0.95, &json!([]), &json!([])); 2],
        );
        eyes.stop_after = Some(stop);
        assert!(wait_for_known(&ask(&[]), &mut eyes, Duration::ZERO).is_err());
        assert_eq!(eyes.shots.len(), stop);
        assert_eq!(eyes.reads, usize::from(stop == 2));
    }
}

#[test]
fn individual_readings_and_unrequested_data_stay_private() {
    let values = |n| json!([money(n),{"id":"unasked","shown":"secret","unit":"","number":null}]);
    let mut eyes = Scripted::new(
        two([WORLD, WORLD]),
        vec![
            answer("world", 0.95, &values(123456.0), &json!([])),
            answer("world", 0.95, &values(987654.0), &json!([])),
        ],
    );
    let out = wait_for_known(&ask(&["player.money"]), &mut eyes, Duration::ZERO)
        .unwrap()
        .to_json();
    assert_eq!(out["agreed"], false);
    for forbidden in ["123456", "987654", "unasked", "secret", "/9j/"] {
        assert!(!out.to_string().contains(forbidden), "{out}");
    }
}

#[test]
fn asking_for_a_value_the_directions_do_not_list_is_refused() {
    let d = directions();
    let e = Ask::new(&d, &["player.ammo".to_owned()]).unwrap_err();
    assert!(e.contains("player.money"), "{e}");
    let e = Ask::new(&d, &["player.money".to_owned(), "player.money".to_owned()]).unwrap_err();
    assert!(e.contains("twice"), "{e}");
    let input = ask(&["player.money"]).input();
    assert_eq!(
        input["values"],
        json!([{ "id": "player.money", "shown": "Top right of the world screen.", "type": "i32" }])
    );
    assert_eq!(input["states"][1]["start"], true);
    assert_eq!(input["states"][1]["note"], "The money shows top right.");
}

// ---- the owner's check ----

fn read_screen(cwd: &Path, control: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-autopilot"))
        .current_dir(cwd)
        .env("FAKE_CLAUDE_DIR", control)
        .arg("read-screen")
        .args(args)
        .output()
        .unwrap()
}

struct Check {
    w: World,
    control: PathBuf,
    directions: String,
    red: String,
    red2: String,
}

fn check_world(backend: &str) -> Check {
    let w = World::new("Game.exe");
    if backend == "none" {
        w.write_mission("[model]\nbackend = \"none\"\n");
    } else {
        w.write_mission(&fake_model(""));
    }
    let control = w.root.join("control");
    fs::create_dir_all(&control).unwrap();
    let directions = w.root.join("directions.json");
    fs::write(&directions, directions_json().to_string()).unwrap();
    let red = w.root.join("menu-1.jpg");
    fs::write(&red, flat_jpeg(TITLE)).unwrap();
    let red2 = w.root.join("menu-2.jpg");
    fs::write(&red2, flat_jpeg(TITLE)).unwrap();
    let s = |p: &Path| p.to_str().unwrap().to_owned();
    Check {
        control,
        directions: s(&directions),
        red: s(&red),
        red2: s(&red2),
        w,
    }
}

#[test]
fn the_owners_check_reads_two_pictures_as_a_double_read_and_needs_yes() {
    let c = check_world("claude-code");
    fs::write(
        c.control.join("screens"),
        format!(
            "200 30 30 {}\n",
            answer("title", 0.97, &json!([money(1250.0)]), &json!([]))
        ),
    )
    .unwrap();
    let base = [
        "--picture",
        c.red.as_str(),
        "--picture",
        c.red2.as_str(),
        "--directions",
        c.directions.as_str(),
        "--values",
        "player.money",
    ];
    // Without --yes nothing is sent.
    let out = read_screen(&c.w.root, &c.control, &base);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--yes") && err.contains("cost money"), "{err}");
    assert!(!c.control.join("0.args").exists());

    let mut args = base.to_vec();
    args.push("--yes");
    let out = read_screen(&c.w.root, &c.control, &args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["schema"], READ_SCREEN_OUTPUT_SCHEMA);
    assert_eq!(
        (v["state"].as_str(), v["agreed"].as_bool()),
        (Some("title"), Some(true)),
        "{v}"
    );
    assert_eq!(v["pictures"], json!(["menu-1.jpg", "menu-2.jpg"]));
    assert_eq!(v["values"][0]["number"], 1250.0);
    assert!(v["reads"][1].get("values").is_none());
    assert_eq!(v["directions"], json!({ "id": "mini", "version": 3 }));
    assert!((v["cost_usd"].as_f64().unwrap() - 0.0008).abs() < 1e-9);
    assert!(c.control.join("1.args").exists() && !c.control.join("2.args").exists());
    // No full path of the owner's PC in what it prints.
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(c.w.root.to_str().unwrap()), "{text}");

    // One picture is read once and confirms nothing.
    let out = read_screen(
        &c.w.root,
        &c.control,
        &["--picture", &c.red, "--directions", &c.directions, "--yes"],
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["agreed"], false);
    assert_eq!(v["state"], "unknown");
    assert!(v["reads"][0].get("state").is_none());
    assert!(!v.to_string().contains("player.money"));
    assert!(v["why"]
        .as_str()
        .unwrap()
        .contains("one read confirms nothing"));
}

#[test]
fn the_owners_check_refuses_what_it_cannot_do() {
    let c = check_world("none");
    let out = read_screen(
        &c.w.root,
        &c.control,
        &["--picture", &c.red, "--directions", &c.directions, "--yes"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("none"));
    let c = check_world("claude-code");
    for (args, says) in [
        (
            vec!["--directions", c.directions.as_str(), "--yes"],
            "one or two --picture",
        ),
        (
            vec![
                "--picture",
                &c.red,
                "--directions",
                &c.directions,
                "--values",
                "player.ammo",
                "--yes",
            ],
            "player.ammo",
        ),
        (
            vec![
                "--picture",
                &c.directions,
                "--directions",
                &c.directions,
                "--yes",
            ],
            "not a JPEG",
        ),
        (vec!["--picture", &c.red, "--yes"], "--directions"),
    ] {
        let out = read_screen(&c.w.root, &c.control, &args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains(says), "{args:?}: {err}");
    }
    assert!(!c.control.join("0.args").exists());
}

#[test]
fn what_the_owners_check_prints_is_a_per_build_kind() {
    use sledgehammer_autopilot::fence::{per_build_schema, PER_BUILD_SCHEMAS};
    let kind = READ_SCREEN_OUTPUT_SCHEMA
        .strip_prefix("sledgehammer.")
        .and_then(|rest| rest.split('/').next())
        .unwrap();
    assert!(PER_BUILD_SCHEMAS.contains(&kind));
    let file =
        format!("{{\n  \"schema\": \"{READ_SCREEN_OUTPUT_SCHEMA}\",\n  \"state\": \"title\"\n}}\n");
    assert_eq!(per_build_schema(file.as_bytes()), Some(kind));
}

#[test]
fn a_backend_answer_names_its_outcome() {
    // The `none` backend reads nothing, so it sends no picture anywhere.
    let none = sledgehammer_autopilot::backend::NoneBackend;
    let call = ask(&[]).call("rs-1", "m", &picture(WORLD, "a.jpg"));
    let a = none.helper_call(&sledgehammer_autopilot::backend::HelperRequest {
        input: call.input.clone(),
        call,
        timeout: Duration::from_secs(1),
    });
    assert_eq!(a.outcome, Outcome::NoAnswer);
}

/// Eyes that answer from the script, but only once both pictures are being read: a double
/// read that waited for the first answer before it took the second picture would never end.
struct Together {
    script: Scripted,
    ahead: usize,
    most: usize,
}

impl Eyes for Together {
    fn shoot(&mut self) -> Result<Picture, String> {
        self.script.shoot()
    }

    fn read(&mut self, ask: &Ask, picture: &Picture) -> Result<HelperAnswer, String> {
        assert!(self.ahead > 0, "an answer nobody asked for");
        self.ahead -= 1;
        self.script.read(ask, picture)
    }

    fn read_ahead(&mut self, _ask: &Ask, _picture: &Picture) -> Result<bool, String> {
        self.ahead += 1;
        self.most = self.most.max(self.ahead);
        Ok(true)
    }

    fn keep_waiting(&mut self) -> Result<(), String> {
        self.script.keep_waiting()
    }
}

fn together(script: Scripted) -> Together {
    Together {
        script,
        ahead: 0,
        most: 0,
    }
}

#[test]
fn eyes_that_read_ahead_have_both_pictures_read_at_once() {
    let a = ask(&[]);
    let world = || answer("world", 0.95, &json!([]), &json!([]));
    let mut eyes = together(Scripted::new(two([WORLD, WORLD]), vec![world(), world()]));
    let read = double_read(&a, &mut eyes).unwrap();
    assert!(read.verdict.agreed, "{:?}", read.verdict);
    assert_eq!((eyes.most, eyes.ahead), (2, 0));
    // The pictures keep their distance.
    assert!(eyes.script.shots[1] - eyes.script.shots[0] >= MIN_GAP);

    // Reads that differ confirm nothing, and a hazard in either one is reported.
    let store = json!(["store_or_purchase"]);
    for (first, second) in [
        (answer("world", 0.95, &json!([]), &store), world()),
        (world(), answer("world", 0.95, &json!([]), &store)),
    ] {
        let mut eyes = together(Scripted::new(two([WORLD, WORLD]), vec![first, second]));
        let read = double_read(&a, &mut eyes).unwrap();
        assert!(!read.verdict.agreed);
        assert_eq!(read.verdict.hazards, ["store_or_purchase"]);
        assert_eq!(eyes.ahead, 0);
    }
}

#[test]
fn a_stop_between_the_pictures_still_waits_for_the_read_under_way() {
    let a = ask(&[]);
    let world = || answer("world", 0.95, &json!([]), &json!([]));
    let mut script = Scripted::new(two([WORLD, WORLD]), vec![world(), world()]);
    script.stop_after = Some(2);
    let mut eyes = together(script);
    assert!(double_read(&a, &mut eyes).is_err());
    assert_eq!((eyes.script.reads, eyes.ahead), (2, 0));
}
