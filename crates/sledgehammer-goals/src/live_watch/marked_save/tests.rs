use std::sync::{Arc, Mutex};

use super::*;
use crate::goals::{open_or_init_project, save_to_project, GoalStatus};
use crate::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
use crate::live_watch::tests::workspace_with_function;

const ITEM: u64 = 0x2_0000_2000;
const OTHER: u64 = 0x2_0000_9000;
const COPY: u64 = 0x3_0000_0100;

/// `add [rcx+130h], edx`, in a function that has unwind data.
const ADD: [u8; 15] = [
    0x48, 0x83, 0xEC, 0x28, 0x01, 0x91, 0x30, 0x01, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
];
/// `add [rcx+130h], rdx`.
const ADD_WIDE: [u8; 16] = [
    0x48, 0x83, 0xEC, 0x28, 0x48, 0x01, 0x91, 0x30, 0x01, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
];

/// A game that does what a test says at each look at its watchpoints.
#[derive(Default)]
struct Game {
    report: MarkedReport,
    /// What happens before the n-th look: `(address, old, new, instruction)`.
    writes: Vec<Vec<(u64, u64, u64, u32)>>,
    /// Places that hold another number, once the look with this number has passed.
    moved: Option<(usize, Vec<Moved>)>,
    /// A place that is written too often to stay watched.
    busy: Option<u64>,
    /// The game is closed at this look.
    closes: Option<usize>,
    looks: usize,
    armed: Vec<(u64, u64)>,
    hits: Vec<Value>,
    asked: Vec<String>,
}

impl Game {
    fn answer(&mut self, build: &str, req: &Value) -> Result<Value, String> {
        let cmd = req["cmd"].as_str().unwrap();
        self.asked.push(cmd.to_owned());
        let mut reply = match cmd {
            "status" => json!({ "exe_sha256": build, "pid": 7, "module_base": "0x140000000" }),
            "marked" => {
                assert_eq!(
                    req["marks"][0]["value"], "1217663",
                    "the number travels as text"
                );
                serde_json::to_value(&self.report).unwrap()
            }
            "watch" => {
                self.hits.clear();
                self.armed = req["specs"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| (s["addr"].as_u64().unwrap(), s["len"].as_u64().unwrap()))
                    .collect();
                json!({ "armed": self.armed.len() })
            }
            "hits" => {
                if self.closes == Some(self.looks) {
                    return Err("the pipe is gone".into());
                }
                for (addr, old, new, insn) in self.writes.get(self.looks).into_iter().flatten() {
                    let Some(slot) = self.armed.iter().position(|(a, _)| a == addr) else {
                        continue;
                    };
                    // One row for each instruction and place, as in the recorder.
                    let known = self.hits.iter().position(|h| {
                        h["slot"] == json!(slot) && h["access"]["insn_rva"] == json!(insn)
                    });
                    let at = known.unwrap_or(self.hits.len());
                    if known.is_none() {
                        self.hits.push(json!({
                            "slot": slot, "count": 0, "changes": 0, "order": 0,
                            "frames": [insn + 6],
                            "functions": [insn - 4, 0x5000],
                            "old_bits": old, "last_bits": new,
                            "access": {
                                "insn_rva": insn, "text": "add [rcx+130h],edx", "form": "field",
                                "base": ["rcx", addr - 0x130], "scale": 1, "offset": 0x130,
                                "class": ".?AVItem@@", "vtable_rva": 0x2000
                            }
                        }));
                    }
                    let changed = self.hits.iter().filter(|h| h["order"] != json!(0)).count();
                    let add = |v: &mut Value, n: u64| *v = json!(v.as_u64().unwrap() + n);
                    let hit = &mut self.hits[at];
                    add(&mut hit["count"], 1);
                    if old != new {
                        if hit["order"] == json!(0) {
                            hit["order"] = json!(changed + 1);
                        }
                        add(&mut hit["changes"], 1);
                        hit["old_bits"] = json!(old);
                        hit["last_bits"] = json!(new);
                    }
                }
                self.looks += 1;
                let specs: Vec<Value> = self
                    .armed
                    .iter()
                    .map(|(a, l)| json!({ "addr": a, "len": l, "kind": "write" }))
                    .collect();
                let busy = self
                    .busy
                    .and_then(|a| self.armed.iter().position(|(b, _)| *b == a));
                let over: Vec<usize> = busy.into_iter().collect();
                json!({ "state": { "specs": specs, "over_budget": over }, "hits": self.hits })
            }
            "marked_moved" => {
                let now = self.moved.as_ref().filter(|(at, _)| self.looks > *at);
                json!({ "moved": now.map(|(_, m)| m.clone()).unwrap_or_default() })
            }
            "unwatch" => json!({ "armed": 0 }),
            other => panic!("unexpected request {other}"),
        };
        reply["ok"] = json!(true);
        Ok(reply)
    }
}

fn place(addr: u64, group: Option<usize>) -> Place {
    Place {
        addr,
        ty: WatchValueType::I32,
        group,
    }
}

fn found_at(name: &str, places: &[Place]) -> sledgehammer_index::marked_save::MarkPlaces {
    sledgehammer_index::marked_save::MarkPlaces {
        name: name.into(),
        total: places.len(),
        too_common: false,
        places: places.to_vec(),
    }
}

/// Money and ammo as counts of items of one class; the file's copy of the money is second.
fn items() -> MarkedReport {
    MarkedReport {
        bytes_read: 1 << 20,
        marks: vec![
            found_at(
                "money",
                &[place(ITEM + 0x130, Some(0)), place(COPY, Some(1))],
            ),
            found_at("ammo", &[place(OTHER + 0x130, Some(0))]),
        ],
        groups: vec![
            Group {
                shape: Shape::SameField,
                marks: vec!["money".into(), "ammo".into()],
                class: Some(".?AVItem@@".into()),
                vtable_rva: Some(0x2000),
                offset: Some(0x130),
            },
            Group {
                shape: Shape::Together,
                marks: vec!["money".into(), "ammo".into()],
                class: None,
                vtable_rva: None,
                offset: None,
            },
        ],
    }
}

fn params(goals: &[(&str, &str)]) -> MarkedParams {
    MarkedParams {
        marks: ["money=1217663", "ammo=9829"]
            .iter()
            .map(|m| Mark::parse(m).unwrap())
            .collect(),
        goals: goals
            .iter()
            .map(|(m, g)| ((*m).to_owned(), (*g).to_owned()))
            .collect(),
        wait: Duration::from_millis(300),
        poll: Duration::from_millis(1),
    }
}

struct Lab {
    _dir: tempfile::TempDir,
    project: std::path::PathBuf,
    exe: std::path::PathBuf,
    build: String,
    insn: u32,
    game: Arc<Mutex<Game>>,
    said: Vec<String>,
}

impl Lab {
    fn new(code: &[u8], game: Game) -> Self {
        let (dir, project, exe, build, _, insn) = workspace_with_function(code);
        Self {
            _dir: dir,
            project,
            exe,
            build,
            insn,
            game: Arc::new(Mutex::new(game)),
            said: Vec::new(),
        }
    }

    fn run(&mut self, params: &MarkedParams, exe: bool) -> Result<MarkedOutcome, String> {
        let mut cfg = GoalWorkspaceConfig::offline(self.project.clone());
        cfg.exe_path = exe.then(|| self.exe.clone());
        let mut ws = GoalWorkspace::open(cfg).unwrap();
        let (game, build) = (Arc::clone(&self.game), self.build.clone());
        let link = Box::new(move |req: &Value| game.lock().unwrap().answer(&build, req));
        let mut client = WatchClient::open_with_link(&mut ws, "test".into(), link).unwrap();
        client.marked(params, &mut |line| self.said.push(line.to_owned()))
    }

    fn asked(&self, cmd: &str) -> usize {
        let game = self.game.lock().unwrap();
        game.asked.iter().filter(|a| *a == cmd).count()
    }
}

const PLAYING: Vec<(u64, u64, u64, u32)> = Vec::new();

#[test]
fn one_purchase_names_the_code_and_fills_the_goal() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![
            PLAYING,
            // The game copies the number over itself on every frame: nothing changed.
            vec![(ITEM + 0x130, 1_217_663, 1_217_663, 0x7777)],
            PLAYING,
            vec![(ITEM + 0x130, 1_217_663, 1_217_633, insn)],
        ],
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();

    let find = &out.finds[0];
    assert_eq!(find.mark, "money");
    assert_eq!(find.writer.insn_rva, format!("0x{insn:X}"));
    assert_eq!(
        (find.writer.from, find.writer.to),
        (1_217_663.0, 1_217_633.0)
    );
    assert_eq!(find.writer.class.as_deref(), Some("Item"));
    assert_eq!(find.writer.callers, ["0x5000"]);
    assert!(find.others.is_empty(), "{find:?}");
    assert_eq!(find.same_kind, ["ammo"]);
    assert_eq!(find.not_promoted, None);
    assert_eq!(out.stopped, None);
    assert!(out.not_found.is_empty());
    assert_eq!(lab.asked("unwatch"), 1);

    // The goal did not exist. It is observed, and approving it is left to a person.
    let (catalog, _) = open_or_init_project(&lab.project).unwrap();
    let goal = catalog.get("rpg.money").unwrap();
    assert_eq!(goal.status, GoalStatus::ObservedLive);
    assert!(goal.approval.is_none());
    let candidate = goal.candidate.as_ref().unwrap();
    assert_eq!(candidate.rva, Some(0x130));
    assert_eq!(candidate.fn_rva, Some(insn - 4));
    let file = lab.project.join("live").join(MARKED_SAVE_FILE);
    let saved: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(saved["schema"], MARKED_SAVE_SCHEMA);
    let text = sentence(find);
    assert!(text.contains("waits for your approval"), "{text}");
}

#[test]
fn without_goals_one_change_answers_for_every_mark_of_its_kind() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![vec![(OTHER + 0x130, 9_829, 9_828, insn)]],
        ..Game::default()
    };
    // Nothing is promoted, so the game's file is not needed.
    let out = lab.run(&params(&[]), false).unwrap();
    assert_eq!(out.finds.len(), 1);
    assert_eq!(out.finds[0].same_kind, ["money"]);
    assert_eq!(out.finds[0].promoted, None);
    assert!(out.not_found.is_empty(), "{:?}", out.not_found);
}

#[test]
fn every_mark_with_a_goal_is_waited_for() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![
            vec![(ITEM + 0x130, 1_217_663, 1_217_633, insn)],
            PLAYING,
            PLAYING,
            vec![(OTHER + 0x130, 9_829, 9_828, insn)],
        ],
        ..Game::default()
    };
    let goals = [("money", "rpg.money"), ("ammo", "rpg.ammo")];
    let out = lab.run(&params(&goals), true).unwrap();
    let marks: Vec<&str> = out.finds.iter().map(|f| f.mark.as_str()).collect();
    assert_eq!(marks, ["money", "ammo"]);
    assert!(out.finds.iter().all(|f| f.promoted.is_some()), "{out:?}");
}

#[test]
fn a_number_that_changes_where_nobody_looked_is_followed() {
    let real = 0x4_0000_0130;
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    let mut report = items();
    report.marks[0].places.insert(0, place(0x5_0000_0000, None));
    let mut writes = vec![PLAYING; 14];
    writes[12] = vec![(real, 1_217_633, 1_217_603, insn)];
    let at = |addr, now| Moved {
        addr,
        ty: WatchValueType::I32,
        now,
    };
    *lab.game.lock().unwrap() = Game {
        report,
        writes,
        moved: Some((
            3,
            // Reused memory, the real place with its copy for the screen, and one far off.
            vec![
                at(0x6_0000_0000, 1_300_000.0),
                at(real, 1_217_633.0),
                at(real + 0x1000, 1_217_633.0),
                at(0x6_0000_1000, 700_000.0),
            ],
        )),
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert_eq!(out.finds.len(), 1, "{:?}", lab.said);
    assert_eq!(out.finds[0].writer.to, 1_217_603.0);
    assert!(lab.said.iter().any(|l| l.contains("change it once more")));
    // The two places that agree, then what the search had put first.
    let armed = &lab.game.lock().unwrap().armed;
    let addrs: Vec<u64> = armed.iter().map(|a| a.0).collect();
    assert_eq!(addrs, [real, real + 0x1000, 0x5_0000_0000, ITEM + 0x130]);
}

#[test]
fn a_number_of_eight_bytes_is_watched_again_at_its_full_width() {
    let mut lab = Lab::new(&ADD_WIDE, Game::default());
    let insn = lab.insn;
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![
            vec![(ITEM + 0x130, 1_217_663, 1_217_633, insn)],
            PLAYING,
            PLAYING,
            vec![(ITEM + 0x130, 1_217_633, 1_217_600, insn)],
        ],
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert_eq!(out.finds.len(), 1, "{:?}", lab.said);
    assert_eq!(out.finds[0].not_promoted, None);
    assert_eq!(out.finds[0].writer.to, 1_217_600.0);
    assert_eq!(lab.game.lock().unwrap().armed[0], (ITEM + 0x130, 8));
    let (catalog, _) = open_or_init_project(&lab.project).unwrap();
    let goal = catalog.get("rpg.money").unwrap();
    let contract = goal.candidate.as_ref().unwrap().contract.as_deref();
    assert_eq!(contract, Some("Item+0x130:u64"));
}

#[test]
fn what_cannot_work_is_refused_before_the_search() {
    let mut lab = Lab::new(&ADD, Game::default());
    let err = lab
        .run(&params(&[("money", "rpg.money")]), false)
        .unwrap_err();
    assert!(err.contains("--exe"), "{err}");
    let err = lab
        .run(&params(&[("gold", "rpg.money")]), true)
        .unwrap_err();
    assert!(err.contains("not a mark"), "{err}");

    let (mut catalog, _) = open_or_init_project(&lab.project).unwrap();
    catalog
        .add_custom_goal(Some("rpg.pay"), "Pay", "", None, Some(TargetKind::Function))
        .unwrap();
    save_to_project(&lab.project, &catalog).unwrap();
    let err = lab.run(&params(&[("money", "rpg.pay")]), true).unwrap_err();
    assert!(err.contains("asks for a function"), "{err}");

    let mut twice = params(&[]);
    twice.marks[1].name = "money".into();
    assert!(lab.run(&twice, true).is_err());
    assert_eq!(lab.asked("marked"), 0);
}

#[test]
fn marks_that_cannot_be_watched_say_why() {
    let mut report = items();
    report.marks[0].places.clear();
    report.marks[0].total = 0;
    report.marks[1].places.clear();
    report.marks[1].too_common = true;
    report.marks[1].total = 90_000;
    let mut lab = Lab::new(
        &ADD,
        Game {
            report,
            ..Game::default()
        },
    );
    let out = lab.run(&params(&[]), false).unwrap();
    assert_eq!(out.not_found.len(), 2);
    assert!(out.not_found[0].why.contains("does not hold it"));
    assert!(out.not_found[1].why.contains("90000 places"));
    assert_eq!(lab.asked("watch"), 0);
}

#[test]
fn a_game_that_is_closed_keeps_what_was_found() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![vec![(ITEM + 0x130, 1_217_663, 1_217_633, insn)]],
        closes: Some(5),
        ..Game::default()
    };
    let goals = [("money", "rpg.money"), ("ammo", "rpg.ammo")];
    let out = lab.run(&params(&goals), true).unwrap();
    assert_eq!(out.finds.len(), 1);
    assert_eq!(out.stopped.as_deref(), Some("the pipe is gone"));
    assert_eq!(out.not_found[0].mark, "ammo");
}

#[test]
fn waiting_ends_and_takes_the_watchpoints_off() {
    let mut lab = Lab::new(
        &ADD,
        Game {
            report: items(),
            ..Game::default()
        },
    );
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert!(out.finds.is_empty());
    assert_eq!(out.not_found[0].mark, "money");
    assert_eq!(lab.asked("unwatch"), 1);
    // A goal is only added once there is something to put in it.
    let (catalog, _) = open_or_init_project(&lab.project).unwrap();
    assert!(catalog.get("rpg.money").is_none());
}

#[test]
fn code_that_keeps_a_copy_up_to_date_is_not_taken_for_the_answer() {
    const FRAME: u32 = 0x7777;
    let real = 0x4_0000_0130;
    let copy = ITEM + 0x130;
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    // The copy is written ten times between two looks, and follows the number once.
    let frames = |was: u64, now: u64| {
        let mut out = vec![(copy, now, now, FRAME); 10];
        out[4] = (copy, was, now, FRAME);
        out
    };
    let mut writes = vec![frames(1_217_663, 1_217_663); 3];
    writes.push(frames(1_217_663, 1_217_633));
    writes.extend(vec![frames(1_217_633, 1_217_633); 4]);
    let mut change = frames(1_217_633, 1_217_603);
    change.insert(0, (real, 1_217_633, 1_217_603, insn));
    writes.push(change);
    writes.push(frames(1_217_603, 1_217_603));
    let at = |addr| Moved {
        addr,
        ty: WatchValueType::I32,
        now: 1_217_633.0,
    };
    let game = Game {
        report: items(),
        writes: writes.clone(),
        moved: Some((3, vec![at(copy), at(real)])),
        ..Game::default()
    };
    *lab.game.lock().unwrap() = game;
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert_eq!(out.finds.len(), 1, "{:?}", lab.said);
    let find = &out.finds[0];
    assert_eq!(find.writer.insn_rva, format!("0x{insn:X}"), "{find:?}");
    assert!(!find.writer.refreshes);
    assert!(find.others[0].refreshes, "{find:?}");
    assert_eq!(find.not_promoted, None);

    // With nothing else that changed, the copy is all there is to report.
    let mut lab = Lab::new(&ADD, Game::default());
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes,
        moved: Some((3, vec![at(copy)])),
        ..Game::default()
    };
    let out = lab.run(&params(&[]), false).unwrap();
    assert_eq!(out.finds[0].writer.insn_rva, "0x7777");
    assert!(out.finds[0].writer.refreshes);
    assert!(sentence(&out.finds[0]).contains("only keeps a copy"));
}

#[test]
fn the_code_that_changed_the_number_first_comes_first() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    // The likelier place follows the other: a highest number kept beside the present one.
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![vec![
            (COPY, 1_217_663, 1_217_700, insn),
            (ITEM + 0x130, 1_217_663, 1_217_700, 0x7777),
        ]],
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    let find = &out.finds[0];
    assert_eq!(find.writer.insn_rva, format!("0x{insn:X}"));
    assert_eq!(find.others[0].insn_rva, "0x7777");
    assert!(find.promoted.is_some(), "{find:?}");
}

#[test]
fn a_copy_is_reported_when_the_number_never_changes_again() {
    let copy = ITEM + 0x130;
    let real = 0x4_0000_0130;
    let mut lab = Lab::new(&ADD, Game::default());
    let mut frames = vec![(copy, 1_217_633, 1_217_633, 0x7777); 10];
    frames[0].1 = 1_217_663;
    let at = |addr| Moved {
        addr,
        ty: WatchValueType::I32,
        now: 1_217_633.0,
    };
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![frames],
        moved: Some((0, vec![at(copy), at(real)])),
        ..Game::default()
    };
    let out = lab.run(&params(&[]), false).unwrap();
    assert_eq!(out.finds.len(), 1, "{:?}", lab.said);
    assert!(out.finds[0].writer.refreshes);
    assert!(out.not_found.iter().all(|n| n.mark != "money"));
}

#[test]
fn a_change_that_no_watchpoint_saw_is_asked_for_once_more() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    let mut writes = vec![PLAYING; 21];
    writes[20] = vec![(ITEM + 0x130, 1_217_633, 1_217_603, insn)];
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes,
        // It changed between the search and the watch.
        moved: Some((
            0,
            vec![Moved {
                addr: ITEM + 0x130,
                ty: WatchValueType::I32,
                now: 1_217_633.0,
            }],
        )),
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert_eq!(out.finds[0].writer.to, 1_217_603.0);
    let asked = lab.said.iter().filter(|l| l.contains("before it could be"));
    assert_eq!(asked.count(), 1, "{:?}", lab.said);
}

#[test]
fn a_place_that_is_written_too_often_makes_room_for_the_next() {
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    let mut writes = vec![PLAYING; 5];
    writes[4] = vec![(COPY, 1_217_663, 1_217_633, insn)];
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes,
        busy: Some(ITEM + 0x130),
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert_eq!(out.finds.len(), 1, "{:?}", lab.said);
    assert_eq!(lab.game.lock().unwrap().armed, [(COPY, 4)]);
}

#[test]
fn a_change_by_other_code_than_the_games_is_told_apart_from_none() {
    let mut lab = Lab::new(
        &ADD,
        Game {
            report: items(),
            moved: Some((
                0,
                vec![Moved {
                    addr: ITEM + 0x130,
                    ty: WatchValueType::I32,
                    now: 1_217_633.0,
                }],
            )),
            ..Game::default()
        },
    );
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    assert!(out.finds.is_empty());
    assert!(out.not_found[0]
        .why
        .contains("no code in the game's main module"));
}

#[test]
fn code_that_runs_on_every_frame_comes_last_even_when_it_was_first() {
    // Health that grows back a little on every frame, and then a hit.
    let mut lab = Lab::new(&ADD, Game::default());
    let insn = lab.insn;
    let place = ITEM + 0x130;
    let mut writes = vec![(place, 1_217_663, 1_217_663, 0x7777); 12];
    writes[3] = (place, 1_217_660, 1_217_663, 0x7777);
    writes.push((place, 1_217_663, 1_217_603, insn));
    *lab.game.lock().unwrap() = Game {
        report: items(),
        writes: vec![writes],
        ..Game::default()
    };
    let out = lab.run(&params(&[("money", "rpg.money")]), true).unwrap();
    let find = &out.finds[0];
    assert_eq!(find.writer.insn_rva, format!("0x{insn:X}"));
    assert_eq!(find.others[0].insn_rva, "0x7777");
}
