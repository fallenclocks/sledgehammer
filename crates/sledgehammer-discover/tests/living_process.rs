//! Runs `living-world` on a real running process: this test program, started a second time as
//! a game with families in it.
#![cfg(windows)]

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use sledgehammer_discover::living::map::Map;
use sledgehammer_discover::living::ties::Sort;

/// Set for the second start, which is the game.
const GAME: &str = "SLEDGEHAMMER_TOY_WORLD";
const ADULTS: usize = 200;
const PEOPLE: usize = 600;

/// A list as a C++ program keeps it: where it starts and ends, and where its room ends.
#[repr(C)]
struct List([u64; 3]);

#[repr(C)]
struct Person {
    id: u32,
    sex: u32,
    family: List,
    spouse: u32,
    mood: AtomicU32,
}

#[repr(C)]
struct Tie {
    table: u64,
    id: u32,
}

extern "C" fn describe() -> u32 {
    std::hint::black_box(1)
}

extern "C" fn end() -> u32 {
    std::hint::black_box(2)
}

/// What a class with virtual functions has in the program.
static PARENT: [extern "C" fn() -> u32; 3] = [describe, end, describe];
static CHILD: [extern "C" fn() -> u32; 3] = [end, describe, end];

fn address<T: ?Sized>(thing: &T) -> u64 {
    std::ptr::from_ref(thing).cast::<()>() as u64
}

fn list<T>(things: &[&'static T]) -> List {
    let all: Vec<u64> = things.iter().map(|t| address(*t)).collect();
    let all: &'static [u64] = Vec::leak(all);
    let start = address(all);
    let end = start + size_of_val(all) as u64;
    List([start, end, end])
}

/// The game. Moods change until its input is closed.
#[test]
fn toy_world() {
    if std::env::var_os(GAME).is_none() {
        return;
    }
    // Numbers without gaps, in no order: 601 is prime.
    let id = |i: usize| ((i + 1) * 263 % (PEOPLE + 1)) as u32;
    let mut people: Vec<&'static Person> = Vec::new();
    for i in 0..PEOPLE {
        let family: Vec<(u64, usize)> = if i < ADULTS {
            (0..4)
                .map(|c| (address(&CHILD), ADULTS + i / 2 * 4 + c))
                .collect()
        } else {
            let couple = (i - ADULTS) / 4 * 2;
            (0..2).map(|p| (address(&PARENT), couple + p)).collect()
        };
        let ties: Vec<&'static Tie> = family
            .into_iter()
            .map(|(table, other)| {
                &*Box::leak(Box::new(Tie {
                    table,
                    id: id(other),
                }))
            })
            .collect();
        people.push(Box::leak(Box::new(Person {
            id: id(i),
            sex: (i % 2) as u32,
            family: list(&ties),
            spouse: if i < ADULTS { id(i ^ 1) } else { u32::MAX },
            mood: AtomicU32::new(100 + i as u32 % 37),
        })));
    }
    let all: &'static List = Box::leak(Box::new(list(&people)));
    println!("\nready {}", all.0[0]);

    std::thread::spawn(move || loop {
        for (i, person) in people.iter().enumerate() {
            person.mood.fetch_add(1 + i as u32 % 5, Ordering::Relaxed);
        }
        std::thread::sleep(Duration::from_millis(100));
    });
    for _ in std::io::stdin().lines() {}
}

#[test]
fn a_running_world_shows_its_families_and_is_left_alone() {
    let mut game = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "toy_world", "--nocapture", "--test-threads=1"])
        .env(GAME, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(game.stdout.take().unwrap()).lines();
    assert!(lines.any(|l| l.unwrap().starts_with("ready ")), "it ended");

    let folder = std::env::temp_dir().join(format!("living-world-{}", game.id()));
    std::fs::create_dir_all(&folder).unwrap();
    for how in ["clone", "pause", "live", "data"] {
        let out = folder.join(format!("{how}.json"));
        let run = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .args(["living-world", "--pid", &game.id().to_string()])
            .args(["--copies", "2", "--gap", "1"])
            .args(match how {
                "data" => vec!["--data-only"],
                how => vec!["--copy", how],
            })
            .arg("--out")
            .arg(&out)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stderr);
        assert!(run.status.success(), "{how}: {said}");
        let map: Map = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        assert_eq!((map.copied_by.as_str(), map.moments.len()), (how, 2));
        let shown = map.summary();
        assert_eq!(map.societies.len(), 1, "{how}: {shown}");
        let people = map.societies[0];
        let kind = &map.kinds[people];
        assert_eq!(kind.members, PEOPLE, "{how}: {shown}");
        for sort in [Sort::Partner, Sort::Up, Sort::Down] {
            let mut own = kind.ties.iter().filter(|t| t.to == people);
            assert!(own.any(|t| t.sort == sort), "{how}: no {sort:?}: {shown}");
        }
        let mood = std::mem::offset_of!(Person, mood) as u32;
        let mood = kind.fields.iter().find(|f| f.offset == mood).unwrap();
        assert!(mood.changes > 0.9, "{how}: {mood:?}");
        assert!(game.try_wait().unwrap().is_none(), "the game ended");
    }
    drop(game.stdin.take());
    assert!(game.wait().unwrap().success());
    std::fs::remove_dir_all(&folder).unwrap();
}
