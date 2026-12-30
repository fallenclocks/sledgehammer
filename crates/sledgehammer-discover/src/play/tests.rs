use std::cell::Cell;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use sledgehammer_emu::frozen::{Region, Source};

use super::keeper::{Pace, LEARNS};
use super::learn::{learn, Learned};
use super::log::{Saved, Writer, CHUNK, PAGE};
use super::{files, Keeper, Note, Session, PLAY_SCHEMA};

const BASE: u64 = 0x1_4000_0000;
const HEAP: u64 = 0x2_0000_0000;
/// Milliseconds between two looks.
const EVERY: u32 = 1000;

/// A program with a page each of code, tables and data, and a heap.
struct Game {
    regions: Vec<Region>,
    modules: Vec<u64>,
    memory: Mutex<Vec<(u64, Vec<u8>)>>,
}

impl Game {
    fn new() -> Self {
        let page = PAGE as u64;
        let region = |start, len, writable, executable, private| Region {
            start,
            len,
            writable,
            executable,
            private,
        };
        let regions = vec![
            region(BASE, page, false, true, false),
            region(BASE + page, page, false, false, false),
            region(BASE + 2 * page, page, true, false, false),
            region(HEAP, 3 * CHUNK as u64 / 2, true, false, true),
        ];
        let memory = regions.iter().map(|r| (r.start, vec![0; r.len as usize]));
        let game = Self {
            memory: Mutex::new(memory.collect()),
            regions,
            modules: vec![BASE],
        };
        // The table of the people, whose first function is in the code.
        game.put(BASE + page + 0x40, &BASE.to_le_bytes());
        game
    }

    fn put(&self, at: u64, bytes: &[u8]) {
        let mut memory = self.memory.lock().unwrap();
        let (start, all) = memory
            .iter_mut()
            .find(|(start, all)| (*start..*start + all.len() as u64).contains(&at))
            .unwrap();
        let from = (at - *start) as usize;
        all[from..from + bytes.len()].copy_from_slice(bytes);
    }
}

impl Source for Game {
    fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let memory = self.memory.lock().unwrap();
        let end = address + into.len() as u64;
        let has =
            |(start, all): &&(u64, Vec<u8>)| *start <= address && end <= *start + all.len() as u64;
        let Some((start, all)) = memory.iter().find(has) else {
            return false;
        };
        let from = (address - start) as usize;
        into.copy_from_slice(&all[from..from + into.len()]);
        true
    }

    fn modules(&self) -> &[u64] {
        &self.modules
    }

    fn thread(&self) -> u64 {
        0
    }
}

const PEOPLE: u64 = 50;
const SIZE: u64 = 0x80;

/// A person: a table, an age, an opinion of the player and a mood that changes all the time.
fn person(n: u64) -> u64 {
    HEAP + 0x8000 + n * SIZE
}

/// Plays for a while and gives the folder of the session. `wallet` is where the wallet is, which
/// is another place in each start of the game.
fn play(folder: &std::path::Path, start: u64, wallet: u64) -> Session {
    let game = Game::new();
    let table = BASE + PAGE as u64 + 0x40;
    game.put(BASE + 2 * PAGE as u64 + 0x10, &(HEAP + 0x100).to_le_bytes());
    game.put(HEAP + 0x100 + 0x28, &wallet.to_le_bytes());
    game.put(wallet + 0xC, &417_i32.to_le_bytes());
    for n in 0..PEOPLE {
        game.put(person(n), &table.to_le_bytes());
        game.put(person(n) + 0x10, &(n as f32 - 20.0).to_le_bytes());
    }
    let time = AtomicU32::new(0);
    let now = || time.load(Ordering::Relaxed);
    let pace = Pace {
        now: &now,
        over: Duration::ZERO,
        threads: 2,
        stop: &|| false,
    };
    let mut keeper = Keeper::default();
    let mut changes = Writer::create(&folder.join(files::CHANGES)).unwrap();
    let images = [(BASE, BASE + 3 * PAGE as u64)];
    let mut session = Session {
        schema: PLAY_SCHEMA.into(),
        build: "b".into(),
        base: BASE,
        start,
        from_ms: LEARNS * EVERY,
        every_ms: EVERY,
        ..Session::default()
    };
    let count = Cell::new(0_i32);
    for second in 0..300_u32 {
        time.store(second * EVERY, Ordering::Relaxed);
        for n in 0..PEOPLE {
            game.put(person(n) + 0x14, &(second as f32 + n as f32).to_le_bytes());
        }
        // A place that changes now and then at other times than what counts.
        if second % 40 == 5 {
            game.put(HEAP + 0x3000, &second.to_le_bytes());
        }
        match second {
            50 => game.put(wallet + 0xC, &367_i32.to_le_bytes()),
            150 => game.put(wallet + 0xC, &402_i32.to_le_bytes()),
            // Another person is angry each time.
            100 | 180 | 260 => {
                let n = second as u64 / 7;
                game.put(person(n) + 0x10, &(-35.5_f32).to_le_bytes());
                count.set(count.get() + 1);
            }
            _ => {}
        }
        let learned = keeper.has_learned();
        let (found, look) = keeper.look(&game, &images, &pace);
        if learned {
            changes.look(&found).unwrap();
        }
        assert_eq!((look.dropped, look.left_out), (0, 0));
        session.changes += look.changes;
        session.ms = second * EVERY;
    }
    assert_eq!(count.get(), 3);
    keeper.save(&folder.join(files::MEMORY)).unwrap();
    session.memory_ms = Some(session.ms);
    session
}

fn note(line: &str) -> Note {
    serde_json::from_str(line).unwrap()
}

fn notes() -> Vec<Note> {
    vec![
        note(r#"{"t_ms": 30000, "id": "player.gold", "shows": "417"}"#),
        note(r#"{"t_ms": 45000, "until_ms": 55000, "id": "player.gold", "by": -50}"#),
        note(r#"{"t_ms": 200000, "id": "player.gold", "shows": "402"}"#),
        note(r#"{"t_ms": 98000, "until_ms": 103000, "what": "somebody gets angry"}"#),
        note(r#"{"t_ms": 178000, "until_ms": 183000, "what": "somebody gets angry"}"#),
        note(r#"{"t_ms": 258000, "until_ms": 263000, "what": "somebody gets angry"}"#),
    ]
}

fn learned(folder: &std::path::Path, session: &Session, earlier: Option<&Learned>) -> Learned {
    learn(
        folder,
        session,
        &notes(),
        earlier,
        &Default::default(),
        &|_| {},
    )
    .unwrap()
}

#[test]
fn normal_play_tells_where_the_gold_is_and_what_anger_changes() {
    let first = tempfile::tempdir().unwrap();
    let session = play(first.path(), 1, HEAP + 0x5000);
    let found = learned(first.path(), &session, None);
    let gold = &found.values["player.gold"];
    assert_eq!((gold.places, gold.held), (1, false));
    let spot = &gold.spots[0];
    assert_eq!(spot.global, Some(2 * PAGE as u64 + 0x10));
    assert_eq!(
        (spot.steps.as_deref(), spot.offset),
        (Some(&[0x28][..]), 0xC)
    );
    assert!(gold.numbers().best().is_none(), "one start is not enough");

    let angry = &found.happened[0];
    assert_eq!(angry.times, 3);
    let best = &angry.members[0];
    assert_eq!((best.table, best.offset), (PAGE as u64 + 0x40, 0x10));
    assert_eq!(
        (best.along, best.other, best.things),
        (3, 0, PEOPLE as usize)
    );
    assert_eq!(best.example.1, -35.5);
    assert_eq!(best.at, person(14));
    // The mood changes all the time, so it says nothing that it did so too.
    let mood = angry.members.iter().find(|m| m.offset == 0x14).unwrap();
    assert!(mood.along == 3 && mood.score < 0.0);

    let second = tempfile::tempdir().unwrap();
    let session = play(second.path(), 2, HEAP + 0x6200);
    let again = learned(second.path(), &session, Some(&found));
    let gold = &again.values["player.gold"];
    assert!(gold.held);
    assert_eq!(gold.spots, found.values["player.gold"].spots);
    assert!(gold.numbers().best().is_some());
    // What went along in both starts has the scores of both.
    let (one, two) = (&found.happened[0].members[0], &again.happened[0].members[0]);
    assert_eq!((one.table, one.offset), (two.table, two.offset));
    assert!(two.earlier == Some(one.score) && two.score > 1.5 * one.score);
}

#[test]
fn a_misread_number_is_told_and_does_not_spoil_the_rest() {
    let folder = tempfile::tempdir().unwrap();
    let session = play(folder.path(), 1, HEAP + 0x5000);
    let mut all: Vec<Note> = notes().into_iter().filter(|n| n.id.is_some()).collect();
    all.extend([60, 80, 170, 250].map(|s| Note {
        t_ms: s * 1000,
        id: Some("player.gold".into()),
        shows: Some(match s {
            60 | 80 => "367".into(),
            170 => "482".into(),
            _ => "402".into(),
        }),
        ..Note::default()
    }));
    let found = learn(
        folder.path(),
        &session,
        &all,
        None,
        &Default::default(),
        &|_| {},
    )
    .unwrap();
    let gold = &found.values["player.gold"];
    assert_eq!((gold.places, gold.wrong.as_slice()), (1, &[170_000][..]));
}

#[test]
fn a_saved_game_reads_like_the_running_one() {
    let folder = tempfile::tempdir().unwrap();
    play(folder.path(), 1, HEAP + 0x5000);
    let saved = Saved::open(&folder.path().join(files::MEMORY)).unwrap();
    let mut bytes = [0; 4];
    assert!(saved.read(HEAP + 0x500C, &mut bytes));
    assert_eq!(i32::from_le_bytes(bytes), 402);
    let mut across = vec![0; 64];
    assert!(saved.read(HEAP + CHUNK as u64 - 32, &mut across));
    // Neither code nor what the game does not have.
    assert!(!saved.read(BASE, &mut bytes));
    assert!(!saved.read(HEAP + 3 * CHUNK as u64 / 2 - 2, &mut bytes));
}

#[test]
fn a_recording_that_was_cut_off_can_be_read_to_there() {
    let folder = tempfile::tempdir().unwrap();
    play(folder.path(), 1, HEAP + 0x5000);
    let path = folder.path().join(files::CHANGES);
    let all = std::fs::read(&path).unwrap();
    let count = |path: &std::path::Path| {
        let mut n = 0;
        super::log::read(path, |c| n += c.words.len()).unwrap();
        n
    };
    let whole = count(&path);
    std::fs::write(&path, &all[..all.len() - 3]).unwrap();
    let cut = count(&path);
    assert!(cut > 0 && cut < whole, "{cut} of {whole}");
    std::fs::write(&path, b"something else").unwrap();
    assert!(super::log::read(&path, |_| {}).is_err());
}

#[test]
fn notes_say_one_thing() {
    for good in notes() {
        assert_eq!(good.check(), Ok(()));
    }
    for bad in [
        r#"{"t_ms": 1}"#,
        r#"{"t_ms": 1, "id": "player.gold"}"#,
        r#"{"t_ms": 1, "shows": "4"}"#,
        r#"{"t_ms": 1, "id": "a", "shows": "4", "by": 1}"#,
        r#"{"t_ms": 1, "id": "a", "shows": "12:30"}"#,
        r#"{"t_ms": 1, "id": "a", "what": "b"}"#,
        r#"{"t_ms": 9, "until_ms": 2, "what": "b"}"#,
        r#"{"t_ms": 9, "id": "a", "by": 0}"#,
    ] {
        assert!(note(bad).check().is_err(), "{bad}");
    }
}

#[test]
fn a_followed_value_marks_a_blow_and_not_the_healing() {
    use super::learn::jumped;
    use crate::living::names::ValueType::{F32, I32};
    assert!(jumped(F32, 257.67, 239.77));
    assert!(!jumped(F32, 239.77, 239.87));
    assert!(jumped(F32, 3.0, 0.0) && !jumped(F32, 0.0, 0.0));
    assert!(jumped(I32, 2511.0, 2486.0) && jumped(I32, 100_000.0, 99_999.0));
}

#[test]
fn a_number_that_moved_on_between_two_looks_still_counts() {
    let folder = tempfile::tempdir().unwrap();
    let session = play(folder.path(), 1, HEAP + 0x5000);
    let told = |t_ms: u32, shows: &str| Note {
        t_ms,
        id: Some("player.gold".into()),
        shows: Some(shows.into()),
        ..Note::default()
    };
    let mut notes = vec![
        told(30_000, "417"),
        told(100_000, "367"),
        told(200_000, "402"),
        // It fell from 417 to 367 bit by bit, and no look was in the middle of that.
        told(50_000, "390"),
    ];
    let mut learned = |more: Option<Note>| {
        notes.extend(more);
        let sizes = Default::default();
        let found = learn(folder.path(), &session, &notes, None, &sizes, &|_| {}).unwrap();
        let gold = &found.values["player.gold"];
        (gold.places, gold.passed, gold.wrong.len())
    };
    assert_eq!(learned(None), (1, 1, 0));
    // What it cannot have been is another matter.
    assert_eq!(learned(Some(told(230_000, "390"))), (1, 1, 1));
}

#[test]
fn a_number_that_did_not_change_after_the_restart_is_tried_too() {
    let first = tempfile::tempdir().unwrap();
    let session = play(first.path(), 1, HEAP + 0x5000);
    let found = learned(first.path(), &session, None);
    let told = |t_ms: u32, id: &str, shows: &str| Note {
        t_ms,
        id: Some(id.into()),
        shows: Some(shows.into()),
        ..Note::default()
    };
    let second = tempfile::tempdir().unwrap();
    let session = play(second.path(), 2, HEAP + 0x6200);
    // It stayed the same from here to the end, so nothing was written down after this.
    let again = |shows: &str| {
        let notes = [told(200_000, "player.gold", shows)];
        let sizes = Default::default();
        let out = learn(
            second.path(),
            &session,
            &notes,
            Some(&found),
            &sizes,
            &|_| {},
        );
        let gold = out.unwrap().values["player.gold"].clone();
        (gold.held, gold.fits_again, gold.spots.len())
    };
    // One number that is rare is enough for the few ways there are, another number is not.
    assert_eq!(again("402"), (true, false, 1));
    assert_eq!(again("403"), (false, false, 0));
}

#[test]
fn a_common_number_alone_proves_no_way() {
    let game = tempfile::tempdir().unwrap();
    let session = play(game.path(), 1, HEAP + 0x5000);
    let mut found = learned(game.path(), &session, None);
    found.start = 7;
    // The way leads to the table of another start's object, where a small number stands.
    let spot = &mut found.values.get_mut("player.gold").unwrap().spots[0];
    spot.offset = 0x10;
    let notes = [Note {
        t_ms: 200_000,
        id: Some("player.gold".into()),
        shows: Some("0".into()),
        ..Note::default()
    }];
    let sizes = Default::default();
    let out = learn(game.path(), &session, &notes, Some(&found), &sizes, &|_| {});
    let gold = &out.unwrap().values["player.gold"];
    assert_eq!((gold.held, gold.fits_again), (false, true));
    assert!(gold.numbers().best().is_none());
}
