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

#[test]
fn pressure_and_an_interrupted_checkpoint_leave_a_recoverable_session() {
    let dir = tempfile::tempdir().unwrap();
    let checkpoint = dir.path().join("memory.bin");
    let mut keeper = Keeper::default();
    keeper.most = Some(CHUNK as u64);
    let game = Game::new();
    let (_, stats) = keeper.look(
        &game,
        &[],
        &Pace {
            now: &|| 0,
            over: Duration::ZERO,
            threads: 1,
            glance: None,
            stop: &|| false,
        },
    );
    assert!(stats.left_out > 0);
    keeper.checkpoint(&checkpoint).unwrap();
    let last = std::fs::read(&checkpoint).unwrap();
    let low = keeper
        .checkpoint_with_space(&checkpoint, Some(keeper.checkpoint_space() - 1))
        .unwrap_err();
    assert_eq!(low.kind(), std::io::ErrorKind::StorageFull);
    assert_eq!(std::fs::read(&checkpoint).unwrap(), last);
    assert!(!checkpoint.with_extension("part").exists());
    // A failed staging write must not truncate the only recoverable file.
    let scratch = dir.path().join("memory.part");
    std::fs::create_dir(&scratch).unwrap();
    assert!(keeper.checkpoint(&checkpoint).is_err());
    assert_eq!(std::fs::read(&checkpoint).unwrap(), last);
    Saved::open(&checkpoint).unwrap();
    std::fs::remove_dir(&scratch).unwrap();
    std::fs::write(&scratch, b"interrupted").unwrap();
    keeper.checkpoint(&checkpoint).unwrap();
    assert_eq!(std::fs::read(&checkpoint).unwrap(), last);
}

#[test]
fn memory_cache_and_offload_replay_identical_pages_and_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut checkpoints = Vec::new();
    let mut changes = Vec::new();
    for (disk, compress) in [(false, false), (true, false), (true, true)] {
        let game = Game::new();
        let page = PAGE as u64;
        let images = [(BASE, BASE + 3 * page)];
        let mut keeper = Keeper::default();
        keeper.compress_quiet = compress;
        if disk {
            keeper.offload_fixed(dir.path()).unwrap();
        }
        let mut observations = Vec::new();
        for step in 0..=LEARNS + 3 {
            let index = HEAP + 15 * page + 12;
            if step == LEARNS {
                game.put(index, &51_u32.to_le_bytes());
                game.put(BASE + 2 * page, &21_u32.to_le_bytes());
            }
            if step == LEARNS + 1 {
                game.put(index, &0_u32.to_le_bytes());
            }
            let (found, _) = keeper.look(
                &game,
                &images,
                &Pace {
                    now: &|| step * EVERY,
                    over: Duration::ZERO,
                    threads: 2,
                    glance: None,
                    stop: &|| false,
                },
            );
            observations.extend(found);
            // This chunk contains both a read-only page and a live page.
            assert_eq!(keeper.word(BASE + page + 0x40), Some(BASE));
            assert_eq!(keeper.word(BASE), None);
            assert_eq!(keeper.word(HEAP), Some(0));
            let (ram, scratch) = keeper.payload_bytes();
            let live = u64::from(step >= LEARNS) + u64::from(step == LEARNS);
            assert_eq!(
                ram + keeper.compressed_savings(),
                (live + u64::from(!disk)) * page
            );
            assert_eq!(scratch, u64::from(disk) * page);
            assert!(!keeper.offload_fallback());
        }
        assert!(keeper.offload_fixed(dir.path()).is_err());
        assert_eq!(keeper.word(BASE + 2 * page - 4), Some(21_u64 << 32));
        assert_eq!(keeper.compressed_savings() > 0, compress);
        let file = dir.path().join(format!("checkpoint-{disk}-{compress}"));
        keeper.save(&file).unwrap();
        keeper.save(&file).unwrap();
        drop(keeper);
        let saved = Saved::open(&file).unwrap();
        for r in game.regions().iter().filter(|r| !r.executable) {
            let mut expected = vec![0; r.len as usize];
            let mut actual = expected.clone();
            assert!(game.read(r.start, &mut expected));
            assert!(saved.read(r.start, &mut actual));
            assert_eq!(actual, expected);
        }
        assert!(!saved.read(BASE, &mut [0; 8]));
        assert_eq!(observations.iter().map(|v| v.words.len()).sum::<usize>(), 3);
        changes.push(observations);
        checkpoints.push(std::fs::read(file).unwrap());
    }
    assert_eq!(checkpoints[0], checkpoints[1]);
    assert_eq!(checkpoints[0], checkpoints[2]);
    assert_eq!(changes[0], changes[1]);
    assert_eq!(changes[0], changes[2]);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
}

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
        glance: None,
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
        r#"{"t_ms": 1, "id": "a", "shows": "12:75"}"#,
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

/// Milliseconds between two looks at the shooter.
const SLOW: u32 = 2000;
/// Where the program keeps the hour, and the minute behind it.
const CLOCK: u64 = BASE + 2 * PAGE as u64 + 0x208;
const THINGS: u64 = 12;

/// Something that the player has: a table and how many there are.
fn thing(n: u64) -> u64 {
    HEAP + 0xA000 + n * 0x60
}

/// A shooter with a clock, a gun, a list of everything that the player has and attributes that
/// never change. The game keeps the rounds that are loaded, and all rounds together, but not
/// those in reserve.
fn shoot(folder: &std::path::Path) -> (Session, Vec<Note>) {
    let game = Game::new();
    let table = BASE + PAGE as u64 + 0x40;
    let list = HEAP + 0x9000;
    let gun = HEAP + 0x7000;
    game.put(BASE + 2 * PAGE as u64 + 0x18, &list.to_le_bytes());
    game.put(BASE + 2 * PAGE as u64 + 0x20, &gun.to_le_bytes());
    for n in 0..THINGS {
        game.put(list + n * 8, &thing(n).to_le_bytes());
        game.put(thing(n), &table.to_le_bytes());
        game.put(thing(n) + 0x18, &(n as i32 * 3 + 1).to_le_bytes());
    }
    // Strength, wits and speed, one byte each. The numbers are elsewhere too.
    game.put(gun + 0x41, &[18, 7, 13]);
    for (i, n) in [7, 13, 18, 13, 7, 18].into_iter().enumerate() {
        game.put(HEAP + 0x1000 + i as u64 * 0x900, &[n]);
    }
    // A table that counts up has all numbers.
    for n in 0..64_i32 {
        game.put(HEAP + 0x4000 + n as u64 * 4, &n.to_le_bytes());
    }
    // So does a curve, in decimals.
    for n in 0..64 {
        let step = 2_f64.powf(f64::from(n) / 12.0);
        game.put(HEAP + 0x4800 + n as u64 * 8, &step.to_le_bytes());
    }
    let time = AtomicU32::new(0);
    let now = || time.load(Ordering::Relaxed);
    let pace = Pace {
        now: &now,
        over: Duration::ZERO,
        threads: 1,
        glance: None,
        stop: &|| false,
    };
    let mut keeper = Keeper::default();
    let mut changes = Writer::create(&folder.join(files::CHANGES)).unwrap();
    let images = [(BASE, BASE + 3 * PAGE as u64)];
    let mut session = Session {
        schema: PLAY_SCHEMA.into(),
        build: "b".into(),
        base: BASE,
        start: 1,
        from_ms: LEARNS * SLOW,
        every_ms: SLOW,
        ..Session::default()
    };
    let (mut loaded, mut total, mut shots) = (6_i32, 40_i32, 100_i32);
    let mut notes = Vec::new();
    for look in 0..150_u32 {
        let t = look * SLOW;
        time.store(t, Ordering::Relaxed);
        if look > LEARNS && look % 7 == 3 {
            loaded -= 1;
            total -= 1;
            shots += 1;
        } else if loaded == 0 || look == 70 {
            loaded = total.min(6);
        }
        // It is 12:50 at the start, and every look is a minute.
        let minutes = 12 * 60 + 50 + look as i32;
        game.put(CLOCK, &(minutes / 60).to_le_bytes());
        game.put(CLOCK + 4, &(minutes % 60).to_le_bytes());
        game.put(gun + 0x10, &loaded.to_le_bytes());
        game.put(gun + 0x30, &shots.to_le_bytes());
        game.put(thing(5) + 0x18, &total.to_le_bytes());
        // What the screen is drawn from has all of its numbers side by side, but not for long.
        let drawn = [loaded, total - loaded, 18, 7, 13, minutes % 60];
        for (i, n) in drawn.into_iter().enumerate() {
            let n = if look % 40 > 25 { 900 + look as i32 } else { n };
            game.put(HEAP + 0x5000 + i as u64 * 4, &n.to_le_bytes());
        }
        let learned = keeper.has_learned();
        let (found, look_is) = keeper.look(&game, &images, &pace);
        if learned {
            changes.look(&found).unwrap();
        }
        session.changes += look_is.changes;
        session.ms = t;
        if look > LEARNS && look % 11 == 1 {
            let mut told = |id: &str, shows: String| {
                notes.push(Note {
                    t_ms: t,
                    id: Some(id.into()),
                    shows: Some(shows),
                    ..Note::default()
                });
            };
            told("gun.loaded", loaded.to_string());
            told("gun.reserve", (total - loaded).to_string());
            if look % 3 == 0 {
                // Twelve hours, as on many screens.
                let hour = (minutes / 60 + 11) % 12 + 1;
                told("world.clock", format!("{hour}:{:02}", minutes % 60));
            }
        }
    }
    for (id, shows) in [("wits", "7"), ("speed", "13"), ("strength", "18")] {
        notes.push(Note {
            t_ms: 200_000,
            id: Some(format!("hero.{id}")),
            shows: Some(shows.into()),
            ..Note::default()
        });
    }
    keeper.save(&folder.join(files::MEMORY)).unwrap();
    session.memory_ms = Some(session.ms);
    (session, notes)
}

#[test]
fn what_a_screen_shows_together_is_found_together() {
    let folder = tempfile::tempdir().unwrap();
    let (session, notes) = shoot(folder.path());
    let sizes = Default::default();
    let found = learn(folder.path(), &session, &notes, None, &sizes, &|_| {}).unwrap();
    let first = |id: &str| {
        let spot = &found.values[id].spots[0];
        let steps = spot.steps.clone().unwrap_or_default();
        (spot.global.unwrap(), steps, spot.offset)
    };
    let data = 2 * PAGE as u64;
    assert_eq!(first("gun.loaded"), (data + 0x20, vec![], 0x10));
    // Three numbers that never changed, and that are in other places too.
    for (i, id) in ["hero.strength", "hero.wits", "hero.speed"]
        .iter()
        .enumerate()
    {
        assert_eq!(first(id), (data + 0x20, vec![], 0x41 + i as u32), "{id}");
    }

    // The hour, and the minute behind it.
    let clock = &found.values["world.clock"].spots[0];
    assert_eq!(clock.global, Some(CLOCK - BASE));
    assert!(clock.minutes_behind);

    // The rounds in reserve are nowhere, but all of them together are, in a list.
    let total = "gun.loaded + gun.reserve";
    assert_eq!(first(total), (data + 0x18, vec![5 * 8], 0x18));
    let lists = &found.values[total].lists;
    assert_eq!((lists.len(), lists[0].which), (1, 0));
    let entries = &lists[0].entries;
    assert_eq!(entries.len() as u64, THINGS);
    assert_eq!((entries[2].step, entries[2].number), (16, Some(7.0)));
    assert!(!found.values.contains_key("gun.loaded - gun.reserve"));

    // Nobody noted a shot, and still the count of shots goes along with the rounds.
    let shot = (found.happened.iter()).find(|h| h.what == "gun.loaded goes down");
    let shot = shot.unwrap();
    assert_eq!(shot.by.as_deref(), Some("gun.loaded"));
    let counts = shot.places.iter().find(|p| p.at == HEAP + 0x7030).unwrap();
    assert_eq!((counts.along, counts.other), (shot.times, 0));
}

/// Somebody opens the character, waits for half a minute, and is hurt and well again while no
/// picture is taken. All pictures show the same, and still the health is what it was.
#[test]
fn a_page_that_is_noted_several_times_is_found_together() {
    const PAGE_SHOWS: [(&str, i32); 6] = [
        ("health", 27),
        ("magic", 11),
        ("strength", 20),
        ("wits", 15),
        ("speed", 9),
        ("gold", 43),
    ];
    let folder = tempfile::tempdir().unwrap();
    let game = Game::new();
    // The character, and a copy of it for the screen that nothing ever changes.
    let (hero, copy) = (HEAP + 0x7000, HEAP + 0x9000);
    game.put(BASE + 2 * PAGE as u64 + 0x18, &hero.to_le_bytes());
    game.put(BASE + 2 * PAGE as u64 + 0x20, &copy.to_le_bytes());
    for (i, (_, n)) in PAGE_SHOWS.iter().enumerate() {
        for at in [hero, copy] {
            game.put(at + 0x10 + i as u64 * 4, &n.to_le_bytes());
        }
        // Each number is in other places too.
        for k in 0..8 {
            let alone = HEAP + 0x1000 + (k * 6 + i as u64) * 0x204;
            game.put(alone, &n.to_le_bytes());
        }
    }
    let time = AtomicU32::new(0);
    let pace = Pace {
        now: &|| time.load(Ordering::Relaxed),
        over: Duration::ZERO,
        threads: 1,
        glance: None,
        stop: &|| false,
    };
    let mut keeper = Keeper::default();
    let mut changes = Writer::create(&folder.path().join(files::CHANGES)).unwrap();
    let images = [(BASE, BASE + 3 * PAGE as u64)];
    let mut session = Session {
        schema: PLAY_SCHEMA.into(),
        build: "b".into(),
        base: BASE,
        start: 1,
        from_ms: LEARNS * SLOW,
        every_ms: SLOW,
        ..Session::default()
    };
    let mut notes = Vec::new();
    for look in 0..LEARNS + 20 {
        let t = look * SLOW;
        time.store(t, Ordering::Relaxed);
        let health = match look - look.min(LEARNS) {
            6 => 20_i32,
            7 => 22,
            _ => 27,
        };
        game.put(hero + 0x10, &health.to_le_bytes());
        let learned = keeper.has_learned();
        let (found, look_is) = keeper.look(&game, &images, &pace);
        if learned {
            changes.look(&found).unwrap();
        }
        session.changes += look_is.changes;
        session.ms = t;
        if [3, 10, 13, 18].contains(&(look - look.min(LEARNS))) {
            notes.extend(PAGE_SHOWS.iter().map(|(id, n)| Note {
                t_ms: t,
                id: Some(format!("hero.{id}")),
                shows: Some(n.to_string()),
                ..Note::default()
            }));
        }
    }
    keeper.save(&folder.path().join(files::MEMORY)).unwrap();
    session.memory_ms = Some(session.ms);
    let sizes = Default::default();
    let found = learn(folder.path(), &session, &notes, None, &sizes, &|_| {}).unwrap();
    for (i, (id, _)) in PAGE_SHOWS.iter().enumerate() {
        let value = &found.values[&format!("hero.{id}")];
        let first = value.spots.iter().take(2);
        let first: Vec<_> = first.map(|s| (s.global.unwrap(), s.offset)).collect();
        for global in [0x18, 0x20] {
            let right = (2 * PAGE as u64 + global, 0x10 + i as u32 * 4);
            assert!(first.contains(&right), "{id}: {first:x?}");
        }
    }
}

/// A game whose rounds change while a look goes on.
struct Fast {
    game: Game,
    samples: Mutex<usize>,
    finished: std::sync::Condvar,
}

const ROUNDS: u64 = HEAP + 0x7010;
// Quiet, two shots, then a reload. The sweep alone sees the same value at both ends.
const BURST: [u32; 6] = [5, 5, 5, 4, 3, 5];

impl Source for Fast {
    fn regions(&self) -> &[Region] {
        self.game.regions()
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        if (address..address + into.len() as u64).contains(&ROUNDS) {
            let mut samples = self.samples.lock().unwrap();
            if into.len() == PAGE {
                // Only the quick reader requests this page on its own.
                if let Some(rounds) = BURST.get(*samples) {
                    self.game.put(ROUNDS, &rounds.to_le_bytes());
                    *samples += 1;
                    if *samples == BURST.len() {
                        self.finished.notify_one();
                    }
                }
            } else {
                // Keep the ordinary sweep open until the quick reader has seen the burst.
                // The timeout only guards against a missing reader on a regression.
                let (count, _) = self
                    .finished
                    .wait_timeout_while(samples, Duration::from_secs(10), |n| *n < BURST.len())
                    .unwrap();
                assert_eq!(*count, BURST.len(), "quick reader did not finish");
            }
        }
        self.game.read(address, into)
    }

    fn modules(&self) -> &[u64] {
        self.game.modules()
    }

    fn thread(&self) -> u64 {
        0
    }
}

#[test]
fn numbers_that_change_are_looked_at_in_between() {
    let mut fast = Fast {
        game: Game::new(),
        samples: Mutex::new(0),
        finished: std::sync::Condvar::new(),
    };
    let time = AtomicU32::new(0);
    let pace = Pace {
        now: &|| time.fetch_add(1, Ordering::Relaxed),
        over: Duration::ZERO,
        threads: 1,
        glance: Some(Duration::from_millis(1)),
        stop: &|| false,
    };
    let images = [(BASE, BASE + 3 * PAGE as u64)];
    let mut keeper = Keeper::default();
    // Learn a quiet page, then make it eligible for quick reads.
    fast.game.put(ROUNDS, &6_u32.to_le_bytes());
    for _ in 0..LEARNS {
        keeper.look(&fast.game, &images, &pace);
    }
    fast.game.put(ROUNDS, &5_u32.to_le_bytes());
    keeper.look(&fast.game, &images, &pace);

    let mut last = 0;
    for _ in 0..13 {
        *fast.samples.get_mut().unwrap() = 0;
        let (found, told) = keeper.look(&fast, &images, &pace);
        assert_eq!(told.quick.0, 1);
        assert!(told.quick.1 as usize >= BURST.len(), "{told:?}");
        let mut seen = Vec::new();
        for c in found {
            for (index, before, after) in c.words {
                if c.chunk + u64::from(index) * 4 == ROUNDS {
                    assert!(last <= c.after && c.before <= c.after);
                    last = c.after;
                    seen.push((before, after));
                }
            }
        }
        assert_eq!(seen, [(5, 4), (4, 3), (3, 5)]);
    }
}
