//! The player is one of many people, and nothing in the map leads to that one alone.

use std::collections::BTreeMap;

use serde_json::json;
use sledgehammer_emu::frozen::{Region, Source};
use sledgehammer_scan::testing::{PeBuilder, SCN_DATA};
use sledgehammer_scan::PeImage;

use super::ids::{make, Sources, Trust};
use super::join::Known;
use super::numbers::{Found, Numbers, Shown, Where};
use super::traces::{join, Moved, Sizes, Trace, Walk};
use super::{Answers, Wanted};
use crate::living::trace::{Does, Eyes};
use crate::living::Moment;

const PROGRAM: u64 = 0x1_4000_0000;
const HEAP: u64 = 0x2_0000_0000;
/// The program's data that never changes, and the part that it writes.
const FIXED: u64 = 0x1000;
const DATA: u64 = 0x2000;
const END: u64 = 0x3000;
/// Globals: the way to the player's purse, to the player, and to something that happens to be
/// made just in front of both.
const PURSES: u64 = DATA + 0x40;
const PLAYER: u64 = DATA + 0x80;
const CHANCE: u64 = DATA + 0xC0;

struct Game {
    regions: Vec<Region>,
    program: Vec<u8>,
    heap: Vec<u8>,
    next: usize,
}

impl Source for Game {
    fn regions(&self) -> &[Region] {
        &self.regions
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        for (start, bytes) in [(PROGRAM, &self.program), (HEAP, &self.heap)] {
            let from = address.checked_sub(start).map(|at| at as usize);
            if let Some(from) = from.and_then(|at| bytes.get(at..at.checked_add(into.len())?)) {
                into.copy_from_slice(from);
                return true;
            }
        }
        false
    }

    fn modules(&self) -> &[u64] {
        &[PROGRAM]
    }

    fn thread(&self) -> u64 {
        0
    }
}

impl Game {
    fn make(&mut self, size: usize) -> u64 {
        let at = self.next;
        self.next += size;
        HEAP + at as u64
    }

    fn put<const N: usize>(&mut self, at: u64, bytes: [u8; N]) {
        let (all, at) = match at.checked_sub(HEAP) {
            Some(at) => (&mut self.heap, at),
            None => (&mut self.program, at - PROGRAM),
        };
        all[at as usize..at as usize + N].copy_from_slice(&bytes);
    }

    fn place(&mut self, at: u64, x: f32, y: f32) {
        for (i, v) in [x, y, 30.0].into_iter().enumerate() {
            self.put(at + i as u64 * 4, v.to_le_bytes());
        }
    }
}

/// The game in one of its starts, after so many seconds. The player went `walked` metres and
/// has so many cents.
fn game(start: usize, seconds: f32, walked: f32, cents: i32) -> Game {
    let region = |from: u64, to: u64, writable, private| Region {
        start: from,
        len: to - from,
        writable,
        executable: false,
        private,
    };
    let mut g = Game {
        regions: vec![
            region(PROGRAM + FIXED, PROGRAM + DATA, false, false),
            region(PROGRAM + DATA, PROGRAM + END, true, false),
            region(HEAP, HEAP + 0x10_0000, true, true),
        ],
        program: vec![0; END as usize],
        heap: vec![0; 0x10_0000],
        next: 0x4000 * start,
    };
    let table = |n: u64| (PROGRAM + FIXED + n * 0x40).to_le_bytes();
    let (hub, crowd) = (g.make(0x100), g.make(0x100));
    g.put(PROGRAM + PURSES, hub.to_le_bytes());
    g.put(PROGRAM + PLAYER, crowd.to_le_bytes());
    // Which of the many is the player is another one in each start.
    let me = 40 + 37 * start;
    for i in 0..124 {
        // Beside the player in the first start only.
        if i == me && start == 1 {
            let chance = g.make(0x20);
            g.put(PROGRAM + CHANCE, chance.to_le_bytes());
        }
        let purse = g.make(0x20);
        let has = if i == me { cents } else { 0 };
        g.put(purse + 0x10, has.to_le_bytes());
        let person = g.make(0xA0);
        g.put(person, table(1));
        g.put(person + 0x28, purse.to_le_bytes());
        let (x, y) = (i as f32 * 20.0 - 900.0, 300.0 + i as f32);
        // Some walk all the time.
        let by = match i {
            _ if i == me => walked,
            _ if i % 10 == 0 => seconds * 1.4,
            _ => 0.0,
        };
        for at in [0x40, 0x80] {
            g.place(person + at, x + by * 0.8, y + by * 0.6);
        }
        if i == me {
            g.put(hub + 0x30, person.to_le_bytes());
            g.put(crowd + 0x18, person.to_le_bytes());
        }
    }
    if start != 1 {
        let chance = g.make(0x4000);
        g.put(PROGRAM + CHANCE, chance.to_le_bytes());
    }
    g
}

fn moments(games: &[Game]) -> Vec<Moment<'_>> {
    let image = [(PROGRAM, PROGRAM + END)];
    (games.iter())
        .map(|g| Moment::with_images(g, &image))
        .collect()
}

/// Five looks, a second apart each. The player walks or stands meanwhile.
fn looks(start: usize, from: f32, far: f32, does: Does) -> Vec<Game> {
    let pace = if does == Does::Walks { 1.5 } else { 0.0 };
    (0..6)
        .map(|i| i as f32)
        .map(|i| game(start, from + i, far + i * pace, 4125))
        .collect()
}

fn look(walk: &mut Walk, start: u32, from: f32, far: f32, does: Does) -> Result<Moved, String> {
    let games = looks(start as usize, from, far, does);
    let moments = moments(&games);
    let eyes = Eyes::copies(&moments, &[1.0; 5]);
    walk.look(&eyes, PROGRAM, start.into(), does, &Sizes::new())
}

fn wanted() -> Wanted {
    let wanted: Wanted = serde_json::from_value(json!({
        "schema": "sledgehammer.wanted/1", "game": "test",
        "things": { "player": { "about": "The player", "words": ["player"], "one": true,
            "moves": true, "root": "world.player" } },
        "values": { "player.gold": { "about": "Gold", "of": "player", "words": ["gold"],
            "item": "test:gold" } },
        "functions": {},
    }))
    .unwrap();
    wanted.check().unwrap();
    wanted
}

fn made(answers: &Answers, numbers: Numbers, walk: Walk) -> super::ids::Made {
    let file = PeBuilder::new()
        .section(".data", SCN_DATA, vec![0; END as usize])
        .build_file();
    make(Sources {
        wanted: &wanted(),
        answers,
        known: &Known::new(Vec::new(), None),
        image: &PeImage::from_file_bytes(&file).unwrap(),
        classes: None,
        readable: false,
        other_starts: &[],
        on_screen: &BTreeMap::new(),
        numbers: &[("player.gold".to_owned(), numbers)].into(),
        walks: &[("player".to_owned(), walk)].into(),
    })
}

#[test]
fn the_player_is_who_walks_and_stands_on_demand() {
    let mut walk = Walk::default();
    assert!(look(&mut walk, 1, 0.0, 0.0, Does::Stands).is_err());
    // First everyone who walks, then only the one that stopped.
    let first = look(&mut walk, 1, 0.0, 0.0, Does::Walks);
    let Ok(Moved::Places(all, spot)) = first else {
        panic!("{first:?}");
    };
    assert!(all > 20 && spot == 2, "{all} {spot}");
    let then = look(&mut walk, 1, 5.0, 7.5, Does::Stands);
    assert_eq!(then, Ok(Moved::Places(2, 2)));
    let ways = look(&mut walk, 1, 20.0, 7.5, Does::Walks);
    assert!(matches!(ways, Ok(Moved::Ways(n)) if n >= 2), "{ways:?}");
    let right = |walk: &Walk| {
        (walk.ways.iter())
            .position(|w| (w.path.global, w.path.steps.as_slice()) == (PLAYER, &[0x18]))
    };
    assert!(right(&walk).is_some() && walk.best().is_none());
    assert_eq!(walk.ways[right(&walk).unwrap()].copies, 2);

    // The game is started again. What only stood beside the player is gone.
    let held = look(&mut walk, 2, 0.0, 0.0, Does::Walks);
    assert!(matches!(held, Ok(Moved::Held(n)) if n >= 1), "{held:?}");
    assert!(walk.best().is_none(), "standing was not seen in this start");
    look(&mut walk, 2, 5.0, 7.5, Does::Stands).unwrap();
    assert!(walk.best().is_some());
    assert!(right(&walk).is_some());
    assert!(walk.ways.iter().all(|w| w.path.global != CHANCE));

    let mut answers = Answers::new("b");
    let answer = format!(
        "{{ {}, \"why\": \"it walked\" }}",
        walk.ways[right(&walk).unwrap()].answer()
    );
    let answer = serde_json::from_str(&answer).unwrap();
    answers.things.insert("player".into(), answer);
    let made = made(&answers, Numbers::default(), walk);
    assert_eq!(made.roots["player"], (PLAYER, vec![0x18]));
    assert_eq!(made.proofs["world.player"].trust(), Trust::PlaceProven);
}

#[test]
fn an_amount_is_followed_through_all_memory_and_its_way_through_a_restart() {
    let known = Known::new(Vec::new(), None);
    let (mut numbers, mut trace) = (Numbers::default(), Trace::default());
    for (n, (text, cents)) in [("41.25", 4125), ("38.44", 3844)].into_iter().enumerate() {
        let games = [game(1, n as f32, 0.0, cents)];
        let moment = &moments(&games)[0];
        assert_eq!(trace.look(moment, text), Ok(Found::Left(1)));
        let ways = join(&mut numbers, &trace, moment, PROGRAM, &Sizes::new());
        assert_eq!(ways > 0, n == 1, "it has to change first");
    }
    assert!(numbers.best().is_none(), "a way can hold by chance");
    let is_right = |s: &super::numbers::Spot| {
        s.global == Some(PURSES)
            && s.steps.as_deref() == Some(&[0x30, 0x28])
            && (s.offset, s.divide) == (0x10, 100)
    };
    assert!(numbers.places.iter().any(is_right));
    assert!(numbers.places.iter().any(|s| s.global == Some(CHANCE)));

    let again = game(2, 0.0, 0.0, 3724);
    let word = |at: u64| {
        let mut bytes = [0; 8];
        again.read(at, &mut bytes).then_some(bytes)
    };
    let at = Where {
        roots: &[],
        program: &[],
        base: PROGRAM,
        word: &word,
        wait: None,
    };
    let left = numbers.look(&known, &at, "37.24").unwrap();
    assert!(matches!(left, Found::Left(n) if n >= 1));
    assert!(numbers.places.iter().all(|s| s.global != Some(CHANCE)));
    numbers.restarted = true;
    assert!(numbers.best().is_some());

    let spot = numbers.places.iter().find(|s| is_right(s)).unwrap();
    let mut answers = Answers::new("b");
    let answer = format!("{{ {}, \"why\": \"by the screen\" }}", spot.answer());
    let answer = serde_json::from_str(&answer).unwrap();
    answers.values.insert("player.gold".into(), answer);
    let made = made(&answers, numbers, Walk::default());
    let recipe = &made.table["gameplay"]["items"]["test:gold"];
    assert_eq!(
        recipe["object"],
        json!([
            "player.gold_root",
            "player.gold_root_way_1",
            "player.gold_root_way_2"
        ])
    );
    assert_eq!(
        (&recipe["field"], &recipe["divide"]),
        (&json!("player.gold"), &json!(100))
    );
    assert_eq!(made.proofs["player.gold"].trust(), Trust::Proven);
    assert_eq!(
        made.reads["player.gold"].value(PROGRAM, &word),
        Some(3724.0)
    );
    let shown = Shown::parse("37.24").unwrap();
    assert!(shown.fits(3724.0, 100, false));
}

#[test]
fn who_has_the_same_number_in_more_pools_is_the_one() {
    use super::traces::one_of;
    use crate::living::pools::Pool;
    use crate::living::trace::Walker;
    use crate::living::ways::Slots;
    let pool = |first: u64, step: u32| Pool {
        at: 0,
        first: HEAP + first,
        step,
        room: 50,
        slots: Slots {
            flags: 8,
            count: 16,
            free: 0x80,
        },
        things: (0..50)
            .map(|i| HEAP + first + i * u64::from(step))
            .collect(),
    };
    let pools = [
        pool(0x1000, 0x100),
        pool(0x1_0000, 0x200),
        pool(0x3_0000, 0x100),
    ];
    let at = |address: u64| Walker {
        address: HEAP + address,
        at: [100.0, 200.0, 30.0],
        speed: 1.0,
        by: [0.8, 0.6, 0.0],
    };
    // Four places in one pool, and three and one at the same number of two pools.
    let mut spot: Vec<Walker> = (0..4).map(|i| at(0x3_0000 + 7 * 0x100 + i * 16)).collect();
    spot.extend((0..3).map(|i| at(0x1_0000 + 29 * 0x200 + i * 16)));
    spot.push(at(0x1000 + 29 * 0x100 + 0x20));
    let mut game = game(1, 0.0, 0.0, 0);
    game.put(HEAP + 0x1_0000 + 29 * 0x200, 0x77_u64.to_le_bytes());
    let one = one_of(&moments(&[game])[0], &pools, &spot).unwrap();
    assert_eq!(one.table, 0x77);
}
