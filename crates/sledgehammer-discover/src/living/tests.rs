//! A made-up world with families, homes and moods, in two versions of its program.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};

use sledgehammer_emu::frozen::effects::{Does, Effect, Effects};
use sledgehammer_emu::frozen::hunt::Passed;
use sledgehammer_emu::frozen::{Region, Source};
use sledgehammer_index::classes::{
    ArgumentReport, ClassReport, ClassesReport, Grade, MemberReport, MemberUser,
};

use super::carry::{by_numbers, carry, carry_told, carry_with, By, Carried, KindMoved};
use super::code::{chosen, classes, code, groups, Code, FromFile, Trust};
use super::map::{map, map_with_members, About, KindSeen, Map};
use super::names::{NamedKind, NamedValue, Names, ValueType, NAMES_SCHEMA};
use super::review::{review, Decision, Decisions, DECISIONS_SCHEMA};
use super::tables::Pairs;
use super::ties::Sort;
use super::values::Role;
use super::ways::{in_both, Length};
use super::{Looks, Moment};

pub(crate) const PROGRAM: u64 = 0x1_4000_0000;
const HEAP: u64 = 0x2_0000_0000;
const HEAP_LEN: usize = 0x20_0000;
const NOBODY: u32 = u32::MAX;
const ADULTS: usize = 200;
const PEOPLE: usize = 600;
const HOUSES: usize = 90;

/// Tables of the classes in the program.
const HOUSE: u64 = PROGRAM + 0x100;
const PARENT: u64 = PROGRAM + 0x180;
const CHILD: u64 = PROGRAM + 0x200;
/// Loose parts that a house can have.
const OWNER: u64 = PROGRAM + 0x280;
const LOCK: u64 = PROGRAM + 0x300;
const SIGN: u64 = PROGRAM + 0x380;
/// The class of the player, who is one of a kind.
const PLAYER: u64 = PROGRAM + 0x400;

/// Globals of the program, from its start.
pub(crate) const PLAYER_GLOBAL: u64 = 0x2040;
pub(crate) const PEOPLE_GLOBAL: u64 = 0x2100;

pub(crate) struct World {
    regions: Vec<Region>,
    heap: Vec<u8>,
    program: Vec<u8>,
}

impl Source for World {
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
        &[]
    }

    fn thread(&self) -> u64 {
        0
    }
}

/// Hands out numbers that look random and are the same in each run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % sides
    }

    fn shuffle<T>(&mut self, all: &mut [T]) {
        for i in (1..all.len()).rev() {
            all.swap(i, self.roll(i + 1));
        }
    }
}

struct Builder {
    heap: Vec<u8>,
    next: usize,
    dice: Dice,
}

impl Builder {
    fn make(&mut self, size: usize) -> u64 {
        self.next += 16 * self.dice.roll(3);
        let at = self.next;
        self.next += size.next_multiple_of(16);
        HEAP + at as u64
    }

    fn put(&mut self, at: u64, bytes: &[u8]) {
        let at = (at - HEAP) as usize;
        self.heap[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// A list as a program keeps it: its elements, and where they start and end.
    fn list(&mut self, at: u64, elements: &[u64]) {
        if elements.is_empty() {
            return;
        }
        let start = self.make(elements.len() * 8);
        for (i, e) in elements.iter().enumerate() {
            self.put(start + i as u64 * 8, &e.to_le_bytes());
        }
        let end = start + elements.len() as u64 * 8;
        for (i, word) in [start, end, end].into_iter().enumerate() {
            self.put(at + i as u64 * 8, &word.to_le_bytes());
        }
    }
}

/// The world at one moment. In the program's next version a person has 8 more bytes in
/// front of the family, and everything was made in another order.
pub(crate) fn world(next_version: bool, moment: u32) -> World {
    let mut b = Builder {
        heap: vec![0; HEAP_LEN],
        next: 0x100,
        dice: Dice(if next_version { 77 } else { 5 }),
    };
    let more: u64 = if next_version { 8 } else { 0 };
    // IDs without gaps, given out in no order.
    let mut ids: Vec<u32> = (1..=PEOPLE as u32).collect();
    b.dice.shuffle(&mut ids);

    // What the game itself knows about the class of houses.
    let about = b.make(0x20);
    b.put(about + 0x18, &0xABCD_u64.to_le_bytes());
    let (mut houses, mut walls) = (Vec::new(), Vec::new());
    for i in 0..HOUSES as u32 {
        let at = b.make(0x40);
        let id = 70_000 + i * 37 + b.dice.roll(30) as u32;
        b.put(at, &HOUSE.to_le_bytes());
        b.put(at + 8, &id.to_le_bytes());
        let (mut rent, state) = (b.dice.roll(900) as f32 * 1.5 + 1.0, b.dice.roll(4) as u32);
        if i == 7 {
            rent = f32::INFINITY; // nobody ever set it
        }
        b.put(at + 0x10, &rent.to_le_bytes());
        b.put(at + 0x18, &state.to_le_bytes());
        b.put(at + 0x30, &about.to_le_bytes());
        houses.push(id);
        walls.push(at);
    }

    let player = b.make(0x40);
    b.put(player, &PLAYER.to_le_bytes());
    // The health falls and the gold rises.
    b.put(player + 0x10, &(87.5 - moment as f32).to_le_bytes());
    b.put(player + 0x18, &(250 + moment * 3).to_le_bytes());

    let mut people = Vec::new();
    for i in 0..PEOPLE {
        let at = b.make(0x68 + more as usize);
        people.push(at);
        let family: Vec<(u64, usize)> = if i < ADULTS {
            // Four children for each couple.
            (0..4).map(|c| (CHILD, ADULTS + i / 2 * 4 + c)).collect()
        } else {
            let couple = (i - ADULTS) / 4 * 2;
            vec![(PARENT, couple), (PARENT, couple + 1)]
        };
        let spouse = if i < ADULTS { ids[i ^ 1] } else { NOBODY };
        let mood = (b.dice.roll(500) as u32 + 100) + moment * (1 + b.dice.roll(9) as u32);
        b.put(at, &ids[i].to_le_bytes());
        let (sex, age) = (b.dice.roll(2) as u32, b.dice.roll(80) as u32 + 1);
        b.put(at + 4, &sex.to_le_bytes());
        b.put(at + 8, &age.to_le_bytes());
        if next_version {
            let wage = b.dice.roll(3000) as f32 * 0.5 + 1.0;
            b.put(at + 0x10, &wage.to_le_bytes());
        }
        let ties: Vec<u64> = family
            .into_iter()
            .map(|(table, other)| {
                let tie = b.make(0x10);
                b.put(tie, &table.to_le_bytes());
                b.put(tie + 8, &ids[other].to_le_bytes());
                let strength = b.dice.roll(90) as i32 - 40;
                b.put(tie + 12, &strength.to_le_bytes());
                tie
            })
            .collect();
        b.list(at + 0x10 + more, &ties);
        // Houses the person visits, one after the other: a house and where the next one is.
        let mut pair = at + 0x38 + more;
        for visit in 0..b.dice.roll(4) {
            if visit > 0 {
                let next = b.make(0x10);
                b.put(pair + 8, &next.to_le_bytes());
                pair = next;
            }
            let house = walls[b.dice.roll(HOUSES)];
            b.put(pair, &house.to_le_bytes());
        }
        // Things the person has: a house or a parent's tie, and a rank in one byte with
        // what is left of an address behind it.
        let things: Vec<u64> = (0..b.dice.roll(3))
            .map(|_| {
                let house = walls[b.dice.roll(HOUSES)];
                let thing = if b.dice.roll(3) == 0 { ties[0] } else { house };
                let rank = b.dice.roll(4) as u64;
                let record = b.make(0x10);
                b.put(record, &thing.to_le_bytes());
                b.put(record + 8, &((house & !0xFF) | rank).to_le_bytes());
                record
            })
            .collect();
        b.list(at + 0x48 + more, &things);
        // Few feel something about somebody, and most of those about the player.
        if b.dice.roll(8) == 0 {
            let whom = if b.dice.roll(8) == 0 {
                people[0]
            } else {
                player
            };
            let feeling = b.make(0x10);
            let how = b.dice.roll(200) as i32 - 100;
            b.put(feeling, &how.to_le_bytes());
            b.put(feeling + 8, &whom.to_le_bytes());
            b.put(at + 0x60 + more, &feeling.to_le_bytes());
        }
        let home = houses[b.dice.roll(HOUSES)];
        for (offset, value) in [(0x28, home), (0x2c, spouse), (0x30, mood)] {
            b.put(at + offset + more, &value.to_le_bytes());
        }
    }
    // Each house has some loose parts, in no order: the next one stands in the one before.
    for &house in &walls {
        let mut place = house + 0x20;
        let mut parts = [OWNER, LOCK, SIGN];
        b.dice.shuffle(&mut parts);
        for part in parts {
            if b.dice.roll(4) == 0 {
                continue;
            }
            let at = b.make(0x20);
            b.put(place, &at.to_le_bytes());
            b.put(at, &part.to_le_bytes());
            let hard = b.dice.roll(100) as u32;
            b.put(at + 8, &hard.to_le_bytes());
            if part == OWNER {
                let owner = people[b.dice.roll(PEOPLE)];
                b.put(at + 0x18, &owner.to_le_bytes());
            }
            place = at + 0x10;
        }
    }
    let all = b.make(0x20);
    let mut in_order = people;
    b.dice.shuffle(&mut in_order);
    b.list(all, &in_order);

    let region = |start, len: usize, writable, private| Region {
        start,
        len: len as u64,
        writable,
        executable: false,
        private,
    };
    // Data that only the classes' tables of functions are in, and then the code.
    let mut program = vec![0; 0x3000];
    // Globals: the player, and what has the list of everyone.
    for (at, to) in [(PLAYER_GLOBAL, player), (PEOPLE_GLOBAL, all)] {
        let at = at as usize;
        program[at..at + 8].copy_from_slice(&to.to_le_bytes());
    }
    let tables = [HOUSE, PARENT, CHILD, OWNER, LOCK, SIGN, PLAYER];
    for (i, table) in tables.into_iter().enumerate() {
        for slot in 0..4 {
            let at = (table - PROGRAM) as usize + slot * 8;
            let function = PROGRAM + 0x1000 + (i * 4 + slot) as u64 * 0x40;
            program[at..at + 8].copy_from_slice(&function.to_le_bytes());
        }
    }
    World {
        regions: vec![
            region(PROGRAM, 0x1000, false, false),
            Region {
                executable: true,
                ..region(PROGRAM + 0x1000, 0x1000, false, false)
            },
            region(PROGRAM + 0x2000, 0x1000, true, false),
            region(HEAP, HEAP_LEN, true, true),
        ],
        heap: b.heap,
        program,
    }
}

pub(crate) fn look(next_version: bool) -> Map {
    look_with_members(next_version).0
}

fn look_with_members(next_version: bool) -> (Map, Vec<Vec<u64>>) {
    let worlds: Vec<World> = (0..3).map(|m| world(next_version, m)).collect();
    let moments: Vec<Moment<'_>> = worlds
        .iter()
        .map(|w| Moment::with_images(w, &[(PROGRAM, PROGRAM + 0x3000)]))
        .collect();
    let about = About {
        base: PROGRAM,
        moments: vec![0.0, 5.0, 10.0],
        label: vec![0x30, 0x18],
        sizes: [(PLAYER, 0x28)].into(),
        wanted: vec!["player".into()],
        ..About::default()
    };
    let name = |table: u64| match table {
        HOUSE => Some("House".to_owned()),
        PLAYER => Some("Player".to_owned()),
        _ => None,
    };
    map_with_members(&Looks::Copies(&moments), about, &name, &|_| {}).unwrap()
}

/// The sort of the ties to people that are read at `offset`, with a record's table if it is
/// in one.
fn sort_at(map: &Map, people: usize, offset: u32, table: Option<u64>) -> Option<Sort> {
    let tie = map.kinds[people].ties.iter().find(|t| {
        let record = t.path.get(1).and_then(|s| map.kinds[s.kind].table);
        t.to == people && t.path[0].offset == offset && record == table.map(|t| t - PROGRAM)
    });
    tie.map(|t| t.sort)
}

#[test]
fn a_world_that_runs_by_itself_shows_families_homes_and_moods() {
    let map = look(false);
    map.check().unwrap();
    assert_eq!(
        map.societies.len(),
        1,
        "only people are tied to each other\n{}",
        map.summary()
    );
    let player = |k: &&KindSeen| k.name.as_deref() == Some("Player");
    let size = map.kinds.iter().find(player).map(|k| k.size);
    assert_eq!(size, Some(0x28), "as the program file told it");
    let people = map.societies[0];
    let kind = &map.kinds[people];
    assert_eq!(kind.members, PEOPLE);
    assert!((0x40..=0x70).contains(&kind.size), "{:#x}", kind.size);

    assert_eq!(sort_at(&map, people, 0x2c, None), Some(Sort::Partner));
    assert_eq!(sort_at(&map, people, 0x10, Some(PARENT)), Some(Sort::Up));
    assert_eq!(sort_at(&map, people, 0x10, Some(CHILD)), Some(Sort::Down));
    let home = kind.ties.iter().find(|t| t.path[0].offset == 0x28).unwrap();
    assert_eq!(home.sort, Sort::BelongsTo);
    assert_eq!(map.kinds[home.to].name.as_deref(), Some("House"));
    let visits = kind.ties.iter().find(|t| t.path[0].offset == 0x38).unwrap();
    assert_eq!((visits.to, visits.sort), (home.to, Sort::Several));
    assert!((1.8..2.1).contains(&visits.each), "{visits:?}");

    let parent = kind.ties.iter().find(|t| t.sort == Sort::Up).unwrap();
    let strength = parent.beside.iter().find(|b| b.offset == 12).unwrap();
    assert_eq!(strength.range, (-40.0, 49.0));
    let has: Vec<_> = (kind.ties.iter())
        .filter(|t| t.path[0].offset == 0x48 && t.path.len() == 2)
        .collect();
    assert!(
        has.len() > 1 && has.iter().any(|t| t.to == home.to),
        "{has:?}"
    );
    for tie in has {
        let [rank] = tie.beside[..] else {
            panic!("{tie:?}")
        };
        assert_eq!((rank.offset, rank.width, rank.range), (8, 1, (0.0, 3.0)));
    }
    let is_player = |k: usize| map.kinds[k].name.as_deref() == Some("Player");
    let feeling = kind.ties.iter().find(|t| is_player(t.to));
    let feeling = feeling.expect("how people feel about the player");
    assert_eq!((feeling.path[0].offset, feeling.path[1].offset), (0x60, 8));
    assert_eq!((feeling.beside.len(), feeling.beside[0].offset), (1, 0));
    assert!(feeling.beside[0].range.0 < -80.0, "{feeling:?}");
    let owner = map.kinds[home.to].ties.iter().find(|t| t.to == people);
    let owner = owner.expect("a house and who owns it");
    assert_eq!(
        (owner.path[0].offset, owner.path[0].next),
        (0x20, Some(0x10))
    );
    assert_eq!(owner.path[1].offset, 0x18);
    assert!((0.6..0.9).contains(&owner.have), "{owner:?}");

    let card = map.card(people).unwrap();
    let from = card.split("Tied to it:").nth(1).unwrap_or_default();
    assert!(from.contains("House"), "{card}");

    let at = |offset| kind.fields.iter().find(|f| f.offset == offset).unwrap();
    assert_eq!(at(0).role, Role::Id);
    assert_eq!(
        (at(4).role, at(4).values.as_slice()),
        (Role::State, &[0, 1][..])
    );
    assert!(at(0x30).changes > 0.9 && at(8).changes == 0.0);

    let counts = map.counts();
    assert!(
        !counts.contains("House") && counts.contains("600 members"),
        "{counts}"
    );
    let labels = |map: &Map| map.kinds.iter().filter(|k| k.label.is_some()).count();
    let label = map.kinds[home.to].label.as_deref();
    assert_eq!((label, labels(&map)), (Some("000000000000abcd"), 1));
    let bare = map.without_names();
    assert!(bare.kinds.iter().all(|k| k.name.is_none()) && labels(&bare) == 0);
}

#[test]
fn ways_lead_from_globals_to_the_player_and_to_everyone() {
    let map = look(false);
    let player = (map.kinds.iter()).position(|k| k.name.as_deref() == Some("Player"));
    let player = player.expect("the player");
    let ways = &map.kinds[player].ways;
    assert_eq!((ways[0].global, ways[0].steps.len()), (PLAYER_GLOBAL, 0));
    // There is one player, and what it holds is told all the same.
    let at = |offset: u32| map.kinds[player].fields.iter().find(|f| f.offset == offset);
    let health = at(0x10).expect("the health");
    assert_eq!(
        (health.role, health.range),
        (Role::Decimal, Some((85.5, 85.5)))
    );
    assert_eq!(at(0x18).map(|f| f.role), Some(Role::Number));

    let people = map.societies[0];
    let [way] = map.kinds[people].ways.as_slice() else {
        panic!("{:?}", map.kinds[people].ways)
    };
    assert_eq!((way.global, way.steps[0].offset), (PEOPLE_GLOBAL, 0));
    let list = way.list.expect("a list");
    assert_eq!(
        (list.at, list.length, list.step, list.in_place),
        (Some(0), Length::End, 8, false)
    );
    assert!(map.card(people).unwrap().contains("global 0x2100 > +0x0"));

    // Another start of the same program: everything is somewhere else but the globals.
    assert_eq!(in_both(&map, people, &look(false), people), [way]);
    let mut other = look(false);
    other.build = "another version".into();
    assert!(in_both(&map, people, &other, people).is_empty());
}

/// The world while it runs. It gets to its next moment when time passes.
struct Running {
    moments: Vec<World>,
    now: AtomicUsize,
}

impl Source for Running {
    fn regions(&self) -> &[Region] {
        &self.moments[0].regions
    }

    fn read(&self, address: u64, into: &mut [u8]) -> bool {
        self.moments[self.now.load(Ordering::Relaxed)].read(address, into)
    }

    fn modules(&self) -> &[u64] {
        &[]
    }

    fn thread(&self) -> u64 {
        0
    }
}

#[test]
fn a_running_world_gives_the_same_map_as_copies_of_it() {
    let game = Running {
        moments: (0..3).map(|m| world(false, m)).collect(),
        now: AtomicUsize::new(0),
    };
    let looks = Looks::Running {
        game: &Moment::with_images(&game, &[(PROGRAM, PROGRAM + 0x3000)]),
        times: 3,
        wait: &|| {
            game.now.fetch_add(1, Ordering::Relaxed);
        },
    };
    let about = About {
        base: PROGRAM,
        label: vec![0x30, 0x18],
        sizes: [(PLAYER, 0x28)].into(),
        wanted: vec!["player".into()],
        ..About::default()
    };
    let name = |table: u64| match table {
        HOUSE => Some("House".to_owned()),
        PLAYER => Some("Player".to_owned()),
        _ => None,
    };
    let mut live = map(&looks, about, &name, &|_| {}).unwrap();
    assert_eq!(live.moments.len(), 3);
    let copies = look(false);
    live.moments.clone_from(&copies.moments);
    assert_eq!(live, copies);
}

#[test]
fn people_are_found_again_in_the_next_version() {
    let (mut old, new) = (look(false), look(true));
    let carried = carry(&old, &new);
    let find = |k: usize| carried.kinds.iter().find(|m| m.from == k).unwrap();
    let people = find(old.societies[0]);
    assert_eq!((people.to, people.by), (new.societies[0], By::Looks));
    assert!(people.sure, "{}", people.lead);
    for (from, to) in [
        (0, 0),
        (0x10, 0x18),
        (0x28, 0x30),
        (0x2c, 0x34),
        (0x30, 0x38),
    ] {
        let moved = people.fields.iter().find(|f| f.from == from).unwrap();
        assert_eq!((moved.to, moved.same), (to, true), "+{from:#x}");
    }
    let house = |map: &Map| {
        map.kinds
            .iter()
            .position(|k| k.name.as_deref() == Some("House"))
            .unwrap()
    };
    let home = find(house(&old));
    assert_eq!((home.to, home.by, home.sure), (house(&new), By::Name, true));

    let from = house(&old);
    old.kinds[from].name = None;
    let again = carry(&old, &new).summary(&old, &new);
    assert!(again.contains("1 of 1 "), "{again}");

    // An update made houses much larger. People still lead to them.
    let mut grown = new.clone();
    let to = house(&grown);
    (grown.kinds[to].size, grown.kinds[to].name) = (5 * new.kinds[to].size, None);
    let carried = carry(&old, &grown);
    let home = carried.kinds.iter().find(|m| m.from == from).unwrap();
    assert_eq!((home.to, home.by, home.sure), (to, By::Led, false));

    // A second type of the same class in the program, with one member.
    old.kinds[from].name = Some("House".into());
    let mut worlds = [old, new];
    for map in &mut worlds {
        let mut second = map.kinds[house(map)].clone();
        (second.members, second.name) = (1, None);
        second.fields.clear();
        map.kinds.push(second);
    }
    let [old, new] = worlds;
    let last = (old.kinds.len() - 1, new.kinds.len() - 1);
    let carried = carry(&old, &new);
    let second = carried.kinds.iter().find(|m| m.from == last.0).unwrap();
    assert_eq!(
        (second.to, second.by, second.sure),
        (last.1, By::Rest, false)
    );

    // The program files tell which table is which, also for what has little to compare.
    let mut worlds = [old, new];
    for (map, table) in worlds.iter_mut().zip([0x700, 0x900]) {
        map.kinds.last_mut().unwrap().table = Some(table);
    }
    let [old, new] = worlds;
    let find = |tables: &[(u64, u64)], unsure: &[u64]| {
        let carried = carry_with(
            &old,
            &new,
            &Pairs {
                there: tables.iter().copied().collect(),
                unsure: unsure.iter().copied().collect(),
                ..Pairs::default()
            },
        );
        let kind = carried.kinds.iter().find(|m| m.from == last.0);
        kind.map(|m| (m.to, m.by, m.sure))
    };
    assert_eq!(find(&[], &[]), None);
    let pair = [(0x700, 0x900)];
    assert_eq!(find(&pair, &[]), Some((last.1, By::Code, true)));
    assert_eq!(find(&pair, &[0x700]), Some((last.1, By::Code, false)));
}

#[test]
fn names_move_to_the_next_version() {
    let (old, mut new) = (look(false), look(true));
    new.build = "1".repeat(64);
    let value = |offset| NamedValue {
        offset,
        value: ValueType::U32,
        description: String::new(),
        check: false,
    };
    let person = NamedKind {
        kind: old.societies[0],
        values: [
            ("person.feeling".to_owned(), value(0x28)),
            ("person.nothing".to_owned(), value(0x2a)),
        ]
        .into(),
    };
    let names = Names {
        schema: NAMES_SCHEMA.into(),
        build: old.build.clone(),
        kinds: [("Person".to_owned(), person)].into(),
        lost: BTreeSet::new(),
    };
    names.check(&old).unwrap();
    assert!(names.check(&new).is_err());

    let mut carried = carry(&old, &new);
    let moved = names.carry(&carried, &new, &Decisions::default());
    moved.check(&new).unwrap();
    assert_eq!(moved.lost, ["person.nothing".to_owned()].into());
    let person = &moved.kinds["Person"];
    assert_eq!(person.kind, new.societies[0]);
    assert_eq!(
        person.values,
        [("person.feeling".to_owned(), value(0x30))].into()
    );

    // One that looks different now is the same when both neighbours moved as far.
    let at = |k: &KindMoved| k.from == old.societies[0];
    let kind = carried.kinds.iter_mut().find(|k| at(k)).unwrap();
    let place = kind.fields.iter().position(|f| f.from == 0x28).unwrap();
    kind.fields[place].same = false;
    let check = |carried: &Carried| {
        names.carry(carried, &new, &Decisions::default()).kinds["Person"].values["person.feeling"]
            .check
    };
    assert!(!check(&carried));
    let kind = carried.kinds.iter_mut().find(|k| at(k)).unwrap();
    kind.fields[place + 1].to += 4;
    assert!(check(&carried));

    // What is not sure has to be looked at.
    carried.kinds.iter_mut().for_each(|k| k.sure = false);
    let moved = names.carry(&carried, &new, &Decisions::default());
    assert!(moved.kinds["Person"].values["person.feeling"].check);
}

#[test]
fn an_answer_settles_a_kind_and_its_values() {
    let (old, mut new) = (look(false), look(true));
    new.build = "1".repeat(64);
    let carried = carry(&old, &new);
    let person = old.societies[0];
    let there = new.societies[0];
    let answers = |to: Option<usize>, not: &[usize]| Decisions {
        schema: DECISIONS_SCHEMA.into(),
        from: old.build.clone(),
        to: new.build.clone(),
        kinds: vec![Decision {
            from: person,
            to,
            not: not.to_vec(),
            why: "seen side by side".into(),
        }],
        values: [("person.feeling".to_owned(), 0x44)].into(),
    };
    let find = |answers: &Decisions| {
        answers.check(&old, &new).unwrap();
        let carried = carry_told(&old, &new, &Pairs::default(), answers);
        let kind = carried.kinds.iter().find(|m| m.from == person);
        kind.map(|m| (m.to, m.by, m.sure))
    };
    let told = answers(Some(there), &[]);
    assert_eq!(find(&told), Some((there, By::Told, true)));
    // An answer takes nothing away from what was sure without it.
    let more = carry_told(&old, &new, &Pairs::default(), &told);
    for sure in carried.kinds.iter().filter(|m| m.sure && m.from != person) {
        let still = more.kinds.iter().find(|m| m.from == sure.from);
        assert_eq!(still, Some(sure));
    }
    // Even a sure find goes when somebody says it is wrong, whatever it was found by.
    let refused = answers(None, &[there]);
    assert_ne!(find(&refused).map(|f| f.0), Some(there));

    // The answers belong to one pair of maps, and to nothing that is not there.
    assert!(told.check(&new, &old).is_err());
    assert!(answers(None, &[]).check(&old, &new).is_err());
    assert!(answers(Some(there), &[there]).check(&old, &new).is_err());
    assert!(answers(Some(new.kinds.len()), &[])
        .check(&old, &new)
        .is_err());
    let mut twice = told.clone();
    twice.kinds.push(twice.kinds[0].clone());
    assert!(twice.check(&old, &new).is_err());

    // A value with an answer goes where the answer says, and needs no check.
    let feeling = NamedValue {
        offset: 0x28,
        value: ValueType::U32,
        description: String::new(),
        check: false,
    };
    let names = Names {
        schema: NAMES_SCHEMA.into(),
        build: old.build.clone(),
        kinds: [(
            "Person".to_owned(),
            NamedKind {
                kind: person,
                values: [("person.feeling".to_owned(), feeling)].into(),
            },
        )]
        .into(),
        lost: BTreeSet::new(),
    };
    let moved = names.carry(&carried, &new, &told);
    let value = &moved.kinds["Person"].values["person.feeling"];
    assert_eq!((value.offset, value.check), (0x44, false));

    // What is told is not asked again. What is refused is, or it is lost.
    let page = |answers: &Decisions, names: Option<&Names>| {
        review(&old, &new, &Pairs::default(), answers, names)
    };
    assert!(page(&told, Some(&names)).starts_with("0 to be settled"));
    let open = page(&refused, None);
    assert!(
        open.contains(&new.build) && open.contains("Values, old | new:"),
        "{open}"
    );
}

#[test]
fn values_stay_in_place_when_the_size_did() {
    let old = look(false);
    let person = old.societies[0];
    let fields = |new: &Map| {
        let carried = carry(&old, new);
        let kind = carried.kinds.into_iter().find(|m| m.from == person);
        kind.unwrap().fields
    };
    // Another role in one place does not push the ones behind it along.
    let mut new = old.clone();
    for field in &mut new.kinds[person].fields {
        field.range = None;
    }
    let place = (new.kinds[person].fields.iter())
        .position(|f| f.offset == 0x28)
        .unwrap();
    new.kinds[person].fields[place].role = Role::Leftover;
    assert!(fields(&new).iter().all(|f| f.from == f.to));

    // One that alone went elsewhere is doubted.
    new = old.clone();
    let moved = &mut new.kinds[person].fields;
    let last = moved.last_mut().unwrap();
    let from = last.offset;
    (last.offset, last.range, last.to) = (from + 4, None, None);
    let all = fields(&new);
    let last = all.last().unwrap();
    assert_eq!((last.from, last.to, last.same), (from, from + 4, false));
}

#[test]
fn the_same_numbers_make_a_find_sure() {
    let mut old = look(false);
    let ranges: usize = old.kinds.iter().map(|k| k.fields.len()).sum();
    assert!(ranges > 0);
    for field in old.kinds.iter_mut().flat_map(|k| &mut k.fields) {
        field.range = None;
    }
    let person = old.societies[0];
    let numbers = |map: &mut Map, k: usize, count: usize| {
        for (n, field) in map.kinds[k].fields.iter_mut().take(count).enumerate() {
            let low = f64::from(u32::try_from(n).unwrap()) + 0.25;
            (field.width, field.distinct, field.range) = (4, 9, Some((low, 300.0)));
        }
    };
    numbers(&mut old, person, 3);
    let mut new = old.clone();
    let found = HashMap::from([(person, person)]);
    assert_eq!(by_numbers(&old, &new, &found), [person]);

    // Another one that shares nearly as many could be meant as well.
    let other = (0..new.kinds.len())
        .find(|&k| k != person && new.kinds[k].fields.len() >= 2)
        .unwrap();
    numbers(&mut new, other, 2);
    assert!(by_numbers(&old, &new, &found).is_empty());
    // Two numbers are too few, whoever else has them.
    let mut few = old.clone();
    few.kinds[person].fields[0].range = None;
    assert!(by_numbers(&few, &old, &found).is_empty());
}

#[test]
fn a_map_is_the_same_when_it_is_read_from_its_file() {
    let map = look(false);
    let house = map
        .kinds
        .iter()
        .find(|k| k.name.as_deref() == Some("House"))
        .unwrap();
    let rent = house.fields.iter().find(|f| f.offset == 0x10).unwrap();
    assert_eq!(rent.role, Role::Decimal);
    let text = serde_json::to_string(&map).unwrap();
    assert_eq!(serde_json::from_str::<Map>(&text).unwrap(), map);
}

#[test]
fn a_map_that_speaks_of_missing_kinds_is_refused() {
    let mut map = look(false);
    map.hubs.push(map.kinds.len());
    assert!(map.check().is_err());
}

/// What the program file would say about houses: function 0x1000 takes one, and it and
/// 0x3000 write the rent. 0x4000 makes one.
fn file() -> ClassesReport {
    let writes = |function: &str| MemberUser {
        function: function.into(),
        access: "rw",
        grade: Grade::Sure,
    };
    let argument = |function: &str| ArgumentReport {
        function: function.into(),
        argument: 1,
        offset: None,
        grade: Grade::Sure,
        or_relative: false,
    };
    let class = |class: &str, arguments, members| ClassReport {
        class: class.into(),
        name: None,
        grade: Grade::Sure,
        size: Some(0x38),
        derives_from: None,
        builders: vec!["0x4000".into()],
        virtual_functions: Vec::new(),
        members,
        arguments,
    };
    let rent = MemberReport {
        at: 0x10,
        offset: "0x10".into(),
        name: None,
        width: Some(4),
        holds: None,
        grade: Grade::Sure,
        points_to: None,
        contains: None,
        destroyed_by: None,
        readers: 0,
        writers: 3,
        users: ["0x1000", "0x3000", "0x4000"].map(writes).into(),
    };
    let house = format!("vtable 0x{:X}", HOUSE - PROGRAM);
    ClassesReport {
        schema: "",
        functions: 5,
        notes: Vec::new(),
        classes: vec![
            class(&house, vec![argument("0x1000")], vec![rent]),
            class("destroyed by 0x5000", vec![argument("0x5000")], Vec::new()),
        ],
    }
}

#[test]
fn the_functions_behind_a_value_come_from_calls_and_from_the_file() {
    let (map, members) = look_with_members(false);
    let picked = chosen(&map, &members, &["house".into()]);
    let house = map.kinds[picked[0]].name.as_deref();
    assert_eq!(house, Some("House"), "what is asked for comes first");
    assert!(picked.contains(&map.societies[0]));

    let of = groups(&map, &picked, &members);
    assert_eq!(of[0].members.len(), HOUSES);
    assert!(of[0]
        .fields
        .iter()
        .any(|f| (f.offset, f.width) == (0x10, 4)));
    assert_eq!(classes(&map, &members, PROGRAM)[&HOUSE].count, HOUSES);

    let report = file();
    let file = FromFile::new(&report);
    let sizes = file.sizes(PROGRAM);
    assert_eq!(sizes.get(&HOUSE), Some(&0x38));
    let hints = file.hints(&map, &picked, PROGRAM);
    let hints: Vec<_> = hints
        .iter()
        .map(|h| (h.function, h.argument, h.group))
        .collect();
    let expected = [(PROGRAM + 0x1000, 0, Some(0)), (PROGRAM + 0x5000, 0, None)];
    assert_eq!(hints, expected);

    let effect = |function: u64, guesses| Effect {
        function: PROGRAM + function,
        group: 0,
        offset: 0x10,
        does: Does::Adds(1),
        passed: Some(Passed::Decimal),
        thing: Some(0),
        things: [Some(0), None, None, None],
        fitting: true,
        guesses,
        makes: false,
        seen_on: 4,
        at_once: 1,
        other_changes: 0,
    };
    let unsure = Effect {
        fitting: false,
        ..effect(0x6000, 0)
    };
    let effects = Effects {
        effects: vec![
            effect(0x1000, 0),
            effect(0x2000, 0),
            effect(0x7000, 1),
            unsure,
        ],
        tried: 5,
        fitting: 3,
        calls: 9,
    };
    let found = code(&map, &picked, &effects, Some(&file), PROGRAM);
    found.check(&map).unwrap();
    let rent = found.kinds[0]
        .values
        .iter()
        .find(|v| v.offset == 0x10)
        .unwrap();
    let leads: Vec<_> = rent.functions.iter().map(|l| (l.rva, l.trust)).collect();
    let expected = [
        (0x1000, Trust::Both),
        (0x2000, Trust::Called),
        (0x3000, Trust::File),
        (0x7000, Trust::Guessed),
        (0x6000, Trust::Unsure),
    ];
    assert_eq!(leads, expected);
    assert_eq!(
        (rent.functions[0].thing, rent.functions[0].argument),
        (Some(1), Some(2))
    );
    let page = found.summary(&map, None);
    assert!(
        page.contains("0x1000 adds argument 2 (decimal)") && !page.contains("0x6000"),
        "{page}"
    );

    let text = serde_json::to_string(&found).unwrap();
    assert_eq!(serde_json::from_str::<Code>(&text).unwrap(), found);
    let other = Map {
        build: "another".into(),
        ..map
    };
    assert!(found.check(&other).is_err(), "it belongs to one build");
}

#[test]
fn a_crowd_of_small_numbers_is_not_the_one_who_walks() {
    use super::trace::{spots, Walker};
    let mut all: Vec<Walker> = (0..600u32)
        .map(|i| {
            // Small numbers that all change some way, each on a page of its own.
            let turn = i as f32 * 2.4;
            let by = [turn.cos(), turn.sin(), 0.1].map(|x| x * 1.4);
            Walker {
                address: 0x10_0000 + u64::from(i) * 0x1000,
                at: [1.6 + turn.sin(), turn.cos(), 0.5],
                speed: 1.4,
                by,
            }
        })
        .collect();
    let by = [1.0, 0.9, 0.0];
    let speed = 1.3454;
    let player = |i: u64| Walker {
        address: 0x90_0000 + i * 0x1000,
        at: [-300.0, 800.0, 45.0 + (i % 3) as f32 * 0.3],
        speed,
        by,
    };
    all.extend((0..80).map(player));
    // Many places in one row of numbers are one.
    all.extend((0..500).map(|i| Walker {
        address: 0x200_0000 + i * 16,
        at: [50.0, 50.0, 50.0],
        speed,
        by,
    }));
    // Around the player are some that go a little to one side. They are a part of that spot.
    all.extend((0..30).map(|i| Walker {
        address: 0xC0_0000 + i * 0x1000,
        by: [1.05, 0.7, 0.0],
        at: [-299.0, 801.0, 45.0],
        speed,
    }));
    let found = spots(&all, 3);
    assert_eq!(found.len(), 3);
    assert!(found[1].iter().all(|w| w.at[0].abs() < 3.0));
    assert!(found[0].iter().all(|w| w.at[0] < -200.0) && found[0].len() >= 110);
}

#[test]
fn a_way_over_the_end_of_an_object_is_noticed() {
    use super::trace::Path;
    let word = |at: u64| match at {
        0x1010 => Some(0x5000),
        0x5000 => Some(0x1100),
        0x5140 | 0x5040 => Some(0x6000),
        _ => Some(0),
    };
    let sizes = [(0x100, 0x140)].into();
    let path = |step| Path {
        global: 0x10,
        steps: vec![step],
        offset: 8,
    };
    assert!(path(0x140).leaves(0x1000, &word, &sizes));
    assert!(!path(0x40).leaves(0x1000, &word, &sizes));
}

/// Where the pool of cars is described, in an object that a global leads to.
const CARS_GLOBAL: u64 = 0x2200;

/// The world, and a pool with room for 40 cars.
fn with_cars(taken: impl Fn(u64) -> bool) -> World {
    let mut w = world(false, 0);
    let heap = |at: u64| (at - HEAP) as usize;
    let (first, step, count) = (HEAP + HEAP_LEN as u64 - 0x6_0000, 0x2100_u64, 40_u64);
    let mut put = |at: u64, bytes: &[u8]| {
        w.heap[heap(at)..heap(at) + bytes.len()].copy_from_slice(bytes);
    };
    let flags = first + count * step;
    for i in 0..count {
        let at = first + i * step;
        // A car of its own class. What was there before leaves other things in a free place.
        let table = if taken(i) { SIGN } else { i };
        put(at, &table.to_le_bytes());
        put(at + 8, &(i as u32 * 3).to_le_bytes());
        let used = 7 + i as u8 % 5;
        put(flags + i, &[if taken(i) { used } else { used | 0x80 }]);
    }
    let hub = first - 0x400;
    for (at, value) in [(0x48, first), (0x50, flags), (0x58, step << 32 | count)] {
        put(hub + at, &value.to_le_bytes());
    }
    let at = CARS_GLOBAL as usize;
    w.program[at..at + 8].copy_from_slice(&hub.to_le_bytes());
    w
}

#[test]
fn a_pool_tells_who_is_there() {
    use super::pools::pools;
    use super::ways::{ways, Goal};
    let w = with_cars(|i| i % 3 != 1);
    let image = [(PROGRAM, PROGRAM + 0x3000)];
    let moments = [Moment::with_images(&w, &image)];
    let kinds = super::Kinds::find(&moments[0], HashMap::new(), &|_| {});
    let found = pools(&moments[0]);
    let [pool] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!((pool.step, pool.things.len()), (0x2100, 27));
    assert_eq!(
        pool.thing(pool.first + 0x2100 * 2 + 9),
        Some(pool.first + 0x2100 * 2)
    );
    assert_eq!(pool.thing(pool.first + 0x2100 + 9), None, "a free place");
    let kind = pool.kind(&kinds).expect("cars");
    let slots = pool.slots;
    assert_eq!((slots.flags, slots.count, slots.free), (8, 16, 0x80));

    let looks = Looks::Copies(&moments);
    let goals = [Goal::All(kind)];
    let found = [(kind, pool.clone())];
    let to = ways(&looks, &kinds, PROGRAM, &goals, &found, &|_| None);
    let [way] = to[0].as_slice() else {
        panic!("{to:?}")
    };
    assert_eq!((way.global, way.steps[0].offset), (CARS_GLOBAL, 0x48));
    let list = way.list.expect("a list");
    assert_eq!(
        (list.at, list.length, list.step),
        (Some(0x48), Length::Slots, 0x2100)
    );
    assert_eq!(list.slots, Some(slots));
}
