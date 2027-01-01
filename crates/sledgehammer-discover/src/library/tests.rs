//! From a made-up game to its table.

use std::collections::BTreeMap;

use serde_json::json;
use sledgehammer_emu::frozen::Source;
use sledgehammer_scan::testing::{PeBuilder, SCN_CODE, SCN_DATA};
use sledgehammer_scan::PeImage;

use super::ids::{make, Made, Sources, Trust};
use super::join::{Known, NamedFunction};
use super::numbers::{Found, Numbers, Shown, Where};
use super::state::{
    report, Do, Now, Outcome, State, NAMES_IN_DATA, SAVES, TYPES_IN_MEMORY, WORLD, WORLD_AGAIN,
};
use super::{fits, words_of, Answers, Function, FunctionAnswer, Role, ValueAnswer, Wanted};
use crate::living::map::Map;
use crate::living::names::ValueType;
use crate::living::tests::{look, world, World, PEOPLE_GLOBAL, PLAYER_GLOBAL, PROGRAM};
use crate::living::ways::{Entries, Length, Slots};
use crate::saves::{FileFunction, ReadyFunction, SavesFound};

fn wanted() -> Wanted {
    let wanted: Wanted = serde_json::from_value(json!({
        "schema": "sledgehammer.wanted/1",
        "game": "test",
        "things": {
            "player": { "about": "The player", "words": ["player", "hero"], "one": true,
                "root": "world.player", "need": "must" },
            "residents": { "about": "The people", "words": ["resident", "npc"],
                "root": "world.residents", "list": "residents" },
        },
        "values": {
            "player.health": { "about": "Health", "of": "player", "words": ["health", "hp"],
                "not": ["max"], "need": "must", "reads": "player.get_health" },
            "player.gold": { "about": "Gold", "of": "player", "words": ["gold", "money"],
                "item": "test:gold" },
            "resident.id": { "about": "Number", "of": "residents", "words": ["id"],
                "record": "id" },
            "resident.mood": { "about": "Mood", "of": "residents", "words": ["mood"],
                "record": "mood", "need": "nice" },
        },
        "functions": {
            "game.save_game": { "about": "Saves", "words": ["save game"], "not": ["load"] },
        },
    }))
    .unwrap();
    wanted.check().unwrap();
    wanted
}

/// The game's own list of types. It has no name for the gold.
fn known(map: Option<Map>) -> Known {
    let types = serde_json::from_value(json!({
        "schema": "sledgehammer.frozen-types/1", "build": "b", "copied_by": "file",
        "types": [
            { "name": "Player", "parent": "Thing", "size": 0x28, "vtables": [0x400],
              "objects": 1, "fields": [
                { "name": "m_fMaxHealth", "offset": 0x14, "kind": "float", "size": 4 },
                { "name": "m_fHealth", "offset": 0x10, "kind": "float", "size": 4 }] },
            { "name": "Rock", "size": 0x20, "objects": 0, "fields": [
                { "name": "Health", "offset": 8, "kind": "float", "size": 4 }] },
        ],
        "places": [],
    }));
    let mut known = Known::new(vec![types.unwrap()], map);
    for (name, rva) in [("World::LoadSaveGame", 0x1100), ("World::SaveGame", 0x1200)] {
        known.functions.push(NamedFunction {
            name: name.into(),
            rva,
            from: "a test",
        });
    }
    known
}

fn file() -> Vec<u8> {
    let code = vec![0x90; 0x400];
    PeBuilder::new()
        .section(".text", SCN_CODE, code)
        .build_file()
}

fn made(wanted: &Wanted, answers: &Answers, known: &Known, again: &[Map], state: &State) -> Made {
    let file = file();
    make(Sources {
        wanted,
        answers,
        known,
        image: &PeImage::from_file_bytes(&file).unwrap(),
        classes: None,
        readable: false,
        other_starts: again,
        on_screen: &state.on_screen,
        numbers: &state.numbers,
        walks: &state.walks,
    })
}

fn word(world: &World) -> impl Fn(u64) -> Option<[u8; 8]> + '_ {
    |at| {
        let mut bytes = [0; 8];
        world.read(at, &mut bytes).then_some(bytes)
    }
}

fn at<'a>(
    roots: &'a [(usize, u64, Vec<u32>)],
    word: &'a dyn Fn(u64) -> Option<[u8; 8]>,
) -> Where<'a> {
    Where {
        roots,
        program: &[],
        base: PROGRAM,
        word,
        wait: None,
    }
}

#[test]
fn names_are_read_as_words() {
    assert_eq!(words_of("m_fMaxHealth"), ["max", "health"]);
    assert_eq!(words_of("maxHP"), ["max", "hp"]);
    assert!(words_of("#DEAD10CC").is_empty());
    assert_eq!(words_of("CSaveGameManager"), ["save", "game", "manager"]);
    let asked = ["health".to_owned(), "hit points".into()];
    let not = ["max".to_owned()];
    assert!(fits("m_fHealth", &asked, &not) > fits("BaseHealth", &asked, &not));
    assert!(fits("BaseHealth", &asked, &not) > fits("MaxHealth", &asked, &not));
    assert!(fits("HitPoints", &asked, &not) > 0);
    assert_eq!(fits("Wealth", &asked, &not), 0);
}

#[test]
fn a_folder_becomes_a_table_step_by_step() {
    let wanted = wanted();
    let map = look(false);
    let people = map.societies[0];
    let player = (map.kinds.iter()).position(|k| k.name.as_deref() == Some("Player"));
    let player = player.unwrap();
    let known = known(Some(map));
    let mut answers = Answers::new("b");
    let mut state = State::default();

    // Nothing runs, and then the menu, and then a save.
    let next = |state: &State, answers: &Answers, again: &[Map], now: Now| {
        let made = made(&wanted, answers, &known, again, state);
        state.next(&wanted, answers, &made, now)
    };
    let off = Now::default();
    let menu = Now {
        pid: Some(4),
        loaded: false,
    };
    let playing = Now {
        loaded: true,
        ..menu
    };
    assert_eq!(next(&state, &answers, &[], off).what, Do::StartGame);
    // The menu is enough for the names.
    let what = next(&state, &answers, &[], menu).what;
    assert_eq!(what, Do::Run(NAMES_IN_DATA));
    state.ended(NAMES_IN_DATA, Outcome::Found, "types".into(), 1.0);
    assert_eq!(next(&state, &answers, &[], menu).what, Do::LoadSave);
    let what = next(&state, &answers, &[], playing).what;
    assert_eq!(what, Do::Run(TYPES_IN_MEMORY));
    // A step that fails is tried twice, and then said.
    for _ in 0..2 {
        assert_eq!(
            next(&state, &answers, &[], playing).what,
            Do::Run(TYPES_IN_MEMORY)
        );
        state.ended(TYPES_IN_MEMORY, Outcome::Failed, "no memory".into(), 1.0);
    }
    let after = next(&state, &answers, &[], playing);
    assert_eq!((after.what, after.trouble.len()), (Do::Run(WORLD), 1));
    state.ended(WORLD, Outcome::Found, "kinds".into(), 1.0);
    state.starts.push(4);

    let ask = next(&state, &answers, &[], playing);
    let open = [
        "player",
        "player.health",
        "residents",
        "player.gold",
        "resident.id",
    ];
    assert_eq!(ask.what, Do::Answer);
    assert_eq!(ask.about[..5], open, "what matters most first");
    let found = known.candidates(&wanted, &answers, &BTreeMap::new(), "b");
    assert_eq!(found.things["player"][0].kind, player);
    assert_eq!(found.things["residents"][0].kind, people);
    assert_eq!(found.values["player.health"][0].field, "m_fHealth");
    assert_eq!(found.functions["game.save_game"][0].rva, "0x1200");
    assert!(found.values["player.gold"].is_empty());
    let page = found.page(&wanted, &state.numbers, &state.walks);
    assert!(page.contains("Player.m_fHealth at +0x10, f32"), "{page}");

    let given = json!({
        "schema": "sledgehammer.library-answers/1", "build": "b",
        "things": {
            "player": { "kind": player, "why": "its name" },
            "residents": { "kind": people, "why": "families" },
        },
        "values": {
            "player.health": { "class": "Player", "field": "m_fHealth", "why": "its name" },
            "resident.id": { "kind": people, "offset": 0, "type": "u32", "why": "an ID" },
            "resident.mood": { "kind": people, "offset": 0x30, "type": "u32", "why": "moves" },
        },
        "none": { "game.save_game": "the code cannot be read" },
    });
    answers = serde_json::from_value(given).unwrap();
    answers.check(&wanted, "b").unwrap();
    assert!(answers.check(&wanted, "other").is_err());

    // The gold has no name. Two numbers from the screen find it.
    let so_far = made(&wanted, &answers, &known, &[], &state);
    let (global, steps) = &so_far.roots["player"];
    let mut numbers = Numbers::default();
    for (moment, shown) in [(0, "250"), (1, "253")] {
        assert!(numbers.sure().is_none());
        let now = world(false, moment);
        let root = [(player, *global, steps.clone())];
        numbers
            .look(&known, &at(&root, &word(&now)), shown)
            .unwrap();
    }
    let gold = numbers.sure().expect("one place").clone();
    assert_eq!((gold.kind, gold.offset), (Some(player), 0x18));
    state.numbers.insert("player.gold".into(), numbers);
    let gold = json!({ "kind": gold.kind, "offset": gold.offset, "type": gold.value,
        "why": "two numbers from the screen" });
    let gold = serde_json::from_value(gold).unwrap();
    answers.values.insert("player.gold".into(), gold);

    // A matching display copy can survive every sample and another launch.
    // Choosing the top result must not give it the readings of both.
    let mut tied = state.clone();
    let matches = tied.numbers.get_mut("player.gold").unwrap();
    matches.restarted = true;
    let mut copy = matches.places[0].clone();
    copy.offset += 4;
    matches.places.push(copy);
    assert!(matches.best().is_some() && matches.sure().is_none());
    let pending = made(&wanted, &answers, &known, &[], &tied);
    assert!(pending.proofs["player.gold"].on_screen.is_empty());
    assert_ne!(pending.proofs["player.gold"].trust(), Trust::Proven);
    let page = found.page(&wanted, &tied.numbers, &tied.walks);
    assert!(page.contains("2 candidates still agree"), "{page}");

    // Everything is answered. Do the ways hold in another start?
    assert_eq!(next(&state, &answers, &[], playing).what, Do::RestartGame);
    let again = Now {
        pid: Some(5),
        loaded: true,
    };
    assert_eq!(
        next(&state, &answers, &[], again).what,
        Do::Run(WORLD_AGAIN)
    );
    state.ended(WORLD_AGAIN, Outcome::Found, "kinds".into(), 1.0);
    let other = [look(false)];
    let compare = next(&state, &answers, &other, again);
    assert_eq!(compare.what, Do::CompareScreen);
    assert_eq!(
        compare.about,
        ["player.health"],
        "the gold was found that way"
    );
    let shown = vec!["88".to_owned(), "87".into()];
    state.on_screen.insert("player.health".into(), shown);
    assert_eq!(next(&state, &answers, &other, again).what, Do::Merge);

    let made = made(&wanted, &answers, &known, &other, &state);
    let now = world(false, 2);
    let has = |id: &str| made.reads[id].value(PROGRAM, &word(&now));
    assert_eq!(
        (has("player.health"), has("player.gold")),
        (Some(85.5), Some(256.0))
    );
    let trust = |id: &str| made.proofs[id].trust();
    assert_eq!(trust("player.health"), Trust::Proven);
    assert_eq!(trust("player.gold"), Trust::Proven);
    assert_eq!(
        trust("world.player"),
        Trust::Proven,
        "it leads to proven numbers"
    );
    assert_eq!(trust("world.residents"), Trust::PlaceProven);
    assert_eq!(trust("resident.mood"), Trust::Lead);

    let table = &made.table;
    let offsets = &table["builds"]["b"]["offsets"];
    let global = |g: u64| json!(format!("0x{g:X}"));
    assert_eq!(offsets["world.player"], global(PLAYER_GLOBAL));
    assert_eq!(offsets["world.residents"], global(PEOPLE_GLOBAL));
    assert_eq!(
        table["gameplay"]["functions"]["player.get_health"],
        json!({ "kind": "field", "object": ["world.player"], "field": "player.health" })
    );
    assert_eq!(
        table["gameplay"]["items"]["test:gold"]["field"],
        "player.gold"
    );
    assert_eq!(
        table["records"]["residents"],
        json!({
            "list": { "kind": "array", "object": ["world.residents"],
                "items": "world.residents_first", "end": "world.residents_end" },
            "id": "resident.id",
            "fields": { "mood": { "field": "resident.mood" } },
        })
    );
    let page = report(&state, &wanted, &made);
    assert!(
        page.contains("| `player.gold` |") && !page.contains("m_fHealth"),
        "{page}"
    );
}

#[test]
fn a_kind_without_a_name_gets_that_of_the_type_that_fits() {
    let mut map = look(false);
    let house = (map.kinds.iter()).position(|k| k.name.as_deref() == Some("House"));
    let house = house.unwrap();
    map.kinds[house].name = None;
    let types = |with_house: bool| {
        let field = |name: &str, offset: u32| json!({ "name": name, "offset": offset, "kind": "", "size": 0 });
        let mut types = vec![
            // A little of it fits, by chance.
            json!({ "name": "Lamp", "size": 0x38, "objects": 0, "fields": [
                field("colour", 8), field("light", 0x14), field("shade", 0x20)] }),
            json!({ "name": "Cart", "size": 0x38, "objects": 0, "fields": [
                field("wheels", 8), field("driver", 0x10), field("horse", 0x1c)] }),
        ];
        if with_house {
            types.push(
                json!({ "name": "House", "size": 0x38, "objects": 0, "fields": [
                field("id", 8), field("rent", 0x10), field("state", 0x18),
                field("part", 0x20), field("about", 0x30)] }),
            );
        }
        serde_json::from_value(json!({
            "schema": "sledgehammer.frozen-types/1", "build": "b", "copied_by": "data",
            "types": types, "places": [],
        }))
        .unwrap()
    };
    let known = Known::new(vec![types(true)], Some(map.clone()));
    assert_eq!(known.name_of(house), Some("House"));
    assert_eq!(known.kind_of("House"), Some(house));
    // When the right one is not in the list, no other one takes its place.
    let known = Known::new(vec![types(false)], Some(map));
    assert_eq!(known.name_of(house), None);
}

#[test]
fn what_the_running_game_tells_beats_leads_from_the_file() {
    let report = |grade: Option<&str>, places: &[u32]| {
        let fields: Vec<_> = (places.iter())
            .map(|o| json!({ "name": format!("f{o}"), "offset": o, "kind": "", "size": 0, "grade": grade }))
            .collect();
        serde_json::from_value(json!({
            "schema": "sledgehammer.frozen-types/1", "build": "b", "copied_by": "data",
            "types": [{ "name": "Lamp", "size": 0x20, "objects": 0, "fields": fields }], "places": [],
        }))
        .unwrap()
    };
    let known = Known::new(
        vec![report(None, &[8, 16]), report(Some("lead"), &[8, 16, 20])],
        None,
    );
    assert_eq!((known.types.len(), known.types[0].fields.len()), (1, 2));
}

#[test]
fn what_does_not_hold_is_said() {
    let wanted = wanted();
    let known = known(Some(look(false)));
    let state = State::default();
    let mut answers = Answers::new("b");
    let rock = json!({ "class": "Rock", "field": "Health", "why": "a wrong guess" });
    let rock = serde_json::from_value(rock).unwrap();
    answers.values.insert("player.health".into(), rock);
    let wrong = made(&wanted, &answers, &known, &[], &state);
    assert_eq!(wrong.proofs["player.health"].trust(), Trust::Lead);
    assert!(wrong.reads.is_empty() && wrong.table.get("gameplay").is_none());
    assert_eq!(wrong.left_out["player"], "nobody has decided yet");
    let page = report(&state, &wanted, &wrong);
    assert!(
        page.contains("nothing works without them:** `player`"),
        "{page}"
    );

    // A silent answer and one that nobody asked for are refused.
    answers.values.get_mut("player.health").unwrap().why = " ".into();
    assert!(answers.check(&wanted, "b").unwrap_err().contains("why"));
    answers.values = BTreeMap::new();
    answers.none.insert("player.mana".into(), "none".into());
    assert!(answers.check(&wanted, "b").is_err());

    // A number that nothing has takes nothing away, and one that was there before neither.
    let mut numbers = Numbers::default();
    let now = world(false, 0);
    let mut look = |shown| {
        let word = word(&now);
        numbers.look(&known, &at(&known.alone(), &word), shown)
    };
    let Ok(Found::Left(some)) = look("250") else {
        panic!("the gold is there");
    };
    assert_eq!(look("9999"), Ok(Found::Nowhere(some)));
    assert_eq!(look("250"), Ok(Found::Same(some)));
    assert!(look("a lot").is_err());
    assert_eq!((numbers.shown.len(), numbers.places.len()), (1, some));
    assert!(numbers.sure().is_none(), "it never changed");
}

#[test]
fn field_proof_requires_a_real_change_and_a_valid_restart() {
    use super::ids::Proof;
    for readings in [
        &["7"][..],
        &["7", "7.00", "007"],
        &["7", "11:02"],
        &["7", "8", "bad"],
    ] {
        let proof = Proof {
            on_screen: readings.iter().map(|v| String::from(*v)).collect(),
            ..Proof::default()
        };
        assert_ne!(proof.trust(), Trust::Proven);
    }
    let mut proof = Proof {
        on_screen: vec!["7".into(), "8".into()],
        ..Proof::default()
    };
    assert_eq!(proof.trust(), Trust::Proven);
    proof.restart = Some(false);
    assert_eq!(proof.trust(), Trust::Lead);
}

#[test]
fn equal_readings_do_not_make_two_different_fields_one() {
    let known = known(None);
    let mut numbers: Numbers = serde_json::from_value(json!({
        "shown": ["70", "65"], "restarted": true,
        "places": [
            {"global": 16, "steps": [], "offset": 4, "type": "i32", "moved": true},
            {"global": 24, "steps": [], "offset": 4, "type": "i32", "moved": true}
        ]
    }))
    .unwrap();
    let read = |other: u64, amount: u64| {
        move |address| {
            let value = match address {
                a if a == PROGRAM + 16 => 100,
                a if a == PROGRAM + 24 => other,
                104 | 204 => amount,
                _ => return None,
            };
            Some(value.to_le_bytes())
        }
    };
    // Older state has no information about whether the routes coincide.
    assert!(numbers.ambiguous() && numbers.sure().is_none());
    numbers
        .look(&known, &at(&[], &read(100, 50)), "50")
        .unwrap();
    assert!(numbers.same_field && numbers.sure().is_some());
    // The same two routes split on a scene change. Both still agree with the HUD.
    numbers
        .look(&known, &at(&[], &read(200, 45)), "45")
        .unwrap();
    assert!(numbers.ambiguous() && numbers.sure().is_none());
    assert_eq!(numbers.places.len(), 2);
    // A failed sample must not manufacture a shared destination.
    assert_eq!(
        numbers.look(&known, &at(&[], &read(100, 45)), "40"),
        Ok(Found::Nowhere(2))
    );
    assert!(numbers.ambiguous());
}

#[test]
fn what_a_screen_shows_is_compared_with_how_a_game_keeps_it() {
    let fits = |shown: &str, has: f64, divide: u32, whole: bool| {
        Shown::parse(shown).unwrap().fits(has, divide, whole)
    };
    assert!(fits("87", 86.6, 1, false) && fits("87.5", 87.5, 1, false));
    assert!(!fits("87", 85.9, 1, false));
    // Money in cents.
    assert!(fits("41.25", 4125.0, 100, false) && fits("41.25", 41.25, 1, false));
    assert!(!fits("41.25", 4126.0, 100, false) && !fits("41.25", 41.0, 1, false));
    assert!(fits("138,451", 138_451.0, 1, false) && fits("1,417.25", 141_725.0, 100, false));
    // A clock runs on while somebody types, and may show 12 hours.
    for (has, divide) in [(12.3, 1), (736.0, 60), (44_200.0, 3600), (0.3, 1)] {
        assert!(fits("12:16", has, divide, false), "{has}");
    }
    assert!(fits("3:59", 16.0, 1, true) && fits("3:59", 3.0, 1, true));
    assert!(!fits("15:20", 3.4, 1, false), "that one shows 24 hours");
    assert!(!fits("12:16", 12.2, 1, false) && !fits("12:16", 12.5, 1, false));
    for bad in ["24:00", "3:60", "soon", "NaN", "", "41,25", "1417,250", ","] {
        assert!(Shown::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn a_clock_in_the_programs_own_data_is_found_and_becomes_an_id() {
    let mut wanted = wanted();
    let more = json!({
        "schema": "sledgehammer.wanted/1", "game": "g",
        "things": { "clock": { "about": "the time", "words": ["clock"], "one": true,
            "root": "world.clock" } },
        "values": { "world.time": { "about": "the hour", "of": "clock", "words": ["hour"],
            "reads": "world.hours" } },
    });
    let more: Wanted = serde_json::from_value(more).unwrap();
    wanted.things.extend(more.things);
    wanted.values.extend(more.values);

    let known = known(None);
    // The hour, the minute and the second, and things that look like it for a while.
    let data = |time: [i32; 3]| {
        let words = [7, time[0], time[1], time[2], 12, 10, 0, 0];
        words
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<u8>>()
    };
    let mut numbers = Numbers::default();
    let mut look = |shown: &str, time| {
        let bytes = data(time);
        let word = |at: u64| {
            let from = usize::try_from(at.checked_sub(PROGRAM + 0x1000)?).ok()?;
            bytes.get(from..from + 8)?.try_into().ok()
        };
        let program = [(0x1000, bytes.clone())];
        let at = Where {
            program: &program,
            ..at(&[], &word)
        };
        numbers.look(&known, &at, shown).unwrap()
    };
    let left = |found| match found {
        Found::Left(left) => left,
        other => panic!("{other:?}"),
    };
    let some = left(look("12:10", [12, 10, 5]));
    assert!(left(look("12:31", [12, 31, 40])) < some);
    // Behind midnight, the minute alone looks like all of the time until the hour changes.
    assert_eq!(look("1:05", [13, 5, 2]), Found::Left(1));
    let clock = numbers.sure().expect("it moved");
    assert_eq!((clock.global, clock.minutes_behind), (Some(0x1004), true));
    assert_eq!(
        clock.answer(),
        "\"global\": \"0x1004\", \"type\": \"i32\", \"minutes_behind\": true"
    );

    let mut state = State::default();
    let answer = format!("{{ {}, \"why\": \"the screen\" }}", clock.answer());
    let mut answers = Answers::new("b");
    let answer = serde_json::from_str(&answer).unwrap();
    answers.values.insert("world.time".into(), answer);
    answers.check(&wanted, "b").unwrap();
    // Such a place has to be in the program's data.
    let outside = made(&wanted, &answers, &known, &[], &state);
    assert!(outside.left_out["world.time"].contains("not in the program's data"));

    state.numbers.insert("world.time".into(), numbers);
    let file = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0x90; 0x400])
        .section(".data", SCN_DATA, vec![0; 0x400])
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();
    let at = u64::from(image.sections()[1].virtual_address) + 4;
    answers.values.get_mut("world.time").unwrap().global = Some(format!("{at:#x}"));
    state.numbers.get_mut("world.time").unwrap().places[0].global = Some(at);
    let made = make(Sources {
        wanted: &wanted,
        answers: &answers,
        known: &known,
        image: &image,
        classes: None,
        readable: false,
        other_starts: &[],
        on_screen: &state.on_screen,
        numbers: &state.numbers,
        walks: &state.walks,
    });
    assert_eq!(made.table["ids"]["world.time"]["kind"], "data");
    assert_eq!(made.proofs["world.time"].trust(), Trust::Proven);
    assert!(made.reads["world.time"].here);
    assert_eq!(made.table["ids"]["world.time_minute"]["kind"], "data");
    assert_eq!(
        made.table["gameplay"]["functions"]["world.hours"],
        json!({ "kind": "global", "parts": [
            { "data": "world.time", "type": "i32" },
            { "data": "world.time_minute", "type": "i32", "divide": 60 },
        ] })
    );
    // Nobody has to say what the clock is then.
    state.live_refused = Some("a test".into());
    let next = state.next(&wanted, &answers, &made, Now::default());
    assert!(
        !next.about.contains(&"clock".to_owned()),
        "{:?}",
        next.about
    );
}

#[test]
#[allow(clippy::cast_possible_truncation)]
fn a_clock_is_found_by_watching_it_run() {
    let known = known(None);
    // Real seconds, and how much faster the game's clock runs.
    let (time, speed) = (std::cell::Cell::new(0.0_f64), std::cell::Cell::new(30.0));
    let game = || 12.0 * 60.0 + 10.0 + time.get() * speed.get() / 60.0;
    // The clock's own values come first: the hour, the minute, a decimal, and the minute of the
    // day. Then a counter that runs too fast and one that runs backwards.
    let bytes = || -> Vec<u8> {
        let now = game();
        let decimal = |minutes: f64| ((minutes / 60.0) as f32).to_bits().cast_signed();
        let minute = now.floor() as i32;
        // The same minute with the hour 0, which 12:10 can also mean, stands before all.
        let mut words = vec![
            0,
            minute % 60,
            minute / 60,
            minute % 60,
            decimal(now),
            minute,
            -1,
        ];
        words.extend([
            decimal(735.0 + 9.0 * time.get()),
            -1,
            decimal(738.0 - time.get()),
            -1,
        ]);
        // Hundreds of counters of real seconds that look like a time of day, and as many places
        // that stand still: 12:10 can also be 0:10.
        for i in 0..300 {
            let seconds = 43_800.0 + f64::from(i) + time.get();
            words.extend([
                (seconds as f32).to_bits().cast_signed(),
                seconds as i32,
                0,
                14,
            ]);
        }
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    };
    let held = std::cell::RefCell::new(bytes());
    let word = |at: u64| {
        let from = usize::try_from(at.checked_sub(PROGRAM + 0x1000)?).ok()?;
        held.borrow().get(from..from + 8)?.try_into().ok()
    };
    let runs = std::cell::Cell::new(true);
    let wait = || {
        time.set(time.get() + if runs.get() { 3.0 } else { 0.0 });
        held.replace(bytes());
        Some(3.0)
    };
    let look = |numbers: &mut Numbers, shown: &str| {
        held.replace(bytes());
        let program = [(0x1000, held.borrow().clone())];
        let at = Where {
            program: &program,
            wait: Some(&wait),
            ..at(&[], &word)
        };
        numbers.look(&known, &at, shown).unwrap()
    };
    let shown = || {
        let now = game() as u32;
        format!("{}:{:02}", (now / 60 + 11) % 12 + 1, now % 60)
    };
    let mut numbers = Numbers::default();
    let Found::Left(left) = look(&mut numbers, "12:10") else {
        panic!("it runs");
    };
    assert!(numbers.ran && (4..=5).contains(&left), "{left}");
    assert_eq!(numbers.places[0].global, Some(0x1008));
    assert!(numbers.places[0].minutes_behind);
    // A few minutes later proves little, half an hour does. All are copies of one clock,
    // so no time ever leaves one alone.
    look(&mut numbers, &shown());
    assert!(numbers.best().is_none());
    time.set(100.0);
    assert_eq!(look(&mut numbers, &shown()), Found::Left(3));
    assert_eq!(numbers.best().unwrap().global, Some(0x1008));

    // A clock that comes less than two minutes far is not lost to one that runs faster by chance.
    time.set(0.0);
    speed.set(6.0);
    let mut numbers = Numbers::default();
    look(&mut numbers, "12:10");
    assert_eq!(numbers.places[0].global, Some(0x1008));

    // While time stands still, only the screen can tell them apart.
    runs.set(false);
    time.set(0.0);
    let mut numbers = Numbers::default();
    assert!(matches!(look(&mut numbers, "12:10"), Found::Left(n) if n > 500));
    assert!(!numbers.ran && numbers.best().is_none());
}

/// Two globals that show the same, as a hero and a copy for the screen do, and how to read them.
fn two_globals() -> Numbers {
    serde_json::from_value(json!({
        "shown": ["70", "65"],
        "places": [
            {"global": 16, "offset": 0, "type": "i32", "moved": true},
            {"global": 32, "offset": 0, "type": "i32", "moved": true}
        ]
    }))
    .unwrap()
}

fn holding(first: u64, second: u64) -> impl Fn(u64) -> Option<[u8; 8]> {
    move |address| match address {
        a if a == PROGRAM + 16 => Some(first.to_le_bytes()),
        a if a == PROGRAM + 32 => Some(second.to_le_bytes()),
        _ => None,
    }
}

#[test]
fn of_two_places_that_show_the_same_the_saved_one_counts() {
    let known = known(None);
    let mut numbers = two_globals();
    let same = holding(65, 65);
    assert_eq!(numbers.open(&at(&[], &same)), [PROGRAM + 16, PROGRAM + 32]);
    assert!(numbers.ambiguous());
    // A place that is no candidate changes nothing.
    let other = [(PROGRAM + 48, ValueType::I32)];
    assert_eq!(numbers.saved_from(&at(&[], &same), &other), 0);
    assert!(numbers.ambiguous());
    // Two bytes that looked like four are read as two from here on.
    let saved = [(PROGRAM + 32, ValueType::I16)];
    assert_eq!(numbers.saved_from(&at(&[], &same), &saved), 1);
    assert!(
        numbers.open(&at(&[], &same)).is_empty(),
        "nothing is left to ask"
    );
    let sure = numbers.sure().expect("one counts").clone();
    assert_eq!((sure.global, sure.value), (Some(32), ValueType::I16));
    // The copy may fall behind. It may not take over.
    let behind = holding(65, 9 << 16 | 50);
    numbers.look(&known, &at(&[], &behind), "50").unwrap();
    assert_eq!(numbers.sure().unwrap().global, Some(32));
    let mut numbers = two_globals();
    numbers.saved_from(&at(&[], &same), &saved);
    let found = numbers.look(&known, &at(&[], &holding(40, 41)), "40");
    assert!(matches!(found, Ok(Found::Nowhere(_))));
    assert!(numbers.sure().is_none());
}

#[test]
fn a_save_with_both_places_settles_nothing() {
    let mut numbers = two_globals();
    let same = holding(65, 65);
    let both = [16, 32].map(|g| (PROGRAM + g, ValueType::I32));
    assert_eq!(numbers.saved_from(&at(&[], &same), &both), 2);
    assert!(numbers.ambiguous() && numbers.sure().is_none());
}

#[test]
fn of_several_ways_to_one_place_the_one_from_the_nearest_object_comes_first() {
    let known = known(None);
    let mut numbers: Numbers = serde_json::from_value(json!({
        "shown": ["70", "65"], "restarted": true,
        "places": [
            {"global": 16, "steps": [], "offset": 44, "type": "i32", "moved": true},
            {"global": 24, "steps": [0], "offset": 4, "type": "i32", "moved": true}
        ]
    }))
    .unwrap();
    let read = |address| {
        let value: u64 = match address {
            a if a == PROGRAM + 16 => 100,
            a if a == PROGRAM + 24 => 500,
            500 => 140,
            144 => 50,
            _ => return None,
        };
        Some(value.to_le_bytes())
    };
    numbers.look(&known, &at(&[], &read), "50").unwrap();
    assert!(numbers.same_field);
    assert_eq!(numbers.sure().unwrap().global, Some(24));
}

#[test]
fn a_place_that_is_found_twice_stays_one_and_keeps_what_is_known() {
    let mut numbers = two_globals();
    let spots = vec![numbers.places.pop().unwrap()];
    numbers.take_in(&["65".into()], numbers.places.clone());
    assert_eq!((numbers.places.len(), numbers.shown.len()), (1, 2));
    assert!(numbers.sure().is_some());
    numbers.take_in(&["65".into()], spots);
    assert_eq!((numbers.places.len(), numbers.shown.len()), (2, 1));
}

#[test]
fn a_deferred_step_has_a_serializable_next_action() {
    let wanted = wanted();
    let known = known(None);
    let answers = Answers::new("b");
    let state = State::default();
    let now = Now {
        pid: Some(4),
        loaded: true,
    };
    let next = state.next(&wanted, &answers, &Made::default(), now);
    assert_eq!(next.what, Do::Run(NAMES_IN_DATA));
    let found = known.candidates(&wanted, &answers, &state.walks, "b");
    let pending = next.sorted(&found, &wanted, &state.numbers, &state.walks);
    assert_eq!(serde_json::to_value(&pending).unwrap()["do"], "resume");
    assert!(pending.text.contains(NAMES_IN_DATA));
}

#[test]
fn what_can_be_decided_is_told_apart_from_what_has_to_wait() {
    let wanted = wanted();
    let known = known(None);
    let (answers, mut state) = (Answers::new("b"), State::default());
    state.live_refused = Some("a test".into());
    let made = made(&wanted, &answers, &known, &[], &state);
    let next = state.next(&wanted, &answers, &made, Now::default());
    let all = next.about.len();
    let found = known.candidates(&wanted, &answers, &BTreeMap::new(), "b");
    let next = next.sorted(&found, &wanted, &state.numbers, &state.walks);
    assert!(
        next.about.contains(&"player.health".to_owned()),
        "a name fits"
    );
    assert_eq!(next.by_screen, ["player.gold"]);
    assert!(next.nothing.contains(&"residents".to_owned()));
    let sorted = next.about.len() + next.by_screen.len() + next.nothing.len();
    assert_eq!(sorted, all);
}

#[test]
fn people_walk_and_their_way_holds() {
    let mut wanted = wanted();
    let map = look(false);
    let people = map.societies[0];
    let ways: Vec<_> = map.kinds.iter().flat_map(|k| k.ways.clone()).collect();
    let mut known = known(Some(map));
    let mut score = |moves, again| {
        wanted.things.get_mut("residents").unwrap().moves = moves;
        known.again = again;
        let found = known.candidates(&wanted, &Answers::new("b"), &BTreeMap::new(), "b");
        let one = found.things["residents"].iter().find(|c| c.kind == people);
        one.map_or(0, |c| c.score)
    };
    let plain = score(None, None);
    assert!(score(Some(false), None) != score(Some(true), None));
    assert_eq!(score(None, Some(ways)), plain);
    assert!(score(None, Some(Vec::new())) < plain, "its way was gone");
}

#[test]
fn a_refusal_ends_everything_with_the_running_game() {
    let wanted = wanted();
    let known = known(None);
    let mut state = State {
        live_refused: Some("played online".into()),
        ..State::default()
    };
    state.ended("types-in-file", Outcome::Nothing, "no list".into(), 1.0);
    let answers = Answers::new("b");
    let made = made(&wanted, &answers, &known, &[], &state);
    let now = Now {
        pid: Some(4),
        loaded: true,
    };
    let next = state.next(&wanted, &answers, &made, now);
    assert_eq!((next.what, next.trouble.len()), (Do::Answer, 1));
    assert!(report(&state, &wanted, &made).contains("was not looked at"));
}

#[test]
fn everyone_is_like_the_one_who_was_let_walk() {
    use super::traces::{Walk, WayTo};
    let mut wanted = wanted();
    wanted.things.get_mut("residents").unwrap().moves = Some(true);
    let mut map = look(false);
    // Nothing else tells who the people are.
    let people = map.societies[0];
    (map.societies, map.world) = (Vec::new(), Vec::new());
    map.kinds[people].table = Some(0x500);
    let known = known(Some(map));
    let found = |walks: &BTreeMap<String, Walk>| {
        let all = known.candidates(&wanted, &Answers::new("b"), walks, "b");
        all.things["residents"].first().map(|c| c.kind)
    };
    assert_ne!(found(&BTreeMap::new()), Some(people));
    let way: WayTo = serde_json::from_value(json!({
        "path": { "global": 0x40, "steps": [8], "offset": 0x20 }, "copies": 2, "table": 0x500,
    }))
    .unwrap();
    let walk = Walk {
        ways: vec![way],
        ..Walk::default()
    };
    assert_eq!(found(&[("player".to_owned(), walk)].into()), Some(people));
}

#[test]
fn a_pool_is_read_with_its_free_places() {
    let wanted = wanted();
    let mut map = look(false);
    let people = map.societies[0];
    let way = &mut map.kinds[people].ways[0];
    way.list = Some(Entries {
        at: Some(0x48),
        length: Length::Slots,
        step: 0x2100,
        in_place: true,
        slots: Some(Slots {
            flags: 8,
            count: 0x10,
            free: 0x80,
        }),
    });
    way.steps[0].offset = 0x48;
    let mut answers = Answers::new("b");
    let answer = json!({ "kind": people, "why": "they are people" });
    let answer = serde_json::from_value(answer).unwrap();
    answers.things.insert("residents".into(), answer);
    let id: ValueAnswer = serde_json::from_value(
        json!({ "kind": people, "offset": 0, "type": "u32", "why": "one each" }),
    )
    .unwrap();
    answers.values.insert("resident.id".into(), id);
    let known = known(Some(map));
    let made = made(&wanted, &answers, &known, &[], &State::default());
    let list = &made.table["records"]["residents"]["list"];
    let part = |name: &str| json!(format!("world.residents_{name}"));
    assert_eq!(
        (&list["items"], &list["count"]),
        (&part("first"), &part("count"))
    );
    assert_eq!(
        (&list["flags"], &list["free"]),
        (&part("flags"), &json!(0x80))
    );
    assert_eq!(list["stride"], 0x2100);
}

fn function(words: &[&str]) -> Function {
    Function {
        words: words.iter().map(|w| (*w).to_owned()).collect(),
        ..wanted().functions["game.save_game"].clone()
    }
}

#[test]
fn the_words_tell_what_a_function_does_with_saves() {
    for (words, role) in [
        (&["save game", "write save"][..], Some(Role::Save)),
        (&["load game", "read save"], Some(Role::Load)),
        (&["world loaded", "finish load"], Some(Role::Ready)),
        (&["give gold"], None),
    ] {
        assert_eq!(function(words).role(), role, "{words:?}");
    }
}

fn saves(proven: bool) -> SavesFound {
    let one = |rva, proven| FileFunction {
        rva,
        path: Some("C:\\Users\\somebody\\1.sav".into()),
        bytes: 9,
        numbers: vec!["player.gold".into(); usize::from(proven)],
        on_disk: true,
        proven,
    };
    SavesFound {
        save: vec![one(0x1300, proven), one(0x1200, false)],
        load: vec![one(0x1400, proven)],
        ready: vec![ReadyFunction {
            rva: 0x1500,
            itself: false,
            callers: 2,
        }],
        ..SavesFound::default()
    }
}

#[test]
fn what_a_function_did_with_the_save_beats_its_name() {
    let wanted = wanted();
    let mut known = known(None);
    let first = |known: &Known, answers: &Answers| {
        let all = known.candidates(&wanted, answers, &BTreeMap::new(), "b");
        let all = all.functions.get("game.save_game")?;
        Some((all[0].rva.clone(), all[0].score, all[0].from.clone()))
    };
    let mut answers = Answers::default();
    let (named, by_name, _) = first(&known, &answers).unwrap();
    assert_eq!(named, "0x1200");

    // Only a lead: it adds to the name.
    known.saves = Some(saves(false));
    let (rva, score, from) = first(&known, &answers).unwrap();
    assert_eq!(rva, "0x1200");
    assert!(score > by_name && from.contains("a test, and in a copy"));

    known.saves = Some(saves(true));
    let (rva, _, from) = first(&known, &answers).unwrap();
    assert_eq!(rva, "0x1300");
    assert!(from.contains("player.gold") && !from.contains("somebody"));

    // An answer that only had the name to go by is asked for again, and is in no table.
    let answer = |rva: &str| FunctionAnswer {
        rva: rva.into(),
        why: "its name".into(),
    };
    let save = "game.save_game".to_owned();
    answers.functions.insert(save.clone(), answer("0x1200"));
    assert_eq!(
        known.contradicted(&wanted, &answers),
        std::slice::from_ref(&save)
    );
    assert_eq!(first(&known, &answers).unwrap().0, "0x1300");
    answers.functions.insert(save, answer("0x1300"));
    assert!(known.contradicted(&wanted, &answers).is_empty());
    assert!(first(&known, &answers).is_none());
}

#[test]
fn functions_get_to_save_after_the_second_start_when_nobody_named_them() {
    let wanted = wanted();
    let mut answers = Answers::default();
    let mut state = State {
        starts: vec![1, 2],
        ..State::default()
    };
    for step in [NAMES_IN_DATA, TYPES_IN_MEMORY, WORLD, WORLD_AGAIN] {
        state.ended(step, Outcome::Found, String::new(), 1.0);
    }
    let now = Now {
        pid: Some(2),
        loaded: true,
    };
    let made = Made::default();
    let what =
        |state: &State, answers: &Answers, now| state.next(&wanted, answers, &made, now).what;
    assert_eq!(what(&state, &answers, now), Do::Run(SAVES));
    let menu = Now {
        loaded: false,
        ..now
    };
    assert_ne!(what(&state, &answers, menu), Do::Run(SAVES));
    state.scrambled = true;
    assert_ne!(what(&state, &answers, now), Do::Run(SAVES));
    state.scrambled = false;
    let none = "game.save_game".to_owned();
    answers.none.insert(none, "it has no saves".into());
    assert_ne!(what(&state, &answers, now), Do::Run(SAVES));
}

/// A report of a program with a library whose types have names that would fit.
fn with_a_library(libraries: &serde_json::Value) -> Known {
    let report = json!({
        "schema": "sledgehammer.frozen-types/1", "build": "b", "copied_by": "file",
        "types": [], "libraries": libraries,
    });
    // A copy of the memory has the same types, and does not know whose they are.
    let memory = json!({
        "schema": "sledgehammer.frozen-types/1", "build": "b", "copied_by": "data",
        "types": [
            { "name": "CMS_Health", "size": 0x20, "objects": 0, "fields": [
                { "name": "health", "offset": 8, "kind": "float", "size": 4 }] },
            { "name": "physx::Health", "size": 0x20, "objects": 0, "fields": [
                { "name": "health", "offset": 8, "kind": "float", "size": 4 }] },
        ],
    });
    let read = |r| serde_json::from_value(r).unwrap();
    Known::new(vec![read(memory), read(report)], None)
}

#[test]
fn a_library_gives_no_candidates_and_no_systems() {
    let theirs = json!([{ "name": "OpenSSL", "types": ["CMS_Health"], "fields": 1 }]);
    assert_eq!(with_a_library(&theirs).types(), 0);
    // Without the program's word for it, only the namespace tells.
    let known = with_a_library(&json!([]));
    assert_eq!(known.types(), 1);
    assert!(known.class("CMS_Health").is_some());

    let mut known = with_a_library(&theirs);
    known.class_names = ["IJob", "IJobScheduler", "JobQueue"]
        .map(|name| format!("Graphine::Granite::{name}"))
        .to_vec();
    let list = super::systems::vocabulary::Vocabulary::new();
    let found = super::systems::find(&known, &list, &super::systems::Also::default(), "b");
    assert!(found.systems.is_empty(), "{:?}", found.systems);
    assert_eq!(found.classes, [3, 0]);
}
