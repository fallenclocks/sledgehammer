//! From a made-up game to its table.

use std::collections::BTreeMap;

use serde_json::json;
use sledgehammer_emu::frozen::Source;
use sledgehammer_scan::testing::{PeBuilder, SCN_CODE};
use sledgehammer_scan::PeImage;

use super::ids::{make, Made, Sources, Trust};
use super::join::{Known, NamedFunction};
use super::numbers::Numbers;
use super::state::{
    report, Do, Now, Outcome, State, NAMES_IN_DATA, TYPES_IN_MEMORY, WORLD, WORLD_AGAIN,
};
use super::{fits, words_of, Answers, Wanted};
use crate::living::map::Map;
use crate::living::tests::{look, world, World, PEOPLE_GLOBAL, PLAYER_GLOBAL, PROGRAM};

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
    })
}

fn word(world: &World) -> impl Fn(u64) -> Option<[u8; 8]> + '_ {
    |at| {
        let mut bytes = [0; 8];
        world.read(at, &mut bytes).then_some(bytes)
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
    let found = known.candidates(&wanted, &answers, "b");
    assert_eq!(found.things["player"][0].kind, player);
    assert_eq!(found.things["residents"][0].kind, people);
    assert_eq!(found.values["player.health"][0].field, "m_fHealth");
    assert_eq!(found.functions["game.save_game"][0].rva, "0x1200");
    assert!(found.values["player.gold"].is_empty());
    let page = found.page(&wanted, &state.numbers);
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
        let found = numbers.look(&known, &root, shown, PROGRAM, &word(&now));
        found.unwrap();
    }
    let gold = numbers.sure().expect("one place").clone();
    assert_eq!((gold.kind, gold.offset), (player, 0x18));
    state.numbers.insert("player.gold".into(), numbers);
    let gold = json!({ "kind": gold.kind, "offset": gold.offset, "type": gold.value,
        "why": "two numbers from the screen" });
    let gold = serde_json::from_value(gold).unwrap();
    answers.values.insert("player.gold".into(), gold);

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
    assert_eq!((known.types().len(), known.types()[0].fields.len()), (1, 2));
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

    // A number that nothing has starts the search again.
    let mut numbers = Numbers::default();
    let now = world(false, 0);
    let mut look = |shown| {
        let word = word(&now);
        numbers.look(&known, &known.alone(), shown, PROGRAM, &word)
    };
    look("250").unwrap();
    assert!(look("9999").is_err());
    assert!(numbers.shown.is_empty());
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
