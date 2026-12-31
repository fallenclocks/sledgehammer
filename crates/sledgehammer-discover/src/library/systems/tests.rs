//! Systems of made-up games.

use std::collections::BTreeMap;

use serde_json::json;

use super::vocabulary::{Part, Usual, Vocabulary};
use super::*;
use crate::frozen_types::FrozenTypes;
use crate::library::{Answers, ThingAnswer, Wanted};
use crate::living::tests::look;

fn words(name: &str) -> Vec<String> {
    words_of(name)
}

fn ids(list: &Vocabulary, name: &str) -> Vec<(String, bool)> {
    let hits = list.hits(&words(name)).into_iter();
    hits.map(|h| (list.systems[h.system].id.clone(), h.strong))
        .collect()
}

fn types(types: &serde_json::Value) -> FrozenTypes {
    serde_json::from_value(json!({
        "schema": "sledgehammer.frozen-types/1", "build": "b", "copied_by": "file",
        "types": types, "places": [],
        "values": [{ "name": "QuestStage", "values": [["Open", 0], ["Done", 1]],
            "read_from": { "from": "data", "rva": 0 } }],
    }))
    .unwrap()
}

fn field(name: &str, offset: u32, kind: &str) -> serde_json::Value {
    json!({ "name": name, "offset": offset, "kind": kind, "size": 4 })
}

fn game() -> FrozenTypes {
    types(&json!([
        { "name": "Player", "size": 0x28, "vtables": [0x400], "objects": 1, "fields": [
            field("m_fHealth", 0x10, "float"), field("m_fMaxHealth", 0x14, "float"),
            field("m_pWallet", 0x20, "Wallet*")] },
        { "name": "Wallet", "size": 0x20, "objects": 1, "fields": [
            field("m_iGold", 8, "int32"), field("m_iDebt", 12, "int32")] },
        { "name": "WalletWidget", "size": 0x20, "objects": 1, "fields": [
            field("m_iGold", 8, "int32")] },
        { "name": "VkVendorInfo", "size": 8, "objects": 0, "fields": [
            field("vendorID", 0, "int32")] },
        { "name": "RelationshipComponent", "size": 0x20, "objects": 2, "fields": [
            field("m_pSpouse", 8, "Resident*"), field("m_iAffection", 16, "int32")] },
        { "name": "RelationshipManager", "size": 0x20, "objects": 1, "fields": [] },
        { "name": "QuestLog", "size": 0x20, "objects": 1, "fields": [
            field("m_CurrentQuest", 8, "Quest*")] },
        { "name": "SilverCrownDoor", "size": 8, "objects": 0, "fields": [
            field("owner", 0, "Player*"), field("wallet", 4, "Wallet*")] },
        { "name": "SilverCrownChest", "size": 8, "objects": 0, "fields": [
            field("wallet", 0, "Wallet*")] },
        { "name": "SilverCrownRing", "size": 8, "objects": 0, "fields": [] },
    ]))
}

fn found(known: &Known) -> Systems {
    find(known, &Vocabulary::new(), &Also::default(), "b")
}

#[test]
fn blind_file_naming_uses_the_library_rules_without_promoting_a_field() {
    let mut known = Known::new(vec![game()], None);
    let expected = found(&known);
    let result = FileClues::default().name(&mut known, &Vocabulary::new(), &[], "b");
    assert_eq!(result, expected);
    assert!(result
        .systems
        .iter()
        .all(|s| { s.observed_values.is_empty() && s.trust != Trust::Proven }));
}

fn of<'a>(systems: &'a Systems, id: &str) -> &'a System {
    let found = systems.systems.iter().find(|s| s.id == id);
    found.unwrap_or_else(|| panic!("no {id} in {systems:#?}"))
}

#[test]
fn the_list_of_systems_is_sound() {
    let list = Vocabulary::new();
    let mut ids: Vec<&str> = list.systems.iter().map(|s| s.id.as_str()).collect();
    ids.sort_unstable();
    let all = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), all, "an ID is there twice");
    let mut of: BTreeMap<&str, &str> = BTreeMap::new();
    for system in &list.systems {
        assert!(!system.about.is_empty() && !system.words.is_empty());
        for word in &system.words {
            assert_eq!(word, &word.to_lowercase());
            let other = of.insert(word, &system.id);
            assert!(other.is_none(), "{word} names {other:?} and {}", system.id);
            let hits = list.hits(&words(word));
            assert!(
                hits.iter().any(|h| list.systems[h.system].id == system.id),
                "{word} does not lead to {}",
                system.id
            );
        }
    }
}

#[test]
fn a_name_speaks_of_a_system() {
    let list = Vocabulary::new();
    let one = |id: &str, strong| vec![(id.to_owned(), strong)];
    assert_eq!(ids(&list, "CRelationshipMgr"), one("relationships", true));
    assert_eq!(ids(&list, "monsterentry"), one("monsters", true));
    assert_eq!(ids(&list, "m_nHitPoints"), one("health", true));
    // Part of a longer word or term is nothing of its own.
    assert!(ids(&list, "HttpRequest").is_empty());
    assert!(ids(&list, "ListItem").is_empty());
    assert!(ids(&list, "ThunderboltPort").is_empty());
    assert_eq!(list.part(&words("QuestWidget")), Part::Shown);
    assert_eq!(list.part(&words("VkBuffer")), Part::Machinery);
    assert_eq!(list.part(&words("QuestLog")), Part::Game);
}

#[test]
fn systems_are_found_by_the_names_of_a_game() {
    let known = Known::new(vec![game()], None);
    let systems = found(&known);
    let relations = of(&systems, "relationships");
    assert_eq!(
        (relations.trust, relations.from),
        (Trust::Likely, Road::Names)
    );
    assert_eq!(relations.values[0].class, "RelationshipComponent");
    assert!(relations
        .values
        .iter()
        .any(|v| v.field == "m_iAffection" && v.offset == Some(16)));
    let money = of(&systems, "money");
    assert!(money.trust <= Trust::Likely);
    assert_eq!(money.values[0].field, "m_iGold");
    assert_eq!(money.values[0].class, "Wallet", "the widget only shows it");
    let widget = money
        .things
        .iter()
        .find(|t| t.shown)
        .expect("the widget is told");
    assert_eq!(widget.class.as_deref(), Some("WalletWidget"));
    assert_eq!(of(&systems, "quests").choices, ["QuestStage"]);
    assert!(
        !systems.systems.iter().any(|s| s.id == "shops"),
        "a maker of graphics cards is no shop"
    );
    assert!(systems.nothing.contains(&"weather".to_owned()));
    // What no list has is called by the game's own word.
    let own: Vec<&System> = systems
        .systems
        .iter()
        .filter(|s| s.from == Road::OwnWord)
        .collect();
    assert_eq!(own.len(), 1, "{own:#?}");
    assert_eq!(
        (own[0].name.as_str(), own[0].all_things),
        ("Silver crown", 3)
    );

    let page = page(&systems);
    assert!(page.contains("`Wallet.m_iGold` at +0x8, i32"), "{page}");
    assert!(
        page.contains("Still open: no object of it was seen"),
        "{page}"
    );
}

#[test]
fn the_report_has_no_name_of_the_game() {
    let mut wanted = Wanted::default();
    for id in ["money", "weather", "bards"] {
        wanted
            .systems
            .insert(id.into(), crate::library::Expected::default());
    }
    let page = summary(&found(&Known::new(vec![game()], None)), &wanted);
    for name in ["Wallet", "m_iGold", "Silver", "QuestLog"] {
        assert!(!page.contains(name), "{name} in {page}");
    }
    assert!(page.contains("| Money |"), "{page}");
    assert!(
        page.contains("- `weather`: nothing speaks for it"),
        "{page}"
    );
    assert!(page.contains("- `bards`: nothing speaks for it"), "{page}");
}

#[test]
fn a_framework_can_add_words() {
    let more = Usual {
        id: "bards".into(),
        name: "Bards".into(),
        about: "Singers".into(),
        words: vec!["silver crown".into()],
        weak: Vec::new(),
        texts: Vec::new(),
    };
    let known = Known::new(vec![game()], None);
    let systems = find(&known, &Vocabulary::with(&[more]), &Also::default(), "b");
    assert_eq!(of(&systems, "bards").all_things, 3);
}

#[test]
fn screen_evidence_belongs_to_the_individual_value() {
    let known = Known::new(vec![game()], None);
    let baseline = found(&known);
    let proven = ["player.gold".to_owned(), "player.gold".to_owned()];
    let also = Also {
        proven: &proven,
        ..Also::default()
    };
    let systems = find(&known, &Vocabulary::new(), &also, "b");
    assert_eq!(of(&systems, "money").trust, of(&baseline, "money").trust);
    assert_eq!(of(&systems, "money").observed_values, ["player.gold"]);
    assert!(of(&systems, "quests").observed_values.is_empty());
}

#[test]
fn what_people_do_points_to_systems_without_a_name() {
    let mut map = look(false);
    let people = map.societies[0];
    for kind in &mut map.kinds {
        kind.name = None;
    }
    let systems = found(&Known::new(Vec::new(), Some(map)));
    for id in ["residents", "relationships"] {
        let system = of(&systems, id);
        assert_eq!(system.from, Road::Behaviour);
        assert!(
            system.trust >= Trust::Likely,
            "nothing is sure without a name"
        );
        assert_eq!(system.things[0].kind, Some(people));
        assert!(system.things[0].why.is_some() && system.things[0].members > 0);
    }
    // Nobody is told as unknown who has a system already.
    assert!(systems.unknown.iter().all(|u| u.kind != people));
}

fn wanted() -> Wanted {
    serde_json::from_value(json!({
        "schema": "sledgehammer.wanted/1", "game": "test",
        "things": { "player": { "about": "The player", "words": ["player"], "one": true,
            "root": "world.player", "need": "must" } },
        "values": {},
    }))
    .unwrap()
}

#[test]
fn a_system_that_is_taken_becomes_entries_with_answers() {
    let map = look(false);
    let player = (map.kinds.iter()).position(|k| k.name.as_deref() == Some("Player"));
    let known = Known::new(vec![game()], Some(map));
    let systems = found(&known);
    let mut wanted = wanted();
    let mut more = Wanted::default();
    let mut answers = Answers::new("b");
    let answer = ThingAnswer {
        kind: player,
        why: "its name".into(),
        ..ThingAnswer::default()
    };
    answers.things.insert("player".into(), answer);

    let health = of(&systems, "health");
    let taken = accept(health, &known, &wanted, &mut more, &mut answers).unwrap();
    assert!(
        taken.values.contains(&"health.player.health".to_owned()),
        "{taken:?}"
    );
    let value = &more.values["health.player.health"];
    assert_eq!(value.of, "player", "the player has it");
    let money = of(&systems, "money");
    let taken = accept(money, &known, &wanted, &mut more, &mut answers).unwrap();
    assert_eq!(taken.things, ["money.wallet"], "nothing seen leads there");

    merge(&mut wanted, &more);
    wanted.check().unwrap();
    answers.check(&wanted, "b").unwrap();
    // A second time there is nothing new.
    assert!(accept(health, &known, &wanted, &mut more, &mut answers).is_err());
    // The quests are only known by a pointer.
    let quests = of(&systems, "quests");
    assert!(accept(quests, &known, &wanted, &mut more, &mut answers).is_err());
}

#[test]
fn a_label_of_the_screen_becomes_a_value() {
    let list = Vocabulary::new();
    let wanted = wanted();
    let mut more = Wanted::default();
    let id = adopt("Skill Points", &list, &wanted, &mut more).unwrap();
    assert_eq!(id, "player.skill_points");
    assert!(
        more.values[&id].about.contains("Skills"),
        "{:?}",
        more.values[&id]
    );
    assert_eq!(more.values[&id].of, "player");
    assert!(adopt("world.renown", &list, &wanted, &mut more).is_err());
    let mut both = wanted.clone();
    both.things
        .insert("clock".into(), wanted.things["player"].clone());
    assert!(adopt("renown", &list, &both, &mut more).is_err());
    assert_eq!(
        adopt("player.renown", &list, &both, &mut more).unwrap(),
        "player.renown"
    );
    assert!(adopt("--", &list, &wanted, &mut more).is_err());
    assert!(adopt("gold", &list, &Wanted::default(), &mut more).is_err());
}
