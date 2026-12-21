//! All data are synthetic, including the build and source digests.
use serde_json::{json, Value};
use sledgehammer_discover::observations::{Inventory, Observations, VerifiedSource};

const FIXTURE: &str = include_str!("../fixtures/observations.json");

fn data() -> (Value, Inventory) {
    let mut doc: Value = serde_json::from_str(FIXTURE).unwrap();
    let mut inventory = Inventory::new();
    let build = "ab".repeat(32);
    let pack = "cd".repeat(32);
    doc["fixture"] = json!(false);
    doc["build"] = json!(build);
    for s in doc["sources"].as_array_mut().unwrap() {
        let module = s["kind"] != "content";
        let digest = if module { &build } else { &pack };
        s["sha256"] = json!(digest);
        s["reader"] = json!("sample");
        s["version"] = json!("1");
        s["domain"] = json!("quest");
        inventory.insert(
            s["locator"].as_str().unwrap().to_owned(),
            VerifiedSource {
                sha256: digest.clone(),
                is_module: module,
            },
        );
    }
    let doc = doc.to_string().replace("module_a", &build);
    (serde_json::from_str(&doc).unwrap(), inventory)
}

fn parse(doc: &Value, inventory: &Inventory) -> Result<Observations, String> {
    Observations::read(doc.to_string().as_bytes(), &"ab".repeat(32), inventory)
}

#[test]
fn scope_and_direction_survive_reordering_duplicates_and_roundtrip() {
    let (mut doc, inventory) = data();
    let set = parse(&doc, &inventory).unwrap();
    assert_eq!(set.len(), 17);
    let explain = |k| serde_json::to_value(set.query(k)).unwrap();
    let forward = explain("choice.7");
    assert_eq!(forward["outcome"], "supported_path");
    assert_eq!(forward["exportable"], false);
    assert_eq!(
        forward["handlers"],
        json!([format!("{}+0x1020", "ab".repeat(32))])
    );
    assert_eq!(forward["fields"], json!(["quest_instance+0x28:u16"]));
    assert_eq!(forward["evidence"].as_array().unwrap().len(), 5);
    assert_eq!(forward["sources"].as_array().unwrap().len(), 4);
    let reverse = explain("quest_instance+0x28:u16");
    assert_eq!(reverse["choices"], json!(["choice.7"]));
    assert_eq!(reverse["evidence"].as_array().unwrap().len(), 5);
    assert_eq!(explain("journal_view+0x28:u16")["choices"], json!([]));
    assert_eq!(explain("choice.8")["outcome"], "missing_route");
    assert_eq!(explain("choice.9")["outcome"], "ambiguous");
    assert_eq!(explain("choice.9")["handlers"].as_array().unwrap().len(), 2);
    assert_eq!(explain("choice.10")["outcome"], "content_only");
    assert_eq!(explain("record.entry.7")["choices"], json!(["choice.10"]));
    assert_eq!(explain("Advance")["outcome"], "unknown");
    assert_eq!(explain("choice.70")["outcome"], "unknown");
    let rows = doc["records"].as_array_mut().unwrap();
    rows.push(rows[0].clone());
    rows.reverse();
    doc["sources"].as_array_mut().unwrap().reverse();
    let canonical = serde_json::to_value(&set).unwrap();
    assert_eq!(
        serde_json::to_value(parse(&doc, &inventory).unwrap()).unwrap(),
        canonical
    );
    assert_eq!(
        serde_json::to_value(parse(&canonical, &inventory).unwrap()).unwrap(),
        canonical
    );
}

#[test]
fn aliases_and_translations_cannot_create_or_amplify_links() {
    let (mut doc, inventory) = data();
    let mut translation = doc["records"][15].clone();
    translation["scope"] = json!("de");
    translation["id"] = json!("translation");
    translation["object"] = json!("Weiter");
    let rows = doc["records"].as_array_mut().unwrap();
    rows.push(translation);
    rows.push(json!({"id":"new","source":"dialogue_fixture","subject":"choice.7","predicate":"unknown_event","object":"action.preview","scope":"quest"}));
    let set = parse(&doc, &inventory).unwrap();
    assert_eq!(set.records().len(), 19);
    assert_eq!(set.query("choice.7").localization_families, 1);
    assert_eq!(set.query("choice.7").evidence.len(), 5);
    doc["sources"][2]["domain"] = json!("other");
    assert_eq!(
        serde_json::to_value(parse(&doc, &inventory).unwrap().query("choice.7")).unwrap()
            ["outcome"],
        "missing_route"
    );
    doc["records"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["predicate"] != "routes_to");
    assert!(parse(&doc, &inventory)
        .unwrap()
        .query("choice.7")
        .handlers
        .is_empty());
}

#[test]
fn malformed_envelopes_cannot_be_activated() {
    let (doc, inventory) = data();
    assert!(Observations::read(FIXTURE.as_bytes(), &"ab".repeat(32), &inventory).is_err());
    for (pointer, replacement) in [
        ("/schema", json!("sledgehammer.observations/2")),
        ("/build", json!("cd".repeat(32))),
        ("/fixture", json!(true)),
        ("/sources/1/id", json!("dialogue_fixture")),
        ("/sources/0/locator", json!("../quest")),
        ("/sources/0/sha256", json!("ef".repeat(32))),
        ("/sources/0/reader", json!("")),
        ("/records/0/source", json!("nope")),
        ("/records/1/id", json!("o1")),
        ("/records/1/object", json!("0x10000")),
        ("/records/1/scope", json!("quest_vm")),
        ("/records/2/object", json!("module_a+0x1020")),
        (
            "/records/2/object",
            json!(format!("{}+0x1020", "cd".repeat(32))),
        ),
        ("/records/4/scope", json!("cd".repeat(32))),
        ("/records/5/object", json!("+0x28:u16")),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(pointer).unwrap() = replacement;
        assert!(parse(&bad, &inventory).is_err(), "{pointer}");
    }
}

#[test]
fn bounded_reader_reports_outcomes_and_publishes_only_complete_documents() {
    use sledgehammer_discover::observations::{Limits, Status};
    let (doc, inventory) = data();
    let bytes = doc.to_string();
    let build = "ab".repeat(32);
    let mut published = 0;
    let mut run = |input: &str, limits, cancel| {
        Observations::read_into(
            input.as_bytes(),
            &build,
            &inventory,
            limits,
            || cancel,
            |set| published += set.len(),
        )
    };
    let status = run(&bytes, Limits::default(), false);
    assert_eq!(status.status, Status::Supported);
    assert_eq!((status.sources, status.records), (5, 17));
    let unsupported = bytes.replace("observations/1", "observations/2");
    assert_eq!(
        run(&unsupported, Limits::default(), false).status,
        Status::Unsupported
    );
    assert_eq!(run("{", Limits::default(), false).status, Status::Invalid);
    assert_eq!(run(&bytes, Limits::default(), true).status, Status::Partial);
    for limit in [
        Limits {
            bytes: 128,
            ..Default::default()
        },
        Limits {
            entries: 5,
            ..Default::default()
        },
        Limits {
            field_bytes: 8,
            ..Default::default()
        },
        Limits {
            depth: 1,
            ..Default::default()
        },
    ] {
        assert_ne!(run(&bytes, limit, false).status, Status::Supported);
    }
    assert_eq!(published, 17);
}

#[test]
fn calls_are_cycle_safe_and_depth_exhaustion_is_explicit() {
    use sledgehammer_discover::observations::Outcome;
    let (mut doc, inventory) = data();
    let mut call = doc["records"][4].clone();
    let rows = doc["records"].as_array_mut().unwrap();
    call["id"] = json!("back");
    let caller = call["subject"].take();
    call["subject"] = call["object"].take();
    call["object"] = caller;
    rows.push(call.clone());
    let set = parse(&doc, &inventory).unwrap();
    assert_eq!(set.query("choice.7").outcome, Outcome::SupportedPath);
    for i in 0..20 {
        call["id"] = json!(format!("call-{i}"));
        call["subject"] = call["object"].take();
        call["object"] = json!(format!("{}+0x{:X}", "ab".repeat(32), 0x2000 + i));
        doc["records"].as_array_mut().unwrap().push(call.clone());
    }
    let set = parse(&doc, &inventory).unwrap();
    assert_eq!(set.query("choice.7").outcome, Outcome::Truncated);
}

#[test]
fn reverse_lookup_keeps_competing_routes_separate_from_the_observed_path() {
    use sledgehammer_discover::observations::Outcome;
    let (mut doc, inventory) = data();
    let mut write = doc["records"][5].clone();
    write["id"] = json!("preview-write");
    write["subject"] = doc["records"][11]["object"].clone();
    write["object"] = json!("preview+0x28:u16");
    doc["records"].as_array_mut().unwrap().push(write);
    let set = parse(&doc, &inventory).unwrap();
    let result = set.query("preview+0x28:u16");
    assert_eq!(result.outcome, Outcome::Ambiguous);
    assert_eq!(result.choices.into_iter().collect::<Vec<_>>(), ["choice.9"]);
    assert_eq!(result.handlers.len(), 1);
    assert_eq!(result.writers.len(), 1);
    let detail = serde_json::to_value(set.query("preview+0x28:u16")).unwrap();
    assert_eq!(
        detail["conflicts"][0]["object"],
        doc["records"][12]["object"]
    );
    assert_eq!(detail["conflicts"].as_array().unwrap().len(), 1);
    // An unrelated registry with the same selector cannot create a conflict.
    assert_eq!(
        set.query("quest_instance+0x28:u16").outcome,
        Outcome::SupportedPath
    );
}

#[test]
fn reverse_lookup_checks_the_declaration_and_action_too() {
    use sledgehammer_discover::observations::Outcome;
    for (index, replacement) in [(0, "action.missing"), (1, "0x002B")] {
        let (mut doc, inventory) = data();
        let mut other = doc["records"][index].clone();
        other["id"] = json!("alternative");
        other["object"] = json!(replacement);
        doc["records"].as_array_mut().unwrap().push(other);
        let set = parse(&doc, &inventory).unwrap();
        assert_eq!(set.query("choice.7").outcome, Outcome::Ambiguous);
        assert_eq!(
            set.query("quest_instance+0x28:u16").outcome,
            Outcome::Ambiguous
        );
    }
}

#[test]
fn reverse_field_key_does_not_imply_one_layout_across_modules() {
    use sledgehammer_discover::observations::Outcome;
    let (mut doc, mut inventory) = data();
    let mut other = doc["sources"][4].clone();
    let sha = "ef".repeat(32);
    other["id"] = json!("other");
    other["locator"] = json!("other.dll");
    other["sha256"] = json!(sha);
    doc["sources"].as_array_mut().unwrap().push(other);
    inventory.insert(
        "other.dll".into(),
        VerifiedSource {
            sha256: sha.clone(),
            is_module: true,
        },
    );
    let mut write = doc["records"][5].clone();
    write["id"] = json!("orphan");
    write["source"] = json!("other");
    write["subject"] = json!(format!("{sha}+0x1200"));
    write["scope"] = json!(sha);
    doc["records"].as_array_mut().unwrap().push(write);
    let set = parse(&doc, &inventory).unwrap();
    assert_eq!(set.query("choice.7").outcome, Outcome::SupportedPath);
    assert_eq!(set.query("choice.7").writers.len(), 1);
    let result = set.query("quest_instance+0x28:u16");
    assert_eq!(result.outcome, Outcome::Ambiguous);
    assert_eq!(result.writers.len(), 2);
}

#[test]
fn archive_members_are_content_only() {
    let (mut doc, inventory) = data();
    doc["schema"] = json!("sledgehammer.observations/1.1");
    assert!(parse(&doc, &inventory).is_ok());
    let native = doc["sources"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["kind"] == "registration")
        .unwrap();
    native["member"] = json!("registry.bin");
    let error = parse(&doc, &inventory).unwrap_err();
    assert!(error.contains("native"), "{error}");
}
