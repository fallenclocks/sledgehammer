//! The synthetic exchange that FableExt's `fablex observations export` produces from a
//! generated installation. FableExt pins the same file and digest in
//! `crates/fablex-cli/tests/fixtures/observations/exchange-example.json`, so either side
//! changing the format fails a test. FableExt is not needed here: the importer reads the
//! normalized file directly, against an inventory built from its own declared digests.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_discover::observations::{
    schema_version, Inventory, Limits, Observations, Status, VerifiedSource,
};

const EXAMPLE: &str = include_str!("../fixtures/exchange-example.json");
/// SHA-256 of the example with `\r` removed. Change both repositories together.
const EXAMPLE_SHA256: &str = "2f16af378f531c244e252b8761d07a14594f9a656b5a95a3a6d5bfe3fec57159";

fn example() -> Value {
    serde_json::from_str(EXAMPLE).unwrap()
}

fn inventory(doc: &Value) -> Inventory {
    let mut inventory = Inventory::new();
    for s in doc["sources"].as_array().unwrap() {
        inventory.insert(
            s["locator"].as_str().unwrap().into(),
            VerifiedSource {
                sha256: s["sha256"].as_str().unwrap().into(),
                is_module: false,
            },
        );
    }
    inventory.insert(
        "Game.exe".into(),
        VerifiedSource {
            sha256: doc["build"].as_str().unwrap().into(),
            is_module: true,
        },
    );
    inventory
}

fn read(doc: &Value) -> Result<Observations, (Status, String)> {
    let mut set = None;
    let report = Observations::read_into(
        doc.to_string().as_bytes(),
        doc["build"].as_str().unwrap(),
        &inventory(&example()),
        Limits::default(),
        || false,
        |s| set = Some(s),
    );
    set.ok_or((report.status, report.detail))
}

#[test]
fn the_pinned_example_is_shared_byte_for_byte() {
    let digest: String = Sha256::digest(EXAMPLE.replace('\r', "").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, EXAMPLE_SHA256);
    assert_eq!(
        schema_version(example()["schema"].as_str().unwrap()),
        Some((1, 1))
    );
}

#[test]
fn adapter_facts_join_inside_one_package_and_never_invent_a_handler() {
    let set = read(&example()).unwrap();
    let explain = |k: &str| serde_json::to_value(set.query(k)).unwrap();
    // A content adapter supplies no native routes, so the selector request stops.
    let advance = explain("choice.7");
    assert_eq!(advance["outcome"], "missing_route");
    assert_eq!(advance["handlers"], json!([]));
    assert_eq!(advance["exportable"], false);
    // choice -> action -> selector, both members of the same package.
    assert_eq!(advance["evidence"].as_array().unwrap().len(), 2);
    assert_eq!(advance["sources"].as_array().unwrap().len(), 2);
    assert_eq!(explain("choice.9")["outcome"], "missing_route");
    let entry = explain("choice.10");
    assert_eq!(entry["outcome"], "content_only");
    assert_eq!(entry["content"], json!(["record.entry.7"]));
    assert_eq!(explain("record.entry.7")["choices"], json!(["choice.10"]));
    // Equal display text in another table is not a key and links nothing.
    assert_eq!(explain("Advance")["outcome"], "unknown");
    assert_eq!(explain("journal.page")["outcome"], "unknown");
    // Archive members keep separate provenance under the shared package digest.
    let members: Vec<_> = set
        .sources()
        .iter()
        .filter_map(|s| s.member.clone())
        .collect();
    assert_eq!(members, ["actions.bxml", "dialogue.bxml"]);
    let canonical = serde_json::to_value(&set).unwrap();
    assert_eq!(
        serde_json::to_value(read(&canonical).unwrap()).unwrap(),
        canonical
    );
}

#[test]
fn unknown_versions_and_escaping_members_are_refused() {
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut doc = example();
        f(&mut doc);
        read(&doc).map(|_| ()).unwrap_err()
    };
    let schema = |s: &'static str| move |d: &mut Value| d["schema"] = json!(s);
    let (status, detail) = edit(&schema("sledgehammer.observations/2"));
    assert_eq!(status, Status::Unsupported);
    assert!(detail.starts_with("unsupported_major"), "{detail}");
    let (status, detail) = edit(&schema("sledgehammer.observations/1.2"));
    assert_eq!(status, Status::Unsupported);
    assert!(detail.starts_with("unsupported_minor"), "{detail}");
    assert_eq!(
        edit(&schema("sledgehammer.observations/x")).0,
        Status::Unsupported
    );
    for bad in [
        "sledgehammer.observations/01.1",
        "sledgehammer.observations/1.01",
    ] {
        assert_eq!(edit(&schema(bad)).0, Status::Unsupported, "{bad}");
    }
    // Members exist only from 1.1.
    assert_eq!(
        edit(&schema("sledgehammer.observations/1")).0,
        Status::Invalid
    );
    for member in [
        "../actions.bxml",
        "/actions.bxml",
        "a/../../b",
        "C:/x",
        "a\\b",
    ] {
        let (status, _) = edit(&|d: &mut Value| d["sources"][2]["member"] = json!(member));
        assert_eq!(status, Status::Invalid, "{member}");
    }
}

#[test]
fn version_one_point_zero_documents_keep_their_identities() {
    // Without members, a 1.0 and an equivalent 1.1 document produce the same keys.
    let mut doc = example();
    let sources = doc["sources"].as_array_mut().unwrap();
    sources.retain(|s| s["member"].is_null());
    let keep: Vec<String> = sources
        .iter()
        .map(|s| s["id"].as_str().unwrap().into())
        .collect();
    doc["records"]
        .as_array_mut()
        .unwrap()
        .retain(|r| keep.iter().any(|k| k == r["source"].as_str().unwrap()));
    doc["schema"] = json!("sledgehammer.observations/1");
    let old = serde_json::to_value(read(&doc).unwrap()).unwrap();
    doc["schema"] = json!("sledgehammer.observations/1.1");
    let new = serde_json::to_value(read(&doc).unwrap()).unwrap();
    assert_eq!(old["records"], new["records"]);
    assert_eq!(old["sources"], new["sources"]);
}
