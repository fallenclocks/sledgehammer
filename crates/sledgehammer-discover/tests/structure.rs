//! Structural evidence remains build scoped and imported notes never replace disk evidence.
use serde_json::json;
use sledgehammer_discover::{
    naming::file_sha256,
    project,
    structure::{self, Annotations, Provider},
};
use sledgehammer_scan::testing::call_graph_game;

#[test]
fn graph_depth_and_exchange_are_bounded_and_scoped() {
    let fx = call_graph_game();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("fixture.exe"), &fx.file).unwrap();
    project::run(
        &root,
        &out,
        &project::IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();
    let build = file_sha256(&fx.file);
    let subject = format!("{build}+0x{:X}", fx.f[0]);
    let run = |depth, exe: Option<&[u8]>, notes: Option<&[u8]>| {
        structure::query(&out, &subject, depth, exe, notes)
    };
    let first = run(1, Some(&fx.file), None).unwrap();
    let nodes = first["neighborhood"]["nodes"].as_array().unwrap();
    assert!(nodes.len() > 1 && nodes.len() <= 32);
    assert!(nodes.iter().all(|n| n["depth"].as_u64().unwrap() <= 1));
    assert!(first["native"]["block_count"].as_u64().unwrap() > 0);
    let exchange = first["neighborhood"]["exchange"].to_string();
    let next = run(2, None, Some(exchange.as_bytes())).unwrap();
    assert!(next["neighborhood"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n["depth"] == 2));
    assert_eq!(next["annotations"]["status"], "unverified");
    assert!(next["annotations"]["count"].as_u64().unwrap() > 0);
    assert!(run(3, None, None).is_err());
    assert!(run(1, Some(&[0]), None).is_err());
    assert!(structure::query(&out, &format!("{}+0x1", "a".repeat(64)), 1, None, None).is_err());
}

#[test]
fn stale_or_malformed_data_cannot_be_imported_as_observations() {
    let build = "b".repeat(64);
    let note = json!({"kind":"write","function":12,"field":"Record+0xC:u32"});
    let mut doc = json!({"schema":"sledgehammer.structure/1","build":build,"provider":"test","version":"1",
        "notes":[note,note,{"kind":"call","caller":5,"callee":7}]});
    let check = |v: &serde_json::Value| Annotations(v.to_string().as_bytes()).summarize(&build, 12);
    assert_eq!(check(&doc).unwrap()["count"], 1);
    doc["notes"][0]["field"] = json!("Record+0xC:f32");
    assert!(check(&doc).is_err());
    doc["notes"] = json!([]);
    doc["build"] = json!("a".repeat(64));
    assert!(check(&doc).is_err());
    doc["build"] = json!(build);
    doc["signature"] = json!("forged");
    assert!(check(&doc).is_err());
}
