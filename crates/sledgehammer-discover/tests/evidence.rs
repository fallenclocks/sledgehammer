//! Cross-query cursor isolation on synthetic observations.
use std::fs;

use serde_json::json;
use sledgehammer_discover::evidence::{self, Error, Page};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::project::{run, IndexOptions};
use sledgehammer_scan::testing::call_graph_game;

#[test]
fn cursors_follow_one_query_across_page_sizes() {
    let fx = call_graph_game();
    let sha = file_sha256(&fx.file);
    let function = format!("{sha}+0x{:X}", fx.f[0]);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    let input = tmp.path().join("observations.json");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("main.exe"), &fx.file).unwrap();
    let records: Vec<_> = ["state+0x0:u8", "state+0x2:u16", "state+0x4:u32"]
        .iter()
        .enumerate()
        .map(|(id, field)| {
            json!({
                "id":id.to_string(), "source":"a", "subject":function,
                "predicate":"writes", "object":field, "scope":sha
            })
        })
        .collect();
    let doc = json!({
        "schema":"sledgehammer.observations/1", "fixture":false, "build":sha,
        "sources":[{"id":"a","kind":"access","locator":"main.exe","sha256":sha,
            "reader":"sample","version":"1","domain":"quest"}],
        "records":records
    });
    fs::write(&input, doc.to_string()).unwrap();
    let options = IndexOptions {
        observations: Some(input),
        ..IndexOptions::default()
    };
    run(&root, &out, &options, false, false, false).unwrap();

    let first = Page {
        limit: Some(1),
        cursor: None,
    };
    let packet = evidence::inspect_struct(&out, "state", &first).unwrap();
    assert_eq!(packet.items[0]["bytes"], 1);
    let next = Page {
        cursor: Some(packet.next.unwrap()),
        limit: Some(2),
    };
    let rest = evidence::inspect_struct(&out, "state", &next).unwrap();
    assert_eq!(rest.items[0]["bytes"], 2);
    assert_eq!(rest.items[1]["bytes"], 4);
    assert!(rest.next.is_none());
    assert_eq!(
        evidence::inspect_struct(&out, "other", &next).unwrap_err(),
        Error::BadCursor
    );
    assert_eq!(
        evidence::explain(&out, "state", &next).unwrap_err(),
        Error::BadCursor
    );
    let legacy = Page {
        cursor: Some(format!("{}:1", packet.revision)),
        limit: None,
    };
    assert_eq!(
        evidence::inspect_struct(&out, "state", &legacy).unwrap_err(),
        Error::BadCursor
    );

    run(&root, &out, &IndexOptions::default(), true, false, false).unwrap();
    assert_eq!(
        evidence::inspect_struct(&out, "state", &next).unwrap_err(),
        Error::StaleCursor
    );
}
