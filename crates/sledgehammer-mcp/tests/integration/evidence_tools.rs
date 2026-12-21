//! The evidence tools give the same packets as the discovery library and CLI.
use std::fs;

use serde_json::{json, Value};
use sledgehammer_discover::evidence::{self, Page};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::project::{run, IndexOptions};
use sledgehammer_mcp::Session;
use sledgehammer_scan::testing::call_graph_game;

fn call(session: &mut Session, name: &str, args: Value) -> Value {
    let reply = session
        .handle(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": name, "arguments": args }
        }))
        .unwrap();
    reply["result"]["structuredContent"].clone()
}

#[test]
fn mcp_evidence_matches_the_library_and_stays_build_scoped() {
    let fx = call_graph_game();
    let sha = file_sha256(&fx.file);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("game.exe"), &fx.file).unwrap();
    let pack = b"generated choices";
    fs::write(root.join("choices.csv"), pack).unwrap();
    let handler = format!("{sha}+0x{:X}", fx.f[0]);
    let writer = format!("{sha}+0x{:X}", fx.f[1]);
    let facts = json!({
        "schema": "sledgehammer.observations/1", "fixture": false, "build": sha,
        "sources": [
            {"id":"d", "kind":"content", "locator":"choices.csv", "sha256":file_sha256(pack),
             "reader":"sample", "version":"1", "domain":"quest"},
            {"id":"r", "kind":"registration", "locator":"game.exe", "sha256":sha,
             "reader":"sample", "version":"1", "domain":"quest"},
            {"id":"a", "kind":"access", "locator":"game.exe", "sha256":sha,
             "reader":"sample", "version":"1", "domain":"quest"}
        ],
        "records": [
            {"id":"1", "source":"d", "subject":"choice.7", "predicate":"requests",
             "object":"action.advance", "scope":"quest"},
            {"id":"2", "source":"d", "subject":"action.advance", "predicate":"uses_selector",
             "object":"0x2A", "scope":"quest_vm.u16"},
            {"id":"3", "source":"r", "subject":"0x2A", "predicate":"routes_to",
             "object":handler, "scope":"quest_vm.u16"},
            {"id":"4", "source":"a", "subject":handler, "predicate":"calls",
             "object":writer, "scope":sha},
            {"id":"5", "source":"a", "subject":writer, "predicate":"writes",
             "object":"quest_instance+0x28:u16", "scope":sha}
        ]
    });
    let input = tmp.path().join("facts.json");
    fs::write(&input, facts.to_string()).unwrap();
    let options = IndexOptions {
        observations: Some(input),
        ..IndexOptions::default()
    };
    run(&root, &out, &options, false, false, false).unwrap();

    let mut session = Session::open(&fx.file, None).unwrap();
    let listed = |s: &mut Session| {
        let r = s
            .handle(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}))
            .unwrap();
        r["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "evidence")
    };
    assert!(!listed(&mut session));
    let mut other = fx.file.clone();
    other.push(0);
    assert!(session.attach_project(out.clone(), other).is_err());
    session
        .attach_project(out.clone(), fx.file.clone())
        .unwrap();
    assert!(listed(&mut session));

    let packet = call(
        &mut session,
        "evidence",
        json!({"query": "choice.7", "limit": 40}),
    );
    assert_eq!(packet["data"]["outcome"], "supported_path");
    assert_eq!(packet["data"]["handlers"], json!([handler]));
    assert_eq!(packet["data"]["writers"], json!([writer]));
    assert_eq!(packet["data"]["fields"], json!(["quest_instance+0x28:u16"]));
    let page = Page {
        cursor: None,
        limit: Some(40),
    };
    let library =
        serde_json::to_value(evidence::explain(&out, "choice.7", &page).unwrap()).unwrap();
    assert_eq!(packet, library);

    let fields = call(
        &mut session,
        "inspect_struct",
        json!({"owner": "quest_instance"}),
    );
    assert_eq!(fields["items"][0]["writers"], json!([writer]));
    assert_eq!(fields["items"][0]["origin"], json!(["supplied"]));
    let stale = call(
        &mut session,
        "evidence",
        json!({"query": "choice.7", "cursor": format!("{}:1", "0".repeat(64))}),
    );
    assert_eq!(stale["error"], "stale_cursor");
    let bare = call(
        &mut session,
        "function_evidence",
        json!({"function": "0x1100"}),
    );
    assert_eq!(bare["error"], "bad_subject");

    // function_context carries the project's facts for that function.
    let context = call(
        &mut session,
        "function_context",
        json!({"rva": format!("{:#x}", fx.f[0])}),
    );
    assert_eq!(context["project_evidence"]["data"]["routes"], 1);
    assert_eq!(context["project_evidence"]["data"]["callees"], 1);
}

#[test]
fn audit_tool_needs_no_model_and_rejects_fake_citations() {
    let fx = call_graph_game();
    let sha = file_sha256(&fx.file);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("game.exe"), &fx.file).unwrap();
    run(&root, &out, &IndexOptions::default(), false, false, false).unwrap();
    let mut session = Session::open(&fx.file, None).unwrap();
    session.attach_project(out, fx.file.clone()).unwrap();
    let subject = format!("{sha}+0x{:X}", fx.f[0]);
    let result = call(
        &mut session,
        "audit_consistency",
        json!({"proposal": {
            "subject": subject, "status": "inferred_role", "label": "Tick",
            "support": ["o12"]
        }}),
    );
    assert_eq!(result["outcome"], "contradicted");
    assert_eq!(result["issues"][0]["kind"], "unknown_evidence");
    let reviewed = call(
        &mut session,
        "audit_consistency",
        json!({
            "proposal": {"subject": subject, "status": "unknown"},
            "critiques": [{"subject": subject, "outcome": "consistent_with_packet",
                           "facts": ["o1"], "reason": "fine"}]
        }),
    );
    assert_eq!(reviewed["outcome"], "needs_evidence");
    assert_eq!(reviewed["rejected"][0][1], "cites unknown fact o1");
}
