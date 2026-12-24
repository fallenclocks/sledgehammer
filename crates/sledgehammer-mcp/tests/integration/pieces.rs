//! `list_pieces`, `piece_context` and `propose_names`.

use serde_json::{json, Value};
use sledgehammer_mcp::Session;
use sledgehammer_scan::testing::{call_graph_game, source_files_game, SourceFiles};

fn call(session: &mut Session, name: &str, arguments: &Value) -> Value {
    let params = json!({ "name": name, "arguments": arguments });
    let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params });
    session.handle(&msg).unwrap()["result"].clone()
}

fn ok(session: &mut Session, name: &str, arguments: &Value) -> Value {
    let result = call(session, name, arguments);
    assert!(result["isError"].is_null(), "{result}");
    result["structuredContent"].clone()
}

#[test]
fn a_model_finds_a_piece_and_reads_it() {
    let game = source_files_game(SourceFiles::default());
    let mut session = Session::open(&game.file, None).unwrap();
    let list = ok(&mut session, "list_pieces", &json!({ "offset": 98 }));
    assert_eq!(
        (&list["pieces"], &list["found"]),
        (&json!(100), &json!(100))
    );
    let lines = list["lines"].as_array().unwrap();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].as_str().unwrap().starts_with("P98 12f "), "{list}");

    let found = ok(
        &mut session,
        "list_pieces",
        &json!({ "query": "text 1161" }),
    );
    assert_eq!(found["found"], 1);
    let line = found["lines"][0].as_str().unwrap();
    assert!(line.starts_with("P96 12f 276b | \"text 1161\""), "{line}");

    let page = ok(
        &mut session,
        "piece_context",
        &json!({ "piece": 96, "limit": 3 }),
    );
    assert_eq!(page["functions"], 12);
    let text = page["page"].as_str().unwrap();
    assert!(text.contains("\n#3 ") && !text.contains("\n#4 "), "{text}");
    assert!(page["order"].is_string(), "{page}");
    let rva = format!("{:#x}", game.f[1161]);
    let by_address = ok(&mut session, "piece_context", &json!({ "rva": rva }));
    assert_eq!(by_address["piece"], 96);
    for bad in [json!({ "piece": 100 }), json!({ "rva": "0x5" }), json!({})] {
        assert_eq!(call(&mut session, "piece_context", &bad)["isError"], true);
    }
}

#[test]
fn a_model_hears_that_source_files_were_joined() {
    for joined in [false, true] {
        let layout = SourceFiles {
            joined,
            ..SourceFiles::default()
        };
        let mut session = Session::open(&source_files_game(layout).file, None).unwrap();
        for tool in ["list_pieces", "piece_context"] {
            let answer = ok(&mut session, tool, &json!({ "piece": 5 }));
            assert_eq!(answer["warning"].is_string(), joined, "{answer}");
        }
    }
}

#[test]
fn names_that_a_model_is_not_sure_of_are_only_descriptions() {
    let game = source_files_game(SourceFiles::default());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("names.json");
    let mut session = Session::open(&game.file, Some(path.clone())).unwrap();
    let rva = |i: usize| format!("{:#x}", game.f[i]);
    let one = |i: usize, name: &str, confidence: f64| json!({ "rva": rva(i), "name": name, "confidence": confidence, "reasoning": "why" });
    let mut forged = one(64, "Door::Lock", 0.9);
    forged["evidence"] = json!("mutation_verified");
    let names = json!([
        one(61, "Door::Open", 0.8),
        one(62, "Door::Close", 0.79),
        one(62, "Door::Shut", 0.5),
        one(61, "Door::Peek", 0.7),
        one(63, "Door::Knock", 1.5),
        forged,
        json!({ "rva": "0x5", "name": "X", "confidence": 0.9 }),
    ]);
    let answer = ok(&mut session, "propose_names", &json!({ "names": names }));
    let results = answer["results"].as_array().unwrap().iter();
    let outcomes: Vec<_> = results.map(|r| r["outcome"].as_str()).collect();
    assert_eq!(
        outcomes,
        [
            Some("added"),
            Some("described"),
            Some("kept"),
            Some("kept"),
            None,
            None,
            None
        ]
    );
    assert_eq!(answer["results"][6]["rva"], "0x5");
    assert!(answer["results"][6]["error"].is_string());

    // Saved, and still no name after a restart.
    let mut session = Session::open(&game.file, Some(path)).unwrap();
    let names = &session.names().names;
    assert_eq!(names.len(), 1);
    assert_eq!(names[&game.f[61]].name, "Door::Open");
    let context = ok(&mut session, "function_context", &json!({ "rva": rva(62) }));
    assert_eq!(context["name"], Value::Null);
    assert_eq!(context["description"]["text"], "Door::Close: why");
    let page = ok(&mut session, "piece_context", &json!({ "piece": 5 }));
    let page = page["page"].as_str().unwrap();
    assert!(page.contains(" Door::Open (ai_proposed)"), "{page}");
    assert!(page.contains(" perhaps: Door::Close: why"), "{page}");

    // A name takes the place of the description.
    let names = json!({ "names": [one(62, "Door::Shut", 0.9)] });
    ok(&mut session, "propose_names", &names);
    assert_eq!(session.names().names[&game.f[62]].name, "Door::Shut");
    assert!(session.names().descriptions.is_empty());
}

#[test]
fn a_program_without_pieces_says_why() {
    let mut session = Session::open(&call_graph_game().file, None).unwrap();
    for tool in ["list_pieces", "piece_context"] {
        let result = call(&mut session, tool, &json!({ "piece": 0 }));
        assert_eq!(result["isError"], true);
        let why = result["content"][0]["text"].as_str().unwrap();
        assert!(why.contains("not linked by Microsoft's linker"), "{why}");
    }
}
