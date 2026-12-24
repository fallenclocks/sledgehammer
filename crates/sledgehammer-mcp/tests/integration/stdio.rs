//! The server over stdio, the way an MCP client drives it.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use sledgehammer_scan::testing::call_graph_game;

#[test]
fn ai_names_a_function_through_the_tools() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    let names = dir.path().join("names.json");
    std::fs::write(&exe, &fx.file).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .arg(&exe)
        .arg("--names")
        .arg(&names)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut next_id = 0;
    let mut rpc = |method: &str, params: Value| -> Value {
        next_id += 1;
        let msg = json!({ "jsonrpc": "2.0", "id": next_id, "method": method, "params": params });
        writeln!(stdin, "{msg}").unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], next_id, "{reply}");
        reply
    };
    let call = |rpc: &mut dyn FnMut(&str, Value) -> Value, name: &str, args: Value| -> Value {
        let r = rpc("tools/call", json!({ "name": name, "arguments": args }));
        assert!(r["result"]["isError"].is_null(), "{r}");
        r["result"]["structuredContent"].clone()
    };

    let init = rpc(
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "0" } }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    let tools = rpc("tools/list", json!({}));
    let available = tools["result"]["tools"].as_array().unwrap();
    assert_eq!(available.len(), 22);
    assert_eq!(init["result"]["serverInfo"]["mode"], "developer");
    assert_eq!(
        init["result"]["serverInfo"]["allowedTools"],
        json!(available.iter().map(|t| &t["name"]).collect::<Vec<_>>())
    );
    assert!(!available.iter().any(|t| t["name"] == "set_signature"));
    let ok = call(
        &mut rpc,
        "check_play_script",
        json!({ "script": { "name": "jump", "steps": [{ "repeat": 3, "steps": [{ "marker": "jump" }, { "press": "SPACE" }, { "wait_ms": 1000 }] }] } }),
    );
    assert_eq!(ok["markers"], 3, "{ok}");
    let bad = rpc(
        "tools/call",
        json!({ "name": "check_play_script", "arguments": { "script": { "steps": [{ "press": "NOPE" }] } } }),
    );
    assert_eq!(bad["result"]["isError"], true);
    assert!(bad["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("unknown key"));

    let overview = call(&mut rpc, "overview", json!({}));
    assert_eq!(
        overview["named_by_evidence"]["registry_name"], 8,
        "{overview}"
    );
    assert_eq!(overview["named_by_evidence"]["rtti_slot"], 1, "{overview}");

    let f8 = format!("{:#x}", fx.f[8]);
    let next = call(&mut rpc, "next_unnamed", json!({ "limit": 5 }));
    assert_eq!(next["items"][0]["rva"], f8.as_str(), "{next}");

    let ctx = call(&mut rpc, "function_context", json!({ "rva": f8 }));
    assert_eq!(ctx["strings"][0], "spawn failed: %s");
    assert_eq!(ctx["callees"][0]["name"], "NATIVE_0");

    let found = call(&mut rpc, "search_strings", json!({ "query": "SPAWN" }));
    assert_eq!(found["items"][0]["functions"][0]["rva"], f8.as_str());

    let p = call(
        &mut rpc,
        "propose_name",
        json!({ "rva": f8, "name": "SpawnPed", "confidence": 0.7, "reasoning": "logs spawn failed, calls NATIVE_0" }),
    );
    assert_eq!(p["outcome"], "added", "{p}");
    let f3 = format!("{:#x}", fx.f[3]);
    let kept = call(
        &mut rpc,
        "propose_name",
        json!({ "rva": f3, "name": "Guess", "confidence": 0.99 }),
    );
    assert_eq!(kept["outcome"], "kept");
    assert_eq!(kept["current"]["name"], "NATIVE_3");

    let bad = rpc(
        "tools/call",
        json!({ "name": "propose_name", "arguments": { "rva": f8, "name": "X", "confidence": 3 } }),
    );
    assert_eq!(bad["result"]["isError"], true);
    let unknown = rpc("nope", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);

    let found = call(&mut rpc, "search_names", json!({ "query": "spawnped" }));
    assert_eq!(found["items"][0]["evidence"], "ai_proposed");

    // Neither tool can inject an ABI onto a stronger, registry-derived record.
    for (name, arguments) in [
        (
            "set_signature",
            json!({"rva":f3,"signature":"fn(ptr,f32)->bool"}),
        ),
        (
            "propose_name",
            json!({"rva":f3,"signature":"fn()","name":"Guess","confidence":0.99}),
        ),
        (
            "propose_name",
            json!({"rva":f3,"evidence":"mutation_verified","name":"Guess","confidence":1.0}),
        ),
    ] {
        let result = rpc("tools/call", json!({"name":name,"arguments":arguments}));
        assert_eq!(result["result"]["isError"], true, "{result}");
    }
    let f9 = format!("{:#x}", fx.f[9]);
    let unnamed = rpc(
        "tools/call",
        json!({ "name": "set_signature", "arguments": { "rva": f9, "signature": "fn()" } }),
    );
    assert_eq!(unnamed["result"]["isError"], true, "{unnamed}");
    let bad_type = rpc(
        "tools/call",
        json!({ "name": "propose_name", "arguments": { "rva": f9, "name": "X", "confidence": 0.5, "signature": "fn(Vector3)" } }),
    );
    assert_eq!(bad_type["result"]["isError"], true, "{bad_type}");

    drop(stdin);
    assert!(child.wait().unwrap().success());

    // The proposal was saved, and survives a restart without being overwritten by rules.
    let saved: Value = serde_json::from_slice(&std::fs::read(&names).unwrap()).unwrap();
    assert_eq!(saved["names"][fx.f[8].to_string()]["name"], "SpawnPed");
    assert!(saved["names"][fx.f[3].to_string()]["signature"].is_null());
    let session = sledgehammer_mcp::Session::open(&fx.file, Some(names)).unwrap();
    assert_eq!(
        session
            .names()
            .get(sledgehammer_scan::Rva(fx.f[8]))
            .unwrap()
            .name,
        "SpawnPed"
    );
}

#[test]
fn name_books_cannot_be_reused_or_overwritten_by_another_build() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("names.json");
    let open = |bytes: &[u8]| sledgehammer_mcp::Session::open(bytes, Some(path.clone()));
    let propose = |session: &mut sledgehammer_mcp::Session| {
        let msg = json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "propose_name", "arguments": {
                "rva": format!("{:#x}", fx.f[8]), "name": "Spawn", "confidence": 0.6
            }}
        });
        session.handle(&msg).unwrap()["result"].clone()
    };

    let mut other = fx.file.clone();
    other.push(0); // Same code, different file digest.
    let mut stale = open(&other).unwrap();
    let mut session = open(&fx.file).unwrap();
    assert!(propose(&mut session)["isError"].is_null());
    let original = std::fs::read(&path).unwrap();
    let book: Value = serde_json::from_slice(&original).unwrap();
    assert_eq!(
        book["format"],
        sledgehammer_discover::naming::NAME_BOOK_FORMAT
    );
    assert_eq!(book["exe_sha256"], session.exe_sha256());
    assert!(open(&other).is_err());
    assert_eq!(propose(&mut stale)["isError"], true);
    assert!(stale.names().get(sledgehammer_scan::Rva(fx.f[8])).is_none());
    assert_eq!(std::fs::read(&path).unwrap(), original);

    let legacy = br#"{"format":1,"names":{}}"#;
    std::fs::write(&path, legacy).unwrap();
    assert!(open(&fx.file).is_err());
    assert_eq!(propose(&mut session)["isError"], true);
    assert_eq!(std::fs::read(&path).unwrap(), legacy);
}

#[test]
fn free_play_is_a_flag_the_developer_passes() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    std::fs::write(&exe, &fx.file).unwrap();
    let tools_with = |flags: &[&str]| -> Vec<String> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
            .arg(&exe)
            .args(flags)
            // No game runs under this name, so nothing here can reach one.
            .args(["--live-pipe", "sledgehammer-test-no-such-game"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut rpc = |id: u32, method: &str, params: Value| -> Value {
            let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
            writeln!(stdin, "{msg}").unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            let reply: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(reply["id"], id, "{reply}");
            reply
        };
        let list = rpc(1, "tools/list", json!({}));
        // With no game there is no session to play in, look at or end; a failed call
        // answers once and sends nothing else.
        for (id, tool) in [(2, "live_trace"), (3, "live_screenshot"), (4, "live_end")] {
            let r = rpc(id, "tools/call", json!({ "name": tool, "arguments": {} }));
            assert_eq!(r["result"]["isError"], true, "{r}");
        }
        drop(stdin);
        assert!(child.wait().unwrap().success());
        list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };
    let plain = tools_with(&[]);
    assert!(plain.iter().any(|n| n == "live_screenshot"), "{plain:?}");
    assert!(!plain.iter().any(|n| n == "live_play"), "{plain:?}");
    let free = tools_with(&["--free-play"]);
    for tool in [
        "live_play",
        "live_play_status",
        "live_focus_game",
        "live_hud_watch",
        "live_feed_burst",
        "live_react",
        "live_steer",
        "trace_around",
    ] {
        assert!(free.iter().any(|n| n == tool), "{tool}: {free:?}");
    }
    assert_eq!(free.len(), plain.len() + 7 + 7, "{free:?}");
}
