//! Trace tools: the model finds what runs on a key press and names it as live-traced.

use std::process::{Command, Stdio};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_mcp::Session;
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_trace::{Trace, TraceWriter};

const SPACE: u32 = 0x20;

/// 20 s: F0 runs throughout; F8 runs for 300 ms after each of four Space presses.
fn trace_bytes(sha: &str, f0: u32, f8: u32) -> Vec<u8> {
    let mut w = TraceWriter::new(Vec::new(), 100, sha).unwrap();
    let presses = [4_000u64, 8_000, 12_000, 16_000];
    for i in 0..200u64 {
        let t = i * 100;
        if presses.contains(&t) {
            w.input(t, SPACE, true).unwrap();
            w.input(t + 30, SPACE, false).unwrap();
        }
        let mut hits = vec![(f0, 5)];
        if presses.iter().any(|p| (*p..p + 300).contains(&t)) {
            hits.push((f8, 2));
        }
        w.window(t, 10, &mut hits).unwrap();
    }
    w.finish().unwrap()
}

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn call(s: &mut Session, name: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }))
        .unwrap();
    assert!(r["result"]["isError"].is_null(), "{r}");
    r["result"]["structuredContent"].clone()
}

#[test]
fn around_a_key_press_names_the_function() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();

    // A trace from another EXE is refused.
    let other = Trace::read(&trace_bytes("00ff", fx.f[0], fx.f[8])).unwrap();
    assert!(s.add_trace("other", other).is_err());

    let trace = Trace::read(&trace_bytes(&sha(&fx.file), fx.f[0], fx.f[8])).unwrap();
    s.add_trace("session.shtrace", trace).unwrap();

    let tools = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 20);

    let eps = call(&mut s, "trace_episodes", json!({}));
    assert!(eps["total"].as_u64().unwrap() >= 1, "{eps}");

    let f8 = format!("{:#x}", fx.f[8]);
    let r = call(&mut s, "trace_around", json!({ "key": "space" }));
    assert_eq!(r["occurrences"], 4);
    assert_eq!(r["functions"][0]["rva"], f8.as_str(), "{r}");
    assert_eq!(r["functions"][0]["b"], 0.0);

    let tl = call(&mut s, "trace_timeline", json!({ "rva": f8 }));
    assert_eq!(tl["points"].as_array().unwrap().len(), 12);

    // One steady episode: nothing to contrast it with.
    let c = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "trace_contrast", "arguments": { "a": [0] } } }))
        .unwrap();
    assert_eq!(c["result"]["isError"], true, "{c}");

    // Leads: the tapped key points at F8; F0 is named already, so it is left out.
    let leads = call(&mut s, "trace_leads", json!({}));
    assert_eq!(leads["taps"][0]["key"], "SPACE", "{leads}");
    assert_eq!(leads["taps"][0]["presses"], 4, "{leads}");
    assert_eq!(
        leads["taps"][0]["functions"][0]["rva"],
        f8.as_str(),
        "{leads}"
    );
    assert_eq!(
        leads["taps"][0]["functions"].as_array().unwrap().len(),
        1,
        "{leads}"
    );
    let ctx = call(&mut s, "function_context", json!({ "rva": f8 }));
    assert_eq!(ctx["trace_presence"][0]["windows"], 12, "{ctx}");
    let o = call(&mut s, "overview", json!({}));
    assert_eq!(o["traces"][0]["functions_seen"], 2, "{o}");
    assert_eq!(o["traces"][0]["unnamed_seen"], 1, "{o}");
    assert!(o["workflow"].as_str().unwrap().starts_with("trace_leads"));

    // Even a sampled location cannot promote its proposed meaning.
    let p = call(
        &mut s,
        "propose_name",
        json!({ "rva": f8, "name": "SpawnPed", "confidence": 0.6 }),
    );
    assert_eq!(p["outcome"], "added");
    let rejected = s.handle(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
        "name":"propose_name","arguments":{"rva":f8,"name":"OnJumpPressed","confidence":0.8,"evidence":"live_traced"}
    }})).unwrap();
    assert_eq!(rejected["result"]["isError"], true);
    assert_eq!(s.names().names[&fx.f[8]].name, "SpawnPed");
    let f9 = format!("{:#x}", fx.f[9]);
    let bad = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "propose_name", "arguments": { "rva": f9, "name": "X", "confidence": 0.5, "evidence": "live_traced" } } }))
        .unwrap();
    assert_eq!(bad["result"]["isError"], true);

    let o = call(&mut s, "overview", json!({}));
    assert_eq!(o["traces"][0]["label"], "session.shtrace");
}

#[test]
fn binary_loads_traces() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    let tr = dir.path().join("session.shtrace");
    std::fs::write(&exe, &fx.file).unwrap();
    std::fs::write(&tr, trace_bytes(&sha(&fx.file), fx.f[0], fx.f[8])).unwrap();
    let ok = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .arg(&exe)
        .arg("--trace")
        .arg(&tr)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );

    std::fs::write(&tr, trace_bytes("00ff", fx.f[0], fx.f[8])).unwrap();
    let bad = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .arg(&exe)
        .arg("--trace")
        .arg(&tr)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
}

/// F0 is on the stack everywhere and calls F8; F8 does its own work only after Space.
/// Stack counts see F8 everywhere, leaf counts see the press.
#[test]
fn leaf_counts_find_what_stack_counts_miss() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let (f0, f8) = (fx.f[0], fx.f[8]);
    let mut w = TraceWriter::new(Vec::new(), 100, &sha(&fx.file)).unwrap();
    let presses = [4_000u64, 8_000, 12_000, 16_000];
    for i in 0..200u64 {
        let t = i * 100;
        if presses.contains(&t) {
            w.input(t, SPACE, true).unwrap();
            w.input(t + 30, SPACE, false).unwrap();
        }
        let mut hits = vec![(f0, 10), (f8, 10)];
        let mut leaf = if presses.iter().any(|p| (*p..p + 300).contains(&t)) {
            vec![(f8, 5), (f0, 5)]
        } else {
            vec![(f0, 10)]
        };
        w.window_with_leaf(t, 10, &mut hits, &mut leaf).unwrap();
    }
    s.add_trace("leaf.shtrace", Trace::read(&w.finish().unwrap()).unwrap())
        .unwrap();
    let f8 = format!("{f8:#x}");

    let stack = call(
        &mut s,
        "trace_around",
        json!({ "key": "SPACE", "count": "stack" }),
    );
    assert_eq!(stack["count"], "stack");
    assert!(stack["functions"].as_array().unwrap().is_empty(), "{stack}");
    let leaf = call(&mut s, "trace_around", json!({ "key": "SPACE" }));
    assert_eq!(leaf["count"], "leaf", "{leaf}");
    assert_eq!(leaf["functions"][0]["rva"], f8.as_str(), "{leaf}");
    let leads = call(&mut s, "trace_leads", json!({}));
    assert_eq!(leads["count"], "leaf");
    assert_eq!(
        leads["taps"][0]["functions"][0]["rva"],
        f8.as_str(),
        "{leads}"
    );
}

#[test]
fn trace_events_finds_an_unmarked_change_and_reviews_it() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    let mut w = TraceWriter::new(Vec::new(), 100, &sha(&fx.file)).unwrap();
    // 30 s: fx.f[8] and many others run for 15 s, then only fx.f[0].
    for i in 0..300u64 {
        let mut hits: Vec<(u32, u32)> = if i < 150 {
            (0..40u32)
                .map(|j| (0x9000 + j, 1))
                .chain([(fx.f[8], 1)])
                .collect()
        } else {
            vec![(fx.f[0], 1)]
        };
        let mut leaf = hits.clone();
        w.window_with_leaf(i * 100, 10, &mut hits, &mut leaf)
            .unwrap();
    }
    s.add_trace("free-roam", Trace::read(&w.finish().unwrap()).unwrap())
        .unwrap();
    let d = call(&mut s, "trace_events", json!({}));
    assert_eq!(d["count"], "leaf", "{d}");
    assert_eq!(d["stack_fallback"], false);
    let m = &d["moments"][0];
    assert_eq!(m["direction"], "drop", "{d}");
    assert_eq!(m["uncertainty_ms"], 2000);
    let t = m["t_ms"].as_u64().unwrap();
    assert!((13_000..=15_000).contains(&t), "{t}");

    let r = call(
        &mut s,
        "trace_events",
        json!({ "at_ms": 15_000, "span_ms": 2000 }),
    );
    let rising = r["rising"].as_array().unwrap();
    assert_eq!(rising.len(), 0, "{r}");
    assert!(r["falling"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rva"] == format!("{:#x}", fx.f[8])));
}

#[test]
fn trace_occurrences_counts_once_per_action() {
    let fx = call_graph_game();
    let mut s = Session::open(&fx.file, None).unwrap();
    // F8 runs in one window after each of 6 actions; F0 after actions and controls.
    let mut w = TraceWriter::new(Vec::new(), 100, &sha(&fx.file)).unwrap();
    let act = |k: u64| 2000 + k * 3000;
    for i in 0..400u64 {
        let t = i * 100;
        let mut hits = vec![(0x10, 1)];
        if let Some(k) = (0..12u64).find(|&k| (act(k)..act(k) + 500).contains(&t)) {
            hits.push((fx.f[0], 1));
            if k < 6 && t == act(k) + 200 {
                hits.push((fx.f[8], 1));
            }
        }
        let mut leaf = hits.clone();
        w.window_with_leaf(t, 10, &mut hits, &mut leaf).unwrap();
    }
    s.add_trace("t", Trace::read(&w.finish().unwrap()).unwrap())
        .unwrap();
    let labels: Vec<Value> = (0..12u64)
        .map(|k| json!({ "t_ms": act(k), "role": if k < 6 { "positive" } else { "matched_negative" }, "cohort": "c" }))
        .collect();
    let o = call(&mut s, "trace_occurrences", json!({ "labels": labels }));
    assert_eq!(o["status"], "scored", "{o}");
    assert_eq!(o["can_certify"], true);
    let first = &o["functions"][0];
    assert_eq!(first["rva"], format!("{:#x}", fx.f[8]));
    assert_eq!(first["score"], 1.0);
    assert_eq!(first["median_lag_ms"], 200);
}
