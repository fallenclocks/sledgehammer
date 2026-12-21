//! The live tools against a fake game: scan, narrow, watch, read hits with names, and
//! propose a caught function as live-traced.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sledgehammer_mcp::Session;
use sledgehammer_scan::testing::call_graph_game;

fn call(s: &mut Session, name: &str, args: Value) -> Value {
    let r = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": args } }))
        .unwrap();
    r["result"].clone()
}

fn ok(s: &mut Session, name: &str, args: Value) -> Value {
    let r = call(s, name, args);
    assert!(r["isError"].is_null(), "{r}");
    r["structuredContent"].clone()
}

#[test]
fn scan_watch_and_name() {
    let fx = call_graph_game();
    let sha: String = Sha256::digest(&fx.file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut s = Session::open(&fx.file, None).unwrap();
    let f3 = fx.f[3];
    let sent: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = Arc::clone(&sent);
    let game_sha = Arc::new(Mutex::new(sha.clone()));
    let gs = Arc::clone(&game_sha);
    s.set_live_link(Box::new(move |req: &Value| {
        log.lock().unwrap().push(req.clone());
        Ok(match req["cmd"].as_str().unwrap() {
            "status" => json!({ "ok": true, "exe_sha256": *gs.lock().unwrap() }),
            "scan_first" => json!({ "ok": true, "candidates": 300 }),
            "scan_next" => json!({ "ok": true, "candidates": 1 }),
            "watch" => json!({ "ok": true, "armed": 1 }),
            "hits" => json!({ "ok": true, "state": { "totals": [2] }, "hits": [
                { "slot": 0, "count": 2, "frames": [f3 + 0x10], "functions": [f3], "last_bits": 4, "old_bits": 5,
                  "access": { "insn_rva": f3 + 8, "text": "mov [rbx+280h],eax", "form": "field", "base": ["rbx", 4096], "scale": 1, "offset": 640, "class": ".?AVPed@game@@", "vtable_rva": 8192 } }
            ] }),
            _ => json!({ "ok": false, "error": "no" }),
        })
    }));

    let r = ok(
        &mut s,
        "live_scan",
        json!({ "type": "i32", "op": "exact", "value": 6 }),
    );
    assert_eq!(r["candidates"], 300);
    let r = ok(&mut s, "live_scan", json!({ "op": "decreased" }));
    assert_eq!(r["candidates"], 1);
    assert!(r["next"].as_str().unwrap().contains("live_watch"));
    ok(&mut s, "live_watch", json!({ "addrs": ["0x7ff612340040"] }));

    // A hit establishes activity only.
    let f3h = format!("{f3:#x}");
    let r = call(
        &mut s,
        "propose_name",
        json!({ "rva": f3h, "name": "SetAmmo", "confidence": 0.9, "evidence": "live_traced" }),
    );
    assert_eq!(r["isError"], true, "{r}");
    let h = ok(&mut s, "live_hits", json!({}));
    assert_eq!(h["hits"][0]["functions"][0]["rva"], f3h.as_str(), "{h}");
    assert_eq!(h["hits"][0]["old"], 5.0);
    assert_eq!(h["hits"][0]["new"], 4.0);
    assert_eq!(h["hits"][0]["access"]["class"], "game::Ped", "{h}");
    assert_eq!(h["hits"][0]["access"]["offset"], "0x280");
    assert_eq!(h["hits"][0]["access"]["form"], "field");
    let r = call(
        &mut s,
        "propose_name",
        json!({"rva":f3h,"name":"SetAmmo","confidence":0.9,"evidence":"live_traced"}),
    );
    assert_eq!(r["isError"], true);
    assert_eq!(s.names().names[&f3].name, "NATIVE_3");

    let sent = sent.lock().unwrap();
    assert_eq!(sent[0]["cmd"], "status"); // build checked once
    assert_eq!(sent[1]["filter"], json!({ "op": "exact", "value": 6.0 }));
    assert_eq!(sent[1]["ty"], "i32");
    assert_eq!(sent[2]["cmd"], "scan_next");
    assert_eq!(
        sent[3]["specs"][0],
        json!({ "addr": 0x7ff6_1234_0040u64, "len": 4, "kind": "write" })
    );
    drop(sent);

    // Another build is refused.
    *game_sha.lock().unwrap() = "00ff".into();
    let r = call(&mut s, "live_status", json!({}));
    assert_eq!(r["isError"], true, "{r}");
    // Bad arguments.
    assert_eq!(
        call(&mut s, "live_scan", json!({ "op": "range", "min": 1 }))["isError"],
        true
    );
    assert_eq!(
        call(&mut s, "live_scan", json!({ "type": "i128", "op": "any" }))["isError"],
        true
    );
}

#[test]
fn live_registries_passes_the_limits_and_returns_the_groups() {
    let fx = call_graph_game();
    let sha: String = Sha256::digest(&fx.file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut s = Session::open(&fx.file, None).unwrap();
    let sent: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = Arc::clone(&sent);
    s.set_live_link(Box::new(move |req: &Value| {
        log.lock().unwrap().push(req.clone());
        Ok(match req["cmd"].as_str().unwrap() {
            "status" => json!({ "ok": true, "exe_sha256": sha }),
            "registries" => json!({ "ok": true, "objects": 6, "vtables": 1, "truncated": false,
                "groups": [{ "vtable": 20480, "class": null, "objects": 6, "name_field": 8,
                    "value_field": 24, "value_kind": "function", "grade": "registry_name",
                    "entries": [{ "name": "heal", "value": 4352, "object": 1 }] }],
                "rejected": [] }),
            _ => json!({ "ok": false, "error": "no" }),
        })
    }));
    let r = ok(
        &mut s,
        "live_registries",
        json!({ "min_objects": 6, "limit": 50 }),
    );
    assert_eq!(r["groups"][0]["entries"][0]["name"], "heal");
    assert!(r["next"].as_str().unwrap().contains("registry_name"));
    let req = sent.lock().unwrap()[1].clone();
    assert_eq!(
        req,
        json!({ "cmd": "registries", "min_objects": 6, "limit": 50 })
    );
}

#[test]
fn multi_slot_near_batch_scan_and_probe_diff_roundtrip() {
    let fx = call_graph_game();
    let sha: String = Sha256::digest(&fx.file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut s = Session::open(&fx.file, None).unwrap();
    let sent: Arc<Mutex<Vec<Value>>> = Arc::default();
    let log = Arc::clone(&sent);
    s.set_live_link(Box::new(move |req: &Value| {
        log.lock().unwrap().push(req.clone());
        Ok(match req["cmd"].as_str().unwrap() {
            "status" => json!({ "ok": true, "exe_sha256": sha }),
            "scan_batch" => json!({
                "ok": true,
                "batch_count": 2,
                "scoped": true,
                "slots": [
                    { "slot": "hp", "type": "f32", "candidates": 2, "bytes_read": 131072, "capped": false },
                    { "slot": "ammo", "type": "i32", "candidates": 1, "bytes_read": 131072, "capped": false }
                ]
            }),
            "scan_next" => json!({ "ok": true, "slot": "ammo", "candidates": 1 }),
            "candidates" => json!({
                "ok": true,
                "slot": "ammo",
                "type": "i32",
                "total": 1,
                "items": [{ "addr": "0x200001014", "at_last_scan": 29.0, "now": 29.0, "where": "heap" }]
            }),
            "probe_diff" => json!({
                "ok": true,
                "mode": "diff",
                "label": "player",
                "base": "0x200001000",
                "size": 256,
                "children_diffed": 1,
                "changed_fields_count": 1,
                "changed_fields": [{ "offset": "0x14", "watch_addr": "0x200001014", "old_i32": 30, "new_i32": 29, "delta_i32": -1 }],
                "pointer_changes_count": 0,
                "pointer_changes": []
            }),
            _ => json!({ "ok": false, "error": "unexpected" }),
        })
    }));

    let b = ok(
        &mut s,
        "live_scan",
        json!({
            "near": "0x200001000",
            "near_radius": 65536,
            "batch": [
                { "slot": "hp", "type": "f32", "op": "exact", "value": 100.0 },
                { "slot": "ammo", "type": "i32", "op": "exact", "value": 30 }
            ]
        }),
    );
    assert_eq!(b["batch_count"], 2, "{b}");
    assert_eq!(b["scoped"], true, "{b}");

    let n = ok(
        &mut s,
        "live_scan",
        json!({ "slot": "ammo", "op": "decreased" }),
    );
    assert_eq!(n["candidates"], 1, "{n}");

    let c = ok(&mut s, "live_candidates", json!({ "slot": "ammo" }));
    assert_eq!(c["slot"], "ammo", "{c}");
    assert_eq!(c["items"][0]["addr"], "0x200001014", "{c}");

    let d = ok(
        &mut s,
        "live_probe_diff",
        json!({ "base": "0x200001000", "size": 256, "label": "player", "max_children": 4 }),
    );
    assert_eq!(d["mode"], "diff", "{d}");
    assert_eq!(d["changed_fields"][0]["watch_addr"], "0x200001014", "{d}");

    // Bounds validation fails before hitting the live link.
    assert_eq!(
        call(
            &mut s,
            "live_probe_diff",
            json!({ "base": "0x200001000", "size": 16 })
        )["isError"],
        true
    );
    assert_eq!(
        call(
            &mut s,
            "live_probe_diff",
            json!({ "base": "0x200001000", "max_children": 99 })
        )["isError"],
        true
    );

    let sent = sent.lock().unwrap();
    assert_eq!(sent[1]["cmd"], "scan_batch");
    assert_eq!(sent[1]["near"], 0x2_0000_1000u64);
    assert_eq!(sent[2]["cmd"], "scan_next");
    assert_eq!(sent[2]["slot"], "ammo");
    assert_eq!(sent[3]["cmd"], "candidates");
    assert_eq!(sent[3]["slot"], "ammo");
    assert_eq!(sent[4]["cmd"], "probe_diff");
    assert_eq!(sent[4]["label"], "player");
}
