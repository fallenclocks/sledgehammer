//! Integration tests for PR 5: Unified Goal-Driven MCP Server (`--goals-project`).
//!
//! Covers:
//! 1. Offline Discovery Mode surface (exact 9 tools, local context notice, no `live_*` tools)
//!    and end-to-end hypothesis workflow (`goals_list` -> `goal_brief` -> `anchor_search` ->
//!    `function_inspect` -> `struct_slice` -> `propose_candidate` -> `verify_candidates` ->
//!    `plan_live_check` -> `export_preview`).
//! 2. `--redact` mode masking game strings, RTTI names, and candidate string locators while
//!    blocking `owner`-name lookup in `struct_slice`.
//! 3. Hard exclusions (forbidden answer-key/oracle paths, build mismatch, `--live` without `--exe`).
//! 4. Live Guided Session Mode (`--live`):
//!    - Automatic refusal on engine-pack `refuse_discovery_probes` hazard while keeping all 9
//!      offline tools working.
//!    - Watchpoint promotion (`live_promote_watchpoint`) recording `Observed Live` evidence in
//!      `goals.json` and automatically running static `struct_slice` fan-out to discover sibling
//!      struct fields.
//! 5. CLI smoke tests (`--describe`, `--client-config codex|claude|antigravity`, and stdio JSON-RPC).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use sledgehammer_discover::goals::{
    load_from_project, open_or_init_project, save_to_project, EvidenceKind, GoalStatus,
    StarterPackId,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run as run_offline, Options as OfflineOptions};
use sledgehammer_mcp::goals_server::{
    GoalsConfig, GoalsServer, LIVE_TOOL_NAMES, LOCAL_CONTEXT_PRIVACY_NOTICE, OFFLINE_TOOL_NAMES,
    REDACTED_PRIVACY_NOTICE,
};
use sledgehammer_scan::sig::Signature;
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::PeImage;

struct TestProject {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    exe_path: PathBuf,
    project_dir: PathBuf,
    build: String,
    fn_map_open: u32,
    fn_helper: u32,
    fn_player_update: u32,
    insn_health_read: u32,
    fn_dup_1: u32,
}

fn build_test_project() -> TestProject {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let map_str_rva = rdata.put(0x200, b"OpenWorldMapDialog\0");

    let data = Blob::data(data_rva, 0x1000);
    let global_map_state_rva = data_rva + 0x40;

    let mut text = Blob::code(text_rva, 0x2000);

    // Helper function at text_rva + 0x160 (unique 11-byte body)
    let fn_helper = text_rva + 0x160;
    let body_helper = [
        0xB8, 0x78, 0x56, 0x34, 0x12, // mov eax, 0x12345678
        0x35, 0x0F, 0x0F, 0x0F, 0x0F, // xor eax, 0x0F0F0F0F
        0xC3, // ret
    ];
    text.put(0x160, &body_helper);

    // Function 1: fn_map_open at text_rva + 0x100
    // References "OpenWorldMapDialog", writes global_map_state_rva, calls fn_helper.
    let fn_map_open = text_rva + 0x100;
    let mut body_map = Vec::new();
    // sub rsp, 0x28 (4 bytes, off 0..4)
    body_map.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
    // lea rax, [rip + disp32] -> map_str_rva (7 bytes, off 4..11, next RIP = fn_map_open + 11)
    let str_disp = (i64::from(map_str_rva) - i64::from(fn_map_open + 11)) as i32;
    body_map.extend_from_slice(&[0x48, 0x8D, 0x05]);
    body_map.extend_from_slice(&str_disp.to_le_bytes());
    // mov [rip + disp32], eax -> global_map_state_rva (6 bytes, off 11..17, next RIP = fn_map_open + 17)
    let glob_disp = (i64::from(global_map_state_rva) - i64::from(fn_map_open + 17)) as i32;
    body_map.extend_from_slice(&[0x89, 0x05]);
    body_map.extend_from_slice(&glob_disp.to_le_bytes());
    // call rel32 -> fn_helper (5 bytes, off 17..22, next RIP = fn_map_open + 22)
    let call_disp = (i64::from(fn_helper) - i64::from(fn_map_open + 22)) as i32;
    body_map.push(0xE8);
    body_map.extend_from_slice(&call_disp.to_le_bytes());
    // add rsp, 0x28; ret (5 bytes, off 22..27)
    body_map.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(0x100, &body_map);

    // Function 2: fn_player_update at text_rva + 0x200
    // Touches RCX + 0x130 (read), RCX + 0x134 (write), RCX + 0x138 (read), and RDX + 0x10 (read).
    let fn_player_update = text_rva + 0x200;
    let insn_health_read = fn_player_update + 4;
    let body_player = [
        0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28 (off 0)
        0x8B, 0x81, 0x30, 0x01, 0x00, 0x00, // mov eax, [rcx + 0x130] (off 4)
        0x89, 0x81, 0x34, 0x01, 0x00, 0x00, // mov [rcx + 0x134], eax (off 10)
        0x8B, 0x81, 0x38, 0x01, 0x00, 0x00, // mov eax, [rcx + 0x138] (off 16)
        0x03, 0x42, 0x10, // add eax, [rdx + 0x10] (off 22)
        0x48, 0x83, 0xC4, 0x28, 0xC3, // add rsp, 0x28; ret (off 25)
    ];
    text.put(0x200, &body_player);

    // Duplicate functions for ambiguous-pattern verification testing
    let fn_dup_1 = text_rva + 0x280;
    let fn_dup_2 = text_rva + 0x2C0;
    let body_dup = [
        0x48, 0x83, 0xEC, 0x38, 0xB8, 0x99, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x38, 0xC3,
    ];
    text.put(0x280, &body_dup);
    text.put(0x2C0, &body_dup);

    let entries = [
        (fn_map_open, fn_map_open + body_map.len() as u32),
        (fn_helper, fn_helper + body_helper.len() as u32),
        (
            fn_player_update,
            fn_player_update + body_player.len() as u32,
        ),
        (fn_dup_1, fn_dup_1 + body_dup.len() as u32),
        (fn_dup_2, fn_dup_2 + body_dup.len() as u32),
    ];
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    let build = file_sha256(&bytes);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let project_dir = tmp.path().join("project");
    fs::create_dir_all(&root).unwrap();
    let exe_path = root.join("TestGame.exe");
    fs::write(&exe_path, &bytes).unwrap();

    let mut opts = OfflineOptions {
        root: root.clone(),
        out: project_dir.clone(),
        ..OfflineOptions::default()
    };
    opts.index.exe = Some(exe_path.clone());
    opts.index.exe_only = true;
    run_offline(&opts, || false, |_| {}).unwrap();

    // Seed goals.json with Core Framework + RPG Starter packs.
    let (mut catalog, _) = open_or_init_project(&project_dir).unwrap();
    catalog.add_starter_pack(StarterPackId::CoreFramework);
    catalog.add_starter_pack(StarterPackId::RpgStarter);
    catalog
        .add_custom_goal(
            Some("ui.map.open"),
            "Open World Map",
            "Opens the world map UI dialog",
            None,
            None,
        )
        .unwrap();
    save_to_project(&project_dir, &catalog).unwrap();

    TestProject {
        _tmp: tmp,
        root,
        exe_path,
        project_dir,
        build,
        fn_map_open,
        fn_helper,
        fn_player_update,
        insn_health_read,
        fn_dup_1,
    }
}

fn rpc(server: &mut GoalsServer, method: &str, params: Value) -> Value {
    server
        .handle(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params
        }))
        .unwrap()
}

fn call_raw(server: &mut GoalsServer, name: &str, args: Value) -> Value {
    rpc(
        server,
        "tools/call",
        json!({ "name": name, "arguments": args }),
    )["result"]
        .clone()
}

fn call_ok(server: &mut GoalsServer, name: &str, args: Value) -> Value {
    let res = call_raw(server, name, args);
    assert!(
        res["isError"].is_null(),
        "tool {name} returned error: {res}"
    );
    res["structuredContent"].clone()
}

struct LocalCleanup(Vec<PathBuf>);
impl Drop for LocalCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

#[test]
fn offline_mode_surface_and_full_hypothesis_workflow() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();

    // 1. Initialize & tools/list surface check: EXACTLY the 9 offline tools, zero live tools.
    let init = rpc(
        &mut server,
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } }),
    )["result"]
        .clone();
    assert_eq!(init["serverInfo"]["mode"], "offline");
    assert_eq!(init["serverInfo"]["redacted"], false);
    assert_eq!(init["serverInfo"]["live_active"], false);
    assert_eq!(
        init["serverInfo"]["privacy_notice"],
        LOCAL_CONTEXT_PRIVACY_NOTICE
    );

    let tools_list = rpc(&mut server, "tools/list", json!({}))["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    let names: Vec<&str> = tools_list
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, OFFLINE_TOOL_NAMES);

    // Calling live_* or session_* in Offline mode is refused cleanly.
    for live_tool in ["live_status", "live_scan", "session_brief"] {
        let err = call_raw(&mut server, live_tool, json!({}));
        assert_eq!(err["isError"], true, "{err}");
        assert!(
            err["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("Offline Discovery Mode"),
            "{err}"
        );
    }

    // 2. goals_list & goal_brief
    let list = call_ok(&mut server, "goals_list", json!({}));
    assert_eq!(list["build"], tp.build);
    assert!(list["goals"].as_array().unwrap().len() >= 15);

    let brief = call_ok(
        &mut server,
        "goal_brief",
        json!({ "goal_id": "ui.map.open" }),
    );
    assert_eq!(brief["goal"]["id"], "ui.map.open");
    assert_eq!(brief["goal"]["status"], "pending");
    assert!(brief["assessment"]["missing_evidence"].is_array());

    // 3. anchor_search finds the unique string and its referencing function.
    let found = call_ok(
        &mut server,
        "anchor_search",
        json!({ "query": "OpenWorldMapDialog" }),
    );
    let results = found["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|r| r["kind"] == "string" && r["text"] == "OpenWorldMapDialog"),
        "expected string anchor hit: {found}"
    );

    // 4. function_inspect returns callers/callees/globals/strings/flow without raw code bytes or disassembly.
    let inspect = call_ok(
        &mut server,
        "function_inspect",
        json!({ "rva": format!("0x{:X}", tp.fn_map_open) }),
    );
    assert_eq!(inspect["strings"][0], "OpenWorldMapDialog");
    assert!(
        inspect["callees"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["rva"] == format!("0x{:X}", tp.fn_helper)),
        "expected callee fn_helper: {inspect}"
    );
    assert!(
        !inspect["globals_written"].as_array().unwrap().is_empty(),
        "expected global write: {inspect}"
    );
    assert!(inspect.get("disasm").is_none());
    assert!(inspect.get("bytes").is_none());

    // 5. struct_slice discovers RCX sibling fields (+0x130, +0x134, +0x138) and excludes RDX (+0x10).
    let slice_by_reg = call_ok(
        &mut server,
        "struct_slice",
        json!({
            "function_rva": format!("0x{:X}", tp.fn_player_update),
            "base_reg": 1
        }),
    );
    let offsets: Vec<i64> = slice_by_reg["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["offset"].as_i64().unwrap())
        .collect();
    assert_eq!(offsets, vec![0x130, 0x134, 0x138], "{slice_by_reg}");

    // struct_slice by watched instruction RVA infers owner param index 0 automatically.
    let slice_by_insn = call_ok(
        &mut server,
        "struct_slice",
        json!({
            "function_rva": format!("0x{:X}", tp.fn_player_update),
            "insn_rva": format!("0x{:X}", tp.insn_health_read)
        }),
    );
    assert_eq!(slice_by_insn["resolved_param_index"], 0, "{slice_by_insn}");
    let insn_offsets: Vec<i64> = slice_by_insn["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["offset"].as_i64().unwrap())
        .collect();
    assert_eq!(insn_offsets, vec![0x130, 0x134, 0x138]);

    // member_users answers for the instruction, and for the one after it.
    for at in [tp.insn_health_read, tp.insn_health_read + 6] {
        let member = call_ok(
            &mut server,
            "member_users",
            json!({ "insn_rva": format!("0x{at:X}") }),
        );
        assert_eq!(member["schema"], "sledgehammer.member-users/1", "{member}");
        let around = member["around"].as_array().unwrap();
        assert_eq!(around.len(), 3, "{member}");
        assert_eq!(member["users_total"], 0, "{member}");
    }
    let member = call_ok(
        &mut server,
        "member_users",
        json!({ "function_rva": format!("0x{:X}", tp.fn_player_update), "offset": "0x134" }),
    );
    assert_eq!(
        (&member["offset"], &member["width"]),
        (&json!("0x134"), &json!(4))
    );
    for bad in [
        json!({}),
        json!({ "function_rva": "0x1000" }),
        json!({ "insn_rva": "here" }),
        json!({ "insn_rva": "0x1000", "member": "Player.health" }),
        // This program has no list of its types.
        json!({ "member": "Player.health" }),
    ] {
        let refused = call_raw(&mut server, "member_users", bad);
        assert_eq!(refused["isError"], true, "{refused}");
    }

    // 6. propose_candidate enforces citations, mandatory non-trivial counterevidence, rejects forged live evidence, and moves Pending -> Lead only.
    let empty_ev = call_raw(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "counterevidence": "Checked sibling function 0x1200; it writes a different global state.",
            "evidence": []
        }),
    );
    assert_eq!(empty_ev["isError"], true, "{empty_ev}");

    let missing_ce = call_raw(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Function references unique OpenWorldMapDialog string",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );
    assert_eq!(missing_ce["isError"], true, "{missing_ce}");

    let trivial_ce = call_raw(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "counterevidence": "no rival candidate found",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Function references unique OpenWorldMapDialog string",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );
    assert_eq!(trivial_ce["isError"], true, "{trivial_ce}");

    let forged_live = call_raw(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "counterevidence": "Checked sibling function 0x1200; it writes a different global state.",
            "evidence": [{
                "kind": "live_watchpoint",
                "summary": "forged",
                "source_ref": "watchpoint:fake"
            }]
        }),
    );
    assert_eq!(forged_live["isError"], true, "{forged_live}");

    // Valid proposal with StringRef locator pointing to fn_map_open (offset -4 from lea at fn+4).
    let sig_map = Signature::StringRef {
        string: "OpenWorldMapDialog".to_owned(),
        offset: -4,
        rip: None,
    };
    let prop = call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "signatures": [sig_map],
            "counterevidence": "Checked duplicate functions 0x1200/0x1240; neither references OpenWorldMapDialog nor touches map state global.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Function references unique OpenWorldMapDialog string and writes map state global",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );
    assert_eq!(prop["status"], "lead", "{prop}");

    // 7. verify_candidates resolves uniquely on --exe.
    let ver = call_ok(
        &mut server,
        "verify_candidates",
        json!({ "goal_id": "ui.map.open" }),
    );
    assert_eq!(ver["verified"], 1, "{ver}");
    assert_eq!(ver["failed"], 0, "{ver}");

    // Ambiguous candidate fails verification deterministically.
    let ambig_prop = call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "core.frame_tick",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_dup_1),
            "signatures": [{
                "kind": "pattern",
                "pattern": "48 83 EC 38 B8 99 00 00 00 48 83 C4 38 C3"
            }],
            "counterevidence": "Checked sibling duplicate at fn_dup_2; identical prologue bytes require verification rejection.",
            "evidence": [{
                "kind": "ai_proposal",
                "summary": "Ambiguous duplicate prologue",
                "source_ref": format!("fn:0x{:08X}", tp.fn_dup_1)
            }]
        }),
    );
    assert_eq!(ambig_prop["status"], "lead");
    let ver_ambig = call_ok(
        &mut server,
        "verify_candidates",
        json!({ "goal_id": "core.frame_tick" }),
    );
    assert_eq!(ver_ambig["verified"], 0, "{ver_ambig}");
    assert_eq!(ver_ambig["failed"], 1, "{ver_ambig}");

    // 8. plan_live_check generates playbook-specific recipe.
    let plan = call_ok(
        &mut server,
        "plan_live_check",
        json!({ "goal_id": "rpg.health_damage" }),
    );
    assert_eq!(plan["live_allowed"], true);
    assert_eq!(plan["plan"]["kind"], "watchpoint_recipe");

    // 9. export_preview keeps Lead goals out, and immediately reflects maintainer Approve/Hold on reload.
    let preview_before = call_ok(&mut server, "export_preview", json!({}));
    assert!(preview_before["approved_bindings"]
        .as_array()
        .unwrap()
        .is_empty());

    let mut catalog = load_from_project(&tp.project_dir).unwrap().unwrap();
    let exe_bytes = fs::read(&tp.exe_path).unwrap();
    let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
    catalog
        .approve_goal("ui.map.open", "approved in test", false, &img, &tp.build)
        .unwrap();
    catalog
        .hold_goal("core.frame_tick", "Ambiguous duplicate function body")
        .unwrap();
    save_to_project(&tp.project_dir, &catalog).unwrap();

    let preview_after = call_ok(&mut server, "export_preview", json!({}));
    assert_eq!(
        preview_after["approved_bindings"].as_array().unwrap().len(),
        1,
        "{preview_after}"
    );
    assert_eq!(preview_after["approved_bindings"][0]["id"], "ui.map.open");
    assert_eq!(
        preview_after["held_tombstones"].as_array().unwrap().len(),
        1,
        "{preview_after}"
    );
    assert_eq!(preview_after["held_tombstones"][0]["id"], "core.frame_tick");
}

#[test]
fn redacted_mode_masks_game_strings_and_blocks_owner_lookup() {
    let tp = build_test_project();

    // First attach a StringRef candidate so we verify goal_brief redacts it too.
    let mut non_redact_cfg = GoalsConfig::offline(tp.project_dir.clone());
    non_redact_cfg.exe_path = Some(tp.exe_path.clone());
    let mut writer = GoalsServer::open(non_redact_cfg).unwrap();
    call_ok(
        &mut writer,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "signatures": [{
                "kind": "string_ref",
                "string": "OpenWorldMapDialog",
                "offset": -4
            }],
            "counterevidence": "Checked sibling OpenWorldMapDialog helper; excluded because it never mutates global map state.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Static anchor",
                "source_ref": "class:SecretGameClass"
            }]
        }),
    );

    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    cfg.redact = true;
    let mut server = GoalsServer::open(cfg).unwrap();

    let init = rpc(&mut server, "initialize", json!({}))["result"].clone();
    assert_eq!(init["serverInfo"]["redacted"], true);
    assert_eq!(
        init["serverInfo"]["privacy_notice"],
        REDACTED_PRIVACY_NOTICE
    );

    // Substring query against game string returns zero hits and leaks nothing.
    let search_q = call_ok(
        &mut server,
        "anchor_search",
        json!({ "query": "OpenWorldMapDialog" }),
    );
    assert_eq!(search_q["count"], 0, "{search_q}");
    assert!(!search_q.to_string().contains("OpenWorldMapDialog"));

    let search_all = call_ok(&mut server, "anchor_search", json!({}));
    assert!(!search_all.to_string().contains("OpenWorldMapDialog"));

    // function_inspect masks strings to count-only.
    let inspect = call_ok(
        &mut server,
        "function_inspect",
        json!({ "rva": format!("0x{:X}", tp.fn_map_open) }),
    );
    assert_eq!(inspect["strings"]["count"], 1, "{inspect}");
    assert_eq!(inspect["strings"]["redacted"], true);
    assert!(!inspect.to_string().contains("OpenWorldMapDialog"));

    // goal_brief masks candidate StringRef and class: source_ref.
    let brief = call_ok(
        &mut server,
        "goal_brief",
        json!({ "goal_id": "ui.map.open" }),
    );
    let brief_text = brief.to_string();
    assert!(!brief_text.contains("OpenWorldMapDialog"), "{brief}");
    assert!(!brief_text.contains("SecretGameClass"), "{brief}");

    // struct_slice rejects owner-name lookup in --redact mode, while RVA lookup still works.
    let owner_err = call_raw(&mut server, "struct_slice", json!({ "owner": "Player" }));
    assert_eq!(owner_err["isError"], true, "{owner_err}");
    let rva_slice = call_ok(
        &mut server,
        "struct_slice",
        json!({
            "function_rva": format!("0x{:X}", tp.fn_player_update),
            "base_reg": 1
        }),
    );
    assert_eq!(rva_slice["field_count"], 3, "{rva_slice}");
}

#[test]
fn hard_exclusions_refuse_answer_keys_mismatched_exe_and_live_without_exe() {
    let tp = build_test_project();

    for forbidden in [
        "oracle.json",
        "cyberpunk2077_addresses.json",
        "game_addresses.json",
        "run.oracle.json",
    ] {
        let p = tp._tmp.path().join(forbidden);
        fs::write(&p, b"{}").unwrap();
        let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
        cfg.packs.push(p);
        let err = GoalsServer::open(cfg).err().unwrap();
        assert!(
            err.contains("forbidden answer-key or oracle path"),
            "unexpected error for {forbidden}: {err}"
        );
    }

    // Mismatched EXE SHA-256 fails closed.
    let other_exe = tp._tmp.path().join("other.exe");
    let mut mutated = fs::read(&tp.exe_path).unwrap();
    mutated.push(0xCC);
    fs::write(&other_exe, &mutated).unwrap();
    let mut bad_exe_cfg = GoalsConfig::offline(tp.project_dir.clone());
    bad_exe_cfg.exe_path = Some(other_exe);
    let err = GoalsServer::open(bad_exe_cfg).err().unwrap();
    assert!(err.contains("does not match project build"), "{err}");

    // --live without --exe fails closed.
    let mut live_no_exe = GoalsConfig::offline(tp.project_dir.clone());
    live_no_exe.live = true;
    let err = GoalsServer::open(live_no_exe).err().unwrap();
    assert!(err.contains("--live requires --exe"), "{err}");
}

#[test]
fn live_mode_honors_pack_hazard_refusal_while_keeping_offline_tools() {
    let tp = build_test_project();
    fs::write(tp.root.join("engine.marker"), b"marker").unwrap();

    // Recognizing pack that does NOT list TestGame.exe -> refuses discovery probes.
    let pack_path = tp._tmp.path().join("restricted-pack.json");
    fs::write(
        &pack_path,
        r#"{
            "schema": "sledgehammer.engine-pack/1",
            "id": "restricted-engine",
            "version": 1,
            "maintained_in": "test",
            "recognise": [{"signal": "install_file", "suffix": "engine.marker", "weight": 1}],
            "min_recognition": 1,
            "sources": [],
            "hashes": [],
            "recipes": [],
            "hazards": [],
            "titles": [],
            "oracles": []
        }"#,
    )
    .unwrap();

    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    cfg.live = true;
    cfg.packs.push(pack_path);
    cfg.install = Some(tp.root.clone());

    let mut server = GoalsServer::open(cfg).unwrap();
    assert!(!server.is_live_active());
    assert!(server.probes_refused().is_some());

    // initialize advertises live_refused_reason and ONLY the 9 offline tools.
    let init = rpc(&mut server, "initialize", json!({}))["result"].clone();
    assert_eq!(init["serverInfo"]["live_requested"], true);
    assert_eq!(init["serverInfo"]["live_active"], false);
    assert!(init["serverInfo"]["live_refused_reason"]
        .as_str()
        .unwrap()
        .contains("restricted-engine"));

    let list_reply = rpc(&mut server, "tools/list", json!({}));
    let tool_names: Vec<&str> = list_reply["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names, OFFLINE_TOOL_NAMES);

    // Calling live_status is refused with the pack hazard reason.
    let live_err = call_raw(&mut server, "live_status", json!({}));
    assert_eq!(live_err["isError"], true, "{live_err}");
    assert!(live_err["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("restricted-engine"));

    // plan_live_check reports live_allowed = false.
    let plan = call_ok(
        &mut server,
        "plan_live_check",
        json!({ "goal_id": "rpg.health_damage" }),
    );
    assert_eq!(plan["live_allowed"], false, "{plan}");
    assert!(plan["refusal_reason"].as_str().is_some());

    // Offline tools still operate cleanly.
    let list = call_ok(&mut server, "goals_list", json!({}));
    assert!(!list["goals"].as_array().unwrap().is_empty());
}

#[test]
fn live_watchpoint_promotion_updates_goal_and_fans_out_sibling_fields() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    cfg.live = true;

    let mut server = GoalsServer::open(cfg).unwrap();
    assert!(server.is_live_active());

    // Tool surface exposes 9 offline + 8 live tools.
    let list_reply = rpc(&mut server, "tools/list", json!({}));
    let tool_names: Vec<&str> = list_reply["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in OFFLINE_TOOL_NAMES.iter().chain(LIVE_TOOL_NAMES.iter()) {
        assert!(
            tool_names.contains(expected),
            "missing expected live-mode tool {expected}: {tool_names:?}"
        );
    }

    const OBJ: u64 = 0x2_0000_1000;
    let sha = tp.build.clone();
    let fn_rva = tp.fn_player_update;
    let insn_rva = tp.insn_health_read;
    let specs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sp = Arc::clone(&specs);
    server.set_live_link(Box::new(move |req: &Value| {
        Ok(match req["cmd"].as_str().unwrap_or("") {
            "status" => json!({
                "ok": true, "exe_sha256": sha, "pid": 4242, "module_base": "0x140000000"
            }),
            "scan_first" => json!({ "ok": true, "candidates": 12 }),
            "scan_next" => json!({ "ok": true, "candidates": 1 }),
            "watch" => {
                *sp.lock().unwrap() = req["specs"].as_array().cloned().unwrap_or_default();
                json!({ "ok": true, "armed": 1 })
            }
            "hits" => json!({
                "ok": true,
                "state": {
                    "specs": *sp.lock().unwrap(),
                    "totals": [3],
                    "dropped": 0,
                    "threads": 1,
                    "rearmed": 0,
                    "over_budget": []
                },
                "hits": [{
                    "slot": 0,
                    "count": 3,
                    "frames": [insn_rva + 6],
                    "functions": [fn_rva],
                    "old_bits": 100,
                    "last_bits": 85,
                    "access": {
                        "insn_rva": insn_rva,
                        "text": "mov eax,[rcx+130h]",
                        "form": "field",
                        "base": ["rcx", OBJ],
                        "scale": 1,
                        "offset": 0x130,
                        "class": ".?AVPlayerCharacter@game@@",
                        "vtable_rva": 0x2_0000
                    }
                }]
            }),
            _ => json!({ "ok": true }),
        })
    }));

    // Scan -> watch -> hits -> promote with goal_id.
    let scan = call_ok(
        &mut server,
        "live_scan",
        json!({ "type": "i32", "op": "exact", "value": 100 }),
    );
    assert_eq!(scan["candidates"], 12);
    call_ok(
        &mut server,
        "live_watch",
        json!({ "addrs": [format!("{:#x}", OBJ + 0x130)], "type": "i32", "kind": "access" }),
    );
    let hits = call_ok(&mut server, "live_hits", json!({}));
    assert_eq!(hits["hits"].as_array().unwrap().len(), 1);

    let obs_rel = format!("goals-mcp-watchpoint-{}.json", std::process::id());
    let obs_full = Path::new(".sledgehammer-local").join(&obs_rel);
    let _cleanup = LocalCleanup(vec![obs_full]);

    let promoted = call_ok(
        &mut server,
        "live_promote_watchpoint",
        json!({
            "id": "player.health",
            "goal_id": "rpg.health_damage",
            "insn_rva": format!("0x{:X}", insn_rva),
            "out_path": obs_rel
        }),
    );

    // 1. Goal automatically updated to Observed Live in goals.json!
    assert_eq!(
        promoted["goal_update"]["goal_id"], "rpg.health_damage",
        "{promoted}"
    );
    assert_eq!(
        promoted["goal_update"]["status"], "observed_live",
        "{promoted}"
    );
    assert_eq!(promoted["goal_update"]["saved"], true);

    let saved = load_from_project(&tp.project_dir).unwrap().unwrap();
    let health_goal = saved.get("rpg.health_damage").unwrap();
    assert_eq!(health_goal.status, GoalStatus::ObservedLive);
    assert!(health_goal
        .evidence
        .iter()
        .any(|e| e.kind == EvidenceKind::LiveWatchpoint));
    let cand = health_goal.candidate.as_ref().unwrap();
    assert_eq!(cand.rva, Some(0x130));
    assert!(matches!(
        cand.signatures.first(),
        Some(Signature::FieldInsn { .. })
    ));

    // 2. Automatic static struct_slice fan-out discovered sibling fields +0x134 and +0x138 (and NOT RDX +0x10)!
    let sibling_offsets: Vec<i64> = promoted["sibling_fields"]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["offset"].as_i64().unwrap())
        .collect();
    assert_eq!(
        sibling_offsets,
        vec![0x130, 0x134, 0x138],
        "expected automatic sibling field fan-out: {promoted}"
    );

    // 3. A goal that names another function gets nothing from the hit; one that names this
    //    function does.
    let promote_for_map = |server: &mut GoalsServer, rva: u32| {
        call_ok(
            server,
            "propose_candidate",
            json!({
                "goal_id": "ui.map.open", "kind": "function", "rva": format!("0x{rva:X}"),
                "auto_sig": true,
                "counterevidence": "Checked fn_dup_1 and fn_dup_2; neither references the map dialog string.",
                "evidence": [{
                    "kind": "static_anchor", "summary": "The call chain fits the goal",
                    "source_ref": format!("fn:0x{rva:08X}")
                }]
            }),
        );
        call_ok(
            server,
            "live_promote_watchpoint",
            json!({
                "id": "player.health", "goal_id": "ui.map.open",
                "insn_rva": format!("0x{insn_rva:X}"), "out_path": obs_rel
            }),
        )
    };
    let log = tp.project_dir.join("approvals").join("replications.jsonl");
    let logged = fs::read_to_string(&log).unwrap();
    let refused = promote_for_map(&mut server, tp.fn_map_open);
    assert_eq!(refused["goal_update"]["saved"], false, "{refused}");
    let warning = refused["goal_update"]["warning"].as_str().unwrap();
    assert!(warning.contains("another function"), "{warning}");
    let live_checks = |log: &str| log.matches("live_watchpoint").count();
    assert_eq!(
        live_checks(&fs::read_to_string(&log).unwrap()),
        live_checks(&logged)
    );
    let seen = promote_for_map(&mut server, tp.fn_player_update);
    assert_eq!(seen["goal_update"]["status"], "observed_live", "{seen}");
}

#[test]
fn cli_describe_client_config_and_stdio_roundtrip() {
    let tp = build_test_project();
    let bin = env!("CARGO_BIN_EXE_sledgehammer-mcp");

    // --describe
    let desc = Command::new(bin)
        .args(["--goals-project"])
        .arg(&tp.project_dir)
        .args(["--exe"])
        .arg(&tp.exe_path)
        .arg("--describe")
        .output()
        .unwrap();
    assert!(
        desc.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&desc.stderr)
    );
    let info: Value = serde_json::from_slice(&desc.stdout).unwrap();
    assert_eq!(info["mode"], "offline");
    assert_eq!(info["privacy_notice"], LOCAL_CONTEXT_PRIVACY_NOTICE);
    assert_eq!(
        info["allowedTools"].as_array().unwrap().len(),
        OFFLINE_TOOL_NAMES.len()
    );

    // --client-config for codex, claude, antigravity (with --redact)
    for (client, expected_snippet) in [
        ("codex", "[mcp_servers.sledgehammer_goals]"),
        ("claude", "\"type\":\"stdio\""),
        ("antigravity", "\"sledgehammer_goals\""),
    ] {
        let out = Command::new(bin)
            .arg("--goals-project")
            .arg(&tp.project_dir)
            .arg("--exe")
            .arg(&tp.exe_path)
            .arg("--redact")
            .args(["--desktop-activity", client, "--client-config", client])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "client={client} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(expected_snippet), "client={client}: {text}");
        assert!(text.contains("--goals-project"), "client={client}: {text}");
        assert!(text.contains("--redact"), "client={client}: {text}");
    }

    // Full stdio JSON-RPC round-trip
    let mut child = Command::new(bin)
        .arg("--goals-project")
        .arg(&tp.project_dir)
        .arg("--exe")
        .arg(&tp.exe_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    let mut send = |id: u32, method: &str, params: Value| -> Value {
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        writeln!(stdin, "{msg}").unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };

    let init = send(1, "initialize", json!({ "protocolVersion": "2025-06-18" }));
    assert_eq!(init["result"]["serverInfo"]["mode"], "offline");

    let list = send(2, "tools/list", json!({}));
    assert_eq!(
        list["result"]["tools"].as_array().unwrap().len(),
        OFFLINE_TOOL_NAMES.len()
    );

    let goals = send(
        3,
        "tools/call",
        json!({ "name": "goals_list", "arguments": {} }),
    );
    assert!(goals["result"]["isError"].is_null(), "{goals}");
    assert_eq!(goals["result"]["structuredContent"]["build"], tp.build);

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn live_redacted_mode_masks_live_registries_hits_and_watchpoint_class() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    cfg.live = true;
    cfg.redact = true;
    let mut server = GoalsServer::open(cfg).unwrap();

    const OBJ: u64 = 0x2_0000_2000;
    let sha = tp.build.clone();
    let fn_rva = tp.fn_player_update;
    let insn_rva = tp.insn_health_read;
    let specs: Arc<Mutex<Vec<Value>>> = Arc::default();
    let sp = Arc::clone(&specs);
    server.set_live_link(Box::new(move |req: &Value| {
        Ok(match req["cmd"].as_str().unwrap_or("") {
            "status" => json!({
                "ok": true, "exe_sha256": sha, "pid": 4242, "module_base": "0x140000000"
            }),
            "registries" => json!({
                "ok": true, "objects": 6, "vtables": 1, "truncated": false,
                "groups": [{
                    "vtable": 0x5000,
                    "class": "SecretRegistryManager",
                    "objects": 6,
                    "name_field": 8,
                    "value_field": 24,
                    "value_kind": "function",
                    "grade": "registry_name",
                    "entries": [{ "name": "GiveSecretGold", "value": fn_rva, "object": 1 }]
                }],
                "rejected": []
            }),
            "watch" => {
                *sp.lock().unwrap() = req["specs"].as_array().cloned().unwrap_or_default();
                json!({ "ok": true, "armed": 1 })
            }
            "hits" => json!({
                "ok": true,
                "state": {
                    "specs": *sp.lock().unwrap(),
                    "totals": [2],
                    "dropped": 0,
                    "threads": 1,
                    "rearmed": 0,
                    "over_budget": []
                },
                "hits": [{
                    "slot": 0,
                    "count": 2,
                    "frames": [insn_rva + 6],
                    "functions": [fn_rva],
                    "old_bits": 50,
                    "last_bits": 40,
                    "access": {
                        "insn_rva": insn_rva,
                        "text": "mov eax,[rcx+130h]",
                        "form": "field",
                        "base": ["rcx", OBJ],
                        "scale": 1,
                        "offset": 0x130,
                        "class": ".?AVSecretLivePlayer@game@@",
                        "vtable_rva": 0x2_0000
                    }
                }]
            }),
            _ => json!({ "ok": true }),
        })
    }));

    let regs = call_ok(&mut server, "live_registries", json!({}));
    let regs_text = regs.to_string();
    assert!(!regs_text.contains("SecretRegistryManager"), "{regs}");
    assert!(!regs_text.contains("GiveSecretGold"), "{regs}");

    call_ok(
        &mut server,
        "live_watch",
        json!({ "addrs": [format!("{:#x}", OBJ + 0x130)], "type": "i32", "kind": "access" }),
    );
    let hits = call_ok(&mut server, "live_hits", json!({}));
    assert!(
        !hits.to_string().contains("SecretLivePlayer"),
        "live_hits leaked class under --redact: {hits}"
    );

    let obs_rel = format!("goals-mcp-redact-wp-{}.json", std::process::id());
    let obs_full = Path::new(".sledgehammer-local").join(&obs_rel);
    let _cleanup = LocalCleanup(vec![obs_full]);
    let promoted = call_ok(
        &mut server,
        "live_promote_watchpoint",
        json!({
            "id": "player.health",
            "goal_id": "rpg.health_damage",
            "insn_rva": format!("0x{:X}", insn_rva),
            "out_path": obs_rel
        }),
    );
    assert!(
        !promoted.to_string().contains("SecretLivePlayer"),
        "live_promote_watchpoint leaked owner_class under --redact: {promoted}"
    );
    // Sibling struct offsets still fan out cleanly by RVA even in --redact mode!
    assert_eq!(promoted["sibling_fields"]["field_count"], 3, "{promoted}");
}

#[test]
fn propose_candidate_auto_sig_synthesizes_and_repairs_locators() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();

    // 1. Omitting signatures with `auto_sig: true` synthesizes verified locators for `ui.map.open`.
    let prop = call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "auto_sig": true,
            "counterevidence": "Checked duplicate functions fn_dup_1/fn_dup_2; neither references OpenWorldMapDialog string.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Function references OpenWorldMapDialog string",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );
    assert_eq!(prop["status"], "lead", "{prop}");
    assert_eq!(prop["auto_synthesized"], true, "{prop}");
    assert!(
        prop["signatures_attached"].as_u64().unwrap_or(0) >= 1,
        "{prop}"
    );
    let ver = call_ok(
        &mut server,
        "verify_candidates",
        json!({ "goal_id": "ui.map.open" }),
    );
    assert_eq!(ver["verified"], 1, "{ver}");
    assert_eq!(ver["failed"], 0, "{ver}");

    // 2. Passing a mid-function `StringRef` with offset=0 plus `auto_sig: true` repairs the offset cleanly.
    let repaired = call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "auto_sig": true,
            "signatures": [{ "kind": "string_ref", "string": "OpenWorldMapDialog" }],
            "counterevidence": "Verified only one function in the synthetic PE loads OpenWorldMapDialog via LEA.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Mid-function StringRef repaired automatically",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );
    assert_eq!(repaired["auto_synthesized"], true, "{repaired}");
    let ver2 = call_ok(
        &mut server,
        "verify_candidates",
        json!({ "goal_id": "ui.map.open" }),
    );
    assert_eq!(ver2["verified"], 1, "{ver2}");
    assert_eq!(ver2["failed"], 0, "{ver2}");
}

#[test]
fn goal_dag_surfaces_prerequisites_and_ready_only_filter() {
    let tp = build_test_project();
    let mut catalog = load_from_project(&tp.project_dir).unwrap().unwrap();
    catalog
        .set_dependencies("rpg.health_damage", vec!["ui.map.open".to_owned()])
        .unwrap();
    save_to_project(&tp.project_dir, &catalog).unwrap();

    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();

    let list_all = call_ok(&mut server, "goals_list", json!({}));
    assert_eq!(list_all["counts"]["blocked"], 1, "{list_all}");
    let health_row = list_all["goals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == "rpg.health_damage")
        .unwrap();
    assert_eq!(health_row["ready"], false);
    assert_eq!(health_row["blocked_by"], json!(["ui.map.open"]));

    let list_ready = call_ok(&mut server, "goals_list", json!({ "ready_only": true }));
    assert!(
        !list_ready["goals"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["id"] == "rpg.health_damage"),
        "blocked goal must be omitted when ready_only=true"
    );

    // Proposing a lead on `ui.map.open` unblocks `rpg.health_damage` and populates prerequisite RVA in `goal_brief`.
    call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "auto_sig": true,
            "counterevidence": "Checked duplicate functions fn_dup_1/fn_dup_2; neither references OpenWorldMapDialog.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Sole caller referencing OpenWorldMapDialog",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );

    let brief = call_ok(
        &mut server,
        "goal_brief",
        json!({ "goal_id": "rpg.health_damage" }),
    );
    assert_eq!(brief["blocked_by"], json!([]), "{brief}");
    assert_eq!(brief["prerequisites"][0]["id"], "ui.map.open");
    assert_eq!(brief["prerequisites"][0]["status"], "lead");
    assert_eq!(
        brief["prerequisites"][0]["candidate_rva"],
        format!("0x{:X}", tp.fn_map_open)
    );
}

#[test]
fn decompile_target_advertised_and_fails_closed_without_exe_or_toolchain() {
    let tp = build_test_project();
    let cfg_no_exe = GoalsConfig::offline(tp.project_dir.clone());
    let mut server_no_exe = GoalsServer::open(cfg_no_exe).unwrap();
    assert!(server_no_exe.advertises("decompile_target"));

    let no_exe = call_raw(
        &mut server_no_exe,
        "decompile_target",
        json!({ "rva": format!("0x{:X}", tp.fn_map_open) }),
    );
    assert_eq!(no_exe["isError"], true, "{no_exe}");
    assert!(no_exe.to_string().contains("--exe"), "{no_exe}");

    let empty_tools = tp._tmp.path().join("no-ghidra-tools");
    fs::create_dir_all(&empty_tools).unwrap();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    cfg.tools_dir = Some(empty_tools);
    let mut server = GoalsServer::open(cfg).unwrap();
    let bad_goal = call_raw(
        &mut server,
        "decompile_target",
        json!({
            "rva": format!("0x{:X}", tp.fn_map_open),
            "goal_id": "nonexistent.goal"
        }),
    );
    assert_eq!(bad_goal["isError"], true, "{bad_goal}");
    assert!(bad_goal.to_string().contains("unknown goal"), "{bad_goal}");
}

#[test]
fn mcp_records_client_claims_as_agent_and_refuses_tool_auto_and_model_labels() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();
    assert_eq!(server.agent_attestation().to_string(), "agent:mcp");
    // A client name that leaves nothing usable keeps `agent:mcp`.
    rpc(
        &mut server,
        "initialize",
        json!({ "clientInfo": { "name": "  ::  ", "version": "1" } }),
    );
    assert_eq!(server.agent_attestation().to_string(), "agent:mcp");
    rpc(
        &mut server,
        "initialize",
        json!({ "protocolVersion": "2025-06-18", "clientInfo": { "name": "Claude Code", "version": "1" } }),
    );
    assert_eq!(server.agent_attestation().to_string(), "agent:claude-code");

    let source_ref = format!("fn:0x{:08X}", tp.fn_map_open);
    let proposal = |evidence_extra: Value, top_extra: Value| -> Value {
        let mut evidence = json!({
            "kind": "static_anchor",
            "summary": "Sole function referencing OpenWorldMapDialog",
            "source_ref": source_ref,
        });
        for (k, v) in evidence_extra.as_object().unwrap() {
            evidence[k] = v.clone();
        }
        let mut args = json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "auto_sig": true,
            "counterevidence": "Checked fn_player_update; it only manipulates health offsets, not map UI.",
            "evidence": [evidence],
        });
        for (k, v) in top_extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        args
    };
    let evidence_count = |tp: &TestProject| {
        load_from_project(&tp.project_dir)
            .unwrap()
            .unwrap()
            .get("ui.map.open")
            .unwrap()
            .evidence
            .len()
    };

    // A proposal can never claim a tool check, a model approval, or someone else's word.
    for (evidence_extra, top_extra, expected) in [
        (
            json!({ "attested_by": "tool:goals-decompile@0.0.0" }),
            json!({}),
            "claims a tool check",
        ),
        (
            json!({ "attested_by": " AUTO:decompile" }),
            json!({}),
            "claims a tool check",
        ),
        (
            json!({}),
            json!({ "attested_by": "model:claude-opus-5-5" }),
            "claims a model approval",
        ),
        (
            json!({}),
            json!({ "recorded_by": "Tool : goals-verify@1" }),
            "claims a tool check",
        ),
        (
            json!({ "attested_by": "person:owner" }),
            json!({}),
            "does not match the caller",
        ),
    ] {
        let refused = call_raw(
            &mut server,
            "propose_candidate",
            proposal(evidence_extra, top_extra),
        );
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(refused.to_string().contains(expected), "{refused}");
    }
    assert_eq!(evidence_count(&tp), 0);

    call_ok(
        &mut server,
        "propose_candidate",
        proposal(json!({}), json!({})),
    );
    let goal = load_from_project(&tp.project_dir)
        .unwrap()
        .unwrap()
        .get("ui.map.open")
        .unwrap()
        .clone();
    assert_eq!(goal.evidence.len(), 1);
    assert_eq!(
        goal.evidence[0].attested_by.as_ref().unwrap().to_string(),
        "agent:claude-code"
    );

    // A logged replication can never claim a tool check or a model approval.
    let replication = |extra: Value| -> Value {
        let mut args = json!({
            "goal_id": "ui.map.open",
            "strategy": "rival_elimination",
            "hypothesis": "Only ui.map.open should be invoked when pressing the map toggle key.",
            "command": format!("function_inspect 0x{:X}", tp.fn_map_open),
            "outcome": "confirmed",
            "summary": "Rival helper never references the map dialog string.",
        });
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        args
    };
    let replications_path = tp.project_dir.join("approvals").join("replications.jsonl");
    let logged_before = fs::read_to_string(&replications_path).unwrap_or_default();
    for (extra, expected) in [
        (
            json!({ "attested_by": "tool:goals-verify@0.0.0" }),
            "claims a tool check",
        ),
        (
            json!({ "recorded_by": "auto:decompile" }),
            "claims a tool check",
        ),
        (
            json!({ "recorded_by": "\tTOOL:goals-decompile@legacy " }),
            "claims a tool check",
        ),
        (
            json!({ "attested_by": "model:claude-opus-5-5" }),
            "claims a model approval",
        ),
        (
            json!({ "attested_by": "MoDeL : x" }),
            "claims a model approval",
        ),
        (
            json!({ "attested_by": "person:owner" }),
            "does not match the caller",
        ),
        (
            json!({ "attested_by": "owner" }),
            "does not match the caller",
        ),
        (json!({ "attested_by": 7 }), "must be a string label"),
    ] {
        let refused = call_raw(&mut server, "record_replication", replication(extra));
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(refused.to_string().contains(expected), "{refused}");
    }
    assert_eq!(
        fs::read_to_string(&replications_path).unwrap_or_default(),
        logged_before
    );

    // The client's own label is accepted, and the attempt stays an asserted road.
    for extra in [json!({}), json!({ "attested_by": "agent:claude-code" })] {
        let logged = call_ok(&mut server, "record_replication", replication(extra));
        assert_eq!(
            logged["attempt"]["attested_by"], "agent:claude-code",
            "{logged}"
        );
        assert_eq!(
            logged["attempt"]["recorded_by"], "agent:claude-code",
            "{logged}"
        );
        let judgement = &logged["judgement"];
        assert_ne!(judgement["tier"], "high_confidence_ready", "{logged}");
        assert!(judgement["asserted_roads"]
            .as_array()
            .unwrap()
            .contains(&json!("replication:rival_elimination")));
        assert!(!judgement["corroboration_roads"]
            .as_array()
            .unwrap()
            .contains(&json!("replication:rival_elimination")));
    }
}

/// What the end-to-end malformed model found: a proposal whose address was not an RVA went
/// through with the address dropped, evidence fields of any size were stored, and a request
/// naming another signer went through as if unsigned. Each is refused now, and nothing is
/// written.
#[test]
fn mcp_refuses_mistyped_addresses_oversized_evidence_and_foreign_request_labels() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();
    let source_ref = format!("fn:0x{:08X}", tp.fn_map_open);
    let proposal = |evidence_extra: Value, top_extra: Value| -> Value {
        let mut evidence = json!({
            "kind": "static_anchor",
            "summary": "Sole function referencing OpenWorldMapDialog",
            "source_ref": source_ref,
        });
        for (k, v) in evidence_extra.as_object().unwrap() {
            evidence[k] = v.clone();
        }
        let mut args = json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "auto_sig": true,
            "counterevidence": "Checked fn_player_update; it only manipulates health offsets, not map UI.",
            "evidence": [evidence],
        });
        for (k, v) in top_extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        args
    };
    let goals_path = tp.project_dir.join("goals.json");
    let goals_before = fs::read(&goals_path).unwrap();
    for (evidence_extra, top_extra, expected) in [
        (
            json!({}),
            json!({ "rva": { "hex": format!("0x{:X}", tp.fn_map_open) } }),
            "rva must be a hex RVA",
        ),
        (
            json!({}),
            json!({ "rva": "map-open" }),
            "rva must be a hex RVA",
        ),
        (
            json!({}),
            json!({ "fn_rva": [1] }),
            "fn_rva must be a hex RVA",
        ),
        (
            json!({ "id": "i".repeat(65) }),
            json!({}),
            "evidence[0] id is too long (65 chars, maximum 64)",
        ),
        (
            json!({ "source_ref": "r".repeat(161) }),
            json!({}),
            "evidence[0] source_ref is too long (161 chars, maximum 160)",
        ),
        (
            json!({ "summary": "s".repeat(601) }),
            json!({}),
            "evidence[0] summary is too long (601 chars, maximum 600)",
        ),
    ] {
        let refused = call_raw(
            &mut server,
            "propose_candidate",
            proposal(evidence_extra, top_extra),
        );
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(refused.to_string().contains(expected), "{refused}");
    }
    assert_eq!(fs::read(&goals_path).unwrap(), goals_before);

    // At the limits, and with an explicit null address, the proposal is taken.
    call_ok(
        &mut server,
        "propose_candidate",
        proposal(
            json!({ "id": "i".repeat(64), "source_ref": "r".repeat(160), "summary": "s".repeat(600) }),
            json!({ "fn_rva": null }),
        ),
    );
    let goal = load_from_project(&tp.project_dir)
        .unwrap()
        .unwrap()
        .get("ui.map.open")
        .unwrap()
        .clone();
    assert_eq!(goal.candidate.unwrap().rva, Some(tp.fn_map_open));
    assert_eq!(goal.evidence.len(), 1);

    // A request is signed by the surface that sends it: an argument naming another signer
    // is refused, not dropped, and nothing is queued.
    let requests_path = tp.project_dir.join("approvals").join("requests.jsonl");
    let queued_before = fs::read_to_string(&requests_path).unwrap_or_default();
    let request = |extra: Value| -> Value {
        let mut args = json!({
            "goal_id": "ui.map.open",
            "summary": "The map toggle opens the world map dialog.",
        });
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        args
    };
    for extra in [
        json!({ "requested_by": "model:claude-opus-5-5" }),
        json!({ "requested_by": "person:owner" }),
        json!({ "attested_by": "tool:goals-verify@0.0.0" }),
        json!({ "recorded_by": "agent:someone-else" }),
        json!({ "requested_by": 7 }),
    ] {
        let refused = call_raw(&mut server, "request_approval", request(extra));
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(
            refused.to_string().contains("does not match the caller"),
            "{refused}"
        );
    }
    assert_eq!(
        fs::read_to_string(&requests_path).unwrap_or_default(),
        queued_before
    );
    // The caller's own label goes on to the judge.
    let judged = call_ok(
        &mut server,
        "request_approval",
        request(json!({ "requested_by": "mcp" })),
    );
    assert!(judged.is_object(), "{judged}");
}

#[test]
fn mcp_hitl_judge_self_replication_and_approval_boundary() {
    let tp = build_test_project();
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();

    // MCP MUST advertise judge/replication/request/check tools, and NEVER expose any approve/decide tool!
    for tool in [
        "judge_goal",
        "record_replication",
        "request_approval",
        "check_approvals",
    ] {
        assert!(server.advertises(tool), "missing MCP tool {tool}");
    }
    for forbidden in ["approve_goal", "decide_approval", "approval_decide"] {
        assert!(
            !server.advertises(forbidden),
            "MCP must never advertise maintainer approval tool {forbidden}"
        );
    }

    // Propose a single-pattern verified Lead on `ui.map.open` -> judge reports `needs_self_replication`.
    let exe_bytes = fs::read(&tp.exe_path).unwrap();
    let img = sledgehammer_scan::PeImage::from_file_bytes(&exe_bytes).unwrap();
    let bytes = img
        .read(sledgehammer_scan::Rva(tp.fn_map_open), 16)
        .unwrap();
    let pat_str = bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "ui.map.open",
            "kind": "function",
            "rva": format!("0x{:X}", tp.fn_map_open),
            "signatures": [{ "kind": "pattern", "pattern": pat_str, "offset": 0 }],
            "counterevidence": "Checked fn_player_update; it only manipulates health offsets, not map UI.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "Sole function referencing OpenWorldMapDialog",
                "source_ref": format!("fn:0x{:08X}", tp.fn_map_open)
            }]
        }),
    );
    call_ok(
        &mut server,
        "verify_candidates",
        json!({ "goal_id": "ui.map.open" }),
    );

    let j1 = call_ok(
        &mut server,
        "judge_goal",
        json!({ "goal_id": "ui.map.open" }),
    );
    assert_eq!(
        j1["judgements"][0]["tier"], "needs_self_replication",
        "{j1}"
    );

    // Submitting before self-replication bounces cleanly.
    let bounced = call_ok(
        &mut server,
        "request_approval",
        json!({
            "goal_id": "ui.map.open",
            "summary": "Map open handler ready"
        }),
    );
    assert_eq!(bounced["outcome"], "bounced", "{bounced}");

    // Log an inconclusive self-replication with a human test suggestion -> escalates to `needs_human_judgement`.
    let rep = call_ok(
        &mut server,
        "record_replication",
        json!({
            "goal_id": "ui.map.open",
            "strategy": "rival_elimination",
            "hypothesis": "Only ui.map.open should be invoked when pressing the map toggle key.",
            "command": format!("function_inspect 0x{:X}", tp.fn_map_open),
            "outcome": "inconclusive",
            "summary": "Static callers are indirect; live toggle press needed to be 100% sure.",
            "evidence_refs": [format!("fn:0x{:08X}", tp.fn_map_open)],
            "suggested_human_test": "Open the world map in-game while recording a short trace to confirm 0xRVA fires."
        }),
    );
    assert_eq!(rep["judgement"]["tier"], "needs_human_judgement", "{rep}");

    let queued = call_ok(
        &mut server,
        "request_approval",
        json!({
            "goal_id": "ui.map.open",
            "summary": "Need maintainer confirmation after inconclusive static caller check"
        }),
    );
    assert_eq!(queued["outcome"], "queued", "{queued}");
    assert_eq!(
        queued["request"]["tier"], "needs_human_judgement",
        "{queued}"
    );
    assert_eq!(
        queued["request"]["testing_suggestions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let queue = call_ok(
        &mut server,
        "check_approvals",
        json!({ "pending_only": true }),
    );
    assert_eq!(queue["counts"]["pending_needs_decision"], 1, "{queue}");
    assert_eq!(queue["counts"]["pending_clear"], 0, "{queue}");
}

#[test]
fn mcp_trace_readiness_rank_freeze_confirm_and_forbidden_paths() {
    use sledgehammer_trace::TraceWriter;

    let tp = build_test_project();
    let recs = tp._tmp.path().join("recordings");
    fs::create_dir_all(&recs).unwrap();

    let write_trace = |name: &str, salt: u32| -> (String, Value) {
        let mut writer = TraceWriter::new(Vec::new(), 100, &tp.build).unwrap();
        for n in 0..45u32 {
            let mut hits = vec![(tp.fn_helper + salt, 1u32)];
            if n % 3 != 0 {
                if n < 15 {
                    hits.push((tp.fn_map_open, 2));
                }
                if !(15..30).contains(&n) {
                    hits.push((tp.fn_player_update, 1));
                }
            }
            let mut leaf = hits.clone();
            writer
                .window_with_leaf(u64::from(n) * 100, 1000, &mut hits, &mut leaf)
                .unwrap();
        }
        let bytes = writer.finish().unwrap();
        let sha = file_sha256(&bytes);
        fs::write(recs.join(name), &bytes).unwrap();
        let labels: Vec<Value> = (0..15)
            .map(|n| {
                let role = ["positive", "matched_negative", "confounder"][n / 5];
                json!({
                    "trace": sha,
                    "t_ms": n * 300 + 100,
                    "role": role,
                    "cohort": "a",
                    "source": "manual"
                })
            })
            .collect();
        (sha, Value::Array(labels))
    };

    let (train_sha, train_labels) = write_trace("train.shtrace", 0);

    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.redact = true;
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();

    // Forbidden answer-key / oracle path must be refused fail-closed.
    let bad = call_raw(
        &mut server,
        "trace_rank",
        json!({
            "recordings_dir": recs.to_str().unwrap(),
            "goal_id": "ui.map.open",
            "plan_path": "C:/private/oracle.json"
        }),
    );
    assert_eq!(bad["isError"], true, "{bad}");
    assert!(bad.to_string().contains("forbidden"), "{bad}");

    // 1. trace_readiness
    let ready = call_ok(
        &mut server,
        "trace_readiness",
        json!({
            "recordings_dir": recs.to_str().unwrap(),
            "goal_id": "ui.map.open"
        }),
    );
    assert_eq!(ready["readiness"]["eligible_sessions"], 1, "{ready}");

    // 2. trace_rank with inline plan + attach_lead -> Lead only
    let train_plan = json!({
        "schema": 1,
        "exe_sha256": tp.build,
        "train": [train_sha],
        "labels": train_labels,
        "criteria": {
            "before_ms": 100,
            "after_ms": 200,
            "min_per_role": 5,
            "min_score": 0.5,
            "min_margin": 0.2
        }
    });
    let ranked = call_ok(
        &mut server,
        "trace_rank",
        json!({
            "recordings_dir": recs.to_str().unwrap(),
            "goal_id": "ui.map.open",
            "plan": train_plan,
            "attach_lead": true,
            "counterevidence": "Checked fn_player_update; it also fires during confounder windows."
        }),
    );
    assert_eq!(ranked["lead_attachment"]["status"], "lead", "{ranked}");

    // 3. trace_freeze with inline proposal
    let frozen_res = call_ok(
        &mut server,
        "trace_freeze",
        json!({
            "recordings_dir": recs.to_str().unwrap(),
            "goal_id": "ui.map.open",
            "proposal": {
                "training": train_plan,
                "hypothesis": "REVIEW_SENTINEL fn_map_open triggers specifically on world map open",
                "alternative": "fn_player_update triggers on generic player actions",
                "falsifier": "fn_map_open fails to beat fn_player_update on held-out test traces",
                "candidate_rva": tp.fn_map_open,
                "rival_rva": tp.fn_player_update
            }
        }),
    );
    let mut frozen = frozen_res["frozen"].clone();

    // 4. Add fresh held-out trace and call trace_confirm -> ObservedLive + verified + high_confidence_ready!
    // Unlike separate CLI invocations these calls share a process. Leave a
    // clock tick between registration and collection on coarse file systems.
    std::thread::sleep(std::time::Duration::from_millis(50));
    let (test_sha, test_labels) = write_trace("heldout.shtrace", 1);
    frozen["test"] = json!([test_sha]);
    frozen["labels"] = test_labels;

    assert_eq!(frozen["frozen"]["goal_id"], "ui.map.open");
    let before = fs::read(tp.project_dir.join("goals.json")).unwrap();
    for field in ["goal_id", "project_revision"] {
        let mut edited = frozen.clone();
        edited["frozen"].as_object_mut().unwrap().remove(field);
        let rejected = call_raw(
            &mut server,
            "trace_confirm",
            json!({
                "recordings_dir": recs.to_str().unwrap(), "goal_id": "ui.map.open", "plan": edited,
            }),
        );
        assert_eq!(rejected["isError"], true, "{rejected}");
        assert!(
            rejected.to_string().contains("commitment mismatch"),
            "{rejected}"
        );
        assert_eq!(fs::read(tp.project_dir.join("goals.json")).unwrap(), before);
    }

    let args = json!({"recordings_dir": recs.to_str().unwrap(), "goal_id": "ui.map.open", "plan": frozen, "auto_sig": true});
    let unavailable = call_raw(&mut server, "trace_attest", args.clone());
    assert_eq!(unavailable["isError"], true, "{unavailable}");
    let mut forged = args.clone();
    forged["confirm_fresh_labels"] = json!(true);
    forged["REVIEW_SENTINEL"] = json!(true);
    let denied = call_raw(&mut server, "trace_confirm", forged);
    assert_eq!(denied["isError"], true, "{denied}");
    assert!(!denied.to_string().contains("REVIEW_SENTINEL"));
    let preview = call_ok(&mut server, "trace_confirm", args);
    assert!(!preview.to_string().contains("REVIEW_SENTINEL"));
    assert_eq!(preview["evaluation"]["verdict"], "supported");
    assert_eq!(preview["owner_confirmed"], false);
    assert_eq!(preview["comparison_only"], true);
    assert_eq!(preview["status"], "lead");
    assert_eq!(fs::read(tp.project_dir.join("goals.json")).unwrap(), before);

    // Simulate the separate local owner's review. MCP exposes no writing tool.
    use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
    let mut owner =
        GoalWorkspace::open(GoalWorkspaceConfig::offline(tp.project_dir.clone())).unwrap();
    sledgehammer_discover::goals_trace::trace_attest(
        &mut owner,
        &recs,
        "ui.map.open",
        &serde_json::to_vec(&frozen).unwrap(),
    )
    .unwrap();

    let confirmed = call_ok(
        &mut server,
        "trace_confirm",
        json!({
            "recordings_dir": recs.to_str().unwrap(),
            "goal_id": "ui.map.open",
            "plan": frozen,
            "auto_sig": true
        }),
    );
    assert!(!confirmed.to_string().contains("REVIEW_SENTINEL"));
    assert_eq!(confirmed["evaluation"], preview["evaluation"]);
    assert_eq!(confirmed["owner_confirmed"], true);
    assert_eq!(confirmed["verdict"], "supported", "{confirmed}");
    assert_eq!(confirmed["status"], "observed_live", "{confirmed}");
    assert_eq!(confirmed["verified"]["ok"], true, "{confirmed}");

    let judged = call_ok(
        &mut server,
        "judge_goal",
        json!({ "goal_id": "ui.map.open" }),
    );
    assert_eq!(
        judged["judgements"][0]["tier"], "high_confidence_ready",
        "{judged}"
    );
}

#[test]
fn goals_server_live_free_play_exposes_screenshot_play_and_watch_only_end() {
    let tp = build_test_project();

    let list_names = |srv: &mut GoalsServer| -> Vec<String> {
        rpc(srv, "tools/list", json!({}))["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect()
    };

    // Without --free-play, --live does not advertise input/screenshot free-play tools.
    let mut live_only = GoalsConfig::offline(tp.project_dir.clone());
    live_only.exe_path = Some(tp.exe_path.clone());
    live_only.live = true;
    let mut server_no_fp = GoalsServer::open(live_only).unwrap();
    let names_no_fp = list_names(&mut server_no_fp);
    assert!(names_no_fp.iter().any(|n| n == "live_status"));
    for hidden in [
        "live_screenshot",
        "live_play",
        "live_play_status",
        "live_end",
    ] {
        assert!(
            !names_no_fp.iter().any(|n| n == hidden),
            "{hidden} should stay hidden without --free-play: {names_no_fp:?}"
        );
    }

    // With --live --free-play, visual/input/end tools are advertised and work over a watch-only AI session.
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    cfg.live = true;
    cfg.free_play = true;
    let mut server = GoalsServer::open(cfg).unwrap();
    let names = list_names(&mut server);
    for expected in [
        "live_screenshot",
        "live_play",
        "live_play_status",
        "live_end",
    ] {
        assert!(
            names.iter().any(|n| n == expected),
            "missing {expected} with --live --free-play: {names:?}"
        );
    }

    let build = tp.build.clone();
    server.set_live_link(Box::new(move |req: &Value| {
        Ok(match req["cmd"].as_str().unwrap_or("") {
            "status" => json!({
                "ok": true,
                "pid": 4242,
                "exe_sha256": build,
                "module_base": "0x140000000",
                "module_size": 0x10000,
                "scan": null,
                "watching": false,
                "session": {
                    "input": true,
                    "held": false,
                    "trace": null,
                    "watch_only": true,
                    "t_ms": 500,
                    "plays": 0,
                    "screenshots": 0,
                    "playing": false,
                    "ended": false
                }
            }),
            "screenshot" => json!({
                "ok": true,
                "file": "frames/shot.jpg",
                "path": "C:/local/frames/shot.jpg",
                "t_ms": 520,
                "width": 640,
                "height": 360,
                "bytes": 12,
                "blank": false,
                "fingerprint": "0123456789abcdef",
                "jpeg_base64": "/9j/4AAQSkZJRg=="
            }),
            "play" => json!({ "ok": true, "started": true, "t_ms": 600, "duration_ms": 100, "actions": 1 }),
            "play_status" => json!({ "ok": true, "playing": false, "sent": 1, "actions": 1, "completed": true }),
            "end" => json!({ "ok": true, "ended": true }),
            other => json!({ "ok": false, "error": format!("unexpected cmd {other}") }),
        })
    }));

    // Screenshot attaches JPEG image content alongside structured JSON.
    let shot_raw = call_raw(&mut server, "live_screenshot", json!({ "label": "hud" }));
    assert_ne!(shot_raw["isError"], true, "{shot_raw}");
    let content = shot_raw["content"].as_array().unwrap();
    assert!(
        content
            .iter()
            .any(|c| c["type"] == "image" && c["mimeType"] == "image/jpeg"),
        "expected JPEG image content: {shot_raw}"
    );

    // Play executes and completes cleanly.
    let played = call_ok(
        &mut server,
        "live_play",
        json!({ "script": { "steps": [{ "press": "SPACE" }, { "wait_ms": 100 }] } }),
    );
    assert_eq!(played["completed"], true, "{played}");

    // Ending a watch-only AI session succeeds cleanly with trace: null.
    let ended = call_ok(&mut server, "live_end", json!({}));
    assert_eq!(ended["ended"], true, "{ended}");
    assert_eq!(ended["watch_only"], true, "{ended}");
    assert!(ended["trace"].is_null(), "{ended}");
}

#[test]
fn run_replication_records_a_tool_checked_attempt_and_an_agent_cannot_write_one() {
    let tp = build_test_project();
    {
        let (mut catalog, _) = open_or_init_project(&tp.project_dir).unwrap();
        catalog
            .add_custom_goal(
                Some("player.mana"),
                "Player Mana",
                "A dword field of the player",
                Some("cap.player"),
                Some(sledgehammer_scan::TargetKind::FieldOffset),
            )
            .unwrap();
        save_to_project(&tp.project_dir, &catalog).unwrap();
    }
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();
    assert!(OFFLINE_TOOL_NAMES.contains(&"run_replication"));
    assert!(server.advertises("run_replication"));

    call_ok(
        &mut server,
        "propose_candidate",
        json!({
            "goal_id": "player.mana",
            "kind": "field_offset",
            "rva": "0x134",
            "fn_rva": format!("0x{:X}", tp.fn_player_update),
            "field_owner": "Player",
            "field_type": "u32",
            "signatures": [],
            "counterevidence": "Checked fn_map_open; it touches no player field at all.",
            "evidence": [{
                "kind": "static_anchor",
                "summary": "The player update function stores a dword at +0x134",
                "source_ref": format!("fn:0x{:08X}", tp.fn_player_update)
            }]
        }),
    );

    // The tool runs the slice and writes the record: the caller names the strategy only.
    let out = call_ok(
        &mut server,
        "run_replication",
        json!({ "goal_id": "player.mana", "strategy": "struct_slice" }),
    );
    let report = &out["report"];
    assert_eq!(report["recorded"], true, "{out}");
    assert_eq!(report["outcome"], "confirmed", "{out}");
    assert!(
        report["attested_by"]
            .as_str()
            .unwrap()
            .starts_with("tool:goals-replicate-struct-slice@"),
        "{out}"
    );
    assert!(out["judgement"]["corroboration_roads"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "replication:struct_slice"));
    let on_disk = sledgehammer_discover::approvals::read_replications(&tp.project_dir).unwrap();
    assert_eq!(on_disk.len(), 1);
    assert!(on_disk[0].attested_by.as_ref().unwrap().is_tool());

    // It takes no result and no label from the caller; extra arguments are refused or ignored,
    // never recorded.
    let bad = call_raw(
        &mut server,
        "run_replication",
        json!({ "goal_id": "player.mana", "strategy": "live_watchpoint" }),
    );
    assert_eq!(bad["isError"], true, "{bad}");
    let unknown = call_raw(
        &mut server,
        "run_replication",
        json!({ "goal_id": "no.such.goal", "strategy": "struct_slice" }),
    );
    assert_eq!(unknown["isError"], true, "{unknown}");

    // An agent that logs the same strategy by hand is recorded as its own claim, and it cannot
    // pass off a tool label for it.
    let claim = |attested: Option<&str>| {
        let mut args = json!({
            "goal_id": "player.mana",
            "strategy": "rival_elimination",
            "hypothesis": "The rival function never stores at this offset.",
            "command": "agent notes",
            "outcome": "confirmed",
            "summary": "I looked at the rival and it does not store at this offset.",
        });
        if let Some(a) = attested {
            args["attested_by"] = json!(a);
        }
        args
    };
    for label in [
        "tool:goals-replicate-rivals@0.0.0",
        "tool:goals-replicate-struct-slice@0.0.0",
    ] {
        let refused = call_raw(&mut server, "record_replication", claim(Some(label)));
        assert_eq!(refused["isError"], true, "{refused}");
        assert!(
            refused.to_string().contains("claims a tool check"),
            "{refused}"
        );
    }
    let logged = call_ok(&mut server, "record_replication", claim(None));
    assert_eq!(logged["attempt"]["attested_by"], "agent:mcp");
    let roads: Vec<&str> = logged["judgement"]["corroboration_roads"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !roads.contains(&"replication:rival_elimination"),
        "{roads:?}"
    );
}

#[test]
fn function_inspect_clusters_code_neighbors_and_propagate_leads_flows_types_with_redaction() {
    let tp = build_test_project();

    // 1. Local-context mode: .text neighbors + sample_strings + explicit seed propagation.
    let mut cfg = GoalsConfig::offline(tp.project_dir.clone());
    cfg.exe_path = Some(tp.exe_path.clone());
    let mut server = GoalsServer::open(cfg).unwrap();
    assert!(OFFLINE_TOOL_NAMES.contains(&"propagate_leads"));
    assert!(server.advertises("propagate_leads"));

    let inspected = call_ok(
        &mut server,
        "function_inspect",
        json!({ "rva": format!("0x{:X}", tp.fn_helper) }),
    );
    let neighbors = inspected["code_neighbors"]
        .as_array()
        .expect("code_neighbors array");
    let map_rva = format!("0x{:X}", tp.fn_map_open);
    let player_rva = format!("0x{:X}", tp.fn_player_update);
    let prev = neighbors
        .iter()
        .find(|n| n["rva"] == map_rva)
        .expect("fn_map_open neighbor before fn_helper");
    assert_eq!(prev["slot_offset"], -1, "{prev}");
    assert!(prev["delta_bytes"].as_i64().unwrap() < 0, "{prev}");
    assert!(
        prev["sample_strings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "OpenWorldMapDialog"),
        "{prev}"
    );
    let next = neighbors
        .iter()
        .find(|n| n["rva"] == player_rva)
        .expect("fn_player_update neighbor after fn_helper");
    assert_eq!(next["slot_offset"], 1, "{next}");
    assert!(next["delta_bytes"].as_i64().unwrap() > 0, "{next}");
    assert!(inspected["related_functions"].is_array(), "{inspected}");

    // Seed WorldMapManager on fn_map_open -> flows RCX to fn_helper at hop 1.
    let prop = call_ok(
        &mut server,
        "propagate_leads",
        json!({
            "seed_rva": map_rva,
            "seed_type": "WorldMapManager",
            "max_hops": 1,
            "save_leads": false
        }),
    );
    assert_eq!(prop["verified"], false, "{prop}");
    assert_eq!(prop["catalog_leads_written"], 0, "{prop}");
    let helper_rva = format!("0x{:X}", tp.fn_helper);
    let leads = prop["leads"].as_array().expect("leads array");
    let found = leads
        .iter()
        .find(|l| l["fn_rva"] == helper_rva)
        .expect("fn_helper propagated from fn_map_open");
    assert_eq!(found["type_name"], "WorldMapManager", "{found}");
    assert_eq!(found["hop"], 1, "{found}");
    assert_eq!(found["direction"], "caller_to_callee", "{found}");

    // 2. Redacted mode: omits sample_strings on neighbors and refuses raw seed_type.
    let mut rcfg = GoalsConfig::offline(tp.project_dir.clone());
    rcfg.exe_path = Some(tp.exe_path.clone());
    rcfg.redact = true;
    let mut rserver = GoalsServer::open(rcfg).unwrap();

    let rinsp = call_ok(
        &mut rserver,
        "function_inspect",
        json!({ "rva": helper_rva }),
    );
    assert!(
        !rinsp.to_string().contains("OpenWorldMapDialog"),
        "code_neighbors leaked string under --redact: {rinsp}"
    );
    let rprev = rinsp["code_neighbors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["rva"] == map_rva)
        .unwrap();
    assert!(rprev.get("sample_strings").is_none(), "{rprev}");
    assert!(rprev["string_count"].as_u64().unwrap() >= 1, "{rprev}");

    let err = call_raw(
        &mut rserver,
        "propagate_leads",
        json!({ "seed_rva": map_rva, "seed_type": "WorldMapManager" }),
    );
    assert_eq!(err["isError"], true, "{err}");
    assert!(err.to_string().contains("--redact"), "{err}");
}
