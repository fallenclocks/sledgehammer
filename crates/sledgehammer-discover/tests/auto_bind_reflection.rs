//! Integration tests for Track 2 (`reflection_scan`, `auto_bind`) and CLI wiring
//! for `address-db`, `match-builds`, `scan-reflection`, `auto-bind`, and `narration-align`.

use std::collections::HashSet;
use std::process::Command;

use sha2::{Digest, Sha256};
use sledgehammer_discover::address_db::{AddressDb, ADDRESS_DB_SCHEMA};
use sledgehammer_discover::auto_bind::{
    auto_bind, AutoBindOptions, ReflectionSnapshot, WatchpointObservation,
    WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
};
use sledgehammer_discover::differential;
use sledgehammer_discover::match_builds::{MatchReport, MATCH_REPORT_SCHEMA};
use sledgehammer_discover::naming::Evidence;
use sledgehammer_discover::narration_report::{
    build_narration_report, NarrationReport, NARRATION_REPORT_SCHEMA,
};
use sledgehammer_discover::recordings;
use sledgehammer_discover::reflection::{JsonLinesReflection, ReflectionReader};
use sledgehammer_discover::reflection_scan::{
    scan_reflection, ReflectionScanReport, REFLECTION_SCAN_SCHEMA,
};
use sledgehammer_scan::anchor::HookPreference;
use sledgehammer_scan::runtime_table::{RuntimeTable, RUNTIME_TABLE_SCHEMA};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
};
use sledgehammer_scan::{AnchorTable, BytePattern, PeImage, Rva, Signature, TargetKind};
use sledgehammer_trace::narration::{parse_transcript, NarrationCorrelateOptions};
use sledgehammer_trace::{Trace, TraceWriter};

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn build_pdata_blob(pdata_rva: u32, mut entries: Vec<(u32, u32, u32)>) -> Blob {
    entries.sort_by_key(|e| e.0);
    let mut pdata = Blob::data(pdata_rva, entries.len() * 12);
    for (i, (b, e, u)) in entries.into_iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, u);
    }
    pdata
}

fn put_lea_rdx(text: &mut Blob, at: usize, target_rva: u32) -> u32 {
    let insn = text.rva + at as u32;
    let disp = i64::from(target_rva) - (i64::from(insn) + 7);
    let mut b = vec![0x48, 0x8D, 0x15];
    b.extend_from_slice(&(disp as i32).to_le_bytes());
    text.put(at, &b)
}

fn put_mov_r8d_imm(text: &mut Blob, at: usize, imm: u32) -> usize {
    let mut b = vec![0x41, 0xB8];
    b.extend_from_slice(&imm.to_le_bytes());
    text.put(at, &b);
    at + 6
}

fn put_mov_r9d_imm(text: &mut Blob, at: usize, imm: u32) -> usize {
    let mut b = vec![0x41, 0xB9];
    b.extend_from_slice(&imm.to_le_bytes());
    text.put(at, &b);
    at + 6
}

fn put_mov_edx_imm(text: &mut Blob, at: usize, imm: u32) -> usize {
    let mut b = vec![0xBA];
    b.extend_from_slice(&imm.to_le_bytes());
    text.put(at, &b);
    at + 5
}

fn put_mov_rsp20_imm(text: &mut Blob, at: usize, imm: u32) -> usize {
    // C7 44 24 20 imm32 -> mov dword ptr [rsp+0x20], imm32
    let mut b = vec![0xC7, 0x44, 0x24, 0x20];
    b.extend_from_slice(&imm.to_le_bytes());
    text.put(at, &b);
    at + 8
}

fn run_cli(args: &[&str]) -> (std::process::Output, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .expect("spawn sledgehammer-discover CLI");
    let combined =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out, combined)
}

#[test]
fn scan_reflection_detects_callsite_and_table_property_registrations() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x2000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);

    let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);

    // Strings for Shape A call-site registration: owner "Actor" + 4 fields.
    let s_owner = rdata.put_cstr(0x20, "Actor");
    let s_hp = rdata.put_cstr(0x30, "m_health");
    let s_max_hp = rdata.put_cstr(0x40, "m_maxHealth");
    let s_stamina = rdata.put_cstr(0x50, "m_stamina");
    let s_alive = rdata.put_cstr(0x60, "m_isAlive");

    // Strings for Shape A stack-arg registration (fn_registrar_stack): 4 fields.
    let s_vec_x = rdata.put_cstr(0x80, "vx");
    let s_vec_y = rdata.put_cstr(0x90, "vy");
    let s_vec_z = rdata.put_cstr(0xA0, "vz");
    let s_vec_w = rdata.put_cstr(0xB0, "vw");

    // Strings for a constant-offset logger false-positive trap (must NOT appear as a cluster).
    let s_log1 = rdata.put_cstr(0xD0, "WarnAlpha");
    let s_log2 = rdata.put_cstr(0xE0, "WarnBeta");
    let s_log3 = rdata.put_cstr(0xF0, "WarnGamma");
    let s_log4 = rdata.put_cstr(0x100, "WarnDelta");

    // Registrar helper stubs.
    let reg_prop = text.put(0x100, &[0x48, 0x89, 0x5C, 0x24, 0x08, 0xC3]);
    let reg_stack = text.put(0x120, &[0x48, 0x89, 0x4C, 0x24, 0x08, 0xC3]);
    let log_warn = text.put(0x140, &[0x33, 0xC0, 0xC3]);

    // Function at 0x200 registering 4 properties on `Actor` (offsets 0x0, 0x10, 0x14, 0x18).
    let init_actor = text_rva + 0x200;
    let mut cur = 0x200usize;
    text.put(cur, &[0x48, 0x83, 0xEC, 0x38]);
    cur += 4;
    // Call 1: xor r8d, r8d (offset 0) + size 4
    text.put_lea_rcx(cur, s_owner);
    cur += 7;
    put_lea_rdx(&mut text, cur, s_hp);
    cur += 7;
    text.put(cur, &[0x45, 0x33, 0xC0]); // xor r8d, r8d
    cur += 3;
    cur = put_mov_r9d_imm(&mut text, cur, 4);
    text.put_call(cur, reg_prop);
    cur += 5;

    for (fld_rva, off, sz) in [
        (s_max_hp, 0x10u32, 4u32),
        (s_stamina, 0x14, 4),
        (s_alive, 0x18, 1),
    ] {
        text.put_lea_rcx(cur, s_owner);
        cur += 7;
        put_lea_rdx(&mut text, cur, fld_rva);
        cur += 7;
        cur = put_mov_r8d_imm(&mut text, cur, off);
        cur = put_mov_r9d_imm(&mut text, cur, sz);
        text.put_call(cur, reg_prop);
        cur += 5;
    }
    text.put(cur, &[0x48, 0x83, 0xC4, 0x38, 0xC3]);
    let init_actor_end = text_rva + cur as u32 + 5;

    // Function at 0x400 registering 4 fields using [rsp+0x20] for offset.
    let init_vec = text_rva + 0x400;
    let mut vcur = 0x400usize;
    text.put(vcur, &[0x48, 0x83, 0xEC, 0x38]);
    vcur += 4;
    for (fld_rva, off) in [
        (s_vec_x, 0x00u32),
        (s_vec_y, 0x04),
        (s_vec_z, 0x08),
        (s_vec_w, 0x0C),
    ] {
        text.put_lea_rcx(vcur, fld_rva);
        vcur += 7;
        vcur = put_mov_rsp20_imm(&mut text, vcur, off);
        text.put_call(vcur, reg_stack);
        vcur += 5;
    }
    // Constant-offset logger calls (all level = 1 -> must NOT produce a false cluster).
    for msg in [s_log1, s_log2, s_log3, s_log4] {
        text.put_lea_rcx(vcur, msg);
        vcur += 7;
        vcur = put_mov_edx_imm(&mut text, vcur, 1);
        text.put_call(vcur, log_warn);
        vcur += 5;
    }
    text.put(vcur, &[0x48, 0x83, 0xC4, 0x38, 0xC3]);
    let init_vec_end = text_rva + vcur as u32 + 5;

    // Shape B: Stride-24 static descriptor table in `.rdata` at offset 0x400.
    // Layout: { const char* class_name (+0), const char* field_name (+8), u32 offset (+16), u32 size (+20) }
    let t_cls = rdata.put_cstr(0x200, "Vehicle");
    let t_speed = rdata.put_cstr(0x220, "m_speed");
    let t_rpm = rdata.put_cstr(0x230, "m_rpm");
    let t_gear = rdata.put_cstr(0x240, "m_gear");
    let t_fuel = rdata.put_cstr(0x250, "m_fuel");

    let table_rva = rdata_rva + 0x400;
    for (idx, (fld_rva, off, sz)) in [
        (t_speed, 0x20u32, 4u32),
        (t_rpm, 0x24, 4),
        (t_gear, 0x28, 4),
        (t_fuel, 0x30, 8),
    ]
    .into_iter()
    .enumerate()
    {
        let base_off = 0x400 + idx * 24;
        rdata.put_u64(base_off, DEFAULT_IMAGE_BASE + u64::from(t_cls));
        rdata.put_u64(base_off + 8, DEFAULT_IMAGE_BASE + u64::from(fld_rva));
        rdata.put_u32(base_off + 16, off);
        rdata.put_u32(base_off + 20, sz);
    }

    // Constant-value table trap (stride 16, all ints == 7 -> must NOT trigger Shape B).
    let c0 = rdata.put_cstr(0x300, "FlagA");
    let c1 = rdata.put_cstr(0x310, "FlagB");
    let c2 = rdata.put_cstr(0x320, "FlagC");
    let c3 = rdata.put_cstr(0x330, "FlagD");
    for (idx, str_rva) in [c0, c1, c2, c3].into_iter().enumerate() {
        let base_off = 0x600 + idx * 16;
        rdata.put_u64(base_off, DEFAULT_IMAGE_BASE + u64::from(str_rva));
        rdata.put_u32(base_off + 8, 7);
        rdata.put_u32(base_off + 12, 0);
    }

    let pdata_entries = vec![
        (reg_prop, reg_prop + 6, unwind),
        (reg_stack, reg_stack + 6, unwind),
        (log_warn, log_warn + 3, unwind),
        (init_actor, init_actor_end, unwind),
        (init_vec, init_vec_end, unwind),
    ];
    let pdata_size = (pdata_entries.len() * 12) as u32;
    let pdata = build_pdata_blob(pdata_rva, pdata_entries);

    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, pdata_size)
        .build_file();
    let sha = sha256_hex(&exe_bytes);
    let image = PeImage::from_file_bytes(&exe_bytes).unwrap();

    let report = scan_reflection(&image, &sha);
    assert_eq!(report.schema, REFLECTION_SCAN_SCHEMA);
    assert_eq!(report.build, sha);
    assert!(!report.verified);
    assert_eq!(report.counts.call_site_clusters, 2);
    assert_eq!(report.counts.table_clusters, 1);
    assert_eq!(report.counts.total_fields, 12);
    // "Actor", "Vehicle", plus synthetic Cluster_0x... for the stack-arg cluster without owner string
    assert_eq!(report.counts.distinct_types, 3);

    let actor_cluster = report
        .clusters
        .iter()
        .find(|c| c.kind == "call_site" && c.registrar_rva == reg_prop)
        .expect("Actor call_site cluster");
    assert_eq!(actor_cluster.entries.len(), 4);
    assert!(actor_cluster.entries.iter().any(|e| {
        e.class_name.as_deref() == Some("Actor")
            && e.field_name == "m_health"
            && e.offset == 0
            && e.size == Some(4)
    }));
    assert!(actor_cluster.entries.iter().any(|e| {
        e.class_name.as_deref() == Some("Actor")
            && e.field_name == "m_isAlive"
            && e.offset == 0x18
            && e.size == Some(1)
    }));

    let stack_cluster = report
        .clusters
        .iter()
        .find(|c| c.kind == "call_site" && c.registrar_rva == reg_stack)
        .expect("[rsp+0x20] call_site cluster");
    assert_eq!(stack_cluster.entries.len(), 4);
    assert!(stack_cluster
        .entries
        .iter()
        .any(|e| e.field_name == "vw" && e.offset == 0x0C));

    let table_cluster = report
        .clusters
        .iter()
        .find(|c| c.kind == "table" && c.registrar_rva == table_rva)
        .expect("stride-24 table cluster");
    assert_eq!(table_cluster.entries.len(), 4);
    assert!(table_cluster.entries.iter().any(|e| {
        e.class_name.as_deref() == Some("Vehicle")
            && e.field_name == "m_fuel"
            && e.offset == 0x30
            && e.size == Some(8)
    }));

    // JSONL export must parse cleanly through JsonLinesReflection!
    let jsonl = report.to_reflection_jsonl();
    let mut parsed_fields = Vec::new();
    JsonLinesReflection
        .decode(jsonl.as_bytes(), &mut |f| {
            parsed_fields.push(f);
            Ok(())
        })
        .unwrap();
    assert_eq!(parsed_fields.len(), 12);

    // Exercise `scan-reflection` CLI subcommand!
    let dir = tempfile::tempdir().unwrap();
    let exe_path = dir.path().join("game.exe");
    let out_path = dir.path().join("reflection.json");
    std::fs::write(&exe_path, &exe_bytes).unwrap();
    let (cli_out, combined) = run_cli(&[
        "scan-reflection",
        "--exe",
        exe_path.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(cli_out.status.success(), "{combined}");
    let summary: serde_json::Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(summary["schema"], REFLECTION_SCAN_SCHEMA);
    assert_eq!(summary["counts"]["table_clusters"], 1);
    let saved: ReflectionScanReport =
        serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(saved, report);
}

#[test]
fn auto_bind_generates_anchors_runtime_table_and_sdk_without_human_naming() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x3000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);

    let s_tick = rdata.put_cstr(0x20, "PlayerCharacter::Tick_String");
    let s_cmd = rdata.put_cstr(0x50, "SpawnEntityCmd_Unique");

    // 1. RTTI virtual method at 0x100: references s_tick and reads [rcx + 0x130] (watchpoint target!).
    //    0x100: sub rsp, 0x28          (48 83 EC 28) [4B]
    //    0x104: lea rcx, [rip+s_tick]  (48 8D 0D ..) [7B]
    //    0x10B: mov eax, [rcx + 0x130] (8B 81 30 01 00 00) [6B] -> insn_index = 2
    //    0x111: add rsp, 0x28          (48 83 C4 28) [4B]
    //    0x115: ret                    (C3) [1B]
    let fn_player_tick = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_lea_rcx(0x104, s_tick);
    let field_insn_rva = text.put(0x10B, &[0x8B, 0x81, 0x30, 0x01, 0x00, 0x00]);
    text.put(0x111, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let fn_player_tick_len = 0x16u32;

    // 2. Intra-class ICF-folded RTTI method at 0x200 (referenced at slots 1 & 2 of PlayerCharacter).
    let fn_folded_vt = text.put(
        0x200,
        &[
            0x48, 0x83, 0xEC, 0x20, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x20, 0xC3,
        ],
    );
    let fn_folded_vt_len = 14u32;

    // 3. Registry function 0 at 0x300 (unique string + unique pattern).
    let fn_reg_cmd = text.put(0x300, &[0x48, 0x83, 0xEC, 0x30]);
    text.put_lea_rcx(0x304, s_cmd);
    text.put(
        0x30B,
        &[
            0xB8, 0x2A, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x30, 0xC3, 0x90, 0x90,
        ],
    );
    let fn_reg_cmd_len = 0x17u32;

    // 4. ICF-shared registry function (2 registry names pointing to same RVA 0x400).
    let fn_reg_icf = text.put(
        0x400,
        &[
            0x48, 0x83, 0xEC, 0x40, 0x33, 0xC0, 0xB8, 0x77, 0x66, 0x55, 0x44, 0x48, 0x83, 0xC4,
            0x40, 0xC3,
        ],
    );
    let fn_reg_icf_len = 16u32;

    // 5. Additional registry functions 0..6 so pointer table has >= 8 entries (`MIN_REGISTRY_ENTRIES`).
    let mut extra_reg_fns = Vec::new();
    for idx in 0..6u32 {
        let off = 0x500 + (idx as usize) * 0x30;
        let rva = text.put(off, &[0x48, 0x83, 0xEC, 0x28]);
        let mut mov = vec![0xB8];
        mov.extend_from_slice(&(0x1000_0001u32 + idx * 0x1111).to_le_bytes());
        text.put(off + 4, &mov);
        text.put(off + 9, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        extra_reg_fns.push((rva, 14u32));
    }

    // RTTI vtable for .?AVPlayerCharacter@game@@: [fn_player_tick, fn_folded_vt, fn_folded_vt]
    rdata.put_rtti_vtable(
        0x100,
        DEFAULT_IMAGE_BASE,
        ".?AVPlayerCharacter@game@@",
        &[fn_player_tick, fn_folded_vt, fn_folded_vt],
    );

    // Pointer-table registry (8 entries, stride 16) in `.rdata` at 0x400.
    let mut reg_pairs = vec![
        ("SpawnEntity", fn_reg_cmd),
        ("AliasAlpha", fn_reg_icf),
        ("AliasBeta", fn_reg_icf),
    ];
    for (idx, &(rva, _)) in extra_reg_fns.iter().enumerate() {
        reg_pairs.push((
            match idx {
                0 => "RegHelper0",
                1 => "RegHelper1",
                2 => "RegHelper2",
                3 => "RegHelper3",
                4 => "RegHelper4",
                _ => "RegHelper5",
            },
            rva,
        ));
    }
    // Note: reg_pairs has 9 entries (>= 8).
    let mut str_cursor = 0x280usize;
    for (idx, (name, target_rva)) in reg_pairs.iter().enumerate() {
        let name_rva = rdata.put_cstr(str_cursor, name);
        str_cursor += name.len() + 2;
        let row_off = 0x400 + idx * 16;
        rdata.put_u64(row_off, DEFAULT_IMAGE_BASE + u64::from(name_rva));
        rdata.put_u64(row_off + 8, DEFAULT_IMAGE_BASE + u64::from(*target_rva));
    }

    let mut pdata_entries = vec![
        (fn_player_tick, fn_player_tick + fn_player_tick_len, unwind),
        (fn_folded_vt, fn_folded_vt + fn_folded_vt_len, unwind),
        (fn_reg_cmd, fn_reg_cmd + fn_reg_cmd_len, unwind),
        (fn_reg_icf, fn_reg_icf + fn_reg_icf_len, unwind),
    ];
    for (rva, len) in extra_reg_fns {
        pdata_entries.push((rva, rva + len, unwind));
    }
    let pdata_size = (pdata_entries.len() * 12) as u32;
    let pdata = build_pdata_blob(pdata_rva, pdata_entries);

    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, pdata_size)
        .build_file();
    let sha = sha256_hex(&exe_bytes);
    let image = PeImage::from_file_bytes(&exe_bytes).unwrap();

    // Validated watchpoint observation for `player.health` at +0x130.
    let valid_field_sig = Signature::FieldInsn {
        pattern: None,
        string: None,
        type_name: Some(".?AVPlayerCharacter@game@@".to_owned()),
        slot: Some(0),
        offset: 0,
        insn_index: 2,
        base_reg: Some(1), // RCX
    };
    assert_eq!(valid_field_sig.resolve(&image), Ok(Rva(0x130)));

    let watchpoints = WatchpointObservationBatch {
        schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
        exe_sha256: sha.clone(),
        observations: vec![WatchpointObservation {
            id: "player.health".to_owned(),
            domain: None,
            fn_rva: fn_player_tick,
            insn_rva: field_insn_rva,
            offset: 0x130,
            width: 4,
            access: "read".to_owned(),
            hit_count: 17,
            signature: valid_field_sig.clone(),
            watched_len: Some(4),
            owner_class: None,
            owner_vtable_rva: None,
            sessions: 2,
            session_ids: Vec::new(),
            // A person raised the label after a recorded write had the predicted effect.
            label_evidence: Evidence::MutationVerified,
            label_reason: Some("test fixture: a recorded write changed the HUD value".to_owned()),
        }],
    };

    // Reflection snapshot for sdk.rs struct constants.
    let reflection = ReflectionSnapshot {
        build: sha.clone(),
        fields: vec![sledgehammer_discover::reflection::ReflectionField {
            class_name: "game::PlayerCharacter".to_owned(),
            field_name: "stamina".to_owned(),
            offset: 0x138,
            size: 4,
            type_tag: "f32".to_owned(),
        }],
    };

    let opts = AutoBindOptions {
        reflection: Some(reflection.clone()),
        watchpoint_observations: Some(watchpoints.clone()),
        compile_runtime: true,
        prologue_len: 12,
        include_unverified_reflection: true,
        emit_build_rvas: true,
        ..AutoBindOptions::default()
    };

    let out = auto_bind(&image, &sha, &opts).unwrap();
    out.table.validate().unwrap();
    assert_eq!(out.counts.registry_bound, 9);
    assert_eq!(out.counts.rtti_bound, 3); // slot_0, slot_1, slot_2
    assert_eq!(out.counts.watchpoint_fields_bound, 1);
    assert_eq!(out.counts.reflection_fields_emitted, 1);
    assert_eq!(out.counts.skipped, 0);
    assert!(out.counts.icf_tagged >= 4); // 2 folded registry aliases + 2 folded vtable slots
    assert_eq!(out.counts.runtime_quarantined, 0);
    assert_eq!(out.counts.runtime_resolved, 9 + 3 + 1);

    // Check registry anchor metadata.
    let spawn_anchor = &out.table.anchors["registry.SpawnEntity"];
    assert_eq!(spawn_anchor.domain.as_deref(), Some("cap.registry"));
    assert!(!spawn_anchor.icf_shared);
    assert_eq!(
        spawn_anchor.hook_mechanism,
        Some(HookPreference::InlinePrologue)
    );
    assert!(spawn_anchor.prologue.is_some());

    let icf_reg_anchor = &out.table.anchors["registry.AliasAlpha"];
    assert!(icf_reg_anchor.icf_shared);
    assert_eq!(
        icf_reg_anchor.hook_mechanism,
        Some(HookPreference::IntraFuncCallSite)
    );

    // Check RTTI anchor metadata.
    let rtti_slot0 = &out.table.anchors["rtti.game_PlayerCharacter.slot_0"];
    assert_eq!(rtti_slot0.domain.as_deref(), Some("cap.rtti"));
    assert!(!rtti_slot0.icf_shared);
    assert!(rtti_slot0
        .signatures
        .iter()
        .any(|s| matches!(s, Signature::VtableSlot { slot: 0, .. })));

    let rtti_folded = &out.table.anchors["rtti.game_PlayerCharacter.slot_1"];
    assert!(rtti_folded.icf_shared);
    assert_eq!(
        rtti_folded.hook_mechanism,
        Some(HookPreference::RdataVtableSlot)
    );

    // Check verified watchpoint field anchor.
    let field_anchor = &out.table.anchors["player.health"];
    assert_eq!(field_anchor.kind, TargetKind::FieldOffset);
    assert_eq!(field_anchor.domain.as_deref(), Some("cap.verified_fields"));
    assert_eq!(out.table.builds[&sha].offsets["player.health"], Rva(0x130));

    // Check stripped RuntimeTable has ZERO signatures and resolves every entry in O(1).
    let rt = out.runtime_table.as_ref().expect("compiled runtime table");
    assert_eq!(rt.schema, RUNTIME_TABLE_SCHEMA);
    let rt_json = serde_json::to_string_pretty(rt).unwrap();
    assert!(!rt_json.contains("\"signatures\""));
    assert!(!rt_json.contains("\"vtable_slot\""));
    assert!(!rt_json.contains("\"type_name\""));
    assert!(!rt_json.contains("\"string_ref\""));
    assert!(!rt_json.contains("\"field_insn\""));
    let res = rt.resolve(&sha, &image);
    assert!(res.failed.is_empty(), "{:?}", res.failed);
    assert_eq!(res.rva("registry.SpawnEntity"), Some(Rva(fn_reg_cmd)));
    assert_eq!(
        res.rva("rtti.game_PlayerCharacter.slot_0"),
        Some(Rva(fn_player_tick))
    );
    assert_eq!(res.rva("player.health"), Some(Rva(0x130)));

    // Check generated sdk.rs contains expected constants.
    assert!(out.sdk_rs.contains("pub mod registry"));
    assert!(out.sdk_rs.contains("pub const SPAWNENTITY_RVA: u32"));
    assert!(out.sdk_rs.contains("pub mod rtti"));
    assert!(out
        .sdk_rs
        .contains("pub const GAME__PLAYERCHARACTER_SLOT_0_RVA: u32"));
    assert!(out.sdk_rs.contains("pub mod fields"));
    assert!(out.sdk_rs.contains("pub const PLAYER_HEALTH: u32 = 0x130;"));
    assert!(out.sdk_rs.contains("label_evidence: \"mutation_verified\""));
    assert!(out.sdk_rs.contains("pub mod reflection"));
    assert!(out
        .sdk_rs
        .contains("pub const STAMINA: Unverified<u32> = Unverified::new(0x138);"));
    assert!(out.sdk_rs.contains("reconciliation: not reconciled"));
    assert!(out.left_out.is_empty(), "{:?}", out.left_out);

    // Fail-closed checks for tampered or wrong-build watchpoints!
    let mut wrong_build = watchpoints.clone();
    wrong_build.exe_sha256 = "00".repeat(32);
    assert!(auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(wrong_build),
            ..AutoBindOptions::default()
        }
    )
    .is_err());

    let mut tampered_offset = watchpoints.clone();
    tampered_offset.observations[0].offset = 0x134;
    assert!(auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(tampered_offset),
            ..AutoBindOptions::default()
        }
    )
    .is_err());

    let mut wrong_sig_kind = watchpoints.clone();
    wrong_sig_kind.observations[0].signature = Signature::Pattern {
        pattern: BytePattern::parse("48 83 EC 28 C3").unwrap(),
        offset: 0,
        rip: None,
    };
    assert!(auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(wrong_sig_kind),
            ..AutoBindOptions::default()
        }
    )
    .is_err());

    // Exercise `auto-bind` CLI subcommand end-to-end!
    let dir = tempfile::tempdir().unwrap();
    let exe_path = dir.path().join("game.exe");
    let obs_path = dir.path().join("obs.json");
    let refl_path = dir.path().join("refl.json");
    let out_dir = dir.path().join("bound_out");
    std::fs::write(&exe_path, &exe_bytes).unwrap();
    std::fs::write(&obs_path, serde_json::to_vec_pretty(&watchpoints).unwrap()).unwrap();
    std::fs::write(&refl_path, serde_json::to_vec_pretty(&reflection).unwrap()).unwrap();

    let (cli_out, combined) = run_cli(&[
        "auto-bind",
        "--exe",
        exe_path.to_str().unwrap(),
        "--reflection",
        refl_path.to_str().unwrap(),
        "--observations",
        obs_path.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
        "--compile-runtime",
        "--prologue-len",
        "12",
        "--json",
    ]);
    assert!(cli_out.status.success(), "{combined}");
    let cli_json: serde_json::Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_json["counts"]["watchpoint_fields_bound"], 1);
    assert_eq!(cli_json["counts"]["reflection_fields_emitted"], 0);
    assert_eq!(cli_json["counts"]["reflection_fields_left_out"], 1);
    assert_eq!(cli_json["left_out"][0]["kind"], "reflection_field");
    let cli_sdk = std::fs::read_to_string(out_dir.join("sdk.rs")).unwrap();
    assert!(!cli_sdk.contains("_RVA: u32"), "{cli_sdk}");
    assert!(!cli_sdk.contains("STAMINA"), "{cli_sdk}");
    assert!(out_dir.join("anchors.json").exists());
    assert!(out_dir.join("sdk.rs").exists());
    assert!(out_dir.join("runtime.json").exists());
    let disk_table: AnchorTable =
        serde_json::from_slice(&std::fs::read(out_dir.join("anchors.json")).unwrap()).unwrap();
    disk_table.validate().unwrap();
    let disk_rt: RuntimeTable =
        serde_json::from_slice(&std::fs::read(out_dir.join("runtime.json")).unwrap()).unwrap();
    disk_rt.validate().unwrap();
}

#[test]
fn narration_align_cli_generates_json_html_and_differential_plan() {
    const MAIN_LOOP_RVA: u32 = 0x1000;
    const OPEN_INVENTORY_RVA: u32 = 0x2000;
    const COMBAT_RVA: u32 = 0x3000;

    let exe_sha = "cd".repeat(32);
    let mut writer = TraceWriter::new(Vec::new(), 100, &exe_sha).unwrap();
    for i in 0..100u64 {
        let t = i * 100;
        let mut hits = vec![(MAIN_LOOP_RVA, 10)];
        let mut leaf = vec![(MAIN_LOOP_RVA, 8)];
        if (5_000..6_500).contains(&t) {
            hits.push((OPEN_INVENTORY_RVA, 6));
            leaf.push((OPEN_INVENTORY_RVA, 6));
        }
        if (1_000..2_000).contains(&t) {
            hits.push((COMBAT_RVA, 4));
            leaf.push((COMBAT_RVA, 4));
        }
        writer
            .window_with_leaf(t, 10, &mut hits, &mut leaf)
            .unwrap();
    }
    let trace_bytes = writer.finish().unwrap();
    let trace_sha = sha256_hex(&trace_bytes);

    let dir = tempfile::tempdir().unwrap();
    let trace_path = dir.path().join("session.shtrace");
    let whisper_path = dir.path().join("transcript.json");
    let sync_path = dir.path().join("session.audio-sync.json");
    let wav_path = dir.path().join("session.wav");
    let out_json = dir.path().join("narration.json");
    let out_html = dir.path().join("player.html");
    let out_plan = dir.path().join("diff_plan.json");

    std::fs::write(&trace_path, &trace_bytes).unwrap();
    std::fs::write(&wav_path, b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00\x80\x3e\x00\x00\x00\x7d\x00\x00\x02\x00\x10\x00data\x00\x00\x00\x00").unwrap();

    // Include XSS payload inside spoken text to verify strict HTML & inline-JSON escaping!
    let whisper_json = serde_json::json!({
        "segments": [
            {"start": 1.0, "end": 2.0, "text": "Fighting guard in courtyard"},
            {"start": 5.0, "end": 6.5, "text": "Opening inventory <script>alert('xss')</script> & \"items\""},
            {"start": 7.0, "end": 7.5, "text": "Checking item stats"},
            {"start": 9.0, "end": 9.5, "text": "Walking down road"}
        ]
    });
    std::fs::write(
        &whisper_path,
        serde_json::to_vec_pretty(&whisper_json).unwrap(),
    )
    .unwrap();

    let sync_json = serde_json::json!({
        "schema": "sledgehammer.audio-sync/1",
        "wav_file": "session.wav",
        "exe_sha256": exe_sha,
        "trace_start_ms": 0,
        "sample_rate_hz": 16000,
        "channels": 1,
        "bits_per_sample": 16,
        "pcm_bytes": 0,
        "duration_ms": 10000,
        "dropped_buffers": 0
    });
    std::fs::write(&sync_path, serde_json::to_vec_pretty(&sync_json).unwrap()).unwrap();

    let (cli_out, combined) = run_cli(&[
        "narration-align",
        "--trace",
        trace_path.to_str().unwrap(),
        "--transcript",
        whisper_path.to_str().unwrap(),
        "--audio-sync",
        sync_path.to_str().unwrap(),
        "--audio-wav",
        wav_path.to_str().unwrap(),
        "--offset-ms",
        "0",
        "--pre-ms",
        "1000",
        "--post-ms",
        "1500",
        "--query",
        "inventory",
        "--out-json",
        out_json.to_str().unwrap(),
        "--out-html",
        out_html.to_str().unwrap(),
        "--out-plan",
        out_plan.to_str().unwrap(),
        "--json",
    ]);
    assert!(cli_out.status.success(), "{combined}");

    let report: NarrationReport =
        serde_json::from_slice(&std::fs::read(&out_json).unwrap()).unwrap();
    assert_eq!(report.schema, NARRATION_REPORT_SCHEMA);
    assert_eq!(report.trace_sha256.as_deref(), Some(trace_sha.as_str()));
    assert_eq!(report.segments.len(), 4);
    assert_eq!(report.top_leaf[0].rva, OPEN_INVENTORY_RVA);
    assert!(report.top_leaf[0].lift > 0.2);

    let inv_seg = &report.segments[1];
    assert_eq!(inv_seg.top_leaf[0].rva, OPEN_INVENTORY_RVA);
    let qt = report.query_trials.as_ref().expect("query_trials");
    assert_eq!(qt.positive_segments, vec![1]);
    assert_eq!(qt.control_segments, vec![0, 3]);

    // HTML viewer checks: zero raw XSS payload, has <audio id="player">, CSP, timeupdate, seeking.
    let html = std::fs::read_to_string(&out_html).unwrap();
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("<audio id=\"player\" controls"));
    assert!(html.contains("src=\"session.wav\""));
    assert!(html.contains("timeupdate"));
    assert!(html.contains("currentTime"));
    assert!(!html.contains("<script>alert('xss')</script>"));
    assert!(html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));

    // Differential plan JSON checks (even controls -> matched_negative, odd controls -> confounder).
    let plan: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&out_plan).unwrap()).unwrap();
    assert_eq!(plan["schema"], 1);
    assert_eq!(plan["exe_sha256"], exe_sha);
    assert_eq!(plan["train"], serde_json::json!([trace_sha]));
    let labels = plan["labels"].as_array().unwrap();
    assert_eq!(labels.len(), 3);
    assert_eq!(labels[0]["role"], "positive");
    assert_eq!(labels[0]["t_ms"], 5000);
    assert_eq!(labels[1]["role"], "matched_negative");
    assert_eq!(labels[2]["role"], "confounder");

    // Calling `build_narration_report` without trace_sha256 must omit `differential_plan`.
    let parsed_trace = Trace::read(&trace_bytes).unwrap();
    let parsed_tx =
        parse_transcript(&std::fs::read_to_string(&whisper_path).unwrap(), 0, 0).unwrap();
    let no_sha_report = build_narration_report(
        &parsed_trace,
        &parsed_tx,
        &NarrationCorrelateOptions::default(),
        Some("inventory"),
    );
    assert!(no_sha_report.differential_plan.is_none());

    // Control characters / scheme smuggling in audio src must be rejected cleanly.
    let smuggled_html = sledgehammer_discover::narration_report::render_narration_html(
        &report,
        Some("java\tscript:alert(1)"),
    );
    assert!(!smuggled_html.contains("<audio"));
}

#[test]
fn address_db_and_match_builds_cli_round_trip() {
    let build_variant = |shift: usize| {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut text = Blob::code(text_rva, 0x2000);
        let mut rdata = Blob::data(rdata_rva, 0x1000);
        let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);

        let s_str = rdata.put_cstr(0x20 + shift, "UniqueRoundTripAnchorString");

        let fn_rtti = text.put(
            0x100 + shift,
            &[
                0x48, 0x83, 0xEC, 0x28, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x48, 0x83, 0xC4, 0x28, 0xC3,
            ],
        );
        let fn_str = text.put(0x200 + shift, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x204 + shift, s_str);
        text.put(
            0x20B + shift,
            &[0xB8, 0x05, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );

        let vt_rva = rdata.put_rtti_vtable(0x200, DEFAULT_IMAGE_BASE, ".?AVHero@rt@@", &[fn_rtti]);
        let pdata = build_pdata_blob(
            pdata_rva,
            vec![
                (fn_rtti, fn_rtti + 14, unwind),
                (fn_str, fn_str + 21, unwind),
            ],
        );
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, 24)
            .build_file();
        (bytes, fn_rtti, fn_str, vt_rva)
    };

    let (old_bytes, old_rtti, old_str, old_vt) = build_variant(0);
    let (new_bytes, new_rtti, new_str, new_vt) = build_variant(0x40);
    let old_sha = sha256_hex(&old_bytes);
    let new_sha = sha256_hex(&new_bytes);

    let dir = tempfile::tempdir().unwrap();
    let old_exe = dir.path().join("old.exe");
    let new_exe = dir.path().join("new.exe");
    let old_db_path = dir.path().join("old_db.json");
    let old_rt_path = dir.path().join("old_rt.json");
    let new_db_path = dir.path().join("new_db.json");
    let report_path = dir.path().join("match_report.json");
    let new_rt_path = dir.path().join("new_rt.json");
    let match_only_path = dir.path().join("match_only.json");

    std::fs::write(&old_exe, &old_bytes).unwrap();
    std::fs::write(&new_exe, &new_bytes).unwrap();

    // 1. `address-db` CLI on old build
    let (db_out, db_msg) = run_cli(&[
        "address-db",
        "--exe",
        old_exe.to_str().unwrap(),
        "--out",
        old_db_path.to_str().unwrap(),
        "--runtime-out",
        old_rt_path.to_str().unwrap(),
        "--domain",
        "gameplay",
        "--json",
    ]);
    assert!(db_out.status.success(), "{db_msg}");
    let old_db: AddressDb = serde_json::from_slice(&std::fs::read(&old_db_path).unwrap()).unwrap();
    assert_eq!(old_db.schema, ADDRESS_DB_SCHEMA);
    assert_eq!(old_db.build, old_sha);
    assert_eq!(old_db.counts.total_functions, 2);

    let old_rt: RuntimeTable =
        serde_json::from_slice(&std::fs::read(&old_rt_path).unwrap()).unwrap();
    assert_eq!(old_rt.schema, RUNTIME_TABLE_SCHEMA);
    let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
    let old_res = old_rt.resolve(&old_sha, &old_img);
    assert!(old_res.failed.is_empty());
    let old_rtti_id = old_db
        .functions
        .iter()
        .find(|f| f.rva == old_rtti)
        .unwrap()
        .id;
    let old_str_id = old_db
        .functions
        .iter()
        .find(|f| f.rva == old_str)
        .unwrap()
        .id;
    let old_vt_id = old_db.vtables.iter().find(|v| v.rva == old_vt).unwrap().id;

    // 2. `match-builds --old-db ... --runtime-out ...`
    let (mig_out, mig_msg) = run_cli(&[
        "match-builds",
        "--old-exe",
        old_exe.to_str().unwrap(),
        "--new-exe",
        new_exe.to_str().unwrap(),
        "--old-db",
        old_db_path.to_str().unwrap(),
        "--out-db",
        new_db_path.to_str().unwrap(),
        "--out-report",
        report_path.to_str().unwrap(),
        "--runtime-out",
        new_rt_path.to_str().unwrap(),
        "--domain",
        "gameplay",
        "--json",
    ]);
    assert!(mig_out.status.success(), "{mig_msg}");

    let mig_report: MatchReport =
        serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(mig_report.schema, MATCH_REPORT_SCHEMA);
    assert_eq!(mig_report.counts.matched_total, 2);

    let new_db: AddressDb = serde_json::from_slice(&std::fs::read(&new_db_path).unwrap()).unwrap();
    assert_eq!(new_db.revision, 2);
    assert_eq!(new_db.build, new_sha);

    let new_rt: RuntimeTable =
        serde_json::from_slice(&std::fs::read(&new_rt_path).unwrap()).unwrap();
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();
    for entry in new_rt.entries.values() {
        assert_eq!(entry.domain.as_deref(), Some("gameplay"));
    }
    let new_res = new_rt.resolve(&new_sha, &new_img);
    assert!(new_res.failed.is_empty(), "{:?}", new_res.failed);
    assert_eq!(
        new_res.rva(&format!("fn.{old_rtti_id}")),
        Some(Rva(new_rtti))
    );
    assert_eq!(new_res.rva(&format!("fn.{old_str_id}")), Some(Rva(new_str)));
    assert_eq!(new_res.rva(&format!("vt.{old_vt_id}")), Some(Rva(new_vt)));

    // 3. `match-builds` without `--old-db`
    let (mb_out, mb_msg) = run_cli(&[
        "match-builds",
        "--old-exe",
        old_exe.to_str().unwrap(),
        "--new-exe",
        new_exe.to_str().unwrap(),
        "--out-report",
        match_only_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(mb_out.status.success(), "{mb_msg}");
    let mb_report: MatchReport =
        serde_json::from_slice(&std::fs::read(&match_only_path).unwrap()).unwrap();
    assert_eq!(mb_report.counts.matched_total, 2);
}

#[test]
fn auto_bind_handles_unowned_strings_and_reflection_json_from_scan() {
    // Verify ReflectionSnapshot::parse_json consumes `scan-reflection` JSON cleanly
    // and passes through auto_bind -> sdk.rs.
    let mut rdata = Blob::data(section_rva(1), 0x1000);
    let mut text = Blob::code(section_rva(0), 0x1000);
    let f_dummy = text.put(
        0x100,
        &[
            0x48, 0x83, 0xEC, 0x28, 0xB8, 0xAB, 0xCD, 0xEF, 0x01, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ],
    );
    let cls_s = rdata.put_cstr(0x20, "CPlayer");
    let f1 = rdata.put_cstr(0x30, "hp");
    let f2 = rdata.put_cstr(0x40, "mp");
    let f3 = rdata.put_cstr(0x50, "xp");
    let f4 = rdata.put_cstr(0x60, "lvl");
    for (idx, (frva, off)) in [(f1, 0x10u32), (f2, 0x14), (f3, 0x18), (f4, 0x1C)]
        .into_iter()
        .enumerate()
    {
        let off_b = 0x200 + idx * 24;
        rdata.put_u64(off_b, DEFAULT_IMAGE_BASE + u64::from(cls_s));
        rdata.put_u64(off_b + 8, DEFAULT_IMAGE_BASE + u64::from(frva));
        rdata.put_u32(off_b + 16, off);
        rdata.put_u32(off_b + 20, 4);
    }
    let _ = f_dummy;
    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let sha = sha256_hex(&exe_bytes);
    let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
    let scan_rep = scan_reflection(&img, &sha);
    let scan_json = serde_json::to_vec(&scan_rep).unwrap();
    let snap = ReflectionSnapshot::parse_json(&scan_json).unwrap();
    assert_eq!(snap.fields.len(), 4);

    let out = auto_bind(
        &img,
        &sha,
        &AutoBindOptions {
            reflection: Some(snap),
            include_unverified_reflection: true,
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.reflection_fields_emitted, 4);
    assert!(out.sdk_rs.contains("pub mod cplayer"));
    assert!(out
        .sdk_rs
        .contains("pub const HP: Unverified<u32> = Unverified::new(0x10);"));
    assert!(out
        .sdk_rs
        .contains("pub const LVL: Unverified<u32> = Unverified::new(0x1C);"));
}

#[test]
fn sdk_rs_avoids_duplicate_companion_const_names_and_clamps_pdata_bounds() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x3000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);

    // Build an 8-entry pointer-table registry containing `"Foo"` and `"Foo_RVA"` plus
    // a 9-byte `.pdata`-bounded stub directly followed by 0xCC padding and an unrelated neighbor.
    let mut fns = Vec::new();
    // Stub 0 (`FooCmd`): exact 8 valid x64 bytes (`push rbx; mov eax, imm32; pop rbx; ret`)
    // in `.pdata`, directly followed by `0xCC` padding before neighbor at 0x110.
    let fn_foo = text.put(0x100, &[0x53, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x5B, 0xC3]);
    text.put(0x108, &[0xCC; 8]);
    // Neighbor immediately at 0x110 (`FooCmd_RVA`): distinct immediate so both are unique within `.pdata`.
    let fn_foo_rva = text.put(0x110, &[0x53, 0xB8, 0x55, 0x66, 0x77, 0x88, 0x5B, 0xC3]);
    fns.push((fn_foo, fn_foo + 8, unwind));
    fns.push((fn_foo_rva, fn_foo_rva + 8, unwind));

    let mut extra_rvas = Vec::new();
    for idx in 0..6u32 {
        let off = 0x200 + (idx as usize) * 0x20;
        let rva = text.put(off, &[0x48, 0x83, 0xEC, 0x28]);
        let mut mov = vec![0xB8];
        mov.extend_from_slice(&(0x2000_0001u32 + idx * 0x1010).to_le_bytes());
        text.put(off + 4, &mov);
        text.put(off + 9, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        fns.push((rva, rva + 14, unwind));
        extra_rvas.push(rva);
    }

    let entries = vec![
        ("FooCmd", fn_foo),
        ("FooCmd_RVA", fn_foo_rva),
        ("CmdAlpha", extra_rvas[0]),
        ("CmdBeta", extra_rvas[1]),
        ("CmdGamma", extra_rvas[2]),
        ("CmdDelta", extra_rvas[3]),
        ("CmdEpsilon", extra_rvas[4]),
        ("CmdZeta", extra_rvas[5]),
    ];
    let mut str_cursor = 0x100usize;
    for (idx, (name, target)) in entries.into_iter().enumerate() {
        let n_rva = rdata.put_cstr(str_cursor, name);
        str_cursor += name.len() + 2;
        let row = 0x400 + idx * 16;
        rdata.put_u64(row, DEFAULT_IMAGE_BASE + u64::from(n_rva));
        rdata.put_u64(row + 8, DEFAULT_IMAGE_BASE + u64::from(target));
    }

    let pdata_size = (fns.len() * 12) as u32;
    let pdata = build_pdata_blob(pdata_rva, fns);
    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, pdata_size)
        .build_file();
    let sha = sha256_hex(&exe_bytes);
    let image = PeImage::from_file_bytes(&exe_bytes).unwrap();

    // Reflected struct containing colliding `"data"` (`DATA` + `DATA_SIZE`) and `"data_size"`!
    let reflection = ReflectionSnapshot {
        build: sha.clone(),
        fields: vec![
            sledgehammer_discover::reflection::ReflectionField {
                class_name: "InventoryItem".to_owned(),
                field_name: "data".to_owned(),
                offset: 0x08,
                size: 8,
                type_tag: "u64".to_owned(),
            },
            sledgehammer_discover::reflection::ReflectionField {
                class_name: "InventoryItem".to_owned(),
                field_name: "data_size".to_owned(),
                offset: 0x10,
                size: 4,
                type_tag: "u32".to_owned(),
            },
        ],
    };

    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            reflection: Some(reflection),
            include_unverified_reflection: true,
            emit_build_rvas: true,
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.registry_bound, 8);
    assert_eq!(out.counts.reflection_fields_emitted, 2);

    // Stub patterns for 8-byte `.pdata` functions must never cross into `0xCC` padding!
    for anchor_id in ["registry.FooCmd", "registry.FooCmd_RVA"] {
        let anchor = &out.table.anchors[anchor_id];
        for sig in &anchor.signatures {
            if let Signature::Pattern { pattern, .. } = sig {
                assert!(
                    pattern.len() <= 8,
                    "{anchor_id} pattern read past .pdata bound: {} bytes",
                    pattern.len()
                );
            }
        }
    }

    // Parse all `pub const <IDENT>:` lines per module scope and ensure ZERO duplicates (`E0428`).
    let mut scope_depth = 0usize;
    let mut mod_consts: Vec<HashSet<String>> = vec![HashSet::new()];
    for line in out.sdk_rs.lines() {
        let trimmed = line.trim();
        if trimmed.contains("pub mod ") && trimmed.ends_with('{') {
            scope_depth += 1;
            mod_consts.push(HashSet::new());
        } else if trimmed == "}" && scope_depth > 0 {
            scope_depth -= 1;
            mod_consts.pop();
        } else if let Some(rest) = trimmed.strip_prefix("pub const ") {
            let ident = rest.split(':').next().unwrap().trim().to_owned();
            let cur = mod_consts.last_mut().unwrap();
            assert!(
                cur.insert(ident.clone()),
                "duplicate pub const {ident} in generated sdk.rs:\n{}",
                out.sdk_rs
            );
        }
    }
}

#[test]
fn auto_bind_rejects_invalid_watchpoint_and_reflection_provenance() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    let fn_tick = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
    let insn_rva = text.put(0x104, &[0x8B, 0x81, 0x20, 0x01, 0x00, 0x00]);
    text.put(0x10A, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

    rdata.put_rtti_vtable(0x100, DEFAULT_IMAGE_BASE, ".?AVHero@check@@", &[fn_tick]);
    let pdata = build_pdata_blob(pdata_rva, vec![(fn_tick, fn_tick + 15, unwind)]);
    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 12)
        .build_file();
    let sha = sha256_hex(&exe_bytes);
    let image = PeImage::from_file_bytes(&exe_bytes).unwrap();

    let sig = Signature::FieldInsn {
        pattern: None,
        string: None,
        type_name: Some(".?AVHero@check@@".to_owned()),
        slot: Some(0),
        offset: 0,
        insn_index: 1,
        base_reg: Some(1),
    };
    let base_obs = WatchpointObservation {
        id: "hero.health".to_owned(),
        domain: None,
        fn_rva: fn_tick,
        insn_rva,
        offset: 0x120,
        width: 4,
        access: "read".to_owned(),
        hit_count: 5,
        signature: sig,
        watched_len: None,
        owner_class: None,
        owner_vtable_rva: None,
        sessions: 1,
        session_ids: Vec::new(),
        label_evidence: Evidence::MutationVerified,
        label_reason: Some("test fixture".to_owned()),
    };

    let try_obs = |obs: WatchpointObservation| {
        auto_bind(
            &image,
            &sha,
            &AutoBindOptions {
                watchpoint_observations: Some(WatchpointObservationBatch {
                    schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
                    exe_sha256: sha.clone(),
                    observations: vec![obs],
                }),
                ..AutoBindOptions::default()
            },
        )
    };

    // Unstripped id whitespace, zero hits, invalid access/width, non-code fn_rva/insn_rva all fail.
    let mut bad_id = base_obs.clone();
    bad_id.id = " hero.health".to_owned();
    assert!(try_obs(bad_id).is_err());

    let mut zero_hits = base_obs.clone();
    zero_hits.hit_count = 0;
    assert!(try_obs(zero_hits).is_err());

    let mut bad_access = base_obs.clone();
    bad_access.access = "execute".to_owned();
    assert!(try_obs(bad_access).is_err());

    let mut bad_width = base_obs.clone();
    bad_width.width = 7;
    assert!(try_obs(bad_width).is_err());

    let mut bad_fn = base_obs.clone();
    bad_fn.fn_rva = rdata_rva;
    assert!(try_obs(bad_fn).is_err());

    let mut bad_insn = base_obs;
    bad_insn.insn_rva = rdata_rva;
    assert!(try_obs(bad_insn).is_err());

    // `reflection-scan/1` snapshot parsing rejects `verified: true` or empty `build`.
    let scan_rep = scan_reflection(&image, &sha);
    let mut rep_val = serde_json::to_value(&scan_rep).unwrap();
    rep_val["verified"] = serde_json::json!(true);
    assert!(ReflectionSnapshot::parse_json(&serde_json::to_vec(&rep_val).unwrap()).is_err());

    rep_val["verified"] = serde_json::json!(false);
    rep_val["build"] = serde_json::json!("");
    assert!(ReflectionSnapshot::parse_json(&serde_json::to_vec(&rep_val).unwrap()).is_err());
}

#[test]
fn narration_align_out_plan_feeds_differential_discover_end_to_end() {
    const MAIN_LOOP_RVA: u32 = 0x1000;
    const OPEN_CHEST_RVA: u32 = 0x2000;
    const POTION_RVA: u32 = 0x3000;

    let exe_sha = "ef".repeat(32);
    let dir = tempfile::tempdir().unwrap();

    // 15 well-separated spoken segments (3s apart, sub-window Whisper offsets `.03s`/`.07s`):
    // 5 positives (`open chest`), 10 controls -> 5 `matched_negative` + 5 `confounder`.
    let positive_indices = [0usize, 3, 6, 9, 12];
    let mut seg_json = Vec::new();
    let mut pos_spans = Vec::new();
    let mut conf_spans = Vec::new();

    for idx in 0..15usize {
        let base_ms = (idx as u64 + 1) * 3_000;
        let sub_ms = if idx % 2 == 0 { 30 } else { 70 };
        let start_ms = base_ms + sub_ms;
        let end_ms = start_ms + 300;
        let text = if positive_indices.contains(&idx) {
            pos_spans.push((base_ms, base_ms + 500));
            format!("Opening chest number {idx}")
        } else if idx % 2 == 1 {
            conf_spans.push((base_ms, base_ms + 500));
            format!("Drinking health potion {idx}")
        } else {
            format!("Walking along trail {idx}")
        };
        seg_json.push(serde_json::json!({
            "start": start_ms as f64 / 1000.0,
            "end": end_ms as f64 / 1000.0,
            "text": text,
        }));
    }

    let mut writer = TraceWriter::new(Vec::new(), 100, &exe_sha).unwrap();
    for i in 0..500u64 {
        let t = i * 100;
        let mut hits = vec![(MAIN_LOOP_RVA, 10)];
        let mut leaf = vec![(MAIN_LOOP_RVA, 10)];
        if pos_spans.iter().any(|&(a, b)| (a..b).contains(&t)) {
            hits.push((OPEN_CHEST_RVA, 8));
            leaf.push((OPEN_CHEST_RVA, 8));
        }
        if conf_spans.iter().any(|&(a, b)| (a..b).contains(&t)) {
            hits.push((POTION_RVA, 6));
            leaf.push((POTION_RVA, 6));
        }
        writer
            .window_with_leaf(t, 10, &mut hits, &mut leaf)
            .unwrap();
    }
    let trace_bytes = writer.finish().unwrap();

    let trace_path = dir.path().join("session.shtrace");
    let whisper_path = dir.path().join("transcript.json");
    let out_plan = dir.path().join("diff_plan.json");
    std::fs::write(&trace_path, &trace_bytes).unwrap();
    std::fs::write(
        &whisper_path,
        serde_json::to_vec_pretty(&serde_json::json!({ "segments": seg_json })).unwrap(),
    )
    .unwrap();

    // Pass tight `--pre-ms 100 --post-ms 100` alongside unaligned timestamps: clamping to
    // `post_ms >= 2 * window_ms` guarantees zero incomplete drops in `occurrence::score`.
    let (cli_out, combined) = run_cli(&[
        "narration-align",
        "--trace",
        trace_path.to_str().unwrap(),
        "--transcript",
        whisper_path.to_str().unwrap(),
        "--pre-ms",
        "100",
        "--post-ms",
        "100",
        "--query",
        "chest",
        "--out-plan",
        out_plan.to_str().unwrap(),
        "--json",
    ]);
    assert!(cli_out.status.success(), "{combined}");

    let plan_bytes = std::fs::read(&out_plan).unwrap();
    let plan: serde_json::Value = serde_json::from_slice(&plan_bytes).unwrap();
    assert_eq!(plan["criteria"]["before_ms"], 100);
    assert_eq!(plan["criteria"]["after_ms"], 200);

    let found = recordings::import(dir.path(), Some(&exe_sha));
    let disc = differential::discover(&found, &plan_bytes, 10).unwrap();
    assert_eq!(disc["verdict"], "ranked", "{disc}");
    assert_eq!(disc["reasons"], serde_json::json!([]));
    assert_eq!(disc["dropped"]["incomplete"], 0);
    assert_eq!(disc["dropped"]["overlapping"], 0);
    assert_eq!(disc["candidates"][0]["rva"], OPEN_CHEST_RVA);
}

/// One function `sub rsp, 0x28; mov eax, [rcx + 0x120]; add rsp, 0x28; ret` with a vtable
/// slot, and an observation of `+0x120` in it at `label` grade.
fn one_field_fixture(label: Evidence) -> (Vec<u8>, String, WatchpointObservation) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);
    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    let fn_tick = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
    let insn_rva = text.put(0x104, &[0x8B, 0x81, 0x20, 0x01, 0x00, 0x00]);
    text.put(0x10A, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    rdata.put_rtti_vtable(0x100, DEFAULT_IMAGE_BASE, ".?AVHero@check@@", &[fn_tick]);
    let pdata = build_pdata_blob(pdata_rva, vec![(fn_tick, fn_tick + 15, unwind)]);
    let exe = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 12)
        .build_file();
    let sha = sha256_hex(&exe);
    let obs = WatchpointObservation {
        id: "hero.health".to_owned(),
        domain: None,
        fn_rva: fn_tick,
        insn_rva,
        offset: 0x120,
        width: 4,
        access: "access".to_owned(),
        hit_count: 5,
        signature: Signature::FieldInsn {
            pattern: None,
            string: None,
            type_name: Some(".?AVHero@check@@".to_owned()),
            slot: Some(0),
            offset: 0,
            insn_index: 1,
            base_reg: Some(1),
        },
        watched_len: Some(4),
        owner_class: Some(".?AVHero@check@@".to_owned()),
        owner_vtable_rva: None,
        sessions: 1,
        session_ids: vec!["1:0x140000000".to_owned()],
        label_evidence: label,
        label_reason: (!label.is_suggestion()).then(|| "test fixture".to_owned()),
    };
    (exe, sha, obs)
}

fn batch_of(sha: &str, obs: WatchpointObservation) -> WatchpointObservationBatch {
    WatchpointObservationBatch {
        schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
        exe_sha256: sha.to_owned(),
        observations: vec![obs],
    }
}

#[test]
fn suggestion_grade_labels_are_left_out_by_default() {
    let (exe, sha, obs) = one_field_fixture(Evidence::AiProposed);
    let image = PeImage::from_file_bytes(&exe).unwrap();
    let opts = AutoBindOptions {
        watchpoint_observations: Some(batch_of(&sha, obs.clone())),
        compile_runtime: true,
        ..AutoBindOptions::default()
    };
    let out = auto_bind(&image, &sha, &opts).unwrap();
    assert_eq!(out.counts.watchpoint_fields_bound, 0);
    assert_eq!(out.counts.watchpoint_fields_left_out, 1);
    assert!(!out.table.anchors.contains_key("hero.health"));
    assert!(!out.table.builds[&sha].offsets.contains_key("hero.health"));
    let rt = out.runtime_table.as_ref().unwrap();
    assert!(!rt.entries.contains_key("hero.health"));
    assert!(!out.sdk_rs.contains("HERO_HEALTH"), "{}", out.sdk_rs);
    assert_eq!(out.left_out.len(), 1);
    assert_eq!(out.left_out[0].kind, "watchpoint_field");
    assert_eq!(out.left_out[0].id, "hero.health");
    assert!(out.left_out[0].reason.contains("ai_proposed"));

    // A raised floor still binds nothing; a floor at a suggestion grade is refused.
    for floor in [Evidence::AiProposed, Evidence::LiveTraced] {
        let err = auto_bind(
            &image,
            &sha,
            &AutoBindOptions {
                min_label_evidence: floor,
                ..opts.clone()
            },
        )
        .unwrap_err();
        assert!(err.contains("suggestion"), "{err}");
    }

    // A label a person raised, with a reason, is bound; one below a higher floor is not.
    let (_, _, raised) = one_field_fixture(Evidence::RegistryName);
    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(batch_of(&sha, raised.clone())),
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.watchpoint_fields_bound, 1);
    assert!(out.sdk_rs.contains("pub const HERO_HEALTH: u32 = 0x120;"));
    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(batch_of(&sha, raised.clone())),
            min_label_evidence: Evidence::MutationVerified,
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.watchpoint_fields_bound, 0);

    // A raised label without a reason is an error, not a binding.
    let mut no_reason = raised;
    no_reason.label_reason = None;
    assert!(auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(batch_of(&sha, no_reason)),
            ..AutoBindOptions::default()
        },
    )
    .is_err());
}

#[test]
fn a_v1_observation_file_binds_nothing_by_default() {
    let (exe, sha, obs) = one_field_fixture(Evidence::AiProposed);
    let image = PeImage::from_file_bytes(&exe).unwrap();
    let v1 = serde_json::json!({
        "schema": "sledgehammer.watchpoint-observation/1",
        "exe_sha256": sha,
        "observations": [{
            "id": obs.id, "fn_rva": obs.fn_rva, "insn_rva": obs.insn_rva,
            "offset": obs.offset, "width": obs.width, "access": "read",
            "hit_count": obs.hit_count, "signature": obs.signature,
        }]
    });
    let batch = WatchpointObservationBatch::parse_json(&serde_json::to_vec(&v1).unwrap()).unwrap();
    assert_eq!(batch.observations[0].label_evidence, Evidence::AiProposed);
    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            watchpoint_observations: Some(batch),
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.watchpoint_fields_bound, 0);
    assert_eq!(out.counts.watchpoint_fields_left_out, 1);
}

#[test]
fn reflection_constants_are_left_out_by_default() {
    let (exe, sha, _) = one_field_fixture(Evidence::AiProposed);
    let image = PeImage::from_file_bytes(&exe).unwrap();
    let field = |name: &str, offset: u32| sledgehammer_discover::reflection::ReflectionField {
        class_name: "check::Hero".to_owned(),
        field_name: name.to_owned(),
        offset,
        size: 4,
        type_tag: "f32".to_owned(),
    };
    let reflection = ReflectionSnapshot {
        build: sha.clone(),
        fields: vec![field("health", 0x120), field("armor", 0x124)],
    };
    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            reflection: Some(reflection.clone()),
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.reflection_fields_emitted, 0);
    assert_eq!(out.counts.reflection_fields_left_out, 2);
    assert!(!out.sdk_rs.contains("HEALTH") && !out.sdk_rs.contains("ARMOR"));
    assert!(out
        .left_out
        .iter()
        .all(|l| l.kind == "reflection_field" && l.reason.contains("not observed")));
    // No `_RVA` constants and no `rva` field without --emit-build-rvas.
    assert!(!out.sdk_rs.contains("_RVA: u32"));
    assert!(!out.sdk_rs.contains("pub rva: u32"));

    // With a reconciliation that marks `armor` a conflict, only `health` is emitted,
    // and only as Unverified with its status in the doc comment.
    let rec_entry = |name: &str, offset: i64, status: &str| {
        serde_json::json!({
            "class_name": "check::Hero", "reflection_class_name": "check::Hero",
            "field_name": name, "offset": offset, "reflection_size": 4,
            "pcode_widths": [4], "type_tag": "f32", "pcode_value_kinds": [],
            "status": status, "provenance": "static_reconciliation_unverified",
            "verified": false, "detail": "test"
        })
    };
    let rec: sledgehammer_discover::reflection::ReconciliationReport =
        serde_json::from_value(serde_json::json!({
            "schema": "sledgehammer.reflection-reconcile/1",
            "build": sha,
            "evidence_class": "static_reconciliation_unverified",
            "verified": false,
            "promotes_to_mutation_verified": false,
            "reflection_source": {
                "locator": "data/reflection.json", "sha256": "0".repeat(64),
                "reader": "test", "version": "1", "domain": "test"
            },
            "entries": [rec_entry("health", 0x120, "matched"), rec_entry("armor", 0x124, "conflict")],
            "counts": { "matched": 1, "unexercised": 0, "conflict": 1, "discovered_only": 0, "total_classes": 1 }
        }))
        .unwrap();
    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            reflection: Some(reflection),
            include_unverified_reflection: true,
            reflection_reconciliation: Some(rec),
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(out.counts.reflection_fields_emitted, 1);
    assert!(out
        .sdk_rs
        .contains("pub const HEALTH: Unverified<u32> = Unverified::new(0x120);"));
    assert!(out
        .sdk_rs
        .contains("reconciliation: matched by code that uses it"));
    assert!(!out.sdk_rs.contains("ARMOR"));
    assert_eq!(out.left_out.len(), 1);
    assert!(out.left_out[0].reason.contains("conflict"));
}

#[test]
fn unverified_constants_need_assume_verified() {
    let (exe, sha, _) = one_field_fixture(Evidence::AiProposed);
    let image = PeImage::from_file_bytes(&exe).unwrap();
    let out = auto_bind(
        &image,
        &sha,
        &AutoBindOptions {
            reflection: Some(ReflectionSnapshot {
                build: sha.clone(),
                fields: vec![sledgehammer_discover::reflection::ReflectionField {
                    class_name: "check::Hero".to_owned(),
                    field_name: "health".to_owned(),
                    offset: 0x120,
                    size: 4,
                    type_tag: "f32".to_owned(),
                }],
            }),
            include_unverified_reflection: true,
            ..AutoBindOptions::default()
        },
    )
    .unwrap();
    // The wrapper has a private field and one way out.
    assert!(out.sdk_rs.contains("pub struct Unverified<T>(T);"));
    assert!(out
        .sdk_rs
        .contains("pub const fn assume_verified(self) -> T"));
    assert!(!out.sdk_rs.contains("pub struct Unverified<T>(pub T)"));
    for line in out.sdk_rs.lines() {
        if line.contains("pub const HEALTH:") {
            assert!(line.contains("Unverified<u32>"), "{line}");
        }
    }
}
