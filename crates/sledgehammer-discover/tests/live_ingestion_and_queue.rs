//! End-to-end integration tests for PR 3:
//! - Clean-room live artifact ingestion (`address-db`, `memory-db-report`, `structure/2`,
//!   `pack-run` single & array, `live-registries`, `watchpoint-observations`) via
//!   `recordings::import` and `offline::run --recordings`, keeping disk vs. live provenance
//!   strictly distinct.
//! - Honest `low_disk_coverage` assessment without claiming encryption is proven.
//! - Anchor-Outward default candidate queue hiding `library::*` middleware and unanchored
//!   `Unnamed` RVAs by default, with live `include_middleware` / `include_unanchored` toggles
//!   and honest empty-queue guidance.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::engine_pack::apply::{PackRun, RecipeResult, PACK_RUN_SCHEMA};
use sledgehammer_discover::engine_pack::recipe::Cell;
use sledgehammer_discover::explorer::anchor_queue::{
    self, AnchorQueueOptions, AnchorQueueReport, AnchorSignal, ANCHOR_QUEUE_SCHEMA,
    LOW_DISK_COVERAGE_NOTICE,
};
use sledgehammer_discover::ghidra::embedded_exporter_sha256;
use sledgehammer_discover::library_match::{LibraryName, LibraryNames, LIBRARY_NAMES_SCHEMA};
use sledgehammer_discover::live_registry::{
    DescriptorGroup, LiveRegistriesReport, RegistryEntry, RegistryScan, ValueKind,
    LIVE_REGISTRIES_SCHEMA,
};
use sledgehammer_discover::memory_db::harvest_memory_db;
use sledgehammer_discover::naming::{file_sha256, Evidence};
use sledgehammer_discover::offline::{run, Options};
use sledgehammer_discover::recordings::{import, LiveArtifactKind, Reason};
use sledgehammer_discover::structure_v2::{
    BatchSettings, FunctionHypothesis, FunctionStatus, StructureBatch, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_discover::watch_observation::{
    WatchpointObservation, WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
};
use sledgehammer_scan::sig::Signature;
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::{BytePattern, PeImage};
use sledgehammer_trace::TraceWriter;

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn put(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn put_rel32(code: &mut Blob, at: usize, prefix: &[u8], target_rva: u32) -> usize {
    let insn_rva = code.rva + at as u32;
    let next_ip = insn_rva + prefix.len() as u32 + 4;
    let disp = target_rva.wrapping_sub(next_ip);
    let mut bytes = Vec::with_capacity(prefix.len() + 4);
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(&disp.to_le_bytes());
    code.put(at, &bytes);
    at + bytes.len()
}

/// Generates a unique recognizable x64 function body matching `library_match::subtract`.
fn middleware_body(seed: u8) -> Vec<u8> {
    let mut b = Vec::new();
    // sub rsp, 0x28; mov eax, ecx; xor edx, edx; repeated unique alu ops; add rsp, 0x28; ret
    b.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
    b.extend_from_slice(&[0x89, 0xC8, 0x31, 0xD2]);
    for step in 0..=seed {
        match step % 4 {
            0 => b.extend_from_slice(&[0x01, 0xD0]), // add eax, edx
            1 => b.extend_from_slice(&[0x31, 0xC8]), // xor eax, ecx
            2 => b.extend_from_slice(&[0x69, 0xC0, 3, 0, 0, 0]), // imul eax, eax, 3
            _ => b.extend_from_slice(&[0x29, 0xC8]), // sub eax, ecx
        }
        b.extend_from_slice(&[0x83, 0xC2, step.wrapping_add(1)]); // add edx, imm8
    }
    b.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    b
}

struct SyntheticGame {
    file: Vec<u8>,
    mapped: Vec<u8>,
    sha256: String,
    render_leaf: u32,
    render_caller: u32,
    disk_pack_handler: u32,
    live_pack_target: u32,
    live_reg_target: u32,
    watchpoint_fn: u32,
    unanchored_fn: u32,
    middleware_rvas: Vec<u32>,
}

/// Builds a synthetic PE64 image with:
/// - a static `d3d12.dll!D3D12CreateDevice` import + 2-hop render caller chain
/// - a disk engine-pack registrar + command handler
/// - 3 unanchored helper functions (targets for live pack, live registry, watchpoint, or raw)
/// - 14 middleware functions matched against a companion reference DLL
fn build_synthetic_game() -> (SyntheticGame, Vec<u8>, Vec<u32>) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x2000);
    let unwind_rva = rdata.put(0x1F00, &[0x01, 0x04, 0x00, 0x00]);

    // Static import directory: d3d12.dll!D3D12CreateDevice
    let ilt_off = 0x40;
    let iat_off = 0x60;
    let hint_off = 0x80;
    rdata.put(hint_off, &[0, 0]);
    rdata.put(hint_off + 2, b"D3D12CreateDevice\0");
    let dll_off = 0xA0;
    rdata.put(dll_off, b"d3d12.dll\0");
    rdata.put_u64(ilt_off, u64::from(rdata_rva + hint_off as u32));
    rdata.put_u64(iat_off, u64::from(rdata_rva + hint_off as u32));
    rdata.put_u32(0, rdata_rva + ilt_off as u32);
    rdata.put_u32(12, rdata_rva + dll_off as u32);
    rdata.put_u32(16, rdata_rva + iat_off as u32);
    let iat_d3d12 = rdata_rva + iat_off as u32;

    let cmd_str_rva = rdata.put_cstr(0x100, "register console commands");

    let mut text = Blob::code(text_rva, 0x4000);
    let mut data = Blob::data(data_rva, 0x1000);
    let mut pdata_entries = Vec::new();

    // Render hop 0 and hop 1.
    let mut p = put_rel32(&mut text, 0x100, &[0xFF, 0x15], iat_d3d12);
    text.put(p, &[0xC3]);
    let render_leaf = text_rva + 0x100;
    pdata_entries.push((render_leaf, text_rva + (p + 1) as u32));

    p = put_rel32(&mut text, 0x140, &[0xE8], render_leaf);
    text.put(p, &[0xC3]);
    let render_caller = text_rva + 0x140;
    pdata_entries.push((render_caller, text_rva + (p + 1) as u32));

    // Disk engine-pack registrar & handler.
    let reg_off = 0x200;
    let p1 = put_rel32(&mut text, reg_off, &[0x48, 0x8D, 0x15], cmd_str_rva);
    let cmd_table_rva = data_rva + 0x100;
    let p2 = put_rel32(&mut text, p1, &[0x48, 0x8D, 0x0D], cmd_table_rva);
    text.put(p2, &[0xC3]);
    pdata_entries.push((text_rva + reg_off as u32, text_rva + (p2 + 1) as u32));

    let disk_pack_handler = text_rva + 0x260;
    text.put(0x260, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    pdata_entries.push((disk_pack_handler, disk_pack_handler + 6));
    data.put_u32(0x100, 0x1111_2222);
    data.put_u64(0x108, DEFAULT_IMAGE_BASE + u64::from(disk_pack_handler));

    // Four plain functions with no static anchor (3 will get live signals, 1 stays unanchored).
    let live_pack_target = text_rva + 0x300;
    text.put(0x300, &[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
    pdata_entries.push((live_pack_target, live_pack_target + 6));

    let live_reg_target = text_rva + 0x340;
    text.put(0x340, &[0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3]);
    pdata_entries.push((live_reg_target, live_reg_target + 6));

    // Watchpoint target: `sub rsp, 0x28; mov [rcx + 0x48], edx; add rsp, 0x28; ret` (12 bytes)
    let watchpoint_fn = text_rva + 0x380;
    text.put(
        0x380,
        &[
            0x48, 0x83, 0xEC, 0x28, 0x89, 0x51, 0x48, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ],
    );
    pdata_entries.push((watchpoint_fn, watchpoint_fn + 12));

    let unanchored_fn = text_rva + 0x3C0;
    text.put(0x3C0, &[0x31, 0xC0, 0xFF, 0xC0, 0xC3]);
    pdata_entries.push((unanchored_fn, unanchored_fn + 5));

    // 14 middleware functions identical to the reference library DLL.
    let mut middleware_rvas = Vec::new();
    let mut cursor = 0x500usize;
    for seed in 0u8..14 {
        let body = middleware_body(seed);
        let rva = text_rva + cursor as u32;
        text.put(cursor, &body);
        pdata_entries.push((rva, rva + body.len() as u32));
        middleware_rvas.push(rva);
        cursor = (cursor + body.len() + 0x1F) & !0xF;
    }

    pdata_entries.sort_by_key(|&(b, _)| b);
    let mut pdata = Blob::data(pdata_rva, 0x1000);
    for (i, &(b, e)) in pdata_entries.iter().enumerate() {
        pdata.put_u32(i * 12, b);
        pdata.put_u32(i * 12 + 4, e);
        pdata.put_u32(i * 12 + 8, unwind_rva);
    }

    let builder = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(1, rdata_rva, 40)
        .data_directory(3, pdata_rva, (pdata_entries.len() * 12) as u32);
    let file = builder.build_file();
    let mapped = builder.build_mapped();
    let sha256 = file_sha256(&file);

    // Build matching reference middleware DLL.
    let ref_text_rva = section_rva(0);
    let ref_rdata_rva = section_rva(1);
    let ref_pdata_rva = section_rva(2);
    let mut ref_rdata = Blob::data(ref_rdata_rva, 0x1000);
    let ref_unwind = ref_rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
    let mut ref_text = Blob::code(ref_text_rva, 0x4000);
    let mut ref_entries = Vec::new();
    let mut ref_rvas = Vec::new();
    let mut ref_cur = 0x100usize;
    for seed in 0u8..14 {
        let body = middleware_body(seed);
        let rva = ref_text_rva + ref_cur as u32;
        ref_text.put(ref_cur, &body);
        ref_entries.push((rva, rva + body.len() as u32));
        ref_rvas.push(rva);
        ref_cur = (ref_cur + body.len() + 0x1F) & !0xF;
    }
    let mut ref_pdata = Blob::data(ref_pdata_rva, 0x1000);
    for (i, &(b, e)) in ref_entries.iter().enumerate() {
        ref_pdata.put_u32(i * 12, b);
        ref_pdata.put_u32(i * 12 + 4, e);
        ref_pdata.put_u32(i * 12 + 8, ref_unwind);
    }
    let ref_dll = PeBuilder::new()
        .section(".text", SCN_CODE, ref_text.bytes)
        .section(".rdata", SCN_RDATA, ref_rdata.bytes)
        .section(".pdata", SCN_RDATA, ref_pdata.bytes)
        .data_directory(3, ref_pdata_rva, (ref_entries.len() * 12) as u32)
        .build_file();

    let game = SyntheticGame {
        file,
        mapped,
        sha256,
        render_leaf,
        render_caller,
        disk_pack_handler,
        live_pack_target,
        live_reg_target,
        watchpoint_fn,
        unanchored_fn,
        middleware_rvas,
    };
    (game, ref_dll, ref_rvas)
}

fn write_library_ref_pair(dir: &Path, ref_dll: &[u8], ref_rvas: &[u32]) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("zlib.dll"), ref_dll).unwrap();
    let names = LibraryNames {
        schema: LIBRARY_NAMES_SCHEMA.to_owned(),
        library: "zlib".to_owned(),
        version: "1.3.1".to_owned(),
        build: file_sha256(ref_dll),
        functions: ref_rvas
            .iter()
            .enumerate()
            .map(|(i, &rva)| LibraryName {
                rva,
                name: format!("inflate_stage_{i}"),
            })
            .collect(),
    };
    fs::write(
        dir.join("zlib.names.json"),
        serde_json::to_vec_pretty(&names).unwrap(),
    )
    .unwrap();
}

fn sample_structure_batch(build: &str, entry_rva: u32) -> StructureBatch {
    StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: build.to_owned(),
        image_base: DEFAULT_IMAGE_BASE,
        provider: "sledgehammer.live-structure".to_owned(),
        tool_version: "1.0".to_owned(),
        jdk_version: "none".to_owned(),
        exporter_sha256: embedded_exporter_sha256(),
        settings: BatchSettings {
            decompile_timeout_secs: 30,
            max_functions: 64,
            analysis_mode: "live".to_owned(),
            simplify_style: "decompile".to_owned(),
            c_output: false,
        },
        functions: vec![FunctionHypothesis {
            entry_rva,
            status: FunctionStatus::Ok,
            reason: None,
            decompile_ms: Some(1),
            sites: vec![],
            calls: vec![],
            signature: None,
            limitations: vec![],
        }],
    }
}

fn sample_pack_run(build: &str, pack: &str, recipe: &str, rva: u32, label: &str) -> PackRun {
    PackRun {
        schema: PACK_RUN_SCHEMA.to_owned(),
        pack: pack.to_owned(),
        version: 1,
        build: build.to_owned(),
        recipes: vec![RecipeResult {
            recipe: recipe.to_owned(),
            role: "script_registry".to_owned(),
            grade: "registry_name".to_owned(),
            hash: None,
            contract: None,
            columns: vec!["name".to_owned(), "handler".to_owned()],
            rows: vec![vec![Cell::Text(label.to_owned()), Cell::Rva(rva)]],
            error: None,
        }],
    }
}

fn sample_live_registries(build: &str, target_rva: u32) -> LiveRegistriesReport {
    LiveRegistriesReport {
        schema: LIVE_REGISTRIES_SCHEMA.to_owned(),
        build: build.to_owned(),
        scan: RegistryScan {
            objects: 8,
            vtables: 1,
            truncated: false,
            groups: vec![DescriptorGroup {
                vtable: 0x2000,
                class: Some("ScriptNativeDesc".to_owned()),
                objects: 8,
                name_field: 8,
                value_field: 16,
                value_kind: ValueKind::Function,
                grade: "registry_name".to_owned(),
                entries: vec![RegistryEntry {
                    name: "Player.AddMoney".to_owned(),
                    value: u64::from(target_rva),
                    object: DEFAULT_IMAGE_BASE + 0x5000,
                }],
            }],
            rejected: vec![],
        },
    }
}

fn sample_watchpoint_batch(build: &str, fn_rva: u32) -> WatchpointObservationBatch {
    WatchpointObservationBatch {
        schema: WATCHPOINT_OBSERVATION_SCHEMA.to_owned(),
        exe_sha256: build.to_owned(),
        observations: vec![WatchpointObservation {
            id: "player.health".to_owned(),
            domain: Some("cap.player".to_owned()),
            fn_rva,
            insn_rva: fn_rva + 4,
            offset: 0x48,
            width: 4,
            access: "write".to_owned(),
            hit_count: 5,
            signature: Signature::FieldInsn {
                pattern: Some(BytePattern::parse("48 83 EC 28 89 51 48 48 83 C4 28 C3").unwrap()),
                string: None,
                type_name: None,
                slot: None,
                offset: 0,
                insn_index: 1,
                base_reg: Some(1),
            },
            watched_len: Some(4),
            owner_class: None,
            owner_vtable_rva: None,
            sessions: 1,
            session_ids: vec!["pid1".to_owned()],
            label_evidence: Evidence::AiProposed,
            label_reason: None,
        }],
    }
}

fn disk_engine_pack_json() -> Vec<u8> {
    serde_json::to_vec_pretty(&json!({
        "schema": "sledgehammer.engine-pack/1",
        "id": "synthetic-test-pack",
        "version": 1,
        "maintained_in": "fallenclocks/sledgehammer",
        "recognise": [
            { "signal": "import", "dll": "d3d12.dll", "weight": 3 }
        ],
        "min_recognition": 3,
        "sources": [],
        "hashes": [],
        "recipes": [
            {
                "id": "console.commands",
                "role": "console_commands",
                "domain": "console",
                "origin": ["own"],
                "grade": "registry_hash",
                "contract": "fn()",
                "body": {
                    "kind": "walk",
                    "read_from": "disk_image",
                    "steps": [
                        { "step": "string_ref", "text": "register console commands" },
                        { "step": "offset", "by": 7 },
                        { "step": "rip", "disp_at": 3, "len": 7 },
                        {
                            "step": "table",
                            "stride": 16,
                            "count": { "by": "until_zero", "at": 8, "width": 8 },
                            "max_rows": 16
                        },
                        { "step": "column", "name": "hash", "at": 0, "kind": "u32" },
                        { "step": "column", "name": "handler", "at": 8, "kind": "ptr" }
                    ],
                    "invariants": [
                        { "check": "min_rows", "rows": 1 },
                        { "check": "fn_starts", "column": "handler" }
                    ]
                },
                "note": "Walks the synthetic disk command table."
            }
        ],
        "hazards": [],
        "titles": [],
        "oracles": []
    }))
    .unwrap()
}

#[test]
fn recordings_import_verifies_deduplicates_and_rejects_all_six_live_artifact_types() {
    let (game, _, _) = build_synthetic_game();
    let other_build = "cd".repeat(32);
    let mapped = PeImage::from_mapped(&game.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (mem_db, mem_report) = harvest_memory_db(&mapped, &game.sha256, &[]).unwrap();
    let structure = sample_structure_batch(&game.sha256, game.render_leaf);
    let single_pack = sample_pack_run(
        &game.sha256,
        "live-pack",
        "loaded_walk",
        game.live_pack_target,
        "SpawnItem",
    );
    let array_pack = vec![sample_pack_run(
        &game.sha256,
        "mcp-live-pack",
        "mcp_walk",
        game.live_pack_target,
        "GiveSkillPoints",
    )];
    let live_regs = sample_live_registries(&game.sha256, game.live_reg_target);
    let watchpoints = sample_watchpoint_batch(&game.sha256, game.watchpoint_fn);

    let tmp = tempfile::tempdir().unwrap();
    let rec = tmp.path().join("run-1/record");

    let mem_db_bytes = serde_json::to_vec_pretty(&mem_db).unwrap();
    put(&rec.join("s1.address-db.json"), &mem_db_bytes);
    // Identical copy in a second folder should deduplicate into `copies`.
    put(
        &tmp.path().join("run-2/record/s1.address-db.json"),
        &mem_db_bytes,
    );
    put(
        &rec.join("s1.address-db.report.json"),
        &serde_json::to_vec_pretty(&mem_report).unwrap(),
    );
    // Standalone `.report.json` containing the memory-db-report schema is also detected.
    let mut mem_report_alt = mem_report.clone();
    mem_report_alt.unreadable_bytes = 4096;
    put(
        &rec.join("alt.report.json"),
        &serde_json::to_vec_pretty(&mem_report_alt).unwrap(),
    );
    // Unrelated `.report.json` without memory-db schema must be silently ignored, not skipped.
    put(&rec.join("notes.report.json"), br#"{"hello":"world"}"#);

    put(
        &rec.join("s1.structure.json"),
        &serde_json::to_vec_pretty(&structure).unwrap(),
    );
    put(
        &rec.join("pack-run-single.json"),
        &serde_json::to_vec_pretty(&single_pack).unwrap(),
    );
    put(
        &rec.join("pack-run-mcp.json"),
        &serde_json::to_vec_pretty(&array_pack).unwrap(),
    );
    put(
        &rec.join("live-registries-1.json"),
        &serde_json::to_vec_pretty(&live_regs).unwrap(),
    );
    put(
        &rec.join("watchpoint-observations-1.json"),
        &serde_json::to_vec_pretty(&watchpoints).unwrap(),
    );

    // Mismatched / corrupted files that must be skipped with exact reasons.
    let wrong_pack = sample_pack_run(&other_build, "other", "r", game.live_pack_target, "Other");
    put(
        &rec.join("pack-run-other.json"),
        &serde_json::to_vec_pretty(&wrong_pack).unwrap(),
    );
    put(&rec.join("bad.structure.json"), b"{not valid json");
    put(&rec.join("pack-run-empty.json"), b"[]");

    let imported = import(tmp.path(), Some(&game.sha256));
    assert!(imported.has_verified_material());
    assert!(imported.sessions.is_empty());
    assert!(imported.harvests.is_empty());
    // 1 address-db (deduped), 2 memory-db-reports, 1 structure, 2 pack-runs, 1 live-registries, 1 watchpoints = 8.
    assert_eq!(
        imported.artifacts.len(),
        8,
        "artifacts: {:#?}",
        imported.artifacts
    );

    let db_entry = imported
        .artifacts
        .iter()
        .find(|a| a.kind == LiveArtifactKind::AddressDb)
        .unwrap();
    assert_eq!(db_entry.copies.len(), 1);

    let kinds: Vec<LiveArtifactKind> = imported.artifacts.iter().map(|a| a.kind).collect();
    assert!(kinds.contains(&LiveArtifactKind::AddressDb));
    assert_eq!(
        kinds
            .iter()
            .filter(|&&k| k == LiveArtifactKind::MemoryDbReport)
            .count(),
        2
    );
    assert!(kinds.contains(&LiveArtifactKind::Structure));
    assert_eq!(
        kinds
            .iter()
            .filter(|&&k| k == LiveArtifactKind::PackRun)
            .count(),
        2
    );
    assert!(kinds.contains(&LiveArtifactKind::LiveRegistries));
    assert!(kinds.contains(&LiveArtifactKind::Watchpoints));

    // Exactly 3 skipped files (notes.report.json is ignored, not skipped).
    assert_eq!(
        imported.skipped.len(),
        3,
        "skipped: {:#?}",
        imported.skipped
    );
    assert!(imported
        .skipped
        .iter()
        .any(|s| s.locator.ends_with("pack-run-other.json") && s.reason == Reason::OtherBuild));
    assert!(imported
        .skipped
        .iter()
        .any(|s| s.locator.ends_with("bad.structure.json") && s.reason == Reason::BadJson));
    assert!(
        imported
            .skipped
            .iter()
            .any(|s| s.locator.ends_with("pack-run-empty.json")
                && s.reason == Reason::InvalidArtifact)
    );

    // Without an EXE selected, live artifacts fail closed with Reason::NoExe.
    let no_exe = import(tmp.path(), None);
    assert!(no_exe.artifacts.is_empty());
    assert!(no_exe.skipped.iter().all(|s| s.reason == Reason::NoExe));
}

#[test]
fn offline_run_ingests_live_artifacts_with_distinct_provenance_and_anchor_queue() {
    let (game, ref_dll, ref_rvas) = build_synthetic_game();
    let mapped = PeImage::from_mapped(&game.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (mem_db, mem_report) = harvest_memory_db(&mapped, &game.sha256, &[]).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let out = tmp.path().join("project");
    let rec = tmp.path().join("recordings");
    let libs = tmp.path().join("library_refs");
    let pack_path = tmp.path().join("disk-pack.json");

    put(&root.join("demo.exe"), &game.file);
    put(&pack_path, &disk_engine_pack_json());
    write_library_ref_pair(&libs, &ref_dll, &ref_rvas);

    // Put all 6 live artifact types (with NO .shtrace or harvest-*.json) in recordings dir.
    put(
        &rec.join("s1.address-db.json"),
        &serde_json::to_vec_pretty(&mem_db).unwrap(),
    );
    put(
        &rec.join("s1.address-db.report.json"),
        &serde_json::to_vec_pretty(&mem_report).unwrap(),
    );
    put(
        &rec.join("s1.structure.json"),
        &serde_json::to_vec_pretty(&sample_structure_batch(&game.sha256, game.render_leaf))
            .unwrap(),
    );
    put(
        &rec.join("pack-run-live.json"),
        &serde_json::to_vec_pretty(&vec![sample_pack_run(
            &game.sha256,
            "live-loaded-pack",
            "loaded_walk",
            game.live_pack_target,
            "SpawnItem",
        )])
        .unwrap(),
    );
    put(
        &rec.join("live-registries-1.json"),
        &serde_json::to_vec_pretty(&sample_live_registries(&game.sha256, game.live_reg_target))
            .unwrap(),
    );
    put(
        &rec.join("watchpoint-observations.json"),
        &serde_json::to_vec_pretty(&sample_watchpoint_batch(&game.sha256, game.watchpoint_fn))
            .unwrap(),
    );

    let mut opts = Options {
        root: root.clone(),
        out: out.clone(),
        engine_pack: Some(pack_path),
        library_refs: Some(libs),
        recordings: Some(rec),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(root.join("demo.exe"));

    let outcome = run(&opts, || false, |_| {}).unwrap();
    assert_eq!(outcome.report.mode, "Disk + recordings");
    assert!(
        !outcome.run.partial,
        "clean live artifacts must not mark run partial"
    );
    assert!(
        outcome.report.warning.is_none(),
        "warning: {:?}",
        outcome.report.warning
    );

    let snap_dir = outcome.report.manifest.parent().unwrap();
    let manifest = read_json(&outcome.report.manifest);
    let counts_text = fs::read_to_string(&outcome.report.counts).unwrap();
    let counts: Value = serde_json::from_str(&counts_text).unwrap();

    // Clean-room invariant: counts.json contains zero build hashes, paths, or game labels.
    assert!(!counts_text.contains(&game.sha256));
    assert!(!counts_text.contains("demo.exe"));
    assert!(!counts_text.contains("SpawnItem"));
    assert!(!counts_text.contains("Player.AddMoney"));
    assert!(!counts_text.contains("player.health"));
    assert!(!counts_text.contains("inflate_stage_0"));

    // Separate sidecar files exist for disk pack-run AND every live artifact type.
    assert!(snap_dir.join("pack-run.json").exists());
    assert!(snap_dir.join("live-address-db.json").exists());
    assert!(snap_dir.join("live-memory-reports.json").exists());
    assert!(snap_dir.join("live-structures.json").exists());
    assert!(snap_dir.join("live-pack-runs.json").exists());
    assert!(snap_dir.join("live-registries.json").exists());
    assert!(snap_dir.join("live-watchpoints.json").exists());
    assert!(snap_dir.join("anchor-queue.json").exists());

    // Disk pack-run provenance is intact and NOT overwritten by live pack-run.
    let disk_pack = read_json(&snap_dir.join("pack-run.json"));
    assert_eq!(disk_pack["pack"], "synthetic-test-pack");
    let live_packs = read_json(&snap_dir.join("live-pack-runs.json"));
    assert_eq!(live_packs[0]["pack"], "live-loaded-pack");

    // Counts check for live artifacts and disk coverage.
    assert_eq!(counts["live_artifacts"]["files"], 6);
    assert_eq!(counts["live_artifacts"]["address_dbs"], 1);
    assert_eq!(counts["live_artifacts"]["memory_reports"], 1);
    assert_eq!(counts["live_artifacts"]["structures"], 1);
    assert_eq!(counts["live_artifacts"]["pack_runs"], 1);
    assert_eq!(counts["live_artifacts"]["registries"], 1);
    assert_eq!(counts["live_artifacts"]["watchpoint_observations"], 1);
    assert_eq!(counts["disk_coverage"]["low_disk_coverage"], false);
    assert!(manifest["disk_coverage"]["notice"].is_null());

    // Anchor queue default filters hide middleware + unanchored, while prioritizing live signals.
    let queue: AnchorQueueReport =
        serde_json::from_slice(&fs::read(snap_dir.join("anchor-queue.json")).unwrap()).unwrap();
    assert_eq!(queue.schema, ANCHOR_QUEUE_SCHEMA);
    assert!(!queue.include_middleware);
    assert!(!queue.include_unanchored);
    assert_eq!(queue.counts.hidden_middleware, 14);
    assert!(queue.counts.hidden_unanchored >= 1);

    // Watchpoint ranks first (priority 0), followed by LivePack / LiveRegistry (priority 1),
    // then ApiBoundary / EnginePack (priority 2).
    assert_eq!(queue.items[0].rva.0, game.watchpoint_fn);
    assert!(queue.items[0].signals.contains(&AnchorSignal::Watchpoint));
    assert!(queue.items.iter().any(
        |it| it.rva.0 == game.live_pack_target && it.signals.contains(&AnchorSignal::LivePack)
    ));
    assert!(queue
        .items
        .iter()
        .any(|it| it.rva.0 == game.live_reg_target
            && it.signals.contains(&AnchorSignal::LiveRegistry)));
    assert!(queue
        .items
        .iter()
        .any(|it| it.rva.0 == game.render_leaf && it.signals.contains(&AnchorSignal::ApiBoundary)));
    assert!(queue.items.iter().any(
        |it| it.rva.0 == game.render_caller && it.signals.contains(&AnchorSignal::ApiBoundary)
    ));
    assert!(queue
        .items
        .iter()
        .any(|it| it.rva.0 == game.disk_pack_handler
            && it.signals.contains(&AnchorSignal::EnginePack)));

    // Neither middleware nor unanchored_fn appears in the default queue.
    assert!(!queue.items.iter().any(|it| it.rva.0 == game.unanchored_fn));
    assert!(!queue.items.iter().any(|it| it.middleware));

    // Live toggling via anchor_queue::query reveals middleware & unanchored on demand.
    let with_mw = anchor_queue::query(
        &out,
        AnchorQueueOptions {
            include_middleware: true,
            include_unanchored: false,
            ..AnchorQueueOptions::default()
        },
    )
    .unwrap();
    assert_eq!(with_mw.counts.hidden_middleware, 0);
    assert_eq!(with_mw.items.iter().filter(|it| it.middleware).count(), 14);
    assert!(!with_mw
        .items
        .iter()
        .any(|it| it.rva.0 == game.unanchored_fn));

    let with_unanchored = anchor_queue::query(
        &out,
        AnchorQueueOptions {
            include_middleware: false,
            include_unanchored: true,
            ..AnchorQueueOptions::default()
        },
    )
    .unwrap();
    assert_eq!(with_unanchored.counts.hidden_unanchored, 0);
    assert!(
        with_unanchored
            .items
            .iter()
            .any(|it| it.rva.0 == game.unanchored_fn
                && it.signals.contains(&AnchorSignal::Unanchored))
    );

    // CLI `anchor-queue --project <dir> --json` prints counts only (zero labels/RVAs on stdout).
    let cli = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(["anchor-queue", "--project"])
        .arg(&out)
        .arg("--json")
        .output()
        .unwrap();
    assert!(cli.status.success(), "{cli:?}");
    let cli_stdout = String::from_utf8_lossy(&cli.stdout);
    assert!(!cli_stdout.contains("SpawnItem"));
    assert!(!cli_stdout.contains("player.health"));
    let cli_counts: Value = serde_json::from_str(&cli_stdout).unwrap();
    assert_eq!(cli_counts, json!(queue.counts));
}

#[test]
fn pilot_queue_hides_library_middleware_from_sampled_investigations() {
    let (game, ref_dll, ref_rvas) = build_synthetic_game();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game");
    let out = tmp.path().join("project");
    let rec = tmp.path().join("recordings");
    let libs = tmp.path().join("library_refs");

    put(&root.join("demo.exe"), &game.file);
    write_library_ref_pair(&libs, &ref_dll, &ref_rvas);

    // Build a v2 trace whose leaf samples hit BOTH a middleware function and an unanchored function.
    let mw_rva = game.middleware_rvas[0];
    let mut writer = TraceWriter::new(Vec::new(), 100, &game.sha256).unwrap();
    for i in 0..5u64 {
        writer
            .window_with_leaf(
                i * 100,
                10,
                &mut [(mw_rva, 5), (game.unanchored_fn, 3)],
                &mut [(mw_rva, 5), (game.unanchored_fn, 3)],
            )
            .unwrap();
    }
    writer.event(500, "record_end", "").unwrap();
    let trace_bytes = writer.finish().unwrap();
    put(&rec.join("s1.shtrace"), &trace_bytes);

    let mut opts = Options {
        root: root.clone(),
        out: out.clone(),
        library_refs: Some(libs),
        recordings: Some(rec),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(root.join("demo.exe"));

    let outcome = run(&opts, || false, |_| {}).unwrap();
    let manifest = read_json(&outcome.report.manifest);
    let inv = &manifest["investigation"];
    assert_eq!(inv["middleware_hidden"], 1);
    let rvas: Vec<u32> = inv["rvas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    assert!(
        !rvas.contains(&mw_rva),
        "middleware function 0x{mw_rva:X} leaked into pilot investigation queue: {rvas:?}"
    );
    assert!(
        rvas.contains(&game.unanchored_fn),
        "game function 0x{:X} missing from pilot investigation queue: {rvas:?}",
        game.unanchored_fn
    );
}

#[test]
fn low_disk_coverage_flags_sparse_code_and_returns_honest_empty_queue() {
    // Synthetic PE with 4 × 64 KiB (256 KiB) executable sections containing only 2 tiny
    // unanchored functions (zero imports, zero strings, zero RTTI).
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(4);
    let pdata_rva = section_rva(5);

    let mut text0 = Blob::code(text_rva, 0x10000);
    let fn_a = text_rva + 0x100;
    let fn_b = text_rva + 0x200;
    text0.put(0x100, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    text0.put(0x200, &[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
    let text1 = Blob::code(section_rva(1), 0x10000);
    let text2 = Blob::code(section_rva(2), 0x10000);
    let text3 = Blob::code(section_rva(3), 0x10000);

    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);

    let mut pdata = Blob::data(pdata_rva, 0x1000);
    pdata.put_u32(0, fn_a);
    pdata.put_u32(4, fn_a + 6);
    pdata.put_u32(8, unwind_rva);
    pdata.put_u32(12, fn_b);
    pdata.put_u32(16, fn_b + 6);
    pdata.put_u32(20, unwind_rva);

    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text0.bytes)
        .section(".text1", SCN_CODE, text1.bytes)
        .section(".text2", SCN_CODE, text2.bytes)
        .section(".text3", SCN_CODE, text3.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 24)
        .build_file();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("sparse-game");
    let out = tmp.path().join("sparse-project");
    put(&root.join("sparse.exe"), &exe_bytes);

    let mut opts = Options {
        root: root.clone(),
        out: out.clone(),
        ..Options::default()
    };
    opts.index.exe_only = true;
    opts.index.exe = Some(root.join("sparse.exe"));

    let outcome = run(&opts, || false, |_| {}).unwrap();
    let snap_dir = outcome.report.manifest.parent().unwrap();
    let manifest = read_json(&outcome.report.manifest);
    let counts_text = fs::read_to_string(&outcome.report.counts).unwrap();
    let counts: Value = serde_json::from_str(&counts_text).unwrap();

    // Honest low-disk-coverage detection: factual wording, never claims encryption is proven.
    assert_eq!(manifest["disk_coverage"]["low_disk_coverage"], true);
    assert_eq!(
        manifest["disk_coverage"]["notice"],
        LOW_DISK_COVERAGE_NOTICE
    );
    assert!(!LOW_DISK_COVERAGE_NOTICE
        .to_ascii_lowercase()
        .contains("encrypted"));
    assert_eq!(counts["disk_coverage"]["low_disk_coverage"], true);
    assert!(!counts_text.contains("unpack code in memory"));

    // Anchor queue stays honestly empty rather than padding with random unanchored functions.
    let queue: AnchorQueueReport =
        serde_json::from_slice(&fs::read(snap_dir.join("anchor-queue.json")).unwrap()).unwrap();
    assert!(queue.items.is_empty());
    assert_eq!(queue.counts.anchored_candidates, 0);
    assert_eq!(queue.counts.emitted, 0);
    assert_eq!(queue.counts.hidden_unanchored, 2);
    let next_step = queue.next_step.as_deref().unwrap();
    assert!(next_step.contains("in-memory harvest"));
    assert!(next_step.contains("live-session.ps1"));

    // Explicit opt-in reveals the 2 unanchored functions.
    let opt_in = anchor_queue::query(
        &out,
        AnchorQueueOptions {
            include_middleware: false,
            include_unanchored: true,
            ..AnchorQueueOptions::default()
        },
    )
    .unwrap();
    assert_eq!(opt_in.items.len(), 2);
    assert!(opt_in
        .items
        .iter()
        .all(|it| it.signals == vec![AnchorSignal::Unanchored]));
}
