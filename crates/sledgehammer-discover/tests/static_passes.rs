//! End-to-end integration tests for PR 2 unified offline static passes:
//! - Reflection scan (`reflection_scan.rs`) wired into `offline::run` (`verified: false`)
//! - Engine pack disk recipe execution (`engine_pack/apply.rs`) + `loaded_image` deferral
//! - PE API boundary anchors (`api_anchors.rs`) published with every snapshot
//! - Upfront optional library subtraction (`library_match.rs`) tagging middleware functions

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::api_anchors::{ApiAnchorReport, API_ANCHORS_SCHEMA};
use sledgehammer_discover::engine_pack::apply::{PackRun, PACK_RUN_SCHEMA};
use sledgehammer_discover::library_match::{
    LibraryName, LibraryNames, LibrarySubtractionReport, LIBRARY_MATCHES_SCHEMA,
    LIBRARY_NAMES_SCHEMA,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::offline::{run, Options};
use sledgehammer_discover::reflection_scan::{ReflectionScanReport, REFLECTION_SCAN_SCHEMA};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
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

/// Builds a synthetic PE64 image combining:
/// 1. A static `d3d12.dll!D3D12CreateDevice` import + 2-hop render caller chain
/// 2. A Shape-B static reflection descriptor table (`health`, `stamina`, `mana`, `armor`)
/// 3. A console command table discoverable by an engine-pack disk `walk` recipe
fn build_enriched_game_pe() -> (Vec<u8>, Vec<u32>, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut rdata = Blob::data(rdata_rva, 0x2000);
    // Unwind info block.
    let unwind_rva = rdata.put(0x1F00, &[0x01, 0x04, 0x00, 0x00]);

    // 1. Static PE import directory at rdata_rva + 0x000 (1 DLL + null terminator = 40 bytes).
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

    // 2. Unique registrar string for the engine-pack walk recipe.
    let cmd_str_rva = rdata.put_cstr(0x100, "register console commands");

    // 3. Static reflection descriptor table (Shape B): 5 entries × 16 bytes
    //    `{ u64 field_name_va, u32 offset, u32 size }` inside `.rdata`.
    let fields: &[(&str, u32, u32)] = &[
        ("health", 0x10, 4),
        ("stamina", 0x14, 4),
        ("mana", 0x18, 4),
        ("armor", 0x20, 4),
        ("level", 0x28, 4),
    ];
    let mut str_cursor = 0x200;
    let table_off = 0x400;
    for (i, &(name, offset, size)) in fields.iter().enumerate() {
        let s_rva = rdata.put_cstr(str_cursor, name);
        str_cursor += 32;
        let row = table_off + i * 16;
        rdata.put_u64(row, DEFAULT_IMAGE_BASE + u64::from(s_rva));
        rdata.put_u32(row + 8, offset);
        rdata.put_u32(row + 12, size);
    }

    let mut text = Blob::code(text_rva, 0x4000);
    let mut data = Blob::data(data_rva, 0x1000);
    let mut pdata_entries = Vec::new();

    // Render hop-0 & hop-1 functions.
    let mut p = put_rel32(&mut text, 0x100, &[0xFF, 0x15], iat_d3d12);
    text.put(p, &[0xC3]);
    let render_leaf = text_rva + 0x100;
    pdata_entries.push((render_leaf, text_rva + (p + 1) as u32));

    p = put_rel32(&mut text, 0x140, &[0xE8], render_leaf);
    text.put(p, &[0xC3]);
    let render_caller = text_rva + 0x140;
    pdata_entries.push((render_caller, text_rva + (p + 1) as u32));

    // Console command registrar: `lea rdx, [cmd_str_rva]; lea rcx, [data_table]; ret`.
    let reg_off = 0x200;
    let p_after_rdx = put_rel32(&mut text, reg_off, &[0x48, 0x8D, 0x15], cmd_str_rva);
    let cmd_table_rva = data_rva + 0x100;
    let p_after_rcx = put_rel32(&mut text, p_after_rdx, &[0x48, 0x8D, 0x0D], cmd_table_rva);
    text.put(p_after_rcx, &[0xC3]);
    pdata_entries.push((
        text_rva + reg_off as u32,
        text_rva + (p_after_rcx + 1) as u32,
    ));

    // Three console command handler functions referenced by `{ u32 hash, u32 pad, u64 va }`.
    let hashes = [0x1111_2222u32, 0x3333_4444, 0x5555_6666];
    let mut handlers = Vec::new();
    for (i, &h) in hashes.iter().enumerate() {
        let off = 0x400 + i * 0x40;
        let f = text.put(
            off,
            &[0x48, 0x83, 0xEC, 0x28, 0x90, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        pdata_entries.push((f, f + 10));
        handlers.push(f);
        data.put_u32(0x100 + i * 16, h);
        data.put_u64(0x108 + i * 16, DEFAULT_IMAGE_BASE + u64::from(f));
    }

    pdata_entries.sort_by_key(|&(b, _)| b);
    let mut pd = Blob::data(pdata_rva, pdata_entries.len() * 12);
    for (i, &(b, e)) in pdata_entries.iter().enumerate() {
        pd.put_u32(i * 12, b);
        pd.put_u32(i * 12 + 4, e);
        pd.put_u32(i * 12 + 8, unwind_rva);
    }

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pd.bytes)
        .data_directory(1, rdata_rva, 40)
        .data_directory(3, pdata_rva, (pdata_entries.len() * 12) as u32)
        .build_file();

    (file, handlers, render_caller)
}

fn synthetic_pack_json() -> String {
    json!({
        "schema": "sledgehammer.engine-pack/1",
        "id": "synthetic-pack",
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
                "id": "commands.disk",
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
                            "max_rows": 32
                        },
                        { "step": "column", "name": "hash", "at": 0, "kind": "u32" },
                        { "step": "column", "name": "handler", "at": 8, "kind": "ptr" }
                    ],
                    "invariants": [
                        { "check": "min_rows", "rows": 3 },
                        { "check": "fn_starts", "column": "handler" }
                    ]
                },
                "note": "Walks the synthetic disk command table."
            },
            {
                "id": "commands.live",
                "role": "live_registry",
                "domain": "console",
                "origin": ["own"],
                "grade": "registry_hash",
                "body": {
                    "kind": "walk",
                    "read_from": "loaded_image",
                    "steps": [
                        { "step": "string_ref", "text": "register console commands" },
                        { "step": "table", "stride": 4, "count": { "by": "fixed", "rows": 1 }, "max_rows": 4 },
                        { "step": "column", "name": "word", "at": 0, "kind": "u32" }
                    ],
                    "invariants": [
                        { "check": "min_rows", "rows": 1 }
                    ]
                },
                "note": "Requires the live game image; deferred cleanly during offline run."
            }
        ],
        "hazards": [],
        "titles": [],
        "oracles": []
    })
    .to_string()
}

struct LibraryPair {
    ref_bytes: Vec<u8>,
    ref_names: Vec<(u32, String)>,
    game_bytes: Vec<u8>,
    game_lib_rvas: Vec<u32>,
}

/// Builds a pair of PEs sharing 10 distinct exact-fingerprinted "zlib" functions so
/// `library_match::subtract_directory` finds a clean contiguous block of >= 8 functions.
fn build_library_and_game_pair() -> LibraryPair {
    fn emit_distinct_fn(code: &mut Blob, off: usize, seed: u8) -> (u32, u32) {
        // Strictly distinct mnemonic sequence + body per seed (1..=10) so both
        // `body_hash` and `mnemonic_hash` are unique across all functions.
        let mut bytes = vec![
            0x48, 0x83, 0xEC, 0x28, // sub rsp, 0x28
            0xB8, seed, 0x11, 0x22, 0x33, // mov eax, imm32
        ];
        for k in 0..=seed {
            bytes.extend_from_slice(&[0x83, 0xC0, k.wrapping_add(1)]); // add eax, imm8
        }
        bytes.extend_from_slice(&[
            0x35,
            seed.wrapping_mul(3),
            0x44,
            0x55,
            0x66, // xor eax, imm32
            0x48,
            0x83,
            0xC4,
            0x28, // add rsp, 0x28
            0xC3, // ret
        ]);
        let begin = code.put(off, &bytes);
        (begin, begin + bytes.len() as u32)
    }

    let build_pe = |lib_base_off: usize, extra_game_fns: usize| -> (Vec<u8>, Vec<u32>) {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let mut text = Blob::code(text_rva, 0x4000);
        let mut rdata = Blob::data(rdata_rva, 0x400);
        let unwind_rva = rdata.put(0x100, &[0x01, 0x04, 0x00, 0x00]);
        let mut pdata_entries = Vec::new();
        let mut lib_rvas = Vec::new();

        // Optional game-only functions before the linked library block.
        for g in 0..extra_game_fns {
            let off = 0x100 + g * 0x40;
            let bytes = [
                0x48,
                0x83,
                0xEC,
                0x38,
                0x48,
                0xC7,
                0xC0,
                (g as u8).wrapping_add(0x50),
                0,
                0,
                0,
                0x48,
                0x83,
                0xC4,
                0x38,
                0xC3,
            ];
            let begin = text.put(off, &bytes);
            pdata_entries.push((begin, begin + bytes.len() as u32));
        }

        for i in 0..10u8 {
            let off = lib_base_off + usize::from(i) * 0x40;
            let (b, e) = emit_distinct_fn(&mut text, off, i + 1);
            pdata_entries.push((b, e));
            lib_rvas.push(b);
        }

        pdata_entries.sort_by_key(|&(b, _)| b);
        let mut pd = Blob::data(pdata_rva, pdata_entries.len() * 12);
        for (i, &(b, e)) in pdata_entries.iter().enumerate() {
            pd.put_u32(i * 12, b);
            pd.put_u32(i * 12 + 4, e);
            pd.put_u32(i * 12 + 8, unwind_rva);
        }

        let file = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pd.bytes)
            .data_directory(3, pdata_rva, (pdata_entries.len() * 12) as u32)
            .build_file();
        (file, lib_rvas)
    };

    let (ref_bytes, ref_rvas) = build_pe(0x100, 0);
    let (game_bytes, game_lib_rvas) = build_pe(0x800, 4);
    let ref_names: Vec<(u32, String)> = ref_rvas
        .into_iter()
        .enumerate()
        .map(|(i, rva)| (rva, format!("inflate_stage_{i}")))
        .collect();
    LibraryPair {
        ref_bytes,
        ref_names,
        game_bytes,
        game_lib_rvas,
    }
}

#[test]
fn offline_run_executes_reflection_scan_engine_pack_and_api_anchors() {
    let (exe_bytes, handlers, render_caller) = build_enriched_game_pe();
    let exe_sha = file_sha256(&exe_bytes);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game_install");
    let out = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    let exe_path = root.join("EnrichedGame.exe");
    fs::write(&exe_path, &exe_bytes).unwrap();

    let pack_path = tmp.path().join("synthetic-pack.json");
    fs::write(&pack_path, synthetic_pack_json()).unwrap();

    let mut opts = Options {
        root,
        out,
        engine_pack: Some(pack_path),
        ..Options::default()
    };
    opts.index.exe = Some(exe_path);
    opts.index.exe_only = true;

    let outcome = run(&opts, || false, |_| {}).unwrap();
    assert!(!outcome.run.partial);

    let counts = read_json(&outcome.report.counts);
    let manifest = read_json(&outcome.report.manifest);
    let snap_dir = outcome.report.manifest.parent().unwrap();

    // Clean-room invariant: counts.json never contains revision digests or paths.
    let counts_text = counts.to_string();
    assert!(!counts_text.contains(&outcome.run.revision));
    assert!(!counts_text.contains("game_install"));

    // 1. PE API boundary anchors published and saved as sidecar JSON.
    assert_eq!(counts["api_anchors"]["boundary_imports"], 1);
    assert_eq!(counts["api_anchors"]["by_category"]["render"], 2);
    assert!(counts["kinds"]["api-anchor"].as_u64().unwrap() >= 2);
    let anchors: ApiAnchorReport =
        serde_json::from_slice(&fs::read(snap_dir.join("api-anchors.json")).unwrap()).unwrap();
    assert_eq!(anchors.schema, API_ANCHORS_SCHEMA);
    assert!(anchors.anchors.iter().any(|h| h.rva.0 == render_caller));

    // 2. Reflection scan ran statically and stayed explicitly `verified: false`.
    assert_eq!(counts["reflection"]["table_clusters"], 1);
    assert_eq!(counts["reflection"]["total_fields"], 5);
    assert_eq!(manifest["reflection"]["verified"], false);
    assert!(counts["kinds"]["reflection"].as_u64().unwrap() >= 1);
    let refl: ReflectionScanReport =
        serde_json::from_slice(&fs::read(snap_dir.join("reflection-scan.json")).unwrap()).unwrap();
    assert_eq!(refl.schema, REFLECTION_SCAN_SCHEMA);
    assert!(!refl.verified);
    assert_eq!(refl.build, exe_sha);

    // 3. Engine pack disk recipe ran and produced 3 rows; loaded_image recipe deferred cleanly.
    assert_eq!(counts["engine_pack"]["recipes"], 2);
    assert_eq!(counts["engine_pack"]["disk_succeeded"], 1);
    assert_eq!(counts["engine_pack"]["disk_failed"], 0);
    assert_eq!(counts["engine_pack"]["loaded_deferred"], 1);
    assert_eq!(counts["engine_pack"]["rows"], 3);
    assert_eq!(counts["kinds"]["pack-recipe"], 2);
    assert_eq!(counts["kinds"]["pack-entry"], 3);
    assert_eq!(manifest["offline_run"]["stages"]["engine_pack"], true);
    assert_eq!(manifest["offline_run"]["stages"]["reflection"], true);

    let pack_run: PackRun =
        serde_json::from_slice(&fs::read(snap_dir.join("pack-run.json")).unwrap()).unwrap();
    assert_eq!(pack_run.schema, PACK_RUN_SCHEMA);
    assert_eq!(pack_run.build, exe_sha);
    assert_eq!(pack_run.recipes[0].rows.len(), handlers.len());
    assert!(pack_run.recipes[0].error.is_none());
    assert!(pack_run.recipes[1]
        .error
        .as_deref()
        .unwrap()
        .contains("reads the loaded image"));
}

#[test]
fn offline_run_library_subtraction_tags_middleware_and_fails_closed() {
    let LibraryPair {
        ref_bytes,
        ref_names,
        game_bytes,
        game_lib_rvas,
    } = build_library_and_game_pair();
    let ref_sha = file_sha256(&ref_bytes);

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("game_install");
    fs::create_dir(&root).unwrap();
    let exe_path = root.join("GameWithZlib.exe");
    fs::write(&exe_path, &game_bytes).unwrap();

    // Empty library-refs folder succeeds cleanly with 0 matches.
    let empty_refs = tmp.path().join("empty_refs");
    fs::create_dir(&empty_refs).unwrap();
    let empty_out = tmp.path().join("proj_empty");
    let mut opts = Options {
        root: root.clone(),
        out: empty_out,
        library_refs: Some(empty_refs),
        ..Options::default()
    };
    opts.index.exe = Some(exe_path.clone());
    opts.index.exe_only = true;
    let empty_outcome = run(&opts, || false, |_| {}).unwrap();
    let empty_counts = read_json(&empty_outcome.report.counts);
    assert_eq!(empty_counts["library_subtraction"]["references_checked"], 0);
    assert_eq!(empty_counts["library_subtraction"]["functions_named"], 0);

    // Populated library-refs folder (`zlib.names.json` + `zlib.dll`) tags all 10 functions.
    let refs_dir = tmp.path().join("library_refs");
    fs::create_dir(&refs_dir).unwrap();
    let names_doc = LibraryNames {
        schema: LIBRARY_NAMES_SCHEMA.into(),
        library: "zlib".into(),
        version: "1.3.1".into(),
        build: ref_sha.clone(),
        functions: ref_names
            .iter()
            .map(|(rva, name)| LibraryName {
                rva: *rva,
                name: name.clone(),
            })
            .collect(),
    };
    fs::write(
        refs_dir.join("zlib.names.json"),
        serde_json::to_vec_pretty(&names_doc).unwrap(),
    )
    .unwrap();
    fs::write(refs_dir.join("zlib.dll"), &ref_bytes).unwrap();

    // Run through the CLI `--library-refs` flag to verify end-to-end plumbing.
    let cli_out_dir = tmp.path().join("proj_cli");
    let cli = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .arg("run")
        .arg(&root)
        .arg("--out")
        .arg(&cli_out_dir)
        .args(["--exe-only", "--exe"])
        .arg(&exe_path)
        .arg("--library-refs")
        .arg(&refs_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        cli.status.success(),
        "run --library-refs failed: {}",
        String::from_utf8_lossy(&cli.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli.stdout).unwrap();
    let manifest_path = Path::new(cli_json["report"]["manifest"].as_str().unwrap());
    let counts_path = Path::new(cli_json["report"]["counts"].as_str().unwrap());
    let snap_dir = manifest_path.parent().unwrap();

    let counts = read_json(counts_path);
    let manifest = read_json(manifest_path);
    assert_eq!(counts["library_subtraction"]["references_checked"], 1);
    assert_eq!(counts["library_subtraction"]["libraries_matched"], 1);
    assert_eq!(counts["library_subtraction"]["functions_named"], 10);
    assert_eq!(counts["kinds"]["library-match"], 10);
    assert_eq!(
        manifest["offline_run"]["stages"]["library_subtraction"],
        true
    );
    let pin = manifest["offline_run"]["inputs_sha256"]["library_refs"]
        .as_str()
        .expect("library_refs sha256 pin");
    assert!(sledgehammer_scan::is_valid_sha256(pin));
    assert!(!manifest["offline_run"]
        .to_string()
        .contains("library_refs/"));

    let saved_lib: LibrarySubtractionReport =
        serde_json::from_slice(&fs::read(snap_dir.join("library-matches.json")).unwrap()).unwrap();
    assert_eq!(saved_lib.schema, LIBRARY_MATCHES_SCHEMA);
    let by_rva = saved_lib.names_by_rva();
    assert_eq!(by_rva.len(), game_lib_rvas.len());
    for (idx, rva) in game_lib_rvas.iter().enumerate() {
        assert_eq!(
            by_rva.get(rva).map(String::as_str),
            Some(format!("zlib::inflate_stage_{idx}").as_str())
        );
    }

    // Confirm function rows in the published snapshot carry `middleware archive_matched` status
    // and `library_label` detail.
    let mut found_middleware_fn = false;
    for page in manifest["pages"].as_array().unwrap() {
        if page["kind"] == "function" {
            let text = fs::read_to_string(snap_dir.join(page["file"].as_str().unwrap())).unwrap();
            if text.contains("zlib::inflate_stage_0") && text.contains("middleware archive_matched")
            {
                found_middleware_fn = true;
            }
        }
    }
    assert!(
        found_middleware_fn,
        "expected function rows tagged with middleware archive_matched and zlib::* label"
    );

    // Fail-closed check: mismatched reference binary SHA-256 must error instead of guessing.
    let bad_refs = tmp.path().join("bad_refs");
    fs::create_dir(&bad_refs).unwrap();
    fs::write(
        bad_refs.join("zlib.names.json"),
        serde_json::to_vec_pretty(&names_doc).unwrap(),
    )
    .unwrap();
    fs::write(bad_refs.join("zlib.dll"), &game_bytes).unwrap(); // wrong SHA-256
    let bad_opts = Options {
        root,
        out: tmp.path().join("proj_bad"),
        library_refs: Some(bad_refs),
        ..opts
    };
    let err = match run(&bad_opts, || false, |_| {}) {
        Ok(_) => panic!("mismatched reference binary must fail closed"),
        Err(e) => e,
    };
    assert!(err.contains("no matching reference PE binary"), "{err}");
}
