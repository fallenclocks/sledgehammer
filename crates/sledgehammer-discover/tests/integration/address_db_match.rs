//! Integration tests for universal clean-room [`AddressDb`], stripped O(1)
//! [`RuntimeTable`] export, whole-binary multi-pass [`match_builds`], and monotonic
//! [`migrate_address_db_with_old_image`].

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use sledgehammer_discover::address_db::{
    build_address_db, export_runtime_table, AddressDb, ADDRESS_DB_SCHEMA,
};
use sledgehammer_discover::match_builds::{
    match_builds, migrate_address_db, migrate_address_db_with_old_image, MatchReason,
    MATCH_REPORT_SCHEMA,
};
use sledgehammer_scan::anchor::HookPreference;
use sledgehammer_scan::runtime_table::RUNTIME_TABLE_SCHEMA;
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::{PeImage, Rva};

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Emits `mov eax, imm32` (`B8 imm32`).
fn mov_eax_imm(imm: u32) -> [u8; 5] {
    let b = imm.to_le_bytes();
    [0xB8, b[0], b[1], b[2], b[3]]
}

/// Writes `.pdata` sorted by `begin` alongside a plain `UNWIND_INFO` at `plain_unwind_rva`.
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

#[test]
fn address_db_indexes_all_functions_and_exports_valid_runtime_table() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let data = Blob::data(data_rva, 0x200);

    let global_rva = data_rva + 0x40;
    let s_hero = rdata.put_cstr(0x10, "Hero::Tick_SecretString");
    let s_cold = rdata.put_cstr(0x40, "ColdChunkPath_Secret");

    // Plain unwind info at rdata+0x800; chained unwind info for split chunk at rdata+0x810.
    let plain_unwind = rdata_rva + 0x800;
    rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);
    let chained_unwind = rdata_rva + 0x810;
    rdata.put(0x810, &[0x01 | (0x04 << 3), 0x00, 0x00, 0x00]);

    // fn_helper at 0x300 (20 bytes): sub rsp, 0x28; mov eax, 0xCAFEBABE; add rsp, 0x28; ret; 5x nop
    let fn_helper = text.put(0x300, &[0x48, 0x83, 0xEC, 0x28]);
    text.put(0x304, &mov_eax_imm(0xCAFE_BABE));
    text.put(
        0x309,
        &[
            0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        ],
    );
    let fn_helper_len = 20u32;

    // fn_vtable_method at 0x100 (36 bytes): references s_hero, writes global, calls fn_helper.
    let fn_vtable_method = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_lea_rcx(0x104, s_hero);
    text.put(0x10B, &mov_eax_imm(0x1357_2468));
    // mov dword ptr [rip+disp32], eax (89 05 disp32) -> global write
    let wr_insn = text_rva + 0x110;
    let wr_disp = (i64::from(global_rva) - (i64::from(wr_insn) + 6)) as i32;
    let mut wr_bytes = vec![0x89, 0x05];
    wr_bytes.extend_from_slice(&wr_disp.to_le_bytes());
    text.put(0x110, &wr_bytes);
    text.put_call(0x116, fn_helper);
    text.put(0x11B, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    let fn_vtable_len = 0x20u32;

    // fn_split_primary at 0x200 (24 bytes) + cold chunk at 0x400 (20 bytes).
    let fn_split_cold = text_rva + 0x400;
    let fn_split_primary = text.put(0x200, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x85, 0xC9]);
    // jz rel32 -> fn_split_cold
    let jcc_insn = text_rva + 0x207;
    let jcc_disp = (i64::from(fn_split_cold) - (i64::from(jcc_insn) + 6)) as i32;
    let mut jcc_bytes = vec![0x0F, 0x84];
    jcc_bytes.extend_from_slice(&jcc_disp.to_le_bytes());
    text.put(0x207, &jcc_bytes);
    text.put(
        0x20D,
        &[
            0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90, 0x90,
        ],
    );
    let fn_split_primary_len = 24u32;

    text.put(0x400, &[0x90, 0x90, 0x90]);
    text.put_lea_rcx(0x403, s_cold);
    text.put(
        0x40A,
        &[0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3],
    );
    let fn_split_cold_len = 20u32;

    // fn_tiny at 0x380 (3 bytes): xor eax, eax; ret (prologue None).
    let fn_tiny = text.put(0x380, &[0x31, 0xC0, 0xC3]);
    let fn_tiny_len = 3u32;

    // RTTI vtable for .?AVHero@game@@
    let vt_rva = rdata.put_rtti_vtable(
        0x100,
        DEFAULT_IMAGE_BASE,
        ".?AVHero@game@@",
        &[fn_vtable_method],
    );

    // Chained unwind info parent = fn_split_primary.
    rdata.put_u32(0x814, fn_split_primary);
    rdata.put_u32(0x818, fn_split_primary + fn_split_primary_len);
    rdata.put_u32(0x81C, plain_unwind);

    let pdata_entries = vec![
        (
            fn_vtable_method,
            fn_vtable_method + fn_vtable_len,
            plain_unwind,
        ),
        (
            fn_split_primary,
            fn_split_primary + fn_split_primary_len,
            plain_unwind,
        ),
        (fn_helper, fn_helper + fn_helper_len, plain_unwind),
        (fn_tiny, fn_tiny + fn_tiny_len, plain_unwind),
        (
            fn_split_cold,
            fn_split_cold + fn_split_cold_len,
            chained_unwind,
        ),
    ];
    let pdata_size = (pdata_entries.len() * 12) as u32;
    let pdata = build_pdata_blob(pdata_rva, pdata_entries);

    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, pdata_size)
        .build_file();
    let sha = sha256_hex(&exe_bytes);
    let image = PeImage::from_file_bytes(&exe_bytes).unwrap();

    let db = build_address_db(&image, &sha).unwrap();
    assert_eq!(db.schema, ADDRESS_DB_SCHEMA);
    assert_eq!(db.revision, 1);
    assert_eq!(db.build, sha);
    assert_eq!(db.image_base, DEFAULT_IMAGE_BASE);
    assert_eq!(db.functions.len(), 4);
    assert_eq!(db.vtables.len(), 1);
    assert_eq!(db.next_id, 6);

    assert_eq!(db.counts.total_functions, 4);
    assert_eq!(db.counts.split_functions, 1);
    assert_eq!(db.counts.rtti_vtable_methods, 1);
    assert_eq!(db.counts.string_backed_functions, 2);
    assert_eq!(db.counts.vtables, 1);
    assert_eq!(db.counts.quarantined_functions, 0);

    let split_rec = db
        .functions
        .iter()
        .find(|f| f.rva == fn_split_primary)
        .expect("split primary indexed");
    assert_eq!(split_rec.chunk_count, 2);
    assert_eq!(split_rec.size, fn_split_primary_len + fn_split_cold_len);
    assert_eq!(split_rec.fingerprint.string_hashes.len(), 1);
    assert!(split_rec.prologue.is_some());

    let tiny_rec = db
        .functions
        .iter()
        .find(|f| f.rva == fn_tiny)
        .expect("tiny stub indexed");
    assert!(tiny_rec.prologue.is_none());

    let vtable_fn_rec = db
        .functions
        .iter()
        .find(|f| f.rva == fn_vtable_method)
        .expect("vtable method indexed");
    assert_eq!(vtable_fn_rec.fingerprint.rtti_slot_hashes.len(), 1);
    assert_eq!(vtable_fn_rec.fingerprint.callee_degree, 1);
    assert_eq!(vtable_fn_rec.fingerprint.global_writes, 1);

    // Clean-room invariant: zero plaintext strings or class names in serialized JSON.
    let json = serde_json::to_string(&db).unwrap();
    for secret in [
        "Hero::Tick_SecretString",
        "ColdChunkPath_Secret",
        "Secret",
        "Hero",
        ".?AVHero@game@@",
    ] {
        assert!(
            !json.contains(secret),
            "serialized AddressDb must not contain plaintext '{secret}'"
        );
    }
    let decoded: AddressDb = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, db);

    // Export stripped O(1) RuntimeTable and verify resolution.
    let rt = export_runtime_table(&db, Some("gameplay")).unwrap();
    assert_eq!(rt.schema, RUNTIME_TABLE_SCHEMA);
    assert_eq!(rt.entries.len(), 5);
    assert_eq!(rt.entries["vt.5"].value, vt_rva);

    let res = rt.resolve(&sha, &image);
    assert!(res.failed.is_empty(), "failures: {:?}", res.failed);
    assert!(rt.domain_quarantine(&res).quarantined.is_empty());
    for f in &db.functions {
        let key = format!("fn.{}", f.id);
        assert_eq!(rt.resolve_checked(&res, &key), Ok(Rva(f.rva)));
    }
    assert_eq!(rt.resolve_checked(&res, "vt.5"), Ok(Rva(vt_rva)));
}

struct BuildBFixture {
    old_bytes: Vec<u8>,
    new_bytes: Vec<u8>,
    old_rvas: HashMap<&'static str, u32>,
    new_rvas: HashMap<&'static str, u32>,
    old_vt_rva: u32,
    new_vt_rva: u32,
}

fn build_shift_and_wave_fixture() -> BuildBFixture {
    // Build A
    let (old_bytes, old_rvas, old_vt_rva) = {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut text = Blob::code(text_rva, 0x2000);
        let mut rdata = Blob::data(rdata_rva, 0x1000);

        let plain_unwind = rdata_rva + 0x800;
        rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);

        let s_world = rdata.put_cstr(0x10, "UniqueWorldInitString");
        let s_callee = rdata.put_cstr(0x40, "WaveCalleeAnchor");

        // fn_callee at 0x300 (20 bytes)
        let fn_callee = text.put(0x300, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x304, s_callee);
        text.put(
            0x30B,
            &[0xB8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let fn_callee_len = 21u32;

        // fn_wave_target at 0x400 (24 bytes): no strings/RTTI, calls fn_callee.
        let fn_wave_target = text.put(0x400, &[0x48, 0x83, 0xEC, 0x28]);
        text.put(0x404, &mov_eax_imm(0x1010_1010));
        text.put(0x409, &[0x83, 0xC0, 0x01]); // add eax, 1
        text.put_call(0x40C, fn_callee);
        text.put(0x411, &[0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90]);
        let fn_wave_len = 24u32;

        // fn_rtti at 0x100 (20 bytes): RTTI slot 0 of .?AVPlayer@game@@, calls fn_wave_target.
        let fn_rtti = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28, 0x33, 0xC9]);
        text.put_call(0x106, fn_wave_target);
        text.put(
            0x10B,
            &[0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90, 0x90],
        );
        let fn_rtti_len = 20u32;

        // fn_str at 0x200 (24 bytes): unique string s_world, calls fn_wave_target.
        let fn_str = text.put(0x200, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x204, s_world);
        text.put_call(0x20B, fn_wave_target);
        text.put(0x210, &[0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90]);
        let fn_str_len = 24u32;

        // fn_exact_fp at 0x500 (20 bytes): unique structural fingerprint & constant 0x11223344.
        let fn_exact_fp = text.put(0x500, &[0x48, 0x83, 0xEC, 0x28]);
        text.put(0x504, &mov_eax_imm(0x1122_3344));
        text.put(
            0x509,
            &[
                0x83, 0xC0, 0x05, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90,
            ],
        );
        let fn_exact_len = 20u32;

        // fn_removed at 0x600 (20 bytes): deleted in Build B.
        let fn_removed = text.put(0x600, &[0x48, 0x83, 0xEC, 0x38]);
        text.put(0x604, &mov_eax_imm(0xDEAD_1234));
        text.put(
            0x609,
            &[
                0x83, 0xE8, 0x02, 0x48, 0x83, 0xC4, 0x38, 0xC3, 0x90, 0x90, 0x90,
            ],
        );
        let fn_removed_len = 20u32;

        // Two identical tiny stubs (< 16 bytes) with zero callers/callees.
        let fn_stub_1 = text.put(0x700, &[0x31, 0xC0, 0xC3]);
        let fn_stub_2 = text.put(0x740, &[0x31, 0xC0, 0xC3]);

        let vt_rva =
            rdata.put_rtti_vtable(0x200, DEFAULT_IMAGE_BASE, ".?AVPlayer@game@@", &[fn_rtti]);

        let pdata_entries = vec![
            (fn_rtti, fn_rtti + fn_rtti_len, plain_unwind),
            (fn_str, fn_str + fn_str_len, plain_unwind),
            (fn_callee, fn_callee + fn_callee_len, plain_unwind),
            (fn_wave_target, fn_wave_target + fn_wave_len, plain_unwind),
            (fn_exact_fp, fn_exact_fp + fn_exact_len, plain_unwind),
            (fn_removed, fn_removed + fn_removed_len, plain_unwind),
            (fn_stub_1, fn_stub_1 + 3, plain_unwind),
            (fn_stub_2, fn_stub_2 + 3, plain_unwind),
        ];
        let pdata_size = (pdata_entries.len() * 12) as u32;
        let pdata = build_pdata_blob(pdata_rva, pdata_entries);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, pdata_size)
            .build_file();

        let map = HashMap::from([
            ("rtti", fn_rtti),
            ("str", fn_str),
            ("callee", fn_callee),
            ("wave", fn_wave_target),
            ("exact", fn_exact_fp),
            ("removed", fn_removed),
            ("stub1", fn_stub_1),
            ("stub2", fn_stub_2),
        ]);
        (bytes, map, vt_rva)
    };

    // Build B (reordered, shifted RVAs, tweaked `wave`, `removed` deleted, `brand_new` added)
    let (new_bytes, new_rvas, new_vt_rva) = {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut text = Blob::code(text_rva, 0x2000);
        let mut rdata = Blob::data(rdata_rva, 0x1000);

        let plain_unwind = rdata_rva + 0x900;
        rdata.put(0x900, &[0x01, 0x04, 0x00, 0x00]);

        let s_world = rdata.put_cstr(0x80, "UniqueWorldInitString");
        let s_callee = rdata.put_cstr(0xC0, "WaveCalleeAnchor");
        let s_new = rdata.put_cstr(0x100, "BrandNewBuildBFeature");

        // Brand new function at 0x120 (24 bytes)
        let fn_brand_new = text.put(0x120, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x124, s_new);
        text.put(
            0x12B,
            &[0xB8, 0x55, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let fn_brand_new_len = 21u32;

        // Shifted fn_callee at 0x280
        let fn_callee = text.put(0x280, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x284, s_callee);
        text.put(
            0x28B,
            &[0xB8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let fn_callee_len = 21u32;

        // Shifted & tweaked fn_wave_target at 0x380 (26 bytes):
        // Replaces `add eax, 1` and changes constant to 0x20202020 + inserts `xor edx, edx; inc edx`,
        // breaking mnemonic_hash, cfg_hash, and const_hash!
        let fn_wave_target = text.put(0x380, &[0x48, 0x83, 0xEC, 0x28]);
        text.put(0x384, &mov_eax_imm(0x2020_2020));
        text.put(0x389, &[0x33, 0xD2, 0xFF, 0xC2]); // xor edx, edx; inc edx
        text.put_call(0x38D, fn_callee);
        text.put(0x392, &[0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90]);
        let fn_wave_len = 26u32;

        // Shifted fn_exact_fp at 0x480
        let fn_exact_fp = text.put(0x480, &[0x48, 0x83, 0xEC, 0x28]);
        text.put(0x484, &mov_eax_imm(0x1122_3344));
        text.put(
            0x489,
            &[
                0x83, 0xC0, 0x05, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90,
            ],
        );
        let fn_exact_len = 20u32;

        // Shifted fn_str at 0x580
        let fn_str = text.put(0x580, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x584, s_world);
        text.put_call(0x58B, fn_wave_target);
        text.put(0x590, &[0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90]);
        let fn_str_len = 24u32;

        // Shifted fn_rtti at 0x680
        let fn_rtti = text.put(0x680, &[0x48, 0x83, 0xEC, 0x28, 0x33, 0xC9]);
        text.put_call(0x686, fn_wave_target);
        text.put(
            0x68B,
            &[0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90, 0x90, 0x90, 0x90],
        );
        let fn_rtti_len = 20u32;

        // Shifted tiny stubs
        let fn_stub_1 = text.put(0x780, &[0x31, 0xC0, 0xC3]);
        let fn_stub_2 = text.put(0x7C0, &[0x31, 0xC0, 0xC3]);

        let vt_rva =
            rdata.put_rtti_vtable(0x300, DEFAULT_IMAGE_BASE, ".?AVPlayer@game@@", &[fn_rtti]);

        let pdata_entries = vec![
            (fn_brand_new, fn_brand_new + fn_brand_new_len, plain_unwind),
            (fn_callee, fn_callee + fn_callee_len, plain_unwind),
            (fn_wave_target, fn_wave_target + fn_wave_len, plain_unwind),
            (fn_exact_fp, fn_exact_fp + fn_exact_len, plain_unwind),
            (fn_str, fn_str + fn_str_len, plain_unwind),
            (fn_rtti, fn_rtti + fn_rtti_len, plain_unwind),
            (fn_stub_1, fn_stub_1 + 3, plain_unwind),
            (fn_stub_2, fn_stub_2 + 3, plain_unwind),
        ];
        let pdata_size = (pdata_entries.len() * 12) as u32;
        let pdata = build_pdata_blob(pdata_rva, pdata_entries);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, pdata_size)
            .build_file();

        let map = HashMap::from([
            ("brand_new", fn_brand_new),
            ("callee", fn_callee),
            ("wave", fn_wave_target),
            ("exact", fn_exact_fp),
            ("str", fn_str),
            ("rtti", fn_rtti),
            ("stub1", fn_stub_1),
            ("stub2", fn_stub_2),
        ]);
        (bytes, map, vt_rva)
    };

    BuildBFixture {
        old_bytes,
        new_bytes,
        old_rvas,
        new_rvas,
        old_vt_rva,
        new_vt_rva,
    }
}

#[test]
fn match_builds_migrates_shifted_and_modified_functions_with_zero_mismatches() {
    let fx = build_shift_and_wave_fixture();
    let old_sha = sha256_hex(&fx.old_bytes);
    let new_sha = sha256_hex(&fx.new_bytes);
    let old_img = PeImage::from_file_bytes(&fx.old_bytes).unwrap();
    let new_img = PeImage::from_file_bytes(&fx.new_bytes).unwrap();

    let report = match_builds(&old_img, &old_sha, &new_img, &new_sha).unwrap();
    assert_eq!(report.schema, MATCH_REPORT_SCHEMA);
    assert_eq!(report.counts.old_functions, 8);
    assert_eq!(report.counts.new_functions, 8);
    assert_eq!(report.counts.matched_total, 5);
    assert_eq!(report.counts.matched_rtti_slot, 1);
    assert_eq!(report.counts.matched_strings, 2);
    assert_eq!(report.counts.matched_fingerprint, 1);
    assert_eq!(report.counts.matched_callgraph_wave, 1);
    assert_eq!(report.counts.ambiguous, 2);
    assert_eq!(report.counts.unmatched, 1);
    assert_eq!(report.counts.match_rate_bps, 6250);

    let entry_for = |name: &str| {
        let old_rva = fx.old_rvas[name];
        report
            .matches
            .iter()
            .find(|m| m.old_rva == old_rva)
            .expect("entry present")
    };

    for matched_name in ["rtti", "str", "callee", "wave", "exact"] {
        let e = entry_for(matched_name);
        assert_eq!(
            e.new_rva,
            Some(fx.new_rvas[matched_name]),
            "zero silent mismatches expected for '{matched_name}'"
        );
    }
    assert_eq!(entry_for("rtti").reason, MatchReason::ExactRttiSlot);
    assert_eq!(entry_for("str").reason, MatchReason::UniqueStrings);
    assert_eq!(entry_for("callee").reason, MatchReason::UniqueStrings);
    assert_eq!(entry_for("wave").reason, MatchReason::CallGraphWave);
    assert_eq!(entry_for("exact").reason, MatchReason::ExactFingerprint);

    // Removed function must stay unmatched; identical tiny stubs must stay ambiguous.
    assert_eq!(entry_for("removed").new_rva, None);
    assert_eq!(entry_for("removed").reason, MatchReason::Unmatched);
    assert_eq!(entry_for("stub1").new_rva, None);
    assert_eq!(entry_for("stub1").reason, MatchReason::Ambiguous);
    assert_eq!(entry_for("stub2").new_rva, None);
    assert_eq!(entry_for("stub2").reason, MatchReason::Ambiguous);

    // AddressDb migration preserves IDs, quarantines removed/ambiguous IDs, assigns new ID.
    let old_db = build_address_db(&old_img, &old_sha).unwrap();
    let old_id_of = |name: &str| {
        let rva = fx.old_rvas[name];
        old_db
            .functions
            .iter()
            .find(|f| f.rva == rva)
            .expect("old function id")
            .id
    };
    let old_vt_id = old_db
        .vtables
        .iter()
        .find(|v| v.rva == fx.old_vt_rva)
        .expect("old vtable")
        .id;

    let (new_db, mig_report) =
        migrate_address_db_with_old_image(&old_db, &old_img, &new_img, &new_sha).unwrap();
    assert_eq!(new_db.revision, old_db.revision + 1);
    assert_eq!(new_db.build, new_sha);
    assert_eq!(mig_report.counts.matched_total, 5);

    for matched_name in ["rtti", "str", "callee", "wave", "exact"] {
        let preserved_id = old_id_of(matched_name);
        let migrated = new_db
            .functions
            .iter()
            .find(|f| f.id == preserved_id)
            .expect("preserved id");
        assert!(!migrated.quarantined);
        assert_eq!(migrated.rva, fx.new_rvas[matched_name]);
        let r_entry = mig_report
            .matches
            .iter()
            .find(|m| m.old_id == Some(preserved_id))
            .expect("report has old_id");
        assert_eq!(r_entry.new_rva, Some(fx.new_rvas[matched_name]));
    }

    for dead_name in ["removed", "stub1", "stub2"] {
        let q_id = old_id_of(dead_name);
        let q_rec = new_db
            .functions
            .iter()
            .find(|f| f.id == q_id)
            .expect("quarantined id kept");
        assert!(q_rec.quarantined);
        assert_eq!(q_rec.rva, 0);
    }
    assert_eq!(new_db.counts.quarantined_functions, 3);

    let brand_new_rec = new_db
        .functions
        .iter()
        .find(|f| f.rva == fx.new_rvas["brand_new"])
        .expect("brand new function assigned");
    assert!(brand_new_rec.id >= old_db.next_id);
    assert!(!brand_new_rec.quarantined);

    let migrated_vt = new_db
        .vtables
        .iter()
        .find(|v| v.id == old_vt_id)
        .expect("vtable id preserved");
    assert!(!migrated_vt.quarantined);
    assert_eq!(migrated_vt.rva, fx.new_vt_rva);

    let rt = export_runtime_table(&new_db, None).unwrap();
    let res = rt.resolve(&new_sha, &new_img);
    for matched_name in ["rtti", "str", "callee", "wave", "exact"] {
        let id = old_id_of(matched_name);
        assert_eq!(
            res.rva(&format!("fn.{id}")),
            Some(Rva(fx.new_rvas[matched_name]))
        );
    }
    assert_eq!(
        res.rva(&format!("fn.{}", brand_new_rec.id)),
        Some(Rva(fx.new_rvas["brand_new"]))
    );
    assert_eq!(
        res.rva(&format!("vt.{old_vt_id}")),
        Some(Rva(fx.new_vt_rva))
    );
    for dead_name in ["removed", "stub1", "stub2"] {
        let q_id = old_id_of(dead_name);
        assert!(res.failed.contains_key(&format!("fn.{q_id}")));
    }
}

#[test]
fn match_builds_handles_chained_cold_chunks_and_icf_flags() {
    let build_variant = |shift: usize| {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut text = Blob::code(text_rva, 0x2000);
        let mut rdata = Blob::data(rdata_rva, 0x1000);

        let plain_unwind = rdata_rva + 0x800;
        rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);
        let chained_unwind = rdata_rva + 0x810;
        rdata.put(0x810, &[0x01 | (0x04 << 3), 0x00, 0x00, 0x00]);

        let s_split = rdata.put_cstr(0x20 + shift, "SplitColdHandlerString");

        // Split function: primary at 0x100+shift, cold chunk at 0x400+shift.
        let cold_rva = text_rva + (0x400 + shift) as u32;
        let split_primary = text.put(0x100 + shift, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x85, 0xC9]);
        let jz_insn = text_rva + (0x107 + shift) as u32;
        let jz_disp = (i64::from(cold_rva) - (i64::from(jz_insn) + 6)) as i32;
        let mut jz = vec![0x0F, 0x84];
        jz.extend_from_slice(&jz_disp.to_le_bytes());
        text.put(0x107 + shift, &jz);
        text.put(
            0x10D + shift,
            &[0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90],
        );
        let split_primary_len = 21u32;

        text.put(0x400 + shift, &[0x90, 0x90]);
        text.put_lea_rcx(0x402 + shift, s_split);
        text.put(
            0x409 + shift,
            &[0xB8, 0x09, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let split_cold_len = 19u32;

        // Shared /OPT:ICF method across two unrelated RTTI classes (>= 16 bytes for unique structural match).
        let fn_icf = text.put(0x200 + shift, &[0x48, 0x83, 0xEC, 0x28]);
        text.put(0x204 + shift, &mov_eax_imm(0x7777_8888));
        text.put(
            0x209 + shift,
            &[0x83, 0xC0, 0x03, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let fn_icf_len = 17u32;

        // Alpha-only slot 1 method. It subtracts where the ICF method adds: a body that
        // differs from another only in its constants is a near-twin, and near-twins never
        // pair by fingerprint.
        let fn_alpha = text.put(0x300 + shift, &[0x48, 0x83, 0xEC, 0x28]);
        text.put(0x304 + shift, &mov_eax_imm(0x9999_AAAA));
        text.put(
            0x309 + shift,
            &[0x83, 0xE8, 0x01, 0x48, 0x83, 0xC4, 0x28, 0xC3],
        );
        let fn_alpha_len = 17u32;

        rdata.put_rtti_vtable(
            0x100,
            DEFAULT_IMAGE_BASE,
            ".?AVAlphaWidget@@",
            &[fn_icf, fn_alpha],
        );
        rdata.put_rtti_vtable(0x240, DEFAULT_IMAGE_BASE, ".?AVBetaDevice@@", &[fn_icf]);

        rdata.put_u32(0x814, split_primary);
        rdata.put_u32(0x818, split_primary + split_primary_len);
        rdata.put_u32(0x81C, plain_unwind);

        let pdata_entries = vec![
            (
                split_primary,
                split_primary + split_primary_len,
                plain_unwind,
            ),
            (fn_icf, fn_icf + fn_icf_len, plain_unwind),
            (fn_alpha, fn_alpha + fn_alpha_len, plain_unwind),
            (cold_rva, cold_rva + split_cold_len, chained_unwind),
        ];
        let pdata_size = (pdata_entries.len() * 12) as u32;
        let pdata = build_pdata_blob(pdata_rva, pdata_entries);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, pdata_size)
            .build_file();

        (bytes, split_primary, fn_icf, fn_alpha)
    };

    let (old_bytes, old_split, old_icf, old_alpha) = build_variant(0);
    let (new_bytes, new_split, new_icf, new_alpha) = build_variant(0x50);
    let old_sha = sha256_hex(&old_bytes);
    let new_sha = sha256_hex(&new_bytes);
    let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    let old_db = build_address_db(&old_img, &old_sha).unwrap();
    assert_eq!(old_db.counts.split_functions, 1);
    assert_eq!(old_db.counts.icf_shared_functions, 1);
    assert_eq!(old_db.counts.vtables, 2);

    let icf_old_rec = old_db.functions.iter().find(|f| f.rva == old_icf).unwrap();
    assert!(icf_old_rec.icf_shared);
    let split_old_rec = old_db
        .functions
        .iter()
        .find(|f| f.rva == old_split)
        .unwrap();
    assert_eq!(split_old_rec.chunk_count, 2);
    let alpha_old_rec = old_db
        .functions
        .iter()
        .find(|f| f.rva == old_alpha)
        .unwrap();

    let old_rt = export_runtime_table(&old_db, None).unwrap();
    let icf_entry = &old_rt.entries[&format!("fn.{}", icf_old_rec.id)];
    assert!(icf_entry.icf_shared);
    assert_ne!(
        icf_entry.hook_mechanism,
        Some(HookPreference::InlinePrologue)
    );

    let (new_db, report) =
        migrate_address_db_with_old_image(&old_db, &old_img, &new_img, &new_sha).unwrap();
    assert_eq!(report.counts.matched_total, 3);
    assert_eq!(new_db.counts.split_functions, 1);
    assert_eq!(new_db.counts.icf_shared_functions, 1);
    assert_eq!(new_db.counts.quarantined_functions, 0);

    let split_new_rec = new_db
        .functions
        .iter()
        .find(|f| f.id == split_old_rec.id)
        .unwrap();
    assert_eq!(split_new_rec.rva, new_split);
    assert_eq!(split_new_rec.chunk_count, 2);

    let icf_new_rec = new_db
        .functions
        .iter()
        .find(|f| f.id == icf_old_rec.id)
        .unwrap();
    assert_eq!(icf_new_rec.rva, new_icf);
    assert!(icf_new_rec.icf_shared);

    let alpha_new_rec = new_db
        .functions
        .iter()
        .find(|f| f.id == alpha_old_rec.id)
        .unwrap();
    assert_eq!(alpha_new_rec.rva, new_alpha);

    let new_rt = export_runtime_table(&new_db, None).unwrap();
    let new_icf_entry = &new_rt.entries[&format!("fn.{}", icf_new_rec.id)];
    assert!(new_icf_entry.icf_shared);
    assert_ne!(
        new_icf_entry.hook_mechanism,
        Some(HookPreference::InlinePrologue)
    );
    let res = new_rt.resolve(&new_sha, &new_img);
    assert!(res.failed.is_empty());
    assert_eq!(
        res.rva(&format!("fn.{}", split_new_rec.id)),
        Some(Rva(new_split))
    );
    assert_eq!(
        res.rva(&format!("fn.{}", icf_new_rec.id)),
        Some(Rva(new_icf))
    );
}

#[test]
fn match_builds_fails_closed_on_callgraph_wave_conflict() {
    // Old has identical sibling callees `twin_a` and `twin_b` called by matched `caller`,
    // while New kept only one copy `only_twin`. Both `twin_a` and `twin_b` tie on `only_twin`
    // and must fail closed as Ambiguous rather than guessing one.
    let build_old = || {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let mut text = Blob::code(text_rva, 0x1000);
        let mut rdata = Blob::data(rdata_rva, 0x400);
        let plain_unwind = rdata_rva + 0x200;
        rdata.put(0x200, &[0x01, 0x04, 0x00, 0x00]);
        let s_caller = rdata.put_cstr(0x10, "ConflictTestCallerAnchor");

        let twin_body = [
            0x48, 0x83, 0xEC, 0x28, 0xB8, 0x42, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ];
        let twin_a = text.put(0x200, &twin_body);
        let twin_b = text.put(0x240, &twin_body);

        let caller = text.put(0x100, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x104, s_caller);
        text.put_call(0x10B, twin_a);
        text.put_call(0x110, twin_b);
        text.put(0x115, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

        let pdata_entries = vec![
            (caller, caller + 26, plain_unwind),
            (twin_a, twin_a + 14, plain_unwind),
            (twin_b, twin_b + 14, plain_unwind),
        ];
        let pdata_size = (pdata_entries.len() * 12) as u32;
        let pdata = build_pdata_blob(pdata_rva, pdata_entries);
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, pdata_size)
            .build_file();
        (bytes, caller, twin_a, twin_b)
    };

    let build_new = || {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let mut text = Blob::code(text_rva, 0x1000);
        let mut rdata = Blob::data(rdata_rva, 0x400);
        let plain_unwind = rdata_rva + 0x200;
        rdata.put(0x200, &[0x01, 0x04, 0x00, 0x00]);
        let s_caller = rdata.put_cstr(0x40, "ConflictTestCallerAnchor");

        let twin_body = [
            0x48, 0x83, 0xEC, 0x28, 0xB8, 0x42, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ];
        let only_twin = text.put(0x300, &twin_body);

        let caller = text.put(0x180, &[0x48, 0x83, 0xEC, 0x28]);
        text.put_lea_rcx(0x184, s_caller);
        text.put_call(0x18B, only_twin);
        text.put(0x190, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);

        let pdata_entries = vec![
            (caller, caller + 21, plain_unwind),
            (only_twin, only_twin + 14, plain_unwind),
        ];
        let pdata_size = (pdata_entries.len() * 12) as u32;
        let pdata = build_pdata_blob(pdata_rva, pdata_entries);
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, pdata_size)
            .build_file();
        (bytes, caller)
    };

    let (old_bytes, old_caller, twin_a, twin_b) = build_old();
    let (new_bytes, new_caller) = build_new();
    let old_sha = sha256_hex(&old_bytes);
    let new_sha = sha256_hex(&new_bytes);
    let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    let report = match_builds(&old_img, &old_sha, &new_img, &new_sha).unwrap();
    assert_eq!(report.counts.matched_total, 1);
    assert_eq!(report.counts.ambiguous, 2);

    let find = |rva| report.matches.iter().find(|m| m.old_rva == rva).unwrap();
    assert_eq!(find(old_caller).new_rva, Some(new_caller));
    assert_eq!(find(twin_a).new_rva, None);
    assert_eq!(find(twin_a).reason, MatchReason::Ambiguous);
    assert_eq!(find(twin_b).new_rva, None);
    assert_eq!(find(twin_b).reason, MatchReason::Ambiguous);
}

#[test]
fn one_repeated_opaque_name_cannot_transfer_a_table_or_slot() {
    // One type happens to keep its spelling while the others change. A lone
    // collision must not recover an otherwise unstable set of names.
    let build = |changed: bool| {
        let mut bytes = sledgehammer_scan::mock_world::MockWorld::new(0, 0).image_file();
        let names: Vec<_> = bytes
            .windows(4)
            .enumerate()
            .filter_map(|(i, w)| (w == b".?AV" || w == b".?AU").then_some(i))
            .collect();
        assert!(names.len() >= 4);
        for (i, start) in names.into_iter().enumerate() {
            let prefix = if changed && i > 0 { b"next" } else { b"base" };
            bytes[start..start + 4].copy_from_slice(prefix);
        }
        bytes
    };
    let (a, b) = (build(false), build(true));
    let (old, new) = (
        PeImage::from_file_bytes(&a).unwrap(),
        PeImage::from_file_bytes(&b).unwrap(),
    );
    let (a_sha, b_sha) = (sha256_hex(&a), sha256_hex(&b));
    let db = build_address_db(&old, &a_sha).unwrap();
    let fresh = build_address_db(&new, &b_sha).unwrap();
    assert!(db
        .vtables
        .iter()
        .any(|t| fresh.vtables.iter().any(|n| n.class_hash == t.class_hash)));
    let direct = match_builds(&old, &a_sha, &new, &b_sha).unwrap();
    let (migrated, mut report) =
        migrate_address_db_with_old_image(&db, &old, &new, &b_sha).unwrap();
    for row in &mut report.matches {
        row.old_id = None;
    }
    assert_eq!(report, direct);
    let (without, sparse_report) = migrate_address_db(&db, &new, &b_sha).unwrap();
    assert_eq!(report.counts.matched_rtti_slot, 0);
    assert_eq!(sparse_report.counts.matched_rtti_slot, 0);
    for result in [migrated, without] {
        for table in &db.vtables {
            let previous = result.vtables.iter().find(|n| n.id == table.id).unwrap();
            assert!(previous.quarantined && previous.rva == 0);
        }
        assert_eq!(
            result.vtables.iter().filter(|n| !n.quarantined).count(),
            fresh.vtables.len()
        );
    }
    // Stable opaque names across the image pair can still identify the same tables.
    let (stable, _) = migrate_address_db_with_old_image(&db, &old, &old, &a_sha).unwrap();
    assert_eq!(stable.vtables, db.vtables);
}

#[test]
fn matching_dispatchers_needs_callee_evidence_before_ids_move() {
    // The dispatcher keeps its normalized instructions even when the callees
    // change. Their short bodies cannot seed the exact pass on their own.
    let build = |shift: usize, constants: [u32; 3]| {
        let mut text = Blob::code(section_rva(0), 0x1000);
        let mut rdata = Blob::data(section_rva(1), 0x400);
        let unwind = rdata.put(0x100, &[1, 4, 0, 0]);
        let at = 0x100 + shift;
        let dispatch = text.put(at, &[0x48, 0x83, 0xEC, 0x28]);
        let mut entries = vec![(dispatch, dispatch + 24, unwind)];
        for (i, constant) in constants.into_iter().enumerate() {
            let helper_at = 0x400 + 0x20 * i;
            let helper = text.put(helper_at, &mov_eax_imm(constant));
            text.put(helper_at + 5, &[0xC3]);
            text.put_call(at + 4 + i * 5, helper);
            entries.push((helper, helper + 6, unwind));
        }
        text.put(at + 19, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        let pdata = build_pdata_blob(section_rva(2), entries);
        let size = pdata.bytes.len() as u32;
        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_DATA, pdata.bytes)
            .data_directory(3, section_rva(2), size)
            .build_file();
        (bytes, dispatch)
    };
    let (old, start) = build(0, [11, 22, 33]);
    let old_img = PeImage::from_file_bytes(&old).unwrap();
    let old_db = build_address_db(&old_img, &sha256_hex(&old)).unwrap();
    let id = old_db.functions.iter().find(|f| f.rva == start).unwrap().id;
    let (same, _) = migrate_address_db(&old_db, &old_img, &old_db.build).unwrap();
    assert!(same.functions.iter().any(|f| f.id == id && f.rva == start));

    for (constants, should_move) in [([22, 11, 44], true), ([44, 55, 33], false)] {
        let (new, dest) = build(0x80, constants);
        let new_img = PeImage::from_file_bytes(&new).unwrap();
        let sha = sha256_hex(&new);
        for (with_image, (db, report)) in [
            (
                true,
                migrate_address_db_with_old_image(&old_db, &old_img, &new_img, &sha).unwrap(),
            ),
            (false, migrate_address_db(&old_db, &new_img, &sha).unwrap()),
        ] {
            let entry = report
                .matches
                .iter()
                .find(|m| m.old_id == Some(id))
                .unwrap();
            let carried = db.functions.iter().find(|f| f.id == id).unwrap();
            let assigned = db.functions.iter().find(|f| f.rva == dest).unwrap();
            if with_image && should_move {
                assert_eq!(entry.reason, MatchReason::ExactFingerprint);
                assert_eq!(entry.new_rva, Some(dest));
                assert_eq!(assigned.id, id);
            } else {
                assert_eq!(entry.reason, MatchReason::Ambiguous);
                assert_eq!(entry.new_rva, None);
                assert!(carried.quarantined && carried.rva == 0);
                assert!(assigned.id >= old_db.next_id);
            }
        }
    }
}

#[test]
fn match_builds_handles_registry_entries_and_db_only_migration() {
    let build_variant = |shift: usize, reverse_order: bool| {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut text = Blob::code(text_rva, 0x1000);
        let mut rdata = Blob::data(rdata_rva, 0x1000);

        let plain_unwind = rdata_rva + 0x800;
        rdata.put(0x800, &[0x01, 0x04, 0x00, 0x00]);

        // 8 identical tiny stubs (< 16 bytes) distinguishable ONLY via registry entries.
        let mut fns = Vec::new();
        let mut pdata_entries = Vec::new();
        for i in 0..8usize {
            let slot = if reverse_order { 7 - i } else { i };
            // A handler long enough to tell apart: the registry pass leaves bodies
            // under 16 bytes alone, since the linker folds such accessors together.
            let at = 0x100 + shift + slot * 0x20;
            let rva = text.put(at, &[0x48, 0x83, 0xEC, 0x28]);
            text.put(at + 4, &mov_eax_imm(0x100 + i as u32));
            text.put(at + 9, &[0x83, 0xC0, 0x01, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
            fns.push(rva);
            pdata_entries.push((rva, rva + 17, plain_unwind));

            let name_rva = rdata.put_cstr(0x20 + i * 0x20, &format!("REG_NATIVE_{i}"));
            rdata.put_u64(0x400 + i * 16, DEFAULT_IMAGE_BASE + u64::from(name_rva));
            rdata.put_u64(0x408 + i * 16, DEFAULT_IMAGE_BASE + u64::from(rva));
        }

        let pdata_size = (pdata_entries.len() * 12) as u32;
        let pdata = build_pdata_blob(pdata_rva, pdata_entries);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, pdata_size)
            .build_file();
        (bytes, fns)
    };

    let (old_bytes, old_fns) = build_variant(0, false);
    let (new_bytes, new_fns) = build_variant(0x40, true);
    let old_sha = sha256_hex(&old_bytes);
    let new_sha = sha256_hex(&new_bytes);
    let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    let old_db = build_address_db(&old_img, &old_sha).unwrap();
    assert_eq!(old_db.counts.registry_named_functions, 8);
    let json = serde_json::to_string(&old_db).unwrap();
    assert!(!json.contains("REG_NATIVE_"));

    let (new_db, report) = migrate_address_db(&old_db, &new_img, &new_sha).unwrap();
    assert_eq!(report.counts.matched_total, 8);
    assert_eq!(report.counts.matched_registry, 8);
    assert_eq!(report.counts.match_rate_bps, 10_000);
    assert_eq!(new_db.counts.quarantined_functions, 0);

    for i in 0..8usize {
        let old_id = old_db
            .functions
            .iter()
            .find(|f| f.rva == old_fns[i])
            .unwrap()
            .id;
        let migrated = new_db.functions.iter().find(|f| f.id == old_id).unwrap();
        assert_eq!(migrated.rva, new_fns[i]);
        let entry = report
            .matches
            .iter()
            .find(|m| m.old_rva == old_fns[i])
            .unwrap();
        assert_eq!(entry.reason, MatchReason::ExactRegistry);
        assert_eq!(entry.new_rva, Some(new_fns[i]));
        assert_eq!(entry.old_id, Some(old_id));
    }
}
