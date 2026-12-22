use std::fs;

use serde_json::json;
use sha2::{Digest, Sha256};
use sledgehammer_discover::naming::Evidence;
use sledgehammer_recorder::protocol::{Access, AccessForm, WatchKind};
use sledgehammer_recorder::watch_promote::{
    promote_recorded_hit, promote_watchpoint_hit, RecordedHit, WatchpointObservation,
    WatchpointObservationBatch, WATCHPOINT_OBSERVATION_SCHEMA,
};
use sledgehammer_scan::{PeImage, Rva, Signature};

const SECTION_STRIDE: u32 = 0x1_0000;
const IMAGE_BASE: u64 = 0x1_4000_0000;
const FILE_ALIGN: usize = 0x200;
const HEADERS_SIZE: usize = 0x400;
const E_LFANEW: usize = 0x80;
const OPTIONAL_HEADER_SIZE: usize = 0xF0;

const SCN_CODE: u32 = 0x6000_0020;
const SCN_RDATA: u32 = 0x4000_0040;
const SCN_DATA: u32 = 0xC000_0040;

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn align_up(value: usize, align: usize) -> usize {
    value.div_ceil(align) * align
}

struct SyntheticPe {
    bytes: Vec<u8>,
    sha256: String,
    fn_read_health: u32,
    insn_read_health: u32,
    fn_write_stamina: u32,
    insn_write_stamina: u32,
    fn_prefixed_qword: u32,
    insn_prefixed_qword: u32,
    insn_rip_global: u32,
    insn_neg_disp: u32,
    out_of_pdata_insn: u32,
    fn_leaf: u32,
    insn_leaf: u32,
    rdata_rva: u32,
    insn_indexed: u32,
}

fn build_synthetic_pe(qword_disp_override: Option<u8>) -> SyntheticPe {
    let text_rva = 0x1000u32;
    let rdata_rva = text_rva + SECTION_STRIDE;
    let data_rva = rdata_rva + SECTION_STRIDE;
    let pdata_rva = data_rva + SECTION_STRIDE;

    let mut text = vec![0xCCu8; 0x1000];
    let mut rdata = vec![0u8; 0x1000];
    let data = vec![0u8; 0x200];

    // Minimal UNWIND_INFO (version 1, no flags, no codes) at rdata+0x100.
    rdata[0x100..0x104].copy_from_slice(&[0x01, 0x04, 0x00, 0x00]);
    let unwind_rva = rdata_rva + 0x100;

    let mut pdata_entries: Vec<(u32, u32)> = Vec::new();
    let mut put_text = |off: usize, bytes: &[u8]| -> u32 {
        text[off..off + bytes.len()].copy_from_slice(bytes);
        text_rva + off as u32
    };

    // Function 1: `mov eax, [rcx + 0x130]; ret`
    let fn_read_health = put_text(0x100, &[0x8B, 0x81, 0x30, 0x01, 0x00, 0x00, 0xC3]);
    let insn_read_health = fn_read_health;
    pdata_entries.push((fn_read_health, fn_read_health + 7));

    // Function 2: `mov [rdx + 0x48], r8d; ret`
    let fn_write_stamina = put_text(0x200, &[0x44, 0x89, 0x42, 0x48, 0xC3]);
    let insn_write_stamina = fn_write_stamina;
    pdata_entries.push((fn_write_stamina, fn_write_stamina + 5));

    // Function 3: multi-instruction prologue + RIP-rel load + `mov rcx, [rbx + disp] ; add rsp, 0x28; ret`
    // Prologue: `48 83 EC 28` (sub rsp, 0x28), `48 8B 05 disp32` (mov rax, [rip+global]),
    // then either `48 8B 8B 80 02 00 00` (+0x280) or `48 8B 4B <disp8>` (disp8 shift test).
    let fn_prefixed_qword = text_rva + 0x300;
    let mut cur = 0x300usize;
    put_text(cur, &[0x48, 0x83, 0xEC, 0x28]);
    cur += 4;
    let global_rva = data_rva + 0x40;
    let mov_rip_rva = text_rva + cur as u32;
    let rel_global = i64::from(global_rva) - (i64::from(mov_rip_rva) + 7);
    let mut rip_insn = vec![0x48, 0x8B, 0x05];
    rip_insn.extend_from_slice(&(rel_global as i32).to_le_bytes());
    put_text(cur, &rip_insn);
    cur += 7;
    let insn_prefixed_qword = text_rva + cur as u32;
    if let Some(d8) = qword_disp_override {
        put_text(cur, &[0x48, 0x8B, 0x4B, d8]);
        cur += 4;
    } else {
        put_text(cur, &[0x48, 0x8B, 0x8B, 0x80, 0x02, 0x00, 0x00]);
        cur += 7;
    }
    put_text(cur, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    cur += 5;
    pdata_entries.push((fn_prefixed_qword, text_rva + cur as u32));

    // Function 4: RIP-relative memory operand inside `.pdata` (`mov rax, [rip+global]; ret`)
    let fn_rip_global = text_rva + 0x400;
    let insn_rip_global = fn_rip_global;
    let rel_g4 = i64::from(global_rva) - (i64::from(insn_rip_global) + 7);
    let mut rip_fn = vec![0x48, 0x8B, 0x05];
    rip_fn.extend_from_slice(&(rel_g4 as i32).to_le_bytes());
    rip_fn.push(0xC3);
    put_text(0x400, &rip_fn);
    pdata_entries.push((fn_rip_global, fn_rip_global + rip_fn.len() as u32));

    // Function 5: Negative displacement (`mov eax, [rcx - 0x10]; ret`)
    let fn_neg_disp = put_text(0x500, &[0x8B, 0x41, 0xF0, 0xC3]);
    let insn_neg_disp = fn_neg_disp;
    pdata_entries.push((fn_neg_disp, fn_neg_disp + 4));

    // Function 6: indexed operand (`mov eax, [rcx + rax*8 + 0x10]; ret`)
    let insn_indexed = put_text(0x700, &[0x8B, 0x44, 0xC1, 0x10, 0xC3]);
    pdata_entries.push((insn_indexed, insn_indexed + 5));

    // Out-of-pdata instruction at text+0x600 (no RUNTIME_FUNCTION covers it)
    // and it calls, so it is no leaf function either.
    let out_of_pdata_insn = put_text(0x600, &[0x8B, 0x41, 0x20, 0xFF, 0xD0, 0xC3]);

    // A leaf function, which has no `.pdata` entry, with another right after it: `test
    // edx,edx; je +8; movss [rcx+1A0h],xmm1; ret`.
    let fn_leaf = put_text(
        0x640,
        &[
            0x85, 0xD2, 0x74, 0x08, 0xF3, 0x0F, 0x11, 0x89, 0xA0, 0x01, 0x00, 0x00, 0xC3,
        ],
    );
    let insn_leaf = fn_leaf + 4;
    put_text(0x650, &[0x33, 0xC0, 0xC3]);

    let pdata_size = (pdata_entries.len() * 12) as u32;
    let mut pdata = vec![0u8; pdata_size as usize];
    for (i, (begin, end)) in pdata_entries.iter().enumerate() {
        pdata[i * 12..i * 12 + 4].copy_from_slice(&begin.to_le_bytes());
        pdata[i * 12 + 4..i * 12 + 8].copy_from_slice(&end.to_le_bytes());
        pdata[i * 12 + 8..i * 12 + 12].copy_from_slice(&unwind_rva.to_le_bytes());
    }

    let sections = [
        (".text", SCN_CODE, text_rva, text),
        (".rdata", SCN_RDATA, rdata_rva, rdata),
        (".data", SCN_DATA, data_rva, data),
        (".pdata", SCN_RDATA, pdata_rva, pdata),
    ];

    let mut raw_offsets = Vec::new();
    let mut cursor = HEADERS_SIZE;
    for (_, _, _, data) in &sections {
        raw_offsets.push(cursor);
        cursor += align_up(data.len(), FILE_ALIGN);
    }

    let mut out = vec![0u8; cursor];
    let put16 =
        |buf: &mut [u8], at: usize, v: u16| buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |buf: &mut [u8], at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_le_bytes());

    put16(&mut out, 0, 0x5A4D);
    put32(&mut out, 0x3C, E_LFANEW as u32);
    put32(&mut out, E_LFANEW, 0x0000_4550);
    let fh = E_LFANEW + 4;
    put16(&mut out, fh, 0x8664);
    put16(&mut out, fh + 2, sections.len() as u16);
    put16(&mut out, fh + 16, OPTIONAL_HEADER_SIZE as u16);
    put16(&mut out, fh + 18, 0x0022);

    let oh = fh + 20;
    put16(&mut out, oh, 0x020B);
    out[oh + 24..oh + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    put32(&mut out, oh + 32, SECTION_STRIDE);
    put32(&mut out, oh + 36, FILE_ALIGN as u32);
    put32(
        &mut out,
        oh + 56,
        text_rva + sections.len() as u32 * SECTION_STRIDE,
    );
    put32(&mut out, oh + 60, HEADERS_SIZE as u32);
    put32(&mut out, oh + 108, 16);
    put32(&mut out, oh + 112 + 3 * 8, pdata_rva);
    put32(&mut out, oh + 116 + 3 * 8, pdata_size);

    let table = oh + OPTIONAL_HEADER_SIZE;
    for (i, (name, chars, rva, data)) in sections.iter().enumerate() {
        let at = table + i * 40;
        out[at..at + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut out, at + 8, data.len() as u32);
        put32(&mut out, at + 12, *rva);
        put32(&mut out, at + 16, align_up(data.len(), FILE_ALIGN) as u32);
        put32(&mut out, at + 20, raw_offsets[i] as u32);
        put32(&mut out, at + 36, *chars);
        out[raw_offsets[i]..raw_offsets[i] + data.len()].copy_from_slice(data);
    }

    let sha256 = sha256_hex(&out);
    SyntheticPe {
        bytes: out,
        sha256,
        fn_read_health,
        insn_read_health,
        fn_write_stamina,
        insn_write_stamina,
        fn_prefixed_qword,
        insn_prefixed_qword,
        insn_rip_global,
        insn_neg_disp,
        out_of_pdata_insn,
        fn_leaf,
        insn_leaf,
        rdata_rva,
        insn_indexed,
    }
}

#[test]
fn promotes_field_read_and_write_to_field_insn_and_persists_batch() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();

    let obs_health = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "player.health",
        Some("cap.player"),
        pe.insn_read_health,
        "read",
        3,
    )
    .expect("promote mov eax, [rcx + 0x130]");

    assert_eq!(obs_health.id, "player.health");
    assert_eq!(obs_health.domain.as_deref(), Some("cap.player"));
    assert_eq!(obs_health.fn_rva, pe.fn_read_health);
    assert_eq!(obs_health.insn_rva, pe.insn_read_health);
    assert_eq!(obs_health.offset, 0x130);
    assert_eq!(obs_health.width, 4);
    assert_eq!(obs_health.access, "read");
    assert_eq!(obs_health.hit_count, 3);
    assert!(matches!(obs_health.signature, Signature::FieldInsn { .. }));
    assert_eq!(obs_health.signature.resolve(&image), Ok(Rva(0x130)));

    let obs_stamina = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "player.stamina",
        None,
        pe.insn_write_stamina,
        "write",
        5,
    )
    .expect("promote mov [rdx + 0x48], r8d");

    assert_eq!(obs_stamina.fn_rva, pe.fn_write_stamina);
    assert_eq!(obs_stamina.offset, 0x48);
    assert_eq!(obs_stamina.width, 4);
    assert!(matches!(obs_stamina.signature, Signature::FieldInsn { .. }));
    assert_eq!(obs_stamina.signature.resolve(&image), Ok(Rva(0x48)));

    // Pre-site prefixed function: width == 8, insn_index == 2, and survives disp32 -> disp8 shift!
    let obs_qword = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "player.ptr",
        Some("cap.player"),
        pe.insn_prefixed_qword,
        "access",
        2,
    )
    .expect("promote prefixed mov rcx, [rbx + 0x280]");
    assert_eq!(obs_qword.fn_rva, pe.fn_prefixed_qword);
    assert_eq!(obs_qword.offset, 0x280);
    assert_eq!(obs_qword.width, 8);
    assert_eq!(obs_qword.signature.resolve(&image), Ok(Rva(0x280)));

    let shifted_pe = build_synthetic_pe(Some(0x40));
    let shifted_image = PeImage::from_file_bytes(&shifted_pe.bytes).unwrap();
    assert_eq!(
        obs_qword.signature.resolve(&shifted_image),
        Ok(Rva(0x40)),
        "pre-site FieldInsn must survive disp32 -> disp8 shift"
    );

    // Batch round-trip, deduplication by id, atomic save, and deny_unknown_fields.
    let dir = std::env::temp_dir().join(format!("sh-watch-promote-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let batch_path = dir.join("watchpoints.json");

    let mut batch = WatchpointObservationBatch::load_or_new(&batch_path, &pe.sha256).unwrap();
    assert_eq!(batch.schema, WATCHPOINT_OBSERVATION_SCHEMA);
    assert!(batch.observations.is_empty());

    batch.upsert(obs_health.clone());
    batch.upsert(obs_stamina);
    batch.upsert(WatchpointObservation {
        hit_count: 9,
        ..obs_health.clone()
    });
    batch.upsert(WatchpointObservation {
        hit_count: 4,
        ..obs_health
    });
    assert_eq!(batch.observations.len(), 2);
    let health = batch
        .observations
        .iter()
        .find(|o| o.id == "player.health")
        .unwrap();
    assert_eq!(health.hit_count, 9, "upsert must keep highest hit_count");

    batch.save(&batch_path).unwrap();
    let reloaded = WatchpointObservationBatch::load_or_new(&batch_path, &pe.sha256).unwrap();
    assert_eq!(reloaded, batch);

    let json_text = fs::read_to_string(&batch_path).unwrap();
    let mut raw: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    raw.as_object_mut()
        .unwrap()
        .insert("extra_batch_field".to_owned(), json!(1));
    assert!(
        serde_json::from_value::<WatchpointObservationBatch>(raw).is_err(),
        "WatchpointObservationBatch must reject unknown fields"
    );

    let mut raw_obs: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    raw_obs["observations"][0]
        .as_object_mut()
        .unwrap()
        .insert("extra_obs_field".to_owned(), json!(true));
    assert!(
        serde_json::from_value::<WatchpointObservationBatch>(raw_obs).is_err(),
        "WatchpointObservation must reject unknown fields"
    );

    // Wrong build SHA-256 fails closed on load_or_new.
    let other_sha = "0".repeat(64);
    assert!(WatchpointObservationBatch::load_or_new(&batch_path, &other_sha).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fails_closed_on_out_of_function_rip_relative_and_invalid_inputs() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();

    // Out-of-function (not in .pdata).
    let err = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "bad.outside",
        None,
        pe.out_of_pdata_insn,
        "read",
        1,
    )
    .unwrap_err();
    assert!(
        err.contains(".pdata"),
        "expected .pdata error for out-of-function RVA, got: {err}"
    );

    // Misaligned RVA inside a valid .pdata function.
    let err = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "bad.misaligned",
        None,
        pe.insn_read_health + 1,
        "read",
        1,
    )
    .unwrap_err();
    assert!(
        err.contains("boundary"),
        "expected boundary error for misaligned insn_rva, got: {err}"
    );

    // RIP-relative instruction inside a valid .pdata function.
    let err = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "bad.rip",
        None,
        pe.insn_rip_global,
        "read",
        1,
    )
    .unwrap_err();
    assert!(
        err.contains("RIP-relative"),
        "expected RIP-relative error, got: {err}"
    );

    // Negative displacement.
    let err = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "bad.neg",
        None,
        pe.insn_neg_disp,
        "read",
        1,
    )
    .unwrap_err();
    assert!(
        err.contains("displacement"),
        "expected displacement error for negative disp, got: {err}"
    );

    // Non-code section.
    assert!(promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "bad.rdata",
        None,
        pe.rdata_rva,
        "read",
        1,
    )
    .is_err());

    // Invalid metadata inputs.
    assert!(promote_watchpoint_hit(
        &image,
        "not-a-sha",
        "player.health",
        None,
        pe.insn_read_health,
        "read",
        1,
    )
    .is_err());
    assert!(
        promote_watchpoint_hit(&image, &pe.sha256, "", None, pe.insn_read_health, "read", 1,)
            .is_err()
    );
    assert!(promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "player.health",
        Some("BAD DOMAIN!"),
        pe.insn_read_health,
        "read",
        1,
    )
    .is_err());
    assert!(promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "player.health",
        None,
        pe.insn_read_health,
        "write",
        0,
    )
    .is_err());
    assert!(promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "player.health",
        None,
        pe.insn_read_health,
        "execute",
        1,
    )
    .is_err());
}

#[test]
fn indexed_operand_is_not_a_field() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();
    let err = promote_watchpoint_hit(
        &image,
        &pe.sha256,
        "entity.slot",
        None,
        pe.insn_indexed,
        "write",
        1,
    )
    .unwrap_err();
    assert!(err.contains("indexes an array"), "{err}");
}

const OBJ: u64 = 0x2_0000_1000;

/// What the game reports for `mov eax, [rcx + 0x130]` reading an object at `OBJ`.
fn health_hit(pe: &SyntheticPe) -> RecordedHit {
    RecordedHit {
        watched_addr: OBJ + 0x130,
        watched_len: 4,
        kind: WatchKind::Access,
        count: 5,
        access: Access {
            insn_rva: pe.insn_read_health,
            text: "mov eax,[rcx+130h]".to_owned(),
            form: AccessForm::Field,
            base: Some(("rcx".to_owned(), OBJ)),
            index: None,
            scale: 1,
            offset: 0x130,
            global_rva: None,
            class: Some(".?AVPlayer@game@@".to_owned()),
            vtable_rva: Some(0x2_0000),
        },
        session: Some("4242:0x140000000".to_owned()),
    }
}

#[test]
fn a_recorded_field_hit_promotes_with_an_ai_proposed_label() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();
    let obs =
        promote_recorded_hit(&image, &pe.sha256, "player.health", None, &health_hit(&pe)).unwrap();
    assert_eq!(obs.offset, 0x130);
    assert_eq!(obs.width, 4);
    assert_eq!(obs.access, "access");
    assert_eq!(obs.hit_count, 5);
    assert_eq!(obs.watched_len, Some(4));
    assert_eq!(obs.owner_class.as_deref(), Some(".?AVPlayer@game@@"));
    assert_eq!(obs.owner_vtable_rva, Some(0x2_0000));
    assert_eq!(obs.sessions, 1);
    assert_eq!(obs.session_ids, vec!["4242:0x140000000".to_owned()]);
    assert_eq!(obs.label_evidence, Evidence::AiProposed);
    assert!(obs.label_reason.is_none());
    let json = serde_json::to_string(&obs).unwrap();
    assert!(!json.contains("verified"), "{json}");
}

/// Cyberpunk 2077's health is written by a leaf function (2026-12-22).
#[test]
fn a_field_write_in_a_leaf_function_promotes() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();
    let promote =
        |insn| promote_watchpoint_hit(&image, &pe.sha256, "player.health", None, insn, "write", 2);
    let obs = promote(pe.insn_leaf).unwrap();
    assert_eq!(obs.fn_rva, pe.fn_leaf);
    assert_eq!((obs.offset, obs.width), (0x1A0, 4));
    assert_eq!(obs.signature.resolve(&image), Ok(Rva(0x1A0)));
    // Not an instruction of it, padding, and the leaf after it, which writes nothing.
    for wrong in [pe.insn_leaf + 1, pe.fn_leaf + 13, pe.fn_leaf + 16] {
        assert!(promote(wrong).is_err(), "{wrong:#x}");
    }
}

#[test]
fn promotion_refuses_an_overlapping_wider_access() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();

    // The watch is on +0x134; the 4-byte read at +0x130 touches different bytes.
    let mut hit = health_hit(&pe);
    hit.watched_addr = OBJ + 0x134;
    let err = promote_recorded_hit(&image, &pe.sha256, "player.health", None, &hit).unwrap_err();
    assert!(err.contains("another field"), "{err}");

    // Same start, but the watch covers 2 bytes of a 4-byte access.
    let mut hit = health_hit(&pe);
    hit.watched_len = 2;
    let err = promote_recorded_hit(&image, &pe.sha256, "player.health", None, &hit).unwrap_err();
    assert!(
        err.contains("accesses 4 bytes and the watch covers 2"),
        "{err}"
    );
}

#[test]
fn promotion_refuses_array_and_global_hits() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();

    let mut array = health_hit(&pe);
    array.access.form = AccessForm::Array;
    array.access.index = Some(("rax".to_owned(), 3));
    array.access.scale = 8;
    let err = promote_recorded_hit(&image, &pe.sha256, "x", None, &array).unwrap_err();
    assert!(err.contains("array"), "{err}");

    let mut global = health_hit(&pe);
    global.access.form = AccessForm::Global;
    global.access.base = None;
    global.access.global_rva = Some(0x3_0040);
    let err = promote_recorded_hit(&image, &pe.sha256, "x", None, &global).unwrap_err();
    assert!(err.contains("global"), "{err}");

    // A form that says field but carries an index register is refused too.
    let mut sneaky = health_hit(&pe);
    sneaky.access.index = Some(("rax".to_owned(), 0));
    assert!(promote_recorded_hit(&image, &pe.sha256, "x", None, &sneaky).is_err());
}

#[test]
fn promotion_refuses_when_disk_and_memory_disagree() {
    let pe = build_synthetic_pe(None);
    let image = PeImage::from_file_bytes(&pe.bytes).unwrap();

    // The game ran [rdx + 0x130]; the file has [rcx + 0x130].
    let mut reg = health_hit(&pe);
    reg.access.base = Some(("rdx".to_owned(), OBJ));
    let err = promote_recorded_hit(&image, &pe.sha256, "player.health", None, &reg).unwrap_err();
    assert!(err.contains("protected build"), "{err}");

    // The game ran [rcx + 0x138] at that address; the file has +0x130.
    let mut disp = health_hit(&pe);
    disp.access.offset = 0x138;
    disp.access.base = Some(("rcx".to_owned(), OBJ - 8));
    let err = promote_recorded_hit(&image, &pe.sha256, "player.health", None, &disp).unwrap_err();
    assert!(err.contains("protected build"), "{err}");
}
