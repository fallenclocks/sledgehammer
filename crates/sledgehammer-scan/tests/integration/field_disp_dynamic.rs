//! Dynamic instruction-decoded `FieldInsn` locator tests.

use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_RDATA,
};
use sledgehammer_scan::{
    resolve, AnchorTable, PeImage, ResolveOptions, ResolvedSource, Rva, SigError, Signature,
    TargetKind, MAX_FIELD_OFFSET,
};

const SHA_UNKNOWN: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn encode_mov_eax_rcx(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x8B, 0x01],
        1..=0x7F => vec![0x8B, 0x41, disp as u8],
        _ => {
            let mut v = vec![0x8B, 0x81];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_mov_ebx_rcx(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x8B, 0x19],
        1..=0x7F => vec![0x8B, 0x59, disp as u8],
        _ => {
            let mut v = vec![0x8B, 0x99];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_mov_rdx_eax(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x89, 0x02],
        1..=0x7F => vec![0x89, 0x42, disp as u8],
        _ => {
            let mut v = vec![0x89, 0x82];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_sse_rcx(opcode: u8, disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0xF3, 0x0F, opcode, 0x01],
        1..=0x7F => vec![0xF3, 0x0F, opcode, 0x41, disp as u8],
        _ => {
            let mut v = vec![0xF3, 0x0F, opcode, 0x81];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_mov_eax_r12(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x41, 0x8B, 0x04, 0x24],
        1..=0x7F => vec![0x41, 0x8B, 0x44, 0x24, disp as u8],
        _ => {
            let mut v = vec![0x41, 0x8B, 0x84, 0x24];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn encode_mov_eax_sib(disp: u32) -> Vec<u8> {
    match disp {
        0 => vec![0x8B, 0x04, 0x81],
        1..=0x7F => vec![0x8B, 0x44, 0x81, disp as u8],
        _ => {
            let mut v = vec![0x8B, 0x84, 0x81];
            v.extend_from_slice(&disp.to_le_bytes());
            v
        }
    }
}

fn build_shift_image(earlier_disp: u32, target_disp: u32, writer_disp: u32) -> Vec<u8> {
    let mut text = Blob::code(section_rva(0), 0x2000);
    let mut rdata = Blob::data(section_rva(1), 0x1000);

    let tick_str = rdata.put_cstr(0x10, "ActorTick");

    // Function 1 (at 0x100, vtable slot 0):
    //   mov [rsp+8], rbx           (5 bytes: 48 89 5C 24 08)
    //   mov ebx, [rcx+earlier]     (3 or 6 bytes)
    //   mov eax, [rcx+target]      (2, 3, or 6 bytes)
    //   ret
    let mut fn1 = vec![0x48, 0x89, 0x5C, 0x24, 0x08];
    fn1.extend_from_slice(&encode_mov_ebx_rcx(earlier_disp));
    fn1.extend_from_slice(&encode_mov_eax_rcx(target_disp));
    fn1.push(0xC3);
    let fn1_rva = text.put(0x100, &fn1);

    rdata.put_rtti_vtable(0x100, DEFAULT_IMAGE_BASE, ".?AVActor@@", &[fn1_rva]);

    // Function 2 (at 0x300, string ref):
    //   lea rcx, [rip+"ActorTick"] (7 bytes)
    //   mov ebx, [rcx+earlier]     (3 or 6 bytes)
    //   movss xmm0, [rcx+target]   (4, 5, or 8 bytes)
    //   addss xmm0, [rcx+target]   (4, 5, or 8 bytes)
    //   ret
    text.put_lea_rcx(0x300, tick_str);
    let mut fn2_tail = encode_mov_ebx_rcx(earlier_disp);
    fn2_tail.extend_from_slice(&encode_sse_rcx(0x10, target_disp));
    fn2_tail.extend_from_slice(&encode_sse_rcx(0x58, target_disp));
    fn2_tail.push(0xC3);
    text.put(0x307, &fn2_tail);

    // Function 3 (at 0x500, pattern prologue):
    //   40 55 48 83 EC 20          (push rbp; sub rsp, 0x20: 6 bytes)
    //   mov eax, [r12+target]      (4, 5, or 8 bytes)
    //   mov eax, [rcx+rax*4+target](3, 4, or 7 bytes)
    //   mov [rdx+writer], eax      (2, 3, or 6 bytes)
    //   ret
    let mut fn3 = vec![0x40, 0x55, 0x48, 0x83, 0xEC, 0x20];
    fn3.extend_from_slice(&encode_mov_eax_r12(target_disp));
    fn3.extend_from_slice(&encode_mov_eax_sib(target_disp));
    fn3.extend_from_slice(&encode_mov_rdx_eax(writer_disp));
    fn3.push(0xC3);
    text.put(0x500, &fn3);

    PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file()
}

#[test]
fn resolves_across_disp0_disp8_disp32_and_earlier_insn_growth() {
    let table_json = r#"{
      "revision": 1,
      "builds": {},
      "anchors": {
        "actor.gpr_via_vtable": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "vtable_slot", "type_name": ".?AVActor@@", "slot": 0 }
          ]
        }
      }
    }"#;
    // Sanity check invalid combination above is rejected; now build real FieldInsn table.
    assert!(serde_json::from_str::<AnchorTable>(table_json)
        .unwrap()
        .validate()
        .is_err());

    let real_json = r#"{
      "revision": 1,
      "builds": {},
      "anchors": {
        "actor.gpr_vtable": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "type_name": ".?AVActor@@", "slot": 0, "insn_index": 2, "base_reg": 1 },
            { "kind": "field_insn", "pattern": "48 89 5C 24 08", "offset": 5, "insn_index": 1, "base_reg": 1 }
          ]
        },
        "actor.sse_movss": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "string": "ActorTick", "offset": 7, "insn_index": 1, "base_reg": 1 }
          ]
        },
        "actor.sse_addss": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "string": "ActorTick", "offset": 7, "insn_index": 2, "base_reg": 1 }
          ]
        },
        "actor.sib_r12": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "pattern": "40 55 48 83 EC 20", "offset": 6, "base_reg": 12 }
          ]
        },
        "actor.sib_scaled": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "pattern": "40 55 48 83 EC 20", "offset": 6, "insn_index": 1, "base_reg": 1 }
          ]
        },
        "actor.multi_agree": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "type_name": ".?AVActor@@", "slot": 0, "insn_index": 2, "base_reg": 1 },
            { "kind": "field_insn", "pattern": "40 55 48 83 EC 20", "offset": 6, "insn_index": 2, "base_reg": 2 }
          ]
        }
      }
    }"#;

    let table: AnchorTable = serde_json::from_str(real_json).unwrap();
    table.validate().unwrap();

    // Round-trip serialization preserves defaults cleanly.
    let round_trip: AnchorTable =
        serde_json::from_str(&serde_json::to_string(&table).unwrap()).unwrap();
    assert_eq!(round_trip, table);

    // Three synthetic builds:
    //   Build 1: earlier=0x10 (disp8),  target=0x00 (mod=00, disp_size=0)
    //   Build 2: earlier=0x120 (disp32, +3 bytes!), target=0x74 (mod=01, disp8)
    //   Build 3: earlier=0x120 (disp32, +3 bytes!), target=0x90 (mod=10, disp32, +3 bytes!)
    for (earlier, target) in [(0x10, 0x00), (0x120, 0x74), (0x120, 0x90)] {
        let pe = build_shift_image(earlier, target, target);
        let image = PeImage::from_file_bytes(&pe).unwrap();
        let res = resolve(&table, SHA_UNKNOWN, &image, &ResolveOptions::default());
        assert!(res.failed.is_empty(), "failures: {:#?}", res.failed);

        // Both signatures of this anchor go to one instruction, by different ways.
        let sites: Vec<Option<Rva>> = table.anchors["actor.gpr_vtable"]
            .signatures
            .iter()
            .map(|s| s.field_site(&image))
            .collect();
        let site = sites[0].expect("the signature is in the image");
        assert_eq!(sites, [Some(site); 2]);
        let load = encode_mov_eax_rcx(target);
        assert_eq!(image.read(site, load.len()), Some(load.as_slice()));

        for id in [
            "actor.gpr_vtable",
            "actor.sse_movss",
            "actor.sse_addss",
            "actor.sib_r12",
            "actor.sib_scaled",
            "actor.multi_agree",
        ] {
            assert_eq!(
                res.rva(id),
                Some(Rva(target)),
                "wrong offset for {id} on target=0x{target:X}"
            );
            assert!(matches!(
                res.resolved[id].source,
                ResolvedSource::Scan { signature: 0 }
            ));
        }
    }
}

#[test]
fn multi_signature_disagreement_fails_closed() {
    let json = r#"{
      "revision": 1,
      "builds": {},
      "anchors": {
        "actor.field": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_insn", "type_name": ".?AVActor@@", "slot": 0, "insn_index": 2, "base_reg": 1 },
            { "kind": "field_insn", "pattern": "40 55 48 83 EC 20", "offset": 6, "insn_index": 2, "base_reg": 2 }
          ]
        }
      }
    }"#;
    let table: AnchorTable = serde_json::from_str(json).unwrap();
    table.validate().unwrap();

    // Reader has 0x74, writer shifted differently to 0x90 -> must disagree and fail closed.
    let pe = build_shift_image(0x10, 0x74, 0x90);
    let image = PeImage::from_file_bytes(&pe).unwrap();
    let res = resolve(&table, SHA_UNKNOWN, &image, &ResolveOptions::default());
    assert!(res.resolved.is_empty());
    let summary = res.failed["actor.field"].summary();
    assert!(summary.contains("disagree"), "{summary}");
}

#[test]
fn anchor_returns_none_while_code_anchor_resolves_target() {
    let pe = build_shift_image(0x10, 0x74, 0x74);
    let image = PeImage::from_file_bytes(&pe).unwrap();

    let pat_sig: Signature = serde_json::from_str(
        r#"{ "kind": "field_insn", "pattern": "40 55 48 83 EC 20", "offset": 6 }"#,
    )
    .unwrap();
    assert!(pat_sig.anchor(&image).is_none());
    assert_eq!(
        pat_sig.code_anchor(&image).unwrap().unwrap(),
        Rva(section_rva(0) + 0x500)
    );

    let str_sig: Signature =
        serde_json::from_str(r#"{ "kind": "field_insn", "string": "ActorTick", "offset": 7 }"#)
            .unwrap();
    assert!(str_sig.anchor(&image).is_none());
    assert_eq!(
        str_sig.code_anchor(&image).unwrap().unwrap(),
        Rva(section_rva(0) + 0x300)
    );

    let vt_sig: Signature = serde_json::from_str(
        r#"{ "kind": "field_insn", "type_name": ".?AVActor@@", "slot": 0, "insn_index": 2 }"#,
    )
    .unwrap();
    assert!(vt_sig.anchor(&image).is_none());
    assert_eq!(
        vt_sig.code_anchor(&image).unwrap().unwrap(),
        Rva(section_rva(0) + 0x100)
    );
}

#[test]
fn negative_controls_fail_closed() {
    let mut text = Blob::code(section_rva(0), 0x400);
    // 0x40: pattern + mov eax, [rcx + 0x20]
    text.put(0x40, &[0x90, 0x90, 0x90, 0x90, 0x90, 0x8B, 0x41, 0x20]);
    // 0x80: pattern + mov eax, [rip + 0x1234]
    text.put(
        0x80,
        &[
            0x50, 0x51, 0x52, 0x53, 0x56, 0x8B, 0x05, 0x34, 0x12, 0x00, 0x00,
        ],
    );
    // 0xC0: pattern + ret (non-memory)
    text.put(0xC0, &[0x57, 0x56, 0x55, 0x53, 0x52, 0xC3]);
    // 0x100: pattern + add eax, edx (mod=11, non-memory)
    text.put(0x100, &[0x48, 0x83, 0xEC, 0x20, 0x90, 0x03, 0xC2]);
    // 0x140: pattern + mov eax, [rcx - 0x10] (negative disp)
    text.put(0x140, &[0x48, 0x83, 0xEC, 0x28, 0x90, 0x8B, 0x41, 0xF0]);
    // 0x180: pattern + mov eax, [rcx + 0x200000] (> MAX_FIELD_OFFSET)
    let mut too_big = vec![0x48, 0x83, 0xEC, 0x30, 0x90, 0x8B, 0x81];
    too_big.extend_from_slice(&(MAX_FIELD_OFFSET + 4).to_le_bytes());
    text.put(0x180, &too_big);
    // 0x1C0: pattern + mov eax, [0x1234] (SIB disp32-only, base_reg = None)
    text.put(
        0x1C0,
        &[
            0x48, 0x83, 0xEC, 0x38, 0x90, 0x8B, 0x04, 0x25, 0x34, 0x12, 0x00, 0x00,
        ],
    );
    // 0x200: pattern + invalid x64 byte 0x06 (PUSH ES)
    text.put(0x200, &[0x48, 0x83, 0xEC, 0x40, 0x90, 0x06]);
    // 0x3FC: pattern right at end of section so stepping insn_index: 1 leaves section
    text.put(0x3F8, &[0x48, 0x83, 0xEC, 0x48, 0x90, 0x90, 0x90, 0x90]);

    let pe = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&pe).unwrap();

    let make_sig =
        |pat: &str, offset: i32, insn_index: u16, base_reg: Option<u8>| Signature::FieldInsn {
            pattern: Some(pat.parse().unwrap()),
            string: None,
            type_name: None,
            slot: None,
            offset,
            insn_index,
            base_reg,
        };

    // base_reg mismatch (actual is 1=RCX, expected 2=RDX)
    let err = make_sig("90 90 90 90 90 8B 41 20", 5, 0, Some(2))
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // RIP-relative memory operand rejected
    let err = make_sig("50 51 52 53 56", 5, 0, None)
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // Non-memory instruction (`ret`) rejected
    let err = make_sig("57 56 55 53 52", 5, 0, None)
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // Register-register instruction (`add eax, edx`) rejected
    let err = make_sig("48 83 EC 20 90", 5, 0, None)
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // Negative displacement rejected
    let err = make_sig("48 83 EC 28 90", 5, 0, Some(1))
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // Out-of-range displacement > MAX_FIELD_OFFSET rejected
    let err = make_sig("48 83 EC 30 90", 5, 0, Some(1))
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // SIB disp32-only (base_reg = None) rejected
    let err = make_sig("48 83 EC 38 90", 5, 0, None)
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // Invalid instruction byte rejected
    let err = make_sig("48 83 EC 40 90", 5, 0, None)
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");

    // Stepping out of executable section rejected
    let err = make_sig("48 83 EC 48 90", 5, 4, None)
        .resolve(&image)
        .unwrap_err();
    assert!(matches!(err, SigError::OutOfBounds { .. }), "{err:?}");
}

#[test]
fn validation_rejects_malformed_field_insn_and_preserves_field_disp_compat() {
    let invalid_cases = [
        (
            r#"{ "kind": "field_insn", "pattern": "8B 41 ?? C3 90", "string": "Health" }"#,
            "exactly one anchor mode",
        ),
        (
            r#"{ "kind": "field_insn", "type_name": ".?AVActor@@" }"#,
            "both 'type_name' and 'slot'",
        ),
        (
            r#"{ "kind": "field_insn", "slot": 0 }"#,
            "both 'type_name' and 'slot'",
        ),
        (
            r#"{ "kind": "field_insn", "pattern": "8B 41 ?? C3 90", "type_name": ".?AVActor@@", "slot": 0 }"#,
            "exactly one anchor mode",
        ),
        (r#"{ "kind": "field_insn" }"#, "exactly one anchor mode"),
        (
            r#"{ "kind": "field_insn", "pattern": "8B 41 ?? C3 90", "base_reg": 16 }"#,
            "0..=15",
        ),
        (
            r#"{ "kind": "field_insn", "pattern": "8B 41 ?? C3 90", "insn_index": 200 }"#,
            "exceeds 128",
        ),
        (
            r#"{ "kind": "field_insn", "pattern": "8B 41" }"#,
            "shorter than 5",
        ),
        (
            r#"{ "kind": "field_insn", "string": "abc" }"#,
            "shorter than 4",
        ),
        (
            r#"{ "kind": "field_insn", "type_name": "Actor", "slot": 0 }"#,
            "decorated MSVC RTTI",
        ),
    ];
    for (sig_json, needle) in invalid_cases {
        let sig: Signature = serde_json::from_str(sig_json).unwrap();
        let err = sig.validate().unwrap_err();
        assert!(err.contains(needle), "{sig_json} => {err}");
    }

    // Wrong TargetKind rejects FieldInsn.
    let wrong_kind = r#"{
      "revision": 1,
      "builds": {},
      "anchors": {
        "bad.fn": {
          "kind": "function",
          "signatures": [
            { "kind": "field_insn", "pattern": "8B 41 ?? C3 90" }
          ]
        }
      }
    }"#;
    assert!(serde_json::from_str::<AnchorTable>(wrong_kind)
        .unwrap()
        .validate()
        .is_err());

    // Existing FieldDisp and mixed FieldDisp + FieldInsn remain backwards compatible.
    let compat = r#"{
      "revision": 1,
      "builds": {},
      "anchors": {
        "actor.health": {
          "kind": "field_offset",
          "signatures": [
            { "kind": "field_disp", "pattern": "48 89 5C 24 08 8B 59 ??", "offset": 5, "disp_at": 2, "size": 1 },
            { "kind": "field_insn", "pattern": "48 89 5C 24 08", "offset": 5, "base_reg": 1 }
          ]
        }
      }
    }"#;
    let table: AnchorTable = serde_json::from_str(compat).unwrap();
    table.validate().unwrap();
    let pe = build_shift_image(0x44, 0x20, 0x20);
    let image = PeImage::from_file_bytes(&pe).unwrap();
    let res = resolve(&table, SHA_UNKNOWN, &image, &ResolveOptions::default());
    assert_eq!(res.rva("actor.health"), Some(Rva(0x44)));
    assert_eq!(
        res.resolved["actor.health"].source,
        ResolvedSource::Scan { signature: 0 }
    );
    assert!(Signature::FieldDisp {
        pattern: Some("8B 41 ?? C3 90".parse().unwrap()),
        string: None,
        offset: 0,
        disp_at: 2,
        size: 1,
    }
    .is_field());
    assert!(!Signature::VtableSlot {
        type_name: ".?AVActor@@".into(),
        slot: 0,
    }
    .is_field());
    assert_ne!(TargetKind::FieldOffset, TargetKind::Function);
}
