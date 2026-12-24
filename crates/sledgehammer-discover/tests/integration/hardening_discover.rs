//! Wave B hardening tests for `sledgehammer-discover`:
//! - Check C: chained `.pdata` (`UNW_FLAG_CHAININFO`) stitching in `cfg` and `repair`
//! - Check C: `/OPT:ICF` shared-RVA detection and hook-mechanism tagging in `locator_synth` and `bindings`
//! - Check A: `compile-runtime` CLI producing stripped O(1) `RuntimeTable`
//! - Check B: clean-room metadata-only in-memory `live::harvest_structure` (`sledgehammer.structure/2`)

use std::collections::BTreeMap;
use std::process::Command;

use sledgehammer_discover::bindings::{bind, BindOptions};
use sledgehammer_discover::catalog;
use sledgehammer_discover::cfg::{self, Exit};
use sledgehammer_discover::flow;
use sledgehammer_discover::live::{harvest_structure, harvest_structure_with_catalog};
use sledgehammer_discover::locator_synth::{
    capture_prologue_invariant, detect_icf_shared_rvas, synthesize_function_locators,
    synthesize_table_draft, AnchorSynthesisRequest,
};
use sledgehammer_discover::naming::{
    file_sha256, Evidence, NameBook, NameRecord, NAME_BOOK_FORMAT,
};
use sledgehammer_discover::regen::{regenerate, NewBuild};
use sledgehammer_discover::repair::{Confidence, RepairContext, RepairOptions, Source};
use sledgehammer_discover::structure_v2::{
    AccessKind, FunctionStatus, OwnerKind, StructureBatch, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_scan::testing::{
    sample_game, sample_table, section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE,
    SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::{
    Anchor, AnchorTable, BytePattern, HookPreference, PeImage, RipOperand, RuntimeTable, Rva,
    Signature, TargetKind, RUNTIME_TABLE_SCHEMA,
};

fn put_rel32_branch(text: &mut Blob, at: usize, opcode: &[u8], target_rva: u32) -> u32 {
    let insn_rva = text.rva + at as u32;
    let insn_len = opcode.len() + 4;
    let disp = i64::from(target_rva) - (i64::from(insn_rva) + insn_len as i64);
    let mut bytes = opcode.to_vec();
    bytes.extend_from_slice(&(disp as i32).to_le_bytes());
    text.put(at, &bytes)
}

fn put_lea_rdx(text: &mut Blob, at: usize, target_rva: u32) -> u32 {
    put_rel32_branch(text, at, &[0x48, 0x8D, 0x15], target_rva)
}

fn write_pdata_entry(pdata: &mut Blob, idx: usize, begin: u32, end: u32, unwind: u32) {
    let off = idx * 12;
    pdata.put_u32(off, begin);
    pdata.put_u32(off + 4, end);
    pdata.put_u32(off + 8, unwind);
}

#[allow(clippy::too_many_arguments)]
fn put_rtti_vtable_with_base(
    rdata: &mut Blob,
    at: usize,
    image_base: u64,
    type_name: &str,
    base_td_rva: Option<u32>,
    methods: &[u32],
) -> (u32, u32) {
    let td = rdata.rva + at as u32;
    rdata.put_u64(at, 0);
    rdata.put_u64(at + 8, 0);
    rdata.put_cstr(at + 16, type_name);

    // Optional ClassHierarchy + BaseClassDescriptor array at at+0x40..at+0x80.
    let hierarchy = if let Some(base_td) = base_td_rva {
        let self_bcd_at = at + 0x40;
        let self_bcd = rdata.rva + self_bcd_at as u32;
        rdata.put_u32(self_bcd_at, td);

        let base_bcd_at = at + 0x48;
        let base_bcd = rdata.rva + base_bcd_at as u32;
        rdata.put_u32(base_bcd_at, base_td);

        let array_at = at + 0x50;
        let array = rdata.rva + array_at as u32;
        rdata.put_u32(array_at, self_bcd);
        rdata.put_u32(array_at + 4, base_bcd);

        let ch_at = at + 0x60;
        let ch = rdata.rva + ch_at as u32;
        rdata.put_u32(ch_at, 0);
        rdata.put_u32(ch_at + 4, 0);
        rdata.put_u32(ch_at + 8, 2);
        rdata.put_u32(ch_at + 12, array);
        ch
    } else {
        0
    };

    let col_at = at + 0x80;
    let col = rdata.rva + col_at as u32;
    rdata.put_u32(col_at, 1);
    rdata.put_u32(col_at + 4, 0);
    rdata.put_u32(col_at + 8, 0);
    rdata.put_u32(col_at + 12, td);
    rdata.put_u32(col_at + 16, hierarchy);
    rdata.put_u32(col_at + 20, col);

    let meta_at = at + 0xA0;
    rdata.put_u64(meta_at, image_base + u64::from(col));
    for (i, &m) in methods.iter().enumerate() {
        rdata.put_u64(meta_at + 8 + i * 8, image_base + u64::from(m));
    }
    (td, rdata.rva + meta_at as u32 + 8)
}

#[test]
fn cfg_stitches_chained_pdata_cold_fragment() {
    let text_rva = section_rva(0); // 0x1000
    let rdata_rva = section_rva(1); // 0x11000
    let pdata_rva = section_rva(2); // 0x21000

    let mut text = Blob::code(text_rva, 0x4000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut pdata = Blob::data(pdata_rva, 0x100);

    // Primary chunk: 0x1000..0x1020
    //   0x1000: test rcx, rcx        (48 85 C9)
    //   0x1003: jz   0x4000          (0F 84 rel32) -> cold chunk
    //   0x1009: mov  eax, [rcx+0x24] (8B 41 24)
    //   0x100C: ret                  (C3)
    let primary_rva = text.put(0x0000, &[0x48, 0x85, 0xC9]);
    assert_eq!(primary_rva, 0x1000);
    let cold_rva = 0x4000;
    put_rel32_branch(&mut text, 0x0003, &[0x0F, 0x84], cold_rva);
    text.put(0x0009, &[0x8B, 0x41, 0x24]);
    let ret_rva = text.put(0x000C, &[0xC3]);

    // Cold chunk: 0x4000..0x4020 (offset 0x3000 in .text)
    //   0x4000: mov dword ptr [rcx+0x78], 42 (C7 41 78 2A 00 00 00)
    //   0x4007: jmp 0x100C                   (E9 rel32) -> back to ret in primary chunk
    let actual_cold = text.put(0x3000, &[0xC7, 0x41, 0x78, 42, 0x00, 0x00, 0x00]);
    assert_eq!(actual_cold, cold_rva);
    put_rel32_branch(&mut text, 0x3007, &[0xE9], ret_rva);

    // UNWIND_INFOs in .rdata:
    let primary_unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    // UNW_FLAG_CHAININFO (0x4 << 3 | 1 = 0x21) followed by parent RUNTIME_FUNCTION.
    let cold_unwind = rdata.put(0x10, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x14, 0x1000);
    rdata.put_u32(0x18, 0x1020);
    rdata.put_u32(0x1C, primary_unwind);

    // Sorted .pdata entries:
    write_pdata_entry(&mut pdata, 0, 0x1000, 0x1020, primary_unwind);
    write_pdata_entry(&mut pdata, 1, 0x4000, 0x4020, cold_unwind);

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 24)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();

    // Cold fragment alone is rejected as a non-primary entry.
    assert!(cfg::from_image(&image, Rva(0x4000)).is_err());

    let graph = cfg::from_image(&image, Rva(0x1000)).unwrap();
    assert_eq!(graph.entry, 0x1000);

    let entry_block = &graph.blocks[&0x1000];
    assert_eq!(entry_block.exit, Exit::Branch);
    assert_eq!(entry_block.successors, vec![0x1009, 0x4000]);

    let cold_block = &graph.blocks[&0x4000];
    assert_eq!(cold_block.exit, Exit::Branch);
    assert_eq!(cold_block.successors, vec![0x100C]);
    assert!(graph.blocks.contains_key(&0x1009));
    assert_eq!(graph.blocks[&0x100C].exit, Exit::Return);

    // Flow analysis tracks field accesses in BOTH primary and chained cold chunks cleanly.
    let report = flow::analyze(&graph, [Some(0), None, None, None], flow::Limits::default());
    assert!(report.issues.is_empty(), "{report:?}");
    let hot_site = report
        .sites
        .iter()
        .find(|s| s.site == 0x1009)
        .expect("hot chunk access missing");
    assert_eq!(hot_site.kind, flow::Kind::Read);
    assert_eq!(hot_site.width, 4);
    assert_eq!(hot_site.field.as_ref().unwrap().offset, 0x24);

    let cold_site = report
        .sites
        .iter()
        .find(|s| s.site == 0x4000)
        .expect("cold chunk access missing");
    assert_eq!(cold_site.kind, flow::Kind::Write);
    assert_eq!(cold_site.width, 4);
    assert_eq!(cold_site.field.as_ref().unwrap().offset, 0x78);

    // Indexed CFG lookup matches from_image cleanly.
    let fn_index = cfg::FunctionIndex::from_image(&image);
    let indexed_graph = cfg::from_image_indexed(&image, &fn_index, Rva(0x1000)).unwrap();
    assert_eq!(indexed_graph.blocks.len(), graph.blocks.len());
    assert!(cfg::from_image_indexed(&image, &fn_index, Rva(0x4000)).is_none());

    // Direct build_ranges checks: rejects empty, unsorted, overlapping, or bad entry.
    assert!(cfg::build_ranges(0x1000, &[]).is_err());
    assert!(cfg::build_ranges(0x4000, &[(0x4000, &[0xC3]), (0x1000, &[0xC3])]).is_err());
    assert!(cfg::build_ranges(0x1000, &[(0x1000, &[0x90; 8]), (0x1004, &[0xC3])]).is_err());
    assert!(cfg::build_ranges(0x2000, &[(0x1000, &[0xC3])]).is_err());

    // Oversized (> 64 KiB across primary + chained cold fragment) fails closed instead of
    // silently dropping the cold chunk and converting jumps into Exit::Tail.
    let sec0_rva = section_rva(0); // 0x1000
    let sec1_rva = section_rva(1); // 0x11000
    let rdata2_rva = section_rva(2);
    let pdata2_rva = section_rva(3);

    let mut code0 = Blob::code(sec0_rva, 0x8020);
    let mut code1 = Blob::code(sec1_rva, 0x8020);
    let mut rdata2 = Blob::data(rdata2_rva, 0x100);
    let mut pdata2 = Blob::data(pdata2_rva, 0x100);

    put_rel32_branch(&mut code0, 0, &[0xE9], sec1_rva);
    code1.put(0, &[0xC3]);

    let u0 = rdata2.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    let u1 = rdata2.put(0x10, &[0x21, 0x00, 0x00, 0x00]);
    rdata2.put_u32(0x14, sec0_rva);
    rdata2.put_u32(0x18, sec0_rva + 0x8020);
    rdata2.put_u32(0x1C, u0);

    write_pdata_entry(&mut pdata2, 0, sec0_rva, sec0_rva + 0x8020, u0);
    write_pdata_entry(&mut pdata2, 1, sec1_rva, sec1_rva + 0x8020, u1);

    let oversized_file = PeBuilder::new()
        .section(".text", SCN_CODE, code0.bytes)
        .section(".text2", SCN_CODE, code1.bytes)
        .section(".rdata", SCN_RDATA, rdata2.bytes)
        .section(".pdata", SCN_RDATA, pdata2.bytes)
        .data_directory(3, pdata2_rva, 24)
        .build_file();
    let oversized_img = PeImage::from_file_bytes(&oversized_file).unwrap();
    let oversized_idx = cfg::FunctionIndex::from_image(&oversized_img);
    assert!(cfg::from_image(&oversized_img, Rva(sec0_rva)).is_err());
    assert!(cfg::from_image_indexed(&oversized_img, &oversized_idx, Rva(sec0_rva)).is_none());
}

fn build_split_patch_exe(
    primary_off: usize,
    cold_off: usize,
    decoy_off: Option<usize>,
    field_disp: u8,
) -> (Vec<u8>, u32, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x6000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut pdata = Blob::data(pdata_rva, 0x100);

    let marker_str = rdata.put_cstr(0x20, "ChainedSplitUniqueMarker");
    let primary_unwind = rdata.put(0x100, &[0x01, 0x00, 0x00, 0x00]);
    let cold_unwind = rdata.put(0x110, &[0x21, 0x00, 0x00, 0x00]);
    let decoy_unwind = rdata.put(0x120, &[0x01, 0x00, 0x00, 0x00]);

    // Primary chunk (small, 20 bytes):
    //   sub rsp, 0x28; test rcx, rcx; jz cold; xor eax, eax; add rsp, 0x28; ret
    let primary_rva = text.put(primary_off, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x85, 0xC9]);
    let cold_rva = text_rva + cold_off as u32;
    put_rel32_branch(&mut text, primary_off + 7, &[0x0F, 0x84], cold_rva);
    text.put(
        primary_off + 13,
        &[0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3],
    );
    let primary_end = primary_rva + 20;

    // Cold chunk (50 bytes, chained back to primary_rva):
    //   mov eax, [rcx + field_disp]; add eax, 7; imul eax, eax, 3;
    //   lea rdx, [rip + "ChainedSplitUniqueMarker"];
    //   mov [rcx + 0x44], eax; add eax, 0x11; sub eax, 2; xor eax, 0x55AA3311;
    //   add rsp, 0x28; ret
    let mut cold_bytes = vec![
        0x8B, 0x41, field_disp, // mov eax, [rcx + disp]
        0x83, 0xC0, 0x07, // add eax, 7
        0x6B, 0xC0, 0x03, // imul eax, eax, 3
    ];
    let lea_off = cold_bytes.len();
    cold_bytes.extend_from_slice(&[0u8; 7]);
    cold_bytes.extend_from_slice(&[
        0x89, 0x41, 0x44, // mov [rcx + 0x44], eax
        0x83, 0xC0, 0x11, // add eax, 0x11
        0x83, 0xE8, 0x02, // sub eax, 2
        0x35, 0x11, 0x33, 0xAA, 0x55, // xor eax, 0x55AA3311
        0x48, 0x83, 0xC4, 0x28, // add rsp, 0x28
        0xC3, // ret
    ]);
    let actual_cold = text.put(cold_off, &cold_bytes);
    assert_eq!(actual_cold, cold_rva);
    put_lea_rdx(&mut text, cold_off + lea_off, marker_str);
    let cold_end = cold_rva + cold_bytes.len() as u32;

    // Point chained unwind parent to the primary chunk.
    rdata.put_u32(0x114, primary_rva);
    rdata.put_u32(0x118, primary_end);
    rdata.put_u32(0x11C, primary_unwind);

    let mut entries = vec![
        (primary_rva, primary_end, primary_unwind),
        (cold_rva, cold_end, cold_unwind),
    ];

    if let Some(d_off) = decoy_off {
        // Decoy has identical small primary prologue bytes (jumping to itself + 20)
        // with NO cold body or marker string.
        let decoy_rva = text.put(d_off, &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x85, 0xC9]);
        put_rel32_branch(&mut text, d_off + 7, &[0x0F, 0x84], decoy_rva + 13);
        text.put(d_off + 13, &[0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3]);
        entries.push((decoy_rva, decoy_rva + 20, decoy_unwind));
    }

    entries.sort_by_key(|&(b, _, _)| b);
    for (idx, (b, e, u)) in entries.iter().enumerate() {
        write_pdata_entry(&mut pdata, idx, *b, *e, *u);
    }

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();

    (file, primary_rva, cold_rva)
}

#[test]
fn repair_matches_split_chained_function_across_builds() {
    let (old_bytes, old_primary, _old_cold) = build_split_patch_exe(0x100, 0x3000, None, 0x18);
    // On new build, primary moved and a decoy took a similar primary prologue, while the
    // real split function's cold chunk moved to 0x4500 with a changed displacement.
    let (new_bytes, new_primary, _new_cold) =
        build_split_patch_exe(0x800, 0x4500, Some(0x200), 0x28);

    let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    // Dummy broken signature that matched old_primary on build 1 but misses build 2.
    let mut table = AnchorTable::new();
    table.anchors.insert(
        "split.fn".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 48 85 C9 FF FF FF FF").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    let old_offsets = BTreeMap::from([("split.fn".to_owned(), Rva(old_primary))]);

    let mut ctx = RepairContext::new(
        &table,
        Some(&old_img),
        &old_offsets,
        &new_img,
        &[],
        RepairOptions::default(),
    );
    let ids = vec!["split.fn".to_owned()];
    ctx.prepare(&ids);
    let rep = ctx.repair("split.fn");

    assert_eq!(rep.confidence, Some(Confidence::High), "{rep:#?}");
    let best = rep.high().expect("expected high-confidence candidate");
    assert_eq!(best.function, Rva(new_primary));
    assert_eq!(best.target, Rva(new_primary));
    assert!(best.similarity >= 70, "{best:#?}");
    assert!(best.sources.contains(&Source::Bytes), "{best:#?}");
    assert!(best.sources.contains(&Source::Strings), "{best:#?}");
    for sig in &best.signatures {
        assert_eq!(sig.resolve(&new_img).unwrap(), Rva(new_primary));
    }
}

fn build_hot_repeated_cold_data_exe(
    primary_off: usize,
    cold_off: usize,
    global_off: usize,
    trailing_byte: u8,
) -> (Vec<u8>, u32, u32, u32, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x6000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let data = Blob::data(data_rva, 0x200);
    let mut pdata = Blob::data(pdata_rva, 0x100);

    let hot_str = rdata.put_cstr(0x20, "RepeatedHotBanner");
    let cold_str = rdata.put_cstr(0x60, "ColdTailUniqueMarker");
    let global_rva = data.rva + global_off as u32;

    let primary_unwind = rdata.put(0x100, &[0x01, 0x00, 0x00, 0x00]);
    let cold_unwind = rdata.put(0x110, &[0x21, 0x00, 0x00, 0x00]);

    // Primary chunk: 12-byte prologue + 10 repeated `lea rdx, [rip + "RepeatedHotBanner"]` (70B)
    //                + `jz cold` (6B) + `ret` (1B).
    let primary_rva = text.put(
        primary_off,
        &[
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xC0,
        ],
    );
    for i in 0..10 {
        put_lea_rdx(&mut text, primary_off + 12 + i * 7, hot_str);
    }
    let cold_rva = text_rva + cold_off as u32;
    put_rel32_branch(&mut text, primary_off + 82, &[0x0F, 0x84], cold_rva);
    text.put(primary_off + 88, &[0xC3]);
    let primary_end = primary_rva + 89;

    // Cold chunk: `lea rdx, [rip + "ColdTailUniqueMarker"]` (7B),
    //             `48 8B 05 disp32` (`mov rax, [rip+global]`, 7B, anchor!),
    //             16 unchanged bytes + `B9 <trailing_byte> 00 00 00 C3`.
    put_lea_rdx(&mut text, cold_off, cold_str);
    let cold_anchor_rva =
        put_rel32_branch(&mut text, cold_off + 7, &[0x48, 0x8B, 0x05], global_rva);
    text.put(
        cold_off + 14,
        &[
            0x48,
            0x85,
            0xC0,
            0x74,
            0x02,
            0x8B,
            0x00,
            0x48,
            0x83,
            0xC0,
            0x05,
            0x48,
            0x83,
            0xC4,
            0x20,
            0x5F,
            0xB9,
            trailing_byte,
            0x00,
            0x00,
            0x00,
            0xC3,
        ],
    );
    let cold_end = cold_rva + 36;

    rdata.put_u32(0x114, primary_rva);
    rdata.put_u32(0x118, primary_end);
    rdata.put_u32(0x11C, primary_unwind);

    let mut entries = [
        (primary_rva, primary_end, primary_unwind),
        (cold_rva, cold_end, cold_unwind),
    ];
    entries.sort_by_key(|&(b, _, _)| b);
    for (idx, (b, e, u)) in entries.iter().enumerate() {
        write_pdata_entry(&mut pdata, idx, *b, *e, *u);
    }

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 24)
        .build_file();

    (file, primary_rva, cold_rva, cold_anchor_rva, global_rva)
}

#[test]
fn repair_dedups_repeated_hot_strings_and_finds_cold_data_anchor() {
    let (old_bytes, old_primary, _old_cold, old_anchor, old_global) =
        build_hot_repeated_cold_data_exe(0x100, 0x3000, 0x40, 0x11);
    let (new_bytes, new_primary, _new_cold, _new_anchor, new_global) =
        build_hot_repeated_cold_data_exe(0x600, 0x4200, 0x80, 0x99);

    let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    // 28-byte pattern starting at old_anchor includes `B9 11 00 00 00` so it resolves on old_img
    // and breaks on new_img (`B9 99 00 00 00`), while the first 16 bytes at old_anchor still match!
    let old_anchor_bytes = old_img.read(Rva(old_anchor), 28).unwrap();
    let pat_hex: Vec<String> = old_anchor_bytes
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (3..7).contains(&i) {
                "??".to_owned()
            } else {
                format!("{b:02X}")
            }
        })
        .collect();
    let old_data_sig = Signature::Pattern {
        pattern: BytePattern::parse(&pat_hex.join(" ")).unwrap(),
        offset: 0,
        rip: Some(RipOperand {
            disp_at: 3,
            insn_len: 7,
        }),
    };
    assert_eq!(old_data_sig.resolve(&old_img).unwrap(), Rva(old_global));
    assert!(old_data_sig.resolve(&new_img).is_err());

    let mut table = AnchorTable::new();
    table.anchors.insert(
        "split.fn_dedup".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 FF FF FF FF").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    table.anchors.insert(
        "split.cold_global".to_owned(),
        Anchor::new(TargetKind::Data, vec![old_data_sig]),
    );

    let old_offsets = BTreeMap::from([
        ("split.fn_dedup".to_owned(), Rva(old_primary)),
        ("split.cold_global".to_owned(), Rva(old_global)),
    ]);

    let mut ctx = RepairContext::new(
        &table,
        Some(&old_img),
        &old_offsets,
        &new_img,
        &[],
        RepairOptions::default(),
    );
    let ids = vec!["split.fn_dedup".to_owned(), "split.cold_global".to_owned()];
    ctx.prepare(&ids);

    let fn_rep = ctx.repair("split.fn_dedup");
    let fn_best = fn_rep
        .high()
        .unwrap_or_else(|| panic!("expected split.fn_dedup repair, got {fn_rep:#?}"));
    assert_eq!(fn_best.function, Rva(new_primary));
    assert!(fn_best.sources.contains(&Source::Strings), "{fn_best:#?}");
    assert!(
        fn_best.signatures.iter().any(|s| matches!(
            s,
            Signature::StringRef { string, .. } if string == "ColdTailUniqueMarker"
        )),
        "{fn_best:#?}"
    );

    let data_rep = ctx.repair("split.cold_global");
    let data_best = data_rep
        .candidates
        .first()
        .expect("expected split.cold_global candidate");
    assert_eq!(data_best.function, Rva(new_primary));
    assert_eq!(data_best.target, Rva(new_global));
    assert!(!data_best.signatures.is_empty(), "{data_rep:#?}");
    for sig in &data_best.signatures {
        assert_eq!(sig.resolve(&new_img).unwrap(), Rva(new_global));
    }
}

#[test]
fn icf_shared_rvas_detected_and_tagged_no_inline_prologue() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let base = DEFAULT_IMAGE_BASE;

    let mut text = Blob::code(text_rva, 0x2000);
    let mut rdata = Blob::data(rdata_rva, 0x2000);

    // 1. Function folded across two unrelated RTTI classes WidgetA & WidgetB (no registry).
    let stub_rtti = text.put(
        0x100,
        &[
            0x48, 0x83, 0xEC, 0x20, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x20, 0xC3, 0x90,
        ],
    );
    // 2. Function shared only by BaseUnit and DerivedUnit (inheritance, NOT ICF!).
    let inherited_fn = text.put(
        0x200,
        &[
            0x48, 0x89, 0x5C, 0x24, 0x08, 0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3, 0x90,
        ],
    );
    // 3. Function folded across two distinct registry names, WITHOUT RTTI vtable.
    let stub_reg_only = text.put(
        0x300,
        &[
            0x48, 0x83, 0xEC, 0x28, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3,
        ],
    );
    // 4. Function folded across two distinct registry names, WITH one RTTI class owning it.
    let stub_reg_and_rtti = text.put(
        0x400,
        &[
            0x48, 0x83, 0xEC, 0x30, 0xB8, 0x02, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x30, 0xC3,
        ],
    );
    // 5..10 Unique registry targets so pointer table exceeds MIN_REGISTRY_ENTRIES (8).
    let mut reg_unique = Vec::new();
    for i in 0..6u8 {
        let fn_rva = text.put(
            0x500 + usize::from(i) * 0x20,
            &[
                0x48,
                0x83,
                0xEC,
                0x28,
                0xB8,
                0x10 + i,
                0x00,
                0x00,
                0x00,
                0x48,
                0x83,
                0xC4,
                0x28,
                0xC3,
            ],
        );
        reg_unique.push(fn_rva);
    }

    // RTTI layout in .rdata:
    put_rtti_vtable_with_base(&mut rdata, 0x000, base, ".?AVWidgetA@@", None, &[stub_rtti]);
    put_rtti_vtable_with_base(&mut rdata, 0x100, base, ".?AVWidgetB@@", None, &[stub_rtti]);
    let (base_td, _) = put_rtti_vtable_with_base(
        &mut rdata,
        0x200,
        base,
        ".?AVBaseUnit@@",
        None,
        &[inherited_fn],
    );
    put_rtti_vtable_with_base(
        &mut rdata,
        0x300,
        base,
        ".?AVDerivedUnit@@",
        Some(base_td),
        &[inherited_fn],
    );
    put_rtti_vtable_with_base(
        &mut rdata,
        0x400,
        base,
        ".?AVSingleOwner@@",
        None,
        &[stub_reg_and_rtti],
    );

    // Registry pointer table in .rdata (10 entries, stride 16: [name_ptr, fn_ptr]):
    let names = [
        ("CmdStubAlpha", stub_reg_only),
        ("CmdStubBeta", stub_reg_only),
        ("CmdRttiAlpha", stub_reg_and_rtti),
        ("CmdRttiBeta", stub_reg_and_rtti),
        ("CmdUnique0", reg_unique[0]),
        ("CmdUnique1", reg_unique[1]),
        ("CmdUnique2", reg_unique[2]),
        ("CmdUnique3", reg_unique[3]),
        ("CmdUnique4", reg_unique[4]),
        ("CmdUnique5", reg_unique[5]),
    ];
    let mut name_rvas = Vec::new();
    let mut str_cursor = 0x600usize;
    for (name, _) in &names {
        let rva = rdata.put_cstr(str_cursor, name);
        name_rvas.push(rva);
        str_cursor += name.len() + 2;
    }
    let table_at = 0x800usize;
    for (idx, ((_, target), name_rva)) in names.iter().zip(name_rvas).enumerate() {
        let entry_at = table_at + idx * 16;
        rdata.put_u64(entry_at, base + u64::from(name_rva));
        rdata.put_u64(entry_at + 8, base + u64::from(*target));
    }

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let img = PeImage::from_file_bytes(&file).unwrap();
    let cat = catalog::harvest(&img);

    let icf = detect_icf_shared_rvas(&cat);
    assert!(icf.contains(&stub_rtti), "{icf:?}");
    assert!(icf.contains(&stub_reg_only), "{icf:?}");
    assert!(icf.contains(&stub_reg_and_rtti), "{icf:?}");
    assert!(!icf.contains(&inherited_fn), "{icf:?}");
    assert!(!icf.contains(&reg_unique[0]), "{icf:?}");

    // synthesize_function_locators checks:
    let s_rtti = synthesize_function_locators(&img, &cat, Rva(stub_rtti)).unwrap();
    assert!(s_rtti.icf_shared);
    assert_eq!(
        s_rtti.recommended_hook,
        Some(HookPreference::IntraFuncCallSite)
    );
    assert_ne!(
        s_rtti.recommended_hook,
        Some(HookPreference::InlinePrologue)
    );
    assert!(s_rtti
        .warnings
        .iter()
        .any(|w| w == "RVA appears ICF-shared; inline prologue detours disabled"));

    let s_reg_rtti = synthesize_function_locators(&img, &cat, Rva(stub_reg_and_rtti)).unwrap();
    assert!(s_reg_rtti.icf_shared);
    assert_eq!(
        s_reg_rtti.recommended_hook,
        Some(HookPreference::RdataVtableSlot)
    );

    let s_inherited = synthesize_function_locators(&img, &cat, Rva(inherited_fn)).unwrap();
    assert!(!s_inherited.icf_shared);
    assert_eq!(
        s_inherited.recommended_hook,
        Some(HookPreference::InlinePrologue)
    );

    // synthesize_table_draft checks:
    let draft = synthesize_table_draft(
        &img,
        &cat,
        &[
            AnchorSynthesisRequest {
                id: "stub.rtti".to_owned(),
                kind: TargetKind::Function,
                expected: Rva(stub_rtti),
                field_sites: Vec::new(),
            },
            AnchorSynthesisRequest {
                id: "stub.reg_only".to_owned(),
                kind: TargetKind::Function,
                expected: Rva(stub_reg_only),
                field_sites: Vec::new(),
            },
            AnchorSynthesisRequest {
                id: "stub.reg_and_rtti".to_owned(),
                kind: TargetKind::Function,
                expected: Rva(stub_reg_and_rtti),
                field_sites: Vec::new(),
            },
            AnchorSynthesisRequest {
                id: "unit.inherited".to_owned(),
                kind: TargetKind::Function,
                expected: Rva(inherited_fn),
                field_sites: Vec::new(),
            },
        ],
    )
    .unwrap();
    assert!(draft.failed.is_empty(), "{:?}", draft.failed);
    draft.table.validate().unwrap();

    for id in ["stub.rtti", "stub.reg_only", "stub.reg_and_rtti"] {
        let a = &draft.table.anchors[id];
        assert!(a.icf_shared, "{id}");
        assert_ne!(
            a.hook_mechanism,
            Some(HookPreference::InlinePrologue),
            "{id}"
        );
        assert!(a.validate().is_ok());
    }
    assert_eq!(
        draft.table.anchors["stub.reg_and_rtti"].hook_mechanism,
        Some(HookPreference::RdataVtableSlot)
    );
    assert_eq!(
        draft.table.anchors["stub.reg_only"].hook_mechanism,
        Some(HookPreference::IntraFuncCallSite)
    );

    let normal_anchor = &draft.table.anchors["unit.inherited"];
    assert!(!normal_anchor.icf_shared);
    assert_eq!(
        normal_anchor.hook_mechanism,
        Some(HookPreference::InlinePrologue)
    );
    let prologue = normal_anchor.prologue.as_ref().expect("prologue captured");
    assert!((8..=16).contains(&prologue.len()), "len={}", prologue.len());
    assert!(normal_anchor.validate().is_ok());

    // bindings::bind checks:
    let sha = file_sha256(&file);
    let mut book = NameBook {
        format: NAME_BOOK_FORMAT,
        exe_sha256: sha.clone(),
        names: BTreeMap::new(),
        descriptions: BTreeMap::new(),
    };
    book.offer(NameRecord {
        rva: Rva(stub_reg_only),
        name: "CmdStubAlpha".to_owned(),
        evidence: Evidence::RegistryName,
        confidence: 0.95,
        notes: Vec::new(),
        signature: None,
        alias: None,
    });
    book.offer(NameRecord {
        rva: Rva(stub_rtti),
        name: "WidgetStub".to_owned(),
        evidence: Evidence::RttiSlot,
        confidence: 0.8,
        notes: Vec::new(),
        signature: None,
        alias: None,
    });
    book.offer(NameRecord {
        rva: Rva(reg_unique[0]),
        name: "CmdUnique0".to_owned(),
        evidence: Evidence::RegistryName,
        confidence: 0.95,
        notes: Vec::new(),
        signature: None,
        alias: None,
    });
    let bound = bind(&img, &sha, &cat, &book, &BindOptions::default()).unwrap();
    bound.table.validate().unwrap();

    for icf_name in ["CmdStubAlpha", "WidgetStub"] {
        let a = &bound.table.anchors[icf_name];
        assert!(a.icf_shared, "{icf_name}");
        assert!(
            matches!(
                a.hook_mechanism,
                Some(HookPreference::RdataVtableSlot | HookPreference::IntraFuncCallSite)
            ),
            "{icf_name}: {:?}",
            a.hook_mechanism
        );
        assert_ne!(a.hook_mechanism, Some(HookPreference::InlinePrologue));
        assert!(a.validate().is_ok());
    }
    let non_icf = &bound.table.anchors["CmdUnique0"];
    assert!(!non_icf.icf_shared);
    assert!(non_icf.validate().is_ok());
}

#[test]
fn icf_flags_intra_class_duplicate_vtable_slots() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let base = DEFAULT_IMAGE_BASE;

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);

    let real_fn = text.put(
        0x100,
        &[
            0x48, 0x83, 0xEC, 0x20, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x20, 0xC3,
        ],
    );
    let folded_stub = text.put(
        0x200,
        &[
            0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3, 0x90,
        ],
    );

    // Same class references `folded_stub` at slot 1 AND slot 2 (intra-class ICF).
    put_rtti_vtable_with_base(
        &mut rdata,
        0x000,
        base,
        ".?AVIntraIcfClass@@",
        None,
        &[real_fn, folded_stub, folded_stub],
    );

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let img = PeImage::from_file_bytes(&file).unwrap();
    let cat = catalog::harvest(&img);

    let icf = detect_icf_shared_rvas(&cat);
    assert!(icf.contains(&folded_stub), "{icf:?}");
    assert!(!icf.contains(&real_fn), "{icf:?}");
}

#[test]
fn iced_x86_prologue_invariant_respects_instruction_boundaries_and_masks_operands() {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x2000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut pdata = Blob::data(pdata_rva, 0x100);
    let unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x20, 0x1234_5678);
    let target_rva = rdata_rva + 0x20;

    // 1. 10-byte prefix + 7-byte `lea rcx, [rip+disp32]` straddling byte 16 (bytes 10..17):
    //    must stop cleanly at 10 bytes rather than emitting a truncated partial `lea`.
    //    `mov [rsp+8], rbx` (5) + `sub rsp, 0x20` (4) + `push rdi` (1) = 10 bytes.
    let f_straddle = text.put(
        0x100,
        &[0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x83, 0xEC, 0x20, 0x57],
    );
    put_rel32_branch(&mut text, 0x10A, &[0x48, 0x8D, 0x0D], target_rva);
    text.put(0x111, &[0xC3]);

    // 2. `sub rsp, 0x28` (4B) + `call rel32` (5B) + `movss xmm0, [rip+disp32]`? That's 4+5+8=17B,
    //    so put `call rel32` + `movss xmm0, [rip+disp32]` (5 + 8 = 13B) to verify both masks!
    let callee = text.put(0x200, &[0xC3]);
    let f_call_movss = text.put_call(0x300, callee);
    put_rel32_branch(&mut text, 0x305, &[0xF3, 0x0F, 0x10, 0x05], target_rva);
    text.put(0x30D, &[0xC3]);

    // 3. `sub rsp, 0xE8` (`48 81 EC E8 00 00 00`, 7B) + `push rbx` (1B) + `ret` (1B) = 9B:
    //    `E8 00 00 00` is a 32-bit immediate, NOT a `call`, so all 9 bytes must stay concrete.
    let f_imm_e8 = text.put(
        0x400,
        &[0x48, 0x81, 0xEC, 0xE8, 0x00, 0x00, 0x00, 0x53, 0xC3],
    );

    // 4. Tiny 6-byte function in .pdata (< 8 bytes): must return None.
    let f_tiny = text.put(0x500, &[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    write_pdata_entry(&mut pdata, 0, f_tiny, f_tiny + 6, unwind);

    // 5. 10-byte function containing two `jmp rel32` (only 2 concrete bytes < 4): must return None.
    let f_low_concrete = put_rel32_branch(&mut text, 0x600, &[0xE9], callee);

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 12)
        .build_file();
    let img = PeImage::from_file_bytes(&file).unwrap();

    let p_straddle = capture_prologue_invariant(&img, Rva(f_straddle)).expect("10B prefix");
    assert_eq!(p_straddle.len(), 10);
    assert!(p_straddle.mask().iter().all(|&m| m));

    let p_call_movss = capture_prologue_invariant(&img, Rva(f_call_movss)).expect("call+movss");
    assert_eq!(p_call_movss.len(), 14); // call(5) + movss(8) + ret(1)
    assert_eq!(
        p_call_movss.to_string(),
        "E8 ?? ?? ?? ?? F3 0F 10 05 ?? ?? ?? ?? C3"
    );

    let p_imm_e8 = capture_prologue_invariant(&img, Rva(f_imm_e8)).expect("sub rsp, 0xE8");
    assert_eq!(p_imm_e8.to_string(), "48 81 EC E8 00 00 00 53 C3");

    assert!(capture_prologue_invariant(&img, Rva(f_tiny)).is_none());
    assert!(capture_prologue_invariant(&img, Rva(f_low_concrete)).is_none());
}

fn build_live_structure_pe(preferred_base: u64, runtime_vtable_base: u64) -> (PeBuilder, u32, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let mut text = Blob::code(text_rva, 0x4000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let mut pdata = Blob::data(pdata_rva, 0x100);

    // Helper function at 0x2000:
    //   mov eax, [rcx + 0x20]; ret
    let helper_rva = text.put(0x1000, &[0x8B, 0x41, 0x20, 0xC3]);
    let helper_end = helper_rva + 4;

    // Primary chunk of player_tick at 0x1000:
    //   mov [rsp+8], rbx; push rdi; sub rsp, 0x20;
    //   mov ebx, [rcx + 0x40];
    //   test rcx, rcx;
    //   jz cold (0x3500);
    //   call helper_rva;
    //   add rsp, 0x20; pop rdi; ret
    let mut hot = vec![0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20];
    hot.extend_from_slice(&[0x8B, 0x59, 0x40]); // mov ebx, [rcx + 0x40]
    hot.extend_from_slice(&[0x48, 0x85, 0xC9]); // test rcx, rcx
    let player_tick = text.put(0x000, &hot);
    let cold_rva = text_rva + 0x2500;
    put_rel32_branch(&mut text, hot.len(), &[0x0F, 0x84], cold_rva);
    let call_off = hot.len() + 6;
    text.put_call(call_off, helper_rva);
    let ret_rva = text.put(call_off + 5, &[0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3]);
    let hot_end = ret_rva + 6;

    // Cold chunk at 0x3500 (chained via UNW_FLAG_CHAININFO):
    //   mov dword ptr [rcx + 0x78], 9; jmp ret_rva
    text.put(0x2500, &[0xC7, 0x41, 0x78, 9, 0x00, 0x00, 0x00]);
    put_rel32_branch(&mut text, 0x2507, &[0xE9], ret_rva);
    let cold_end = cold_rva + 12;

    let hot_unwind = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    let helper_unwind = rdata.put(0x10, &[0x01, 0x00, 0x00, 0x00]);
    let cold_unwind = rdata.put(0x20, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x24, player_tick);
    rdata.put_u32(0x28, hot_end);
    rdata.put_u32(0x2C, hot_unwind);

    rdata.put_rtti_vtable(
        0x100,
        runtime_vtable_base,
        ".?AVPlayerCharacter@@",
        &[player_tick],
    );

    // Add a registry table naming helper_rva (with 8 entries) to verify RTTI priority.
    let reg_names = [
        "RegFn0", "RegFn1", "RegFn2", "RegFn3", "RegFn4", "RegFn5", "RegFn6", "RegFn7",
    ];
    let mut name_rvas = Vec::new();
    let mut str_cursor = 0x300usize;
    for name in &reg_names {
        name_rvas.push(rdata.put_cstr(str_cursor, name));
        str_cursor += name.len() + 2;
    }
    for (idx, name_rva) in name_rvas.into_iter().enumerate() {
        let entry_at = 0x400 + idx * 16;
        rdata.put_u64(entry_at, runtime_vtable_base + u64::from(name_rva));
        rdata.put_u64(entry_at + 8, runtime_vtable_base + u64::from(helper_rva));
    }

    write_pdata_entry(&mut pdata, 0, player_tick, hot_end, hot_unwind);
    write_pdata_entry(&mut pdata, 1, helper_rva, helper_end, helper_unwind);
    write_pdata_entry(&mut pdata, 2, cold_rva, cold_end, cold_unwind);

    let builder = PeBuilder::new()
        .image_base(preferred_base)
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, 36);
    (builder, player_tick, helper_rva)
}

#[test]
fn live_harvest_structure_from_mapped_image_is_aslr_independent_and_clean_room() {
    let base_a = 0x1_4000_0000;
    let base_b = 0x7FF7_1234_0000;
    let (builder_a, player_tick, helper_rva) = build_live_structure_pe(base_a, base_a);
    // Simulate ASLR load relocation: OptionalHeader.ImageBase stays base_a while
    // absolute pointers inside .rdata are relocated to runtime base_b.
    let (builder_b, player_tick_b, helper_b) = build_live_structure_pe(base_a, base_b);
    assert_eq!(player_tick, player_tick_b);
    assert_eq!(helper_rva, helper_b);

    let file_a = builder_a.build_file();
    let sha = file_sha256(&file_a);
    let mapped_a = builder_a.build_mapped();
    let mapped_b = builder_b.build_mapped();

    let img_a = PeImage::from_mapped(&mapped_a, base_a).unwrap();
    let img_b = PeImage::from_mapped(&mapped_b, base_b).unwrap();
    assert_eq!(img_b.image_base(), base_b);
    assert_eq!(img_b.preferred_image_base(), base_a);

    // Auto-derived from RTTI vtables + registries (empty targets slice).
    let batch_a = harvest_structure(&img_a, &sha, &[], 64);
    let batch_b = harvest_structure(&img_b, &sha, &[], 64);

    assert_eq!(batch_a.schema, STRUCTURE_V2_SCHEMA);
    assert_eq!(batch_a.build, sha);
    assert_eq!(batch_a.image_base, base_a);
    assert_eq!(batch_b.image_base, base_a);
    assert_eq!(batch_a.provider, "sledgehammer.live_flow");
    assert_eq!(batch_a.jdk_version, "none");
    assert!(!batch_a.settings.c_output);
    assert_eq!(batch_a.settings.analysis_mode, "in_memory_flow");

    // Entire StructureBatch (including preferred image_base, RVAs, sites, calls) is identical!
    assert_eq!(batch_a, batch_b);
    assert_eq!(batch_a.functions.len(), 2);
    let tick_fn = batch_a
        .functions
        .iter()
        .find(|f| f.entry_rva == player_tick)
        .expect("player_tick missing");
    assert_eq!(tick_fn.status, FunctionStatus::Ok);
    assert!(tick_fn
        .calls
        .iter()
        .any(|c| !c.indirect && c.callee_rva == Some(helper_rva)));

    // Sites from both primary chunk (+0x40) and chained cold chunk (+0x78) are captured.
    assert!(tick_fn.sites.iter().any(|s| {
        s.access == AccessKind::Read
            && s.offset == 0x40
            && s.width == 4
            && s.owner.kind == OwnerKind::RttiThis
            && s.owner.type_name.as_deref() == Some("PlayerCharacter")
    }));
    assert!(tick_fn.sites.iter().any(|s| {
        s.access == AccessKind::Write
            && s.offset == 0x78
            && s.width == 4
            && s.owner.kind == OwnerKind::RttiThis
    }));

    // Validates cleanly through StructureBatch::parse and validate_against_image for BOTH batches.
    let json_bytes = serde_json::to_vec_pretty(&batch_a).unwrap();
    let parsed = StructureBatch::parse(&json_bytes).unwrap();
    assert_eq!(parsed, batch_a);
    let file_img_a = PeImage::from_file_bytes(&file_a).unwrap();
    batch_a
        .validate_against_image(&file_a, &file_img_a)
        .unwrap();
    batch_b
        .validate_against_image(&file_a, &file_img_a)
        .unwrap();

    // Clean-room verification: zero code bytes, hex patterns, or disassembly in output.
    let json_text = String::from_utf8(json_bytes).unwrap().to_ascii_lowercase();
    for forbidden in ["48 89 5c", "48895c", "mov ", "sub rsp", "jmp ", "ret"] {
        assert!(
            !json_text.contains(forbidden),
            "forbidden code/disasm token '{forbidden}' leaked into structure batch"
        );
    }

    // RTTI prioritization over registry targets when max_functions == 1 (note helper_rva is
    // after player_tick here, so test with catalog directly as well):
    let cat_b = catalog::harvest(&img_b);
    let prioritized = harvest_structure_with_catalog(&img_b, &sha, &cat_b, &[], 1);
    assert_eq!(prioritized.functions.len(), 1);
    assert_eq!(prioritized.functions[0].entry_rva, player_tick);

    // Explicit deduplicated/sorted target list & max_functions cap:
    let explicit = harvest_structure(&img_a, &sha, &[helper_rva, player_tick, helper_rva], 1);
    assert_eq!(explicit.functions.len(), 1);
    assert_eq!(explicit.functions[0].entry_rva, player_tick);
}

#[test]
fn compile_runtime_cli_produces_stripped_o1_table() {
    let g = sample_game(0, false, false);
    let mut exe_bytes = g.builder.build_file();
    let img = PeImage::from_file_bytes(&exe_bytes).unwrap();
    let sha = file_sha256(&exe_bytes);

    let mut table = sample_table();
    // Keep only function anchors with >= 12 bytes or ensure all anchors resolve;
    // sample_table has 5 anchors, let's verify all resolve and regenerate populates builds[sha].
    let (mut populated, report) = regenerate(
        &table,
        &NewBuild {
            exe_sha256: sha.clone(),
            exe_version: "1.0.0.0".to_owned(),
            steam_build_id: Some(1001),
        },
        &img,
    )
    .unwrap();
    assert!(!report.has_broken(), "{report:?}");

    // Also tag one anchor with icf_shared + IntraFuncCallSite to confirm metadata propagates.
    populated
        .anchors
        .get_mut("player.get_health")
        .unwrap()
        .icf_shared = true;
    populated
        .anchors
        .get_mut("player.get_health")
        .unwrap()
        .hook_mechanism = Some(HookPreference::IntraFuncCallSite);
    // Add an anchor missing from builds[sha] to confirm quarantine sentinel output.
    populated.anchors.insert(
        "player.missing_stub".to_owned(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 C3").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    table = populated;

    let dir = tempfile::tempdir().unwrap();
    let table_path = dir.path().join("anchors.json");
    let exe_path = dir.path().join("game.exe");
    let out_path = dir.path().join("runtime.json");
    std::fs::write(&table_path, serde_json::to_vec_pretty(&table).unwrap()).unwrap();
    std::fs::write(&exe_path, &exe_bytes).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args([
            "compile-runtime",
            "--table",
            table_path.to_str().unwrap(),
            "--exe",
            exe_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--prologue-len",
            "12",
            "--json",
        ])
        .output()
        .unwrap();
    let combined = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{combined}");

    let summary: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["schema"], RUNTIME_TABLE_SCHEMA);
    assert_eq!(summary["build"], sha);
    assert_eq!(summary["quarantined"], 1);
    assert_eq!(summary["icf_shared"], 1);

    let rt_bytes = std::fs::read(&out_path).unwrap();
    let rt_text = String::from_utf8(rt_bytes.clone()).unwrap();
    assert!(!rt_text.contains("\"signatures\""), "{rt_text}");
    assert!(!rt_text.contains("string_ref"), "{rt_text}");
    assert!(!rt_text.contains("vtable_slot"), "{rt_text}");

    let rt: RuntimeTable = serde_json::from_slice(&rt_bytes).unwrap();
    assert_eq!(rt.schema, RUNTIME_TABLE_SCHEMA);
    rt.validate().unwrap();

    let apply_entry = &rt.entries["player.apply_damage"];
    assert!(!apply_entry.quarantined);
    assert_eq!(apply_entry.prologue.as_ref().unwrap().len(), 12);

    let icf_entry = &rt.entries["player.get_health"];
    assert!(icf_entry.icf_shared);
    assert_eq!(
        icf_entry.hook_mechanism,
        Some(HookPreference::IntraFuncCallSite)
    );

    let missing_entry = &rt.entries["player.missing_stub"];
    assert!(missing_entry.quarantined);
    assert_eq!(missing_entry.value, 0);

    // O(1) RuntimeTable::resolve succeeds for every expected anchor.
    let resolved = rt.resolve(&sha, &img);
    assert!(resolved.known_build);
    for (name, expected_rva) in &g.expected {
        assert_eq!(resolved.rva(name), Some(Rva(*expected_rva)), "{name}");
    }
    assert!(resolved.rva("player.missing_stub").is_none());

    // Mutate one byte of player.apply_damage's prologue in the image; O(1) prologue check catches it!
    let expected_apply = g
        .expected
        .iter()
        .find(|(n, _)| *n == "player.apply_damage")
        .unwrap()
        .1;
    let file_off = {
        let sec = img.section_for(u64::from(expected_apply)).unwrap();
        sec.raw_offset as usize + (expected_apply - sec.virtual_address) as usize
    };
    exe_bytes[file_off] ^= 0xFF;
    let mutated_img = PeImage::from_file_bytes(&exe_bytes).unwrap();
    let mutated_res = rt.resolve(&sha, &mutated_img);
    assert!(mutated_res.rva("player.apply_damage").is_none());
    assert!(mutated_res.failed["player.apply_damage"]
        .attempts
        .iter()
        .any(|m| m.contains("prologue mismatch")));

    // Missing required flags and out-of-range --prologue-len exit non-zero cleanly.
    let bad = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(["compile-runtime", "--table", table_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad.status.success());

    for invalid_len in ["4", "7", "17", "20"] {
        let bad_len = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .args([
                "compile-runtime",
                "--table",
                table_path.to_str().unwrap(),
                "--exe",
                exe_path.to_str().unwrap(),
                "--out",
                out_path.to_str().unwrap(),
                "--prologue-len",
                invalid_len,
            ])
            .output()
            .unwrap();
        assert!(!bad_len.status.success(), "--prologue-len {invalid_len}");
    }

    let zero_len = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args([
            "compile-runtime",
            "--table",
            table_path.to_str().unwrap(),
            "--exe",
            exe_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--prologue-len",
            "0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(zero_len.status.success());
    let zero_summary: serde_json::Value = serde_json::from_slice(&zero_len.stdout).unwrap();
    assert_eq!(zero_summary["with_prologue"], 0);
}
