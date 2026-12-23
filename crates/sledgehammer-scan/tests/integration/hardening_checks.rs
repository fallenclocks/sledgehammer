//! Integration tests for hardening checks A, C, and D in `sledgehammer-scan`.

use std::collections::{BTreeMap, BTreeSet};

use sledgehammer_scan::testing::{sample_game, sample_table_json, Blob, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{
    matches_bytes_at, resolve, resolve_with_holds, resolve_with_policy, Anchor, AnchorTable,
    BuildEntry, BytePattern, DomainLookupError, HookPreference, PeImage, ResolutionHolds,
    ResolveOptions, ResolvePolicy, ResolvedSource, RuntimeEntry, RuntimeFunction, RuntimeTable,
    Rva, Signature, TargetKind, RUNTIME_TABLE_SCHEMA,
};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn align_up(value: usize, align: usize) -> usize {
    value.div_ceil(align) * align
}

/// Minimal PE32+ file builder allowing custom sparse section RVAs (megabytes apart)
/// so chained `.pdata` fragments can be placed across distant executable sections.
fn build_sparse_pe(
    sections: &[(&str, u32, u32, Vec<u8>)],
    pdata_dir: Option<(u32, u32)>,
) -> Vec<u8> {
    const FILE_ALIGN: usize = 0x200;
    const HEADERS_SIZE: usize = 0x400;
    const E_LFANEW: usize = 0x80;
    const OPT_SIZE: usize = 0xF0;

    let mut raw_offsets = Vec::with_capacity(sections.len());
    let mut cursor = HEADERS_SIZE;
    let mut max_va = 0x1000u32;
    for &(_, rva, _, ref data) in sections {
        raw_offsets.push(cursor);
        cursor += align_up(data.len().max(FILE_ALIGN), FILE_ALIGN);
        let end_va = rva + align_up(data.len().max(0x1000), 0x1000) as u32;
        max_va = max_va.max(end_va);
    }

    let mut out = vec![0u8; cursor];
    let put16 =
        |buf: &mut [u8], at: usize, v: u16| buf[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let put32 =
        |buf: &mut [u8], at: usize, v: u32| buf[at..at + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |buf: &mut [u8], at: usize, v: u64| buf[at..at + 8].copy_from_slice(&v.to_le_bytes());

    put16(&mut out, 0, 0x5A4D);
    put32(&mut out, 0x3C, E_LFANEW as u32);
    put32(&mut out, E_LFANEW, 0x0000_4550);
    let fh = E_LFANEW + 4;
    put16(&mut out, fh, 0x8664);
    put16(&mut out, fh + 2, sections.len() as u16);
    put16(&mut out, fh + 16, OPT_SIZE as u16);
    put16(&mut out, fh + 18, 0x0022);
    let oh = fh + 20;
    put16(&mut out, oh, 0x020B);
    put64(&mut out, oh + 24, 0x1_4000_0000);
    put32(&mut out, oh + 32, 0x1000);
    put32(&mut out, oh + 36, FILE_ALIGN as u32);
    put32(&mut out, oh + 56, max_va);
    put32(&mut out, oh + 60, HEADERS_SIZE as u32);
    put32(&mut out, oh + 108, 16);
    if let Some((rva, size)) = pdata_dir {
        put32(&mut out, oh + 112 + 3 * 8, rva);
        put32(&mut out, oh + 116 + 3 * 8, size);
    }

    let table = oh + OPT_SIZE;
    for (idx, ((name, rva, chars, data), &raw_off)) in sections.iter().zip(&raw_offsets).enumerate()
    {
        let at = table + idx * 40;
        out[at..at + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut out, at + 8, data.len() as u32);
        put32(&mut out, at + 12, *rva);
        put32(
            &mut out,
            at + 16,
            align_up(data.len().max(FILE_ALIGN), FILE_ALIGN) as u32,
        );
        put32(&mut out, at + 20, raw_off as u32);
        put32(&mut out, at + 36, *chars);
        out[raw_off..raw_off + data.len()].copy_from_slice(data);
    }
    out
}

fn write_runtime_fn(blob: &mut Blob, index: usize, begin: u32, end: u32, unwind: u32) {
    let at = index * 12;
    blob.put_u32(at, begin);
    blob.put_u32(at + 4, end);
    blob.put_u32(at + 8, unwind);
}

#[test]
fn function_ranges_stitches_distant_chained_fragments_and_stops_on_cycles() {
    let text_rva = 0x0000_1000u32;
    let cold1_rva = 0x0020_1000u32; // +2 MiB away
    let cold2_rva = 0x0060_1000u32; // +6 MiB away
    let rdata_rva = 0x0080_1000u32;
    let pdata_rva = 0x0081_1000u32;

    let text = Blob::code(text_rva, 0x400);
    let cold1 = Blob::code(cold1_rva, 0x200);
    let cold2 = Blob::code(cold2_rva, 0x200);
    let mut rdata = Blob::data(rdata_rva, 0x400);

    // Primary function P and unrelated function U in `.text`.
    let p_begin = text_rva + 0x40;
    let p_end = text_rva + 0x90;
    let u_begin = text_rva + 0x100;
    let u_end = text_rva + 0x150;
    // Two cold fragments megabytes away in executable sections.
    let c1_begin = cold1_rva + 0x20;
    let c1_end = cold1_rva + 0x60;
    let c2_begin = cold2_rva + 0x40;
    let c2_end = cold2_rva + 0xA0;
    // Cyclic pair Y1 <-> Y2 and self-cycle S in `.text`.
    let y1_begin = text_rva + 0x200;
    let y1_end = text_rva + 0x220;
    let y2_begin = text_rva + 0x240;
    let y2_end = text_rva + 0x260;
    let s_begin = text_rva + 0x300;
    let s_end = text_rva + 0x320;
    // Bogus non-executable range inside `.rdata` that claims parent = P.
    let non_exec_begin = rdata_rva + 0x300;
    let non_exec_end = rdata_rva + 0x320;

    // UNWIND_INFO records in `.rdata`:
    // +0x00: primary UNWIND_INFO (version=1, flags=0, codes=0)
    let unwind_primary = rdata.put(0x00, &[0x01, 0x00, 0x00, 0x00]);
    // +0x20: chained UNWIND_INFO for C1 -> parent P (flags = 4 => byte0 = 0x21)
    let unwind_c1 = rdata.put(0x20, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x24, p_begin);
    rdata.put_u32(0x28, p_end);
    rdata.put_u32(0x2C, unwind_primary);
    // +0x40: chained UNWIND_INFO for C2 -> parent C1 (2-hop chain!)
    let unwind_c2 = rdata.put(0x40, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x44, c1_begin);
    rdata.put_u32(0x48, c1_end);
    rdata.put_u32(0x4C, unwind_c1);
    // +0x60: cycle Y1 -> Y2
    let unwind_y1 = rdata.put(0x60, &[0x21, 0x00, 0x00, 0x00]);
    // +0x80: cycle Y2 -> Y1
    let unwind_y2 = rdata.put(0x80, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x64, y2_begin);
    rdata.put_u32(0x68, y2_end);
    rdata.put_u32(0x6C, unwind_y2);
    rdata.put_u32(0x84, y1_begin);
    rdata.put_u32(0x88, y1_end);
    rdata.put_u32(0x8C, unwind_y1);
    // +0xA0: self-cycle S -> S
    let unwind_s = rdata.put(0xA0, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0xA4, s_begin);
    rdata.put_u32(0xA8, s_end);
    rdata.put_u32(0xAC, unwind_s);

    // .pdata sorted by `begin`, including an exact duplicate of C1 and the non-exec entry.
    let mut pdata = Blob::data(pdata_rva, 12 * 9);
    let entries = [
        (p_begin, p_end, unwind_primary),
        (u_begin, u_end, unwind_primary),
        (y1_begin, y1_end, unwind_y1),
        (y2_begin, y2_end, unwind_y2),
        (s_begin, s_end, unwind_s),
        (c1_begin, c1_end, unwind_c1),
        (c1_begin, c1_end, unwind_c1), // duplicate entry to verify dedup
        (c2_begin, c2_end, unwind_c2),
        (non_exec_begin, non_exec_end, unwind_c1),
    ];
    for (idx, (b, e, u)) in entries.iter().enumerate() {
        write_runtime_fn(&mut pdata, idx, *b, *e, *u);
    }

    let file = build_sparse_pe(
        &[
            (".text", text_rva, SCN_CODE, text.bytes),
            (".cold1", cold1_rva, SCN_CODE, cold1.bytes),
            (".cold2", cold2_rva, SCN_CODE, cold2.bytes),
            (".rdata", rdata_rva, SCN_RDATA, rdata.bytes),
            (".pdata", pdata_rva, SCN_RDATA, pdata.bytes),
        ],
        Some((pdata_rva, (entries.len() * 12) as u32)),
    );
    let image = PeImage::from_file_bytes(&file).unwrap();

    let p_rf = RuntimeFunction {
        begin: p_begin,
        end: p_end,
        unwind: unwind_primary,
    };
    let c1_rf = RuntimeFunction {
        begin: c1_begin,
        end: c1_end,
        unwind: unwind_c1,
    };
    let c2_rf = RuntimeFunction {
        begin: c2_begin,
        end: c2_end,
        unwind: unwind_c2,
    };
    assert!(!image.is_chained_fragment(p_rf));
    assert!(image.is_chained_fragment(c1_rf));
    assert!(image.is_chained_fragment(c2_rf));

    let ranges = image.function_ranges(Rva(p_begin));
    assert_eq!(ranges, vec![p_rf, c1_rf, c2_rf]);
    assert!(ranges[2].begin - ranges[0].begin >= 6 * 1024 * 1024);

    // Chained fragment, unrelated function, and cycles do not claim P's ranges or loop.
    assert!(image.function_ranges(Rva(c1_begin)).is_empty());
    assert_eq!(
        image.function_ranges(Rva(u_begin)),
        vec![RuntimeFunction {
            begin: u_begin,
            end: u_end,
            unwind: unwind_primary,
        }]
    );
    assert!(image.function_ranges(Rva(y1_begin)).is_empty());
    assert!(image.function_ranges(Rva(s_begin)).is_empty());
}

#[test]
fn anchor_metadata_validation_and_backwards_compat_fingerprint() {
    let legacy: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    legacy.validate().unwrap();
    let legacy_fp = legacy.fingerprint();
    let legacy_json = serde_json::to_string(&legacy).unwrap();
    for absent_key in ["domain", "prologue", "icf_shared", "hook_mechanism"] {
        assert!(
            !legacy_json.contains(absent_key),
            "unexpected key {absent_key}"
        );
    }
    let roundtrip: AnchorTable = serde_json::from_str(&legacy_json).unwrap();
    assert_eq!(roundtrip.fingerprint(), legacy_fp);

    let fn_sig = vec![Signature::Pattern {
        pattern: BytePattern::parse("48 89 5C 24 ?? 57").unwrap(),
        offset: 0,
        rip: None,
    }];
    let field_sig = vec![Signature::FieldDisp {
        pattern: Some(BytePattern::parse("8B 81 ?? ?? ?? ?? C3").unwrap()),
        string: None,
        offset: 0,
        disp_at: 2,
        size: 4,
    }];

    // Valid builder usage.
    let valid = Anchor::new(TargetKind::Function, fn_sig.clone())
        .with_domain("combat.core_v1-a")
        .with_prologue(BytePattern::parse("48 ?? 5C ??").unwrap())
        .with_icf_shared(true)
        .with_hook_mechanism(HookPreference::IntraFuncCallSite);
    valid.validate().unwrap();

    // icf_shared + inline_prologue must fail closed.
    let bad_icf = Anchor::new(TargetKind::Function, fn_sig.clone())
        .with_icf_shared(true)
        .with_hook_mechanism(HookPreference::InlinePrologue);
    assert_eq!(
        bad_icf.validate().unwrap_err(),
        "icf_shared anchor cannot use inline_prologue hook mechanism"
    );

    // Other hook preferences remain allowed on icf_shared.
    for pref in [
        HookPreference::IntraFuncCallSite,
        HookPreference::RdataVtableSlot,
        HookPreference::InstanceShadowVtable,
    ] {
        Anchor::new(TargetKind::Function, fn_sig.clone())
            .with_icf_shared(true)
            .with_hook_mechanism(pref)
            .validate()
            .unwrap();
    }

    // Prologue validation: length 4..=32, >= 2 concrete bytes, forbidden on FieldOffset.
    assert!(Anchor::new(TargetKind::Function, fn_sig.clone())
        .with_prologue(BytePattern::parse("48 89 5C").unwrap())
        .validate()
        .is_err());
    let long_33 = vec!["90"; 33].join(" ");
    assert!(Anchor::new(TargetKind::Function, fn_sig.clone())
        .with_prologue(BytePattern::parse(&long_33).unwrap())
        .validate()
        .is_err());
    let ok_32 = vec!["90"; 32].join(" ");
    Anchor::new(TargetKind::Function, fn_sig.clone())
        .with_prologue(BytePattern::parse(&ok_32).unwrap())
        .validate()
        .unwrap();
    assert!(Anchor::new(TargetKind::Function, fn_sig.clone())
        .with_prologue(BytePattern::parse("48 ?? ?? ??").unwrap())
        .validate()
        .is_err());
    assert!(Anchor::new(TargetKind::FieldOffset, field_sig)
        .with_prologue(BytePattern::parse("48 89 5C 24").unwrap())
        .validate()
        .is_err());

    // Domain validation: non-empty, <= 64, ASCII [a-z0-9._-].
    for bad_domain in ["", "Combat", "save/io", "bad space", &"a".repeat(65)] {
        assert!(
            Anchor::new(TargetKind::Function, fn_sig.clone())
                .with_domain(bad_domain)
                .validate()
                .is_err(),
            "domain '{bad_domain}' should be rejected"
        );
    }
    Anchor::new(TargetKind::Function, fn_sig)
        .with_domain("a".repeat(64))
        .validate()
        .unwrap();
}

#[test]
fn resolve_policies_enforce_zero_sweep_and_prologue_invariants() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();

    let apply_rva = Rva(game.expected[0].1);
    let mut table = AnchorTable::new();

    // Give `player.apply_damage` multi-signatures that scan `.text` and match a DIFFERENT
    // function (`world.spawn_item`), plus a non-matching signature. Under `Standard`, the
    // multi-signature scan runs and rejects the stored offset; under `KnownBuildPrologueOnly`
    // and `StrictKnownBuild`, zero `.text` scans run and the O(1) prologue check succeeds!
    let conflicting_sigs = vec![
        Signature::Pattern {
            pattern: BytePattern::parse("48 8B C4 55 41 56 41 57").unwrap(),
            offset: 0,
            rip: None,
        },
        Signature::Pattern {
            pattern: BytePattern::parse("0F 0B 0F 0B 0F 0B 0F 0B").unwrap(),
            offset: 0,
            rip: None,
        },
    ];
    let prologue = BytePattern::parse("48 89 5C 24 ?? 57 48 83").unwrap();
    matches_bytes_at(&image, apply_rva, &prologue).unwrap();

    table.anchors.insert(
        "player.apply_damage".into(),
        Anchor::new(TargetKind::Function, conflicting_sigs).with_prologue(prologue.clone()),
    );
    table.anchors.insert(
        "world.player_singleton".into(),
        Anchor::new(
            TargetKind::Data,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 48 8B 05").unwrap(),
                offset: 4,
                rip: Some(sledgehammer_scan::RipOperand {
                    disp_at: 3,
                    insn_len: 7,
                }),
            }],
        ),
    );

    let mut build = BuildEntry::default();
    build
        .offsets
        .insert("player.apply_damage".into(), apply_rva);
    build
        .offsets
        .insert("world.player_singleton".into(), Rva(game.expected[3].1));
    table.builds.insert(SHA_A.into(), build);
    table.validate().unwrap();

    let opts = ResolveOptions::default();

    // Standard runs multi-sig verification on player.apply_damage and fails due to disagreement.
    let std_res = resolve_with_policy(&table, SHA_A, &image, &opts, None, ResolvePolicy::Standard);
    assert!(std_res.failed.contains_key("player.apply_damage"));
    assert!(std_res.failed["player.apply_damage"]
        .summary()
        .contains("disagrees"));

    // Also verify KnownBuildPrologueOnly / StrictKnownBuild succeed when `.text` has NO pattern
    // match at all (all dead patterns).
    let mut no_match_table = table.clone();
    no_match_table
        .anchors
        .get_mut("player.apply_damage")
        .unwrap()
        .signatures = vec![
        Signature::Pattern {
            pattern: BytePattern::parse("0F 0B 0F 0B 0F 0B 0F 0B").unwrap(),
            offset: 0,
            rip: None,
        },
        Signature::Pattern {
            pattern: BytePattern::parse("F4 F4 F4 F4 F4 F4 F4 F4").unwrap(),
            offset: 0,
            rip: None,
        },
    ];
    for t in [&table, &no_match_table] {
        for policy in [
            ResolvePolicy::KnownBuildPrologueOnly,
            ResolvePolicy::StrictKnownBuild,
        ] {
            let res = resolve_with_policy(t, SHA_A, &image, &opts, None, policy);
            assert!(res.known_build);
            assert!(res.failed.is_empty(), "{policy:?}: {:?}", res.failed);
            assert_eq!(res.rva("player.apply_damage"), Some(apply_rva));
            assert_eq!(
                res.resolved["player.apply_damage"].source,
                ResolvedSource::Table
            );
        }
    }

    // Mutating one byte at the target prologue RVA fails closed immediately under ALL policies.
    let text_sec = image.sections()[0].clone();
    let file_off = text_sec.raw_offset as usize + (apply_rva.0 - text_sec.virtual_address) as usize;
    let mut mutated_bytes = bytes.clone();
    mutated_bytes[file_off] ^= 0xFF;
    let mutated = PeImage::from_file_bytes(&mutated_bytes).unwrap();
    for policy in [
        ResolvePolicy::Standard,
        ResolvePolicy::KnownBuildPrologueOnly,
        ResolvePolicy::StrictKnownBuild,
    ] {
        let res = resolve_with_policy(&no_match_table, SHA_A, &mutated, &opts, None, policy);
        assert!(res.rva("player.apply_damage").is_none());
        assert!(
            res.failed["player.apply_damage"]
                .summary()
                .contains("prologue mismatch"),
            "{policy:?}: {}",
            res.failed["player.apply_damage"].summary()
        );
    }
    // Even with a single matching `StringRef` under `Standard`, prologue mismatch fails closed.
    let mut sig_table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    sig_table
        .anchors
        .get_mut("player.apply_damage")
        .unwrap()
        .prologue = Some(prologue);
    let std_mutated = resolve_with_policy(
        &sig_table,
        SHA_B,
        &mutated,
        &opts,
        None,
        ResolvePolicy::Standard,
    );
    assert!(std_mutated.failed["player.apply_damage"]
        .summary()
        .contains("prologue mismatch"));

    // StrictKnownBuild on unknown build refuses scanning completely and writes no cache.
    let dir = tempfile::tempdir().unwrap();
    let cached_opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_path_buf()),
        ignore_cache: false,
    };
    let clean_table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    let strict_unknown = resolve_with_policy(
        &clean_table,
        SHA_B,
        &image,
        &cached_opts,
        None,
        ResolvePolicy::StrictKnownBuild,
    );
    assert!(!strict_unknown.known_build);
    assert!(strict_unknown.resolved.is_empty());
    assert_eq!(strict_unknown.failed.len(), clean_table.anchors.len());
    for failure in strict_unknown.failed.values() {
        assert_eq!(
            failure.summary(),
            "unknown build: scanning disabled by strict_known_build policy"
        );
    }
    assert!(!cached_opts.cache_path(SHA_B).unwrap().exists());

    // KnownBuildPrologueOnly still allows fallback scanning on an unknown build.
    let fallback_unknown = resolve_with_policy(
        &clean_table,
        SHA_B,
        &image,
        &opts,
        None,
        ResolvePolicy::KnownBuildPrologueOnly,
    );
    assert!(fallback_unknown.failed.is_empty());
    assert_eq!(fallback_unknown.resolved.len(), clean_table.anchors.len());
}

#[test]
fn runtime_table_compile_roundtrip_resolve_and_quarantine() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();

    let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    table.anchors.insert(
        "player.health_offset".into(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 81 ?? ?? ?? ?? C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 4,
            }],
        )
        .with_domain("combat"),
    );
    table.anchors.insert(
        "missing.fn".into(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("0F 0B 0F 0B 0F 0B").unwrap(),
                offset: 0,
                rip: None,
            }],
        ),
    );
    table.anchors.insert(
        "missing.field".into(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("0F 0B 0F 0B 0F 0B").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 4,
            }],
        ),
    );

    table.anchors.get_mut("player.apply_damage").unwrap().domain = Some("combat".into());
    let icf_anchor = table.anchors.get_mut("player.get_health").unwrap();
    icf_anchor.icf_shared = true;
    icf_anchor.hook_mechanism = Some(HookPreference::IntraFuncCallSite);

    let mut build = BuildEntry::default();
    for (id, rva) in &game.expected {
        build.offsets.insert((*id).to_owned(), Rva(*rva));
    }
    build
        .offsets
        .insert("player.health_offset".into(), Rva(0x130));
    table.builds.insert(SHA_A.into(), build);

    let rt = RuntimeTable::compile(&table, SHA_A, &image, 12).unwrap();
    assert_eq!(rt.schema, RUNTIME_TABLE_SCHEMA);
    assert!(rt.entries["missing.fn"].quarantined);
    assert_eq!(rt.entries["missing.fn"].value, 0);
    assert!(rt.entries["missing.field"].quarantined);
    assert_eq!(rt.entries["missing.field"].value, u32::MAX);
    assert_eq!(
        rt.entries["player.apply_damage"]
            .prologue
            .as_ref()
            .unwrap()
            .len(),
        12
    );
    assert!(rt.entries["world.player_singleton"].prologue.is_none());
    assert!(rt.entries["player.health_offset"].prologue.is_none());

    // Verify prologue_len clamping (8..=16) and disabling (0).
    let rt_clamped_low = RuntimeTable::compile(&table, SHA_A, &image, 3).unwrap();
    assert_eq!(
        rt_clamped_low.entries["player.apply_damage"]
            .prologue
            .as_ref()
            .unwrap()
            .len(),
        8
    );
    let rt_clamped_high = RuntimeTable::compile(&table, SHA_A, &image, 30).unwrap();
    assert_eq!(
        rt_clamped_high.entries["player.apply_damage"]
            .prologue
            .as_ref()
            .unwrap()
            .len(),
        16
    );
    let rt_no_cap = RuntimeTable::compile(&table, SHA_A, &image, 0).unwrap();
    assert!(rt_no_cap.entries["player.apply_damage"].prologue.is_none());

    // JSON round-trip contains ZERO multi-anchor signature artifacts.
    let json = serde_json::to_string_pretty(&rt).unwrap();
    for forbidden in [
        "\"signatures\"",
        "\"pattern\"",
        "\"string_ref\"",
        "\"vtable_slot\"",
        "\"field_disp\"",
        "\"field_insn\"",
    ] {
        assert!(
            !json.contains(forbidden),
            "leaked {forbidden} into runtime JSON"
        );
    }
    let decoded: RuntimeTable = serde_json::from_str(&json).unwrap();
    decoded.validate().unwrap();
    assert_eq!(decoded, rt);

    // Exact build resolves all non-quarantined entries, and quarantines sentinels.
    let ok_res = decoded.resolve(SHA_A, &image);
    assert!(ok_res.known_build);
    assert_eq!(
        ok_res.rva("player.apply_damage"),
        Some(Rva(game.expected[0].1))
    );
    assert_eq!(ok_res.rva("player.health_offset"), Some(Rva(0x130)));
    assert!(ok_res.failed.contains_key("missing.fn"));
    assert!(ok_res.failed.contains_key("missing.field"));

    // Unknown build fails closed for every entry with zero `.text` reads.
    let unknown_res = decoded.resolve(SHA_B, &image);
    assert!(!unknown_res.known_build);
    assert!(unknown_res.resolved.is_empty());
    assert_eq!(unknown_res.failed.len(), decoded.entries.len());

    // Mutate 1 byte in player.apply_damage prologue -> fails closed!
    let apply_rva = game.expected[0].1;
    let text_sec = image.sections()[0].clone();
    let file_off = text_sec.raw_offset as usize + (apply_rva - text_sec.virtual_address) as usize;
    let mut mutated_bytes = bytes.clone();
    mutated_bytes[file_off + 2] ^= 0x01;
    let mutated = PeImage::from_file_bytes(&mutated_bytes).unwrap();
    let mutated_res = decoded.resolve(SHA_A, &mutated);
    assert!(mutated_res.rva("player.apply_damage").is_none());
    assert!(mutated_res.failed["player.apply_damage"]
        .summary()
        .contains("prologue mismatch"));
    assert!(mutated_res.rva("player.get_health").is_some());

    // Validation catches corrupted sentinels and icf_shared + inline_prologue.
    let mut bad_sentinel = decoded.clone();
    bad_sentinel.entries.insert(
        "forged".into(),
        RuntimeEntry {
            kind: TargetKind::Function,
            value: 0,
            quarantined: false,
            prologue: None,
            domain: None,
            icf_shared: false,
            hook_mechanism: None,
        },
    );
    assert!(bad_sentinel.validate().is_err());

    let mut bad_field_sentinel = decoded.clone();
    bad_field_sentinel.entries.insert(
        "forged_field".into(),
        RuntimeEntry {
            kind: TargetKind::FieldOffset,
            value: u32::MAX,
            quarantined: false,
            prologue: None,
            domain: None,
            icf_shared: false,
            hook_mechanism: None,
        },
    );
    assert!(bad_field_sentinel.validate().is_err());

    // RuntimeTable::resolve refuses invalid tables cleanly.
    let bad_res = bad_sentinel.resolve(SHA_A, &image);
    assert!(bad_res.resolved.is_empty());
    assert_eq!(bad_res.failed.len(), bad_sentinel.entries.len());
}

#[test]
fn atomic_capability_domain_quarantine_isolates_broken_domains() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();

    let apply_rva = Rva(game.expected[0].1);
    let tick_rva = Rva(game.expected[1].1);
    let misc_rva = Rva(game.expected[3].1);

    let mut table = AnchorTable::new();
    table.anchors.insert(
        "combat.apply_damage".into(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 89 5C 24 ?? 57 48 83 EC 20 8B FA").unwrap(),
                offset: 0,
                rip: None,
            }],
        )
        .with_domain("combat"),
    );
    table.anchors.insert(
        "combat.health_offset".into(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("0F 0B 0F 0B 0F 0B").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 4,
            }],
        )
        .with_domain("combat"),
    );
    table.anchors.insert(
        "world_clock.tick".into(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("40 53 48 83 EC 20 E8").unwrap(),
                offset: 6,
                rip: Some(sledgehammer_scan::RipOperand {
                    disp_at: 1,
                    insn_len: 5,
                }),
            }],
        )
        .with_domain("world_clock"),
    );
    table.anchors.insert(
        "misc.singleton".into(),
        Anchor::new(
            TargetKind::Data,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 83 EC 28 48 8B 05").unwrap(),
                offset: 4,
                rip: Some(sledgehammer_scan::RipOperand {
                    disp_at: 3,
                    insn_len: 7,
                }),
            }],
        ),
    );
    let mut build = BuildEntry::default();
    build
        .offsets
        .insert("combat.apply_damage".into(), apply_rva);
    build.offsets.insert("world_clock.tick".into(), tick_rva);
    build.offsets.insert("misc.singleton".into(), misc_rva);
    // Note: combat.health_offset is missing in build AND its signature fails!
    table.builds.insert(SHA_A.into(), build);

    let res = resolve(&table, SHA_A, &image, &ResolveOptions::default());
    assert_eq!(res.rva("combat.apply_damage"), Some(apply_rva));
    assert_eq!(res.rva("combat.health_offset"), None);
    assert_eq!(res.rva("world_clock.tick"), Some(tick_rva));

    let dq = res.domain_quarantine(&table);
    assert_eq!(
        dq.quarantined,
        BTreeMap::from([("combat".to_owned(), vec!["combat.health_offset".to_owned()])])
    );
    assert!(dq.is_quarantined("combat"));
    assert!(!dq.is_quarantined("world_clock"));

    // Both combat.apply_damage (resolved) and combat.health_offset (failed) fail rva_checked
    // with DomainLookupError::Quarantined!
    for id in ["combat.apply_damage", "combat.health_offset"] {
        assert_eq!(
            res.rva_checked(&table, id),
            Err(DomainLookupError::Quarantined {
                domain: "combat".to_owned(),
                failed_ids: vec!["combat.health_offset".to_owned()],
            })
        );
    }
    assert_eq!(res.rva_checked(&table, "world_clock.tick"), Ok(tick_rva));
    assert_eq!(res.rva_checked(&table, "misc.singleton"), Ok(misc_rva));
    assert!(matches!(
        res.rva_checked(&table, "unknown.anchor"),
        Err(DomainLookupError::Unresolved(_))
    ));

    // RuntimeTable domain quarantine behaves identically.
    let rt = RuntimeTable::compile(&table, SHA_A, &image, 8).unwrap();
    let rt_res = rt.resolve(SHA_A, &image);
    assert_eq!(rt.domain_quarantine(&rt_res), dq);
    assert_eq!(
        rt.resolve_checked(&rt_res, "combat.apply_damage"),
        Err(DomainLookupError::Quarantined {
            domain: "combat".to_owned(),
            failed_ids: vec!["combat.health_offset".to_owned()],
        })
    );
    assert_eq!(
        rt.resolve_checked(&rt_res, "world_clock.tick"),
        Ok(tick_rva)
    );

    // A review hold on world_clock.tick also quarantines domain "world_clock".
    let holds = ResolutionHolds {
        exe_sha256: SHA_A.to_owned(),
        table_fingerprint: table.fingerprint(),
        table_revision: table.revision,
        ids: BTreeSet::from(["world_clock.tick".to_owned()]),
    };
    let held_res = resolve_with_holds(&table, SHA_A, &image, &ResolveOptions::default(), &holds);
    let held_dq = held_res.domain_quarantine(&table);
    assert!(held_dq.is_quarantined("combat"));
    assert!(held_dq.is_quarantined("world_clock"));
    assert_eq!(
        held_res.rva_checked(&table, "world_clock.tick"),
        Err(DomainLookupError::Quarantined {
            domain: "world_clock".to_owned(),
            failed_ids: vec!["world_clock.tick".to_owned()],
        })
    );
}

#[test]
fn known_build_prologue_only_never_scans_omitted_or_stale_offsets() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();

    // All three anchors have valid, matching AOB signatures in `.text` / `.rdata`.
    let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    table.anchors.get_mut("player.apply_damage").unwrap().domain = Some("combat".into());
    table.anchors.get_mut("player.get_health").unwrap().domain = Some("combat".into());

    let mut build = BuildEntry::default();
    // Keep `player.apply_damage` valid; omit `player.get_health`; give `world.spawn_item`
    // a stale RVA pointing into `.rdata` (fails kind.check).
    build
        .offsets
        .insert("player.apply_damage".into(), Rva(game.expected[0].1));
    build
        .offsets
        .insert("world.spawn_item".into(), Rva(0x1_1000));
    table.builds.insert(SHA_A.into(), build);

    let dir = tempfile::tempdir().unwrap();
    let opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_path_buf()),
        ignore_cache: false,
    };

    // Under Standard, both omitted and stale anchors fall back to scanning and resolve.
    let std_res = resolve_with_policy(&table, SHA_A, &image, &opts, None, ResolvePolicy::Standard);
    assert_eq!(
        std_res.rva("player.get_health"),
        Some(Rva(game.expected[1].1))
    );
    assert_eq!(
        std_res.rva("world.spawn_item"),
        Some(Rva(game.expected[4].1))
    );

    // Under KnownBuildPrologueOnly on a known build, omitted & stale anchors MUST fail
    // closed without scanning `.text` or reading/writing cache, quarantining "combat".
    let dir_no_scan = tempfile::tempdir().unwrap();
    let opts_no_scan = ResolveOptions {
        runtime_dir: Some(dir_no_scan.path().to_path_buf()),
        ignore_cache: false,
    };
    let res = resolve_with_policy(
        &table,
        SHA_A,
        &image,
        &opts_no_scan,
        None,
        ResolvePolicy::KnownBuildPrologueOnly,
    );
    assert!(res.known_build);
    assert_eq!(
        res.rva("player.apply_damage"),
        Some(Rva(game.expected[0].1))
    );
    assert!(res.rva("player.get_health").is_none());
    assert!(res.rva("world.spawn_item").is_none());
    assert!(res.failed["player.get_health"]
        .summary()
        .contains("known_build_prologue_only"));
    assert!(res.failed["world.spawn_item"]
        .summary()
        .contains("stored offset rejected"));
    assert!(res.failed["world.spawn_item"]
        .summary()
        .contains("known_build_prologue_only"));
    assert!(!opts_no_scan.cache_path(SHA_A).unwrap().exists());
    assert_eq!(
        res.rva_checked(&table, "player.apply_damage"),
        Err(DomainLookupError::Quarantined {
            domain: "combat".to_owned(),
            failed_ids: vec!["player.get_health".to_owned()],
        })
    );
}

#[test]
fn unwind_chain_walk_handles_odd_and_even_codes_and_rejects_bad_headers_or_parents() {
    use sledgehammer_scan::testing::{section_rva, PeBuilder};

    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let pdata_rva = section_rva(2);

    let text = Blob::code(text_rva, 0x400);
    let mut rdata = Blob::data(rdata_rva, 0x400);

    let p_begin = text_rva + 0x20;
    let p_end = text_rva + 0x60;
    let c_odd_begin = text_rva + 0x100;
    let c_odd_end = text_rva + 0x130;
    let c_even_begin = text_rva + 0x180;
    let c_even_end = text_rva + 0x1B0;
    let bad_ver_begin = text_rva + 0x200;
    let bad_ver_end = text_rva + 0x220;
    let bad_parent_begin = text_rva + 0x240;
    let bad_parent_end = text_rva + 0x260;

    // Primary UNWIND_INFO (version 2, flags=0).
    let unwind_p = rdata.put(0x00, &[0x02, 0x00, 0x00, 0x00]);

    // Odd CountOfCodes = 3 -> 4 + (3 + 1) * 2 = 12 bytes before parent RUNTIME_FUNCTION.
    let unwind_odd = rdata.put(0x20, &[0x21, 0x08, 0x03, 0x00]);
    rdata.put(0x24, &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // 3 u16 unwind codes + 2-byte pad
    rdata.put_u32(0x2C, p_begin);
    rdata.put_u32(0x30, p_end);
    rdata.put_u32(0x34, unwind_p);

    // Even CountOfCodes = 2 -> 4 + 2 * 2 = 8 bytes before parent RUNTIME_FUNCTION.
    let unwind_even = rdata.put(0x50, &[0x22, 0x04, 0x02, 0x00]); // version 2 + CHAININFO
    rdata.put(0x54, &[0xAA, 0xBB, 0xCC, 0xDD]); // 2 u16 unwind codes, no extra pad
    rdata.put_u32(0x58, c_odd_begin);
    rdata.put_u32(0x5C, c_odd_end);
    rdata.put_u32(0x60, unwind_odd);

    // Invalid UNWIND_INFO version = 0 (must fail).
    let unwind_bad_ver = rdata.put(0x80, &[0x20, 0x00, 0x00, 0x00]);
    rdata.put_u32(0x84, p_begin);
    rdata.put_u32(0x88, p_end);
    rdata.put_u32(0x8C, unwind_p);

    // Chained parent pointing into `.rdata` (non-executable) must be rejected.
    let unwind_bad_parent = rdata.put(0xA0, &[0x21, 0x00, 0x00, 0x00]);
    rdata.put_u32(0xA4, rdata_rva + 0x10);
    rdata.put_u32(0xA8, rdata_rva + 0x30);
    rdata.put_u32(0xAC, unwind_p);

    let entries = [
        (p_begin, p_end, unwind_p),
        (c_odd_begin, c_odd_end, unwind_odd),
        (c_even_begin, c_even_end, unwind_even),
        (bad_ver_begin, bad_ver_end, unwind_bad_ver),
        (bad_parent_begin, bad_parent_end, unwind_bad_parent),
    ];
    let mut pdata = Blob::data(pdata_rva, entries.len() * 12);
    for (idx, (b, e, u)) in entries.iter().enumerate() {
        write_runtime_fn(&mut pdata, idx, *b, *e, *u);
    }

    let file = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, pdata_rva, (entries.len() * 12) as u32)
        .build_file();
    let image = PeImage::from_file_bytes(&file).unwrap();

    assert_eq!(image.function_start(c_odd_begin + 4), Some(Rva(p_begin)));
    assert_eq!(image.function_start(c_even_begin + 4), Some(Rva(p_begin)));
    assert_eq!(image.function_start(bad_ver_begin), None);
    assert_eq!(image.function_start(bad_parent_begin), None);
    assert!(!image.is_chained_fragment(RuntimeFunction {
        begin: bad_ver_begin,
        end: bad_ver_end,
        unwind: unwind_bad_ver,
    }));

    assert_eq!(
        image.function_ranges(Rva(p_begin)),
        vec![
            RuntimeFunction {
                begin: p_begin,
                end: p_end,
                unwind: unwind_p,
            },
            RuntimeFunction {
                begin: c_odd_begin,
                end: c_odd_end,
                unwind: unwind_odd,
            },
            RuntimeFunction {
                begin: c_even_begin,
                end: c_even_end,
                unwind: unwind_even,
            },
        ]
    );
}

#[test]
fn runtime_table_compile_quarantines_mismatched_prologue_and_preserves_zero_field_offset() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();

    let mut table = AnchorTable::new();
    let bad_prologue = BytePattern::parse("90 90 90 90 90 90 90 90").unwrap();
    table.anchors.insert(
        "player.apply_damage".into(),
        Anchor::new(
            TargetKind::Function,
            vec![Signature::Pattern {
                pattern: BytePattern::parse("48 89 5C 24 ?? 57 48 83 EC 20 8B FA").unwrap(),
                offset: 0,
                rip: None,
            }],
        )
        .with_prologue(bad_prologue.clone()),
    );
    table.anchors.insert(
        "player.vptr_offset".into(),
        Anchor::new(
            TargetKind::FieldOffset,
            vec![Signature::FieldDisp {
                pattern: Some(BytePattern::parse("8B 81 ?? ?? ?? ?? C3").unwrap()),
                string: None,
                offset: 0,
                disp_at: 2,
                size: 4,
            }],
        ),
    );
    let mut build = BuildEntry::default();
    build
        .offsets
        .insert("player.apply_damage".into(), Rva(game.expected[0].1));
    build.offsets.insert("player.vptr_offset".into(), Rva(0));
    table.builds.insert(SHA_A.into(), build);

    let rt = RuntimeTable::compile(&table, SHA_A, &image, 12).unwrap();
    // Mismatched explicit prologue must be quarantined at compile time without altering `prologue`.
    let bad_entry = &rt.entries["player.apply_damage"];
    assert!(bad_entry.quarantined);
    assert_eq!(bad_entry.value, 0);
    assert_eq!(bad_entry.prologue, Some(bad_prologue));

    // FieldOffset == 0 is valid and distinct from the FieldOffset sentinel (`u32::MAX`).
    let zero_field = &rt.entries["player.vptr_offset"];
    assert!(!zero_field.quarantined);
    assert_eq!(zero_field.value, 0);

    let res = rt.resolve(SHA_A, &image);
    assert!(res.rva("player.apply_damage").is_none());
    assert!(res.failed["player.apply_damage"]
        .summary()
        .contains("quarantined"));
    assert_eq!(res.rva("player.vptr_offset"), Some(Rva(0)));
}

#[test]
fn inline_prologue_hook_preference_rejected_on_non_function_targets() {
    let data_sig = vec![Signature::Pattern {
        pattern: BytePattern::parse("48 83 EC 28 48 8B 05").unwrap(),
        offset: 4,
        rip: Some(sledgehammer_scan::RipOperand {
            disp_at: 3,
            insn_len: 7,
        }),
    }];
    let vtable_sig = vec![Signature::VtableSlot {
        type_name: ".?AVPlayerCharacter@@".into(),
        slot: 0,
    }];
    let field_sig = vec![Signature::FieldDisp {
        pattern: Some(BytePattern::parse("8B 81 ?? ?? ?? ?? C3").unwrap()),
        string: None,
        offset: 0,
        disp_at: 2,
        size: 4,
    }];

    for (kind, sigs) in [
        (TargetKind::Data, data_sig),
        (TargetKind::Vtable, vtable_sig),
        (TargetKind::FieldOffset, field_sig),
    ] {
        let err = Anchor::new(kind, sigs)
            .with_hook_mechanism(HookPreference::InlinePrologue)
            .validate()
            .unwrap_err();
        assert!(
            err.contains("only valid on function anchors"),
            "{kind:?}: {err}"
        );

        let rt = RuntimeTable {
            schema: RUNTIME_TABLE_SCHEMA.to_owned(),
            build: SHA_A.to_owned(),
            table_version: 1,
            entries: BTreeMap::from([(
                "bad".to_owned(),
                RuntimeEntry {
                    kind,
                    value: 0x100,
                    quarantined: false,
                    prologue: None,
                    domain: None,
                    icf_shared: false,
                    hook_mechanism: Some(HookPreference::InlinePrologue),
                },
            )]),
        };
        assert!(
            rt.validate()
                .unwrap_err()
                .contains("only valid on function anchors"),
            "{kind:?}"
        );
    }
}

#[test]
fn a_section_past_the_32_bit_address_space_is_refused() {
    let at = |rva: u32| {
        let mut file = build_sparse_pe(&[(".text", 0x1000, SCN_CODE, vec![0xC3; 0x100])], None);
        let header = file.windows(5).position(|w| w == b".text").unwrap();
        file[header + 12..header + 16].copy_from_slice(&rva.to_le_bytes());
        file
    };
    assert!(PeImage::from_file_bytes(&at(0xFFFF_F000)).is_ok());
    let Err(e) = PeImage::from_file_bytes(&at(0xFFFF_FF80)) else {
        panic!("the section ends past 4 GiB");
    };
    assert!(e.to_string().contains(".text"), "{e}");
}

/// A damaged header can claim hundreds of millions of functions in a small file.
#[test]
fn the_exception_table_ends_where_its_bytes_do() {
    let (text, pdata) = (0x1000u32, 0x2000u32);
    let mut table = Vec::new();
    for n in 0..3 {
        for v in [text + n * 16, text + n * 16 + 8, pdata] {
            table.extend(v.to_le_bytes());
        }
    }
    let count = |rva: u32, size: u32| {
        let file = build_sparse_pe(
            &[
                (".text", text, SCN_CODE, vec![0xC3; 0x40]),
                (".pdata", pdata, SCN_RDATA, table.clone()),
            ],
            Some((rva, size)),
        );
        let image = PeImage::from_file_bytes(&file).unwrap();
        assert_eq!(image.claimed_function_count(), size as usize / 12);
        let n = image.runtime_function_count();
        assert!((0..n).all(|i| image.runtime_function(i).is_some()));
        assert!(image.runtime_function(n).is_none());
        n
    };
    assert_eq!(count(pdata, 36), 3);
    assert_eq!(count(pdata, 24), 2);
    assert_eq!(count(pdata, 0xFFFF_FFF0), 3);
    assert_eq!(count(pdata + 12, 0xFFFF_FFF0), 2);
    assert_eq!(count(pdata + 30, 36), 0);
    assert_eq!(count(0x9000, 36), 0);
}

/// Class data that points at the very end of the address space costs the base classes, not
/// the scan.
#[test]
fn a_class_hierarchy_at_the_end_of_the_address_space_is_skipped() {
    use sledgehammer_scan::rtti::enumerate_classes;
    let mut file = sample_game(0, false, false).builder.build_file();
    let before = enumerate_classes(&PeImage::from_file_bytes(&file).unwrap(), 64);
    assert!(!before.is_empty());
    let word = |f: &[u8], at: usize| u32::from_le_bytes(f[at..at + 4].try_into().unwrap());
    let locators: Vec<usize> = {
        let image = PeImage::from_file_bytes(&file).unwrap();
        image
            .sections()
            .iter()
            .filter(|s| !s.is_executable())
            .flat_map(|s| {
                let (raw, rva) = (s.raw_offset as usize, s.virtual_address);
                (0..s.raw_size.min(s.virtual_size).saturating_sub(24))
                    .step_by(4)
                    .map(move |o| (raw + o as usize, rva + o))
            })
            .filter(|&(at, rva)| word(&file, at) == 1 && word(&file, at + 20) == rva)
            .map(|(at, _)| at)
            .collect()
    };
    assert!(!locators.is_empty());
    for hierarchy in [0xFFFF_FFF7u32, 0xFFFF_FFF9, u32::MAX] {
        for &at in &locators {
            file[at + 16..at + 20].copy_from_slice(&hierarchy.to_le_bytes());
        }
        let after = enumerate_classes(&PeImage::from_file_bytes(&file).unwrap(), 64);
        let names = |c: &[sledgehammer_scan::rtti::RttiClass]| -> Vec<String> {
            c.iter().map(|c| c.name.clone()).collect()
        };
        assert_eq!(names(&after), names(&before));
        assert!(after.iter().all(|c| c.bases.is_empty()));
    }
}
