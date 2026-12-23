//! Integration tests for `#156` (mid-function `TargetKind::Function` check) and
//! `#140` (single-pass SIMD + scoped-thread batched scanning and `VerifiedOnce` policy).

use std::collections::BTreeMap;
use std::time::Instant;

use sledgehammer_scan::batch::batch_scan_unique;
use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{
    resolve, resolve_with_stats, Anchor, AnchorTable, BuildEntry, BytePattern, CacheFile, PeImage,
    ResolveOptions, ResolvePolicy, ResolvedSource, Rva, ScanError, Signature, TargetKind,
};

struct ByteWriter {
    base_rva: u32,
    bytes: Vec<u8>,
}

impl ByteWriter {
    fn new(base_rva: u32) -> Self {
        Self {
            base_rva,
            bytes: Vec::new(),
        }
    }

    fn rva(&self) -> u32 {
        self.base_rva + self.bytes.len() as u32
    }

    fn put(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }

    fn u32(&mut self, v: u32) {
        self.bytes.extend_from_slice(&v.to_le_bytes());
    }

    fn align(&mut self, to: usize) {
        let rem = self.bytes.len() % to;
        if rem != 0 {
            self.bytes.resize(self.bytes.len() + (to - rem), 0);
        }
    }

    fn cstring(&mut self, s: &str) -> u32 {
        let at = self.rva();
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        at
    }
}

fn lea_rip(rex: u8, modrm: u8, insn_rva: u32, target_rva: u32) -> [u8; 7] {
    let disp = (i64::from(target_rva) - (i64::from(insn_rva) + 7)) as i32;
    let d = disp.to_le_bytes();
    [rex, 0x8D, modrm, d[0], d[1], d[2], d[3]]
}

const SHA_OLD: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SHA_NEW: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// Builds a synthetic PE image with `.text`, `.rdata` (strings + minimal UNWIND_INFO),
/// and `.pdata` (`RUNTIME_FUNCTION` entries for `func_start..func_end`).
fn build_function_image(
    extra_bytes_before_lea: usize,
    change_start_byte: bool,
    with_pdata: bool,
    add_chained_fragment: bool,
) -> (Vec<u8>, u32, u32) {
    let text_va = section_rva(0);
    let rdata_va = section_rva(1);
    let pdata_va = section_rva(2);

    let mut rdata = ByteWriter::new(rdata_va);
    rdata.put(&[0]);
    let str_rva = rdata.cstring("ZetaCombatMarker");
    rdata.align(4);
    // Minimal primary UNWIND_INFO (version 1, flags 0, prolog 0, codes 0, frame 0).
    let unwind_primary = rdata.rva();
    rdata.put(&[0x01, 0x00, 0x00, 0x00]);
    rdata.align(4);

    let mut text = ByteWriter::new(text_va);
    text.put(&[0xCC; 0x10]);
    let func_start = text.rva();
    // Distinctive 10-byte prologue at function start.
    let first_byte = if change_start_byte { 0x41 } else { 0x48 };
    text.put(&[
        first_byte, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20,
    ]);
    // Optional inserted bytes between function start and the `lea` of the string.
    for i in 0..extra_bytes_before_lea {
        text.put(&[0x90u8.wrapping_add((i % 2) as u8)]);
    }
    let lea_rva = text.rva();
    let lea_bytes = lea_rip(0x48, 0x0D, lea_rva, str_rva);
    text.put(&lea_bytes);
    text.put(&[0x48, 0x83, 0xC4, 0x20, 0x5F, 0xC3]);
    let func_end = text.rva();

    text.put(&[0xCC; 0x10]);
    let cold_start = text.rva();
    text.put(&[0x90, 0x90, 0xC3]);
    let cold_end = text.rva();

    // Optional chained UNWIND_INFO (UNW_FLAG_CHAININFO = 0x4 -> flags<<3 = 0x20, version 1 -> 0x21).
    let unwind_chained = rdata.rva();
    if add_chained_fragment {
        rdata.put(&[0x21, 0x00, 0x00, 0x00]);
        rdata.u32(func_start);
        rdata.u32(func_end);
        rdata.u32(unwind_primary);
    }

    let mut pdata = ByteWriter::new(pdata_va);
    if with_pdata {
        pdata.u32(func_start);
        pdata.u32(func_end);
        pdata.u32(unwind_primary);
        if add_chained_fragment {
            pdata.u32(cold_start);
            pdata.u32(cold_end);
            pdata.u32(unwind_chained);
        }
    }

    let mut builder = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes);
    if with_pdata {
        let pdata_len = pdata.bytes.len() as u32;
        builder = builder
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_va, pdata_len);
    }
    (builder.build_file(), func_start, cold_start)
}

fn anchor_table(signatures: Vec<Signature>) -> AnchorTable {
    let mut table = AnchorTable {
        revision: 1,
        anchors: BTreeMap::new(),
        builds: BTreeMap::new(),
    };
    table.anchors.insert(
        "game.zeta".to_owned(),
        Anchor {
            kind: TargetKind::Function,
            signatures,
            domain: None,
            prologue: None,
            icf_shared: false,
            hook_mechanism: None,
        },
    );
    table
}

// =========================================================================
// #156 tests: mid-function TargetKind::Function check
// =========================================================================

fn zeta_string_ref(offset: i32) -> Signature {
    Signature::StringRef {
        string: "ZetaCombatMarker".to_owned(),
        offset,
        rip: None,
    }
}

#[test]
fn a_changed_distance_to_the_function_start_is_corrected() {
    // Made on a build where the `lea` is 10 bytes into the function.
    let table = anchor_table(vec![zeta_string_ref(-10)]);
    // 0: unchanged. 4 and 16: the stored distance ends inside the function.
    for added in [0, 4, 16] {
        let (bytes, start, _) = build_function_image(added, false, true, false);
        let image = PeImage::from_file_bytes(&bytes).unwrap();
        let res = resolve(&table, SHA_NEW, &image, &ResolveOptions::default());
        assert_eq!(
            res.rva("game.zeta"),
            Some(Rva(start)),
            "{added} bytes added"
        );
    }
    // The code before the `lea` got shorter: the distance ends in the padding before it.
    let table = anchor_table(vec![zeta_string_ref(-14)]);
    let (bytes, start, _) = build_function_image(0, false, true, false);
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let res = resolve(&table, SHA_NEW, &image, &ResolveOptions::default());
    assert_eq!(res.rva("game.zeta"), Some(Rva(start)));
}

#[test]
fn a_distance_that_changed_too_much_is_refused() {
    // The string may now be used by another function that the old one was merged into.
    let table = anchor_table(vec![zeta_string_ref(-10)]);
    let (bytes, _, _) = build_function_image(17, false, true, false);
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let res = resolve(&table, SHA_NEW, &image, &ResolveOptions::default());
    assert_eq!(res.rva("game.zeta"), None);
    let summary = res.failed["game.zeta"].summary();
    assert!(summary.contains("may have moved in"), "{summary}");
}

#[test]
fn padding_between_functions_is_not_a_function() {
    let (bytes, start, _) = build_function_image(0, false, true, false);
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let why = TargetKind::Function
        .check(&image, Rva(start - 4))
        .unwrap_err();
    assert!(why.contains("padding"), "{why}");
}

#[test]
fn issue156_mid_function_string_ref_falls_through_to_valid_start_pattern() {
    let (new_bytes, new_start, _) = build_function_image(17, false, true, false);
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    // Signature #0 (`string_ref` with offset -10) lands at `new_start + 17` (mid-function),
    // too far from the start to correct. Signature #1 (start byte pattern) lands cleanly on `new_start`.
    // Signature #0 must fail cleanly so signature #1 resolves `new_start`
    // instead of failing with "signatures disagree".
    let table = anchor_table(vec![
        Signature::StringRef {
            string: "ZetaCombatMarker".to_owned(),
            offset: -10,
            rip: None,
        },
        Signature::Pattern {
            pattern: BytePattern::parse("48 89 5C 24 08 57 48 83 EC 20").unwrap(),
            offset: 0,
            rip: None,
        },
    ]);

    let res = resolve(&table, SHA_NEW, &new_img, &ResolveOptions::default());
    assert_eq!(res.rva("game.zeta"), Some(Rva(new_start)));
    assert_eq!(
        res.resolved["game.zeta"].source,
        ResolvedSource::Scan { signature: 1 }
    );
}

#[test]
fn issue156_leaf_function_without_unwind_data_still_resolves() {
    let (bytes, func_start, _) = build_function_image(0, false, false, false);
    let img = PeImage::from_file_bytes(&bytes).unwrap();
    assert_eq!(img.function_start(func_start), None);

    let table = anchor_table(vec![Signature::StringRef {
        string: "ZetaCombatMarker".to_owned(),
        offset: -10,
        rip: None,
    }]);

    let res = resolve(&table, SHA_OLD, &img, &ResolveOptions::default());
    assert_eq!(res.rva("game.zeta"), Some(Rva(func_start)));
}

#[test]
fn issue156_cache_holding_mid_function_rva_is_not_served() {
    let (new_bytes, new_start, _) = build_function_image(4, true, true, false);
    let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

    // The cache holds `new_start + 4`, as versions that did not check it wrote it.
    let table = anchor_table(vec![Signature::StringRef {
        string: "ZetaCombatMarker".to_owned(),
        offset: -10,
        rip: None,
    }]);

    let dir = tempfile::tempdir().unwrap();
    let opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_path_buf()),
        ignore_cache: false,
    };
    let cache_path = opts.cache_path(SHA_NEW).unwrap();
    std::fs::create_dir_all(cache_path.parent().unwrap()).unwrap();
    let stale_cache = CacheFile {
        format: sledgehammer_scan::resolver::CACHE_FORMAT,
        exe_sha256: SHA_NEW.to_owned(),
        table_fingerprint: table.fingerprint(),
        offsets: BTreeMap::from([("game.zeta".to_owned(), Rva(new_start + 4))]),
        failed: BTreeMap::new(),
    };
    std::fs::write(
        &cache_path,
        serde_json::to_string_pretty(&stale_cache).unwrap(),
    )
    .unwrap();

    // Neither Standard nor VerifiedOnce may serve the cached mid-function offset.
    for policy in [ResolvePolicy::Standard, ResolvePolicy::VerifiedOnce] {
        let (res, _) = resolve_with_stats(&table, SHA_NEW, &new_img, &opts, None, policy, 1);
        assert_eq!(
            res.rva("game.zeta"),
            Some(Rva(new_start)),
            "mid-function cache hit leaked under {policy:?}"
        );
    }
}

#[test]
fn issue156_chained_fragment_start_is_rejected_as_non_primary_entry() {
    let (bytes, primary_start, cold_start) = build_function_image(0, false, true, true);
    let img = PeImage::from_file_bytes(&bytes).unwrap();
    assert_eq!(img.function_start(cold_start), Some(Rva(primary_start)));
    let err = TargetKind::Function
        .check(&img, Rva(cold_start))
        .unwrap_err();
    assert!(err.contains("not a function start"), "{err}");
    assert!(TargetKind::Function.check(&img, Rva(primary_start)).is_ok());
}

// =========================================================================
// #140 tests: batched SIMD + scoped threads + VerifiedOnce
// =========================================================================

struct Lcg(u64);
impl Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
    fn next_u8(&mut self) -> u8 {
        self.next_u32() as u8
    }
}

#[test]
fn issue140_random_patterns_with_wildcards_match_scan_unique_exactly() {
    let mut rng = Lcg(0xDEAD_BEEF_CAFE_BABE);
    // Restricted alphabet increases match & ambiguity frequency so every error branch runs.
    let mut haystack = vec![0u8; 8192];
    for b in &mut haystack {
        *b = rng.next_u8() % 16;
    }

    let mut owned_patterns = Vec::new();
    for i in 0..40 {
        let len = 5 + (rng.next_u32() as usize % 8);
        let mut tokens = Vec::with_capacity(len);
        // Make sure some patterns are sparse (alternating concrete / wildcard, no bigram)
        // and most have concrete runs; some copied from haystack for guaranteed unique/ambiguous hits.
        let copy_start = if i % 3 != 0 {
            Some(rng.next_u32() as usize % (haystack.len() - len))
        } else {
            None
        };
        let force_sparse = i % 7 == 0;
        for j in 0..len {
            let is_wild = if force_sparse {
                j % 2 == 1
            } else {
                j != 0 && j != len - 1 && (rng.next_u32() & 3 == 0)
            };
            if is_wild {
                tokens.push("??".to_owned());
            } else {
                let b = match copy_start {
                    Some(s) => haystack[s + j],
                    None => rng.next_u8() % 16,
                };
                tokens.push(format!("{b:02X}"));
            }
        }
        owned_patterns.push(BytePattern::parse(&tokens.join(" ")).unwrap());
    }
    let pat_refs: Vec<&BytePattern> = owned_patterns.iter().collect();

    let expected: Vec<Result<usize, ScanError>> =
        pat_refs.iter().map(|p| p.scan_unique(&haystack)).collect();

    // Ensure our test actually covers NotFound, Ok, and Ambiguous cases.
    assert!(expected.iter().any(|r| r.is_ok()));
    assert!(expected
        .iter()
        .any(|r| matches!(r, Err(ScanError::NotFound))));
    assert!(expected
        .iter()
        .any(|r| matches!(r, Err(ScanError::Ambiguous(_)))));

    for threads in [1usize, 2, 4, 8] {
        let actual = batch_scan_unique(&haystack, &pat_refs, threads);
        assert_eq!(
            actual, expected,
            "batched scan diverged from scan_unique with threads={threads}"
        );
    }
}

#[test]
fn issue140_cross_chunk_match_found_once_and_two_chunks_reported_ambiguous() {
    // 1024-byte haystack split across 4 chunks -> boundaries at 256, 512, 768.
    let mut haystack = vec![0xAAu8; 1024];

    // Pattern A crosses the 256 boundary (starts at 253, ends at 261).
    let pat_a_bytes = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    haystack[253..261].copy_from_slice(&pat_a_bytes);

    // Pattern B appears in chunk 0 (offset 100) AND chunk 2 (offset 600).
    let pat_b_bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02];
    haystack[100..106].copy_from_slice(&pat_b_bytes);
    haystack[600..606].copy_from_slice(&pat_b_bytes);

    // Add 9 dummy patterns so both the small `memchr` path and the `>8` bigram path are covered.
    let pat_a = BytePattern::parse("11 22 ?? 44 55 66 ?? 88").unwrap();
    let pat_b = BytePattern::parse("DE AD BE ?? 01 02").unwrap();
    let mut many = vec![pat_a.clone(), pat_b.clone()];
    for k in 0..10u8 {
        many.push(BytePattern::parse(&format!("F0 F1 F2 F3 {:02X} F5", k)).unwrap());
    }
    let refs_small = vec![&pat_a, &pat_b];
    let refs_many: Vec<&BytePattern> = many.iter().collect();

    for threads in [1usize, 4, 16] {
        let res_small = batch_scan_unique(&haystack, &refs_small, threads);
        assert_eq!(res_small[0], Ok(253));
        assert_eq!(res_small[1], Err(ScanError::Ambiguous(vec![100, 600])));

        let res_many = batch_scan_unique(&haystack, &refs_many, threads);
        assert_eq!(res_many[0], Ok(253));
        assert_eq!(res_many[1], Err(ScanError::Ambiguous(vec![100, 600])));
    }
}

#[test]
fn issue140_string_ref_multiple_leas_and_suffix_string_behavior() {
    let text_va = section_rva(0);
    let rdata_va = section_rva(1);
    let mut rdata = ByteWriter::new(rdata_va);
    rdata.put(&[0]);
    // Longer string whose tail is "ApplyDamage", followed by the exact standalone "ApplyDamage".
    let _longer = rdata.cstring("OnApplyDamage");
    let exact = rdata.cstring("ApplyDamage");
    let multi = rdata.cstring("SharedDiagnosticString");

    let mut text = ByteWriter::new(text_va);
    let lea_exact = text.rva();
    let b = lea_rip(0x48, 0x0D, lea_exact, exact);
    text.put(&b);
    text.put(&[0xC3]);

    let lea_multi_1 = text.rva();
    let b = lea_rip(0x48, 0x0D, lea_multi_1, multi);
    text.put(&b);
    text.put(&[0x90, 0x90]);

    let lea_multi_2 = text.rva();
    let b = lea_rip(0x4C, 0x05, lea_multi_2, multi);
    text.put(&b);
    text.put(&[0xC3]);

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let img = PeImage::from_file_bytes(&bytes).unwrap();

    // Add 10 extra string anchors so the batched C-string splitter (`> 8` strings) runs too.
    let mut table = AnchorTable {
        revision: 1,
        anchors: BTreeMap::new(),
        builds: BTreeMap::new(),
    };
    table.anchors.insert(
        "tail.exact".to_owned(),
        Anchor {
            kind: TargetKind::Function,
            signatures: vec![Signature::StringRef {
                string: "ApplyDamage".to_owned(),
                offset: 0,
                rip: None,
            }],
            domain: None,
            prologue: None,
            icf_shared: false,
            hook_mechanism: None,
        },
    );
    table.anchors.insert(
        "multi.lea".to_owned(),
        Anchor {
            kind: TargetKind::Function,
            signatures: vec![Signature::StringRef {
                string: "SharedDiagnosticString".to_owned(),
                offset: 0,
                rip: None,
            }],
            domain: None,
            prologue: None,
            icf_shared: false,
            hook_mechanism: None,
        },
    );
    for i in 0..10 {
        table.anchors.insert(
            format!("missing.{i}"),
            Anchor {
                kind: TargetKind::Function,
                signatures: vec![Signature::StringRef {
                    string: format!("MissingMarkerString_{i:02}"),
                    offset: 0,
                    rip: None,
                }],
                domain: None,
                prologue: None,
                icf_shared: false,
                hook_mechanism: None,
            },
        );
    }

    let (res1, _) = resolve_with_stats(
        &table,
        SHA_NEW,
        &img,
        &ResolveOptions::default(),
        None,
        ResolvePolicy::Standard,
        1,
    );
    let (res4, _) = resolve_with_stats(
        &table,
        SHA_NEW,
        &img,
        &ResolveOptions::default(),
        None,
        ResolvePolicy::Standard,
        4,
    );
    assert_eq!(res1, res4);
    assert_eq!(res1.rva("tail.exact"), Some(Rva(lea_exact)));
    assert_eq!(res1.rva("multi.lea"), None);
    let summary = res1.failed["multi.lea"].summary();
    assert!(
        summary.contains(&format!("{lea_multi_1:x}"))
            || summary.contains(&format!("{lea_multi_1:X}")),
        "expected first lea RVA in ambiguous summary: {summary}"
    );
    assert!(
        summary.contains(&format!("{lea_multi_2:x}"))
            || summary.contains(&format!("{lea_multi_2:X}")),
        "expected second lea RVA in ambiguous summary: {summary}"
    );
    // Verify exact parity with direct single-signature resolution.
    let direct_err = table.anchors["multi.lea"].signatures[0]
        .resolve(&img)
        .unwrap_err();
    assert_eq!(summary, format!("signature #0: {direct_err}"));
}

/// Builds a synthetic PE image containing `count` functions, each with two independent
/// signatures (unique byte pattern + unique string `lea`), plus a listed build entry.
fn build_many_anchor_fixture(count: usize) -> (Vec<u8>, AnchorTable) {
    let text_va = section_rva(0);
    let rdata_va = section_rva(1);
    let mut rdata = ByteWriter::new(rdata_va);
    rdata.put(&[0]);
    let mut text = ByteWriter::new(text_va);

    let mut table = AnchorTable {
        revision: 1,
        anchors: BTreeMap::new(),
        builds: BTreeMap::new(),
    };
    let mut build = BuildEntry::default();

    for i in 0..count {
        let name = format!("anchor.fn_{i:03}");
        let label = format!("AnchorLabel_{i:03}");
        let str_rva = rdata.cstring(&label);

        let fn_rva = text.rva();
        let lo = (i & 0xFF) as u8;
        let hi = ((i >> 8) & 0xFF) as u8;
        // 10-byte unique prologue encoding `i` in distinctive opcodes.
        let prologue = [0x48, 0x89, 0x5C, 0x24, 0x18, 0xB8, lo, hi, 0xA5, 0x5A];
        text.put(&prologue);
        let lea_rva = text.rva();
        let lea_bytes = lea_rip(0x48, 0x0D, lea_rva, str_rva);
        text.put(&lea_bytes);
        text.put(&[0xC3, 0xCC]);

        let pat_str = format!("48 89 5C ?? 18 B8 {lo:02X} {hi:02X} A5 5A");
        table.anchors.insert(
            name.clone(),
            Anchor {
                kind: TargetKind::Function,
                signatures: vec![
                    Signature::Pattern {
                        pattern: BytePattern::parse(&pat_str).unwrap(),
                        offset: 0,
                        rip: None,
                    },
                    Signature::StringRef {
                        string: label,
                        offset: -10,
                        rip: None,
                    },
                ],
                domain: None,
                prologue: None,
                icf_shared: false,
                hook_mechanism: None,
            },
        );
        build.offsets.insert(name, Rva(fn_rva));
    }
    table.builds.insert(SHA_OLD.to_owned(), build);

    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    (bytes, table)
}

#[test]
fn issue140_50_and_200_two_sig_anchors_single_pass_threads_and_verified_once() {
    for count in [50usize, 200] {
        let (bytes, table) = build_many_anchor_fixture(count);
        let img = PeImage::from_file_bytes(&bytes).unwrap();

        let t0 = Instant::now();
        let (res_1t, stats_1t) = resolve_with_stats(
            &table,
            SHA_NEW,
            &img,
            &ResolveOptions::default(),
            None,
            ResolvePolicy::Standard,
            1,
        );
        let (res_4t, stats_4t) = resolve_with_stats(
            &table,
            SHA_NEW,
            &img,
            &ResolveOptions::default(),
            None,
            ResolvePolicy::Standard,
            4,
        );
        let elapsed = t0.elapsed();

        assert_eq!(res_1t, res_4t, "1 thread and 4 threads must match");
        assert_eq!(res_1t.resolved.len(), count);
        assert!(res_1t.failed.is_empty());
        assert_eq!(stats_1t.full_code_passes, 1);
        assert_eq!(stats_1t.full_data_passes, 1);
        assert_eq!(stats_4t.full_code_passes, 1);
        assert_eq!(stats_4t.full_data_passes, 1);
        assert!(
            elapsed.as_secs_f64() < 5.0,
            "batched resolve of {count} two-sig anchors exceeded budget: {elapsed:?}"
        );

        // VerifiedOnce on a listed build: launch 1 performs 1 code + 1 data pass,
        // launch 2 performs 0 full passes and resolves the same RVAs.
        let dir = tempfile::tempdir().unwrap();
        let opts = ResolveOptions {
            runtime_dir: Some(dir.path().to_path_buf()),
            ignore_cache: false,
        };
        let (first, first_stats) = resolve_with_stats(
            &table,
            SHA_OLD,
            &img,
            &opts,
            None,
            ResolvePolicy::VerifiedOnce,
            4,
        );
        assert_eq!(first.resolved.len(), count);
        assert_eq!(first_stats.full_code_passes, 1);
        assert_eq!(first_stats.full_data_passes, 1);

        let (second, second_stats) = resolve_with_stats(
            &table,
            SHA_OLD,
            &img,
            &opts,
            None,
            ResolvePolicy::VerifiedOnce,
            4,
        );
        assert_eq!(second, first);
        assert_eq!(second_stats.total_full_passes(), 0);
        assert_eq!(second_stats.table_hits, count);
    }
}

#[test]
fn issue140_verified_once_catches_disagreement_byte_mutation_and_fingerprint_change() {
    let (mut bytes, mut table) = build_many_anchor_fixture(50);
    let img = PeImage::from_file_bytes(&bytes).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_path_buf()),
        ignore_cache: false,
    };

    // 1. Tamper with one stored offset so it disagrees with its signatures:
    //    every launch must refuse it, at the price of one shared pass.
    let orig_rva = table.builds[SHA_OLD].offsets["anchor.fn_000"];
    let other_rva = table.builds[SHA_OLD].offsets["anchor.fn_001"];
    table
        .builds
        .get_mut(SHA_OLD)
        .unwrap()
        .offsets
        .insert("anchor.fn_000".to_owned(), other_rva);

    let (first, stats1) = resolve_with_stats(
        &table,
        SHA_OLD,
        &img,
        &opts,
        None,
        ResolvePolicy::VerifiedOnce,
        4,
    );
    assert!(first.failed.contains_key("anchor.fn_000"));
    assert_eq!(first.resolved.len(), 49);
    assert_eq!(stats1.full_code_passes, 1);

    // Fix the table back to the right offset (same fingerprint, wait: builds don't affect fingerprint,
    // so check byte-mutation on an anchor that succeeded!).
    let target_rva = first.resolved["anchor.fn_002"].rva;
    let sec = img.section_for(u64::from(target_rva.0)).unwrap();
    let file_off = (sec.raw_offset + (target_rva.0 - sec.virtual_address)) as usize;
    bytes[file_off] ^= 0xFF;
    let mutated_img = PeImage::from_file_bytes(&bytes).unwrap();

    let (second, stats2) = resolve_with_stats(
        &table,
        SHA_OLD,
        &mutated_img,
        &opts,
        None,
        ResolvePolicy::VerifiedOnce,
        4,
    );
    assert_eq!(stats2.full_code_passes, 1);
    assert_eq!(stats2.full_data_passes, 1);
    assert!(second.failed["anchor.fn_000"]
        .summary()
        .contains("disagrees"));
    // The start pattern no longer matches, but the string reference still finds the function.
    assert_eq!(second.rva("anchor.fn_002"), Some(target_rva));
    assert!(matches!(
        second.resolved["anchor.fn_002"].source,
        ResolvedSource::Scan { .. }
    ));

    // Restore original byte and change the table fingerprint -> triggers 1 full check, then 0.
    bytes[file_off] ^= 0xFF;
    table
        .builds
        .get_mut(SHA_OLD)
        .unwrap()
        .offsets
        .insert("anchor.fn_000".to_owned(), orig_rva);
    table
        .anchors
        .get_mut("anchor.fn_000")
        .unwrap()
        .signatures
        .pop();
    let restored_img = PeImage::from_file_bytes(&bytes).unwrap();

    let (third, stats3) = resolve_with_stats(
        &table,
        SHA_OLD,
        &restored_img,
        &opts,
        None,
        ResolvePolicy::VerifiedOnce,
        4,
    );
    assert_eq!(third.resolved.len(), 50);
    assert_eq!(stats3.full_code_passes, 1);

    let (fourth, stats4) = resolve_with_stats(
        &table,
        SHA_OLD,
        &restored_img,
        &opts,
        None,
        ResolvePolicy::VerifiedOnce,
        4,
    );
    assert_eq!(fourth, third);
    assert_eq!(stats4.total_full_passes(), 0);
}

#[test]
fn issue140_large_haystack_batched_budget_50_and_200_patterns() {
    // 4 MiB synthetic code buffer with 200 distinct two-signature patterns planted throughout.
    let size = 4 * 1024 * 1024;
    let mut rng = Lcg(0x0123_4567_89AB_CDEF);
    let mut buf = vec![0x90u8; size];
    for pos in (0..size).step_by(4) {
        buf[pos..pos + 4].copy_from_slice(&rng.next_u32().to_le_bytes());
    }

    let mut patterns = Vec::with_capacity(200);
    let mut expected_offsets = Vec::with_capacity(200);
    for i in 0..200usize {
        let pos = 1024 + i * 19_000;
        let lo = (i & 0xFF) as u8;
        let hi = ((i >> 8) & 0xFF) as u8;
        let bytes = [
            0x48, 0x89, 0x5C, 0x24, 0x38, 0xF3, 0x0F, 0x10, 0x81, lo, hi, 0xD7, 0x7D, 0xE3,
        ];
        buf[pos..pos + bytes.len()].copy_from_slice(&bytes);
        expected_offsets.push(pos);
        patterns.push(
            BytePattern::parse(&format!(
                "48 89 5C ?? 38 F3 0F 10 81 {lo:02X} {hi:02X} D7 7D E3"
            ))
            .unwrap(),
        );
    }

    for count in [50usize, 200] {
        let refs: Vec<&BytePattern> = patterns[..count].iter().collect();
        let t0 = Instant::now();
        let out = batch_scan_unique(&buf, &refs, 4);
        let elapsed = t0.elapsed();
        for (idx, res) in out.iter().enumerate() {
            assert_eq!(*res, Ok(expected_offsets[idx]), "pattern {idx}");
        }
        assert!(
            elapsed.as_secs_f64() < 5.0,
            "batched scan of {count} patterns over 4 MiB took {elapsed:?}"
        );
    }
}
