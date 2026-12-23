//! Resolver tests against synthetic PE fixtures (no game binaries involved).
// Ported from fable-ext: crates/fablex-addrlib/tests/resolver.rs @ f52db8f

use sledgehammer_scan::resolver::{missing_ids, scan_id};
use sledgehammer_scan::testing::{
    sample_game, sample_table_json, section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA,
};
use sledgehammer_scan::{
    resolve, AnchorTable, PeImage, ResolveOptions, ResolvedSource, Rva, SigError, Signature,
};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn table() -> AnchorTable {
    parse(sample_table_json()).expect("sample table is valid")
}

fn parse(text: &str) -> Result<AnchorTable, String> {
    let table: AnchorTable = serde_json::from_str(text).map_err(|e| format!("JSON: {e}"))?;
    table.validate().map_err(|e| e.to_string())?;
    Ok(table)
}

fn expect_all(res: &sledgehammer_scan::Resolution, expected: &[(&str, u32)]) {
    assert!(
        res.failed.is_empty(),
        "unexpected failures: {:#?}",
        res.failed
    );
    for (id, rva) in expected {
        assert_eq!(res.rva(id), Some(Rva(*rva)), "wrong RVA for {id}");
    }
}

#[test]
fn unknown_build_scans_every_signature_kind_in_file_layout() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let res = resolve(&table(), SHA_A, &image, &ResolveOptions::default());
    assert!(!res.known_build);
    expect_all(&res, &game.expected);
    assert_eq!(
        res.resolved["player.apply_damage"].source,
        ResolvedSource::Scan { signature: 0 }
    );
}

#[test]
fn mapped_layout_resolves_identically() {
    let game = sample_game(0x40, false, false);
    let bytes = game.builder.build_mapped();
    let image =
        PeImage::from_mapped(&bytes, sledgehammer_scan::testing::DEFAULT_IMAGE_BASE).unwrap();
    let res = resolve(&table(), SHA_A, &image, &ResolveOptions::default());
    expect_all(&res, &game.expected);
}

#[test]
fn mapped_layout_with_relocated_base_follows_vtable_pointers() {
    // Simulate ASLR: the loader relocates absolute pointers to the real base.
    let base = 0x7FF6_1000_0000u64;
    let mut text = Blob::code(section_rva(0), 0x200);
    let method = text.put(0x80, &[0x48, 0x83, 0xEC, 0x28, 0xC3]);
    let mut rdata = Blob::data(section_rva(1), 0x200);
    rdata.put_rtti_vtable(0x20, base, ".?AVRelocated@@", &[method]);
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_mapped();
    let image = PeImage::from_mapped(&bytes, base).unwrap();
    let sig = Signature::VtableSlot {
        type_name: ".?AVRelocated@@".into(),
        slot: 0,
    };
    assert_eq!(sig.resolve(&image).unwrap(), Rva(method));
}

#[test]
fn known_build_uses_stored_offsets_when_signatures_are_missing_or_agree() {
    let game = sample_game(0, true, true); // signatures for two IDs are broken here
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let mut t = table();
    let mut build = sledgehammer_scan::BuildEntry::default();
    for (id, rva) in &game.expected {
        build.offsets.insert((*id).to_owned(), Rva(*rva));
    }
    t.builds.insert(SHA_A.to_owned(), build);
    t.validate().unwrap();

    let res = resolve(
        &t,
        &SHA_A.to_uppercase(),
        &image,
        &ResolveOptions::default(),
    );
    assert!(res.known_build);
    expect_all(&res, &game.expected);
    assert!(res
        .resolved
        .values()
        .all(|r| r.source == ResolvedSource::Table));
}

#[test]
fn exact_build_cannot_override_agreeing_signatures_with_another_code_address() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let mut t = table();
    let mut build = sledgehammer_scan::BuildEntry::default();
    let id = "player.apply_damage";
    build.offsets.insert(id.into(), Rva(game.expected[1].1));
    t.builds.insert(SHA_A.into(), build);
    let result = resolve(&t, SHA_A, &image, &ResolveOptions::default());
    assert!(result.rva(id).is_none());
    assert!(result.failed[id].summary().contains("disagree"));
    assert_eq!(result.failed.len(), 1);
}

#[test]
fn stale_stored_offset_falls_back_to_signatures() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let mut t = table();
    let mut build = sledgehammer_scan::BuildEntry::default();
    // A function ID pointing into .rdata is rejected by the kind check.
    build
        .offsets
        .insert("player.get_health".into(), Rva(section_rva(1) + 4));
    t.builds.insert(SHA_A.to_owned(), build);

    let res = resolve(&t, SHA_A, &image, &ResolveOptions::default());
    expect_all(&res, &game.expected);
    assert_eq!(
        res.resolved["player.get_health"].source,
        ResolvedSource::Scan { signature: 0 }
    );
}

#[test]
fn first_signature_missing_falls_back_to_second() {
    let game = sample_game(0x10, true, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let found = scan_id(&image, &table(), "player.apply_damage").unwrap();
    assert_eq!(found.source, ResolvedSource::Scan { signature: 1 });
    assert_eq!(found.rva, Rva(game.expected[0].1));
}

#[test]
fn unique_decoy_at_old_rva_fails_in_either_order_even_with_stored_offsets() {
    let fixture = |moved| {
        let mut text = Blob::code(section_rva(0), 0x200);
        let mut data = Blob::data(section_rva(1), 0x100);
        text.put(0x20, b"PRIOR");
        // Code, not padding, where the string leads after the move.
        text.put(0x80, &[0x90]);
        let string = data.put_cstr(0x10, "Identity");
        text.put_lea_rcx(if moved { 0x90 } else { 0x30 }, string);
        PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, data.bytes)
            .build_file()
    };
    let mut t = parse(
        r#"{
        "revision":1,"builds":{},"anchors":{
            "identity":{"kind":"function","signatures":[
                {"kind":"pattern","pattern":"50 52 49 4F 52"},
                {"kind":"string_ref","string":"Identity","offset":-16}
            ]}
        }
    }"#,
    )
    .unwrap();
    let a = fixture(false);
    let b = fixture(true);
    let old = PeImage::from_file_bytes(&a).unwrap();
    let new = PeImage::from_file_bytes(&b).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_owned()),
        ignore_cache: false,
    };
    for _ in 0..2 {
        let baseline = scan_id(&old, &t, "identity").unwrap();
        assert_eq!(baseline.rva, Rva(0x1020));
        assert_eq!(baseline.source, ResolvedSource::Scan { signature: 0 });
        let failure = scan_id(&new, &t, "identity").unwrap_err();
        for fragment in ["disagree", "#0", "#1", "0x1020", "0x1080"] {
            assert!(failure.summary().contains(fragment));
        }

        // Even a plausible cache hit with the current fingerprint cannot
        // resurrect either candidate. Also exercise the legacy cache format.
        let offsets = std::collections::BTreeMap::from([("identity".to_owned(), baseline.rva)]);
        let path = opts.cache_path(SHA_B).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for format in [1, sledgehammer_scan::resolver::CACHE_FORMAT] {
            let cache = sledgehammer_scan::CacheFile {
                format,
                exe_sha256: SHA_B.to_owned(),
                table_fingerprint: t.fingerprint(),
                offsets: offsets.clone(),
                failed: Default::default(),
            };
            std::fs::write(&path, serde_json::to_vec(&cache).unwrap()).unwrap();
            let resolved = resolve(&t, SHA_B, &new, &opts);
            assert!(resolved.resolved.is_empty());
            assert_eq!(resolved.failed["identity"], failure);
        }
        t.builds.insert(
            SHA_B.into(),
            sledgehammer_scan::BuildEntry {
                offsets,
                ..Default::default()
            },
        );
        let known = resolve(&t, SHA_B, &new, &opts);
        assert!(known.known_build && known.resolved.is_empty());
        assert_eq!(known.failed["identity"], failure);
        t.builds.clear();
        t.anchors.get_mut("identity").unwrap().signatures.reverse();
    }
}

#[test]
fn ambiguous_pattern_is_rejected_with_every_match_reported() {
    let game = sample_game(0, false, true);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let res = resolve(&table(), SHA_A, &image, &ResolveOptions::default());
    let failure = &res.failed["world.spawn_item"];
    assert_eq!(failure.attempts.len(), 1);
    assert!(failure.attempts[0].contains("is ambiguous"), "{failure:?}");
    assert!(failure.attempts[0].contains("2 matches"), "{failure:?}");
    // Every other ID still resolves.
    assert_eq!(res.resolved.len(), 4);
    let wanted: Vec<String> = vec![
        "world.spawn_item".into(),
        "player.on_hit".into(),
        "world.spawn_item".into(),
    ];
    let missing = missing_ids(&res, &wanted);
    assert_eq!(missing, vec!["world.spawn_item"]);
}

#[test]
fn missing_pattern_reports_not_found() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let sig: Signature =
        serde_json::from_str(r#"{ "kind": "pattern", "pattern": "0F 0B 0F 0B 0F 0B" }"#).unwrap();
    assert!(matches!(
        sig.resolve(&image),
        Err(SigError::NotFound { .. })
    ));
}

#[test]
fn string_referenced_twice_is_ambiguous() {
    let mut text = Blob::code(section_rva(0), 0x200);
    let mut rdata = Blob::data(section_rva(1), 0x100);
    let s = rdata.put_cstr(0x10, "DoubleRef");
    text.put_lea_rcx(0x10, s);
    text.put_lea_rcx(0x80, s);
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let sig = Signature::StringRef {
        string: "DoubleRef".into(),
        offset: 0,
        rip: None,
    };
    match sig.resolve(&image) {
        Err(SigError::Ambiguous { rvas, .. }) => assert_eq!(rvas, vec![0x1010, 0x1080]),
        other => panic!("expected ambiguity, got {other:?}"),
    }
}

#[test]
fn string_must_be_a_whole_string_not_a_suffix() {
    let mut text = Blob::code(section_rva(0), 0x100);
    let mut rdata = Blob::data(section_rva(1), 0x100);
    let s = rdata.put_cstr(0x10, "NotApplyDamage");
    text.put_lea_rcx(0x10, s);
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let sig = Signature::StringRef {
        string: "ApplyDamage".into(),
        offset: 0,
        rip: None,
    };
    assert!(matches!(
        sig.resolve(&image),
        Err(SigError::NotFound { .. })
    ));
}

#[test]
fn unique_string_is_found_after_many_suffix_matches() {
    let mut text = Blob::code(section_rva(0), 0x100);
    let mut rdata = Blob::data(section_rva(1), 0x400);
    // Twelve strings ending in "ApplyDamage" come first; none may use up the scan.
    for i in 0..12 {
        rdata.put_cstr(0x10 + i * 0x20, &format!("Pre{i}ApplyDamage"));
    }
    let s = rdata.put_cstr(0x300, "ApplyDamage");
    let lea = text.put_lea_rcx(0x10, s);
    let bytes = PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let sig = Signature::StringRef {
        string: "ApplyDamage".into(),
        offset: 0,
        rip: None,
    };
    assert_eq!(sig.resolve(&image).unwrap(), Rva(lea));
}

#[test]
fn oversized_vtable_slot_is_rejected_not_wrapped() {
    let sig = Signature::VtableSlot {
        type_name: ".?AVPlayer@@".into(),
        slot: u32::MAX,
    };
    assert!(sig.validate().unwrap_err().contains("exceeds"));

    // Even unvalidated, resolving must fail cleanly instead of overflowing.
    let base = 0x1_4000_0000;
    let mut text = Blob::code(section_rva(0), 0x100);
    let method = text.put(0x20, &[0xC3]);
    let mut rdata = Blob::data(section_rva(1), 0x200);
    rdata.put_rtti_vtable(0x20, base, ".?AVPlayer@@", &[method]);
    let bytes = PeBuilder::new()
        .image_base(base)
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    assert!(matches!(
        sig.resolve(&image),
        Err(SigError::OutOfBounds { .. })
    ));
}

#[test]
fn function_anchor_landing_in_data_is_rejected() {
    let game = sample_game(0, false, false);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let mut t = table();
    // Re-type the data global as a function: the scan result must be refused.
    t.anchors.get_mut("world.player_singleton").unwrap().kind =
        sledgehammer_scan::TargetKind::Function;
    let failure = scan_id(&image, &t, "world.player_singleton").unwrap_err();
    assert!(failure
        .summary()
        .contains("not inside an executable section"));
}

#[test]
fn unknown_build_writes_cache_and_reuses_it() {
    let dir = tempfile::tempdir().unwrap();
    let opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_path_buf()),
        ignore_cache: false,
    };
    let game = sample_game(0x20, false, true);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let t = table();

    let first = resolve(&t, SHA_B, &image, &opts);
    let cache_path = dir.path().join("addrlib").join(format!("{SHA_B}.json"));
    assert!(cache_path.exists());
    let cache_text = std::fs::read_to_string(&cache_path).unwrap();
    assert!(
        cache_text.contains("world.spawn_item"),
        "failure recorded too"
    );

    let second = resolve(&t, SHA_B, &image, &opts);
    assert_eq!(first.resolved.len(), second.resolved.len());
    assert!(second
        .resolved
        .values()
        .all(|r| r.source == ResolvedSource::Cache));
    // The failure is searched for again, not read back.
    assert_eq!(
        second.failed["world.spawn_item"],
        first.failed["world.spawn_item"]
    );

    // Changing a signature changes the fingerprint and invalidates the cache.
    let mut edited = t.clone();
    edited
        .anchors
        .get_mut("world.spawn_item")
        .unwrap()
        .signatures =
        vec![
            serde_json::from_str(r#"{ "kind": "pattern", "pattern": "48 8B C4 55 41 56 41" }"#)
                .unwrap(),
        ];
    let third = resolve(&edited, SHA_B, &image, &opts);
    assert!(third
        .resolved
        .values()
        .all(|r| matches!(r.source, ResolvedSource::Scan { .. })));
}

#[test]
fn known_build_caches_anchors_it_had_to_scan() {
    let dir = tempfile::tempdir().unwrap();
    let opts = ResolveOptions {
        runtime_dir: Some(dir.path().to_path_buf()),
        ignore_cache: false,
    };
    // Known build with stored offsets for everything except the broken spawn_item.
    let game = sample_game(0, false, true);
    let bytes = game.builder.build_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let mut t = table();
    let mut build = sledgehammer_scan::BuildEntry::default();
    for (id, rva) in &game.expected {
        if *id != "world.spawn_item" {
            build.offsets.insert((*id).to_owned(), Rva(*rva));
        }
    }
    t.builds.insert(SHA_A.to_owned(), build);

    let first = resolve(&t, SHA_A, &image, &opts);
    assert!(first.known_build);
    assert!(first.failed.contains_key("world.spawn_item"));
    assert!(dir
        .path()
        .join("addrlib")
        .join(format!("{SHA_A}.json"))
        .exists());

    let second = resolve(&t, SHA_A, &image, &opts);
    // The failure is searched for again, not read back.
    assert_eq!(
        second.failed["world.spawn_item"],
        first.failed["world.spawn_item"]
    );
    assert!(second
        .resolved
        .values()
        .all(|r| r.source == ResolvedSource::Table));
}

#[test]
fn table_validation_rejects_bad_input() {
    let base = sample_table_json();
    let cases = [
        (
            base.replace(
                "\"pattern\": \"48 8B C4 55 41 56 41 57\"",
                "\"pattern\": \"48 8B\"",
            ),
            "shorter than 5 bytes",
        ),
        (
            base.replace(
                "\"disp_at\": 1, \"insn_len\": 5",
                "\"disp_at\": 3, \"insn_len\": 5",
            ),
            "exceeds insn_len",
        ),
        (
            base.replace(
                "\"type_name\": \".?AVPlayerCharacter@@\"",
                "\"type_name\": \"PlayerCharacter\"",
            ),
            "decorated MSVC RTTI",
        ),
    ];
    for (text, needle) in cases {
        let err = parse(&text).unwrap_err();
        assert!(err.contains(needle), "expected '{needle}' in '{err}'");
    }

    let mut t = table();
    t.builds.insert("NOT-A-HASH".into(), Default::default());
    assert!(t.validate().unwrap_err().to_string().contains("SHA-256"));

    let mut t = table();
    let mut b = sledgehammer_scan::BuildEntry::default();
    b.offsets.insert("nope.missing".into(), Rva(0x1000));
    t.builds.insert(SHA_A.into(), b);
    assert!(t
        .validate()
        .unwrap_err()
        .to_string()
        .contains("unknown anchor"));

    let mut t = table();
    t.anchors
        .get_mut("world.spawn_item")
        .unwrap()
        .signatures
        .clear();
    assert!(t
        .validate()
        .unwrap_err()
        .to_string()
        .contains("at least one"));

    // Unknown fields are rejected so typos in signatures are caught.
    let typo = base.replace("\"offset\": 6", "\"ofset\": 6");
    assert!(parse(&typo).unwrap_err().starts_with("JSON"));
}

#[test]
fn baseline_excludes_target_and_never_orders_digests() {
    let mut t = table();
    let target = "f".repeat(64);
    for (key, id) in [(SHA_A, 100), (SHA_B, 200), (&target, 300)] {
        t.builds.insert(
            key.to_owned(),
            sledgehammer_scan::BuildEntry {
                steam_build_id: Some(id),
                ..Default::default()
            },
        );
    }
    let exclude = Some(target.as_str());
    assert_eq!(t.baseline(exclude).unwrap().0, SHA_B);
    assert!(t.select_baseline(exclude, Some(SHA_A)).is_err());
    assert!(t.select_baseline(exclude, exclude).is_err());
    t.builds.get_mut(SHA_A).unwrap().steam_build_id = None;
    assert!(t.baseline(exclude).is_none());
    assert!(t.select_baseline(exclude, None).is_err());
    assert_eq!(
        t.select_baseline(exclude, Some(SHA_B)).unwrap().unwrap().0,
        SHA_B
    );
}

#[test]
fn table_round_trips_with_hex_rvas() {
    let mut t = table();
    let mut b = sledgehammer_scan::BuildEntry {
        exe_version: "1.0.0.0".into(),
        steam_build_id: Some(42),
        ..Default::default()
    };
    b.offsets.insert("player.on_hit".into(), Rva(0x1A2B30));
    t.builds.insert(SHA_A.into(), b);
    let json = serde_json::to_string_pretty(&t).unwrap();
    assert!(json.contains("\"player.on_hit\": \"0x1A2B30\""));
    assert_eq!(parse(&json).unwrap(), t);
    assert_eq!(t.baseline(None).unwrap().0, SHA_A);
}

#[test]
fn pe_parser_rejects_garbage() {
    assert!(PeImage::from_file_bytes(b"not a pe").is_err());
    let mut bytes = sample_game(0, false, false).builder.build_file();
    let fh = 0x84;
    bytes[fh] = 0x4C; // i386 machine
    bytes[fh + 1] = 0x01;
    assert!(PeImage::from_file_bytes(&bytes)
        .unwrap_err()
        .to_string()
        .contains("x64"));
    let bytes = sample_game(0, false, false).builder.build_file();
    assert!(
        PeImage::from_file_bytes(&bytes[..0x500]).is_err(),
        "truncated sections"
    );
}
