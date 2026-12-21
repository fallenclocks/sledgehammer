//! Typed bindings: names become anchors that resolve, and Rust that compiles.

use std::process::Command;

use sledgehammer_discover::bindings::{
    bind, rust_bindings, rust_ident, AbiType, BindOptions, FnSig,
};
use sledgehammer_discover::catalog::harvest;
use sledgehammer_discover::naming::{rule_names, Evidence, NameRecord};
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_scan::{resolve, PeImage, ResolveOptions, Rva};

const SHA: &str = "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

#[test]
fn signatures_parse_into_a_closed_set_of_types() {
    let sig = FnSig::parse(" fn ( ptr,f32 , cstr )->bool ").unwrap();
    assert_eq!(sig.params, vec![AbiType::Ptr, AbiType::F32, AbiType::Cstr]);
    assert_eq!(sig.ret, AbiType::Bool);
    assert_eq!(sig.to_string(), "fn(ptr, f32, cstr) -> bool");
    assert_eq!(
        sig.rust(),
        "unsafe extern \"C\" fn(*mut ::core::ffi::c_void, f32, *const ::core::ffi::c_char) -> bool"
    );
    assert_eq!(FnSig::parse("fn()").unwrap().to_string(), "fn()");
    assert_eq!(FnSig::parse("fn() -> void").unwrap().ret, AbiType::Void);
    for bad in [
        "",
        "fn",
        "fn(Vector3)",
        "fn(void)",
        "fn(ptr) bool",
        "fn(ptr",
        "fn(i32) -> String",
    ] {
        assert!(FnSig::parse(bad).is_err(), "{bad} should not parse");
    }
    let many = format!("fn({})", vec!["i32"; 17].join(","));
    assert!(FnSig::parse(&many).unwrap_err().contains("16"));
}

#[test]
fn identifiers_are_valid_rust() {
    assert_eq!(rust_ident("game::Ped::vf3"), "GAME__PED__VF3");
    assert_eq!(rust_ident("SET_ENTITY_HEALTH"), "SET_ENTITY_HEALTH");
    assert_eq!(rust_ident("3d-thing"), "_3D_THING");
    assert_eq!(rust_ident(""), "__");
    assert_eq!(rust_ident("_"), "__");
}

#[test]
fn confirmed_names_become_anchors_that_resolve() {
    let fx = call_graph_game();
    let img = PeImage::from_file_bytes(&fx.file).unwrap();
    let cat = harvest(&img);
    let mut book = rule_names(&cat, SHA).unwrap();
    book.set_signature(Rva(fx.f[0]), Some("fn(ptr, f32) -> bool".into()));
    book.offer(NameRecord {
        rva: Rva(fx.f[8]),
        name: "SpawnPed".into(),
        evidence: Evidence::AiProposed,
        confidence: 0.7,
        notes: vec!["logs spawn failed".into()],
        signature: Some("fn(cstr) -> ptr".into()),
        alias: None,
    });

    assert!(bind(&img, &"00".repeat(32), &cat, &book, &BindOptions::default()).is_err());
    let b = bind(&img, SHA, &cat, &book, &BindOptions::default()).unwrap();
    let c = b.counts();
    assert_eq!(c.below_floor, 1, "the AI guess stays out: {c:?}");
    assert_eq!((c.bound, c.skipped), (9, 0), "{:?}", b.skipped);
    assert_eq!(c.typed, 1, "{c:?}");
    assert!(b.table.validate().is_ok());
    assert!(b
        .bound
        .iter()
        .all(|x| x.record.evidence >= Evidence::RttiSlot));

    // Known build: stored offsets. Unknown build: the signatures alone find the same RVAs.
    let known = resolve(&b.table, SHA, &img, &ResolveOptions::default());
    assert!(known.known_build);
    let other = "0".repeat(64);
    let scanned = resolve(&b.table, &other, &img, &ResolveOptions::default());
    assert!(!scanned.known_build);
    for x in &b.bound {
        assert_eq!(known.rva(&x.anchor), Some(x.rva), "{}", x.anchor);
        assert_eq!(
            scanned.rva(&x.anchor),
            Some(x.rva),
            "{} by signature",
            x.anchor
        );
    }

    // Lowering the floor cannot make an attribution into a binding.
    let all = bind(
        &img,
        SHA,
        &cat,
        &book,
        &BindOptions {
            min_evidence: Evidence::AiProposed,
            min_confidence: 0.0,
        },
    )
    .unwrap();
    assert_eq!(all.counts().typed, 1);
    assert!(!all.bound.iter().any(|b| b.rva == Rva(fx.f[8])));
    book.names.get_mut(&fx.f[8]).unwrap().evidence = Evidence::LiveTraced;
    let legacy = bind(
        &img,
        SHA,
        &cat,
        &book,
        &BindOptions {
            min_evidence: Evidence::AiProposed,
            min_confidence: 0.0,
        },
    )
    .unwrap();
    assert!(!legacy.bound.iter().any(|b| b.rva == Rva(fx.f[8])));
    let strict = bind(
        &img,
        SHA,
        &cat,
        &book,
        &BindOptions {
            min_evidence: Evidence::LiveTraced,
            min_confidence: 0.0,
        },
    )
    .unwrap();
    assert!(strict.bound.is_empty());
    // The generated Rust compiles on its own.
    let src = rust_bindings(&all, SHA);
    assert!(!src.contains("SPAWNPED"));
    assert!(src.contains(&SHA.to_ascii_lowercase()));
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("bindings.rs");
    std::fs::write(&file, &src).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    let out = Command::new(rustc)
        .args([
            "--edition",
            "2021",
            "--crate-type",
            "lib",
            "-D",
            "warnings",
            "--out-dir",
        ])
        .arg(dir.path())
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{src}",
        String::from_utf8_lossy(&out.stderr)
    );
}
