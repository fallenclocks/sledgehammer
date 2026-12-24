//! The `sledgehammer-discover` binary on synthetic EXEs (no game files involved).

use std::process::Command;

use sledgehammer_scan::mock_world::MockWorld;
use sledgehammer_scan::testing::{call_graph_game, patch_pair};

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .expect("binary runs");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), text)
}

#[test]
fn classes_and_who_uses_on_a_synthetic_build() {
    let dir = tempfile::tempdir().unwrap();
    let world = dir.path().join("world.exe");
    std::fs::write(&world, MockWorld::new(0, 0).image_file()).unwrap();
    let world = world.to_str().unwrap();
    let list = dir.path().join("classes.json");

    let (code, out) = run(&["classes", world, "--out", list.to_str().unwrap()]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Note: the program has only"), "{out}");
    let list: serde_json::Value = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
    assert_eq!(list["schema"], "sledgehammer.classes/1");
    assert!(list["functions"].as_u64().unwrap() > 0, "{list}");

    let (code, out) = run(&["who-uses", world, "--at", "0x10"]);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("no instruction at 0x10"), "{out}");
    let (code, out) = run(&["who-uses", world]);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("which member?"), "{out}");
}

#[test]
fn survey_rtti_find_and_drill_on_synthetic_builds() {
    let dir = tempfile::tempdir().unwrap();
    let world = dir.path().join("world.exe");
    std::fs::write(&world, MockWorld::new(0, 0).image_file()).unwrap();
    let world = world.to_str().unwrap();

    let (code, out) = run(&["survey", world, "--json"]);
    let survey: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(survey["rtti_classes"], 4, "{out}");
    assert!(code == 0 || code == 2, "{code}: {out}");
    assert!(survey["registries"].is_u64(), "{out}");

    let catalog_path = dir.path().join("catalog.json");
    let (code, out) = run(&[
        "catalog",
        world,
        "--out",
        catalog_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let counts: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(counts["classes"], 4, "{out}");
    let written: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&catalog_path).unwrap()).unwrap();
    assert_eq!(written["format"], 1);
    assert_eq!(written["classes"].as_array().unwrap().len(), 4);

    let (code, out) = run(&["rtti", world]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("game::PlayerCharacter"), "{out}");
    assert!(out.contains("4 of 4 classes shown"), "{out}");

    let (code, out) = run(&["find", world, "Damage"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"ApplyDamage\""), "{out}");

    let pair = patch_pair();
    let old = dir.path().join("old.exe");
    let new = dir.path().join("new.exe");
    std::fs::write(&old, &pair.old).unwrap();
    std::fs::write(&new, &pair.new).unwrap();
    let (_, out) = run(&[
        "drill",
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        "--json",
    ]);
    let drill: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert!(drill["sampled"].as_u64().unwrap() > 0, "{out}");
}

#[test]
fn bind_writes_an_anchor_table_and_rust() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("game.exe");
    std::fs::write(&exe, &fx.file).unwrap();
    let img = sledgehammer_scan::PeImage::from_file_bytes(&fx.file).unwrap();
    let book = sledgehammer_discover::naming::rule_names(
        &sledgehammer_discover::catalog::harvest(&img),
        &sledgehammer_discover::naming::file_sha256(&fx.file),
    )
    .unwrap();
    let names = dir.path().join("names.json");
    std::fs::write(&names, serde_json::to_vec(&book).unwrap()).unwrap();
    let out_dir = dir.path().join("out");
    let (code, out) = run(&[
        "bind",
        exe.to_str().unwrap(),
        "--names",
        names.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    let counts: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(counts["bound"], 9, "{out}");
    let table: sledgehammer_scan::AnchorTable =
        serde_json::from_slice(&std::fs::read(out_dir.join("anchors.json")).unwrap()).unwrap();
    assert_eq!(table.anchors.len(), 9);
    assert_eq!(table.builds.len(), 1);
    let rust = std::fs::read_to_string(out_dir.join("bindings.rs")).unwrap();
    assert!(
        rust.contains("pub const NATIVE_0: Binding<fns::NATIVE_0>"),
        "{rust}"
    );

    let (code, out) = run(&[
        "bind",
        exe.to_str().unwrap(),
        "--names",
        names.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
        "--min-evidence",
        "registry_name",
        "--json",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("\"bound\": 8"), "{out}");
    assert_eq!(
        run(&[
            "bind",
            exe.to_str().unwrap(),
            "--names",
            "x",
            "--out",
            "y",
            "--min-evidence",
            "best"
        ])
        .0,
        1
    );
}

#[test]
fn merge_harvest_combines_files_of_one_build() {
    let fx = call_graph_game();
    let mapped = sledgehammer_scan::PeImage::from_mapped(
        &fx.mapped,
        sledgehammer_scan::testing::DEFAULT_IMAGE_BASE,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut full = sledgehammer_discover::live::harvest_image(&mapped, &"ab".repeat(32), "b");
    let write = (fx.f[8], fx.global);
    assert!(full.graph.globals.contains(&write));
    full.graph.global_writes.push(write);
    let mut early = full.clone();
    early.graph.calls.clear();
    early.graph.global_writes.clear();
    let a = dir.path().join("a.json");
    let b = dir.path().join("b.json");
    std::fs::write(&a, serde_json::to_vec(&early).unwrap()).unwrap();
    std::fs::write(&b, serde_json::to_vec(&full).unwrap()).unwrap();
    let out = dir.path().join("all.json");
    let (code, text) = run(&[
        "merge-harvest",
        a.to_str().unwrap(),
        b.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["call_edges"], full.graph.calls.len(), "{text}");
    assert_eq!(v["global_writes"], 1, "{text}");
    assert_eq!(
        v["files"][1]["added"]["call_edges"],
        full.graph.calls.len(),
        "{text}"
    );
    assert_eq!(v["files"][1]["added"]["global_writes"], 1, "{text}");
    let merged: sledgehammer_discover::live::Harvest =
        serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(merged.graph.global_writes, vec![write]);

    // Another build is refused.
    let other = sledgehammer_discover::live::harvest_image(&mapped, &"cd".repeat(32), "c");
    let c = dir.path().join("c.json");
    std::fs::write(&c, serde_json::to_vec(&other).unwrap()).unwrap();
    let output_before = std::fs::read(&out).unwrap();
    let (code, text) = run(&[
        "merge-harvest",
        a.to_str().unwrap(),
        c.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("harvested from"), "{text}");
    assert_eq!(std::fs::read(&out).unwrap(), output_before);
}

#[test]
fn bad_usage_exits_1() {
    assert_eq!(run(&["survey"]).0, 1);
    assert_eq!(run(&["nope"]).0, 1);
    assert_eq!(run(&["survey", "/does/not/exist.exe"]).0, 1);
    assert_eq!(run(&["catalog", "x.exe"]).0, 1);
    assert_eq!(run(&["bind", "x.exe", "--out", "d"]).0, 1);
    assert_eq!(run(&[]).0, 0);
}

#[test]
fn legacy_names_require_explicit_migration_and_a_fresh_destination() {
    let fx = call_graph_game();
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("original.exe");
    let source = dir.path().join("legacy.json");
    let target = dir.path().join("new.json");
    let out = dir.path().join("bindings");
    std::fs::write(&exe, &fx.file).unwrap();
    let exe = exe.to_str().unwrap();
    let source = source.to_str().unwrap();
    let target = target.to_str().unwrap();
    let legacy = serde_json::json!({
        "format": 1, "names": { (fx.f[8].to_string()): {
            "rva": sledgehammer_scan::Rva(fx.f[8]), "name": "Spawn", "confidence": 0.9, "evidence": "ai_proposed"
        }}
    });
    let original = serde_json::to_vec(&legacy).unwrap();
    std::fs::write(source, &original).unwrap();
    let bind = |names: &str| {
        run(&[
            "bind",
            exe,
            "--names",
            names,
            "--out",
            out.to_str().unwrap(),
        ])
    };
    let migrate =
        |from: &str, to: &str| run(&["migrate-names", from, "--original-exe", exe, "--out", to]);

    let (code, text) = run(&["inspect-names", source, "--json"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&text).unwrap(),
        legacy
    );
    assert_eq!(bind(source).0, 1);
    assert!(!out.exists());
    assert_eq!(run(&["migrate-names", source, "--out", target]).0, 1);
    assert!(!std::path::Path::new(target).exists());
    assert_eq!(migrate(source, source).0, 1);
    let (code, text) = migrate(source, target);
    assert_eq!(code, 0, "{text}");
    assert_eq!(std::fs::read(source).unwrap(), original);
    let migrated = std::fs::read(target).unwrap();
    let book: serde_json::Value = serde_json::from_slice(&migrated).unwrap();
    assert_eq!(book["names"], legacy["names"]);
    assert_eq!(
        book["format"],
        sledgehammer_discover::naming::NAME_BOOK_FORMAT
    );
    assert_eq!(bind(target).0, 0);
    assert_eq!(migrate(source, target).0, 1);

    let table = out.join("anchors.json");
    std::fs::write(&table, "original").unwrap();
    let mut other = fx.file.clone();
    other.push(0);
    std::fs::write(exe, other).unwrap();
    assert_eq!(bind(target).0, 1);
    assert_eq!(std::fs::read_to_string(&table).unwrap(), "original");
    let another = dir.path().join("another.json");
    assert_eq!(migrate(target, another.to_str().unwrap()).0, 1);
    assert!(!another.exists());
    assert_eq!(std::fs::read(target).unwrap(), migrated);
}
