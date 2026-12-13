//! Offline Fable-EXT acceptance. The synthetic image is data only, never executed.
#![forbid(unsafe_code)]

use fablex_abi::{FABLEX_ABI_MAJOR, FABLEX_ABI_MINOR};
use fablex_addrlib::{
    regenerate, resolve, DiffStatus, IdTable, NewBuild, PeImage, ResolveOptions, ResolvedSource,
    Rva,
};
use fablex_core::addressing::{AddressingHost, UnsupportedBackend};
use fablex_scene::{diagnostics::ErrorCode, ModManifest, ResolvedMod};
use fablex_script::ScriptHost;
use fablex_sdk::CoSaveStore;
use serde_json::json;
use sledgehammer_scan::testing::{PeBuilder, SCN_CODE};
use std::{fs, path::Path, sync::Arc};

fn table() -> IdTable {
    let marker = |pattern: &str| {
        json!({
            "kind": "function", "signatures": [{"kind": "pattern", "pattern": pattern}]
        })
    };
    IdTable::from_json(
        &json!({
            "format": 1, "game": "fable-mock", "table_version": 1,
            "ids": {
                "fixture.ready": marker("52 45 41 44 59"),
                "fixture.identity": {
                    "kind": "function", "signatures": [
                        {"kind":"pattern", "pattern":"50 52 49 4F 52"},
                        {"kind":"pattern", "pattern":"50 52 4F 4F 46", "offset":-6}
                    ]
                },
                "fixture.gone": marker("47 4F 4E 45 21"),
                "fixture.twice": marker("54 57 49 43 45")
            }
        })
        .to_string(),
    )
    .unwrap()
}

fn image(padding: usize, decoy: bool) -> Vec<u8> {
    // PRIOR stays unique at its old RVA. PROOF moves with the target.
    let mut text = b"PRIOR ".to_vec();
    if decoy {
        text.extend_from_slice(b"NEWID ");
    }
    text.extend_from_slice(b"PROOF");
    assert!(text.len() <= padding);
    text.resize(padding, 0);
    text.extend_from_slice(b"READY TWICE TWICE");
    PeBuilder::new()
        .section(".text", SCN_CODE, text)
        .build_file()
}

#[test]
fn regenerated_table_tracks_a_moved_id_and_omits_unresolved_ids() {
    let mut ids = table();
    for (version, padding, status) in [(1, 16, DiffStatus::Added), (2, 64, DiffStatus::Moved)] {
        let bytes = image(padding, version == 2);
        let pe = PeImage::from_file_bytes(&bytes).unwrap();
        let build = NewBuild {
            exe_sha256: format!("{version:064x}"),
            exe_version: version.to_string(),
            steam_build_id: Some(version),
        };
        let (updated, diff) = regenerate(&ids, &build, &pe).unwrap();
        let ready = diff
            .entries
            .iter()
            .find(|row| row.id == "fixture.ready")
            .unwrap();
        assert_eq!(ready.status, status);
        let offsets = &updated.builds[&build.exe_sha256].offsets;
        let identity = diff
            .entries
            .iter()
            .find(|row| row.id == "fixture.identity")
            .unwrap();
        if version == 1 {
            assert_eq!(identity.status, DiffStatus::Added);
            assert_eq!(offsets["fixture.identity"], Rva(0x1000));
        } else {
            assert_eq!(identity.status, DiffStatus::Broken);
            assert_eq!(identity.old_rva, Some(Rva(0x1000)));
            assert_eq!(identity.new_rva, None);
            assert!(identity.attempts[0].contains("disagree"));
            assert_eq!(offsets.len(), 1);
        }
        assert_eq!(offsets["fixture.ready"], Rva(0x1000 + padding as u32));
        let known = resolve(&updated, &build.exe_sha256, &pe, &ResolveOptions::default());
        assert!(known.known_build);
        if version == 2 {
            assert!(known.failed["fixture.identity"]
                .summary()
                .contains("disagree"));
        }
        assert_eq!(
            known.resolved["fixture.ready"].source,
            ResolvedSource::Table
        );
        ids = updated;
    }
}

fn script(
    root: &Path,
    name: &str,
    ids: &[&str],
    dependencies: serde_json::Value,
    lua: &str,
) -> ResolvedMod {
    let dir = root.join(name);
    fs::create_dir_all(dir.join("scripts")).unwrap();
    fs::write(dir.join("scripts/main.lua"), lua).unwrap();
    let manifest = ModManifest::from_json_value(
        json!({
            "schema_version": 1, "mod_id": name, "name": name, "version": "1.0.0",
            "abi_version": format!("{FABLEX_ABI_MAJOR}.{FABLEX_ABI_MINOR}"),
            "requires_ids": ids, "dependencies": dependencies
        }),
        Some(name),
        None,
    )
    .unwrap();
    ResolvedMod {
        mod_id: name.into(),
        manifest,
        mod_dir: Some(dir),
        priority: 0,
        real_path: None,
        source_mod_name: None,
    }
}

#[test]
fn unknown_build_keeps_healthy_lua_running_and_blocks_bad_ids_and_dependents() {
    let dir = tempfile::tempdir_in(".").unwrap();
    let root = dir.path();
    for padding in [32, 64] {
        run_unchanged_mod(root, padding);
    }
}

fn run_unchanged_mod(root: &Path, padding: usize) {
    let bytes = image(padding, true);
    let pe = PeImage::from_file_bytes(&bytes).unwrap();
    let ids = table();
    let hash = format!("{padding:064x}");
    let options = ResolveOptions {
        runtime_dir: Some(root.into()),
        ignore_cache: false,
    };
    let result = resolve(&ids, &hash, &pe, &options);
    assert!(!result.known_build);
    assert_eq!(
        result.resolved["fixture.ready"].source,
        ResolvedSource::Scan { signature: 0 }
    );
    assert!(result.failed["fixture.gone"].summary().contains("FX-E302"));
    assert!(result.failed["fixture.twice"].summary().contains("FX-E303"));
    assert!(result.failed["fixture.identity"]
        .summary()
        .contains("disagree"));
    let cached = resolve(&ids, &hash, &pe, &options);
    assert_eq!(
        cached.resolved["fixture.ready"].source,
        ResolvedSource::Cache
    );
    assert_eq!(cached.resolved.len(), 1);
    assert!(cached.failed["fixture.identity"]
        .summary()
        .contains("disagree"));

    let addressing = Arc::new(
        AddressingHost::from_parts(
            Some(result),
            0x1_8000_0000,
            Default::default(),
            Box::new(UnsupportedBackend),
        )
        .with_table(ids),
    );
    let mods = vec![
        script(
            root,
            "missing",
            &["fixture.gone"],
            json!({}),
            "error('disabled')",
        ),
        script(
            root,
            "ambiguous",
            &["fixture.twice"],
            json!({}),
            "error('disabled')",
        ),
        script(
            root,
            "conflict",
            &["fixture.identity"],
            json!({}),
            "error('disabled')",
        ),
        script(
            root,
            "addon",
            &[],
            json!({"conflict": "^1.0.0"}),
            "error('disabled')",
        ),
        script(
            root,
            "healthy",
            &["fixture.ready"],
            json!({}),
            r#"
            address = assert(fablex.addr.resolve_id("fixture.ready"))
            assert(not pcall(fablex.addr.resolve_id, "fixture.twice"))
            assert(not pcall(fablex.addr.resolve_id, "fixture.identity"))
            fablex.cosave.set("started", true)
        "#,
        ),
    ];
    let outcome = addressing.filter_required_ids(mods);
    assert_eq!(
        outcome.disabled,
        ["missing", "ambiguous", "conflict", "addon"]
    );
    assert_eq!(outcome.diagnostics.len(), 4);
    assert!(outcome
        .diagnostics
        .iter()
        .all(|d| d.code == ErrorCode::FxE304));
    let host = ScriptHost::with_mock_bridge();
    host.set_addressing(Some(addressing));
    host.load_resolved_mods(&outcome.kept, None);
    for id in outcome.disabled {
        assert!(host.mod_status(&id).is_none());
    }
    assert_eq!(
        host.eval_json_in_mod("healthy", "check", "return address")
            .unwrap(),
        json!(0x1_8000_1000_u64 + padding as u64)
    );
    let saved = host.cosave().lock().unwrap().to_bytes().unwrap();
    let store = CoSaveStore::from_bytes(&saved).unwrap();
    assert_eq!(
        store
            .scoped("healthy")
            .unwrap()
            .get_json::<bool>("started")
            .unwrap(),
        Some(true)
    );
}
