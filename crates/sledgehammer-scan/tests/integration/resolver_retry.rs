//! `VerifiedOnce` across launches of one executable: a new load address, changed globals,
//! code that is still encrypted, and hooks from other programs. A launch must never leave the
//! next one worse off than an empty cache would.

use std::path::Path;

use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::{
    resolve_with_stats, AnchorTable, CodeState, PeImage, Resolution, ResolveOptions, ResolvePolicy,
    ResolveStats, ResolvedSource, Rva, VerifiedCacheFile,
};

const SHA: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const BASE_A: u64 = 0x7FF6_1000_0000;
const BASE_B: u64 = 0x7FF7_2000_0000;
const DAMAGE: u32 = 0x1100;

const TABLE: &str = r#"{
  "revision": 1,
  "builds": {},
  "anchors": {
    "fn.damage": { "kind": "function", "signatures": [
      { "kind": "pattern", "pattern": "48 89 5C 24 ?? 57 48 83 EC 20 8B FA" } ] },
    "vt.player": { "kind": "vtable", "signatures": [
      { "kind": "pattern", "pattern": "48 83 EC 38 48 8D 0D", "offset": 4,
        "rip": { "disp_at": 3, "insn_len": 7 } } ] },
    "data.player": { "kind": "data", "signatures": [
      { "kind": "pattern", "pattern": "48 83 EC 28 48 8B 05", "offset": 4,
        "rip": { "disp_at": 3, "insn_len": 7 } } ] }
  }
}"#;

/// What differs between two launches of the same executable.
#[derive(Clone, Copy)]
struct Launch {
    base: u64,
    /// Value of the global that `data.player` names.
    player: u64,
    encrypted: bool,
    /// Another program put a `jmp` at the start of `fn.damage`.
    hooked: bool,
}

const PLAIN: Launch = Launch {
    base: BASE_A,
    player: 0,
    encrypted: false,
    hooked: false,
};

/// 64 functions with unwind entries, three of which the table finds.
fn image(launch: Launch) -> Vec<u8> {
    let mut text = Blob::code(section_rva(0), 0x3000);
    let mut rdata = Blob::data(section_rva(1), 0x1000);
    let mut data = Blob::data(section_rva(2), 0x200);
    let mut pdata = Blob::data(section_rva(3), 64 * 12);

    let damage = text.put(
        0x100,
        &[
            0x48, 0x89, 0x5C, 0x24, 8, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xFA,
        ],
    );
    assert_eq!(damage, DAMAGE);
    let vtable = rdata.put_rtti_vtable(0x100, launch.base, ".?AVPlayer@@", &[damage, damage]);
    text.put(0x140, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_mov_rax_rip(0x144, data.rva + 0x40);
    text.put(0x180, &[0x48, 0x83, 0xEC, 0x38]);
    text.put_lea_rcx(0x184, vtable);
    data.put_u64(0x40, launch.player);

    let unwind = rdata.rva + 0x800;
    rdata.put(0x800, &[1, 0, 0, 0]);
    for i in 0..64 {
        let at = 0x100 + i * 0x40;
        if i > 2 {
            text.put(at, &[0x40, 0x53, 0x48, 0x83, 0xEC, 0x20, 0xC3]);
        }
        let begin = text.rva + at as u32;
        pdata.put_u32(i * 12, begin);
        pdata.put_u32(i * 12 + 4, begin + 0x20);
        pdata.put_u32(i * 12 + 8, unwind);
    }
    if launch.hooked {
        text.put(0x100, &[0xE9, 0x11, 0x22, 0x33, 0x44]);
    }
    if launch.encrypted {
        let mut key = 0x9E37_79B9_u32;
        for b in &mut text.bytes {
            key = key.wrapping_mul(0x0019_660D).wrapping_add(0x3C6E_F35F);
            *b ^= (key >> 24) as u8;
        }
    }
    let (dir, size) = (pdata.rva, pdata.bytes.len() as u32);
    PeBuilder::new()
        .image_base(launch.base)
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, dir, size)
        .build_mapped()
}

fn table() -> AnchorTable {
    serde_json::from_str(TABLE).unwrap()
}

fn start(dir: &Path, table: &AnchorTable, launch: Launch) -> (Resolution, ResolveStats) {
    let bytes = image(launch);
    let image = PeImage::from_mapped(&bytes, launch.base).unwrap();
    let options = ResolveOptions {
        runtime_dir: Some(dir.to_path_buf()),
        ignore_cache: false,
    };
    resolve_with_stats(
        table,
        SHA,
        &image,
        &options,
        None,
        ResolvePolicy::VerifiedOnce,
        2,
    )
}

#[test]
fn a_new_load_address_and_a_changed_global_need_no_scan() {
    let dir = tempfile::tempdir().unwrap();
    let t = table();
    let (first, _) = start(dir.path(), &t, PLAIN);
    assert!(first.failed.is_empty(), "{:?}", first.failed);

    for launch in [
        PLAIN,
        Launch {
            base: BASE_B,
            ..PLAIN
        },
        Launch {
            player: 0x1234,
            ..PLAIN
        },
    ] {
        let (next, stats) = start(dir.path(), &t, launch);
        assert!(next.failed.is_empty(), "{:?}", next.failed);
        assert_eq!(stats.total_full_passes(), 0);
        for (id, found) in &first.resolved {
            assert_eq!(next.rva(id), Some(found.rva), "{id}");
        }
    }
}

#[test]
fn a_launch_with_encrypted_code_does_not_spoil_the_next_one() {
    let dir = tempfile::tempdir().unwrap();
    let t = table();
    let encrypted = Launch {
        encrypted: true,
        ..PLAIN
    };
    let (first, _) = start(dir.path(), &t, encrypted);
    assert_eq!(first.failed.len(), 3);
    assert!(!dir.path().join("addrlib").exists(), "nothing to remember");

    let (second, _) = start(dir.path(), &t, PLAIN);
    assert!(second.failed.is_empty(), "{:?}", second.failed);

    // The other way round: a good cache survives a bad launch.
    let (third, _) = start(dir.path(), &t, encrypted);
    assert!(third.failed["fn.damage"]
        .summary()
        .contains("verified bytes changed"));
    let (fourth, stats) = start(dir.path(), &t, PLAIN);
    assert!(fourth.failed.is_empty(), "{:?}", fourth.failed);
    assert_eq!(stats.total_full_passes(), 0);
}

#[test]
fn another_programs_hook_fails_the_function_only_while_it_is_there() {
    for listed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut t = table();
        if listed {
            let build = t.builds.entry(SHA.to_owned()).or_default();
            build.offsets.insert("fn.damage".to_owned(), Rva(DAMAGE));
        }
        start(dir.path(), &t, PLAIN);

        let hooked = Launch {
            hooked: true,
            ..PLAIN
        };
        let (second, stats) = start(dir.path(), &t, hooked);
        let why = second.failed["fn.damage"].summary();
        assert!(why.contains("verified bytes changed"), "{why}");
        assert_eq!(second.resolved.len(), 2, "the other IDs still work");
        assert_eq!(stats.full_code_passes, 1);

        let (third, stats) = start(dir.path(), &t, PLAIN);
        assert!(third.failed.is_empty(), "{:?}", third.failed);
        assert_eq!(stats.total_full_passes(), 0);
    }
}

#[test]
fn an_old_cache_full_of_failures_and_vtable_bytes_is_not_believed() {
    let dir = tempfile::tempdir().unwrap();
    let t = table();
    start(dir.path(), &t, PLAIN);
    let addrlib = dir.path().join("addrlib");
    let path = addrlib.join(format!("{SHA}.verified.json"));
    let mut old: VerifiedCacheFile =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(old.byte_checks.keys().collect::<Vec<_>>(), ["fn.damage"]);

    // As written before: bytes for every kind, and failures that were served again.
    old.byte_checks
        .insert("vt.player".to_owned(), "00".repeat(16));
    old.offsets.remove("fn.damage");
    old.failed
        .insert("fn.damage".to_owned(), "not found".to_owned());
    std::fs::write(&path, serde_json::to_string(&old).unwrap()).unwrap();

    let (next, _) = start(dir.path(), &t, PLAIN);
    assert_eq!(next.rva("fn.damage"), Some(Rva(DAMAGE)));
    assert_eq!(next.resolved["vt.player"].source, ResolvedSource::Cache);

    // Both files hold nothing but failures.
    for file in std::fs::read_dir(&addrlib).unwrap() {
        let file = file.unwrap().path();
        let mut json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        json["failed"] = json["offsets"].take();
        for why in json["failed"].as_object_mut().unwrap().values_mut() {
            *why = "not found".into();
        }
        json["offsets"] = serde_json::json!({});
        std::fs::write(&file, json.to_string()).unwrap();
    }
    let (next, _) = start(dir.path(), &t, PLAIN);
    assert!(next.failed.is_empty(), "{:?}", next.failed);
}

#[test]
fn code_state_tells_encrypted_code_from_real_code() {
    let state = |launch| {
        let bytes = image(launch);
        PeImage::from_mapped(&bytes, BASE_A).unwrap().code_state()
    };
    assert_eq!(state(PLAIN), CodeState::Readable);
    assert!(matches!(
        state(Launch {
            encrypted: true,
            ..PLAIN
        }),
        CodeState::Unreadable { sampled: 64, .. }
    ));

    // A part of the functions scrambled: the rest is still told apart.
    let mut key = 1u32;
    let mut noise = || {
        key = key.wrapping_mul(0x0019_660D).wrapping_add(0x3C6E_F35F);
        (key >> 24) as u8
    };
    let mut text = Vec::new();
    let mut pdata = Blob::data(section_rva(1), 0x1000);
    let unwind = pdata.rva + 0x800;
    for i in 0..40u32 {
        let begin = section_rva(0) + i * 128;
        let at = i as usize * 12;
        pdata.put_u32(at, begin);
        pdata.put_u32(at + 4, begin + 128);
        pdata.put_u32(at + 8, unwind);
        if i % 4 == 0 {
            text.extend((0..128).map(|_| noise()));
        } else {
            text.extend([0x48, 0x8B, 0x05, 0x11, 0x22, 0x33, 0x44, 0xC3].repeat(16));
        }
    }
    let mixed = PeBuilder::new()
        .section(".text", SCN_CODE, text)
        .section(".pdata", SCN_RDATA, pdata.bytes)
        .data_directory(3, section_rva(1), 40 * 12)
        .build_file();
    let mixed = PeImage::from_file_bytes(&mixed).unwrap();
    assert_eq!(mixed.code_state(), CodeState::Readable);
    let all = mixed.scrambled_code(0..u32::MAX);
    assert_eq!((all.functions, all.scrambled), (40, 10));
    assert!((all.share() - 0.25).abs() < 1e-9);
    assert_eq!(mixed.scrambled_code(0..section_rva(0)).functions, 0);

    // No unwind entries: no verdict.
    let bare = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0; 0x100])
        .build_file();
    let bare = PeImage::from_file_bytes(&bare).unwrap();
    assert_eq!(bare.code_state(), CodeState::Unknown);
}
