//! Clean-room end-to-end tests for the Unity IL2CPP engine pack (`packs/unity-il2cpp.json`)
//! and the `read-il2cpp` CLI command.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use sledgehammer_discover::engine_pack::identify::{identify, InstallFacts};
use sledgehammer_discover::engine_pack::pack::{Effect, Pack};
use sledgehammer_discover::il2cpp::{
    Il2CppMetadataReport, IL2CPP_METADATA_MAGIC, IL2CPP_METADATA_SCHEMA,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::observations::{Observations, VerifiedSource};
use sledgehammer_scan::testing::{
    section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
};
use sledgehammer_scan::PeImage;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sledgehammer-discover")
}

fn pack_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs")
        .join(name)
}

fn synthetic_il2cpp_v29_metadata() -> Vec<u8> {
    let mut strings = vec![0u8];
    let mut add = |s: &str| -> i32 {
        let idx = i32::try_from(strings.len()).unwrap();
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        idx
    };

    let s_asm = add("Assembly-CSharp.dll");
    let s_ns = add("Demo.World");
    let s_type = add("InventoryComponent");
    let s_field = add("gold");
    let s_method = add("AddGold");
    let s_prop = add("Gold");

    // 1 field (12 bytes).
    let mut fields = Vec::new();
    fields.extend_from_slice(&s_field.to_le_bytes());
    fields.extend_from_slice(&1i32.to_le_bytes());
    fields.extend_from_slice(&0x0400_0001u32.to_le_bytes());

    // 1 method (v29 = 32 bytes).
    let mut methods = vec![0u8; 32];
    methods[0..4].copy_from_slice(&s_method.to_le_bytes());
    methods[20..24].copy_from_slice(&0x0600_0001u32.to_le_bytes());
    methods[30..32].copy_from_slice(&1u16.to_le_bytes());

    // 1 property (v29 = 20 bytes).
    let mut props = vec![0u8; 20];
    props[0..4].copy_from_slice(&s_prop.to_le_bytes());
    props[16..20].copy_from_slice(&0x1700_0001u32.to_le_bytes());

    // 1 type (v29 = 88 bytes).
    let mut types = vec![0u8; 88];
    types[0..4].copy_from_slice(&s_type.to_le_bytes());
    types[4..8].copy_from_slice(&s_ns.to_le_bytes());
    types[32..36].copy_from_slice(&0i32.to_le_bytes()); // fieldStart
    types[36..40].copy_from_slice(&0i32.to_le_bytes()); // methodStart
    types[44..48].copy_from_slice(&0i32.to_le_bytes()); // propertyStart
    types[64..66].copy_from_slice(&1u16.to_le_bytes()); // method_count
    types[66..68].copy_from_slice(&1u16.to_le_bytes()); // property_count
    types[68..70].copy_from_slice(&1u16.to_le_bytes()); // field_count
    types[84..88].copy_from_slice(&0x0200_0001u32.to_le_bytes());

    // 1 image (40 bytes).
    let mut images = vec![0u8; 40];
    images[0..4].copy_from_slice(&s_asm.to_le_bytes());
    images[8..12].copy_from_slice(&0i32.to_le_bytes());
    images[12..16].copy_from_slice(&1u32.to_le_bytes());
    images[28..32].copy_from_slice(&0x2300_0001u32.to_le_bytes());

    let mut out = vec![0u8; 256];
    out[0..4].copy_from_slice(&IL2CPP_METADATA_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&29i32.to_le_bytes());

    let mut append = |hdr_off: usize, section: &[u8]| {
        let off = i32::try_from(out.len()).unwrap();
        let size = i32::try_from(section.len()).unwrap();
        out[hdr_off..hdr_off + 4].copy_from_slice(&off.to_le_bytes());
        out[hdr_off + 4..hdr_off + 8].copy_from_slice(&size.to_le_bytes());
        out.extend_from_slice(section);
    };
    append(24, &strings);
    append(40, &props);
    append(48, &methods);
    append(96, &fields);
    append(160, &types);
    append(168, &images);
    out
}

fn synthetic_game_assembly_pe() -> Vec<u8> {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let mut text = Blob::code(text_rva, 0x200);
    let mut rdata = Blob::data(rdata_rva, 0x400);
    let mut data = Blob::data(data_rva, 0x400);

    let s_init = rdata.put_cstr(0x20, "il2cpp_init");
    text.put_lea_rcx(0x20, s_init);
    text.put(0x27, &[0xC3]);

    // Registration table candidate (count=1, ptr -> data+0x200).
    let table_rva = data_rva + 0x200;
    data.put_u64(0x100, 1);
    data.put_u64(0x108, DEFAULT_IMAGE_BASE + u64::from(table_rva));

    PeBuilder::new()
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .build_file()
}

#[test]
fn unity_il2cpp_pack_matches_il2cpp_and_avoids_mono_false_positives() {
    let pack = Pack::parse(&std::fs::read(pack_path("unity-il2cpp.json")).unwrap()).unwrap();
    let pe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xC3; 64])
        .build_file();
    let img = PeImage::from_file_bytes(&pe_bytes).unwrap();
    let cat = sledgehammer_discover::catalog::harvest(&img);

    // 1. Unity IL2CPP layout: global-metadata.dat + GameAssembly.dll + UnityPlayer.dll + .assets.
    let il2cpp_dir = tempfile::tempdir().unwrap();
    let meta_dir = il2cpp_dir
        .path()
        .join("Demo_Data")
        .join("il2cpp_data")
        .join("Metadata");
    std::fs::create_dir_all(&meta_dir).unwrap();
    std::fs::write(meta_dir.join("global-metadata.dat"), b"placeholder").unwrap();
    std::fs::write(il2cpp_dir.path().join("GameAssembly.dll"), b"placeholder").unwrap();
    std::fs::write(il2cpp_dir.path().join("UnityPlayer.dll"), b"placeholder").unwrap();
    std::fs::write(
        il2cpp_dir
            .path()
            .join("Demo_Data")
            .join("sharedassets0.assets"),
        b"placeholder",
    )
    .unwrap();

    let mut il2cpp_facts = InstallFacts::from_image(&img, &cat);
    il2cpp_facts.add_install(il2cpp_dir.path()).unwrap();
    let report = identify(
        &pe_bytes,
        &img,
        &il2cpp_facts,
        true,
        std::slice::from_ref(&pack),
        "Demo.exe",
        None,
    )
    .unwrap();
    assert_eq!(report.applies, vec!["unity-il2cpp"]);
    assert!(report.packs[0].score >= 10);
    assert!(report.packs[0]
        .effects
        .contains(&Effect::RefuseDiscoveryProbes));

    // 2. Unity Mono layout: UnityPlayer.dll + MonoBleedingEdge + .assets (NO GameAssembly / metadata).
    let mono_dir = tempfile::tempdir().unwrap();
    let mono_data = mono_dir.path().join("MonoGame_Data").join("Managed");
    std::fs::create_dir_all(&mono_data).unwrap();
    std::fs::create_dir_all(mono_dir.path().join("MonoBleedingEdge")).unwrap();
    std::fs::write(mono_dir.path().join("UnityPlayer.dll"), b"placeholder").unwrap();
    std::fs::write(
        mono_dir.path().join("MonoGame_Data").join("level0.assets"),
        b"placeholder",
    )
    .unwrap();
    std::fs::write(mono_data.join("Assembly-CSharp.dll"), b"placeholder").unwrap();

    let mut mono_facts = InstallFacts::from_image(&img, &cat);
    mono_facts.add_install(mono_dir.path()).unwrap();
    let mono_report = identify(
        &pe_bytes,
        &img,
        &mono_facts,
        true,
        std::slice::from_ref(&pack),
        "MonoGame.exe",
        None,
    )
    .unwrap();
    assert!(
        mono_report.applies.is_empty(),
        "Unity Mono must not false-positive on unity-il2cpp (score={})",
        mono_report.packs[0].score
    );
}

#[test]
fn read_il2cpp_cli_emits_counts_only_stdout_and_valid_observations() {
    let tmp = tempfile::tempdir().unwrap();
    let meta_bytes = synthetic_il2cpp_v29_metadata();
    let asm_bytes = synthetic_game_assembly_pe();
    let exe_bytes = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xC3; 64])
        .build_file();

    let meta_path = tmp.path().join("global-metadata.dat");
    let asm_path = tmp.path().join("GameAssembly.dll");
    let exe_path = tmp.path().join("Demo.exe");
    let out_path = tmp.path().join("il2cpp.json");
    let obs_path = tmp.path().join("obs.json");

    std::fs::write(&meta_path, &meta_bytes).unwrap();
    std::fs::write(&asm_path, &asm_bytes).unwrap();
    std::fs::write(&exe_path, &exe_bytes).unwrap();

    let locator = "Demo_Data/il2cpp_data/Metadata/global-metadata.dat";
    let out = Command::new(bin())
        .args([
            "read-il2cpp",
            "--metadata",
            meta_path.to_str().unwrap(),
            "--assembly",
            asm_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--out-observations",
            obs_path.to_str().unwrap(),
            "--build-exe",
            exe_path.to_str().unwrap(),
            "--locator",
            locator,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout_text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout_text.contains("InventoryComponent"),
        "stdout must not leak game type names"
    );
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(summary["schema"], IL2CPP_METADATA_SCHEMA);
    assert_eq!(summary["verified"], false);
    assert_eq!(summary["counts"]["version"], 29);
    assert_eq!(summary["counts"]["types"], 1);
    assert_eq!(summary["counts"]["fields"], 1);
    assert_eq!(summary["counts"]["methods"], 1);
    assert_eq!(summary["counts"]["properties"], 1);
    assert_eq!(summary["counts"]["code_registration_candidates"], 1);
    assert_eq!(summary["counts"]["metadata_registration_candidates"], 1);

    let full: Il2CppMetadataReport =
        serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(full.types[0].full_name(), "Demo.World.InventoryComponent");

    // Validate exported observations file against Observations::read.
    let mut inv = BTreeMap::new();
    inv.insert(
        "Demo.exe".to_owned(),
        VerifiedSource {
            sha256: file_sha256(&exe_bytes),
            is_module: true,
        },
    );
    inv.insert(
        locator.to_owned(),
        VerifiedSource {
            sha256: file_sha256(&meta_bytes),
            is_module: false,
        },
    );
    let obs_bytes = std::fs::read(&obs_path).unwrap();
    let parsed_obs =
        Observations::read(obs_bytes.as_slice(), &file_sha256(&exe_bytes), &inv).unwrap();
    assert_eq!(parsed_obs.len(), 4);

    // Corrupt/obfuscated metadata must fail closed with non-zero exit.
    let bad_path = tmp.path().join("obfuscated.dat");
    std::fs::write(&bad_path, b"OBFUSCATED_HEADER_BYTES_12345678").unwrap();
    let bad_out = Command::new(bin())
        .args(["read-il2cpp", "--metadata", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
}
