//! Clean-room end-to-end tests for the Unreal Engine 4/5 engine pack (`packs/unreal.json`)
//! and the `unreal-scan` CLI command.

use std::path::PathBuf;
use std::process::Command;

use sledgehammer_discover::engine_pack::identify::{identify, InstallFacts};
use sledgehammer_discover::engine_pack::pack::{Effect, Pack};
use sledgehammer_discover::live::harvest_image;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::unreal::{UnrealAnchorKind, UnrealScanReport, UNREAL_SCAN_SCHEMA};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::PeImage;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sledgehammer-discover")
}

fn pack_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../packs")
        .join(name)
}

fn emit_lea_rax_rip(code: &mut Blob, at: usize, target_rva: u32) -> u32 {
    let rva = code.rva + at as u32;
    let disp = i64::from(target_rva) - (i64::from(rva) + 7);
    let mut bytes = [0x48, 0x8D, 0x05, 0, 0, 0, 0];
    bytes[3..7].copy_from_slice(&(disp as i32).to_le_bytes());
    code.put(at, &bytes)
}

fn put_utf16z(blob: &mut Blob, at: usize, text: &str) -> u32 {
    let mut bytes = Vec::with_capacity((text.len() + 1) * 2);
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    blob.put(at, &bytes)
}

fn synthetic_ue5_pe() -> (Vec<u8>, u32, u32, u32) {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x1000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let data = Blob::data(data_rva, 0x1000);
    let unwind_rva = rdata.put(0xE00, &[0x01, 0x00, 0x00, 0x00]);

    let s_byte = put_utf16z(&mut rdata, 0x20, "ByteProperty");
    let s_obj = put_utf16z(&mut rdata, 0x60, "ObjectProperty");
    let s_struct = put_utf16z(&mut rdata, 0xA0, "StructProperty");
    let s_guobj = rdata.put_cstr(0xE0, "FUObjectArray");
    let s_gworld = rdata.put_cstr(0x100, "SeamlessTravel");

    let g_fname = data_rva + 0x100;
    let g_uobj = data_rva + 0x200;
    let g_world = data_rva + 0x300;

    let mut pdata_entries = Vec::new();

    let f1 = text.put_lea_rcx(0x100, s_byte);
    emit_lea_rax_rip(&mut text, 0x107, g_fname);
    text.put(0x10E, &[0xC3]);
    pdata_entries.push((f1, f1 + 15));

    let f2 = text.put_lea_rcx(0x140, s_obj);
    emit_lea_rax_rip(&mut text, 0x147, g_fname);
    text.put(0x14E, &[0xC3]);
    pdata_entries.push((f2, f2 + 15));

    let f3 = text.put_lea_rcx(0x180, s_struct);
    text.put(0x187, &[0xC3]);
    pdata_entries.push((f3, f3 + 8));

    let f4 = text.put_lea_rcx(0x1C0, s_guobj);
    emit_lea_rax_rip(&mut text, 0x1C7, g_uobj);
    text.put(0x1CE, &[0xC3]);
    pdata_entries.push((f4, f4 + 15));

    let f5 = text.put_lea_rcx(0x200, s_gworld);
    emit_lea_rax_rip(&mut text, 0x207, g_world);
    text.put(0x20E, &[0xC3]);
    pdata_entries.push((f5, f5 + 15));

    let mut pdata_bytes = Vec::new();
    for (begin, end) in &pdata_entries {
        pdata_bytes.extend_from_slice(&begin.to_le_bytes());
        pdata_bytes.extend_from_slice(&end.to_le_bytes());
        pdata_bytes.extend_from_slice(&unwind_rva.to_le_bytes());
    }

    let bytes = PeBuilder::new()
        .data_directory(3, pdata_rva, u32::try_from(pdata_bytes.len()).unwrap())
        .section(".text", SCN_CODE, text.bytes)
        .section(".rdata", SCN_RDATA, rdata.bytes)
        .section(".data", SCN_DATA, data.bytes)
        .section(".pdata", SCN_RDATA, pdata_bytes)
        .build_file();

    (bytes, g_fname, g_uobj, g_world)
}

#[test]
fn unreal_pack_recognises_ue5_and_refuses_unlisted_titles() {
    let pack = Pack::parse(&std::fs::read(pack_path("unreal.json")).unwrap()).unwrap();
    let (ue_bytes, _, _, _) = synthetic_ue5_pe();
    let img = PeImage::from_file_bytes(&ue_bytes).unwrap();
    let cat = sledgehammer_discover::catalog::harvest(&img);

    // Unlisted UE title matches the pack and automatically refuses discovery probes.
    let facts = InstallFacts::from_image(&img, &cat);
    let report = identify(
        &ue_bytes,
        &img,
        &facts,
        false,
        std::slice::from_ref(&pack),
        "UnknownUEGame-Win64-Shipping.exe",
        None,
    )
    .unwrap();
    assert_eq!(report.applies, vec!["unreal"]);
    assert!(report.packs[0]
        .effects
        .contains(&Effect::RefuseDiscoveryProbes));

    // Listed rehearsal title does NOT refuse discovery probes (warn only).
    let listed = identify(
        &ue_bytes,
        &img,
        &facts,
        false,
        std::slice::from_ref(&pack),
        "OblivionRemastered-Win64-Shipping.exe",
        Some("oblivion_remastered"),
    )
    .unwrap();
    assert_eq!(listed.applies, vec!["unreal"]);
    assert!(listed.packs[0].effects.contains(&Effect::Warn));
    assert!(!listed.packs[0]
        .effects
        .contains(&Effect::RefuseDiscoveryProbes));

    // A non-UE folder with only a generic .pak file must NOT match unreal.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("data.pak"), b"not-ue").unwrap();
    let blank_pe = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xC3; 64])
        .build_file();
    let blank_img = PeImage::from_file_bytes(&blank_pe).unwrap();
    let blank_cat = sledgehammer_discover::catalog::harvest(&blank_img);
    let mut non_ue_facts = InstallFacts::from_image(&blank_img, &blank_cat);
    non_ue_facts.add_install(tmp.path()).unwrap();
    let non_ue = identify(
        &blank_pe,
        &blank_img,
        &non_ue_facts,
        true,
        std::slice::from_ref(&pack),
        "OtherGame.exe",
        None,
    )
    .unwrap();
    assert!(non_ue.applies.is_empty());
}

#[test]
fn unreal_scan_cli_works_for_exe_and_harvest_with_counts_only_stdout() {
    let tmp = tempfile::tempdir().unwrap();
    let (ue_bytes, g_fname, g_uobj, g_world) = synthetic_ue5_pe();
    let exe_path = tmp.path().join("FakeUE5Game-Win64-Shipping.exe");
    let out_disk = tmp.path().join("unreal-disk.json");
    let out_harvest = tmp.path().join("unreal-harvest.json");
    let harvest_path = tmp.path().join("harvest.json");

    std::fs::write(&exe_path, &ue_bytes).unwrap();
    let img = PeImage::from_file_bytes(&ue_bytes).unwrap();
    let live = harvest_image(&img, &file_sha256(&ue_bytes), "test ue5 harvest");
    std::fs::write(&harvest_path, serde_json::to_vec_pretty(&live).unwrap()).unwrap();

    // 1. Disk EXE mode.
    let out = Command::new(bin())
        .args([
            "unreal-scan",
            "--exe",
            exe_path.to_str().unwrap(),
            "--out",
            out_disk.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stdout_json["schema"], UNREAL_SCAN_SCHEMA);
    assert_eq!(stdout_json["verified"], false);
    assert!(
        stdout_json.get("candidates").is_none(),
        "stdout must stay counts-only without private RVAs"
    );
    assert_eq!(stdout_json["counts"]["fname_pool_candidates"], 1);
    assert_eq!(stdout_json["counts"]["guobject_array_candidates"], 1);
    assert_eq!(stdout_json["counts"]["gworld_candidates"], 1);

    let full_disk: UnrealScanReport =
        serde_json::from_slice(&std::fs::read(&out_disk).unwrap()).unwrap();
    assert!(full_disk
        .candidates
        .iter()
        .any(|c| c.kind == UnrealAnchorKind::FnamePool && c.global_rva == g_fname));
    assert!(full_disk
        .candidates
        .iter()
        .any(|c| c.kind == UnrealAnchorKind::GuobjectArray && c.global_rva == g_uobj));
    assert!(full_disk
        .candidates
        .iter()
        .any(|c| c.kind == UnrealAnchorKind::Gworld && c.global_rva == g_world));

    // 2. Harvest mode.
    let out2 = Command::new(bin())
        .args([
            "unreal-scan",
            "--harvest",
            harvest_path.to_str().unwrap(),
            "--out",
            out_harvest.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out2.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    let stdout_json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(stdout_json2["counts"]["source_mode"], "harvest");
    assert_eq!(stdout_json2["counts"]["fname_pool_candidates"], 1);
    assert_eq!(stdout_json2["counts"]["guobject_array_candidates"], 1);
    assert_eq!(stdout_json2["counts"]["gworld_candidates"], 1);
}
