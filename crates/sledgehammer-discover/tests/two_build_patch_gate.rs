//! Clean-room end-to-end Two-Build Patch Migration Gate test (`Build 1 -> Build 2`).
//!
//! Verifies the full two-build release lifecycle in CI with zero real game files:
//! 1. Build 1 offline indexing, goal approval (functions + typed `field_offset`), and
//!    portable package export (`release 1`: `dist/package/manifest.json` + `table.shrt` +
//!    `dev/field-specs.json` + `dev/anchors.json`).
//! 2. Build 1 -> Build 2 cross-build `match-builds --calibrate` (zero exact disagreements)
//!    and `patch-diff --match-report --calibration --apply high` across:
//!    - a moved function (`game.tick`) shifted to a new RVA in Build 2,
//!    - an unchanged signature-verified function (`game.world_init`),
//!    - a single displacement-width-resilient `FieldInsn` `field_offset` crossing the
//!      `disp8 -> disp32` boundary (`player.mana`: `0x74 -> 0x90`),
//!    - a contested/mutated function (`game.contested`) that fails closed to `Held` rather
//!      than silently emitting a wrong binding.
//! 3. Build 2 portable package export with `--release 2 --parent <r1/dist/package>`,
//!    proving strict `Package::open` + `Package::open_parent` lineage, updated field spec
//!    (`0x90`), held tombstone for `game.contested`, and `0` wrong public bindings on Build 2.

use std::path::Path;
use std::process::Command;

use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::{PatchReport, PatchStatus};
use sledgehammer_scan::package::{Dependency, Package, Status};
use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_DATA, SCN_RDATA};
use sledgehammer_scan::{PeImage, Rva, Signature, TargetKind};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sledgehammer-discover")
}

fn run_ok(args: &[&str]) -> serde_json::Value {
    let out = Command::new(bin()).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "command `sledgehammer-discover {}` failed (exit {:?}):\nstdout: {}\nstderr: {}",
        args.join(" "),
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from `{}`: {e}\nstdout: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn encode_mov_eax_rcx(disp: u32) -> Vec<u8> {
    if disp <= 0x7F {
        vec![0x8B, 0x41, disp as u8]
    } else {
        let mut v = vec![0x8B, 0x81];
        v.extend_from_slice(&disp.to_le_bytes());
        v
    }
}

struct SyntheticBuild {
    bytes: Vec<u8>,
    world_init: u32,
    tick: u32,
    contested: u32,
    mana_offset: u32,
}

fn build_synthetic_game(build2: bool) -> SyntheticBuild {
    let text_rva = section_rva(0);
    let rdata_rva = section_rva(1);
    let data_rva = section_rva(2);
    let pdata_rva = section_rva(3);

    let mut text = Blob::code(text_rva, 0x2000);
    let mut rdata = Blob::data(rdata_rva, 0x1000);
    let data = Blob::data(data_rva, 0x1000);
    let unwind_rva = rdata.put(0xE00, &[0x01, 0x00, 0x00, 0x00]);

    let s_world = rdata.put_cstr(0x20, "TwoBuildGate::WorldInit");
    let s_tick = rdata.put_cstr(0x60, "TwoBuildGate::PlayerTick");
    let s_contested = rdata.put_cstr(
        0xA0,
        if build2 {
            "TwoBuildGate::Replaced"
        } else {
            "TwoBuildGate::ContestedLegacy"
        },
    );

    let mut pdata = Vec::new();

    // 1. game.world_init — moves RVA cleanly between Build 1 and Build 2.
    let world_off = if build2 { 0x160 } else { 0x100 };
    let world_init = text.put(world_off, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_lea_rcx(world_off + 4, s_world);
    text.put(world_off + 11, &[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    pdata.push((world_init, world_init + 16));

    // 2. game.tick — moves RVA and crosses disp8 (0x74) -> disp32 (0x90) on player.mana!
    let tick_off = if build2 { 0x380 } else { 0x200 };
    let mana_offset: u32 = if build2 { 0x90 } else { 0x74 };
    let tick = text.put(tick_off, &[0x48, 0x83, 0xEC, 0x28]);
    text.put_lea_rcx(tick_off + 4, s_tick);
    // Distinctive marker instructions before the field load:
    //   insn 0 (at lea): lea rcx, [rip + s_tick]
    //   insn 1: xor r8d, r8d
    //   insn 2: mov r9d, 0x12345678
    //   insn 3: mov eax, [rcx + mana_offset]  (disp8 0x74 on Build 1 -> disp32 0x90 on Build 2)
    let mut body = vec![0x45, 0x31, 0xC0, 0x41, 0xB9, 0x78, 0x56, 0x34, 0x12];
    let mov_mana = encode_mov_eax_rcx(mana_offset);
    body.extend_from_slice(&mov_mana);
    body.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    text.put(tick_off + 11, &body);
    let tick_len = 11 + body.len() as u32;
    pdata.push((tick, tick + tick_len));

    // 3. game.contested — present in Build 1, completely rewritten/broken in Build 2.
    let contested_off = if build2 { 0x500 } else { 0x400 };
    let contested = if !build2 {
        let f = text.put(contested_off, &[0x48, 0x83, 0xEC, 0x38]);
        text.put_lea_rcx(contested_off + 4, s_contested);
        text.put(
            contested_off + 11,
            &[0xB8, 0x07, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x38, 0xC3],
        );
        pdata.push((f, f + 21));
        f
    } else {
        let f = text.put(contested_off, &[0x31, 0xC0, 0xC3]);
        pdata.push((f, f + 3));
        f
    };

    pdata.sort_by_key(|(b, _)| *b);
    let mut pdata_bytes = Vec::new();
    for (begin, end) in &pdata {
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

    SyntheticBuild {
        bytes,
        world_init,
        tick,
        contested,
        mana_offset,
    }
}

fn open_package(pkg_dir: &Path, library: &str, build_sha: &str) -> (Vec<u8>, Vec<u8>, Package) {
    let manifest = std::fs::read(pkg_dir.join("manifest.json")).unwrap();
    let payload = std::fs::read(pkg_dir.join("table.shrt")).unwrap();
    let pkg = Package::open(&manifest, &payload, library, build_sha).unwrap();
    (manifest, payload, pkg)
}

#[test]
fn two_build_patch_migration_gate_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let v1_root = tmp.path().join("v1_install");
    let v2_root = tmp.path().join("v2_install");
    std::fs::create_dir_all(&v1_root).unwrap();
    std::fs::create_dir_all(&v2_root).unwrap();

    let b1 = build_synthetic_game(false);
    let b2 = build_synthetic_game(true);
    let sha1 = file_sha256(&b1.bytes);
    let sha2 = file_sha256(&b2.bytes);

    let exe1 = v1_root.join("TwoBuildGame.exe");
    let exe2 = v2_root.join("TwoBuildGame.exe");
    std::fs::write(&exe1, &b1.bytes).unwrap();
    std::fs::write(&exe2, &b2.bytes).unwrap();

    // One single displacement-width-resilient FieldInsn signature must survive disp8 -> disp32!
    let img1 = PeImage::from_file_bytes(&b1.bytes).unwrap();
    let img2 = PeImage::from_file_bytes(&b2.bytes).unwrap();
    let mana_sig = Signature::FieldInsn {
        pattern: None,
        string: Some("TwoBuildGate::PlayerTick".into()),
        type_name: None,
        slot: None,
        offset: 0,
        insn_index: 3,
        base_reg: Some(1), // RCX
    };
    assert_eq!(mana_sig.resolve(&img1).unwrap().0, 0x74);
    assert_eq!(mana_sig.resolve(&img2).unwrap().0, 0x90);

    // --- Stage 1: Build 1 offline run + goal approvals + Release 1 export ---
    let proj1 = tmp.path().join("proj_v1");
    run_ok(&[
        "run",
        v1_root.to_str().unwrap(),
        "--out",
        proj1.to_str().unwrap(),
        "--exe",
        exe1.to_str().unwrap(),
        "--exe-only",
        "--json",
    ]);

    for (goal, title, kind) in [
        ("game.world_init", "World initializer", "function"),
        ("game.tick", "Player tick", "function"),
        ("game.contested", "Contested legacy handler", "function"),
        ("player.mana", "Player mana offset", "field_offset"),
    ] {
        run_ok(&[
            "goals",
            "add-custom",
            "--project",
            proj1.to_str().unwrap(),
            "--goal",
            goal,
            "--title",
            title,
            "--kind",
            kind,
            "--json",
        ]);
    }

    for (goal, rva, counter) in [
        (
            "game.world_init",
            b1.world_init,
            "Checked rival tick and contested functions; only this entry loads WorldInit string.",
        ),
        (
            "game.tick",
            b1.tick,
            "Checked rival WorldInit entry; excluded because only PlayerTick accesses mana offset.",
        ),
        (
            "game.contested",
            b1.contested,
            "Checked rival functions in .text; only this entry references ContestedLegacy string.",
        ),
    ] {
        let rva_hex = format!("0x{:X}", rva);
        run_ok(&[
            "goals",
            "propose",
            "--project",
            proj1.to_str().unwrap(),
            "--goal",
            goal,
            "--kind",
            "function",
            "--rva",
            &rva_hex,
            "--exe",
            exe1.to_str().unwrap(),
            "--auto-sig",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("fn:{rva_hex}"),
            "--summary",
            "Unique string anchor and unwind bounds on Build 1.",
            "--counterevidence",
            counter,
            "--json",
        ]);
        run_ok(&[
            "goals",
            "approve",
            "--project",
            proj1.to_str().unwrap(),
            "--exe",
            exe1.to_str().unwrap(),
            "--goal",
            goal,
            "--reason",
            "Verified Build 1 baseline",
            "--json",
        ]);
    }

    let mana_sig_file = tmp.path().join("mana_sig.json");
    std::fs::write(&mana_sig_file, serde_json::to_vec(&mana_sig).unwrap()).unwrap();
    run_ok(&[
        "goals",
        "propose",
        "--project",
        proj1.to_str().unwrap(),
        "--goal",
        "player.mana",
        "--kind",
        "field_offset",
        "--rva",
        "0x74",
        "--field-owner",
        "Player",
        "--field-type",
        "f32",
        "--exe",
        exe1.to_str().unwrap(),
        "--sig-file",
        mana_sig_file.to_str().unwrap(),
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        "field:Player+0x74",
        "--summary",
        "Displacement-resilient FieldInsn inside PlayerTick on Build 1.",
        "--counterevidence",
        "Checked nearby WorldInit and Contested functions; neither reads offset 0x74 from rcx.",
        "--json",
    ]);
    run_ok(&[
        "goals",
        "approve",
        "--project",
        proj1.to_str().unwrap(),
        "--exe",
        exe1.to_str().unwrap(),
        "--goal",
        "player.mana",
        "--reason",
        "Verified Build 1 disp8 mana offset",
        "--json",
    ]);

    let export_r1 = tmp.path().join("export_r1");
    run_ok(&[
        "goals",
        "export",
        "--project",
        proj1.to_str().unwrap(),
        "--out",
        export_r1.to_str().unwrap(),
        "--exe",
        exe1.to_str().unwrap(),
        "--library",
        "twobuild.core",
        "--release",
        "1",
        "--json",
    ]);

    let r1_dist = export_r1.join("dist").join("package");
    let (r1_manifest, r1_payload, r1_pkg) = open_package(&r1_dist, "twobuild.core", &sha1);
    assert_eq!(r1_pkg.manifest().release, 1);
    assert_eq!(r1_pkg.manifest().symbols.len(), 4);
    assert!(export_r1.join("dev").join("field-specs.json").exists());

    // --- Stage 2: Build 1 -> Build 2 cross-build match-builds --calibrate + patch-diff ---
    let match_report = tmp.path().join("match-report.json");
    let cal_report = tmp.path().join("calibration.json");
    run_ok(&[
        "match-builds",
        "--old-exe",
        exe1.to_str().unwrap(),
        "--new-exe",
        exe2.to_str().unwrap(),
        "--out-report",
        match_report.to_str().unwrap(),
        "--calibrate",
        "--out-calibration",
        cal_report.to_str().unwrap(),
        "--json",
    ]);
    let cal_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cal_report).unwrap()).unwrap();
    assert_eq!(cal_json["exact_disagreements"], 0);

    // Run patch-diff over Release 1's dev/anchors.json against Build 2 with multi-road consensus.
    let updated_table = tmp.path().join("updated-anchors.json");
    let patch_report_path = tmp.path().join("patch-report.json");
    let patch_out = Command::new(bin())
        .args([
            "patch-diff",
            "--table",
            export_r1.join("dev").join("anchors.json").to_str().unwrap(),
            "--old-exe",
            exe1.to_str().unwrap(),
            "--new-exe",
            exe2.to_str().unwrap(),
            "--match-report",
            match_report.to_str().unwrap(),
            "--calibration",
            cal_report.to_str().unwrap(),
            "--apply",
            "high",
            "--out-table",
            updated_table.to_str().unwrap(),
            "--out-report",
            patch_report_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        matches!(patch_out.status.code(), Some(0 | 2)),
        "patch-diff failed unexpectedly: {}",
        String::from_utf8_lossy(&patch_out.stderr)
    );
    let patch_report: PatchReport =
        serde_json::from_slice(&std::fs::read(&patch_report_path).unwrap()).unwrap();
    let find_entry = |id: &str| {
        patch_report
            .ids
            .iter()
            .find(|e| e.id == id)
            .unwrap_or_else(|| panic!("missing patch entry for {id}"))
    };
    // Moved functions and disp8 -> disp32 field_offset all migrate to their exact Build 2 values!
    assert_eq!(
        find_entry("game.world_init").new_rva,
        Some(Rva(b2.world_init))
    );
    assert_eq!(find_entry("game.tick").new_rva, Some(Rva(b2.tick)));
    assert_eq!(find_entry("player.mana").new_rva, Some(Rva(b2.mana_offset)));
    // Contested/mutated handler must NOT silently rebind to the rewritten stub!
    assert!(
        find_entry("game.contested").status.needs_attention(),
        "mutated contested function must need attention on Build 2 (got {:?})",
        find_entry("game.contested").status
    );
    assert_ne!(find_entry("game.contested").status, PatchStatus::Moved);

    // --- Stage 3: Build 2 project + Release 2 export with --parent lineage ---
    let proj2 = tmp.path().join("proj_v2");
    run_ok(&[
        "run",
        v2_root.to_str().unwrap(),
        "--out",
        proj2.to_str().unwrap(),
        "--exe",
        exe2.to_str().unwrap(),
        "--exe-only",
        "--json",
    ]);

    for (goal, title, kind) in [
        ("game.world_init", "World initializer", "function"),
        ("game.tick", "Player tick", "function"),
        ("game.contested", "Contested legacy handler", "function"),
        ("player.mana", "Player mana offset", "field_offset"),
    ] {
        run_ok(&[
            "goals",
            "add-custom",
            "--project",
            proj2.to_str().unwrap(),
            "--goal",
            goal,
            "--title",
            title,
            "--kind",
            kind,
            "--json",
        ]);
    }

    for (goal, rva) in [("game.world_init", b2.world_init), ("game.tick", b2.tick)] {
        let rva_hex = format!("0x{:X}", rva);
        run_ok(&[
            "goals",
            "propose",
            "--project",
            proj2.to_str().unwrap(),
            "--goal",
            goal,
            "--kind",
            "function",
            "--rva",
            &rva_hex,
            "--exe",
            exe2.to_str().unwrap(),
            "--auto-sig",
            "--evidence-kind",
            "static_anchor",
            "--source-ref",
            &format!("patch:{rva_hex}"),
            "--summary",
            "Migrated and re-verified on Build 2 via match-builds + patch-diff.",
            "--counterevidence",
            "Verified rival Build 2 functions; excluded because only this target preserves the anchor string.",
            "--json",
        ]);
        run_ok(&[
            "goals",
            "approve",
            "--project",
            proj2.to_str().unwrap(),
            "--exe",
            exe2.to_str().unwrap(),
            "--goal",
            goal,
            "--reason",
            "Verified Build 2 migration",
            "--json",
        ]);
    }

    // Re-use the EXACT same FieldInsn signature file on Build 2 (`0x90` disp32)!
    run_ok(&[
        "goals",
        "propose",
        "--project",
        proj2.to_str().unwrap(),
        "--goal",
        "player.mana",
        "--kind",
        "field_offset",
        "--rva",
        "0x90",
        "--field-owner",
        "Player",
        "--field-type",
        "f32",
        "--exe",
        exe2.to_str().unwrap(),
        "--sig-file",
        mana_sig_file.to_str().unwrap(),
        "--evidence-kind",
        "static_anchor",
        "--source-ref",
        "field:Player+0x90",
        "--summary",
        "Migrated disp8 (0x74) -> disp32 (0x90) via identical FieldInsn signature on Build 2.",
        "--counterevidence",
        "Checked Build 1 offset 0x74; absent on Build 2 where instruction widens to disp32 0x90.",
        "--json",
    ]);
    run_ok(&[
        "goals",
        "approve",
        "--project",
        proj2.to_str().unwrap(),
        "--exe",
        exe2.to_str().unwrap(),
        "--goal",
        "player.mana",
        "--reason",
        "Verified Build 2 disp32 mana offset",
        "--json",
    ]);

    // Explicitly hold the mutated contested function so Release 2 emits a safe held tombstone.
    run_ok(&[
        "goals",
        "hold",
        "--project",
        proj2.to_str().unwrap(),
        "--goal",
        "game.contested",
        "--reason",
        "Build 2 rewrote handler; holding fail-closed until re-verified",
        "--json",
    ]);

    let export_r2 = tmp.path().join("export_r2");
    run_ok(&[
        "goals",
        "export",
        "--project",
        proj2.to_str().unwrap(),
        "--out",
        export_r2.to_str().unwrap(),
        "--exe",
        exe2.to_str().unwrap(),
        "--library",
        "twobuild.core",
        "--release",
        "2",
        "--parent",
        r1_dist.to_str().unwrap(),
        "--json",
    ]);

    // Verify Release 2 lineage via Package::open + Package::open_parent, exact RVAs/offsets,
    // held tombstone, updated field-specs.json, and ZERO wrong public bindings!
    let r2_dist = export_r2.join("dist").join("package");
    let (_, _, r2_pkg) = open_package(&r2_dist, "twobuild.core", &sha2);
    assert_eq!(r2_pkg.manifest().release, 2);
    assert_eq!(r2_pkg.manifest().build, sha2);
    let verified_parent = r2_pkg.open_parent(&r1_manifest, &r1_payload).unwrap();
    assert_eq!(verified_parent.manifest().release, 1);

    let sym = |k: &str| {
        r2_pkg
            .manifest()
            .symbols
            .iter()
            .find(|s| s.key == k)
            .unwrap_or_else(|| panic!("missing Release 2 symbol {k}"))
    };
    let lookup_key = |k: &str| {
        let s = sym(k);
        r2_pkg.lookup(
            "twobuild.core",
            &Dependency {
                key: Some(s.key.clone()),
                id: None,
                kind: s.kind,
                domain: s.domain.clone(),
                contract_revision: s.contract_revision,
                contract_sha256: s.contract_sha256.clone(),
                optional: false,
            },
        )
    };
    assert_eq!(sym("game.world_init").status, Status::Available);
    assert_eq!(lookup_key("game.world_init"), Ok(b2.world_init));
    assert_eq!(sym("game.tick").status, Status::Available);
    assert_eq!(lookup_key("game.tick"), Ok(b2.tick));
    assert_eq!(sym("player.mana").status, Status::Available);
    assert_eq!(sym("player.mana").kind, TargetKind::FieldOffset);
    assert_eq!(lookup_key("player.mana"), Ok(b2.mana_offset));
    assert_eq!(sym("game.contested").status, Status::Held);
    assert_eq!(lookup_key("game.contested"), Err("held"));

    let field_specs: serde_json::Value = serde_json::from_slice(
        &std::fs::read(export_r2.join("dev").join("field-specs.json")).unwrap(),
    )
    .unwrap();
    let mana_spec = &field_specs["fields"]["player.mana"];
    assert_eq!(mana_spec["offset"], 0x90);
    assert_eq!(mana_spec["owner"], "Player");
    assert_eq!(mana_spec["type"], "f32");
    assert_eq!(mana_spec["width"], 4);

    assert_ne!(b1.contested, b2.contested);
    assert_eq!(b1.mana_offset, 0x74);
    assert_eq!(b2.mana_offset, 0x90);
}
