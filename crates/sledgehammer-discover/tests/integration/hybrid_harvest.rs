//! End-to-end CLI tests for Dump-First Hybrid Offline Mode (`sledgehammer-discover run
//! --harvest --live-registries`) and fail-closed engine-pack hazard gating.

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{json, Value};
use sledgehammer_discover::live::harvest_image;
use sledgehammer_discover::live_registry::{
    DescriptorGroup, LiveRegistriesReport, RegistryEntry, RegistryScan, ValueKind,
    LIVE_REGISTRIES_SCHEMA,
};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_scan::PeImage;

fn scramble_code_and_rdata(file: &[u8]) -> Vec<u8> {
    let image = PeImage::from_file_bytes(file).unwrap();
    let mut out = file.to_vec();
    let mut state = 0xD1B5_4A32_D192_ED03u64;
    let mut next_byte = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state & 0xFF) as u8
    };
    for sec in image.sections() {
        if sec.name == ".text" || sec.name == ".rdata" {
            let start = sec.raw_offset as usize;
            let end = start + sec.raw_size as usize;
            for b in &mut out[start..end] {
                *b = next_byte();
            }
        }
    }
    out
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn discover_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"));
    cmd.current_dir(cwd);
    cmd
}

#[test]
fn hybrid_run_indexes_packed_exe_and_live_registries_end_to_end() {
    let fx = call_graph_game();
    let packed_bytes = scramble_code_and_rdata(&fx.file);
    let packed_sha = file_sha256(&packed_bytes);
    let decrypted_img = PeImage::from_file_bytes(&fx.file).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let proj = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    let exe_path = root.join("PackedGame.exe");
    fs::write(&exe_path, &packed_bytes).unwrap();

    // 1. Capture single-boot harvest from the decrypted image, bound to the packed on-disk SHA.
    let harvest = harvest_image(
        &decrypted_img,
        &packed_sha,
        "in-process, 1 pass(es), the last 5 s after the first frame",
    );
    let harvest_bytes = serde_json::to_vec(&harvest).unwrap();
    let harvest_path = tmp.path().join("harvest.json");
    fs::write(&harvest_path, &harvest_bytes).unwrap();

    // 2. Capture synthetic runtime-populated descriptor registry pointing at an indexed function.
    let live_reg = LiveRegistriesReport {
        schema: LIVE_REGISTRIES_SCHEMA.to_owned(),
        build: packed_sha.clone(),
        scan: RegistryScan {
            objects: 4,
            vtables: 1,
            truncated: false,
            groups: vec![DescriptorGroup {
                vtable: 0x3000,
                class: Some("ScriptDescriptor".to_owned()),
                objects: 4,
                name_field: 8,
                value_field: 16,
                value_kind: ValueKind::Function,
                grade: "registry_name".to_owned(),
                entries: vec![RegistryEntry {
                    name: "RuntimeSpawnActor".to_owned(),
                    value: u64::from(fx.f[9]),
                    object: 0x2000_0000,
                }],
            }],
            rejected: Vec::new(),
        },
    };
    let live_reg_bytes = serde_json::to_vec(&live_reg).unwrap();
    let live_reg_path = tmp.path().join("live-registries.json");
    fs::write(&live_reg_path, &live_reg_bytes).unwrap();

    // 3. Run disk-only first to verify the packed EXE is sparse without --harvest.
    let disk_out = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "project",
            "--exe",
            "PackedGame.exe",
            "--exe-only",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(disk_out.status.success(), "{disk_out:?}");
    let disk_json: Value = serde_json::from_slice(&disk_out.stdout).unwrap();
    assert_eq!(disk_json["index"]["classes"], 0);
    assert_eq!(disk_json["index"]["registrations"], 0);
    assert_eq!(disk_json["report"]["mode"], "Disk only");

    // 4. Resume with --harvest + --live-registries.
    let hybrid_out = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "project",
            "--exe",
            "PackedGame.exe",
            "--exe-only",
            "--resume",
            "--harvest",
            "harvest.json",
            "--live-registries",
            "live-registries.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(hybrid_out.status.success(), "{hybrid_out:?}");
    let hybrid_json: Value = serde_json::from_slice(&hybrid_out.stdout).unwrap();
    assert_eq!(hybrid_json["index"]["decoded"], 1);
    assert!(hybrid_json["index"]["classes"].as_u64().unwrap() > 0);
    assert!(hybrid_json["index"]["registrations"].as_u64().unwrap() >= 8);
    assert_eq!(hybrid_json["report"]["mode"], "Hybrid (disk + harvest)");

    // Verify manifest pins and shareable counts.json hygiene.
    let manifest_path = tmp
        .path()
        .join(hybrid_json["report"]["manifest"].as_str().unwrap());
    let counts_path = tmp
        .path()
        .join(hybrid_json["report"]["counts"].as_str().unwrap());
    let manifest = read_json(&manifest_path);
    let counts = read_json(&counts_path);

    assert_eq!(manifest["offline_run"]["policy"]["harvest"], true);
    assert_eq!(manifest["offline_run"]["policy"]["live_registries"], true);
    assert_eq!(
        manifest["offline_run"]["inputs_sha256"]["harvest"],
        file_sha256(&harvest_bytes)
    );
    assert_eq!(
        manifest["offline_run"]["inputs_sha256"]["live_registries"],
        file_sha256(&live_reg_bytes)
    );
    assert_eq!(manifest["hybrid_harvest"]["enabled"], true);
    assert_eq!(counts["hybrid_harvest"]["enabled"], true);
    assert_eq!(counts["live_artifacts"]["registry_entries"], 1);
    let counts_text = fs::read_to_string(&counts_path).unwrap();
    assert!(!counts_text.contains("RuntimeSpawnActor"));
    assert!(!counts_text.contains("NATIVE_0"));
    assert!(!counts_text.contains("PackedGame"));

    // 5. Verify anchor-queue surfaces both live registries and harvested vtables/registries.
    let queue_file = tmp.path().join("queue.json");
    let queue_out = discover_cmd(tmp.path())
        .args([
            "anchor-queue",
            "--project",
            "project",
            "--out",
            "queue.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(queue_out.status.success(), "{queue_out:?}");
    let queue = read_json(&queue_file);
    let items = queue["items"].as_array().unwrap();
    assert!(
        items.iter().any(|i| i["label"] == "RuntimeSpawnActor"),
        "expected RuntimeSpawnActor in anchor-queue: {items:?}"
    );
    assert!(
        items.iter().any(|i| i["label"] == "game::Actor::vf0"),
        "expected live vtable method in anchor-queue: {items:?}"
    );

    // 6. Verify goals search sees both harvested symbols and runtime live-registry entries.
    let search_out = discover_cmd(tmp.path())
        .args([
            "goals",
            "search",
            "--project",
            "project",
            "--query",
            "RuntimeSpawnActor",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_out.status.success(), "{search_out:?}");
    let search_json: Value = serde_json::from_slice(&search_out.stdout).unwrap();
    assert!(
        search_json["results"]
            .as_array()
            .is_some_and(|results| results.iter().any(|r| r["kind"] == "live_registry")),
        "goals search should return live registry hit: {search_json}"
    );

    let search_native = discover_cmd(tmp.path())
        .args([
            "goals",
            "search",
            "--project",
            "project",
            "--query",
            "NATIVE_0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_native.status.success(), "{search_native:?}");
    let native_json: Value = serde_json::from_slice(&search_native.stdout).unwrap();
    assert!(
        native_json["results"]
            .as_array()
            .is_some_and(|results| !results.is_empty()),
        "goals search should return harvested registry hit: {native_json}"
    );

    // 7. Verify build mismatch rejects cleanly before touching output.
    let wrong_harvest = harvest_image(&decrypted_img, &file_sha256(&fx.file), "wrong build");
    fs::write(
        tmp.path().join("wrong.json"),
        serde_json::to_vec(&wrong_harvest).unwrap(),
    )
    .unwrap();
    let bad = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "project-bad",
            "--exe",
            "PackedGame.exe",
            "--exe-only",
            "--harvest",
            "wrong.json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    assert!(!tmp.path().join("project-bad").exists());
    assert!(proj.join("project.json").is_file());
}

#[test]
fn run_strictly_enforces_engine_pack_hazards_for_harvest_and_offline() {
    let fx = call_graph_game();
    let packed_bytes = scramble_code_and_rdata(&fx.file);
    let packed_sha = file_sha256(&packed_bytes);
    let decrypted_img = PeImage::from_file_bytes(&fx.file).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("Guarded.exe"), &packed_bytes).unwrap();
    // Recognition signal based on an installed file so disk-only and harvest-mode both see it.
    fs::write(root.join("engine.marker"), b"ok").unwrap();

    let harvest = harvest_image(&decrypted_img, &packed_sha, "in-process");
    fs::write(
        tmp.path().join("harvest.json"),
        serde_json::to_vec(&harvest).unwrap(),
    )
    .unwrap();

    let write_pack = |name: &str, effect: &str, title_exe: &str| {
        let pack = json!({
            "schema": "sledgehammer.engine-pack/1",
            "id": name,
            "version": 1,
            "maintained_in": "fallenclocks/sledgehammer",
            "recognise": [{ "signal": "install_file", "suffix": "engine.marker", "weight": 3 }],
            "min_recognition": 3,
            "sources": [],
            "hashes": [],
            "recipes": [],
            "hazards": [{
                "id": "guard-rule",
                "titles": ["guarded"],
                "effect": effect,
                "reason": "Hazard policy test.",
                "origin": "own"
            }],
            "titles": [{
                "id": "guarded",
                "exe": title_exe,
                "role": "rehearsal",
                "note": "Test title."
            }],
            "oracles": []
        });
        let path = tmp.path().join(format!("{name}.json"));
        fs::write(&path, pack.to_string()).unwrap();
        path
    };

    // 1. refuse_discovery_probes: blocks --harvest (no output created), allows disk-only.
    let probe_pack = write_pack("probe-off", "refuse_discovery_probes", "Guarded.exe");
    let refused = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "proj-probe-harvest",
            "--exe",
            "Guarded.exe",
            "--exe-only",
            "--engine-pack",
            probe_pack.to_str().unwrap(),
            "--harvest",
            "harvest.json",
        ])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("guard-rule"), "{stderr}");
    assert!(!tmp.path().join("proj-probe-harvest").exists());

    let allowed_disk = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "proj-probe-disk",
            "--exe",
            "Guarded.exe",
            "--exe-only",
            "--engine-pack",
            probe_pack.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(allowed_disk.status.success(), "{allowed_disk:?}");

    // 2. refuse_all: blocks BOTH disk-only and --harvest.
    let all_pack = write_pack("refuse-all", "refuse_all", "Guarded.exe");
    for (out_dir, extra) in [
        ("proj-all-disk", Vec::<&str>::new()),
        ("proj-all-harvest", vec!["--harvest", "harvest.json"]),
    ] {
        let mut cmd = discover_cmd(tmp.path());
        cmd.args([
            "run",
            "install",
            "--out",
            out_dir,
            "--exe",
            "Guarded.exe",
            "--exe-only",
            "--engine-pack",
            all_pack.to_str().unwrap(),
        ])
        .args(extra);
        let res = cmd.output().unwrap();
        assert_eq!(res.status.code(), Some(1), "{res:?}");
        assert!(!tmp.path().join(out_dir).exists());
    }

    // 3. Unlisted title of a recognizing pack: refuses --harvest by default.
    let unlisted_pack = write_pack("unlisted-pack", "warn", "DifferentGame.exe");
    let unlisted = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "proj-unlisted",
            "--exe",
            "Guarded.exe",
            "--exe-only",
            "--engine-pack",
            unlisted_pack.to_str().unwrap(),
            "--harvest",
            "harvest.json",
        ])
        .output()
        .unwrap();
    assert_eq!(unlisted.status.code(), Some(1), "{unlisted:?}");
    assert!(
        String::from_utf8_lossy(&unlisted.stderr).contains("does not list its title"),
        "{}",
        String::from_utf8_lossy(&unlisted.stderr)
    );
    assert!(!tmp.path().join("proj-unlisted").exists());

    // 4. require_firewall_block: allows --harvest and records warning in manifest (not counts).
    let fw_pack = write_pack("fw-pack", "require_firewall_block", "Guarded.exe");
    let fw_ok = discover_cmd(tmp.path())
        .args([
            "run",
            "install",
            "--out",
            "proj-fw",
            "--exe",
            "Guarded.exe",
            "--exe-only",
            "--engine-pack",
            fw_pack.to_str().unwrap(),
            "--harvest",
            "harvest.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(fw_ok.status.success(), "{fw_ok:?}");
    let fw_json: Value = serde_json::from_slice(&fw_ok.stdout).unwrap();
    let fw_manifest = read_json(
        &tmp.path()
            .join(fw_json["report"]["manifest"].as_str().unwrap()),
    );
    assert_eq!(fw_manifest["hazard_warnings"].as_array().unwrap().len(), 1);
    let fw_counts = fs::read_to_string(
        tmp.path()
            .join(fw_json["report"]["counts"].as_str().unwrap()),
    )
    .unwrap();
    assert!(!fw_counts.contains("Hazard policy test"));
}
