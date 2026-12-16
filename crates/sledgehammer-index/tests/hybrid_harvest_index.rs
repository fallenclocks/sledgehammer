//! Hybrid dump-first indexing tests: packed/scrambled on-disk binaries indexed cleanly
//! via build-verified `harvest_image` output, cache/revision isolation, and hazard gating.

use std::fs;

use sledgehammer_index::engine_pack::identify::code_on_disk;
use sledgehammer_index::live::harvest_image;
use sledgehammer_index::module_index::{ModuleIndex, Origin};
use sledgehammer_index::naming::file_sha256;
use sledgehammer_index::project::{index, search, IndexOptions, Project};
use sledgehammer_scan::testing::{call_graph_game, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_scan::{PeImage, Rva};

/// Scrambles `.text` and `.rdata` raw bytes in a PE file with deterministic high-entropy
/// noise, mimicking a packed or encrypted binary on disk whose plaintext code only appears
/// in memory once loaded.
fn scramble_code_and_rdata(file: &[u8]) -> Vec<u8> {
    let image = PeImage::from_file_bytes(file).unwrap();
    let mut out = file.to_vec();
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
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

#[test]
fn packed_binary_indexes_cleanly_from_verified_harvest_and_virtual_sections() {
    let fx = call_graph_game();
    let packed_bytes = scramble_code_and_rdata(&fx.file);
    let packed_sha = file_sha256(&packed_bytes);

    // On disk, the scrambled image looks opaque and yields zero RTTI/registries.
    let packed_img = PeImage::from_file_bytes(&packed_bytes).unwrap();
    let on_disk = code_on_disk(&packed_img);
    assert!(!on_disk.readable_on_disk, "{on_disk:?}");

    let disk_only = ModuleIndex::decode(&packed_bytes).unwrap();
    assert!(!disk_only.is_live_harvest());
    assert!(disk_only.harvest.catalog.classes.is_empty());
    assert!(disk_only.harvest.catalog.registries.is_empty());
    assert!(disk_only.search("NATIVE_0").is_empty());
    assert!(disk_only.search("game::Actor::vf0").is_empty());

    // In-memory harvest of the decrypted image bound to the on-disk EXE SHA-256.
    let decrypted_img = PeImage::from_file_bytes(&fx.file).unwrap();
    let live_harvest = harvest_image(
        &decrypted_img,
        &packed_sha,
        "in-process, 1 pass(es), the last 5 s after the first frame",
    );

    let hybrid = ModuleIndex::decode_with_harvest(&packed_bytes, live_harvest.clone()).unwrap();
    assert!(hybrid.is_live_harvest());
    assert_eq!(hybrid.sha256, packed_sha);
    assert!(!hybrid.harvest.catalog.classes.is_empty());
    assert!(!hybrid.harvest.catalog.registries.is_empty());
    assert_eq!(hybrid.search("NATIVE_0")[0].rva, Rva(fx.f[0]));
    assert_eq!(hybrid.search("game::Actor::vf0")[0].rva, Rva(fx.f[11]));
    assert!(hybrid.functions[&Rva(fx.f[0])]
        .origins
        .contains(&Origin::LiveHarvest));
    assert!(hybrid.functions[&Rva(fx.f[11])]
        .origins
        .contains(&Origin::VtableSlot));

    // A harvest belonging to a different EXE digest is rejected fail-closed.
    let wrong_harvest = harvest_image(&decrypted_img, &file_sha256(&fx.file), "in-process");
    assert!(ModuleIndex::decode_with_harvest(&packed_bytes, wrong_harvest).is_err());

    // Even when the on-disk PE section has zero raw bytes (UPX-style virtual-only
    // unpacked section where `PeImage::read` returns `None`), harvest RVAs still index.
    let virtual_only_file = PeBuilder::new()
        .section(".text", SCN_CODE, Vec::new())
        .section(".rdata", SCN_RDATA, vec![0u8; 0x200])
        .build_file();
    // Bump .text VirtualSize + SizeOfImage to match the decrypted image so RVAs fit.
    let mut patched = virtual_only_file;
    let pe_off = u32::from_le_bytes(patched[0x3C..0x40].try_into().unwrap()) as usize;
    let opt_size =
        u16::from_le_bytes(patched[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let sec0 = pe_off + 24 + opt_size;
    // Set SizeOfImage = 0x10000 and section[0].VirtualSize = 0x4000, RawSize = 0.
    patched[pe_off + 24 + 56..pe_off + 24 + 60].copy_from_slice(&0x10000u32.to_le_bytes());
    patched[sec0 + 8..sec0 + 12].copy_from_slice(&0x4000u32.to_le_bytes());
    patched[sec0 + 16..sec0 + 20].copy_from_slice(&0u32.to_le_bytes());
    let patched_img = PeImage::from_file_bytes(&patched).unwrap();
    assert!(
        patched_img.read(Rva(fx.f[0]), 1).is_none(),
        "virtual-only code section must have no raw bytes on disk"
    );
    let patched_sha = file_sha256(&patched);
    let virtual_harvest = harvest_image(&decrypted_img, &patched_sha, "in-process");
    let virtual_index = ModuleIndex::decode_with_harvest(&patched, virtual_harvest).unwrap();
    assert_eq!(virtual_index.search("NATIVE_0")[0].rva, Rva(fx.f[0]));
    assert_eq!(
        virtual_index.search("game::Actor::vf0")[0].rva,
        Rva(fx.f[11])
    );
}

#[test]
fn project_index_scopes_cache_and_revision_by_harvest_digest() {
    let fx = call_graph_game();
    let packed_bytes = scramble_code_and_rdata(&fx.file);
    let packed_sha = file_sha256(&packed_bytes);
    let decrypted_img = PeImage::from_file_bytes(&fx.file).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("packed.exe"), &packed_bytes).unwrap();

    // 1. Disk-only pass: sparse index, no harvest_digest in manifest.
    let disk_summary = index(&root, &out, &IndexOptions::default()).unwrap();
    assert_eq!(disk_summary.decoded, 1);
    assert!(search(&out, "NATIVE_0").unwrap().is_empty());
    let disk_proj = Project::open(&out).unwrap();
    assert!(!disk_proj.has_harvest());
    let disk_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(out.join("project.json")).unwrap()).unwrap();
    assert!(disk_manifest.get("harvest_digest").is_none());

    // 2. Hybrid pass with verified harvest: must NOT reuse the disk-only cache!
    let harvest1 = harvest_image(&decrypted_img, &packed_sha, "in-process pass 1");
    let harvest1_path = tmp.path().join("harvest-1.json");
    fs::write(&harvest1_path, serde_json::to_vec(&harvest1).unwrap()).unwrap();

    let hybrid_opts = IndexOptions {
        harvest: Some(harvest1_path.clone()),
        ..Default::default()
    };
    let hybrid1 = index(&root, &out, &hybrid_opts).unwrap();
    assert_eq!(hybrid1.decoded, 1);
    assert_eq!(hybrid1.reused, 0);
    assert!(hybrid1.classes > 0);
    assert!(hybrid1.registrations >= 8);
    assert_eq!(search(&out, "NATIVE_0").unwrap().len(), 1);
    assert_eq!(search(&out, "game::Actor::vf0").unwrap().len(), 1);
    let hybrid_proj = Project::open(&out).unwrap();
    assert!(hybrid_proj.has_harvest());
    assert_ne!(hybrid_proj.revision, disk_proj.revision);

    // 3. Re-running with the identical harvest reuses the harvest-scoped cache.
    let warm = index(&root, &out, &hybrid_opts).unwrap();
    assert_eq!((warm.decoded, warm.reused), (0, 1));
    assert_eq!(Project::open(&out).unwrap().revision, hybrid_proj.revision);

    // 4. Updated harvest produces a new revision and re-indexes cleanly.
    let harvest2 = harvest_image(&decrypted_img, &packed_sha, "in-process pass 2");
    let harvest2_path = tmp.path().join("harvest-2.json");
    fs::write(&harvest2_path, serde_json::to_vec(&harvest2).unwrap()).unwrap();
    let hybrid2 = index(
        &root,
        &out,
        &IndexOptions {
            harvest: Some(harvest2_path),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(hybrid2.decoded, 1);
    assert_ne!(Project::open(&out).unwrap().revision, hybrid_proj.revision);

    // 5. Dropping --harvest returns cleanly to the disk-only cache & original revision.
    let back_to_disk = index(&root, &out, &IndexOptions::default()).unwrap();
    assert_eq!((back_to_disk.decoded, back_to_disk.reused), (0, 1));
    assert_eq!(Project::open(&out).unwrap().revision, disk_proj.revision);
    assert!(!Project::open(&out).unwrap().has_harvest());

    // 6. Mismatched-build harvest fails closed and leaves the active project untouched.
    let wrong = harvest_image(&decrypted_img, &file_sha256(&fx.file), "wrong build");
    let wrong_path = tmp.path().join("wrong-harvest.json");
    fs::write(&wrong_path, serde_json::to_vec(&wrong).unwrap()).unwrap();
    let err = index(
        &root,
        &out,
        &IndexOptions {
            harvest: Some(wrong_path),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(err.contains("harvested from EXE"), "{err}");
    assert_eq!(Project::open(&out).unwrap().revision, disk_proj.revision);
}
