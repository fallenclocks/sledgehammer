//! Regeneration diff tests on synthetic builds.
// Ported from fable-ext: crates/fablex-addrlib/tests/regen.rs @ f52db8f

use sledgehammer_discover::{regenerate, DiffStatus, NewBuild};
use sledgehammer_scan::testing::{sample_game, sample_table};
use sledgehammer_scan::{PeImage, Rva};

const OLD: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const NEW: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn build(sha: &str, steam: u64) -> NewBuild {
    NewBuild {
        exe_sha256: sha.into(),
        exe_version: format!("1.0.{steam}.0"),
        steam_build_id: Some(steam),
    }
}

#[test]
fn first_build_adds_everything_then_patch_moves_and_breaks() {
    let table = sample_table();

    // Build 1: everything resolves and is "added".
    let v1 = sample_game(0, false, false);
    let v1_bytes = v1.builder.build_file();
    let (t1, r1) = regenerate(
        &table,
        &build(OLD, 100),
        &PeImage::from_file_bytes(&v1_bytes).unwrap(),
    )
    .unwrap();
    assert_eq!(r1.count(DiffStatus::Added), 5);
    assert!(!r1.has_broken());
    assert_eq!(r1.baseline_sha256, None);
    assert_eq!(t1.revision, 2);
    assert_eq!(t1.builds[OLD].offsets.len(), 5);

    // Build 2: code shifted by 0x40 (everything in .text moves), spawn_item turns
    // ambiguous, the data global stays put.
    let v2 = sample_game(0x40, false, true);
    let v2_bytes = v2.builder.build_file();
    let (t2, r2) = regenerate(
        &t1,
        &build(NEW, 200),
        &PeImage::from_file_bytes(&v2_bytes).unwrap(),
    )
    .unwrap();
    assert_eq!(r2.baseline_sha256.as_deref(), Some(OLD));
    assert_eq!(r2.count(DiffStatus::Moved), 3, "{r2:#?}");
    assert_eq!(r2.count(DiffStatus::Unchanged), 1);
    assert_eq!(r2.count(DiffStatus::Broken), 1);
    assert!(r2.has_broken());
    assert_eq!(t2.revision, 3);
    let new_offsets = &t2.builds[NEW].offsets;
    assert!(
        !new_offsets.contains_key("world.spawn_item"),
        "broken anchors are not stored"
    );
    assert_eq!(new_offsets["player.apply_damage"], Rva(v2.expected[0].1));
    assert_eq!(t2.builds[OLD], t1.builds[OLD], "old build kept");

    let broken = r2
        .entries
        .iter()
        .find(|e| e.status == DiffStatus::Broken)
        .unwrap();
    assert_eq!(broken.id, "world.spawn_item");
    assert!(broken.attempts[0].contains("is ambiguous"));

    let md = r2.to_markdown();
    assert!(md.contains("**4 auto-resolved**"), "{md}");
    assert!(md.contains("**1 broken**"), "{md}");
    assert!(md.contains("### Broken anchors"), "{md}");

    // Rerunning on the same build is a no-op for the table version.
    let (t3, r3) = regenerate(
        &t2,
        &build(NEW, 200),
        &PeImage::from_file_bytes(&v2_bytes).unwrap(),
    )
    .unwrap();
    assert_eq!(t3.revision, 3);
    assert_eq!(r3.baseline_sha256.as_deref(), Some(OLD));
}

#[test]
fn rejects_bad_hash() {
    let table = sample_table();
    let bytes = sample_game(0, false, false).builder.build_file();
    let err = regenerate(
        &table,
        &build("nothex", 1),
        &PeImage::from_file_bytes(&bytes).unwrap(),
    )
    .unwrap_err();
    assert!(err.contains("SHA-256"));
}
