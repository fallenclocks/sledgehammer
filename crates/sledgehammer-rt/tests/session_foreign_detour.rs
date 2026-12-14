//! A detour that another tool placed on one function must not take down the capability
//! domain: the build is the known one and every address in the table is still correct.

use sledgehammer_abi::ShStatus;
use sledgehammer_rt::RuntimeSession;
use sledgehammer_scan::testing::{sample_game, sample_table_json, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::{
    AnchorTable, BuildEntry, EntryState, JumpKind, PeImage, RuntimeTable, Rva,
};

const BUILD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HOOKED: &str = "player.apply_damage";
const SIBLING: &str = "world.spawn_item";

#[test]
fn foreign_detour_on_one_function_leaves_the_domain_usable() {
    let game = sample_game(0, false, false);
    let file = game.builder.build_file();
    let mut mapped = game.builder.build_mapped();

    let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    for id in [HOOKED, SIBLING] {
        table.anchors.get_mut(id).unwrap().domain = Some("gameplay".into());
    }
    let mut build = BuildEntry::default();
    for (id, rva) in &game.expected {
        build.offsets.insert((*id).to_owned(), Rva(*rva));
    }
    table.builds.insert(BUILD_SHA.into(), build);

    // Offline: compile against the file on disk, 12 prologue bytes per function.
    let disk = PeImage::from_file_bytes(&file).unwrap();
    let compiled = RuntimeTable::compile(&table, BUILD_SHA, &disk, 12).unwrap();
    assert!(!compiled.entries[HOOKED].quarantined);

    // At run time another tool got there first: `jmp rel32` over the first five bytes.
    let hooked_rva = game
        .expected
        .iter()
        .find(|(id, _)| *id == HOOKED)
        .map(|(_, rva)| *rva as usize)
        .unwrap();
    mapped[hooked_rva..hooked_rva + 5].copy_from_slice(&[0xE9, 0x10, 0x20, 0x30, 0x00]);
    let live = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
    let session = RuntimeSession::from_runtime_table(compiled, BUILD_SHA, &live, 0).unwrap();

    assert_eq!(session.domain_status("gameplay"), ShStatus::Ok);
    assert!(session.resolve_rva(SIBLING).is_ok());
    assert!(session.resolve_rva(HOOKED).is_ok());
    assert_eq!(
        session.table().entry_state(HOOKED, &live),
        Some(EntryState::ForeignDetour(JumpKind::Rel32))
    );
    assert_eq!(
        session.table().entry_state(SIBLING, &live),
        Some(EntryState::Clean)
    );
}

#[test]
fn bytes_that_are_simply_wrong_still_fail_closed() {
    let game = sample_game(0, false, false);
    let file = game.builder.build_file();
    let mut mapped = game.builder.build_mapped();

    let mut table: AnchorTable = serde_json::from_str(sample_table_json()).unwrap();
    for id in [HOOKED, SIBLING] {
        table.anchors.get_mut(id).unwrap().domain = Some("gameplay".into());
    }
    let mut build = BuildEntry::default();
    for (id, rva) in &game.expected {
        build.offsets.insert((*id).to_owned(), Rva(*rva));
    }
    table.builds.insert(BUILD_SHA.into(), build);
    let disk = PeImage::from_file_bytes(&file).unwrap();
    let compiled = RuntimeTable::compile(&table, BUILD_SHA, &disk, 12).unwrap();

    let hooked_rva = game
        .expected
        .iter()
        .find(|(id, _)| *id == HOOKED)
        .map(|(_, rva)| *rva as usize)
        .unwrap();
    // Not a jump: the function body is different from what the table was built for.
    mapped[hooked_rva + 2] ^= 0xFF;
    let live = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
    let session = RuntimeSession::from_runtime_table(compiled, BUILD_SHA, &live, 0).unwrap();

    assert_eq!(
        session.resolve_rva(HOOKED),
        Err(ShStatus::DomainQuarantined)
    );
    assert_eq!(session.table().entry_state(HOOKED, &live), None);

    // A jump that stays inside the image is not a foreign detour either.
    let mut mapped = game.builder.build_mapped();
    mapped[hooked_rva..hooked_rva + 5].copy_from_slice(&[0xE9, 0x10, 0x00, 0x00, 0x00]);
    let live = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
    assert_eq!(session.table().entry_state(HOOKED, &live), None);

    // A hot-patch style detour: `jmp $-5` at the entry, the long jump in the five bytes
    // before it. The short hop is followed to see that the detour leaves the image.
    let mut mapped = game.builder.build_mapped();
    mapped[hooked_rva - 5..hooked_rva].copy_from_slice(&[0xE9, 0x10, 0x20, 0x30, 0x00]);
    mapped[hooked_rva..hooked_rva + 2].copy_from_slice(&[0xEB, 0xF9]);
    let live = PeImage::from_mapped(&mapped, DEFAULT_IMAGE_BASE).unwrap();
    assert_eq!(
        session.table().entry_state(HOOKED, &live),
        Some(EntryState::ForeignDetour(JumpKind::Rel8))
    );
}
