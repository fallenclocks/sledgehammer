//! A runtime session gives the same answers from the binary table as from the JSON
//! table it was packed from (N9 point 3), with one documented difference: a detour that
//! is not a plain five-byte `jmp rel32` fails closed in the hashed form.

use sledgehammer_abi::ShStatus;
use sledgehammer_discover::shrt_writer::pack;
use sledgehammer_rt::{RuntimeSession, RuntimeSessionError};
use sledgehammer_scan::shrt::ShrtTable;
use sledgehammer_scan::testing::{sample_game, sample_table_json, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::{
    AnchorTable, BuildEntry, EntryState, JumpKind, PeImage, RuntimeTable, Rva,
};

const BUILD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HOOKED: &str = "player.apply_damage";
const SIBLING: &str = "world.spawn_item";
const BASE: usize = 0x7FF6_1000_0000;

struct Setup {
    json: RuntimeTable,
    mapped: Vec<u8>,
    hooked_rva: usize,
}

fn setup() -> Setup {
    let game = sample_game(0, false, false);
    let file = game.builder.build_file();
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
    let json = RuntimeTable::compile(&table, BUILD_SHA, &disk, 12).unwrap();
    let hooked_rva = game
        .expected
        .iter()
        .find(|(id, _)| *id == HOOKED)
        .map(|(_, rva)| *rva as usize)
        .unwrap();
    Setup {
        json,
        mapped: game.builder.build_mapped(),
        hooked_rva,
    }
}

fn sessions(json: &RuntimeTable, live: &PeImage<'_>) -> (RuntimeSession, RuntimeSession) {
    let shrt = ShrtTable::parse(pack(json).unwrap().into()).unwrap();
    (
        RuntimeSession::from_runtime_table(json.clone(), BUILD_SHA, live, BASE).unwrap(),
        RuntimeSession::from_shrt_table(shrt, BUILD_SHA, live, BASE).unwrap(),
    )
}

/// Every question a framework asks a session, for every entry.
fn assert_same_answers(
    json: &RuntimeTable,
    a: &RuntimeSession,
    b: &RuntimeSession,
    live: &PeImage<'_>,
) {
    assert_eq!(a.resolved(), b.resolved());
    assert_eq!(a.domain_quarantine(), b.domain_quarantine());
    for id in json
        .entries
        .keys()
        .map(String::as_str)
        .chain(["no.such.entry"])
    {
        assert_eq!(a.resolve_rva(id), b.resolve_rva(id), "{id}: resolve_rva");
        assert_eq!(a.resolve_va(id), b.resolve_va(id), "{id}: resolve_va");
        assert_eq!(
            a.hook_policy_for(id),
            b.hook_policy_for(id),
            "{id}: hook_policy_for"
        );
        assert_eq!(
            a.entry_state(id, live),
            b.entry_state(id, live),
            "{id}: entry_state"
        );
    }
    for domain in ["gameplay", "other"] {
        assert_eq!(a.domain_status(domain), b.domain_status(domain), "{domain}");
    }
}

#[test]
fn json_and_shrt_sessions_answer_the_same_on_a_clean_build() {
    let s = setup();
    let live = PeImage::from_mapped(&s.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (json, shrt) = sessions(&s.json, &live);
    assert!(!json.resolved().is_empty());
    assert!(json.table().is_some() && shrt.shrt_table().is_some());
    assert_same_answers(&s.json, &json, &shrt, &live);
    assert_eq!(shrt.entry_state(HOOKED, &live), Some(EntryState::Clean));
}

#[test]
fn a_foreign_rel32_detour_reads_the_same_in_both_forms() {
    let mut s = setup();
    s.mapped[s.hooked_rva..s.hooked_rva + 5].copy_from_slice(&[0xE9, 0x10, 0x20, 0x30, 0x00]);
    let live = PeImage::from_mapped(&s.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (json, shrt) = sessions(&s.json, &live);
    assert_same_answers(&s.json, &json, &shrt, &live);
    assert_eq!(
        shrt.entry_state(HOOKED, &live),
        Some(EntryState::ForeignDetour(JumpKind::Rel32))
    );
    assert_eq!(shrt.domain_status("gameplay"), ShStatus::Ok);
}

#[test]
fn wrong_bytes_and_inside_jumps_fail_closed_in_both_forms() {
    let mut s = setup();
    s.mapped[s.hooked_rva + 2] ^= 0xFF;
    let live = PeImage::from_mapped(&s.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (json, shrt) = sessions(&s.json, &live);
    assert_same_answers(&s.json, &json, &shrt, &live);
    assert_eq!(shrt.resolve_rva(HOOKED), Err(ShStatus::DomainQuarantined));

    let mut s = setup();
    s.mapped[s.hooked_rva..s.hooked_rva + 5].copy_from_slice(&[0xE9, 0x10, 0x00, 0x00, 0x00]);
    let live = PeImage::from_mapped(&s.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (json, shrt) = sessions(&s.json, &live);
    assert_same_answers(&s.json, &json, &shrt, &live);
    assert_eq!(shrt.entry_state(HOOKED, &live), None);
}

#[test]
fn a_hot_patch_detour_fails_closed_only_in_the_hashed_form() {
    // `jmp $-5` at the entry, the long jump in the padding above. The JSON form follows
    // the hop and lines the original bytes up behind it; the hashed form cannot, so it
    // quarantines the entry rather than guess.
    let mut s = setup();
    let at = s.hooked_rva;
    s.mapped[at - 5..at].copy_from_slice(&[0xE9, 0x10, 0x20, 0x30, 0x00]);
    s.mapped[at..at + 2].copy_from_slice(&[0xEB, 0xF9]);
    let live = PeImage::from_mapped(&s.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let (json, shrt) = sessions(&s.json, &live);
    assert_eq!(
        json.entry_state(HOOKED, &live),
        Some(EntryState::ForeignDetour(JumpKind::Rel8))
    );
    assert!(json.resolve_rva(HOOKED).is_ok());
    assert_eq!(shrt.entry_state(HOOKED, &live), None);
    assert_eq!(shrt.resolve_rva(HOOKED), Err(ShStatus::DomainQuarantined));
}

#[test]
fn a_shrt_session_refuses_another_build() {
    let s = setup();
    let live = PeImage::from_mapped(&s.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let shrt = ShrtTable::parse(pack(&s.json).unwrap().into()).unwrap();
    let err = RuntimeSession::from_shrt_table(shrt, &"b".repeat(64), &live, 0).unwrap_err();
    assert!(
        matches!(err, RuntimeSessionError::BuildMismatch { .. }),
        "{err}"
    );
}
