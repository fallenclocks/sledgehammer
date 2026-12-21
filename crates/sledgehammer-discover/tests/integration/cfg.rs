//! Generated x64 instruction sequences for intraprocedural graph checks.
use sledgehammer_discover::cfg::{build, Exit};

const BASE: u32 = 0x1000;

#[test]
fn diamond_splits_at_the_join_and_retains_both_directions() {
    // jz B; nop; jmp merge; B: nop; merge: ret
    let graph = build(BASE, &[0x74, 3, 0x90, 0xeb, 1, 0x90, 0xc3]).unwrap();
    let b = |offset| &graph.blocks[&(BASE + offset)];
    assert_eq!(graph.entry, BASE);
    assert_eq!(graph.blocks.len(), 4);
    assert_eq!(b(0).exit, Exit::Branch);
    assert_eq!(b(0).successors, [BASE + 2, BASE + 5]);
    assert_eq!(b(2).successors, [BASE + 6]);
    assert_eq!(b(5).exit, Exit::Next);
    assert_eq!(b(5).successors, [BASE + 6]);
    assert_eq!(b(6).exit, Exit::Return);
    assert!(b(6).successors.is_empty());
}

#[test]
fn backward_edge_splits_a_previously_decoded_run() {
    let graph = build(BASE, &[0x90, 0x90, 0x75, 0xfd, 0xc3]).unwrap();
    assert_eq!(graph.blocks[&BASE].instructions.len(), 1);
    let body = &graph.blocks[&(BASE + 1)];
    assert_eq!(body.instructions.len(), 2);
    assert_eq!(body.successors, [BASE + 4, BASE + 1]);
}

#[test]
fn call_targets_are_separate_from_local_successors() {
    let graph = build(BASE, &[0xe8, 0x20, 0, 0, 0, 0xff, 0xd0, 0xff, 0xe0]).unwrap();
    let first = &graph.blocks[&BASE];
    assert_eq!(first.exit, Exit::Call(Some(BASE + 0x25)));
    assert_eq!(first.successors, [BASE + 5]);
    let second = &graph.blocks[&(BASE + 5)];
    assert_eq!(second.exit, Exit::Call(None));
    assert_eq!(second.successors, [BASE + 7]);
    let jump = &graph.blocks[&(BASE + 7)];
    assert_eq!(jump.exit, Exit::Unresolved);
    assert!(jump.successors.is_empty());
}

#[test]
fn direct_jump_skips_unreachable_data_but_preserves_the_exit() {
    // The skipped bytes are an incomplete instruction if decoded linearly.
    let graph = build(BASE, &[0xeb, 2, 0x48, 0xb8, 0xeb, 0x20]).unwrap();
    assert_eq!(graph.blocks.len(), 2);
    assert_eq!(graph.blocks[&BASE].successors, [BASE + 4]);
    assert_eq!(graph.blocks[&(BASE + 4)].exit, Exit::Tail(BASE + 0x26));
}

#[test]
fn gaps_and_unknown_conditional_arms_never_invent_successors() {
    for bytes in [&[0x90, 0x0f][..], &[0x90], &[0x90, 0x06, 0xc3]] {
        let graph = build(BASE, bytes).unwrap();
        assert_eq!(graph.blocks.len(), 1);
        let b = &graph.blocks[&BASE];
        assert_eq!(b.instructions.len(), 1);
        assert_eq!(b.exit, Exit::Gap);
        assert!(b.successors.is_empty());
    }
    let graph = build(BASE, &[0x75, 0x40, 0xc3]).unwrap();
    assert_eq!(graph.blocks[&BASE].exit, Exit::Unresolved);
    assert_eq!(graph.blocks[&BASE].successors, [BASE + 2]);
}

#[test]
fn a_branch_into_an_instruction_is_unresolved() {
    // The jump attempts to land in the middle of the move immediate.
    let graph = build(BASE, &[0xb8, 1, 0, 0, 0, 0xeb, 0xfa]).unwrap();
    assert_eq!(graph.blocks.len(), 1);
    assert_eq!(graph.blocks[&BASE].exit, Exit::Unresolved);
    assert!(graph.blocks[&BASE].successors.is_empty());
}

#[test]
fn invalid_ranges_are_rejected() {
    assert!(build(BASE, &[]).is_err());
    assert!(build(u32::MAX, &[0x90, 0xc3]).is_err());
    assert!(build(BASE, &vec![0x90; 2 * 1024 * 1024]).is_err());
}

#[test]
fn file_analysis_requires_an_owned_executable_entry() {
    use sledgehammer_scan::{testing::call_graph_game, PeImage, Rva};
    let fixture = call_graph_game();
    let image = PeImage::from_file_bytes(&fixture.file).unwrap();
    let start = fixture.f[0];
    let graph = sledgehammer_discover::cfg::from_image(&image, Rva(start)).unwrap();
    assert_eq!(graph.entry, start);
    assert!(sledgehammer_discover::cfg::from_image(&image, Rva(start + 1)).is_err());
    assert!(sledgehammer_discover::cfg::from_image(&image, Rva(0)).is_err());
}
