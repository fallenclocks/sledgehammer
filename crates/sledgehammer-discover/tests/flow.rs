//! Generated functions with caller-supplied candidate argument identities.
use sledgehammer_discover::{
    cfg::build,
    flow::{analyze, analyze_with_helpers, Issue, Kind, Limits},
};
use std::collections::BTreeMap;
const ARGS: [Option<u32>; 4] = [Some(1), Some(2), None, None];
const START: u32 = 0x1000;

#[test]
fn subobject_read_and_output_store_keep_distinct_owners() {
    // rax = rcx+16; eax = [rax+8]; [rdx+4] = eax
    let g = build(
        START,
        &[0x48, 0x8d, 0x41, 0x10, 0x8b, 0x40, 8, 0x89, 0x42, 4, 0xc3],
    )
    .unwrap();
    let r = analyze(&g, ARGS, Limits::default());
    assert!(r.issues.is_empty());
    assert_eq!(r.sites.len(), 2);
    for (s, (ip, owner, off, kind)) in r
        .sites
        .iter()
        .zip([(4, 1, 24, Kind::Read), (7, 2, 4, Kind::Write)])
    {
        let field = s.field.as_ref().unwrap();
        assert_eq!(
            (s.site, field.owner, field.offset, s.kind, s.width),
            (START + ip, owner, off, kind, 4)
        );
    }
}

#[test]
fn diamonds_agree_only_on_matching_inputs_independent_of_edge_order() {
    for (src, agree) in [(0xc8, true), (0xd0, false)] {
        // jz right; mov rax,rcx; jmp join; right: mov rax,rcx or rdx; join: mov eax,[rax+4]
        let mut g = build(
            START,
            &[
                0x74, 5, 0x48, 0x89, 0xc8, 0xeb, 3, 0x48, 0x89, src, 0x8b, 0x40, 4, 0xc3,
            ],
        )
        .unwrap();
        let r = analyze(&g, ARGS, Limits::default());
        g.blocks.get_mut(&START).unwrap().successors.reverse();
        assert_eq!(r, analyze(&g, ARGS, Limits::default()));
        assert_eq!(r.sites[0].field.is_some(), agree);
        assert_eq!(r.sites[0].alternatives.len(), if agree { 1 } else { 2 });
    }
}

#[test]
fn loop_and_overall_limits_cannot_leave_a_stale_resolution() {
    // mov eax,[rcx]; add rcx,4; jnz start; ret
    let g = build(START, &[0x8b, 1, 0x48, 0x83, 0xc1, 4, 0x75, 0xf8, 0xc3]).unwrap();
    let r = analyze(
        &g,
        ARGS,
        Limits {
            states_per_block: 3,
            ..Limits::default()
        },
    );
    assert!(r.issues.contains(&Issue::BlockLimit));
    assert!(r.sites[0].field.is_none());
    let r = analyze(
        &g,
        ARGS,
        Limits {
            instructions: 1,
            ..Limits::default()
        },
    );
    assert!(r.issues.contains(&Issue::InstructionLimit));
    assert!(r.sites[0].field.is_none());
}

#[test]
fn indirect_call_and_missing_path_do_not_promote_reads() {
    for bytes in [&[0xff, 0xd0, 0x8b, 1, 0xc3][..], &[0x8b, 1, 0x0f]] {
        let g = build(START, bytes).unwrap();
        let r = analyze(&g, ARGS, Limits::default());
        assert!(!r.issues.is_empty());
        assert!(r.sites.iter().all(|s| s.field.is_none()));
    }
}

#[test]
fn repeated_helper_uses_are_scoped_to_the_actual_argument() {
    // rbx = rdx; call helper; rcx = rbx; call helper; ret
    let g = build(
        START,
        &[
            0x48, 0x89, 0xd3, 0xe8, 0xf8, 0, 0, 0, 0x48, 0x89, 0xd9, 0xe8, 0xf0, 0, 0, 0, 0xc3,
        ],
    )
    .unwrap();
    let helpers = BTreeMap::from([(0x1100, build(0x1100, &[0x8b, 0x41, 4, 0xc3]).unwrap())]);
    let r = analyze_with_helpers(&g, ARGS, &helpers, Limits::default());
    assert_eq!(r.sites.len(), 2);
    for (s, (call, owner)) in r.sites.iter().zip([(START + 3, 1), (START + 11, 2)]) {
        assert_eq!(s.via, Some(call));
        assert_eq!(s.site, 0x1100);
        assert_eq!(s.field.as_ref().unwrap().owner, owner);
    }
}

#[test]
fn helper_budget_recursion_and_unknown_paths_preserve_uncertainty() {
    let graph = build(START, &[0xe8, 0xfb, 0, 0, 0, 0xc3]).unwrap();
    let helpers = BTreeMap::from([(
        0x1100,
        build(0x1100, &[0x8b, 1, 0xe8, 0xf9, 0xff, 0xff, 0xff, 0xc3]).unwrap(),
    )]);
    let r = analyze_with_helpers(&graph, ARGS, &helpers, Limits::default());
    assert!(r.issues.contains(&Issue::Recursion));
    assert_eq!(r.sites.len(), 1);
    assert!(r.sites[0].field.is_none());
    let r = analyze_with_helpers(
        &graph,
        ARGS,
        &helpers,
        Limits {
            contexts: 0,
            ..Limits::default()
        },
    );
    assert!(r.issues.contains(&Issue::ContextLimit));
    assert!(r.sites.is_empty());
}

#[test]
fn cached_results_still_charge_the_query_budget() {
    let graph = build(START, &[0xe8, 0xfb, 0, 0, 0, 0xe8, 0xf6, 0, 0, 0, 0xc3]).unwrap();
    let helpers = BTreeMap::from([(0x1100, build(0x1100, &[0x8b, 1, 0xc3]).unwrap())]);
    let r = analyze_with_helpers(
        &graph,
        [None; 4],
        &helpers,
        Limits {
            instructions: 5,
            ..Limits::default()
        },
    );
    assert!(r.issues.contains(&Issue::InstructionLimit));
}

#[test]
fn one_unknown_predecessor_blocks_agreement() {
    let graph = build(START, &[0x74, 3, 0x48, 0x89, 0xc8, 0x8b, 0x40, 4, 0xc3]).unwrap();
    let r = analyze(&graph, ARGS, Limits::default());
    assert!(r.sites[0].unknown);
    assert!(r.sites[0].field.is_none());
    assert_eq!(r.sites[0].alternatives.len(), 1);
}

#[test]
fn tail_jumps_and_unsupplied_callees_are_incomplete_not_empty() {
    // jmp helper (rel32 to 0x1100); helper: mov [rcx+8],eax; ret
    let g = build(START, &[0xE9, 0xFB, 0x00, 0x00, 0x00]).unwrap();
    let helper = build(0x1100, &[0x89, 0x41, 8, 0xc3]).unwrap();
    // Without the helper the write is unknown, so the report says so.
    let r = analyze(&g, ARGS, Limits::default());
    assert!(r.sites.is_empty());
    assert!(r.issues.contains(&Issue::Unfollowed), "{:?}", r.issues);
    // With the helper, the tail target is followed like a call.
    let helpers = BTreeMap::from([(0x1100, helper)]);
    let r = analyze_with_helpers(&g, ARGS, &helpers, Limits::default());
    assert!(r.issues.is_empty(), "{:?}", r.issues);
    let site = &r.sites[0];
    assert_eq!((site.via, site.kind), (Some(START), Kind::Write));
    assert_eq!(
        site.field.as_ref().map(|f| (f.owner, f.offset)),
        Some((1, 8))
    );

    // call 0x1100; ret, with no helpers supplied.
    let g = build(START, &[0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3]).unwrap();
    let r = analyze(&g, ARGS, Limits::default());
    assert!(r.issues.contains(&Issue::Unfollowed));
    // A helper that itself calls out is beyond one hop.
    let nested = build(0x1100, &[0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3]).unwrap();
    let helpers = BTreeMap::from([(0x1100, nested)]);
    let r = analyze_with_helpers(&g, ARGS, &helpers, Limits::default());
    assert!(r.issues.contains(&Issue::Unfollowed));
}
