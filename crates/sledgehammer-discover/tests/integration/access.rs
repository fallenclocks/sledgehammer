//! Synthetic getters, inputs, output buffers and inline stores.
use sledgehammer_discover::{
    access::{inspect, Argument, Origin, Role, Storage},
    cfg::build,
    flow::Kind,
};

fn arg(id: u32, role: Role) -> Option<Argument> {
    Some(Argument {
        id,
        role,
        origin: Origin::Descriptor,
    })
}

#[test]
fn same_shape_stays_separate_and_input_is_not_an_owner_write() {
    let getter = build(0x1000, &[0x8b, 0x41, 8, 0xc3]).unwrap();
    let setter = build(0x1200, &[0x8b, 2, 0x89, 0x41, 8, 0xc3]).unwrap();
    let digest = "ab".repeat(32);
    let player = arg(1, Role::Object);
    let horse = arg(2, Role::Object);
    let read = |owner| {
        inspect(
            &digest,
            &getter,
            [owner, None, None, None],
            &Default::default(),
        )
        .unwrap()
    };
    let hp = read(player);
    let stamina = read(horse);
    let stored = inspect(
        &digest,
        &setter,
        [player, arg(3, Role::Input), None, None],
        &Default::default(),
    )
    .unwrap();
    assert_eq!(stored.sites[0].argument.unwrap().role, Role::Input);
    assert_eq!(stored.sites[0].access.kind, Kind::Read);
    assert_eq!(stored.sites[1].access.kind, Kind::Write);
    assert_eq!(stored.sites[1].function, 0x1200);
    assert_eq!(stored.sites[1].access.site, 0x1202);
    assert!(hp.sites[0].same_field(&stored.sites[1]));
    assert!(!hp.sites[0].same_field(&stamina.sites[0]));
    let other = inspect(
        &"cd".repeat(32),
        &getter,
        [player, None, None, None],
        &Default::default(),
    )
    .unwrap();
    assert!(!hp.sites[0].same_field(&other.sites[0]));
}

#[test]
fn output_and_address_taking_are_not_object_updates() {
    // lea rax,[rcx+8]; movss xmm0,[rax]; movss [rdx],xmm0; ret
    let graph = build(
        0x1000,
        &[
            0x48, 0x8d, 0x41, 8, 0xf3, 0x0f, 0x10, 0, 0xf3, 0x0f, 0x11, 2, 0xc3,
        ],
    )
    .unwrap();
    let report = inspect(
        &"ab".repeat(32),
        &graph,
        [arg(1, Role::Object), arg(2, Role::Output), None, None],
        &Default::default(),
    )
    .unwrap();
    assert_eq!(report.sites[0].access.kind, Kind::Address);
    assert_eq!(report.sites[0].access.width, 0);
    assert!(!report.sites[0].same_field(&report.sites[1]));
    assert_eq!(report.sites[1].access.kind, Kind::Read);
    assert_eq!(report.sites[2].argument.unwrap().role, Role::Output);
    assert_eq!(report.sites[2].access.kind, Kind::Write);
}

#[test]
fn pointer_paths_indexed_storage_and_overlaps_are_not_flat_fields() {
    let graph = build(
        0x1000,
        &[
            0x48, 0x8b, 0x41, 8, // mov rax,[rcx+8]
            0x8b, 0x50, 8, // mov edx,[rax+8]
            0x8b, 0x04, 0x91, // mov eax,[rcx+rdx*4]
            0x83, 0x41, 0x0c, 1, // add dword [rcx+12],1
            0xc3,
        ],
    )
    .unwrap();
    let r = inspect(
        &"ab".repeat(32),
        &graph,
        [arg(1, Role::Object), None, None, None],
        &Default::default(),
    )
    .unwrap();
    assert_eq!(r.sites[0].storage, Storage::PointerSlot);
    assert_eq!(r.sites[1].storage, Storage::ThroughPointer);
    assert_eq!(r.sites[2].storage, Storage::Indexed);
    assert!(r.sites[2].access.field.is_none());
    assert_eq!(r.sites[3].access.kind, Kind::ReadWrite);
    assert!(r.sites[0].overlaps(&r.sites[3]));
    assert!(!r.sites[0].same_field(&r.sites[3]));
    assert!(!r.sites[1].overlaps(&r.sites[3]));
}

#[test]
fn inline_update_records_the_enclosing_function_and_helper_scope() {
    // The outer function has one inline write and a call to a separate getter.
    let graph = build(0x1000, &[0x89, 0x41, 8, 0xe8, 0xf8, 0, 0, 0, 0xc3]).unwrap();
    let getter = build(0x1100, &[0x8b, 0x41, 8, 0xc3]).unwrap();
    let args = [arg(42, Role::Object), None, None, None];
    let r = inspect(
        &"ab".repeat(32),
        &graph,
        args,
        &[(getter.entry, getter)].into(),
    )
    .unwrap();
    assert_eq!(r.sites.len(), 2);
    assert_eq!(r.sites[0].function, 0x1000);
    assert_eq!(r.sites[1].function, 0x1100);
    assert_eq!(r.sites[1].access.via, Some(0x1003));
    assert!(r.sites[0].same_field(&r.sites[1]));
    assert!(inspect("short", &graph, args, &Default::default()).is_err());
    assert!(inspect(
        &"ab".repeat(32),
        &graph,
        [arg(42, Role::Input), arg(42, Role::Output), None, None],
        &Default::default()
    )
    .is_err());
}
