//! Synthetic same-build catalog merges preserve observations and expose disagreements.

use sledgehammer_discover::catalog::{EntryName, RegistryEntry};
use sledgehammer_discover::live::{harvest_image, Harvest};
use sledgehammer_discover::naming::{override_families, rule_names, ContextIndex};
use sledgehammer_scan::rtti::RttiVtable;
use sledgehammer_scan::testing::{call_graph_game, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::{PeImage, Rva};

fn fixture() -> Harvest {
    let fx = call_graph_game();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    harvest_image(&mapped, &"ab".repeat(32), "first")
}

#[test]
fn complementary_rows_and_slots_survive_in_either_order() {
    let mut a = fixture();
    let mut b = a.clone();
    b.taken = "second".into();

    // The two equally long registries overlap. One has an exact duplicate.
    a.catalog.registries[0].entries.truncate(5);
    b.catalog.registries[0].entries.drain(..4);
    let entry = b.catalog.registries[0].entries[0].clone();
    b.catalog.registries[0].entries.push(entry);
    b.catalog.registries[0].entries.reverse();

    let a_tables = &mut a.catalog.classes[0].vtables;
    a_tables.push(RttiVtable {
        rva: Rva(0x3000),
        offset: 16,
        slots: vec![Rva(0x120)],
    });
    let b_tables = &mut b.catalog.classes[0].vtables;
    b_tables[0].slots.push(Rva(0x130));
    b_tables.push(RttiVtable {
        rva: Rva(0x3100),
        offset: 32,
        slots: vec![Rva(0x140)],
    });

    let mut ab = a.clone();
    let added = ab.merge(b.clone()).unwrap();
    assert_eq!(added.registries, 1);
    assert_eq!(added.classes, 1);
    assert_eq!(ab.catalog.registries[0].entries.len(), 8);
    let tables = &ab.catalog.classes[0].vtables;
    assert_eq!(tables.len(), 3);
    assert_eq!(tables[0].slots[1], Rva(0x130));
    assert_eq!(tables[1].offset, 16);
    assert_eq!(tables[2].offset, 32);

    let mut ba = b.clone();
    ba.merge(a.clone()).unwrap();
    assert_eq!(ab.catalog, ba.catalog);
    assert!(ab.merge(ba).unwrap().is_empty());
    assert!(ab.merge(a).unwrap().is_empty());
    assert!(ab.merge(b).unwrap().is_empty());
}

#[test]
fn contradictory_targets_do_not_produce_rule_names() {
    let mut a = fixture();
    let mut b = a.clone();
    let text = a.catalog.registries[0].entries[0].clone();
    let hash = RegistryEntry {
        name: EntryName::Hash(7),
        target: Rva(0x2220),
    };
    a.catalog.registries[0].entries = vec![text.clone(), hash.clone()];
    b.catalog.registries[0].entries = vec![
        RegistryEntry {
            target: Rva(0x2230),
            ..text.clone()
        },
        RegistryEntry {
            target: Rva(0x2240),
            ..hash.clone()
        },
        RegistryEntry {
            name: EntryName::Text("7".into()),
            target: Rva(0x2250),
        },
    ];

    let original = a.catalog.classes[0].vtables[0].slots[0];
    a.catalog.classes[0].vtables[0].slots.push(Rva(0x2260));
    b.catalog.classes[0].vtables[0].slots = vec![Rva(0x2270), Rva(0x2260)];

    let mut merged = a.clone();
    let added = merged.merge(b.clone()).unwrap();
    assert_eq!(added.classes, 1);
    assert_eq!(added.registries, 1);
    assert_eq!(merged.catalog.registries[0].entries.len(), 5);

    let names = rule_names(&merged.catalog, &merged.exe_sha256).unwrap();
    assert_eq!(merged.catalog.registries[0].conflicts().len(), 2);
    let index = ContextIndex::new(&merged.catalog);
    assert!(index.primary_class(original).is_none());
    assert!(index.primary_class(Rva(0x2270)).is_none());
    assert_eq!(
        index.primary_class(Rva(0x2260)).as_deref(),
        Some("game::Actor")
    );
    assert_eq!(merged.catalog.counts().virtual_methods, 1);
    assert_eq!(override_families(&merged.catalog).len(), 1);
    for target in [
        text.target,
        hash.target,
        Rva(0x2230),
        Rva(0x2240),
        original,
        Rva(0x2270),
    ] {
        assert!(names.get(target).is_none(), "{target}");
    }
    assert_eq!(names.get(Rva(0x2250)).unwrap().name, "7");
    assert_eq!(names.get(Rva(0x2260)).unwrap().name, "game::Actor::vf1");
    assert!(merged.merge(b.clone()).unwrap().is_empty());
    b.merge(a).unwrap();
    assert_eq!(merged.catalog, b.catalog);
}

#[test]
fn provenance_preserves_each_input_without_recording_a_merged_catalog_as_a_source() {
    let a = fixture();
    let mut b = a.clone();
    b.taken = "second".into();
    b.catalog.registries[0].entries.reverse();
    let mut c = b.clone();
    c.taken = "third".into();

    let mut combined = a.clone();
    assert!(combined.merge(b.clone()).unwrap().is_empty());
    assert!(combined.merge(c.clone()).unwrap().is_empty());
    assert!(combined.merge(combined.clone()).unwrap().is_empty());

    let restored: Harvest =
        serde_json::from_slice(&serde_json::to_vec(&combined).unwrap()).unwrap();
    assert_eq!(restored.source_catalogs.len(), 2);
    assert_eq!(restored.source_catalogs[0].catalog, a.catalog);
    assert_eq!(restored.source_catalogs[1].catalog, b.catalog);
    assert!(restored.source_catalogs[0].taken.contains("first"));
    assert!(restored.source_catalogs[1].taken.contains("second"));
    assert!(restored.source_catalogs[1].taken.contains("third"));
    assert_eq!(restored, combined);
    let mut invalid = restored.clone();
    invalid.source_catalogs[0].catalog.format += 1;
    assert!(combined.merge(invalid).is_err());
    assert_eq!(combined, restored);
}

#[test]
fn legacy_harvest_distinguishes_unavailable_sites_from_an_empty_scan() {
    let mut scanned = fixture();
    scanned.catalog.registration_sites = Some(Vec::new());
    let mut json = serde_json::to_value(&scanned).unwrap();
    json["catalog"]
        .as_object_mut()
        .unwrap()
        .remove("registration_sites");
    let mut legacy: Harvest = serde_json::from_value(json).unwrap();
    assert_eq!(legacy.catalog.registration_sites, None);
    assert!(legacy.merge(legacy.clone()).unwrap().is_empty());
    assert_eq!(legacy.catalog.registration_sites, None);

    let mut reverse = scanned.clone();
    reverse.merge(legacy.clone()).unwrap();
    legacy.merge(scanned).unwrap();
    assert_eq!(legacy.catalog.registration_sites, Some(Vec::new()));
    assert_eq!(legacy.catalog, reverse.catalog);
    assert_eq!(legacy.source_catalogs[0].catalog.registration_sites, None);
}

#[test]
fn distinct_sites_and_alternatives_add_evidence_once_without_adding_rows() {
    use sledgehammer_discover::catalog::{RegistrationSite, TransferKind};
    use sledgehammer_discover::live::MergeCounts;

    let first = RegistrationSite {
        caller: Some(Rva(0x1100)),
        site: Rva(0x1120),
        transfer: TransferKind::Call,
        registrar: Rva(0x1200),
        key: Some(EntryName::Hash(0xaabb_ccdd)),
        width: Some(32),
        key_source: Some(Rva(0x1110)),
        handler_source: Some(Rva(0x1115)),
        target: Some(Rva(0x1300)),
        uncertainty: None,
    };
    let mut second = first.clone();
    second.site = Rva(0x1140);
    let mut alternative = first.clone();
    alternative.target = Some(Rva(0x1400));
    let mut a = fixture();
    a.catalog.registration_sites = Some(vec![first.clone()]);
    let mut b = a.clone();
    b.catalog.registration_sites = Some(vec![second.clone(), alternative.clone(), second.clone()]);
    let mut ab = a.clone();
    let added = ab.merge(b.clone()).unwrap();
    assert!(!added.is_empty());
    assert_eq!(
        added,
        MergeCounts {
            registration_sites: 2,
            ..MergeCounts::default()
        }
    );
    let mut expected = vec![first, second, alternative];
    expected.sort();
    assert_eq!(ab.catalog.registration_sites, Some(expected));
    assert!(ab.merge(b.clone()).unwrap().is_empty());
    assert_eq!(b.merge(a).unwrap().registration_sites, 1);
    assert_eq!(ab.catalog, b.catalog);
    let mut legacy = fixture();
    legacy.catalog.registration_sites = None;
    assert_eq!(legacy.merge(ab.clone()).unwrap().registration_sites, 3);
    assert_eq!(legacy.catalog, ab.catalog);
    assert!(ab.merge(legacy).unwrap().is_empty());

    let mut counts = serde_json::to_value(added).unwrap();
    counts.as_object_mut().unwrap().remove("registration_sites");
    assert!(serde_json::from_value::<MergeCounts>(counts)
        .unwrap()
        .is_empty());
}
