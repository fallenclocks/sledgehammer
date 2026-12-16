//! Call graph, rule naming and function context on a synthetic image.

use sledgehammer_discover::callgraph::CallGraph;
use sledgehammer_discover::catalog::harvest;
use sledgehammer_discover::naming::{
    rule_names, unnamed_by_richness, ContextIndex, Evidence, NameRecord, Offer,
};
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_scan::{PeImage, Rva};

#[test]
fn call_graph_rules_and_context() {
    let fx = call_graph_game();
    let pe = PeImage::from_file_bytes(&fx.file).unwrap();
    let f = |i: usize| Rva(fx.f[i]);

    let graph = CallGraph::build(&pe);
    assert_eq!(graph.callers(f(0)), vec![f(8)]);
    assert_eq!(graph.callers(f(8)), vec![f(9)]);
    assert_eq!(graph.callees(f(8)), vec![f(0)]);
    assert_eq!(graph.globals(f(8)), vec![Rva(fx.global)]);
    assert_eq!(graph.users(Rva(fx.global)), vec![f(8), f(10)]);

    let catalog = harvest(&pe);
    let mut book = rule_names(
        &catalog,
        &sledgehammer_discover::naming::file_sha256(&fx.file),
    )
    .unwrap();
    assert_eq!(book.get(f(3)).unwrap().name, "NATIVE_3");
    assert_eq!(book.get(f(3)).unwrap().evidence, Evidence::RegistryName);
    assert_eq!(book.get(f(11)).unwrap().name, "game::Actor::vf0");
    assert_eq!(book.get(f(11)).unwrap().evidence, Evidence::RttiSlot);
    assert!(book.get(f(8)).is_none());

    let index = ContextIndex::new(&catalog);
    let ctx = index.context(f(8), &graph, &book);
    assert_eq!(ctx.strings, vec!["spawn failed: %s".to_owned()]);
    assert_eq!(ctx.callees[0].name.as_deref(), Some("NATIVE_0"));
    assert_eq!(ctx.callers[0].rva, f(9));
    assert_eq!(ctx.globals[0].users, 2);

    let ranked = unnamed_by_richness(&index, &graph, &book);
    assert_eq!(ranked.first().map(|r| r.0), Some(f(8)), "{ranked:?}");

    // An AI guess never replaces a registry name; a live result replaces an AI guess.
    let ai = |rva: Rva, name: &str| NameRecord {
        rva,
        name: name.into(),
        evidence: Evidence::AiProposed,
        confidence: 0.7,
        notes: vec![],
        signature: None,
        alias: None,
    };
    assert_eq!(book.offer(ai(f(3), "Guess")), Offer::Kept);
    assert_eq!(book.offer(ai(f(8), "SpawnPed")), Offer::Added);
    let mut live = ai(f(8), "SpawnPedChecked");
    live.evidence = Evidence::LiveTraced;
    assert_eq!(book.offer(live), Offer::Replaced);
    assert_eq!(book.get(f(8)).unwrap().name, "SpawnPedChecked");
    assert_eq!(book.counts()[&Evidence::LiveTraced], 1);

    let json = serde_json::to_string(&book).unwrap();
    let back: sledgehammer_discover::naming::NameBook = serde_json::from_str(&json).unwrap();
    assert_eq!(back, book);
}

/// Override families and aliases on placeholder names, on a hand-built catalog.
#[test]
fn overrides_and_aliases() {
    use sledgehammer_discover::catalog::{Catalog, ImageSummary, CATALOG_FORMAT};
    use sledgehammer_discover::naming::{is_placeholder_name, override_families, NameBook};
    use sledgehammer_scan::rtti::{RttiClass, RttiVtable};

    let class = |dec: &str, name: &str, bases: &[&str], slots: &[u32]| RttiClass {
        decorated: dec.into(),
        name: name.into(),
        type_descriptor: Rva(0),
        vtables: vec![RttiVtable {
            rva: Rva(0),
            offset: 0,
            slots: slots.iter().copied().map(Rva).collect(),
        }],
        bases: std::iter::once(dec)
            .chain(bases.iter().copied())
            .map(String::from)
            .collect(),
    };
    // Entity: [0x100 dtor, 0x110 TakeDamage]; Ped and Horse override slot 1, Ped adds
    // slot 2.
    let catalog = Catalog {
        registration_sites: None,
        imports: Vec::new(),
        format: CATALOG_FORMAT,
        image: ImageSummary::default(),
        classes: vec![
            class(".?AVEntity@@", "Entity", &[], &[0x100, 0x110]),
            class(
                ".?AVPed@@",
                "Ped",
                &[".?AVEntity@@"],
                &[0x200, 0x210, 0x220],
            ),
            class(".?AVHorse@@", "Horse", &[".?AVEntity@@"], &[0x300, 0x310]),
        ],
        strings: Vec::new(),
        registries: Vec::new(),
    };
    let fams = override_families(&catalog);
    let take_damage = &fams[&(".?AVEntity@@".to_string(), 1)];
    assert_eq!(
        take_damage.iter().copied().collect::<Vec<_>>(),
        vec![0x110, 0x210, 0x310]
    );
    assert_eq!(fams[&(".?AVPed@@".to_string(), 2)].len(), 1);

    let idx = ContextIndex::new(&catalog);
    assert_eq!(idx.overrides(Rva(0x210)), vec![Rva(0x110), Rva(0x310)]);
    assert_eq!(idx.primary_class(Rva(0x310)).as_deref(), Some("Horse"));

    // Placeholders keep their grade and take an AI name as alias.
    assert!(is_placeholder_name("Ped::vf1"));
    assert!(is_placeholder_name("hash_00000000DEADBEEF"));
    assert!(!is_placeholder_name("Ped::TakeDamage"));
    let mut book: NameBook = rule_names(&catalog, &"ab".repeat(32)).unwrap();
    assert!(book.get(Rva(0x210)).unwrap().needs_meaning());
    let ai = |name: &str, c: f32| NameRecord {
        rva: Rva(0x210),
        name: name.into(),
        evidence: Evidence::AiProposed,
        confidence: c,
        notes: Vec::new(),
        signature: None,
        alias: None,
    };
    assert_eq!(book.offer(ai("Ped::TakeDamage", 0.6)), Offer::Aliased);
    let r = book.get(Rva(0x210)).unwrap();
    assert_eq!(r.name, "Ped::vf1");
    assert_eq!(r.evidence, Evidence::RttiSlot);
    assert_eq!(r.display(), "Ped::TakeDamage");
    assert!(!r.needs_meaning());
    // A weaker alias does not replace a stronger one; a stronger one does.
    assert_eq!(book.offer(ai("Ped::Hurt", 0.4)), Offer::Kept);
    assert_eq!(book.offer(ai("Ped::ApplyDamage", 0.9)), Offer::Aliased);
    assert_eq!(book.get(Rva(0x210)).unwrap().display(), "Ped::ApplyDamage");
    // Legacy activity can inform an alias but cannot displace the slot.
    let mut live = ai("Ped::ApplyDamage", 0.9);
    live.evidence = Evidence::LiveTraced;
    assert_eq!(book.offer(live), Offer::Aliased);
    assert_eq!(book.get(Rva(0x210)).unwrap().name, "Ped::vf1");
    // Richness counts a meaningful override.
    let graph = CallGraph::default();
    assert!(idx.richness(Rva(0x310), &graph, &book) >= 4);
}

#[test]
fn legacy_types_require_an_explicit_untyped_copy() {
    use sledgehammer_discover::naming::{file_sha256, NameBook};
    let fx = call_graph_game();
    let sha = file_sha256(&fx.file);
    let pe = PeImage::from_file_bytes(&fx.file).unwrap();
    let mut old = rule_names(&harvest(&pe), &sha).unwrap();
    old.format = 2;
    assert!(NameBook::open(&serde_json::to_vec(&old).unwrap(), &sha).is_ok());
    let mut suggestion = old.names[&fx.f[3]].clone();
    suggestion.name = "Unreviewed".into();
    suggestion.evidence = Evidence::LiveTraced;
    suggestion.signature = Some("fn(ptr)".into());
    assert_eq!(old.offer(suggestion.clone()), Offer::Kept);
    let mut untrusted = old.clone();
    untrusted.names.insert(fx.f[3], suggestion);
    untrusted.offer(old.names[&fx.f[3]].clone());
    assert_eq!(untrusted.names[&fx.f[3]].signature, None);
    old.set_signature(Rva(fx.f[3]), Some("fn(ptr)".into()));
    let bytes = serde_json::to_vec(&old).unwrap();
    assert!(NameBook::open(&bytes, &sha).is_err());
    assert!(NameBook::inspect(&bytes).unwrap().migrate(&[0]).is_err());
    let migrated = NameBook::inspect(&bytes)
        .unwrap()
        .migrate(&fx.file)
        .unwrap();
    assert_eq!(migrated.names[&fx.f[3]].signature, None);
    assert_eq!(old.names[&fx.f[3]].signature.as_deref(), Some("fn(ptr)"));
}

#[test]
fn only_matching_books_can_replace_a_saved_book() {
    use sledgehammer_discover::naming::{file_sha256, NameBook};
    let fx = call_graph_game();
    let pe = PeImage::from_file_bytes(&fx.file).unwrap();
    let catalog = harvest(&pe);
    let sha = file_sha256(&fx.file);
    let other_sha = "00".repeat(32);
    let book = rule_names(&catalog, &sha).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("names.json");
    let digest = book.save(&path, &sha, None).unwrap();
    let original = std::fs::read(&path).unwrap();
    assert_eq!(NameBook::open(&original, &sha).unwrap(), book);
    assert!(book.save(&path, &other_sha, Some(&digest)).is_err());
    let other = rule_names(&catalog, &other_sha).unwrap();
    assert!(other.save(&path, &other_sha, Some(&digest)).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);

    assert!(rule_names(&catalog, "invalid").is_err());
    let mut invalid = book.clone();
    invalid.exe_sha256.clear();
    assert!(NameBook::inspect(&serde_json::to_vec(&invalid).unwrap()).is_err());
    let mut mismatched = book;
    mismatched.names.get_mut(&fx.f[0]).unwrap().rva = Rva(fx.f[1]);
    assert!(NameBook::open(&serde_json::to_vec(&mismatched).unwrap(), &sha).is_err());
    assert!(mismatched.save(&path, &sha, Some(&digest)).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), original);
}
