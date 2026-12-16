//! Hashed registry names recovered from the image's own strings.

use sledgehammer_discover::catalog::{
    Catalog, CatalogString, EntryName, ImageSummary, Registry, RegistryEntry, RegistryShape,
    CATALOG_FORMAT,
};
use sledgehammer_discover::dehash::{crc32, dehash, fnv1a32, fnv1a64, joaat, words, Algorithm};
use sledgehammer_discover::naming::{rule_names, Evidence};
use sledgehammer_scan::Rva;

#[test]
fn known_vectors() {
    assert_eq!(joaat("player_zero"), 0x0D71_14C9);
    assert_eq!(joaat("PLAYER_ZERO"), 0x0D71_14C9);
    assert_eq!(crc32(b"123456789".iter().copied()), 0xCBF4_3926);
    assert_eq!(fnv1a32(b"a".iter().copied()), 0xE40C_292C);
    assert_eq!(fnv1a64(b"a".iter().copied()), 0xAF63_DC4C_8601_EC8C);
    assert_eq!(
        words("HTTPServer_getHealth2 now"),
        ["HTTP", "Server", "get", "Health2", "now"]
    );
}

#[test]
fn registry_names_come_back() {
    let s = |text: &str| CatalogString {
        rva: Rva(0),
        text: text.into(),
        wide: false,
        uses: Vec::new(),
    };
    // The image mentions these words somewhere; the registry holds only their hashes.
    let names = [
        "weapon_pistol",
        "GET_PLAYER_HEALTH",
        "SetHorseStamina",
        "spawn_ped",
    ];
    let mut entries: Vec<RegistryEntry> = names
        .iter()
        .enumerate()
        .map(|(i, n)| RegistryEntry {
            name: EntryName::Hash(u64::from(joaat(n))),
            target: Rva(0x1000 + 0x10 * i as u32),
        })
        .collect();
    entries.push(RegistryEntry {
        name: EntryName::Hash(0x1234_5678),
        target: Rva(0x2000),
    });
    let catalog = Catalog {
        registration_sites: None,
        imports: Vec::new(),
        format: CATALOG_FORMAT,
        image: ImageSummary::default(),
        classes: Vec::new(),
        strings: vec![
            s("textures/weapon_pistol.dds"),
            s("player health: %d"),
            s("Horse stamina low"),
            s("could not spawn ped %s"),
        ],
        registries: vec![Registry {
            shape: RegistryShape::CallSites {
                function: Rva(0x900),
            },
            entries,
        }],
    };
    let found = dehash(&catalog);
    let mut got: Vec<&str> = found.iter().map(|d| d.name.as_str()).collect();
    got.sort_unstable();
    // joaat is case-blind. Capitalization alone is not a collision.
    assert_eq!(got.len(), 4, "{found:?}");
    assert!(found.iter().all(|d| d.algorithm == Algorithm::Joaat));
    for n in names {
        assert!(
            got.iter().any(|g| g.eq_ignore_ascii_case(n)),
            "{n} in {got:?}"
        );
    }

    let book = rule_names(&catalog, &"ab".repeat(32)).unwrap();
    let r = book.get(Rva(0x1000)).unwrap();
    assert!(r.name.eq_ignore_ascii_case("weapon_pistol"));
    assert_eq!(r.evidence, Evidence::RegistryName);
    assert_eq!(
        book.get(Rva(0x2000)).unwrap().evidence,
        Evidence::RegistryHash
    );
}

#[test]
fn unconfirmed_algorithms_are_ignored() {
    // One lucky match is not enough to trust an algorithm.
    let catalog = Catalog {
        registration_sites: None,
        imports: Vec::new(),
        format: CATALOG_FORMAT,
        image: ImageSummary::default(),
        classes: Vec::new(),
        strings: vec![CatalogString {
            rva: Rva(0),
            text: "alpha".into(),
            wide: false,
            uses: Vec::new(),
        }],
        registries: vec![Registry {
            shape: RegistryShape::CallSites {
                function: Rva(0x900),
            },
            entries: (0..8)
                .map(|i| RegistryEntry {
                    name: EntryName::Hash(if i == 0 {
                        u64::from(joaat("alpha"))
                    } else {
                        0xABCD_0000 + i
                    }),
                    target: Rva(0x1000 + i as u32),
                })
                .collect(),
        }],
    };
    assert!(dehash(&catalog).is_empty());
}

#[test]
fn the_games_own_spelling_wins_a_case_blind_tie() {
    let s = |text: &str| CatalogString {
        rva: Rva(0),
        text: text.into(),
        wide: false,
        uses: Vec::new(),
    };
    // An earlier string makes up `SET_PLAYER_HEALTH` (verb prefix + words); a later one
    // spells `set_player_health` itself. joaat hashes both the same.
    let names = ["get_player_health", "set_player_health", "spawn_horse"];
    let catalog = Catalog {
        registration_sites: None,
        imports: Vec::new(),
        format: CATALOG_FORMAT,
        image: ImageSummary::default(),
        classes: Vec::new(),
        strings: vec![
            s("get_player_health: returns the player's health"),
            s("set_player_health: sets the player's health"),
            s("spawn_horse: creates a horse"),
        ],
        registries: vec![Registry {
            shape: RegistryShape::CallSites {
                function: Rva(0x900),
            },
            entries: names
                .iter()
                .enumerate()
                .map(|(i, n)| RegistryEntry {
                    name: EntryName::Hash(u64::from(joaat(n))),
                    target: Rva(0x1000 + 0x10 * i as u32),
                })
                .collect(),
        }],
    };
    let mut got: Vec<String> = dehash(&catalog).into_iter().map(|d| d.name).collect();
    got.sort_unstable();
    assert_eq!(got, names);
}

const COLLISION: u64 = 0x73C4_25D0;
const COLLIDING_TARGET: Rva = Rva(0x1000);

fn collision_catalog(support: usize) -> Catalog {
    let spellings = ["lab_action_172504", "lab_action_176040"];
    for spelling in spellings {
        assert_eq!(u64::from(joaat(spelling)), COLLISION);
    }
    let controls = ["open_menu", "read_entry", "close_menu"];
    let strings = spellings
        .into_iter()
        .chain(controls.iter().take(support).copied())
        .enumerate()
        .map(|(i, text)| CatalogString {
            rva: Rva(0x2000 + 0x20 * i as u32),
            text: text.into(),
            wide: false,
            uses: Vec::new(),
        })
        .collect();
    let entries = std::iter::once(COLLISION)
        .chain(controls.iter().map(|s| u64::from(joaat(s))))
        .enumerate()
        .map(|(i, hash)| RegistryEntry {
            name: EntryName::Hash(hash),
            target: Rva(COLLIDING_TARGET.0 + 0x10 * i as u32),
        })
        .collect();
    Catalog {
        registration_sites: None,
        imports: Vec::new(),
        format: CATALOG_FORMAT,
        image: ImageSummary::default(),
        classes: Vec::new(),
        strings,
        registries: vec![Registry {
            shape: RegistryShape::CallSites {
                function: Rva(0x900),
            },
            entries,
        }],
    }
}

#[test]
fn collision_stays_unresolved_with_a_confirmed_algorithm_in_either_order() {
    let mut catalog = collision_catalog(3);
    for _ in 0..2 {
        let hits = dehash(&catalog);
        assert!(hits.iter().all(|hit| hit.hash != COLLISION), "{hits:?}");
        assert_eq!(hits.len(), 3);
        catalog.strings.reverse();
    }
}

#[test]
fn rule_names_keeps_the_numeric_id_for_colliding_spellings_in_either_order() {
    let mut catalog = collision_catalog(3);
    for _ in 0..2 {
        let book = rule_names(&catalog, &"ab".repeat(32)).unwrap();
        let record = book.get(COLLIDING_TARGET).unwrap();
        assert_eq!(record.evidence, Evidence::RegistryHash);
        assert_eq!(record.name, format!("hash_{COLLISION:016X}"));
        catalog.strings.reverse();
    }
}

#[test]
fn collision_cannot_supply_the_third_confirming_id() {
    let mut catalog = collision_catalog(2);
    for _ in 0..2 {
        assert!(dehash(&catalog).is_empty());
        catalog.strings.reverse();
    }
}

#[test]
fn diagnostic_preserves_both_inputs_and_separates_generated_case_variants() {
    use sledgehammer_discover::dehash::hash_candidates;
    let mut catalog = collision_catalog(3);
    let report = hash_candidates(&catalog);
    catalog.strings.reverse();
    assert_eq!(report, hash_candidates(&catalog));
    let hit = report
        .iter()
        .find(|c| c.hash == COLLISION && c.algorithm == Algorithm::Joaat)
        .unwrap();
    assert_eq!(hit.support, 3);
    assert_eq!(hit.alternatives.len(), 2);
    for (spelling, key) in hit
        .alternatives
        .iter()
        .zip(["lab_action_172504", "lab_action_176040"])
    {
        assert_eq!(spelling.normalized, key);
        assert!(spelling.observed.contains(key));
        assert!(spelling.generated.contains(&key.to_ascii_uppercase()));
    }
}

#[test]
fn duplicate_rows_and_other_registries_cannot_supply_missing_support() {
    let mut catalog = collision_catalog(3);
    let mut other = catalog.registries[0].clone();
    other.shape = RegistryShape::CallSites {
        function: Rva(0x950),
    };
    other.entries.truncate(3);
    other.entries.push(other.entries[1].clone());
    catalog.registries.push(other);
    let hits = dehash(&catalog);
    assert_eq!(hits.len(), 3);
    assert!(hits.iter().all(|d| d.registry == 0 && !d.generated));
    assert!(sledgehammer_discover::dehash::hash_candidates(&catalog)
        .iter()
        .any(|c| c.registry == 1 && c.hash == COLLISION && c.support == 2));
}
