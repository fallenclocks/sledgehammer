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
    // joaat is case-blind: the shortest spelling wins, any case.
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
