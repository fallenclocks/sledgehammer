//! `field_offset` anchors: validation, signature resolution and stored offsets per build.
// Ported from fable-ext: crates/fablex-addrlib/tests/field_ids.rs @ f52db8f

use sledgehammer_scan::mock_world::MockWorld;
use sledgehammer_scan::{
    resolve, AnchorTable, PeImage, ResolveOptions, ResolvedSource, Rva, TargetKind,
};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn parse(text: &str) -> Result<AnchorTable, String> {
    let table: AnchorTable = serde_json::from_str(text).map_err(|e| e.to_string())?;
    table.validate().map_err(|e| e.to_string())?;
    Ok(table)
}

fn table_with(extra: &str) -> Result<AnchorTable, String> {
    parse(&format!(
        r#"{{ "revision": 1, "anchors": {{ {extra} }}, "builds": {{}} }}"#
    ))
}

#[test]
fn validation_rules() {
    let disp =
        r#"{ "kind": "field_disp", "pattern": "8B 81 ?? ?? ?? ?? C3", "disp_at": 2, "size": 4 }"#;
    let ok = format!(r#""player.gold": {{ "kind": "field_offset", "signatures": [{disp}] }}"#);
    let t = table_with(&ok).unwrap();
    assert_eq!(t.anchors["player.gold"].kind, TargetKind::FieldOffset);

    let cases = [
        (
            format!(r#""a.b": {{ "kind": "function", "signatures": [{disp}] }}"#),
            "belong to field_offset",
        ),
        (
            r#""a.b": { "kind": "field_offset", "signatures": [{ "kind": "pattern", "pattern": "8B 81 00 01 00 00" }] }"#.to_owned(),
            "only takes field_disp",
        ),
        (
            r#""a.b": { "kind": "field_offset", "signatures": [{ "kind": "field_disp", "pattern": "8B 81 ?? ?? ?? ??", "disp_at": 2, "size": 2 }] }"#.to_owned(),
            "size must be 1 or 4",
        ),
        (
            r#""a.b": { "kind": "field_offset", "signatures": [{ "kind": "field_disp", "pattern": "8B 81 ?? ?? ?? ??", "string": "Health", "disp_at": 2, "size": 4 }] }"#.to_owned(),
            "exactly one of",
        ),
    ];
    for (body, want) in cases {
        let err = table_with(&body).unwrap_err();
        assert!(err.contains(want), "{body}\n => {err}");
    }

    let too_far = format!(
        r#"{{ "revision": 1, "anchors": {{ {ok} }},
             "builds": {{ "{SHA_A}": {{ "offsets": {{ "player.gold": "0x200000" }} }} }} }}"#
    );
    let err = parse(&too_far).unwrap_err();
    assert!(err.contains("above 0x100000"), "{err}");
}

#[test]
fn stored_offsets_win_per_build_and_scan_covers_unknown_builds() {
    let old = MockWorld::new(0, 0);
    let new = MockWorld::new(0x20, 0x18);
    let mut table = MockWorld::table();
    table.builds.insert(
        SHA_A.to_owned(),
        sledgehammer_scan::BuildEntry {
            offsets: [("character.health".to_owned(), Rva(old.offsets.health))].into(),
            ..Default::default()
        },
    );
    table.builds.insert(
        SHA_B.to_owned(),
        sledgehammer_scan::BuildEntry {
            offsets: [("character.health".to_owned(), Rva(new.offsets.health))].into(),
            ..Default::default()
        },
    );
    table.validate().unwrap();

    for (world, sha) in [(&old, SHA_A), (&new, SHA_B)] {
        let bytes = world.image_file();
        let image = PeImage::from_file_bytes(&bytes).unwrap();
        let res = resolve(&table, sha, &image, &ResolveOptions::default());
        let h = res.resolved["character.health"];
        assert_eq!(h.rva.0, world.offsets.health);
        assert_eq!(h.source, ResolvedSource::Table);
        // Fields without a stored offset are scanned and still follow the build.
        assert_eq!(res.rva("player.gold").unwrap().0, world.offsets.gold);
    }

    // An unknown build: every field comes from its signature.
    let bytes = new.image_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let res = resolve(&table, "unknown", &image, &ResolveOptions::default());
    assert_eq!(res.rva("character.health").unwrap().0, new.offsets.health);
    assert!(matches!(
        res.resolved["character.health"].source,
        ResolvedSource::Scan { .. }
    ));
}

#[test]
fn a_field_signature_that_reads_nonsense_fails_narrowly() {
    // disp8 at `48 83 ..` reads 0x83, which sign-extends to a negative offset.
    let mut table = MockWorld::table();
    let json =
        r#"{ "kind": "field_disp", "pattern": "48 83 EC 28 48 8B 05", "disp_at": 1, "size": 1 }"#;
    table
        .anchors
        .get_mut("character.health")
        .unwrap()
        .signatures = vec![serde_json::from_str(json).unwrap()];
    table.validate().unwrap();
    let world = MockWorld::new(0, 0);
    let bytes = world.image_file();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let res = resolve(&table, "x", &image, &ResolveOptions::default());
    let why = res.failed["character.health"].summary();
    assert!(why.contains("field offset"), "{why}");
    assert!(!res.failed.contains_key("player.gold"));
}
