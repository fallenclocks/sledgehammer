//! Byte pattern parsing and scanning edge cases.
// Ported from fable-ext: crates/fablex-bridge-api/tests/bridge_api.rs @ f52db8f

use sledgehammer_scan::pattern::MAX_REPORTED_MATCHES;
use sledgehammer_scan::{BytePattern, ScanError};

#[test]
fn byte_pattern_parsing_canonical_identity_and_panic_free_scanning() {
    let pat = BytePattern::parse("48 8B 05 ?? ?? ?? ?? 48 85 C0").expect("valid pat");
    assert_eq!(pat.len(), 10);
    assert!(!pat.is_empty());
    assert_eq!(pat.to_string(), "48 8B 05 ?? ?? ?? ?? 48 85 C0");

    // Canonical identity: single '?' and lowercase hex match '??' and uppercase.
    let p1 = BytePattern::parse("  48\t? \n c0  ").expect("p1");
    let p2 = BytePattern::parse("48 ?? C0").expect("p2");
    assert_eq!(p1, p2);
    assert_eq!(p1.to_string(), "48 ?? C0");
    let json = serde_json::to_string(&p1).expect("ser");
    assert_eq!(serde_json::from_str::<BytePattern>(&json).expect("de"), p2);

    // Strict rejections.
    for bad in [
        "", "   \t\n", "?", "?? ??", "4", "48B", "???", "0x48", "GG", "48\0", "48 8B ZZ",
    ] {
        assert!(
            BytePattern::parse(bad).is_err(),
            "BytePattern::parse should reject {bad:?}"
        );
    }

    // Panic-free scanning edge cases.
    assert!(p2.scan(&[]).is_empty());
    assert!(p2.scan(&[0x48, 0x01]).is_empty());
    assert_eq!(p2.scan(&[0x48, 0xFF, 0xC0]), vec![0]);
    assert_eq!(p2.scan_first(&[0x00, 0x48, 0x99, 0xC0]), Some(1));
    assert_eq!(p2.scan_first(&[0x00, 0x48, 0x99, 0xC1]), None);
    assert!(!p2.matches_at(&[0x48, 0x00, 0xC0], usize::MAX));

    // A leading wildcard still anchors accurately.
    let lead_wc = BytePattern::parse("?? 90 CC").expect("lead_wc");
    assert_eq!(
        lead_wc.scan(&[0xAA, 0x90, 0xCC, 0xBB, 0x90, 0xCC]),
        vec![0, 3]
    );

    // Overlapping matches.
    let overlap = BytePattern::parse("AA AA").expect("overlap");
    assert_eq!(overlap.scan(&[0xAA, 0xAA, 0xAA]), vec![0, 1]);
}

#[test]
fn byte_pattern_scan_unique_rejects_missing_and_ambiguous_matches() {
    let pat = BytePattern::parse("48 ?? C0").expect("pat");
    assert_eq!(
        pat.scan_unique(&[0x00, 0x48, 0x99, 0xC0]).expect("unique"),
        1
    );
    assert_eq!(
        pat.scan_unique(&[0x00, 0x48, 0x99, 0xC1]),
        Err(ScanError::NotFound)
    );
    assert_eq!(
        pat.scan_unique(&[0x48, 0x01, 0xC0, 0x90, 0x48, 0x02, 0xC0]),
        Err(ScanError::Ambiguous(vec![0, 4]))
    );

    // Reported offsets are capped so a one-byte pattern cannot allocate unboundedly.
    let tiny = BytePattern::parse("90").expect("tiny");
    match tiny.scan_unique(&[0x90; 64]) {
        Err(ScanError::Ambiguous(offsets)) => assert_eq!(offsets.len(), MAX_REPORTED_MATCHES),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn parse_error_names_the_input() {
    let err = BytePattern::parse("48 ZZ").unwrap_err();
    assert_eq!(err.input, "48 ZZ");
    assert!(err.to_string().contains("ZZ"), "{err}");
}
