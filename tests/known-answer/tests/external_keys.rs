//! Measure name recovery from an independent, numeric-only registry.
use std::collections::BTreeMap;
use std::process::Command;

use sledgehammer_discover::dehash::external::{match_keys, Key, Outcome, Row};

// Only this test binary knows which text belongs to each handler. The matcher
// receives a vocabulary without the handler tokens, in a different order.
const TRUTH: [(u32, &str); 9] = [
    (884, "lab_open_gate"),
    (123, "lab_close_gate"),
    (667, "lab_raise_bridge"),
    (295, "lab_lower_bridge"),
    (708, "lab_read_note"),
    (319, "lab_store_note"),
    (412, "lab_mark_route"),
    (957, "lab_clear_route"),
    (575, "lab_ring_bell"),
];

fn registry() -> Vec<Row> {
    let path = env!("CARGO_BIN_EXE_opaque_registry");
    let bytes = std::fs::read(path).unwrap();
    let image = String::from_utf8_lossy(&bytes);
    for (_, name) in TRUTH {
        assert!(!image.contains(name), "label leaked into registry: {name}");
    }
    let output = Command::new(path).output().unwrap();
    assert!(output.status.success());
    serde_json::from_slice(&output.stdout).unwrap()
}

fn vocabulary(withhold: bool) -> Vec<Key> {
    // Keep the gate labels in UI data even when both native keys are missing.
    // Other names come from the separate mini_rpg fixture.
    let mut keys: Vec<Key> =
        serde_json::from_str(include_str!("fixtures/external_keys.json")).unwrap();
    if withhold {
        for name in ["lab_open_gate", "lab_close_gate"] {
            assert!(keys.iter().any(|k| k.domain == "ui" && k.name == name));
            keys.retain(|k| k.domain != "native" || k.name != name);
        }
    }
    keys
}

#[test]
fn external_keys_are_required_and_domain_scoped() {
    let rows = registry();
    assert_eq!(rows.len(), TRUTH.len());
    for (case, keys, expected) in [
        ("full", vocabulary(false), 9),
        ("withheld", vocabulary(true), 7),
        ("empty", Vec::new(), 0),
    ] {
        let report = match_keys(&rows, &keys).unwrap();
        assert_eq!(report.matches.len(), TRUTH.len());
        let mut truth = BTreeMap::from(TRUTH);
        let (mut hits, mut wrong, mut unknown) = (0, 0, 0);
        for hit in report.matches {
            let expected_name = truth.remove(&hit.handler).expect("distinct known handler");
            match (hit.outcome, hit.name.as_deref()) {
                (Outcome::Candidate, Some(name)) if name == expected_name => hits += 1,
                (Outcome::Unknown, None) => {
                    if case == "withheld" {
                        assert!(matches!(expected_name, "lab_open_gate" | "lab_close_gate"));
                    }
                    unknown += 1;
                }
                _ => wrong += 1,
            }
        }
        println!(
            "external-keys {} {case}: hits={hits} wrong={wrong} unknown={unknown} total={}",
            std::env::consts::OS,
            TRUTH.len()
        );
        assert_eq!(
            (hits, wrong, unknown),
            (expected, 0, TRUTH.len() - expected),
            "{case}"
        );
    }
}
