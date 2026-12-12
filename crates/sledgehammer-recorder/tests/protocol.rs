//! Live-link messages and the debug-register encoding.

use sledgehammer_recorder::memscan::{Filter, ValueType};
use sledgehammer_recorder::protocol::{dr7, Request, WatchKind, WatchSpec};

#[test]
fn dr7_encodes_enable_kind_and_length() {
    let w = |addr, len, kind| Some(WatchSpec { addr, len, kind });
    assert_eq!(dr7(&[]), 0);
    // Slot 0, write, 4 bytes: L0 | RW0=01 | LEN0=11.
    assert_eq!(dr7(&[w(0x1000, 4, WatchKind::Write)]), 1 | (0b1101 << 16));
    // Slot 2, access, 8 bytes: L2 | RW2=11 | LEN2=10.
    assert_eq!(
        dr7(&[None, None, w(0x1000, 8, WatchKind::Access)]),
        (1 << 4) | (0b1011 << 24)
    );
    // Slot 1, write, 1 byte.
    assert_eq!(
        dr7(&[None, w(0x1001, 1, WatchKind::Write)]),
        (1 << 2) | (0b0001 << 20)
    );
}

#[test]
fn specs_must_be_aligned() {
    let s = |addr, len| WatchSpec {
        addr,
        len,
        kind: WatchKind::Write,
    };
    assert!(s(0x1000, 4).problem().is_none());
    assert!(s(0x1002, 4).problem().is_some());
    assert!(s(0x1000, 3).problem().is_some());
    assert!(s(0, 1).problem().is_some());
}

#[test]
fn requests_read_as_json_lines() {
    let r: Request = serde_json::from_str(
        r#"{"cmd":"scan_first","ty":"i32","filter":{"op":"exact","value":6}}"#,
    )
    .unwrap();
    assert_eq!(
        r,
        Request::ScanFirst {
            ty: ValueType::I32,
            filter: Filter::Exact(6.0),
            tolerance: None
        }
    );
    let r: Request =
        serde_json::from_str(r#"{"cmd":"scan_next","filter":{"op":"decreased"}}"#).unwrap();
    assert_eq!(
        r,
        Request::ScanNext {
            filter: Filter::Decreased
        }
    );
    let r: Request =
        serde_json::from_str(r#"{"cmd":"watch","specs":[{"addr":4096,"len":4}]}"#).unwrap();
    assert!(matches!(r, Request::Watch { specs } if specs[0].kind == WatchKind::Write));
    let r: Request = serde_json::from_str(
        r#"{"cmd":"scan_first","ty":"f32","filter":{"op":"range","value":[1,500]}}"#,
    )
    .unwrap();
    assert!(
        matches!(r, Request::ScanFirst { filter: Filter::Range(a, b), .. } if a == 1.0 && b == 500.0)
    );
}
