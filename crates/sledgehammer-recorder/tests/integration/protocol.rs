//! Live-link messages and the debug-register encoding.

use sledgehammer_recorder::memscan::{Filter, ValueType};
use sledgehammer_recorder::protocol::{dr7, Request, WatchKind, WatchSpec, MAX_LIVE_PLAY_MS};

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
    let r: Request = serde_json::from_str(r#"{"cmd":"read","addr":4096,"ty":"i32"}"#).unwrap();
    assert!(matches!(r, Request::Read { addr: 4096, ty } if ty == ValueType::I32));
    assert!(serde_json::from_str::<Request>(r#"{"cmd":"read","addr":4096}"#).is_err());
    let r: Request = serde_json::from_str(
        r#"{"cmd":"scan_first","ty":"f32","filter":{"op":"range","value":[1,500]}}"#,
    )
    .unwrap();
    assert!(
        matches!(r, Request::ScanFirst { filter: Filter::Range(a, b), .. } if a == 1.0 && b == 500.0)
    );
}

#[test]
fn a_walk_request_carries_the_recipe_steps_and_invariants() {
    let req: Request = serde_json::from_value(serde_json::json!({
        "cmd": "walk",
        "steps": [
            { "step": "string_ref", "text": "register console commands" },
            { "step": "table", "stride": 16, "count": { "by": "fixed", "rows": 2 }, "max_rows": 4 },
            { "step": "column", "name": "hash", "at": 0, "kind": "u32" }
        ],
        "invariants": [{ "check": "min_rows", "rows": 1 }]
    }))
    .unwrap();
    let Request::Walk { steps, invariants } = &req else {
        panic!("{req:?}");
    };
    assert_eq!((steps.len(), invariants.len()), (3, 1));
    let back = serde_json::to_value(&req).unwrap();
    assert_eq!(back["cmd"], "walk");
    assert_eq!(back["steps"][0]["step"], "string_ref");
    // Unknown fields in a step are refused, as in a pack.
    assert!(serde_json::from_value::<Request>(serde_json::json!({
        "cmd": "walk",
        "steps": [{ "step": "string_ref", "text": "x", "extra": 1 }],
        "invariants": []
    }))
    .is_err());
}

#[test]
fn the_requests_of_an_ai_session_read_as_json_lines() {
    let r: Request = serde_json::from_str(
        r#"{"cmd":"play","script":{"name":"open the map","steps":[{"marker":"open_map"},{"press":"M"},{"wait_ms":1500},{"screenshot":"map"}]}}"#,
    )
    .unwrap();
    let Request::Play { script } = &r else {
        panic!("{r:?}");
    };
    assert_eq!(script.steps.len(), 4);
    let t = sledgehammer_recorder::script::expand(script).unwrap();
    assert_eq!((t.markers, t.screenshots), (1, 1));
    assert!(t.duration_ms < MAX_LIVE_PLAY_MS);

    for (line, want) in [
        (r#"{"cmd":"play_status"}"#, Request::PlayStatus),
        (r#"{"cmd":"play_stop"}"#, Request::PlayStop),
        (r#"{"cmd":"end"}"#, Request::End),
        (
            r#"{"cmd":"guarded_end","pid":42,"exe_sha256":"abc","attachment_id":"g2","launch_id":null}"#,
            Request::GuardedEnd {
                pid: 42,
                exe_sha256: "abc".into(),
                attachment_id: "g2".into(),
                launch_id: None,
            },
        ),
        (
            r#"{"cmd":"guarded_input_guard","pid":42,"exe_sha256":"abc","attachment_id":"g2","launch_id":null}"#,
            Request::GuardedInputGuard {
                pid: 42,
                exe_sha256: "abc".into(),
                attachment_id: "g2".into(),
                launch_id: None,
            },
        ),
        (
            r#"{"cmd":"input_guard","on":true}"#,
            Request::InputGuard { on: true },
        ),
        (
            r#"{"cmd":"screenshot"}"#,
            Request::Screenshot {
                label: None,
                max_side: None,
                quality: None,
                inline: false,
                crop: None,
            },
        ),
        (
            r#"{"cmd":"screenshot","label":"after-jump","max_side":960,"quality":70,"inline":true,"crop":[750,750,250,250]}"#,
            Request::Screenshot {
                label: Some("after-jump".into()),
                max_side: Some(960),
                quality: Some(70),
                inline: true,
                crop: Some([750, 750, 250, 250]),
            },
        ),
        (
            r#"{"cmd":"wait_settled","timeout_ms":5000,"poll_ms":100,"stable_ms":300,"max_diff":2.0,"max_dhash_bits":4,"wait_for_change":true}"#,
            Request::WaitSettled {
                timeout_ms: Some(5000),
                poll_ms: Some(100),
                stable_ms: Some(300),
                max_diff: Some(2.0),
                max_dhash_bits: Some(4),
                wait_for_change: true,
            },
        ),
        (r#"{"cmd":"focus_game"}"#, Request::FocusGame),
        (
            r#"{"cmd":"probe_object","base":4096,"size":256}"#,
            Request::ProbeObject {
                base: 4096,
                size: Some(256),
            },
        ),
    ] {
        assert_eq!(
            serde_json::from_str::<Request>(line).unwrap(),
            want,
            "{line}"
        );
    }
    // A play carries a script, and a script's steps are checked like a file's.
    for bad in [
        r#"{"cmd":"play"}"#,
        r#"{"cmd":"play","script":{"steps":[{"press":"M","typo":1}]}}"#,
        r#"{"cmd":"screenshot","max_side":"big"}"#,
    ] {
        assert!(serde_json::from_str::<Request>(bad).is_err(), "{bad}");
    }
}

#[test]
fn canary_requests_round_trip_as_json_lines() {
    let arm: Request = serde_json::from_str(r#"{"cmd":"canary_arm","rvas":[4096,8192]}"#).unwrap();
    assert_eq!(
        arm,
        Request::CanaryArm {
            rvas: vec![0x1000, 0x2000]
        }
    );
    let read_default: Request = serde_json::from_str(r#"{"cmd":"canary_read"}"#).unwrap();
    assert_eq!(read_default, Request::CanaryRead { reset: false });
    let read_reset: Request =
        serde_json::from_str(r#"{"cmd":"canary_read","reset":true}"#).unwrap();
    assert_eq!(read_reset, Request::CanaryRead { reset: true });
    let disarm: Request = serde_json::from_str(r#"{"cmd":"canary_disarm"}"#).unwrap();
    assert_eq!(disarm, Request::CanaryDisarm);

    let pt: Request = serde_json::from_str(
        r#"{"cmd":"probe_table","rva":4096,"stride":16,"max_entries":32,"ptr_offset":0,"name_offset":8,"deref_first":true}"#,
    )
    .unwrap();
    assert_eq!(
        pt,
        Request::ProbeTable {
            rva: 0x1000,
            stride: 16,
            max_entries: Some(32),
            ptr_offset: Some(0),
            name_offset: Some(8),
            deref_first: true,
        }
    );

    let pm: Request = serde_json::from_str(
        r#"{"cmd":"probe_memory","rva":8192,"deref_offsets":[16,64],"ty":"f32","count":9}"#,
    )
    .unwrap();
    assert_eq!(
        pm,
        Request::ProbeMemory {
            rva: 0x2000,
            deref_offsets: vec![16, 64],
            ty: ValueType::F32,
            count: 9,
        }
    );

    let pac: Request = serde_json::from_str(r#"{"cmd":"probe_arm_capture","rva":4096}"#).unwrap();
    assert_eq!(pac, Request::ProbeArmCapture { rva: 0x1000 });
    let par: Request =
        serde_json::from_str(r#"{"cmd":"probe_arm_return","rva":4096,"value":1}"#).unwrap();
    assert_eq!(
        par,
        Request::ProbeArmReturn {
            rva: 0x1000,
            value: 1
        }
    );
    let pr: Request = serde_json::from_str(r#"{"cmd":"probe_read"}"#).unwrap();
    assert_eq!(pr, Request::ProbeRead);
    let pd: Request = serde_json::from_str(r#"{"cmd":"probe_disarm"}"#).unwrap();
    assert_eq!(pd, Request::ProbeDisarm);
}
