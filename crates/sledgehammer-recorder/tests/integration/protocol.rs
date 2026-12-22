//! Live-link messages and the debug-register encoding.

use sledgehammer_recorder::memscan::{Filter, ValueType};
use sledgehammer_recorder::protocol::{
    diff_object_bytes, dr7, HudRoi, ReactAction, ReactTrigger, Request, ScanBatchItem, WatchKind,
    WatchSpec, MAX_LIVE_PLAY_MS,
};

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
            tolerance: None,
            slot: None,
            near: None,
            near_radius: None,
        }
    );
    let r: Request =
        serde_json::from_str(r#"{"cmd":"scan_next","filter":{"op":"decreased"}}"#).unwrap();
    assert_eq!(
        r,
        Request::ScanNext {
            filter: Filter::Decreased,
            slot: None,
        }
    );
    let r: Request = serde_json::from_str(
        r#"{"cmd":"scan_first","ty":"f32","filter":{"op":"exact","value":100.0},"slot":"health","near":4096,"near_radius":65536}"#,
    )
    .unwrap();
    assert_eq!(
        r,
        Request::ScanFirst {
            ty: ValueType::F32,
            filter: Filter::Exact(100.0),
            tolerance: None,
            slot: Some("health".into()),
            near: Some(4096),
            near_radius: Some(65536),
        }
    );
    let r: Request = serde_json::from_str(
        r#"{"cmd":"scan_batch","queries":[{"slot":"hp","ty":"f32","filter":{"op":"exact","value":100}},{"slot":"ammo","ty":"i32","filter":{"op":"exact","value":30}}]}"#,
    )
    .unwrap();
    assert_eq!(
        r,
        Request::ScanBatch {
            queries: vec![
                ScanBatchItem {
                    slot: "hp".into(),
                    ty: ValueType::F32,
                    filter: Filter::Exact(100.0),
                    tolerance: None,
                },
                ScanBatchItem {
                    slot: "ammo".into(),
                    ty: ValueType::I32,
                    filter: Filter::Exact(30.0),
                    tolerance: None,
                },
            ],
            near: None,
            near_radius: None,
        }
    );
    let r: Request = serde_json::from_str(
        r#"{"cmd":"probe_diff","base":4096,"size":256,"label":"player","follow_pointers":true,"max_children":4,"reset":false,"update_baseline":true}"#,
    )
    .unwrap();
    assert_eq!(
        r,
        Request::ProbeDiff {
            base: 4096,
            size: Some(256),
            label: Some("player".into()),
            follow_pointers: Some(true),
            max_children: Some(4),
            reset: false,
            update_baseline: Some(true),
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
fn diff_object_bytes_reports_numeric_and_pointer_deltas_cleanly() {
    let mut old = vec![0u8; 64];
    let mut new = vec![0u8; 64];
    // +0x08: f32 health drops 100.0 -> 82.5
    old[0x08..0x0C].copy_from_slice(&100.0f32.to_le_bytes());
    new[0x08..0x0C].copy_from_slice(&82.5f32.to_le_bytes());
    // +0x14: i32 ammo drops 30 -> 29
    old[0x14..0x18].copy_from_slice(&30i32.to_le_bytes());
    new[0x14..0x18].copy_from_slice(&29i32.to_le_bytes());
    // +0x20: active weapon pointer swaps to a new heap address
    old[0x20..0x28].copy_from_slice(&0x2_0000_1000u64.to_le_bytes());
    new[0x20..0x28].copy_from_slice(&0x2_0000_2000u64.to_le_bytes());

    let (fields, ptrs) = diff_object_bytes(
        0x1_0000_0000,
        &old,
        &new,
        (0x1_4000_0000, 0x10_0000),
        Some(0x18),
        Some("0x4200"),
        32,
    );
    assert_eq!(fields.len(), 2, "{fields:?}");
    assert_eq!(fields[0].offset, "0x8");
    assert_eq!(fields[0].watch_addr, "0x100000008");
    assert_eq!(fields[0].old_f32, Some(100.0));
    assert_eq!(fields[0].new_f32, Some(82.5));
    assert_eq!(fields[0].delta_f32, Some(-17.5));
    assert_eq!(fields[0].parent_offset.as_deref(), Some("0x18"));
    assert_eq!(fields[0].child_vtable_rva.as_deref(), Some("0x4200"));

    assert_eq!(fields[1].offset, "0x14");
    assert_eq!(fields[1].old_i32, 30);
    assert_eq!(fields[1].new_i32, 29);
    assert_eq!(fields[1].delta_i32, -1);

    assert_eq!(ptrs.len(), 1, "{ptrs:?}");
    assert_eq!(ptrs[0].offset, "0x20");
    assert_eq!(ptrs[0].old_addr, "0x200001000");
    assert_eq!(ptrs[0].new_addr, "0x200002000");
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
                thumb: false,
            },
        ),
        (
            r#"{"cmd":"screenshot","label":"after-jump","max_side":960,"quality":70,"inline":true,"crop":[750,750,250,250],"thumb":true}"#,
            Request::Screenshot {
                label: Some("after-jump".into()),
                max_side: Some(960),
                quality: Some(70),
                inline: true,
                crop: Some([750, 750, 250, 250]),
                thumb: true,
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
        (r#"{"cmd":"thumbnail"}"#, Request::Thumbnail),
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

#[test]
fn live_feed_and_reflex_requests_round_trip_as_json_lines() {
    let hw: Request = serde_json::from_str(
        r#"{"cmd":"hud_watch","rois":[{"name":"hp","crop":[40,30,180,22]}],"learn_scene":"world_hud"}"#,
    )
    .unwrap();
    assert_eq!(
        hw,
        Request::HudWatch {
            rois: Some(vec![HudRoi {
                name: "hp".into(),
                crop: [40, 30, 180, 22],
            }]),
            learn_scene: Some("world_hud".into()),
            clear: false,
        }
    );

    let fb: Request =
        serde_json::from_str(r#"{"cmd":"feed_burst","max_frames":3,"max_side":480,"inline":true}"#)
            .unwrap();
    assert_eq!(
        fb,
        Request::FeedBurst {
            max_frames: Some(3),
            max_side: Some(480),
            inline: true,
        }
    );

    let react: Request = serde_json::from_str(
        r#"{"cmd":"react","timeout_ms":8000,"poll_ms":33,"triggers":[{"kind":"damage_flash","min_score":0.15},{"kind":"hud_bar_drop","roi":"hp","min_drop":0.05}],"actions":[{"action":"scan_next","slot":"hp","filter":{"op":"decreased"}},{"action":"pause_game"}]}"#,
    )
    .unwrap();
    assert_eq!(
        react,
        Request::React {
            timeout_ms: Some(8000),
            poll_ms: Some(33),
            play_script: None,
            triggers: vec![
                ReactTrigger::DamageFlash {
                    min_score: Some(0.15),
                    min_delta: None,
                },
                ReactTrigger::HudBarDrop {
                    roi: "hp".into(),
                    min_drop: Some(0.05),
                },
            ],
            actions: vec![
                ReactAction::ScanNext {
                    slot: Some("hp".into()),
                    filter: Filter::Decreased,
                },
                ReactAction::PauseGame,
            ],
        }
    );

    let steer: Request = serde_json::from_str(
        r#"{"cmd":"steer","move_key":"W","timeout_ms":6000,"stuck_ms":700,"turn_dx":200,"triggers":[{"kind":"watch_hit","min_new_hits":1}],"actions":[{"action":"capture_burst"}]}"#,
    )
    .unwrap();
    assert_eq!(
        steer,
        Request::Steer {
            move_key: Some("W".into()),
            timeout_ms: Some(6000),
            stuck_ms: Some(700),
            turn_dx: Some(200),
            triggers: vec![ReactTrigger::WatchHit {
                min_new_hits: Some(1)
            }],
            actions: vec![ReactAction::CaptureBurst],
        }
    );

    let pp: Request = serde_json::from_str(
        r#"{"cmd":"pointer_path","target":8589938688,"max_depth":3,"max_offset":2048,"max_results":8}"#,
    )
    .unwrap();
    assert_eq!(
        pp,
        Request::PointerPath {
            target: 0x2_0000_1000,
            max_depth: Some(3),
            max_offset: Some(2048),
            max_results: Some(8),
        }
    );
}

#[test]
fn a_mask_leaves_out_only_the_bytes_it_does_not_pick() {
    use sledgehammer_recorder::protocol::mask_leaves_out;
    // The stop seen on an AMD Zen 5 CPU: a byte-masked 64-byte store of 4 bytes, with the
    // watched value 32 bytes in.
    assert!(mask_leaves_out(0x1000, 64, 1, 0xF, 0x1020, 4));
    // One watched byte picked is a write.
    assert!(!mask_leaves_out(0x1000, 64, 1, 1 << 35, 0x1020, 4));
    // Elements of 4 bytes: bit 8 covers bytes 32 to 35.
    assert!(!mask_leaves_out(0x1000, 64, 4, 1 << 8, 0x1020, 4));
    assert!(mask_leaves_out(0x1000, 64, 4, !(1 << 8), 0x1020, 4));
    // Partly past the end: the bytes inside decide.
    assert!(mask_leaves_out(0x1000, 64, 1, 1, 0x103C, 8));
    assert!(!mask_leaves_out(0x1000, 64, 1, 1 << 63, 0x103C, 8));
    // The ranges do not meet: not this access's doing, so not explained away.
    assert!(!mask_leaves_out(0x1000, 64, 1, 0, 0x1040, 4));
    assert!(!mask_leaves_out(0x1000, 64, 1, 0, 0x0FF0, 4));
}
