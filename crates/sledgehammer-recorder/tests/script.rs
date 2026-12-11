//! Play scripts: parsing, expansion and the errors a model gets back.

use sledgehammer_recorder::script::{parse, ActionKind, DEFAULT_PRESS_MS};

#[test]
fn the_documented_example_expands() {
    let t = parse(
        r#"{ "name": "jump and walk",
          "steps": [
            { "wait_ms": 3000 },
            { "marker": "walk" }, { "hold": "W", "ms": 3000 },
            { "wait_ms": 2000 },
            { "repeat": 5, "steps": [
                { "marker": "jump" }, { "press": "SPACE" }, { "wait_ms": 1500 } ] },
            { "hold": "SHIFT+W", "ms": 2000 },
            { "mouse_move": [200, 0] }, { "click": "left" }
          ] }"#,
    )
    .unwrap();
    assert_eq!(t.name, "jump and walk");
    assert_eq!(t.markers, 6);
    // 3000 + 3000 + 2000 + 5 x (80 + 1500) + 2000 + 80
    assert_eq!(
        t.duration_ms,
        3000 + 3000 + 2000 + 5 * (DEFAULT_PRESS_MS + 1500) + 2000 + DEFAULT_PRESS_MS
    );
    assert_eq!(t.actions[0].at, 3000);
    assert_eq!(t.actions[0].kind, ActionKind::Marker("walk".into()));
    assert_eq!(t.actions[1].kind, ActionKind::KeyDown(0x57));
    assert_eq!(t.actions[2].kind, ActionKind::KeyUp(0x57));
    assert_eq!(t.actions[2].at, 6000);
    // Combos go down in order and come up in reverse.
    let combo: Vec<_> = t
        .actions
        .iter()
        .filter(|a| {
            a.at >= 15_900 && matches!(a.kind, ActionKind::KeyDown(_) | ActionKind::KeyUp(_))
        })
        .map(|a| a.kind.clone())
        .collect();
    assert_eq!(
        combo,
        vec![
            ActionKind::KeyDown(0x10),
            ActionKind::KeyDown(0x57),
            ActionKind::KeyUp(0x57),
            ActionKind::KeyUp(0x10)
        ]
    );
    assert!(t.actions.windows(2).all(|w| w[0].at <= w[1].at));
}

#[test]
fn bad_scripts_say_what_is_wrong() {
    for (bad, why) in [
        (r#"{"steps":[{}]}"#, "exactly one"),
        (r#"{"steps":[{"press":"W","wait_ms":5}]}"#, "exactly one"),
        (r#"{"steps":[{"press":"NOPE"}]}"#, "unknown key"),
        (r#"{"steps":[{"hold":"W"}]}"#, "hold needs ms"),
        (r#"{"steps":[{"click":"middle"}]}"#, "left or right"),
        (r#"{"steps":[{"wait_ms":5,"ms":3}]}"#, "ms goes with"),
        (r#"{"steps":[{"repeat":2}]}"#, "steps goes with"),
        (r#"{"steps":[{"marker":"  "}]}"#, "label"),
        (r#"{"steps":[{"wait_ms":30000000}]}"#, "longer than"),
        (
            r#"{"steps":[{"repeat":1000000,"steps":[{"press":"W"}]}]}"#,
            "more than",
        ),
        (r#"{"steps":[{"jump":true}]}"#, "not a play script"),
    ] {
        let err = parse(bad).unwrap_err();
        assert!(err.contains(why), "{bad}: {err}");
    }
    let deep = r#"{"steps":[{"repeat":1,"steps":[{"repeat":1,"steps":[{"repeat":1,"steps":[{"repeat":1,"steps":[{"repeat":1,"steps":[{"repeat":1,"steps":[{"wait_ms":1}]}]}]}]}]}]}]}"#;
    assert!(parse(deep).unwrap_err().contains("nested"));
}
