//! Play scripts: parsing, expansion and the errors a model gets back.

use sledgehammer_trace::script::{
    check_ai_input, describe, parse, ActionKind, Script, Step, DEFAULT_PRESS_MS,
};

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

fn steps(json: &str) -> Vec<Step> {
    serde_json::from_str::<Script>(&format!(r#"{{ "steps": {json} }}"#))
        .unwrap()
        .steps
}

#[test]
fn unattended_input_stays_inside_the_game() {
    // What a player presses in a game is fine, modifiers included.
    check_ai_input(&steps(
        r#"[ { "press": "M" }, { "hold": "SHIFT+W", "ms": 2000 }, { "press": "ESC" },
             { "press": "ALT" }, { "press": "TAB" }, { "press": "F4" }, { "press": "CTRL+C" },
             { "mouse_move": [10, 0] }, { "click": "left" }, { "wait_ms": 100 } ]"#,
    ))
    .unwrap();

    for (bad, why) in [
        (r#"[ { "press": "VK_0x5B" } ]"#, "the Windows key"),
        (r#"[ { "press": "VK_0x5C+D" } ]"#, "the Windows key"),
        (
            r#"[ { "press": "VK_0x13" } ]"#,
            "Pause is the developer's key",
        ),
        (r#"[ { "press": "VK_0x5F" } ]"#, "Sleep"),
        (r#"[ { "press": "VK_0xAD" } ]"#, "media"),
        (r#"[ { "press": "ALT+TAB" } ]"#, "Alt+Tab"),
        (
            r#"[ { "hold": "ALT+ESC", "ms": 50 } ]"#,
            "Alt+Tab and Alt+Esc",
        ),
        (r#"[ { "press": "ALT+F4" } ]"#, "Alt+F4"),
        (r#"[ { "press": "VK_0xA4+F4" } ]"#, "Alt+F4"),
        (r#"[ { "press": "CTRL+ESC" } ]"#, "Ctrl+Esc"),
        (r#"[ { "press": "CTRL+ALT+VK_0x2E" } ]"#, "Ctrl+Alt+Delete"),
        (r#"[ { "press": "CTRL+SHIFT+ESC" } ]"#, "Task Manager"),
        (r#"[ { "press": "VK_0x2C" } ]"#, "Print Screen"),
        (r#"[ { "press": "SHIFT+TAB" } ]"#, "Steam or GOG overlay"),
        (r#"[ { "press": "RSHIFT+F3" } ]"#, "Epic overlay"),
        // A code past the keyboard would be cut down to another key when it is sent.
        (r#"[ { "press": "VK_0x1005B" } ]"#, "not a keyboard key"),
        (r#"[ { "press": "PAD_3" } ]"#, "not a keyboard key"),
        // A key may be written as a decimal number.
        (r#"[ { "press": "91" } ]"#, "the Windows key"),
    ] {
        let err = check_ai_input(&steps(bad)).unwrap_err();
        assert!(err.starts_with("steps[0]: "), "{bad}: {err}");
        assert!(
            err.contains("is not allowed") && err.contains(why),
            "{bad}: {err}"
        );
    }

    // Inside a repeat too, and the error says where.
    let err = check_ai_input(&steps(
        r#"[ { "press": "M" }, { "repeat": 2, "steps": [ { "wait_ms": 10 }, { "press": "ALT+TAB" } ] } ]"#,
    ))
    .unwrap_err();
    assert!(
        err.starts_with("steps[1].steps[1]: ALT+TAB is not allowed"),
        "{err}"
    );

    // A key nobody knows is an error, not a pass.
    assert!(check_ai_input(&steps(r#"[ { "press": "HYPER" } ]"#)).is_err());
}

#[test]
fn a_step_reads_as_words() {
    let words: Vec<String> = steps(
        r#"[ { "press": "M" }, { "press": "E", "ms": 400 }, { "hold": "SHIFT+W", "ms": 2000 },
             { "wait_ms": 500 }, { "mouse_move": [200, -10] }, { "click": "right" },
             { "marker": "jump" }, { "screenshot": "in-the-air" },
             { "repeat": 3, "steps": [ { "press": "SPACE" }, { "wait_ms": 1500 } ] } ]"#,
    )
    .iter()
    .map(describe)
    .collect();
    assert_eq!(
        words,
        [
            "press M",
            "press E for 400 ms",
            "hold SHIFT+W for 2000 ms",
            "wait 500 ms",
            "move the mouse by 200, -10",
            "click the right mouse button",
            "marker jump",
            "take a screenshot (in-the-air)",
            "3 times: press SPACE, wait 1500 ms",
        ]
    );
}

#[test]
fn a_screenshot_step_is_an_action_with_a_file_safe_label() {
    let t = parse(
        r#"{ "steps": [ { "press": "SPACE" }, { "wait_ms": 300 }, { "screenshot": "in-the-air" },
                        { "repeat": 2, "steps": [ { "screenshot": "after" }, { "wait_ms": 100 } ] } ] }"#,
    )
    .unwrap();
    assert_eq!(t.screenshots, 3);
    assert_eq!(t.markers, 0);
    let shots: Vec<(u64, &str)> = t
        .actions
        .iter()
        .filter_map(|a| match &a.kind {
            ActionKind::Screenshot(label) => Some((a.at, label.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(
        shots,
        [
            (DEFAULT_PRESS_MS + 300, "in-the-air"),
            (DEFAULT_PRESS_MS + 300, "after"),
            (DEFAULT_PRESS_MS + 400, "after")
        ]
    );

    for bad in [
        "",
        "..",
        ".hidden",
        "a/b",
        "a\\b",
        "a b",
        "c:x",
        &"x".repeat(41),
    ] {
        let script = serde_json::json!({ "steps": [ { "screenshot": bad } ] }).to_string();
        let err = parse(&script).unwrap_err();
        assert!(err.contains("a screenshot label is"), "{bad:?}: {err}");
    }
    // One thing per step.
    assert!(parse(r#"{ "steps": [ { "screenshot": "a", "marker": "b" } ] }"#).is_err());
}

#[test]
fn move_at_and_click_at_expand_with_normalized_coordinates() {
    let t = parse(
        r#"{ "steps": [
            { "move_at": [250, 750] },
            { "click_at": [500, 420] },
            { "click_at": [900, 100], "button": "right" }
        ] }"#,
    )
    .unwrap();
    assert_eq!(
        t.actions,
        [
            sledgehammer_trace::script::Action {
                at: 0,
                kind: ActionKind::MouseMoveAt(250, 750),
            },
            sledgehammer_trace::script::Action {
                at: 0,
                kind: ActionKind::MouseMoveAt(500, 420),
            },
            sledgehammer_trace::script::Action {
                at: 25,
                kind: ActionKind::MouseDown(false),
            },
            sledgehammer_trace::script::Action {
                at: 25 + DEFAULT_PRESS_MS,
                kind: ActionKind::MouseUp(false),
            },
            sledgehammer_trace::script::Action {
                at: 25 + DEFAULT_PRESS_MS,
                kind: ActionKind::MouseMoveAt(900, 100),
            },
            sledgehammer_trace::script::Action {
                at: 50 + DEFAULT_PRESS_MS,
                kind: ActionKind::MouseDown(true),
            },
            sledgehammer_trace::script::Action {
                at: 50 + 2 * DEFAULT_PRESS_MS,
                kind: ActionKind::MouseUp(true),
            },
        ]
    );
    // Out-of-range normalized coordinates and misplaced `button` are refused.
    assert!(parse(r#"{ "steps": [ { "move_at": [1001, 500] } ] }"#).is_err());
    assert!(parse(r#"{ "steps": [ { "click_at": [500, 1001] } ] }"#).is_err());
    assert!(parse(r#"{ "steps": [ { "click_at": [500, 500], "button": "middle" } ] }"#).is_err());
    assert!(parse(r#"{ "steps": [ { "move_at": [500, 500], "button": "left" } ] }"#).is_err());
}
