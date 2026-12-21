//! End-to-end test for `Step::ExploreUi` auto-bootstrapping `run-directions`.

use crate::common;
use std::fs;

use serde_json::{json, Value};
use sledgehammer_discover::run_directions::Directions;

use common::sim_game::{SimOptions, SimWorld, MAP_WISH};

fn run(w: &mut SimWorld, recipe: &Value) -> (bool, Value) {
    let r = w.call("run_recipe", &json!({ "recipe": recipe }));
    let error = r["isError"] == true;
    let out = if error {
        let text = r["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap_or_else(|_| json!({ "text": text }))
    } else {
        r["structuredContent"].clone()
    };
    (error, out)
}

#[test]
fn explore_ui_discovers_reversible_menus_and_emits_valid_draft_directions() {
    let opts = SimOptions {
        boot: "hud",
        action_trace: true,
        ..SimOptions::default()
    };
    let mut w = SimWorld::start("explore-ui-pass", opts);

    let recipe = json!({
        "schema": "sledgehammer.live-recipe/1",
        "goal": MAP_WISH,
        "session": { "screen": "hud" },
        "steps": [
            {
                "do": "explore_ui",
                "keys": ["M", "I", "B"],
                "settle_ms": 100
            }
        ]
    });
    let (error, out) = run(&mut w, &recipe);
    assert!(!error, "{out}");
    assert_eq!(out["outcome"], "done", "{out}");

    let found = out["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["do"] == "explore_ui")
        .map(|s| &s["found"])
        .unwrap();
    let discovered: Vec<&str> = found["discovered_keys"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(discovered, vec!["M", "B"], "{found}");
    assert_eq!(found["discovered_wishes"], 2, "{found}");

    // Read back the generated draft-directions.json and confirm it passes Directions::parse.
    let rel = found["draft_directions_file"].as_str().unwrap();
    let draft_bytes = fs::read(w.run.dir().path().join(rel)).unwrap();
    let parsed = Directions::parse(&draft_bytes).unwrap();
    assert_eq!(parsed.start, "hud");
    assert_eq!(parsed.boot_skip, vec!["back"]);
    assert_eq!(parsed.wishes.len(), 2);
}
