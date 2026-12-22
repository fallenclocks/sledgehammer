//! `sledgehammer-discover directions ...` on the repository's own run directions.

use std::path::{Path, PathBuf};
use std::process::Command;

fn run(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .expect("binary runs");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), text)
}

fn repo(rel: &str) -> String {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    path.to_str().unwrap().to_owned()
}

#[test]
fn check_binds_directions_to_their_engine_pack() {
    let directions = repo("run-directions/cyberpunk2077.json");
    let pack = repo("packs/redengine4.json");

    let (code, out) = run(&["directions", "check", &directions, "--pack", &pack]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ok   cyberpunk2077 v2:"), "{out}");
    assert!(out.contains("engine pack redengine4"), "{out}");
    // The pack's warning for the title is shown.
    assert!(out.contains("hazard other-mod-loaders:"), "{out}");

    // Without the pack the hazards cannot be checked, so the file fails.
    let (code, out) = run(&["directions", "check", &directions]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("pass --pack <redengine4.json>"), "{out}");

    // Another pack is not the one the directions name.
    let other = repo("packs/known-answer.json");
    let (code, out) = run(&[
        "directions",
        "check",
        &directions,
        "--pack",
        &other,
        "--json",
    ]);
    assert_eq!(code, 2, "{out}");
    let rows: serde_json::Value =
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(rows[0]["ok"], false, "{out}");
}

#[test]
fn directions_for_a_title_whose_pack_refuses_probes_fail() {
    let dir = tempfile::tempdir().unwrap();
    let mut pack: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(repo("packs/redengine4.json")).unwrap())
            .unwrap();
    pack["hazards"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "no-probes", "titles": ["cyberpunk2077"], "effect": "refuse_discovery_probes",
            "reason": "A test hazard.", "origin": "own"
        }));
    let pack_path = dir.path().join("redengine4.json");
    std::fs::write(&pack_path, pack.to_string()).unwrap();

    let (code, out) = run(&[
        "directions",
        "check",
        &repo("run-directions/cyberpunk2077.json"),
        "--pack",
        pack_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(
        out.contains("forbids sessions in title cyberpunk2077 (hazard no-probes)"),
        "{out}"
    );
}

#[test]
fn plan_writes_a_plan_and_a_play_script_the_recorder_accepts() {
    let dir = tempfile::tempdir().unwrap();
    let plan = dir.path().join("plan.json");
    let script = dir.path().join("play.json");
    let directions = repo("run-directions/cyberpunk2077.json");
    let pack = repo("packs/redengine4.json");
    let (code, out) = run(&[
        "directions",
        "plan",
        &directions,
        "--pack",
        &pack,
        "--wish",
        "ui.map.open",
        "--repeats",
        "2",
        "--seed",
        "5",
        "--out-plan",
        plan.to_str().unwrap(),
        "--out-script",
        script.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("cyberpunk2077 v2, seed 5: 1 wishes,"), "{out}");

    let plan: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&plan).unwrap()).unwrap();
    assert_eq!(plan["schema"], "sledgehammer.session-plan/1");
    assert_eq!(plan["directions"], "cyberpunk2077");
    assert_eq!(plan["directions_sha256"].as_str().unwrap().len(), 64);
    let opened = plan["trials"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|t| t["action"] == "map.open")
        .count();
    assert_eq!(opened, 2);

    let timeline =
        sledgehammer_trace::script::parse(&std::fs::read_to_string(&script).unwrap()).unwrap();
    assert_eq!(timeline.markers, plan["trials"].as_array().unwrap().len());

    let (code, out) = run(&[
        "directions",
        "plan",
        &directions,
        "--pack",
        &pack,
        "--wish",
        "nope",
    ]);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("is not a wish"), "{out}");

    // No plan without the pack the directions name.
    let (code, out) = run(&["directions", "plan", &directions]);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("pass --pack <redengine4.json>"), "{out}");
}

#[test]
fn brief_prints_the_rules_an_operator_reads() {
    let directions = repo("run-directions/cyberpunk2077.json");
    let (code, out) = run(&["directions", "brief", &directions]);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("pass --pack <redengine4.json>"), "{out}");

    let pack = repo("packs/redengine4.json");
    let (code, out) = run(&["directions", "brief", &directions, "--pack", &pack]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("# Run directions cyberpunk2077 v2"), "{out}");
    assert!(
        out.contains("Never choose an online or multiplayer mode"),
        "{out}"
    );
    assert!(
        out.contains("- `map.open` (world -> map): press M; then wait 2500 ms"),
        "{out}"
    );
    assert!(out.contains("## Hazards of the engine pack"), "{out}");
    assert!(out.contains("- other-mod-loaders:"), "{out}");
}
