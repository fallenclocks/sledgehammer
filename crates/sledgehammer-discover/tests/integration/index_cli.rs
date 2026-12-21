//! The project commands operate on generated files, including paths with spaces.
use std::fs;
use std::process::{Command, Output};

use serde_json::Value;
use sledgehammer_scan::testing::call_graph_game;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .unwrap()
}

fn json(args: &[&str]) -> Value {
    let output = run(args);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn index_reuses_decodes_and_search_works_without_the_installation() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("private install");
    let project = dir.path().join("offline project");
    fs::create_dir(&root).unwrap();
    let fx = call_graph_game();
    fs::write(root.join("private-game.exe"), &fx.file).unwrap();
    let out = project.to_str().unwrap();
    let index = [
        "index",
        root.to_str().unwrap(),
        "--out",
        out,
        "--workers",
        "1",
        "--max-bytes",
        "1048576",
        "--json",
    ];
    let counts = json(&index);
    assert_eq!(counts["modules"], 1);
    assert_eq!(counts["decoded"], 1);
    assert!(!counts.to_string().contains("private"));
    assert!(!counts.to_string().contains("NATIVE_"));
    assert!(project.join("project.json").is_file());
    let repeated = json(&index);
    assert_eq!(repeated["decoded"], 0);
    assert_eq!(repeated["reused"], 1);

    fs::rename(&root, dir.path().join("moved")).unwrap();
    let search = |name: &str| json(&["search", "--project", out, "--query", name, "--json"]);
    let hits = search("NATIVE_0");
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert_eq!(hits[0]["name"], "NATIVE_0");
    assert_eq!(hits[0]["rva"], format!("0x{:X}", fx.f[0]));
    assert_eq!(hits[0]["module_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(search("NATIVE_"), serde_json::json!([]));
}

#[test]
fn multiple_executables_require_a_selection() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("install");
    let project = dir.path().join("project");
    fs::create_dir(&root).unwrap();
    let mut file = call_graph_game().file;
    let exe = root.join("main.exe");
    fs::write(&exe, &file).unwrap();
    file.push(0);
    fs::write(root.join("other.exe"), file).unwrap();
    let mut args = vec![
        "index",
        root.to_str().unwrap(),
        "--out",
        project.to_str().unwrap(),
    ];
    let ambiguous = run(&args);
    assert!(!ambiguous.status.success());
    assert!(!project.join("project.json").exists());
    args.extend(["--exe", exe.to_str().unwrap()]);
    let chosen = run(&args);
    assert!(
        chosen.status.success(),
        "{}",
        String::from_utf8_lossy(&chosen.stderr)
    );
    assert!(project.join("project.json").is_file());
}
