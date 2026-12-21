//! Local synthetic inputs only, with no installation or project directory.
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const ROWS: &str = r#"[
    {"domain":"quest","width":32,"id":42,"handler":100},
    {"domain":"journal","width":32,"id":42,"handler":101}
]"#;
const KEYS: &str = r#"[{"domain":"quest","source":"dialogue","origin":"observed","name":"open_entry","exact":42}]"#;

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(dir)
        .arg("match-keys")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn exact_ids_are_scoped_and_the_report_is_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("rows.json"), ROWS).unwrap();
    fs::write(root.join("local keys.json"), KEYS).unwrap();
    let args = ["--keys", "local keys.json", "--rows", "rows.json"];
    let result = run(root, &args);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(report["trials"].is_array());
    let hits = report["matches"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0]["outcome"], "exact");
    assert_eq!(hits[0]["name"], "open_entry");
    assert_eq!(hits[0]["handler"], 100);
    assert_eq!(hits[1]["outcome"], "unknown");
    assert!(hits[1]["name"].is_null());
    let absolute = root.join("rows.json");
    let explicit = run(
        root,
        &[
            "--json",
            "--rows",
            absolute.to_str().unwrap(),
            "--keys",
            "local keys.json",
        ],
    );
    assert!(explicit.status.success());
    assert_eq!(result.stdout, explicit.stdout);
    assert_eq!(fs::read_to_string(root.join("rows.json")).unwrap(), ROWS);
    assert_eq!(
        fs::read_to_string(root.join("local keys.json")).unwrap(),
        KEYS
    );
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
}

#[test]
fn invalid_options_and_invalid_or_oversized_arrays_fail_without_a_report() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("rows"), ROWS).unwrap();
    fs::write(root.join("keys"), KEYS).unwrap();
    fs::write(root.join("invalid"), "{}").unwrap();
    // Valid JSON one byte over the limit must fail before decoding.
    let mut large = b"[]".to_vec();
    large.resize(16 * 1024 * 1024 + 1, b' ');
    fs::write(root.join("large"), large).unwrap();
    for args in [
        &["--keys", "keys"][..],
        &["--rows", "rows", "--keys", "keys", "--rows", "rows"],
        &["--rows", "rows", "--keys", "keys", "--out", "forbidden"],
        &["--rows", "rows", "--keys", "invalid"],
        &["--rows", "large", "--keys", "keys"],
        &["--rows", "rows", "--keys", "large"],
    ] {
        let result = run(root, args);
        assert!(!result.status.success(), "{args:?}");
        assert!(result.stdout.is_empty());
        if args.contains(&"large") {
            assert!(String::from_utf8_lossy(&result.stderr).contains("16 MiB"));
        }
    }
    assert!(!root.join("forbidden").exists());
}

#[cfg(unix)]
#[test]
fn symlinks_are_rejected_even_in_parent_directories() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("rows"), ROWS).unwrap();
    fs::write(root.join("keys"), KEYS).unwrap();
    symlink("keys", root.join("linked")).unwrap();
    symlink(".", root.join("linked-dir")).unwrap();
    for input in ["linked", "linked-dir/keys"] {
        let result = run(root, &["--rows", "rows", "--keys", input]);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}
