//! Synthetic, build-scoped metadata delivered through the real CLI.
use std::fs;
use std::process::{Command, Output};

use serde_json::{json, Value};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::testing::call_graph_game;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .unwrap()
}

fn success(output: Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn import_validates_every_source_before_activation_and_survives_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let install = tmp.path().join("game");
    let project = tmp.path().join("project");
    let input = tmp.path().join("input.json");
    fs::create_dir(&install).unwrap();
    let fx = call_graph_game();
    let sha = file_sha256(&fx.file);
    let metadata = b"generated choices";
    fs::write(install.join("main.exe"), &fx.file).unwrap();
    fs::write(install.join("choices.csv"), metadata).unwrap();
    let target = format!("{sha}+0x{:X}", fx.f[0]);
    let mut doc = json!({
        "schema": "sledgehammer.observations/1", "fixture": false, "build": sha,
        "sources": [
            {"id":"d", "kind":"content", "locator":"choices.csv", "sha256":file_sha256(metadata),
             "reader":"sample", "version":"1", "domain":"quest"},
            {"id":"m", "kind":"registration", "locator":"main.exe", "sha256":sha,
             "reader":"sample", "version":"1", "domain":"quest"}
        ],
        "records": [
            {"id":"1", "source":"d", "subject":"choice.7", "predicate":"requests",
             "object":"action.advance", "scope":"quest"},
            {"id":"2", "source":"d", "subject":"action.advance", "predicate":"uses_selector",
             "object":"0x2a", "scope":"quest.u16"},
            {"id":"3", "source":"m", "subject":"0x002A", "predicate":"routes_to",
             "object":target, "scope":"quest.u16"}
        ]
    });
    let out = project.to_str().unwrap();
    let root = install.to_str().unwrap();
    let manifest = || fs::read(project.join("project.json")).unwrap();
    let import = |doc: &Value| {
        fs::write(&input, serde_json::to_vec(doc).unwrap()).unwrap();
        run(&[
            "index",
            root,
            "--out",
            out,
            "--observations",
            input.to_str().unwrap(),
            "--json",
        ])
    };
    let query = |key: &str| run(&["explain", "--project", out, "--query", key, "--json"]);
    let disk_only = || success(run(&["index", root, "--out", out, "--json"]));

    assert_eq!(disk_only()["observations"], 0);
    let baseline = manifest();
    assert!(!query("choice.7").status.success());
    let counts = success(import(&doc));
    assert_eq!(counts["observations"], 3);
    assert!(!counts.to_string().contains("choice"));
    let before = manifest();
    assert_ne!(before, baseline);

    // Changed facts select a new revision while the same module stays cached.
    let mut changed = doc.clone();
    changed["records"][0]["subject"] = json!("choice.updated");
    assert_eq!(success(import(&changed))["decoded"], 0);
    assert_ne!(manifest(), before);
    assert_eq!(success(query("choice.7"))["outcome"], "unknown");
    assert_eq!(success(query("choice.updated"))["outcome"], "handler_only");
    assert_eq!(disk_only()["decoded"], 0);
    assert_eq!(manifest(), baseline);
    assert!(!query("choice.updated").status.success());

    success(import(&doc));
    assert_eq!(manifest(), before);
    assert_eq!(success(query("choice.7"))["handlers"], json!([target]));
    assert_eq!(success(query(&target))["choices"], json!(["choice.7"]));
    doc["records"].as_array_mut().unwrap().reverse();
    assert_eq!(success(import(&doc))["decoded"], 0);
    assert_eq!(manifest(), before);

    // Reject bad documents and stale source claims without replacing the good revision.
    for (key, value) in [
        ("/fixture", json!(true)),
        ("/build", json!("11".repeat(32))),
        ("/sources/0/locator", json!("../choices.csv")),
        ("/records/0/source", json!("missing")),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(key).unwrap() = value;
        assert!(!import(&bad).status.success(), "{key}");
        assert_eq!(manifest(), before);
    }
    fs::write(install.join("choices.csv"), b"new content").unwrap();
    assert!(!import(&doc).status.success());
    assert_eq!(manifest(), before);
    fs::remove_file(input).unwrap();
    fs::rename(&install, tmp.path().join("gone")).unwrap();
    let result = success(query("choice.7"));
    assert_eq!(result["outcome"], "handler_only");
    assert_eq!(result["exportable"], false);

    let current: Value = serde_json::from_slice(&before).unwrap();
    let revision = project
        .join("revisions")
        .join(current["revision"].as_str().unwrap());
    fs::write(revision.join("observations.json"), b"{}").unwrap();
    assert!(!query("choice.7").status.success());
}

#[test]
fn content_only_walkthrough_needs_no_native_registration() {
    let tmp = tempfile::tempdir().unwrap();
    let install = tmp.path().join("input");
    let project = tmp.path().join("project");
    let input = tmp.path().join("facts.json");
    fs::create_dir(&install).unwrap();
    let exe = call_graph_game().file;
    let csv = b"choice.10,action.read_entry,record.entry.7";
    fs::write(install.join("sample.exe"), &exe).unwrap();
    fs::write(install.join("choices.csv"), csv).unwrap();
    let facts = json!({
        "schema": "sledgehammer.observations/1", "fixture": false, "build": file_sha256(&exe),
        "sources": [
            {"id":"dialogue", "kind":"content", "locator":"choices.csv", "sha256":file_sha256(csv),
             "reader":"example", "version":"1", "domain":"quest"}
        ],
        "records": [
            {"id":"r1", "source":"dialogue", "subject":"choice.10", "predicate":"requests",
             "object":"action.read_entry", "scope":"quest"},
            {"id":"r2", "source":"dialogue", "subject":"action.read_entry", "predicate":"content_only",
             "object":"record.entry.7", "scope":"quest"}
        ]
    });
    fs::write(&input, serde_json::to_vec(&facts).unwrap()).unwrap();
    let out = project.to_str().unwrap();
    let summary = success(run(&[
        "index",
        install.to_str().unwrap(),
        "--out",
        out,
        "--observations",
        input.to_str().unwrap(),
        "--json",
    ]));
    assert_eq!(summary["observations"], 2);
    for key in ["choice.10", "record.entry.7"] {
        let result = success(run(&["explain", "--project", out, "--query", key]));
        assert_eq!(result["outcome"], "content_only");
        assert_eq!(result["choices"], json!(["choice.10"]));
        assert_eq!(result["handlers"], json!([]));
        assert_eq!(result["exportable"], false);
    }
}

#[test]
fn content_sources_without_a_sledgehammer_reader_are_fingerprinted_when_named() {
    // Generated stand-ins for the files a FableExt export names. Sledgehammer never
    // parses them; it only checks that each named file still has the stated digest.
    let tmp = tempfile::tempdir().unwrap();
    let install = tmp.path().join("game");
    let input = tmp.path().join("facts.json");
    for dir in ["quest", "loc/en", "db", "other"] {
        fs::create_dir_all(install.join(dir)).unwrap();
    }
    let exe = call_graph_game().file;
    fs::write(install.join("game.exe"), &exe).unwrap();
    let files: [(&str, &[u8]); 4] = [
        ("quest/quest.zip", b"PK generated package"),
        ("loc/en/strings.str", b"LSB2 generated table"),
        ("db/items.slt", b"generated database"),
        ("quest/extra.bxml", b"BXML generated document"),
    ];
    for (path, bytes) in files {
        fs::write(install.join(path), bytes).unwrap();
    }
    fs::write(install.join("other/unnamed.zip"), b"PK never named").unwrap();
    let source = |id: &str, path: &str, bytes: &[u8], member: Option<&str>| {
        let mut s = json!({"id": id, "kind": "content", "locator": path,
            "sha256": file_sha256(bytes), "reader": "fablex.test", "version": "1",
            "domain": "quest"});
        if let Some(m) = member {
            s["member"] = json!(m);
        }
        s
    };
    let facts = json!({
        "schema": "sledgehammer.observations/1.1", "fixture": false, "build": file_sha256(&exe),
        "sources": [
            source("dialogue", files[0].0, files[0].1, Some("dialogue.bxml")),
            source("actions", files[0].0, files[0].1, Some("actions.bxml")),
            source("text", files[1].0, files[1].1, None),
            source("db", files[2].0, files[2].1, None),
            source("extra", files[3].0, files[3].1, None),
        ],
        "records": [
            {"id":"r1", "source":"dialogue", "subject":"choice.10", "predicate":"requests",
             "object":"action.read_entry", "scope":"quest"},
            {"id":"r2", "source":"actions", "subject":"action.read_entry",
             "predicate":"content_only", "object":"record.entry.7", "scope":"quest"},
            {"id":"r3", "source":"text", "subject":"str.read", "predicate":"display_text",
             "object":"Read", "scope":"en"},
            {"id":"r4", "source":"db", "subject":"table.items", "predicate":"slt.column",
             "object":"id", "scope":"quest"},
            {"id":"r5", "source":"extra", "subject":"choice.11", "predicate":"bxml.ancestry",
             "object":"Quest", "scope":"quest"}
        ]
    });
    fs::write(&input, serde_json::to_vec(&facts).unwrap()).unwrap();
    let root = install.to_str().unwrap();
    for command in ["index", "run"] {
        let project = tmp.path().join(command);
        let out = project.to_str().unwrap();
        let summary = success(run(&[
            command,
            root,
            "--out",
            out,
            "--observations",
            input.to_str().unwrap(),
            "--json",
        ]));
        let summary = summary.get("index").unwrap_or(&summary);
        assert_eq!(summary["observations"], 5, "{command}");
        let result = success(run(&["explain", "--project", out, "--query", "choice.10"]));
        assert_eq!(result["outcome"], "content_only", "{command}");
        assert_eq!(result["sources"].as_array().unwrap().len(), 2, "{command}");
        // Files no exchange names are still skipped, not hashed.
        let manifest: Value =
            serde_json::from_slice(&fs::read(project.join("project.json")).unwrap()).unwrap();
        let revision = manifest["revision"].as_str().unwrap();
        let rows = fs::read_to_string(
            project
                .join("revisions")
                .join(revision)
                .join("sources.jsonl"),
        )
        .unwrap();
        let rows: Vec<Value> = rows
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let row = |path: &str| rows.iter().find(|r| r["locator"] == path).unwrap();
        assert_eq!(row("other/unnamed.zip")["status"], "skipped");
        assert!(row("other/unnamed.zip")["sha256"].is_null());
        for (path, _) in files {
            assert_eq!(row(path)["status"], "metadata", "{command} {path}");
        }
    }
    // A stale digest for a named file is refused and nothing is activated.
    fs::write(install.join("loc/en/strings.str"), b"changed").unwrap();
    let project = tmp.path().join("stale");
    let output = run(&[
        "index",
        root,
        "--out",
        project.to_str().unwrap(),
        "--observations",
        input.to_str().unwrap(),
    ]);
    assert!(!output.status.success());
    assert!(!project.join("project.json").exists());
}
