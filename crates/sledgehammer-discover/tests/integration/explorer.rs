//! Generated inputs only. Read the actual file:// payloads, not just summary counts.
use serde_json::{json, Value};
use sledgehammer_discover::{module_index::ModuleIndex, naming::file_sha256};
use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};
use sledgehammer_trace::TraceWriter;
use std::{fs, path::Path, process::Command};

fn isolated(count: u32) -> Vec<u8> {
    let mut table = Vec::new();
    for i in 0..count {
        let rva = section_rva(0) + 8 * i;
        for word in [rva, rva + 1, section_rva(1)] {
            table.extend(word.to_le_bytes());
        }
    }
    PeBuilder::new()
        .section(".text", SCN_CODE, vec![0xc3; 8 * count as usize])
        .section(".rdata", SCN_RDATA, vec![1, 0, 0, 0])
        .data_directory(3, section_rva(2), table.len() as u32)
        .section(".pdata", SCN_RDATA, table)
        .build_file()
}

fn generate(dir: &Path, modules: u32, count: u32) {
    let root = dir.join("private install");
    let rec = dir.join("record");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&rec).unwrap();
    let image = isolated(count);
    fs::write(root.join("demo.exe"), &image).unwrap();
    for i in 1..modules {
        let mut other = image.clone();
        other.extend(i.to_le_bytes());
        fs::write(root.join(format!("module{i}.dll")), other).unwrap();
    }
    let build = file_sha256(&image);
    let mut trace = TraceWriter::new(Vec::new(), 100, &build).unwrap();
    trace
        .window_with_leaf(0, 10, &mut [(0x1000, 2), (0xf000, 3)], &mut [(0xf000, 3)])
        .unwrap();
    trace
        .event(
            50,
            "marker",
            r#"</script><img src="bad" onerror="alert(1)">"#,
        )
        .unwrap();
    let data = trace.finish().unwrap();
    fs::write(rec.join("sample.shtrace"), &data).unwrap();
    fs::write(rec.join("z.shtrace"), data).unwrap();
    let harvest = ModuleIndex::decode(&image).unwrap().harvest;
    fs::write(
        rec.join("harvest-sample.json"),
        serde_json::to_vec(&harvest).unwrap(),
    )
    .unwrap();
    fs::write(root.join("choices.csv"), b"generated").unwrap();
    let facts = json!({
        "schema":"sledgehammer.observations/1","fixture":false,"build":build,
        "sources":[{"id":"d","kind":"content","locator":"choices.csv","sha256":file_sha256(b"generated"),"reader":"example","version":"1","domain":"quest"}],
        "records":(0..40).map(|i| json!({"id":format!("r{i}"),"source":"d","subject":format!("choice.{i:02}"),"predicate":"requests","object":format!("action.do{i}"),"scope":"quest"})).collect::<Vec<_>>()
    });
    fs::write(dir.join("facts.json"), facts.to_string()).unwrap();
}

fn run(dir: &Path, args: &[&str], exit: i32) -> (Value, Vec<Value>) {
    let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .current_dir(dir)
        .args([
            "run",
            "private install",
            "--out",
            "report project",
            "--resume",
            "--json",
        ])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    let report = &result["report"];
    assert!(
        report["manifest"].is_string(),
        "expected a browsable report after run"
    );
    let path = dir.join(report["manifest"].as_str().unwrap());
    let manifest: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let counts = fs::read_to_string(dir.join(report["counts"].as_str().unwrap())).unwrap();
    assert!(!counts.contains(manifest["build"].as_str().unwrap()));
    assert!(!counts.contains("demo.exe") && !counts.contains("choice."));
    let entry = fs::read_to_string(dir.join(report["entry"].as_str().unwrap())).unwrap();
    assert!(entry.contains(
        path.parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
    ));
    let mut rows = Vec::new();
    for page in manifest["pages"].as_array().unwrap() {
        let data = fs::read_to_string(path.parent().unwrap().join(page["file"].as_str().unwrap()))
            .unwrap();
        let batch: Vec<Value> = serde_json::from_str(
            data.trim()
                .strip_prefix("window.receive(")
                .unwrap()
                .strip_suffix(");")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(batch.len(), page["count"]);
        rows.extend(batch);
    }
    assert_eq!(rows.len(), manifest["total"]);
    (manifest, rows)
}

#[test]
fn paired_pilot_is_blinded_scoped_and_replayable() {
    use sledgehammer_discover::catalog::{
        CatalogString, EntryName, Registry, RegistryEntry, RegistryShape, StringUse,
    };
    use sledgehammer_discover::explorer::pilot;
    use sledgehammer_scan::Rva;
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    generate(base, 2, 6);
    let out = base.join("report project");
    let rec = base.join("record");
    let image = isolated(6);
    let mut trace = TraceWriter::new(Vec::new(), 100, &file_sha256(&image)).unwrap();
    let mut hits = [
        (0x1000, 2),
        (0x1008, 1),
        (0x1010, 2),
        (0x1018, 1),
        (0x1020, 1),
    ];
    trace
        .window_with_leaf(0, 10, &mut hits.clone(), &mut hits)
        .unwrap();
    let data = trace.finish().unwrap();
    for name in ["sample.shtrace", "z.shtrace"] {
        fs::write(rec.join(name), &data).unwrap();
    }
    let mut h = ModuleIndex::decode(&image).unwrap().harvest;
    for r in [0x1000, 0x1008] {
        h.catalog.strings.push(CatalogString {
            rva: Rva(r + 0x2000),
            text: format!("audio PrivateSentinel {r}"),
            wide: false,
            uses: vec![StringUse {
                insn: Rva(r),
                function: Some(Rva(r)),
            }],
        });
    }
    h.graph.globals = vec![(0x1000, 0x3000)];
    h.graph.global_writes = h.graph.globals.clone();
    h.graph.calls = vec![(0x1010, 0x1020), (0x1018, 0x1000)];
    h.catalog.registries.push(Registry {
        shape: RegistryShape::CallSites {
            function: Rva(0x1028),
        },
        entries: vec![RegistryEntry {
            name: EntryName::Text("PrivateSentinel Camera".into()),
            target: Rva(0x1020),
        }],
    });
    fs::write(
        rec.join("harvest-sample.json"),
        serde_json::to_vec(&h).unwrap(),
    )
    .unwrap();
    let args = ["--recordings", "record"];
    let (before, _) = run(base, &args, 0);
    let study = pilot::prepare(&out, &rec, 1).unwrap();
    assert_eq!(study, pilot::prepare(&out, &rec, 1).unwrap());
    assert!(pilot::prepare(&out, &rec, 2).is_err());
    assert_eq!(
        study["population"],
        json!({"control":1,"string_write":1,"string":1,"neighbor":1})
    );
    assert!(!study.to_string().contains("PrivateSentinel"));
    assert!(!study.to_string().contains("0x1000"));
    assert!(study["context"].to_string().contains("camera"));
    assert!(!study["direct"].to_string().contains("camera"));
    let answers = study["direct"].as_array().unwrap().iter().map(|s|{
        let claim=s["facts"].as_array().unwrap().len()>1;
        json!({"id":s["id"],"status":if claim {"subsystem_only"}else{"unknown"},
            "label":claim.then_some("Sound suggestion"),"tags":[],"support":if claim {vec!["D2"]}else{vec![]},
            "against":[],"reason":"Limited evidence","alternative":"Diagnostics","next_check":"Check readers"})
    }).collect::<Vec<_>>();
    let results = json!({"schema":"sledgehammer.pilot-results/1","digest":study["digest"],
        "per_group":1,"model":"example","effort":"test","elapsed_seconds":{"direct":5,"context":6},
        "direct":answers,"context":answers});
    let file = base.join("pilot.json");
    fs::write(&file, results.to_string()).unwrap();
    let (manifest, rows) = run(
        base,
        &["--recordings", "record", "--pilot-results", "pilot.json"],
        0,
    );
    assert_eq!(before["coverage"], manifest["coverage"]);
    assert_eq!(manifest["pilot"]["arms"]["direct"]["subsystem_only"], 2);
    assert_eq!(manifest["kinds"]["pilot"], 4);
    assert_eq!(
        rows.iter()
            .filter(|r| !r["detail"]["suggestion"].is_null())
            .count(),
        4
    );
    for r in rows.iter().filter(|r| r["kind"] == "pilot") {
        for fact in r["detail"]["evidence"].as_array().unwrap() {
            for link in fact["links"].as_array().unwrap() {
                assert!(
                    rows.iter()
                        .any(|row| row["module"] == r["module"] && row["key"] == *link),
                    "{link}"
                );
            }
        }
        let f = rows
            .iter()
            .find(|f| f["module"] == r["module"] && f["key"] == r["links"][0])
            .unwrap();
        assert_eq!(f["label"], "Unnamed");
        assert_eq!(f["detail"]["suggestion"]["id"], r["detail"]["id"]);
        assert_eq!(f["links"][0], r["key"]);
    }
    let (warm, again) = run(base, &args, 0);
    assert_eq!(warm["pilot"], manifest["pilot"]);
    assert_eq!(rows, again);
    let entry = out.join("report.html");
    let good = fs::read(&entry).unwrap();
    let cross = study["context"][0]["facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f[1] == "sampling")
        .unwrap();
    for (pointer, bad) in [
        ("/digest", json!("stale")),
        ("/direct/0/support", json!([cross[0]])),
        ("/context/1/id", json!("P01")),
        ("/context/0/support", json!(["D1", "D1"])),
        ("/context/0/status", json!("approved")),
        ("/direct", json!([])),
    ] {
        let mut invalid = results.clone();
        *invalid.pointer_mut(pointer).unwrap() = bad;
        fs::write(&file, invalid.to_string()).unwrap();
        let failure = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
            .current_dir(base)
            .args([
                "run",
                "private install",
                "--out",
                "report project",
                "--resume",
                "--recordings",
                "record",
                "--pilot-results",
                "pilot.json",
            ])
            .output()
            .unwrap();
        assert!(
            !failure.status.success() && String::from_utf8_lossy(&failure.stderr).contains("pilot"),
            "{failure:?}"
        );
        assert_eq!(fs::read(&entry).unwrap(), good);
    }
    let (disk, _) = run(base, &[], 0);
    assert!(disk["pilot"].is_null());
    let (different, _) = run(
        base,
        &["--recordings", "record", "--observations", "facts.json"],
        0,
    );
    assert!(different["pilot"].is_null());
}

#[test]
fn isolated_disk_candidates_and_full_refresh() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    generate(base, 1, 3);
    let (disk, rows) = run(base, &[], 0);
    assert_eq!(disk["kinds"]["function"], 3);
    assert!(rows
        .iter()
        .filter(|r| r["kind"] == "function")
        .all(|r| r["status"].as_str().unwrap().contains("unnamed")));
    let args = ["--recordings", "record", "--observations", "facts.json"];
    let (full, rows) = run(base, &args, 0);
    assert_eq!(
        full["investigation"]["discovery"]["verdict"],
        "insufficient_evidence"
    );
    assert_eq!(full["investigation"]["discovery"]["eligible_sessions"], 1);
    assert_eq!(full["coverage"]["disk"], 3);
    assert_eq!(full["coverage"]["union"], 4);
    assert_eq!(full["import"]["sessions"]["verified"], 1);
    assert_eq!(full["import"]["harvests"]["paired"], 1);
    assert_eq!(full["kinds"]["review"], 40);
    assert_eq!(full["coverage"]["stack"], 2);
    assert_eq!(full["coverage"]["leaf"], 1);
    assert_eq!(full["coverage"]["samples"], 10);
    assert_eq!(full["coverage"]["overlap"]["trace-only"], 1);
    assert!(rows
        .iter()
        .any(|r| r["kind"] == "review" && r["label"] == "choice.39"));
    assert!(rows
        .iter()
        .any(|r| r["kind"] == "function" && r["status"].as_str().unwrap().contains("trace-only")));
    let (warm, again) = run(base, &args, 0);
    assert_eq!(warm["run"]["index"]["decoded"], 0);
    assert_eq!(rows, again);
    let (failed, rows) = run(
        base,
        &["--recordings", "missing", "--observations", "facts.json"],
        2,
    );
    assert_eq!(failed["mode"], "Disk only");
    assert!(failed["warning"].is_string() && failed["import"].is_null());
    assert!(failed["saved"].as_str().unwrap().contains("matches"));
    assert!(rows.iter().all(|r| r["source"] != "trace"));
}

#[test]
fn cancelled_or_stale_snapshot_does_not_replace_the_last_report() {
    use sledgehammer_discover::{
        explorer::{publish, Inputs},
        project, recordings,
    };
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    generate(base, 1, 25);
    run(base, &[], 0);
    let out = base.join("report project");
    let entry = out.join("report.html");
    let before = fs::read(&entry).unwrap();
    let disk = project::run(
        &base.join("private install"),
        &out,
        &project::IndexOptions::default(),
        true,
        false,
        false,
    )
    .unwrap();
    let data = recordings::analyze(Some(&out), &base.join("record"), None).unwrap();
    let inputs = || Inputs {
        run: &disk,
        recordings: Some(Ok(&data)),
        pilot_results: None,
        comparison: None,
        differential: None,
        investigator: None,
        import_ms: 0,
        reviewed: None,
        reserve: 0,
    };
    let checks = std::cell::Cell::new(0);
    assert!(publish(&out, inputs(), || {
        checks.set(checks.get() + 1);
        checks.get() > 12
    })
    .err()
    .unwrap()
    .contains("cancelled"));
    assert_eq!(fs::read(&entry).unwrap(), before);
    fs::write(out.join("recordings/sessions.jsonl"), b"changed").unwrap();
    assert!(publish(&out, inputs(), || false)
        .err()
        .unwrap()
        .contains("digest"));
    assert_eq!(fs::read(&entry).unwrap(), before);
    let (stale, _) = run(base, &[], 0);
    assert!(stale["saved"].as_str().unwrap().contains("Stale"));
    assert!(stale["coverage"]["stack"].is_null());
    assert_eq!(fs::read_dir(out.join("reports")).unwrap().count(), 2);
}

#[test]
fn missing_harvest_and_mismatched_build_are_distinct() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    generate(base, 1, 3);
    fs::remove_file(base.join("record/harvest-sample.json")).unwrap();
    let flags = ["--recordings", "record"];
    let (unpaired, _) = run(base, &flags, 0);
    assert!(unpaired["coverage"]["harvest"].is_null());
    assert_eq!(unpaired["coverage"]["verified_sessions"], 1);
    fs::write(base.join("private install/demo.exe"), isolated(4)).unwrap();
    let (newer, _) = run(base, &flags, 2);
    assert_ne!(newer["build"], unpaired["build"]);
    assert_eq!(newer["mode"], "Disk only");
    assert!(newer["reasons"]["other_build"].as_u64().unwrap() > 0);
    assert!(newer["coverage"]["sampled"].is_null());
    assert_eq!(newer["coverage"]["union"], 4);
}

#[test]
fn catalog_includes_named_starts_and_compact_relationships() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("private install");
    fs::create_dir(&root).unwrap();
    let image = sledgehammer_scan::testing::call_graph_game();
    fs::write(root.join("sample.exe"), image.file).unwrap();
    let (manifest, rows) = run(tmp.path(), &[], 0);
    for kind in [
        "function",
        "class",
        "vtable",
        "registration",
        "string",
        "call",
        "global",
    ] {
        assert!(manifest["kinds"][kind].as_u64().unwrap() > 0);
    }
    assert!(rows
        .iter()
        .any(|r| r["kind"] == "function" && r["label"] == "NATIVE_0"));
    assert!(rows.contains(&json!([image.f[8], image.f[0]])));
    assert!(rows
        .iter()
        .any(|r| r.is_array() && r[0] == image.f[10] && r[1] == image.global && r[2].is_boolean()));
}

#[test]
#[ignore = "manual six-figure browser fixture in a new, private directory"]
fn large_browser_fixture() {
    let path = std::env::var_os("SLEDGEHAMMER_DEMO_DIR").unwrap();
    fs::create_dir(&path).unwrap();
    generate(Path::new(&path), 21, 5000);
}
