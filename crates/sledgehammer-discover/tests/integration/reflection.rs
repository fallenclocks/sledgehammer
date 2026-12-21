//! Phase P3.2 tests: fail-closed reflection metadata reader, SHA-256 provenance,
//! path/bound/duplicate validation, object-graph reconciliation (`Matched`,
//! `Unexercised`, `Conflict`, `DiscoveredOnly`), and CLI `read-reflection` / `object-graph --reflection`.

use std::fs;
use std::process::Command;

use sledgehammer_discover::ghidra::embedded_exporter_sha256;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::object_graph::{analyze, ObjectGraphOptions, ObjectGraphReport};
use sledgehammer_discover::project::{index, IndexOptions, Project};
use sledgehammer_discover::reflection::{
    read_reflection, reconcile_with_object_graph, JsonLinesReflection, ReconciliationStatus,
    ReflectionField, ReflectionReader, ReflectionSchema, RECONCILIATION_SCHEMA, REFLECTION_SCHEMA,
};
use sledgehammer_discover::structure_v2::{
    AccessKind, BatchSettings, FunctionHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind,
    SiteHypothesis, StructureBatch, ValueKind, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_scan::mock_world::MockWorld;
use sledgehammer_scan::testing::{section_rva, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::PeImage;

fn run_cli(args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_sledgehammer-discover"))
        .args(args)
        .output()
        .expect("binary runs");
    let combined =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    (out.status.code().unwrap_or(-1), combined)
}

#[test]
fn read_reflection_enforces_provenance_bounds_and_fail_closed_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    fs::create_dir_all(root.join("data")).unwrap();

    let world = MockWorld::new(0, 0);
    let exe_bytes = world.image_file();
    let exe_sha = file_sha256(&exe_bytes);
    fs::write(root.join("main.exe"), &exe_bytes).unwrap();

    let locator = "data/reflection.jsonl";
    let refl_path = root.join(locator);
    let row_pos = r#"{"class_name":".?AVActor@game@@","field_name":"position_x","offset":16,"size":4,"type_tag":"f32"}"#;
    let row_hp = r#"{"class_name":"Character","field_name":"health","offset":304,"size":4,"type_tag":"f32"}"#;
    let row_gold = r#"{"class_name":"game::PlayerCharacter","field_name":"gold","offset":416,"size":4,"type_tag":"i32"}"#;
    let raw_jsonl = format!("{row_pos}\r\n{row_hp}\n{row_pos}\n{row_gold}\n");
    let expected_sha = file_sha256(raw_jsonl.as_bytes());
    fs::write(&refl_path, &raw_jsonl).unwrap();

    // Conflicting duplicate (same class_name + field_name with different offset)
    fs::write(
        root.join("data/conflict.jsonl"),
        format!(
            "{row_pos}\n{}\n",
            r#"{"class_name":".?AVActor@game@@","field_name":"position_x","offset":20,"size":4,"type_tag":"f32"}"#
        ),
    )
    .unwrap();
    // Oversized offset (> MAX_FIELD_OFFSET = 0x10_0000)
    fs::write(
        root.join("data/huge_offset.jsonl"),
        r#"{"class_name":"Actor","field_name":"bad","offset":1048577,"size":4,"type_tag":"u32"}"#,
    )
    .unwrap();
    // Invalid size 0 and > 4096
    fs::write(
        root.join("data/zero_size.jsonl"),
        r#"{"class_name":"Actor","field_name":"bad","offset":16,"size":0,"type_tag":"u32"}"#,
    )
    .unwrap();
    fs::write(
        root.join("data/huge_size.jsonl"),
        r#"{"class_name":"Actor","field_name":"bad","offset":16,"size":4097,"type_tag":"u32"}"#,
    )
    .unwrap();
    // Empty file and non-.jsonl extension
    fs::write(root.join("data/empty.jsonl"), "").unwrap();
    fs::write(root.join("data/wrong.json"), row_pos).unwrap();

    index(&root, &out, &IndexOptions::default()).unwrap();
    let project = Project::open(&out).unwrap();

    let schema =
        read_reflection(&root, &project, locator, "gameplay", &JsonLinesReflection).unwrap();
    assert_eq!(schema.schema, REFLECTION_SCHEMA);
    assert_eq!(schema.build, exe_sha);
    assert!(!schema.verified);
    assert_eq!(schema.source.locator, locator);
    assert_eq!(schema.source.sha256, expected_sha);
    assert_eq!(schema.source.reader, "reflection-jsonl");
    assert_eq!(schema.source.version, "1");
    assert_eq!(schema.source.domain, "gameplay");
    // Identical duplicate `row_pos` collapsed cleanly to 3 unique declarations.
    assert_eq!(schema.fields.len(), 3);

    // Path traversal, backslash, drive letter, missing file, wrong extension rejected.
    for bad_path in [
        "../reflection.jsonl",
        "data/../reflection.jsonl",
        "data\\reflection.jsonl",
        "C:reflection.jsonl",
        "data/missing.jsonl",
        "data/wrong.json",
        "main.exe",
    ] {
        assert!(
            read_reflection(&root, &project, bad_path, "gameplay", &JsonLinesReflection).is_err(),
            "expected failure for path '{bad_path}'"
        );
    }

    // Fail-closed declarations rejected.
    for (bad_loc, expected_substr) in [
        ("data/conflict.jsonl", "conflicting duplicate"),
        ("data/huge_offset.jsonl", "MAX_FIELD_OFFSET"),
        ("data/zero_size.jsonl", "size"),
        ("data/huge_size.jsonl", "size"),
        ("data/empty.jsonl", "no reflection"),
    ] {
        let err = read_reflection(&root, &project, bad_loc, "gameplay", &JsonLinesReflection)
            .unwrap_err();
        assert!(
            err.contains(expected_substr),
            "expected '{expected_substr}' in '{err}'"
        );
    }

    // Tamper the indexed reflection file -> SHA-256 check fails closed.
    fs::write(&refl_path, format!("{row_pos}\n")).unwrap();
    let err =
        read_reflection(&root, &project, locator, "gameplay", &JsonLinesReflection).unwrap_err();
    assert!(err.contains("changed since indexing"), "{err}");

    // Strict JSON Lines decoder rejects arrays, blank lines, unknown fields, duplicate keys, BOM, non-UTF8.
    for bad_line in [
        "",
        "\"scalar\"",
        r#"["Actor","x",16,4,"f32"]"#,
        r#"{"class_name":"Actor","field_name":"x","offset":16,"size":4,"type_tag":"f32","extra":1}"#,
        r#"{"class_name":"Actor","class_name":"Other","field_name":"x","offset":16,"size":4,"type_tag":"f32"}"#,
    ] {
        let payload = format!("{row_pos}\n{bad_line}\n");
        let err = JsonLinesReflection
            .decode(payload.as_bytes(), &mut |_| Ok(()))
            .unwrap_err();
        assert!(err.contains("line 2"), "{err}");
    }
    assert!(JsonLinesReflection
        .decode(b"\n", &mut |_| Ok(()))
        .unwrap_err()
        .contains("line 1"));
    assert!(JsonLinesReflection
        .decode(b"\xEF\xBB\xBF{}", &mut |_| Ok(()))
        .is_err());
    assert!(JsonLinesReflection
        .decode(&[0xff, 0xfe], &mut |_| Ok(()))
        .is_err());
}

#[test]
fn reconcile_with_object_graph_covers_all_four_buckets_and_cli_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let proj_dir = tmp.path().join("project");
    fs::create_dir_all(root.join("data")).unwrap();

    let world = MockWorld::new(0, 0);
    let exe_bytes = world.image_file();
    let build = file_sha256(&exe_bytes);
    fs::write(root.join("main.exe"), &exe_bytes).unwrap();

    // Reflection declarations covering:
    // 1. Decorated `.?AVActor@game@@` position_x (+0x10, 4B) -> Matched
    // 2. Simple name `Character` health (+0x130, 8B) vs P-Code width 4 -> Conflict
    // 3. `Character` max_health (+0x134, 4B) -> Unexercised (absent from P-Code batch)
    // 4. `Inventory` count (+0x08, 4B) -> Matched
    // 5. `game::PlayerCharacter` stamina (+0x200, 4B) -> Unexercised
    // Plus P-Code `game::Actor` accesses +0x18 (8B) which is absent from reflection -> DiscoveredOnly!
    let jsonl = [
        r#"{"class_name":".?AVActor@game@@","field_name":"position_x","offset":16,"size":4,"type_tag":"f32"}"#,
        r#"{"class_name":"Character","field_name":"health","offset":304,"size":8,"type_tag":"f64"}"#,
        r#"{"class_name":"Character","field_name":"max_health","offset":308,"size":4,"type_tag":"f32"}"#,
        r#"{"class_name":"Inventory","field_name":"count","offset":8,"size":4,"type_tag":"u32"}"#,
        r#"{"class_name":"game::PlayerCharacter","field_name":"stamina","offset":512,"size":4,"type_tag":"f32"}"#,
    ]
    .join("\n")
        + "\n";
    fs::write(root.join("data/fields.jsonl"), jsonl).unwrap();

    index(&root, &proj_dir, &IndexOptions::default()).unwrap();
    let project = Project::open(&proj_dir).unwrap();
    let refl = read_reflection(
        &root,
        &project,
        "data/fields.jsonl",
        "engine",
        &JsonLinesReflection,
    )
    .unwrap();

    let image = PeImage::from_file_bytes(&exe_bytes).unwrap();
    let text_rva = section_rva(0);
    // MockWorld RVAs: get_pos = text_rva + 0x140, apply_damage = text_rva + 0x280,
    // get_count = text_rva + 0x380, inv_dtor = text_rva + 0x3C0.
    let get_pos = text_rva + 0x140;
    let apply_damage = text_rva + 0x280;
    let get_count = text_rva + 0x380;
    let inv_dtor = text_rva + 0x3C0;

    let batch = StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build,
        image_base: DEFAULT_IMAGE_BASE,
        provider: "ghidra.pcode".to_owned(),
        tool_version: "12.2".to_owned(),
        jdk_version: "25.0.5.1+2".to_owned(),
        exporter_sha256: embedded_exporter_sha256(),
        settings: BatchSettings {
            decompile_timeout_secs: 30,
            max_functions: 256,
            analysis_mode: "targeted".to_owned(),
            simplify_style: "decompile".to_owned(),
            c_output: false,
        },
        functions: vec![
            FunctionHypothesis {
                entry_rva: get_pos,
                status: FunctionStatus::Ok,
                reason: None,
                decompile_ms: Some(2),
                sites: vec![
                    SiteHypothesis {
                        site_rva: get_pos,
                        access: AccessKind::Read,
                        width: 4,
                        value_kind: ValueKind::Float,
                        owner: OwnerHypothesis {
                            kind: OwnerKind::Param,
                            index: Some(0),
                            global_rva: None,
                            type_name: None,
                            evidence: "decompiler_param".to_owned(),
                        },
                        deref_path: vec![],
                        offset: 0x10,
                        indexed: false,
                        alternatives: vec![],
                        limitations: vec![],
                    },
                    // DiscoveredOnly field on Actor (+0x18)
                    SiteHypothesis {
                        site_rva: get_pos + 1,
                        access: AccessKind::Read,
                        width: 8,
                        value_kind: ValueKind::Pointer,
                        owner: OwnerHypothesis {
                            kind: OwnerKind::Param,
                            index: Some(0),
                            global_rva: None,
                            type_name: None,
                            evidence: "decompiler_param".to_owned(),
                        },
                        deref_path: vec![],
                        offset: 0x18,
                        indexed: false,
                        alternatives: vec![],
                        limitations: vec![],
                    },
                ],
                calls: vec![],
                signature: None,
                limitations: vec![],
            },
            FunctionHypothesis {
                entry_rva: apply_damage,
                status: FunctionStatus::Ok,
                reason: None,
                decompile_ms: Some(2),
                sites: vec![SiteHypothesis {
                    site_rva: apply_damage,
                    access: AccessKind::Write,
                    width: 4,
                    value_kind: ValueKind::Float,
                    owner: OwnerHypothesis {
                        kind: OwnerKind::Param,
                        index: Some(0),
                        global_rva: None,
                        type_name: None,
                        evidence: "decompiler_param".to_owned(),
                    },
                    deref_path: vec![],
                    offset: 0x130,
                    indexed: false,
                    alternatives: vec![],
                    limitations: vec![],
                }],
                calls: vec![],
                signature: None,
                limitations: vec![],
            },
            FunctionHypothesis {
                entry_rva: inv_dtor,
                status: FunctionStatus::Ok,
                reason: None,
                decompile_ms: Some(2),
                sites: vec![SiteHypothesis {
                    site_rva: inv_dtor,
                    access: AccessKind::Read,
                    width: 4,
                    value_kind: ValueKind::Int,
                    owner: OwnerHypothesis {
                        kind: OwnerKind::Param,
                        index: Some(0),
                        global_rva: None,
                        type_name: None,
                        evidence: "decompiler_param".to_owned(),
                    },
                    deref_path: vec![],
                    offset: 0x08,
                    indexed: false,
                    alternatives: vec![],
                    limitations: vec![],
                }],
                calls: vec![],
                signature: None,
                limitations: vec![],
            },
        ],
    };
    let _ = get_count;

    let graph = analyze(Some(&image), None, &batch, &ObjectGraphOptions::default()).unwrap();
    let rec = reconcile_with_object_graph(&refl, &graph);

    assert_eq!(rec.schema, RECONCILIATION_SCHEMA);
    assert!(!rec.verified);
    assert!(!rec.promotes_to_mutation_verified);
    assert_eq!(rec.counts.matched, 2);
    assert_eq!(rec.counts.unexercised, 2);
    assert_eq!(rec.counts.conflict, 1);
    assert_eq!(rec.counts.discovered_only, 1);

    let find_entry = |cls: &str, off: i64| {
        rec.entries
            .iter()
            .find(|e| e.class_name == cls && e.offset == off)
            .unwrap()
    };

    let actor_pos = find_entry("game::Actor", 0x10);
    assert_eq!(actor_pos.status, ReconciliationStatus::Matched);
    assert!(!actor_pos.verified);
    assert!(actor_pos
        .provenance
        .starts_with("reflection+pcode_static_unverified"));

    let actor_extra = find_entry("game::Actor", 0x18);
    assert_eq!(actor_extra.status, ReconciliationStatus::DiscoveredOnly);
    assert_eq!(actor_extra.provenance, "pcode_static_only");

    let char_health = find_entry("game::Character", 0x130);
    assert_eq!(char_health.status, ReconciliationStatus::Conflict);

    let char_max = find_entry("game::Character", 0x134);
    assert_eq!(char_max.status, ReconciliationStatus::Unexercised);

    let player_stamina = find_entry("game::PlayerCharacter", 0x200);
    assert_eq!(player_stamina.status, ReconciliationStatus::Unexercised);

    let inv_count = find_entry("Inventory", 0x08);
    assert_eq!(inv_count.status, ReconciliationStatus::Matched);

    // CLI roundtrip for `read-reflection` and `object-graph --reflection`.
    let refl_json_path = tmp.path().join("reflection.json");
    let exe_file = root.join("main.exe");
    let structure_file = tmp.path().join("structure_v2.json");
    fs::write(&structure_file, serde_json::to_vec(&batch).unwrap()).unwrap();

    let (code, stdout) = run_cli(&[
        "read-reflection",
        root.to_str().unwrap(),
        "--project",
        proj_dir.to_str().unwrap(),
        "--source",
        "data/fields.jsonl",
        "--domain",
        "engine",
        "--reader",
        "reflection-jsonl",
        "--out",
        refl_json_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{stdout}");
    let cli_refl = ReflectionSchema::parse(stdout.as_bytes()).unwrap();
    assert_eq!(cli_refl, refl);
    let saved_refl = ReflectionSchema::parse(&fs::read(&refl_json_path).unwrap()).unwrap();
    assert_eq!(saved_refl, refl);

    let graph_out_path = tmp.path().join("graph_with_refl.json");
    let (code, stdout) = run_cli(&[
        "object-graph",
        "--structure",
        structure_file.to_str().unwrap(),
        "--exe",
        exe_file.to_str().unwrap(),
        "--reflection",
        refl_json_path.to_str().unwrap(),
        "--out",
        graph_out_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0, "{stdout}");
    let cli_graph: ObjectGraphReport = serde_json::from_str(&stdout).unwrap();
    let saved_graph: ObjectGraphReport =
        serde_json::from_slice(&fs::read(&graph_out_path).unwrap()).unwrap();
    assert_eq!(cli_graph, saved_graph);
    let cli_rec = cli_graph.reconciliation.as_ref().unwrap();
    assert_eq!(cli_rec.counts, rec.counts);
    assert!(!cli_rec.promotes_to_mutation_verified);

    // Schema validation rejects invalid evidence_class and post-trim duplicate conflicts.
    let mut bad_ev = refl.clone();
    bad_ev.evidence_class = "mutation_verified".to_owned();
    assert!(ReflectionSchema::parse(&serde_json::to_vec(&bad_ev).unwrap()).is_err());

    let mut untrimmed_dup = refl.clone();
    untrimmed_dup.fields.push(ReflectionField {
        class_name: " Inventory ".to_owned(),
        field_name: " count ".to_owned(),
        offset: 12,
        size: 4,
        type_tag: "u32".to_owned(),
    });
    assert!(ReflectionSchema::parse(&serde_json::to_vec(&untrimmed_dup).unwrap()).is_err());

    // Faulty custom reader swallowing an emit error cannot publish a partial schema.
    struct SwallowingReader;
    impl ReflectionReader for SwallowingReader {
        fn identity(&self) -> (&'static str, &'static str) {
            ("swallow", "1")
        }
        fn extension(&self) -> &'static str {
            "jsonl"
        }
        fn decode(
            &self,
            _bytes: &[u8],
            emit: &mut dyn FnMut(ReflectionField) -> Result<(), String>,
        ) -> Result<(), String> {
            let _ = emit(ReflectionField {
                class_name: "Inventory".to_owned(),
                field_name: "count".to_owned(),
                offset: 8,
                size: 4,
                type_tag: "u32".to_owned(),
            });
            let _ = emit(ReflectionField {
                class_name: "Inventory".to_owned(),
                field_name: "bad".to_owned(),
                offset: 8,
                size: 0,
                type_tag: "u32".to_owned(),
            });
            Ok(())
        }
    }
    let err = read_reflection(
        &root,
        &project,
        "data/fields.jsonl",
        "engine",
        &SwallowingReader,
    )
    .unwrap_err();
    assert!(err.contains("size"), "{err}");

    // Unknown reader exits 1.
    assert_eq!(
        run_cli(&[
            "read-reflection",
            root.to_str().unwrap(),
            "--project",
            proj_dir.to_str().unwrap(),
            "--source",
            "data/fields.jsonl",
            "--domain",
            "engine",
            "--reader",
            "unknown-reader",
        ])
        .0,
        1
    );
}
