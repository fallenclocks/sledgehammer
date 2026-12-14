//! Phase P4.4 tests: read-only agent-assisted conflict triage, struct diff
//! inspection, and object-graph inspection in `sledgehammer-mcp --research-only`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use sledgehammer_discover::bindings::AbiType;
use sledgehammer_discover::explorer::{publish, Inputs};
use sledgehammer_discover::ghidra::embedded_exporter_sha256;
use sledgehammer_discover::module_index::ModuleIndex;
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_discover::object_graph::{
    analyze, ObjectGraphOptions, ObjectGraphReport, OBJECT_GRAPH_SCHEMA,
};
use sledgehammer_discover::patch::{
    patch, PatchOptions, PatchReport, PatchStatus, PATCH_REPORT_SCHEMA,
};
use sledgehammer_discover::project;
use sledgehammer_discover::recordings;
use sledgehammer_discover::reflection::{
    ReconciliationCounts, ReconciliationReport, ReflectionSource, RECONCILIATION_SCHEMA,
};
use sledgehammer_discover::regen::{regenerate, NewBuild};
use sledgehammer_discover::struct_diff::{
    diff_builds, BuildInputs, DiffBucket, DiffOptions, StructDiffReport, STRUCT_DIFF_SCHEMA,
};
use sledgehammer_discover::structure_v2::{
    AccessKind, AlternativeHypothesis, ArgFlowHypothesis, BatchSettings, CallHypothesis,
    FunctionHypothesis, FunctionSignatureHypothesis, FunctionStatus, OwnerHypothesis, OwnerKind,
    ParamSignature, SiteHypothesis, StructureBatch, ValueKind, STRUCTURE_V2_SCHEMA,
};
use sledgehammer_mcp::research::Research;
use sledgehammer_scan::rtti::{RttiClass, RttiVtable};
use sledgehammer_scan::testing::{patch_pair, PatchPair, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::{PeImage, Rva};
use sledgehammer_trace::TraceWriter;

struct TriageFixtures {
    _tmp: tempfile::TempDir,
    project_dir: PathBuf,
    recordings_dir: PathBuf,
    comparison_path: PathBuf,
    patch_report_path: PathBuf,
    struct_diff_path: PathBuf,
    object_graph_path: PathBuf,
    build: String,
    pair: PatchPair,
    patch_report: PatchReport,
    struct_diff: StructDiffReport,
    object_graph: ObjectGraphReport,
}

fn rva_of(list: &[(&'static str, u32)], name: &str) -> u32 {
    list.iter().find(|(n, _)| *n == name).unwrap().1
}

fn param_owner(index: u32, type_name: Option<&str>) -> OwnerHypothesis {
    OwnerHypothesis {
        kind: OwnerKind::Param,
        index: Some(index),
        global_rva: None,
        type_name: type_name.map(str::to_owned),
        evidence: "decompiler_param".to_owned(),
    }
}

fn site(
    site_rva: u32,
    access: AccessKind,
    width: u32,
    value_kind: ValueKind,
    owner: OwnerHypothesis,
    offset: i64,
) -> SiteHypothesis {
    SiteHypothesis {
        site_rva,
        access,
        width,
        value_kind,
        owner,
        deref_path: Vec::new(),
        offset,
        indexed: false,
        alternatives: Vec::new(),
        limitations: Vec::new(),
    }
}

fn ok_fn(
    entry_rva: u32,
    sites: Vec<SiteHypothesis>,
    calls: Vec<CallHypothesis>,
    param_count: u32,
    ret_kind: &str,
) -> FunctionHypothesis {
    let mutates = sites
        .iter()
        .any(|s| matches!(s.access, AccessKind::Write | AccessKind::ReadWrite));
    FunctionHypothesis {
        entry_rva,
        status: FunctionStatus::Ok,
        reason: None,
        decompile_ms: Some(10),
        sites,
        calls,
        signature: Some(FunctionSignatureHypothesis {
            calling_convention: "__fastcall".to_owned(),
            param_count,
            params: (0..param_count)
                .map(|i| ParamSignature {
                    index: i,
                    storage: match i {
                        0 => "RCX",
                        1 => "RDX",
                        2 => "R8",
                        _ => "R9",
                    }
                    .to_owned(),
                    size: 8,
                    kind: "pointer".to_owned(),
                })
                .collect(),
            return_storage: if ret_kind == "void" { "void" } else { "RAX" }.to_owned(),
            return_size: if ret_kind == "void" { 0 } else { 4 },
            return_kind: ret_kind.to_owned(),
            mutates_memory: mutates,
        }),
        limitations: Vec::new(),
    }
}

fn batch_for(build: &str, functions: Vec<FunctionHypothesis>) -> StructureBatch {
    StructureBatch {
        schema: STRUCTURE_V2_SCHEMA.to_owned(),
        build: build.to_owned(),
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
        functions,
    }
}

fn build_fixtures() -> TriageFixtures {
    let pair = patch_pair();
    let old_sha = file_sha256(&pair.old);
    let new_sha = file_sha256(&pair.new);
    let old_img = PeImage::from_file_bytes(&pair.old).unwrap();
    let new_img = PeImage::from_file_bytes(&pair.new).unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let project_dir = tmp.path().join("project");
    let recordings_dir = tmp.path().join("sessions");
    let comparison_path = tmp.path().join("comparison.json");
    let patch_report_path = tmp.path().join("patch_report.json");
    let struct_diff_path = tmp.path().join("struct_diff.json");
    let object_graph_path = tmp.path().join("object_graph.json");

    fs::create_dir(&root).unwrap();
    fs::create_dir(&recordings_dir).unwrap();
    fs::write(root.join("game.exe"), &pair.new).unwrap();

    let new_alpha = rva_of(&pair.new_rvas, "game.alpha");
    let new_beta = rva_of(&pair.new_rvas, "game.beta");
    let new_gamma = rva_of(&pair.new_rvas, "game.gamma");
    let new_zeta = rva_of(&pair.new_rvas, "game.zeta");
    let new_global = rva_of(&pair.new_rvas, "game.global");

    let old_alpha = rva_of(&pair.old_rvas, "game.alpha");
    let old_beta = rva_of(&pair.old_rvas, "game.beta");
    let old_gamma = rva_of(&pair.old_rvas, "game.gamma");
    let old_delta = rva_of(&pair.old_rvas, "game.delta");

    // Two distinct recording sessions + a harvest so investigation::query works.
    let mut trace_ids = Vec::new();
    for (i, rva) in [new_alpha, new_beta].into_iter().enumerate() {
        let mut writer = TraceWriter::new(Vec::new(), 100, &new_sha).unwrap();
        let mut hits = [(rva, 1), (new_gamma, 1)];
        writer
            .window_with_leaf(0, 3, &mut hits.clone(), &mut hits)
            .unwrap();
        let data = writer.finish().unwrap();
        trace_ids.push(file_sha256(&data));
        fs::write(recordings_dir.join(format!("{i}.shtrace")), data).unwrap();
    }
    let base_harvest = ModuleIndex::decode(&pair.new).unwrap().harvest;
    fs::write(
        recordings_dir.join("harvest-0.json"),
        serde_json::to_vec(&base_harvest).unwrap(),
    )
    .unwrap();

    let run = project::run(
        &root,
        &project_dir,
        &project::IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();
    let rec_data = recordings::analyze(Some(&project_dir), &recordings_dir, None).unwrap();
    publish(
        &project_dir,
        Inputs {
            run: &run,
            recordings: Some(Ok(&rec_data)),
            pilot_results: None,
            comparison: None,
            differential: None,
            investigator: None,
            import_ms: 0,
            reviewed: None,
            reserve: 0,
        },
        || false,
    )
    .unwrap();

    fs::write(
        &comparison_path,
        json!({
            "schema": 1,
            "exe_sha256": new_sha,
            "candidate_rva": new_alpha,
            "rival_rva": new_beta,
            "criteria": {
                "before_ms": 100,
                "after_ms": 100,
                "min_per_role": 5,
                "min_score": 0.5,
                "min_margin": 0.2
            },
            "train": [trace_ids[0]],
            "test": [trace_ids[1]],
            "labels": []
        })
        .to_string(),
    )
    .unwrap();

    // 1. PatchReport via real regenerate + patch (keeps Suspect/NeedsReview items).
    let (baseline_table, reg_report) = regenerate(
        &pair.table,
        &NewBuild {
            exe_sha256: old_sha.clone(),
            exe_version: "1.0.0.0".to_owned(),
            steam_build_id: Some(100),
        },
        &old_img,
    )
    .unwrap();
    assert!(!reg_report.has_broken());
    let (_, patch_report) = patch(
        &baseline_table,
        &NewBuild {
            exe_sha256: new_sha.clone(),
            exe_version: "1.0.1.0".to_owned(),
            steam_build_id: Some(200),
        },
        &new_img,
        Some(&old_img),
        &PatchOptions::default(),
    )
    .unwrap();
    assert_eq!(patch_report.schema, PATCH_REPORT_SCHEMA);
    assert!(patch_report.needs_attention >= 4);
    fs::write(
        &patch_report_path,
        serde_json::to_vec(&patch_report).unwrap(),
    )
    .unwrap();

    // 2. StructDiffReport covering Changed, CorroboratedStaticUnverified,
    //    AmbiguousConflicting, UnknownUnavailable, and IndependentlyReviewed.
    let old_batch = batch_for(
        &old_sha,
        vec![
            ok_fn(
                old_alpha,
                vec![
                    site(
                        old_alpha + 4,
                        AccessKind::Read,
                        4,
                        ValueKind::Int,
                        param_owner(0, Some("Actor")),
                        0x10,
                    ),
                    site(
                        old_alpha + 8,
                        AccessKind::Write,
                        4,
                        ValueKind::Float,
                        param_owner(0, Some("Actor")),
                        0x74,
                    ),
                ],
                Vec::new(),
                2,
                "int",
            ),
            ok_fn(
                old_beta,
                vec![site(
                    old_beta + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("World")),
                    0x20,
                )],
                Vec::new(),
                1,
                "void",
            ),
            ok_fn(
                old_gamma,
                vec![site(
                    old_gamma + 4,
                    AccessKind::Read,
                    8,
                    ValueKind::Pointer,
                    param_owner(0, Some("World")),
                    0x08,
                )],
                Vec::new(),
                1,
                "void",
            ),
            ok_fn(old_delta, Vec::new(), Vec::new(), 1, "void"),
        ],
    );

    let mut ambig_site = site(
        new_alpha + 12,
        AccessKind::Read,
        4,
        ValueKind::Int,
        param_owner(0, Some("Actor")),
        0x30,
    );
    ambig_site.alternatives.push(AlternativeHypothesis {
        owner: param_owner(0, Some("Actor")),
        deref_path: Vec::new(),
        offset: 0x38,
        indexed: false,
    });
    ambig_site.limitations.push("phi_alternatives".to_owned());

    let new_batch = batch_for(
        &new_sha,
        vec![
            ok_fn(
                new_alpha,
                vec![
                    site(
                        new_alpha + 4,
                        AccessKind::Read,
                        4,
                        ValueKind::Int,
                        param_owner(0, Some("Actor")),
                        0x10,
                    ),
                    site(
                        new_alpha + 8,
                        AccessKind::Write,
                        4,
                        ValueKind::Float,
                        param_owner(0, Some("Actor")),
                        0x90,
                    ),
                    ambig_site,
                    site(
                        new_alpha + 16,
                        AccessKind::Read,
                        4,
                        ValueKind::Int,
                        param_owner(1, Some("Item")),
                        0x44,
                    ),
                ],
                Vec::new(),
                2,
                "int",
            ),
            ok_fn(
                new_beta,
                vec![site(
                    new_beta + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("World")),
                    0x20,
                )],
                Vec::new(),
                1,
                "void",
            ),
            ok_fn(
                new_gamma,
                vec![site(
                    new_gamma + 4,
                    AccessKind::Read,
                    8,
                    ValueKind::Pointer,
                    param_owner(0, Some("World")),
                    0x08,
                )],
                Vec::new(),
                1,
                "void",
            ),
            ok_fn(new_zeta, Vec::new(), Vec::new(), 1, "void"),
        ],
    );

    let cur_reviewed = json!({
        "schema": "sledgehammer.review-candidates/1",
        "build": new_sha,
        "review_only": true,
        "candidates": [
            {
                "id": "rev.gamma",
                "kind": "function",
                "expected": new_gamma,
                "owner": "World"
            },
            {
                "id": "rev.actor_flag",
                "kind": "field_offset",
                "expected": 0x10,
                "owner": "Actor",
                "scalar": "u32"
            }
        ],
        "approved": [
            {
                "id": "rev.gamma",
                "decision": "approve",
                "basis": "independent_review",
                "contract_revision": 1
            },
            {
                "id": "rev.actor_flag",
                "decision": "approve",
                "basis": "independent_fixture",
                "contract_revision": 1
            }
        ]
    });

    let mut old_inputs = BuildInputs::new(&old_sha);
    old_inputs.structure = Some(&old_batch);

    let mut new_inputs = BuildInputs::new(&new_sha);
    new_inputs.structure = Some(&new_batch);
    new_inputs.reviewed = Some(&cur_reviewed);

    let hints = BTreeMap::from([
        (old_alpha, new_alpha),
        (old_beta, new_beta),
        (old_gamma, new_gamma),
    ]);
    let struct_diff = diff_builds(
        &old_inputs,
        &new_inputs,
        &DiffOptions {
            hints,
            ..DiffOptions::default()
        },
    )
    .unwrap();
    assert_eq!(struct_diff.schema, STRUCT_DIFF_SCHEMA);
    fs::write(&struct_diff_path, serde_json::to_vec(&struct_diff).unwrap()).unwrap();

    // 3. ObjectGraphReport with 2 RTTI structs (> 20 sites on one field to verify truncation),
    //    2 globals, 2 pointer edges across distinct owner_types, and 2+ ABI drafts.
    let mut graph_harvest = base_harvest;
    graph_harvest.catalog.classes = vec![
        RttiClass {
            name: "game::Actor".to_owned(),
            decorated: ".?AVActor@game@@".to_owned(),
            type_descriptor: Rva(0x20100),
            bases: Vec::new(),
            vtables: vec![RttiVtable {
                rva: Rva(0x21000),
                offset: 0,
                slots: vec![Rva(new_alpha)],
            }],
        },
        RttiClass {
            name: "game::World".to_owned(),
            decorated: ".?AVWorld@game@@".to_owned(),
            type_descriptor: Rva(0x20200),
            bases: Vec::new(),
            vtables: vec![RttiVtable {
                rva: Rva(0x21100),
                offset: 0,
                slots: vec![Rva(new_beta)],
            }],
        },
    ];

    let mut actor_sites: Vec<SiteHypothesis> = (1..=24)
        .map(|k| {
            site(
                new_alpha + k,
                AccessKind::Read,
                4,
                ValueKind::Int,
                param_owner(0, Some("game::Actor")),
                0x10,
            )
        })
        .collect();
    actor_sites.push(site(
        new_alpha + 40,
        AccessKind::Write,
        4,
        ValueKind::Float,
        param_owner(0, Some("game::Actor")),
        0x20,
    ));

    let graph_batch = batch_for(
        &new_sha,
        vec![
            ok_fn(
                new_alpha,
                actor_sites,
                vec![CallHypothesis {
                    site_rva: new_alpha + 50,
                    callee_rva: Some(new_beta),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "param_field".to_owned(),
                        param_index: Some(0),
                        global_rva: None,
                        deref_path: vec![0x18],
                        offset: 0,
                        is_deref: true,
                    }],
                }],
                1,
                "int",
            ),
            ok_fn(
                new_beta,
                vec![site(
                    new_beta + 4,
                    AccessKind::Read,
                    4,
                    ValueKind::Int,
                    param_owner(0, Some("game::World")),
                    0x08,
                )],
                vec![CallHypothesis {
                    site_rva: new_beta + 16,
                    callee_rva: Some(new_alpha),
                    indirect: false,
                    arg_flows: vec![ArgFlowHypothesis {
                        arg_index: 0,
                        source_kind: "param_field".to_owned(),
                        param_index: Some(0),
                        global_rva: None,
                        deref_path: vec![0x08],
                        offset: 0,
                        is_deref: true,
                    }],
                }],
                1,
                "void",
            ),
            ok_fn(
                new_gamma,
                Vec::new(),
                vec![
                    CallHypothesis {
                        site_rva: new_gamma + 8,
                        callee_rva: Some(new_alpha),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global_deref".to_owned(),
                            param_index: None,
                            global_rva: Some(new_global),
                            deref_path: vec![0],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                    CallHypothesis {
                        site_rva: new_gamma + 16,
                        callee_rva: Some(new_beta),
                        indirect: false,
                        arg_flows: vec![ArgFlowHypothesis {
                            arg_index: 0,
                            source_kind: "global_deref".to_owned(),
                            param_index: None,
                            global_rva: Some(new_global + 8),
                            deref_path: vec![0],
                            offset: 0,
                            is_deref: true,
                        }],
                    },
                ],
                1,
                "void",
            ),
        ],
    );

    let object_graph = analyze(
        None,
        Some(&graph_harvest),
        &graph_batch,
        &ObjectGraphOptions::default(),
    )
    .unwrap();
    assert_eq!(object_graph.schema, OBJECT_GRAPH_SCHEMA);
    assert!(object_graph.structs.len() >= 2);
    assert!(object_graph.propagation.globals.len() >= 2);
    assert!(object_graph.propagation.pointer_edges.len() >= 2);
    assert!(object_graph.abi_drafts.len() >= 3);
    assert!(
        object_graph
            .structs
            .iter()
            .find(|s| s.class_name == "game::Actor")
            .unwrap()
            .fields
            .iter()
            .find(|f| f.offset == 0x10)
            .unwrap()
            .sites
            .len()
            > 16
    );
    fs::write(
        &object_graph_path,
        serde_json::to_vec(&object_graph).unwrap(),
    )
    .unwrap();

    TriageFixtures {
        _tmp: tmp,
        project_dir,
        recordings_dir,
        comparison_path,
        patch_report_path,
        struct_diff_path,
        object_graph_path,
        build: new_sha,
        pair,
        patch_report,
        struct_diff,
        object_graph,
    }
}

fn call_tool(server: &Research, name: &str, arguments: Value) -> Value {
    server
        .handle(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .unwrap()["result"]
        .clone()
}

fn tool_names(server: &Research) -> Vec<String> {
    let list = server
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn tools_are_allowlist_gated_by_operator_flags() {
    let fx = build_fixtures();

    // Without new flags: none of the 3 triage/diff/graph tools are exposed or callable.
    let bare = Research::open(&["--project".into(), fx.project_dir.display().to_string()]).unwrap();
    let names = tool_names(&bare);
    assert_eq!(names, vec!["investigate", "plan_test"]);
    for gated in [
        "triage_conflicts",
        "inspect_struct_diff",
        "inspect_object_graph",
    ] {
        assert!(!names.contains(&gated.to_owned()));
        assert_eq!(call_tool(&bare, gated, json!({}))["isError"], true);
    }

    // Only --patch-report exposes only triage_conflicts.
    let patch_only = Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        fx.patch_report_path.display().to_string(),
    ])
    .unwrap();
    let patch_names = tool_names(&patch_only);
    assert!(patch_names.contains(&"triage_conflicts".to_owned()));
    assert!(!patch_names.contains(&"inspect_struct_diff".to_owned()));
    assert!(!patch_names.contains(&"inspect_object_graph".to_owned()));
    assert!(call_tool(&patch_only, "triage_conflicts", json!({}))["isError"].is_null());
    assert_eq!(
        call_tool(&patch_only, "inspect_struct_diff", json!({}))["isError"],
        true
    );
    assert_eq!(
        call_tool(&patch_only, "inspect_object_graph", json!({}))["isError"],
        true
    );
}

#[test]
fn all_three_tools_paginate_filter_truncate_and_stay_clean_room() {
    let fx = build_fixtures();
    let server = Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--recordings".into(),
        fx.recordings_dir.display().to_string(),
        "--comparison".into(),
        fx.comparison_path.display().to_string(),
        "--patch-report".into(),
        fx.patch_report_path.display().to_string(),
        "--struct-diff".into(),
        fx.struct_diff_path.display().to_string(),
        "--object-graph".into(),
        fx.object_graph_path.display().to_string(),
    ])
    .unwrap();

    let tools_reply = server
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .unwrap();
    let tools = tools_reply["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(names.contains(&"compare_recordings"));
    for required in [
        "triage_conflicts",
        "inspect_struct_diff",
        "inspect_object_graph",
    ] {
        let def = tools.iter().find(|t| t["name"] == required).unwrap();
        assert_eq!(def["inputSchema"]["additionalProperties"], false);
    }

    // 1. triage_conflicts: pagination (limit=1 + next_cursor), id filter, zero raw strings/bytes/C.
    let mut triage_ids = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let args = match &cursor {
            Some(c) => json!({ "limit": 1, "cursor": c }),
            None => json!({ "limit": 1 }),
        };
        let res = call_tool(&server, "triage_conflicts", args);
        assert!(res["isError"].is_null(), "{res}");
        let sc = &res["structuredContent"];
        assert_eq!(sc["schema"], "sledgehammer.mcp-triage/1");
        assert_eq!(sc["build"], fx.build);
        assert_eq!(sc["total_needs_attention"], fx.patch_report.needs_attention);
        assert_eq!(sc["returned"], 1);
        assert_eq!(sc["policy"], "read_only_proposal_only");
        assert!(sc["notice"]
            .as_str()
            .unwrap()
            .contains("cannot apply repairs or authorize IDs"));
        let item = &sc["items"][0];
        assert_eq!(item["needs_attention"], true);
        triage_ids.push(item["id"].as_str().unwrap().to_owned());

        let text = sc.to_string();
        assert!(!text.contains("AlphaRoutine"), "{text}");
        assert!(!text.contains("ZetaHandler"), "{text}");
        assert!(!text.contains("__fastcall"), "{text}");
        assert!(!text.contains("48 8B 05"), "{text}");

        cursor = sc["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    let unique_triage: BTreeSet<_> = triage_ids.iter().cloned().collect();
    assert_eq!(unique_triage.len(), triage_ids.len());
    assert_eq!(triage_ids.len(), fx.patch_report.needs_attention);

    let filtered_id = call_tool(&server, "triage_conflicts", json!({ "id": "game.alpha" }));
    assert_eq!(filtered_id["structuredContent"]["returned"], 1);
    assert_eq!(
        filtered_id["structuredContent"]["items"][0]["id"],
        "game.alpha"
    );
    assert!(filtered_id["structuredContent"]["next_cursor"].is_null());

    let missing_id = call_tool(&server, "triage_conflicts", json!({ "id": "game.missing" }));
    assert_eq!(missing_id["structuredContent"]["returned"], 0);
    assert_eq!(missing_id["structuredContent"]["total_matching"], 0);

    // 2. inspect_struct_diff: function & field paging + bucket filters.
    for (kind, expected_total) in [
        ("field", fx.struct_diff.fields.len()),
        ("function", fx.struct_diff.functions.len()),
    ] {
        let mut seen = 0usize;
        let mut cur: Option<String> = None;
        loop {
            let args = match &cur {
                Some(c) => json!({ "kind": kind, "limit": 1, "cursor": c }),
                None => json!({ "kind": kind, "limit": 1 }),
            };
            let res = call_tool(&server, "inspect_struct_diff", args);
            assert!(res["isError"].is_null(), "{res}");
            let sc = &res["structuredContent"];
            assert_eq!(sc["total_matching"], expected_total);
            assert_eq!(sc["returned"], 1);
            assert_eq!(sc["static_agreement_is_not_verification"], true);
            assert_eq!(sc["policy"], "read_only_proposal_only");
            assert!(sc["counts"].is_object());
            assert!(sc["provenance"].is_object());
            seen += 1;
            cur = sc["next_cursor"].as_str().map(str::to_owned);
            if cur.is_none() {
                break;
            }
        }
        assert_eq!(seen, expected_total);
    }

    for bucket in [
        "independently_reviewed",
        "corroborated_static_unverified",
        "changed",
        "ambiguous_conflicting",
        "unknown_unavailable",
    ] {
        let res = call_tool(
            &server,
            "inspect_struct_diff",
            json!({ "kind": "field", "bucket": bucket }),
        );
        assert!(res["isError"].is_null(), "{bucket}: {res}");
        let sc = &res["structuredContent"];
        assert!(sc["total_matching"].as_u64().unwrap() >= 1, "{bucket}");
        for item in sc["items"].as_array().unwrap() {
            assert_eq!(item["bucket"], bucket);
        }
    }

    // 3. inspect_object_graph: all 4 sections paginated, class filters, and sites truncation.
    for (section, expected_total) in [
        ("structs", fx.object_graph.structs.len()),
        ("globals", fx.object_graph.propagation.globals.len()),
        (
            "pointer_edges",
            fx.object_graph.propagation.pointer_edges.len(),
        ),
        ("abi_drafts", fx.object_graph.abi_drafts.len()),
    ] {
        let mut seen = 0usize;
        let mut cur: Option<String> = None;
        loop {
            let args = match &cur {
                Some(c) => json!({ "section": section, "limit": 1, "cursor": c }),
                None => json!({ "section": section, "limit": 1 }),
            };
            let res = call_tool(&server, "inspect_object_graph", args);
            assert!(res["isError"].is_null(), "{section}: {res}");
            let sc = &res["structuredContent"];
            assert_eq!(sc["total_matching"], expected_total);
            assert_eq!(sc["returned"], 1);
            assert_eq!(sc["verified"], false);
            assert_eq!(sc["draft_only"], true);
            assert_eq!(sc["policy"], "read_only_proposal_only");
            assert!(sc["counts"].is_object());
            seen += 1;
            cur = sc["next_cursor"].as_str().map(str::to_owned);
            if cur.is_none() {
                break;
            }
        }
        assert_eq!(seen, expected_total);
    }

    // Verify class substring/exact filter on structs + per-field sites truncation (24 -> 16).
    let actor = call_tool(
        &server,
        "inspect_object_graph",
        json!({ "section": "structs", "class": "Actor" }),
    );
    let actor_sc = &actor["structuredContent"];
    assert_eq!(actor_sc["total_matching"], 1);
    assert_eq!(actor_sc["items"][0]["class_name"], "game::Actor");
    assert_eq!(actor_sc["truncated"], true);
    let field_0x10 = actor_sc["items"][0]["fields"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["offset"] == 0x10)
        .unwrap();
    assert_eq!(field_0x10["sites"].as_array().unwrap().len(), 16);

    let edges_world = call_tool(
        &server,
        "inspect_object_graph",
        json!({ "section": "pointer_edges", "class": "game::World" }),
    );
    assert_eq!(edges_world["structuredContent"]["total_matching"], 1);
    assert_eq!(
        edges_world["structuredContent"]["items"][0]["owner_type"],
        "game::World"
    );

    // Backwards-compatible existing comparison tool still functions.
    let cmp = call_tool(&server, "compare_recordings", json!({}));
    assert!(cmp["isError"].is_null(), "{cmp}");

    // Revision stability check: mutating project recordings fails all three new tools closed.
    fs::write(
        fx.project_dir.join("recordings/sessions.jsonl"),
        b"tampered",
    )
    .unwrap();
    for tool in [
        "triage_conflicts",
        "inspect_struct_diff",
        "inspect_object_graph",
    ] {
        assert_eq!(call_tool(&server, tool, json!({}))["isError"], true);
    }
}

#[test]
fn negative_controls_fail_closed() {
    let fx = build_fixtures();
    let other_build = "a".repeat(64);
    assert_ne!(other_build, fx.build);

    // 1. Build-digest mismatches fail closed at startup.
    let bad_dir = fx._tmp.path().join("bad");
    fs::create_dir(&bad_dir).unwrap();

    let mut wrong_patch = fx.patch_report.clone();
    wrong_patch.new_build.exe_sha256 = other_build.clone();
    let wrong_patch_path = bad_dir.join("wrong_patch.json");
    fs::write(&wrong_patch_path, serde_json::to_vec(&wrong_patch).unwrap()).unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        wrong_patch_path.display().to_string(),
    ])
    .is_err());

    let mut wrong_diff = fx.struct_diff.clone();
    wrong_diff.current_build = other_build.clone();
    let wrong_diff_path = bad_dir.join("wrong_diff.json");
    fs::write(&wrong_diff_path, serde_json::to_vec(&wrong_diff).unwrap()).unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        wrong_diff_path.display().to_string(),
    ])
    .is_err());

    let mut wrong_graph = fx.object_graph.clone();
    wrong_graph.build = other_build;
    let wrong_graph_path = bad_dir.join("wrong_graph.json");
    fs::write(&wrong_graph_path, serde_json::to_vec(&wrong_graph).unwrap()).unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--object-graph".into(),
        wrong_graph_path.display().to_string(),
    ])
    .is_err());

    // 2. Wrong schema / malformed JSON / missing file fail closed.
    let mut bad_schema_patch = fx.patch_report.clone();
    bad_schema_patch.schema = "sledgehammer.wrong/1".to_owned();
    let bad_schema_patch_path = bad_dir.join("bad_schema_patch.json");
    fs::write(
        &bad_schema_patch_path,
        serde_json::to_vec(&bad_schema_patch).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        bad_schema_patch_path.display().to_string(),
    ])
    .is_err());

    let mut bad_schema_diff = fx.struct_diff.clone();
    bad_schema_diff.schema = "sledgehammer.wrong/1".to_owned();
    let bad_schema_diff_path = bad_dir.join("bad_schema_diff.json");
    fs::write(
        &bad_schema_diff_path,
        serde_json::to_vec(&bad_schema_diff).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        bad_schema_diff_path.display().to_string(),
    ])
    .is_err());

    let mut bad_schema_graph = fx.object_graph.clone();
    bad_schema_graph.schema = "sledgehammer.wrong/1".to_owned();
    let bad_schema_graph_path = bad_dir.join("bad_schema_graph.json");
    fs::write(
        &bad_schema_graph_path,
        serde_json::to_vec(&bad_schema_graph).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--object-graph".into(),
        bad_schema_graph_path.display().to_string(),
    ])
    .is_err());

    let corrupt_path = bad_dir.join("corrupt.json");
    fs::write(&corrupt_path, b"{not valid json").unwrap();
    for flag in ["--patch-report", "--struct-diff", "--object-graph"] {
        assert!(Research::open(&[
            "--project".into(),
            fx.project_dir.display().to_string(),
            flag.into(),
            corrupt_path.display().to_string(),
        ])
        .is_err());
        assert!(Research::open(&[
            "--project".into(),
            fx.project_dir.display().to_string(),
            flag.into(),
            bad_dir.join("missing.json").display().to_string(),
        ])
        .is_err());
    }

    // 3. Tool-level argument validation & write/apply rejections.
    let server = Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        fx.patch_report_path.display().to_string(),
        "--struct-diff".into(),
        fx.struct_diff_path.display().to_string(),
        "--object-graph".into(),
        fx.object_graph_path.display().to_string(),
    ])
    .unwrap();

    for tool in [
        "triage_conflicts",
        "inspect_struct_diff",
        "inspect_object_graph",
    ] {
        // Extra unknown property (additionalProperties: false) & non-object args.
        assert_eq!(
            call_tool(&server, tool, json!({ "extra": 1 }))["isError"],
            true
        );
        assert_eq!(call_tool(&server, tool, json!([1, 2]))["isError"], true);

        // Invalid limits: 0, 99, "abc", -1, 1.5, null.
        for bad_limit in [
            json!(0),
            json!(21),
            json!(99),
            json!("abc"),
            json!(-1),
            json!(1.5),
            Value::Null,
        ] {
            assert_eq!(
                call_tool(&server, tool, json!({ "limit": bad_limit }))["isError"],
                true,
                "{tool} limit={bad_limit}"
            );
        }

        // Invalid cursors: "abc", "-1", "", "01", "999", 0.
        for bad_cursor in [
            json!("abc"),
            json!("-1"),
            json!(""),
            json!("01"),
            json!("999"),
            json!(0),
        ] {
            assert_eq!(
                call_tool(&server, tool, json!({ "cursor": bad_cursor }))["isError"],
                true,
                "{tool} cursor={bad_cursor}"
            );
        }
    }

    assert_eq!(
        call_tool(&server, "inspect_struct_diff", json!({ "kind": "nope" }))["isError"],
        true
    );
    assert_eq!(
        call_tool(&server, "inspect_struct_diff", json!({ "bucket": "nope" }))["isError"],
        true
    );
    assert_eq!(
        call_tool(
            &server,
            "inspect_object_graph",
            json!({ "section": "nope" })
        )["isError"],
        true
    );
    // Reject `class` filter on non-class sections.
    assert_eq!(
        call_tool(
            &server,
            "inspect_object_graph",
            json!({ "section": "globals", "class": "Actor" })
        )["isError"],
        true
    );
    assert_eq!(
        call_tool(
            &server,
            "inspect_object_graph",
            json!({ "section": "abi_drafts", "class": "Actor" })
        )["isError"],
        true
    );

    // 4. Oversized (> 16 MiB), directory, and symlink artifact inputs fail closed.
    let huge_path = bad_dir.join("huge.json");
    fs::write(&huge_path, vec![b' '; (16 << 20) + 1]).unwrap();
    for flag in ["--patch-report", "--struct-diff", "--object-graph"] {
        assert!(Research::open(&[
            "--project".into(),
            fx.project_dir.display().to_string(),
            flag.into(),
            huge_path.display().to_string(),
        ])
        .is_err());
        assert!(Research::open(&[
            "--project".into(),
            fx.project_dir.display().to_string(),
            flag.into(),
            bad_dir.display().to_string(),
        ])
        .is_err());
    }
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--recordings".into(),
        fx.recordings_dir.display().to_string(),
        "--comparison".into(),
        huge_path.display().to_string(),
    ])
    .is_err());

    let symlink_path = bad_dir.join("link_patch.json");
    #[cfg(windows)]
    let symlink_res = std::os::windows::fs::symlink_file(&fx.patch_report_path, &symlink_path);
    #[cfg(unix)]
    let symlink_res = std::os::unix::fs::symlink(&fx.patch_report_path, &symlink_path);
    if symlink_res.is_ok() {
        assert!(Research::open(&[
            "--project".into(),
            fx.project_dir.display().to_string(),
            "--patch-report".into(),
            symlink_path.display().to_string(),
        ])
        .is_err());
    }

    // 5. Epistemic invariant & unknown-field negative controls fail closed.
    let mut bad_patch_baseline = fx.patch_report.clone();
    if let Some(base) = bad_patch_baseline.baseline.as_mut() {
        base.exe_sha256 = "not-a-sha256".to_owned();
    }
    let bad_patch_base_path = bad_dir.join("bad_patch_base.json");
    fs::write(
        &bad_patch_base_path,
        serde_json::to_vec(&bad_patch_baseline).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        bad_patch_base_path.display().to_string(),
    ])
    .is_err());

    let mut bad_patch_count = fx.patch_report.clone();
    bad_patch_count.needs_attention += 1;
    let bad_patch_count_path = bad_dir.join("bad_patch_count.json");
    fs::write(
        &bad_patch_count_path,
        serde_json::to_vec(&bad_patch_count).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        bad_patch_count_path.display().to_string(),
    ])
    .is_err());

    // StructDiffReport: falsified verified=true, approval_carried_forward=true, bad baseline_build,
    // provenance mismatch, and unknown JSON fields must all fail closed.
    let mut falsified_field = fx.struct_diff.clone();
    let static_field = falsified_field
        .fields
        .iter_mut()
        .find(|f| f.bucket == DiffBucket::CorroboratedStaticUnverified)
        .unwrap();
    static_field.verified = true;
    let falsified_field_path = bad_dir.join("falsified_field.json");
    fs::write(
        &falsified_field_path,
        serde_json::to_vec(&falsified_field).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        falsified_field_path.display().to_string(),
    ])
    .is_err());

    let mut falsified_fn = fx.struct_diff.clone();
    let static_fn = falsified_fn
        .functions
        .iter_mut()
        .find(|f| f.bucket != DiffBucket::IndependentlyReviewed)
        .unwrap();
    static_fn.verified = true;
    let falsified_fn_path = bad_dir.join("falsified_fn.json");
    fs::write(
        &falsified_fn_path,
        serde_json::to_vec(&falsified_fn).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        falsified_fn_path.display().to_string(),
    ])
    .is_err());

    let mut carried = fx.struct_diff.clone();
    carried.fields[0].approval_carried_forward = true;
    let carried_path = bad_dir.join("carried.json");
    fs::write(&carried_path, serde_json::to_vec(&carried).unwrap()).unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        carried_path.display().to_string(),
    ])
    .is_err());

    let mut bad_base_diff = fx.struct_diff.clone();
    bad_base_diff.baseline_build = "bad-digest".to_owned();
    let bad_base_diff_path = bad_dir.join("bad_base_diff.json");
    fs::write(
        &bad_base_diff_path,
        serde_json::to_vec(&bad_base_diff).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        bad_base_diff_path.display().to_string(),
    ])
    .is_err());

    let mut bad_prov_diff = fx.struct_diff.clone();
    bad_prov_diff.provenance.baseline.build = "0".repeat(64);
    let bad_prov_diff_path = bad_dir.join("bad_prov_diff.json");
    fs::write(
        &bad_prov_diff_path,
        serde_json::to_vec(&bad_prov_diff).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        bad_prov_diff_path.display().to_string(),
    ])
    .is_err());

    let mut unknown_diff_val = serde_json::to_value(&fx.struct_diff).unwrap();
    unknown_diff_val
        .as_object_mut()
        .unwrap()
        .insert("extra_field".to_owned(), json!(true));
    let unknown_diff_path = bad_dir.join("unknown_diff.json");
    fs::write(
        &unknown_diff_path,
        serde_json::to_vec(&unknown_diff_val).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--struct-diff".into(),
        unknown_diff_path.display().to_string(),
    ])
    .is_err());

    // ObjectGraphReport epistemic invariant negative controls.
    let mut verified_graph = fx.object_graph.clone();
    verified_graph.verified = true;
    let verified_graph_path = bad_dir.join("verified_graph.json");
    fs::write(
        &verified_graph_path,
        serde_json::to_vec(&verified_graph).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--object-graph".into(),
        verified_graph_path.display().to_string(),
    ])
    .is_err());

    let mut bad_class_graph = fx.object_graph.clone();
    bad_class_graph.evidence_class = "mutation_verified".to_owned();
    let bad_class_graph_path = bad_dir.join("bad_class_graph.json");
    fs::write(
        &bad_class_graph_path,
        serde_json::to_vec(&bad_class_graph).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--object-graph".into(),
        bad_class_graph_path.display().to_string(),
    ])
    .is_err());

    let mut non_draft_abi = fx.object_graph.clone();
    non_draft_abi.abi_drafts[0].draft_only = false;
    let non_draft_abi_path = bad_dir.join("non_draft_abi.json");
    fs::write(
        &non_draft_abi_path,
        serde_json::to_vec(&non_draft_abi).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--object-graph".into(),
        non_draft_abi_path.display().to_string(),
    ])
    .is_err());

    let mut promoted_rec_graph = fx.object_graph.clone();
    promoted_rec_graph.reconciliation = Some(ReconciliationReport {
        schema: RECONCILIATION_SCHEMA.to_owned(),
        build: fx.build.clone(),
        evidence_class: "static_reconciliation_unverified".to_owned(),
        verified: false,
        promotes_to_mutation_verified: true,
        reflection_source: ReflectionSource {
            locator: "refl.jsonl".to_owned(),
            sha256: "b".repeat(64),
            reader: "reflection-jsonl".to_owned(),
            version: "1".to_owned(),
            domain: "actor".to_owned(),
        },
        entries: Vec::new(),
        counts: ReconciliationCounts::default(),
        limitations: Vec::new(),
    });
    let promoted_rec_path = bad_dir.join("promoted_rec.json");
    fs::write(
        &promoted_rec_path,
        serde_json::to_vec(&promoted_rec_graph).unwrap(),
    )
    .unwrap();
    assert!(Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--object-graph".into(),
        promoted_rec_path.display().to_string(),
    ])
    .is_err());

    // Write / apply / approval / filesystem tool names always fail closed.
    for forbidden in [
        "propose_name",
        "set_signature",
        "live_write",
        "apply_repair",
        "approve_patch",
        "accept_candidate",
        "write_file",
        "read_file",
    ] {
        assert_eq!(call_tool(&server, forbidden, json!({}))["isError"], true);
    }

    // Silence unused-field warning on `fx.pair` while keeping the fixture explicit.
    assert!(!fx.pair.old.is_empty());
}

#[test]
fn cli_research_only_forwards_triage_flags_over_stdio() {
    let fx = build_fixtures();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .args([
            "--research-only",
            "--project",
            fx.project_dir.to_str().unwrap(),
            "--patch-report",
            fx.patch_report_path.to_str().unwrap(),
            "--struct-diff",
            fx.struct_diff_path.to_str().unwrap(),
            "--object-graph",
            fx.object_graph_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} })
    )
    .unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let list: Value = serde_json::from_str(&line).unwrap();
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"triage_conflicts"));
    assert!(names.contains(&"inspect_struct_diff"));
    assert!(names.contains(&"inspect_object_graph"));

    line.clear();
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "triage_conflicts", "arguments": { "limit": 2 } }
        })
    )
    .unwrap();
    stdout.read_line(&mut line).unwrap();
    let reply: Value = serde_json::from_str(&line).unwrap();
    assert!(reply["result"]["isError"].is_null(), "{reply}");
    assert_eq!(
        reply["result"]["structuredContent"]["schema"],
        "sledgehammer.mcp-triage/1"
    );
    assert_eq!(reply["result"]["structuredContent"]["returned"], 2);

    drop(stdin);
    assert!(child.wait().unwrap().success());
}

#[test]
fn apostrophe_string_ref_and_per_item_bounds_hold_cleanly() {
    let fx = build_fixtures();
    let dir = fx._tmp.path().join("bounded");
    fs::create_dir(&dir).unwrap();

    // 1. Apostrophe-containing StringRef attempt is scrubbed cleanly in triage_conflicts,
    //    and long id / oversized candidate signature lists are bounded with truncated=true.
    let mut patch_report = fx.patch_report.clone();
    let long_id = "game.".to_owned() + &"x".repeat(300);
    let mut entry = patch_report
        .ids
        .iter()
        .find(|e| e.status == PatchStatus::NeedsReview)
        .unwrap()
        .clone();
    entry.id = long_id.clone();
    entry.attempts = vec![
        "string \"Player's SecretVaultKey\" did not resolve".to_owned(),
        "pattern '48 8B 05 ?? ?? ?? ??' not found".to_owned(),
    ];
    if let Some(rep) = entry.repair.as_mut() {
        if let Some(cand) = rep.candidates.first_mut() {
            cand.signatures = (0..20)
                .map(|idx| sledgehammer_scan::Signature::StringRef {
                    string: format!("SecretRef_{idx}"),
                    offset: 0,
                    rip: None,
                })
                .collect();
        }
    }
    patch_report.ids.push(entry);
    patch_report.needs_attention = patch_report
        .ids
        .iter()
        .filter(|e| e.status.needs_attention())
        .count();
    let patch_path = dir.join("bounded_patch.json");
    fs::write(&patch_path, serde_json::to_vec(&patch_report).unwrap()).unwrap();

    // 2. Oversized StructDiffReport fields/functions/limits are bounded with truncated=true.
    let mut struct_diff = fx.struct_diff.clone();
    struct_diff.limits = (0..20)
        .map(|i| format!("limit_{i}: {}", "L".repeat(300)))
        .collect();
    if let Some(func) = struct_diff.functions.first_mut() {
        func.competing_candidates = (0x1000..0x1020).collect();
        func.evidence = (0..20)
            .map(|i| format!("ev_{i}: {}", "E".repeat(300)))
            .collect();
        func.reason = "R".repeat(300);
    }
    if let Some(field) = struct_diff.fields.first_mut() {
        field.deref_path = vec![8; 12];
        field.reason = "F".repeat(300);
    }
    let diff_path = dir.join("bounded_diff.json");
    fs::write(&diff_path, serde_json::to_vec(&struct_diff).unwrap()).unwrap();

    // 3. Oversized ObjectGraphReport bases/widths/deref_path/candidate_types/target_types/params
    //    and contract_draft.parameters are bounded with truncated=true.
    let mut object_graph = fx.object_graph.clone();
    if let Some(st) = object_graph.structs.first_mut() {
        st.bases = (0..20)
            .map(|i| format!("Base_{i}_{}", "B".repeat(300)))
            .collect();
        if let Some(f) = st.fields.first_mut() {
            f.widths = (1..=12).collect();
        }
    }
    if let Some(g) = object_graph.propagation.globals.first_mut() {
        g.deref_path = vec![4; 12];
        g.candidate_types = (0..20)
            .map(|i| format!("Cand_{i}_{}", "C".repeat(300)))
            .collect();
    }
    if let Some(e) = object_graph.propagation.pointer_edges.first_mut() {
        e.deref_path = vec![8; 12];
        e.target_types = (0..20)
            .map(|i| format!("Targ_{i}_{}", "T".repeat(300)))
            .collect();
    }
    if let Some(d) = object_graph.abi_drafts.first_mut() {
        d.params = (0..20)
            .map(|idx| sledgehammer_discover::object_graph::AbiParamDraft {
                index: idx,
                storage: "Stack".to_owned(),
                size: 8,
                kind: "pointer".to_owned(),
                resolved_type: Some("P".repeat(300)),
                is_output_pointer: false,
            })
            .collect();
        d.contract_draft.parameters = Some(vec![AbiType::Ptr; 20]);
    }
    let graph_path = dir.join("bounded_graph.json");
    fs::write(&graph_path, serde_json::to_vec(&object_graph).unwrap()).unwrap();

    let server = Research::open(&[
        "--project".into(),
        fx.project_dir.display().to_string(),
        "--patch-report".into(),
        patch_path.display().to_string(),
        "--struct-diff".into(),
        diff_path.display().to_string(),
        "--object-graph".into(),
        graph_path.display().to_string(),
    ])
    .unwrap();

    let triage = call_tool(&server, "triage_conflicts", json!({ "id": long_id }));
    let triage_sc = &triage["structuredContent"];
    assert_eq!(triage_sc["returned"], 1);
    assert_eq!(triage_sc["truncated"], true);
    let packet = &triage_sc["items"][0];
    assert_eq!(packet["id"].as_str().unwrap().chars().count(), 256);
    if let Some(cands) = packet["candidates"].as_array() {
        if let Some(first) = cands.first() {
            assert!(first["signature_kinds"].as_array().unwrap().len() <= 16);
        }
    }
    let triage_text = triage_sc.to_string();
    assert!(!triage_text.contains("SecretVaultKey"), "{triage_text}");
    assert!(!triage_text.contains("Player's"), "{triage_text}");
    assert!(!triage_text.contains("SecretRef_"), "{triage_text}");

    let diff_fn = call_tool(
        &server,
        "inspect_struct_diff",
        json!({ "kind": "function", "limit": 1 }),
    );
    let diff_fn_sc = &diff_fn["structuredContent"];
    assert_eq!(diff_fn_sc["truncated"], true);
    assert_eq!(diff_fn_sc["limits"].as_array().unwrap().len(), 16);
    assert_eq!(
        diff_fn_sc["limits"][0].as_str().unwrap().chars().count(),
        256
    );
    assert_eq!(
        diff_fn_sc["items"][0]["competing_candidates"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
    assert_eq!(
        diff_fn_sc["items"][0]["evidence"].as_array().unwrap().len(),
        16
    );
    assert_eq!(
        diff_fn_sc["items"][0]["reason"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        256
    );

    let diff_field = call_tool(
        &server,
        "inspect_struct_diff",
        json!({ "kind": "field", "limit": 1 }),
    );
    let diff_field_sc = &diff_field["structuredContent"];
    assert_eq!(diff_field_sc["truncated"], true);
    assert_eq!(
        diff_field_sc["items"][0]["deref_path"]
            .as_array()
            .unwrap()
            .len(),
        8
    );

    let g_structs = call_tool(
        &server,
        "inspect_object_graph",
        json!({ "section": "structs", "limit": 1 }),
    );
    let g_structs_sc = &g_structs["structuredContent"];
    assert_eq!(g_structs_sc["truncated"], true);
    assert_eq!(
        g_structs_sc["items"][0]["bases"].as_array().unwrap().len(),
        16
    );
    assert_eq!(
        g_structs_sc["items"][0]["bases"][0]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        256
    );
    assert_eq!(
        g_structs_sc["items"][0]["fields"][0]["widths"]
            .as_array()
            .unwrap()
            .len(),
        8
    );

    let g_globals = call_tool(
        &server,
        "inspect_object_graph",
        json!({ "section": "globals", "limit": 1 }),
    );
    let g_globals_sc = &g_globals["structuredContent"];
    assert_eq!(g_globals_sc["truncated"], true);
    assert_eq!(
        g_globals_sc["items"][0]["deref_path"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        g_globals_sc["items"][0]["candidate_types"]
            .as_array()
            .unwrap()
            .len(),
        16
    );

    let g_edges = call_tool(
        &server,
        "inspect_object_graph",
        json!({ "section": "pointer_edges", "limit": 1 }),
    );
    let g_edges_sc = &g_edges["structuredContent"];
    assert_eq!(g_edges_sc["truncated"], true);
    assert_eq!(
        g_edges_sc["items"][0]["deref_path"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        g_edges_sc["items"][0]["target_types"]
            .as_array()
            .unwrap()
            .len(),
        16
    );

    let g_abi = call_tool(
        &server,
        "inspect_object_graph",
        json!({ "section": "abi_drafts", "limit": 1 }),
    );
    let g_abi_sc = &g_abi["structuredContent"];
    assert_eq!(g_abi_sc["truncated"], true);
    assert_eq!(g_abi_sc["items"][0]["params"].as_array().unwrap().len(), 16);
    assert_eq!(
        g_abi_sc["items"][0]["params"][0]["resolved_type"]
            .as_str()
            .unwrap()
            .chars()
            .count(),
        256
    );
    assert_eq!(
        g_abi_sc["items"][0]["contract_draft"]["parameters"]
            .as_array()
            .unwrap()
            .len(),
        16
    );
}
