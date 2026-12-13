//! The model gets a read-only queue and an operator-bound evaluation.
use serde_json::{json, Value};
use sledgehammer_discover::{
    explorer::{publish, Inputs},
    naming::file_sha256,
    project, recordings,
};
use sledgehammer_mcp::research::Research;
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_trace::TraceWriter;
use std::fs;

#[test]
fn research_exposes_only_bound_evidence_and_never_accepts_a_model_plan() {
    let fx = call_graph_game();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("install");
    let out = tmp.path().join("project");
    let rec = tmp.path().join("sessions");
    let plan = tmp.path().join("comparison.json");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&rec).unwrap();
    fs::write(root.join("fixture.exe"), &fx.file).unwrap();
    let build = file_sha256(&fx.file);
    let mut ids = vec![];
    for i in 0..2 {
        let mut writer = TraceWriter::new(Vec::new(), 100, &build).unwrap();
        let mut hits = [(fx.f[i], 1), (fx.f[8], 1), (fx.f[9], 1)];
        writer
            .window_with_leaf(0, 3, &mut hits.clone(), &mut hits)
            .unwrap();
        let data = writer.finish().unwrap();
        ids.push(file_sha256(&data));
        fs::write(rec.join(format!("{i}.shtrace")), data).unwrap();
    }
    let mut harvest = sledgehammer_discover::module_index::ModuleIndex::decode(&fx.file)
        .unwrap()
        .harvest;
    harvest.graph.calls.push((fx.f[8], fx.f[10]));
    fs::write(
        rec.join("harvest-0.json"),
        serde_json::to_vec(&harvest).unwrap(),
    )
    .unwrap();
    let run = project::run(
        &root,
        &out,
        &project::IndexOptions::default(),
        false,
        false,
        false,
    )
    .unwrap();
    let data = recordings::analyze(Some(&out), &rec, None).unwrap();
    publish(
        &out,
        Inputs {
            run: &run,
            recordings: Some(Ok(&data)),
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
    fs::write(&plan,json!({"schema":1,"exe_sha256":build,"candidate_rva":fx.f[8],"rival_rva":fx.f[9],
        "criteria":{"before_ms":100,"after_ms":100,"min_per_role":5,"min_score":0.5,"min_margin":0.2},
        "train":[ids[0]],"test":[ids[1]],"labels":[]}).to_string()).unwrap();
    let args = vec![
        "--project".into(),
        out.display().to_string(),
        "--comparison".into(),
        plan.display().to_string(),
        "--recordings".into(),
        rec.display().to_string(),
    ];
    let server = Research::open(&args).unwrap();
    let tools = server
        .handle(&json!({"id":1,"method":"tools/list"}))
        .unwrap();
    assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 3);
    let call = |name: &str, args: Value| {
        server
            .handle(&json!({"id":1,"method":"tools/call",
        "params":{"name":name,"arguments":args}}))
            .unwrap()["result"]
            .clone()
    };
    for name in [
        "propose_name",
        "set_signature",
        "live_write",
        "live_hits",
        "search_strings",
        "function_context",
    ] {
        assert_eq!(call(name, json!({}))["isError"], true);
    }
    let packet = call("investigate", json!({"limit":1}));
    assert_eq!(packet["structuredContent"]["total"], 2);
    assert!(!packet.to_string().contains("spawn failed"));
    let subject = &packet["structuredContent"]["items"][0]["id"];
    let target = format!("{build}+0x{:X}", fx.f[8]);
    let neighbors = call("investigate", json!({"function":target}));
    let edges = neighbors["structuredContent"]["items"][0]["transfers"]["caller_callee_source"]
        .as_array()
        .unwrap();
    assert!(edges.contains(&json!([fx.f[8], fx.f[0], "both"])));
    assert!(edges.contains(&json!([fx.f[8], fx.f[10], "harvest"])));
    let proposal = call(
        "plan_test",
        json!({"function":subject,"hypothesis":"update","alternative":"notification"}),
    );
    assert_eq!(proposal["structuredContent"]["status"], "proposal_only");
    assert_eq!(
        call("compare_recordings", json!({"plan":{}}))["isError"],
        true
    );
    let mut discovery_args = args.clone();
    discovery_args[2] = "--differential".into();
    fs::write(&plan,json!({"schema":1,"exe_sha256":build,
        "criteria":{"before_ms":100,"after_ms":100,"min_per_role":5,"min_score":0.5,"min_margin":0.2},
        "train":[ids[0]],"labels":[]}).to_string()).unwrap();
    let discovery = Research::open(&discovery_args).unwrap();
    let trial = |name: &str, args: Value| {
        discovery
            .handle(&json!({"id":1,"method":"tools/call","params":{"name":name,"arguments":args}}))
            .unwrap()["result"]
            .clone()
    };
    assert_eq!(
        trial("diff_traces", json!({}))["structuredContent"]["verdict"],
        "insufficient_evidence"
    );
    assert_eq!(trial("diff_traces", json!({"plan":{}}))["isError"], true);
    assert_eq!(trial("compare_recordings", json!({}))["isError"], true);
    assert_eq!(call("diff_traces", json!({}))["isError"], true);
    discovery_args.extend_from_slice(&args[2..4]);
    assert!(Research::open(&discovery_args).is_err());
    fs::write(&plan, b"changed").unwrap();
    let verdict = call("compare_recordings", json!({}));
    assert_eq!(
        verdict["structuredContent"]["verdict"],
        "insufficient_evidence"
    );
    fs::write(out.join("recordings/sessions.jsonl"), b"changed").unwrap();
    assert_eq!(call("investigate", json!({}))["isError"], true);
}
