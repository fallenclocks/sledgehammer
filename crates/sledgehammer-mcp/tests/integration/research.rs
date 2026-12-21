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
        for n in 0..30 {
            writer
                .window_with_leaf(n * 100, 3, &mut hits.clone(), &mut hits)
                .unwrap();
        }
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
    let disk = assistant_info(&out);
    assert_eq!(disk["import_sha256"], Value::Null);
    let data = recordings::analyze(Some(&out), &rec, None).unwrap();
    let mut labels = Vec::new();
    for id in &ids {
        for n in 0..15 {
            let role = ["positive", "matched_negative", "confounder"][n / 5];
            labels.push(json!({"trace":id,"t_ms":n*200+100,"role":role,"cohort":"PRIVATE","source":"independent_marker"}));
        }
    }
    let paired=json!({"schema":1,"exe_sha256":build,"candidate_rva":fx.f[8],"rival_rva":fx.f[9],
        "criteria":{"before_ms":100,"after_ms":100,"min_per_role":5,"min_score":0.5,"min_margin":0.2},
        "train":[ids[0]],"test":[ids[1]],"labels":labels}).to_string();
    publish(
        &out,
        Inputs {
            run: &run,
            recordings: Some(Ok(&data)),
            pilot_results: None,
            comparison: Some(paired.as_bytes()),
            differential: None,
            investigator: None,
            import_ms: 0,
            reviewed: None,
            reserve: 0,
        },
        || false,
    )
    .unwrap();
    check_assistant(&out, &disk);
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
    let init = server
        .handle(&json!({"id":2,"method":"initialize"}))
        .unwrap();
    check_tools(
        &init["result"]["serverInfo"],
        &tools["result"]["tools"],
        "research-only",
    );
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

fn assistant_command(out: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"));
    cmd.arg("--assistant-project").arg(out);
    cmd
}

fn assistant_info(out: &std::path::Path) -> Value {
    let result = assistant_command(out).arg("--describe").output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

fn check_tools(info: &Value, tools: &Value, mode: &str) {
    assert_eq!(info["mode"], mode);
    assert_eq!(
        info["schemaDigest"],
        file_sha256(tools.to_string().as_bytes())
    );
    assert_eq!(
        info["allowedTools"],
        json!(tools
            .as_array()
            .unwrap()
            .iter()
            .map(|t| &t["name"])
            .collect::<Vec<_>>())
    );
}

fn check_assistant(out: &std::path::Path, disk: &Value) {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    let info = assistant_info(out);
    assert_ne!(info["pin"], disk["pin"]);
    assert!(!assistant_command(out)
        .args(["--pin", disk["pin"].as_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    // Serving without a pin would answer from whatever snapshot is current.
    let unpinned = assistant_command(out)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!unpinned.status.success());
    assert!(unpinned.stdout.is_empty());
    let snippet = assistant_command(out)
        .args(["--client-config", "claude"])
        .output()
        .unwrap();
    let cfg: Value = serde_json::from_slice(&snippet.stdout).unwrap();
    let args = &cfg["mcpServers"]["sledgehammer_research"]["args"];
    assert_eq!(args[3], info["pin"]);
    let toml = assistant_command(out)
        .args(["--client-config", "codex"])
        .output()
        .unwrap();
    assert!(String::from_utf8(toml.stdout)
        .unwrap()
        .contains(&format!("args = {args}")));
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .args(args.as_array().unwrap().iter().map(|s| s.as_str().unwrap()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut rpc = |method: &str, params: Value| {
        let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        writeln!(input, "{request}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert!(
            !line.contains("fixture.exe") && !line.contains("PRIVATE") && !line.contains("shtrace")
        );
        serde_json::from_str::<Value>(&line).unwrap()["result"].clone()
    };
    let init = rpc("initialize", json!({"protocolVersion":"2025-06-18"}));
    assert_eq!(init["serverInfo"], info);
    let tools = rpc("tools/list", json!({}));
    check_tools(&info, &tools["tools"], "assistant-read-only");
    assert_eq!(
        info["allowedTools"],
        json!(["explain_evidence", "next_experiment"])
    );
    for name in [
        "live_write",
        "approve",
        "publish",
        "propose_name",
        "search_strings",
        "investigate",
    ] {
        assert_eq!(rpc("tools/call", json!({"name":name}))["isError"], true);
    }
    assert_eq!(
        rpc(
            "tools/call",
            json!({"name":"explain_evidence","arguments":{"path":"PRIVATE"}})
        )["isError"],
        true
    );
    for name in ["explain_evidence", "next_experiment"] {
        let answer = rpc("tools/call", json!({"name":name,"arguments":{}}));
        let data = &answer["structuredContent"];
        assert_eq!(data["pin"], info["pin"]);
        assert_eq!(data["total"], 2);
        assert!(data["subjects"][0]["facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["leaf_hits"].is_number()));
        assert_eq!(data["proposal"].is_object(), name == "next_experiment");
    }
    for name in ["explain_evidence", "next_experiment"] {
        let first = rpc("tools/call", json!({"name":name,"arguments":{"limit":1}}));
        let page = &first["structuredContent"];
        let second = rpc(
            "tools/call",
            json!({"name":name,"arguments":{"cursor":page["next"]}}),
        );
        let tail = &second["structuredContent"];
        assert_eq!(tail["pin"], info["pin"]);
        assert!(tail["next"].is_null());
        let id = &tail["subjects"][0]["subject"];
        assert_ne!(*id, page["subjects"][0]["subject"]);
        let selected = rpc(
            "tools/call",
            json!({"name":name,"arguments":{"subject":id}}),
        );
        let item = &selected["structuredContent"]["subjects"][0];
        assert_eq!(&item["subject"], id);
        let pair = &item["paired_comparison"];
        assert_eq!(pair["verdict"], "rejected");
        assert_eq!(pair["test"]["candidate"]["positive_trials"], 5);
        assert_eq!(pair["test"]["rival"]["matched_negative"]["hits"], 5);
        assert_eq!(pair["test"]["candidate"]["confounder"]["trials"], 5);
        assert_eq!(pair["other_subject"], page["subjects"][0]["subject"]);
        if name == "next_experiment" {
            assert_eq!(
                selected["structuredContent"]["proposal"]["rival_location"],
                pair["other_subject"]
            );
        }
        for args in [
            json!({"subject":format!("{}+0x1","a".repeat(64))}),
            json!({"cursor":"invalid"}),
            json!({"subject":id,"cursor":page["next"]}),
            json!({"limit":17}),
            json!({"subject":null}),
        ] {
            assert_eq!(
                rpc("tools/call", json!({"name":name,"arguments":args}))["isError"],
                true
            );
        }
    }
    let report = out.join("report.html");
    let bytes = fs::read(&report).unwrap();
    fs::write(&report, b"PRIVATE").unwrap();
    assert_eq!(
        rpc("tools/call", json!({"name":"explain_evidence"}))["isError"],
        true
    );
    fs::write(report, bytes).unwrap();
    drop(input);
    assert!(child.wait().unwrap().success());
    assert_eq!(assistant_info(out), info);
}

#[test]
fn assistant_follows_verified_publications_instead_of_leftover_files() {
    use sledgehammer_discover::offline::{run, Options};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("source");
    let out = tmp.path().join("project");
    let rec = tmp.path().join("recordings");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&rec).unwrap();
    let fx = call_graph_game();
    fs::write(root.join("private.exe"), &fx.file).unwrap();
    let mut writer = TraceWriter::new(Vec::new(), 100, &file_sha256(&fx.file)).unwrap();
    let mut hits = [(fx.f[8], 1)];
    writer
        .window_with_leaf(0, 1, &mut hits.clone(), &mut hits)
        .unwrap();
    fs::write(rec.join("one.shtrace"), writer.finish().unwrap()).unwrap();
    let mut o = Options {
        root,
        out: out.clone(),
        recordings: Some(rec),
        ..Options::default()
    };
    run(&o, || false, |_| {}).unwrap();
    let original = assistant_info(&out);
    assert!(original["import_sha256"].is_string());
    let denied = || {
        !assistant_command(&out)
            .arg("--describe")
            .output()
            .unwrap()
            .status
            .success()
    };
    let sessions = out.join("recordings/sessions.jsonl");
    let bytes = fs::read(&sessions).unwrap();
    fs::write(&sessions, b"PRIVATE").unwrap();
    assert!(denied());
    fs::write(&sessions, bytes).unwrap();
    o.resume = true;
    o.recordings = None;
    run(&o, || false, |_| {}).unwrap();
    let disk = assistant_info(&out);
    assert!(disk["import_sha256"].is_null());
    assert_ne!(original["pin"], disk["pin"]);
    assert!(sessions.exists());
    let next = run(&o, || false, |_| {}).unwrap();
    let replacement = assistant_info(&out);
    assert_ne!(disk["pin"], replacement["pin"]);
    assert!(!assistant_command(&out)
        .args(["--pin", disk["pin"].as_str().unwrap(), "--describe"])
        .output()
        .unwrap()
        .status
        .success());
    let manifest = fs::read(&next.report.manifest).unwrap();
    fs::write(&next.report.manifest, b"PRIVATE").unwrap();
    assert!(denied());
    fs::write(&next.report.manifest, manifest).unwrap();
    fs::write(&next.report.entry, b"PRIVATE").unwrap();
    assert!(denied());
    o.recordings = Some(tmp.path().join("missing"));
    let partial = run(&o, || false, |_| {}).unwrap();
    assert!(partial.run.partial);
    assert!(assistant_info(&out)["import_sha256"].is_null());
}
