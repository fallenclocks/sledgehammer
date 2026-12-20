//! Directory-mode protocol tests using only generated images.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

use serde_json::{json, Value};
use sledgehammer_autopilot::rundir::{Flag, RunDir};
use sledgehammer_scan::testing::{PeBuilder, SCN_CODE};

struct Client {
    child: Child,
    stdout: BufReader<ChildStdout>,
}

impl Client {
    fn launch(root: &std::path::Path, workspace: &std::path::Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
            .arg("--game-dir")
            .arg(root)
            .arg("--workspace")
            .arg(workspace)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            stdout: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn checked(&mut self, name: &str, args: Value) -> Value {
        let reply = self.call(name, args);
        assert_ne!(reply["isError"], true, "{name}: {reply}");
        reply["structuredContent"].clone()
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let msg = json!({"jsonrpc":"2.0","id":7,"method":method,"params":params});
        writeln!(self.child.stdin.as_mut().unwrap(), "{msg}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], 7);
        reply["result"].clone()
    }

    fn call(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name":name,"arguments":args}))
    }

    fn start(&mut self, args: Value) -> Value {
        let reply = self.poll_start(args);
        assert_ne!(reply["isError"], true, "{reply}");
        reply["structuredContent"].clone()
    }

    fn poll_start(&mut self, mut args: Value) -> Value {
        for _ in 0..100 {
            let reply = self.call("game_start", args);
            let summary = &reply["structuredContent"];
            if summary["status"] != "preparing" {
                return reply;
            }
            assert!(summary["retry_after_ms"].is_number());
            args = json!({});
        }
        panic!("fixture preparation did not finish")
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.child.stdin.take();
        self.child.wait().unwrap();
    }
}

#[test]
fn offline_handshake_selection_and_goals() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    let workspace = temp.path().join("private");
    let mut client = Client::launch(&root, &workspace);
    // No folder exists until after the handshake.
    let init = client.request(
        "initialize",
        json!({"protocolVersion":"2025-06-18","clientInfo":{"name":"fixture"}}),
    );
    assert!(init["instructions"]
        .as_str()
        .unwrap()
        .contains("game_start {}"));
    assert_eq!(client.request("ping", json!({})), json!({}));
    let list = client.request("tools/list", json!({}));
    let tools = list["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "game_start"));
    for name in [
        "approve_goal",
        "live_play",
        "trace_rank",
        "autopilot_status",
        "hold_goal",
        "decompile_target",
    ] {
        assert!(!tools.iter().any(|t| t["name"] == name));
        assert_eq!(client.call(name, json!({}))["isError"], true);
    }
    assert_eq!(client.call("goals_list", json!({}))["isError"], true);
    assert_eq!(
        client.call("game_start", json!({"project":"other"}))["isError"],
        true
    );
    assert!(!workspace.exists());
    std::fs::create_dir(&root).unwrap();
    for name in ["Alpha.exe", "Bravo.exe"] {
        let image = PeBuilder::new()
            .section(".text", SCN_CODE, vec![0x90, 0xc3])
            .build_file();
        std::fs::write(root.join(name), image).unwrap();
    }
    let choice = client.start(json!({}));
    assert_eq!(choice["status"], "needs_exe", "{choice}");
    assert_eq!(
        client.call("game_start", json!({"exe":"../Alpha.exe"}))["isError"],
        true
    );
    let ready = client.start(json!({"exe":"Alpha.exe"}));
    assert_eq!(ready["status"], "ready", "{ready}");
    assert!(!ready
        .to_string()
        .contains(temp.path().file_name().unwrap().to_str().unwrap()));
    assert_eq!(client.request("tools/list", json!({})), list);
    assert_eq!(
        client.call("game_start", json!({"exe":"Bravo.exe"}))["isError"],
        true
    );
    let goals = client.call("goals_list", json!({}));
    assert_eq!(goals["structuredContent"]["redacted"], true, "{goals}");
    let id = &goals["structuredContent"]["goals"][0]["id"];
    assert!(id.is_string(), "{goals}");
    assert!(client.call("goal_brief", json!({"goal_id":id}))["structuredContent"].is_object());
    let invalid = client.call(
        "propose_candidate",
        json!({"goal_id":id,"counterevidence":"none"}),
    );
    assert!(
        invalid["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("counterevidence"),
        "{invalid}"
    );
    let refused = client.call(
        "propose_candidate",
        json!({"goal_id":id,"evidence":[{"path":root.join("Bravo.exe")}]}),
    );
    assert!(refused["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("protections"));
    assert_eq!(
        client.call(
            "run_replication",
            json!({"goal_id":id,"strategy":"ghidra_pcode"})
        )["isError"],
        true
    );
    assert_eq!(client.start(json!({}))["status"], "ready");
    let project = std::fs::read_dir(&workspace)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let run = RunDir::open_id(&project, "game-1").unwrap();
    for (flag, status) in [(Flag::Pause, "paused"), (Flag::Stop, "stopped")] {
        run.set_flag(flag, "fixture").unwrap();
        assert_eq!(client.call("goals_list", json!({}))["isError"], true);
        assert_eq!(client.start(json!({}))["status"], status);
        run.clear_flag(flag).unwrap();
    }
}

#[test]
fn rejects_conflicting_or_incomplete_options() {
    for args in [
        "--game-dir",
        "--game-dir --exe",
        "--game-dir folder --workspace",
        "--game-dir folder --live",
        "--game-dir folder --exe a --exe b",
        "--game-dir folder --project dir",
        "--game-dir folder --workspace --live",
        "--game-dir folder --backend other",
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn client_configs_are_portable_and_do_not_prepare() {
    let temp = tempfile::tempdir().unwrap();
    for client in ["generic", "claude", "antigravity", "codex"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
            .current_dir(temp.path())
            .args([
                "--game-dir",
                "missing folder",
                "--exe",
                "Alpha.exe",
                "--client-config",
                client,
            ])
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("--client-config"));
        if client == "codex" {
            assert!(text.starts_with("[mcp_servers.sledgehammer_game]"));
            continue;
        }
        let config: Value = serde_json::from_str(&text).unwrap();
        let entry = if client == "generic" {
            &config
        } else {
            &config["mcpServers"]["sledgehammer_game"]
        };
        assert!(std::path::Path::new(entry["command"].as_str().unwrap()).is_absolute());
        assert_eq!(
            entry["args"],
            json!([
                "--game-dir",
                temp.path().join("missing folder"),
                "--workspace",
                temp.path().join(".sledgehammer-local").join("games"),
                "--exe",
                "Alpha.exe"
            ])
        );
    }
    assert_eq!(std::fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[test]
fn caller_can_verify_a_lead_and_reopen_it_after_releasing_the_lock() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("game");
    let workspace = temp.path().join("private");
    std::fs::create_dir(&root).unwrap();
    let image = sledgehammer_scan::testing::call_graph_game();
    std::fs::write(root.join("Example.exe"), image.file).unwrap();
    let mut first = Client::launch(&root, &workspace);
    first.request(
        "initialize",
        json!({"clientInfo":{"name":"Fixture Caller"}}),
    );
    let ready = first.start(json!({}));
    assert_eq!(ready["selected"], "Example.exe");
    let list = first.checked("goals_list", json!({}));
    let goal = list["goals"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["kind"] == "function" && g["status"] == "pending")
        .unwrap();
    let id = &goal["id"];
    let args = json!({"goal_id":id});
    let proposal = first.checked("propose_candidate",json!({
        "goal_id":id, "rva":image.f[8], "auto_sig":true,
        "counterevidence":"The caller at the adjacent address only forwards the call and never writes the shared global.",
        "evidence":[{"kind":"static_anchor","summary":"References the shared global and calls the first registered function.","source_ref":format!("fn:0x{:08X}",image.f[8])}]
    }));
    assert_eq!(proposal["status"], "lead");
    for malformed in [Value::Null, json!(false), json!(42), json!("  ")] {
        assert_eq!(
            first.call("verify_candidates", json!({"goal_id":malformed}))["isError"],
            true
        );
    }
    let verified = first.checked("verify_candidates", args.clone());
    assert_eq!(verified["verified"], 1, "{verified}");
    let judgement = first.checked("judge_goal", args.clone());
    assert_eq!(judgement["evaluated"], 1);
    let suggestions = judgement["judgements"][0]["suggested_replications"]
        .as_array()
        .unwrap();
    assert!(!suggestions.is_empty());
    for check in suggestions {
        assert_eq!(check["tool"], "run_replication");
        assert_eq!(
            check["arguments"],
            json!({"goal_id":id,"strategy":check["strategy"]})
        );
        assert!(matches!(
            check["strategy"].as_str(),
            Some("orthogonal_signature" | "rival_elimination" | "struct_slice")
        ));
        assert!(check.get("command_hint").is_none());
        assert!(check["why"].is_string());
    }
    let bounced = first.checked(
        "request_approval",
        json!({"goal_id":id,"summary":"Review this verified fixture lead."}),
    );
    assert_eq!(bounced["outcome"], "bounced");
    assert!(bounced["next_action"]
        .as_str()
        .unwrap()
        .contains("run_replication"));
    assert_eq!(
        bounced["judgement"]["suggested_replications"].as_array(),
        Some(suggestions)
    );
    assert_eq!(first.call("approve_goal", args.clone())["isError"], true);
    let refreshed = first.start(json!({}));
    assert_ne!(refreshed["counts"], ready["counts"]);
    let mut second = Client::launch(&root, &workspace);
    second.request("initialize", json!({"clientInfo":{"name":"Other Caller"}}));
    let busy = second.poll_start(json!({}));
    assert_eq!(busy["isError"], true, "{busy}");
    assert!(busy["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Another MCP server"));
    drop(first);
    let reopened = second.start(json!({}));
    assert_eq!(reopened["counts"], refreshed["counts"]);
    let brief = second.checked("goal_brief", args);
    assert_eq!(brief["goal"]["status"], "lead");
    assert!(
        brief["goal"]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|ev| ev["attested_by"] == "agent:fixture-caller"),
        "{brief}"
    );
    check_private_queue(&mut second, &workspace, id, &ready["build"], image.f[8]);
    for response in [
        ready, proposal, verified, judgement, refreshed, busy, reopened, brief,
    ] {
        let text = response.to_string();
        for private in [
            "spawn failed",
            "NATIVE_0",
            temp.path().file_name().unwrap().to_str().unwrap(),
        ] {
            assert!(!text.contains(private), "leaked {private}: {text}");
        }
    }
}

// Seed synthetic private notes in the same records the maintainer surface reads.
// No decision tool is invoked, and the saved example explicitly rejects the request.
fn check_private_queue(
    client: &mut Client,
    workspace: &std::path::Path,
    id: &Value,
    build: &Value,
    rva: u32,
) {
    let project = std::fs::read_dir(workspace)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let dir = project.join("approvals");
    std::fs::create_dir_all(&dir).unwrap();
    let attempt = json!({
        "schema":"sledgehammer.replication-attempt/1","id":"rep-1-1","created_ms":1,
        "goal_id":id,"build":build,"candidate_rva":rva,"strategy":"rival_elimination",
        "hypothesis":"PRIVATE_SENTINEL hypothesis", "command":"PRIVATE_SENTINEL command",
        "outcome":"inconclusive","summary":"PRIVATE_SENTINEL result","recorded_by":"fixture",
        "evidence_refs":["class:PRIVATE_SENTINEL"],"suggested_human_test":"PRIVATE_SENTINEL test"
    });
    std::fs::write(dir.join("replications.jsonl"), format!("{attempt}\n")).unwrap();
    let request = client.call("request_approval",json!({
        "goal_id":id, "summary":"PRIVATE_SENTINEL review this lead",
        "counterevidence":"PRIVATE_SENTINEL the rival has no matching call to the registered function.",
        "testing_suggestions":["PRIVATE_SENTINEL confirm the observed result manually."]
    }));
    assert!(!request.to_string().contains("PRIVATE_SENTINEL"));
    let result = &request["structuredContent"];
    assert_eq!(result["outcome"], "queued", "{request}");
    let request_id = &result["request"]["id"];
    assert!(request_id.is_string());
    let pending = client.call("check_approvals", json!({"request_id":request_id}));
    assert!(!pending.to_string().contains("PRIVATE_SENTINEL"));
    assert_eq!(
        pending["structuredContent"]["pending_needs_decision"][0]["id"],
        *request_id
    );
    let decision = json!({
        "schema":"sledgehammer.approval-decision/1","request_id":request_id,
        "goal_id":id,"build":build,"decided_ms":2,"decision":"rejected",
        "reason":"PRIVATE_SENTINEL reason","decided_by":"PRIVATE_SENTINEL owner"
    });
    std::fs::write(dir.join("decisions.jsonl"), format!("{decision}\n")).unwrap();
    let decided = client.call("check_approvals", json!({}));
    assert!(!decided.to_string().contains("PRIVATE_SENTINEL"));
    assert_eq!(
        decided["structuredContent"]["decided"][0]["decision"]["decision"],
        "rejected"
    );
    for reply in [&request, &pending, &decided] {
        assert_eq!(
            serde_json::from_str::<Value>(reply["content"][0]["text"].as_str().unwrap()).unwrap(),
            reply["structuredContent"]
        );
    }
}

#[test]
fn pages_choices_before_selecting_an_executable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    std::fs::create_dir(&root).unwrap();
    let image = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0x90, 0xc3])
        .build_file();
    for i in 0..13 {
        std::fs::write(root.join(format!("Choice{i:02}.exe")), &image).unwrap();
    }
    let mut client = Client::launch(&root, &temp.path().join("private"));
    assert_eq!(
        client.call("game_start", json!({"candidate_offset":0}))["isError"],
        true
    );
    let page = client.start(json!({}));
    assert_eq!(page["status"], "needs_exe");
    assert_eq!(page["next_offset"], 12);
    assert!(!page["next_action"].as_str().unwrap().contains("--exe"));
    let first = &page["candidates"][0]["path"];
    for args in [
        json!({"candidate_offset":13}),
        json!({"candidate_offset":-1}),
        json!({"candidate_offset":"12"}),
        json!({"candidate_offset":0,"exe":first}),
    ] {
        assert_eq!(client.call("game_start", args)["isError"], true);
    }
    let last = client.start(json!({"candidate_offset":12}));
    assert_eq!(last["candidate_offset"], 12);
    assert_eq!(last["candidate_count"], 13);
    assert!(last["next_offset"].is_null());
    assert_eq!(
        client.call("game_start", json!({"exe":first}))["isError"],
        true
    );
    let chosen = &last["candidates"][0]["path"];
    let ready = client.start(json!({"exe":chosen}));
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["selected"], *chosen);
}

#[test]
fn retry_after_halt_or_failed_choice_stays_on_the_same_executable() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    let workspace = temp.path().join("private");
    std::fs::create_dir(&root).unwrap();
    let image = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0x90, 0xc3])
        .build_file();
    let alpha = root.join("Alpha.exe");
    std::fs::write(&alpha, &image).unwrap();
    let mut initial = Client::launch(&root, &workspace);
    assert_eq!(initial.start(json!({}))["status"], "ready");
    drop(initial);
    let project = std::fs::read_dir(&workspace)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let run = RunDir::open_id(&project, "game-1").unwrap();

    run.set_flag(Flag::Pause, "fixture").unwrap();
    let mut automatic = Client::launch(&root, &workspace);
    assert_eq!(automatic.start(json!({}))["status"], "paused");
    std::fs::write(root.join("Bravo.exe"), &image).unwrap();
    run.clear_flag(Flag::Pause).unwrap();
    let resumed = automatic.start(json!({}));
    assert_eq!(resumed["selected"], "Alpha.exe");
    assert_eq!(resumed["status"], "ready");
    drop(automatic);

    run.set_flag(Flag::Stop, "fixture").unwrap();
    let mut explicit = Client::launch(&root, &workspace);
    assert_eq!(explicit.start(json!({}))["status"], "needs_exe");
    assert_eq!(
        explicit.start(json!({"exe":"Alpha.exe"}))["status"],
        "stopped"
    );
    assert_eq!(explicit.start(json!({}))["status"], "stopped");
    assert_eq!(
        explicit.call("game_start", json!({"exe":"Bravo.exe"}))["isError"],
        true
    );
    drop(explicit);
    run.clear_flag(Flag::Stop).unwrap();

    let mut retry = Client::launch(&root, &workspace);
    assert_eq!(retry.start(json!({}))["status"], "needs_exe");
    // Invalidate one generated image after selection options have been listed.
    std::fs::write(&alpha, b"fixture").unwrap();
    assert_eq!(
        retry.poll_start(json!({"exe":"Alpha.exe"}))["isError"],
        true
    );
    assert_eq!(retry.poll_start(json!({}))["isError"], true);
    assert_eq!(
        retry.call("game_start", json!({"exe":"Bravo.exe"}))["isError"],
        true
    );
    std::fs::write(&alpha, &image).unwrap();
    assert_eq!(retry.start(json!({}))["selected"], "Alpha.exe");
}

#[test]
fn explicit_first_page_never_prepares_a_newly_unique_candidate() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    let workspace = temp.path().join("private");
    std::fs::create_dir(&root).unwrap();
    let image = PeBuilder::new()
        .section(".text", SCN_CODE, vec![0x90, 0xc3])
        .build_file();
    std::fs::write(root.join("Alpha.exe"), &image).unwrap();
    std::fs::write(root.join("Bravo.exe"), &image).unwrap();
    let mut client = Client::launch(&root, &workspace);
    assert_eq!(client.start(json!({}))["status"], "needs_exe");
    std::fs::write(root.join("Bravo.exe"), b"fixture").unwrap();
    let reply = client.poll_start(json!({"candidate_offset":0}));
    assert_eq!(reply["isError"], true, "{reply}");
    assert!(reply["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("game_start {}"));
    assert!(!workspace.exists());
    assert_eq!(client.start(json!({}))["selected"], "Alpha.exe");
}
