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
    for name in ["game_start", "game_module", "game_inventory", "game_focus"] {
        assert!(tools.iter().any(|t| t["name"] == name));
    }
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
        let halted = client.start(json!({}));
        assert_eq!(halted["status"], status);
        assert!(halted.get("inventory").is_none());
        assert!(halted.get("companions").is_none());
        assert_eq!(client.call("game_inventory", json!({}))["isError"], true);
        assert_eq!(
            client.call("game_focus", json!({"question":"private"}))["isError"],
            true
        );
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
    for client in ["generic", "claude", "gemini", "antigravity", "codex"] {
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

fn project_path(workspace: &std::path::Path) -> std::path::PathBuf {
    std::fs::read_dir(workspace)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}

#[test]
fn private_focus_companion_scope_and_inventory_pages() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let mut image = sledgehammer_scan::testing::call_graph_game();
    // Two registry targets with equal support for the same role.
    for i in 0..2 {
        let needle = format!("NATIVE_{i}");
        let start = image
            .file
            .windows(8)
            .position(|w| w == needle.as_bytes())
            .unwrap();
        image.file[start..start + 6].copy_from_slice(b"HEALTH");
    }
    std::fs::write(root.join("Alpha.exe"), &image.file).unwrap();
    image.file.push(1);
    std::fs::write(root.join("PrivateDragon.dll"), &image.file).unwrap();
    let mut client = Client::launch(&root, &workspace);
    let ready = client.start(json!({}));
    assert_eq!(ready["status"], "ready");
    assert!(!ready.to_string().contains("PrivateDragon"));
    assert!(ready["unreal"].is_object());
    let module = &ready["companions"]["modules"][0];
    let id = &module["module_id"];
    assert!(id.is_string());
    assert_ne!(module["sha256"], ready["inventory"]["build"]);
    let rva = image.f[8];
    let hit = client.checked(
        "game_module",
        json!({"module_id":id,"query":format!("0x{rva:x}"),"limit":1}),
    );
    assert_eq!(hit["hits"][0]["rva"], rva);
    let inspect = client.checked("game_module", json!({"module_id":id,"rva":rva}));
    for reply in [hit, inspect] {
        assert_eq!(reply["module_id"], *id);
        assert_eq!(reply["module_sha256"], module["sha256"]);
    }
    for (tool, args) in [
        ("function_inspect", json!({"module_id":id,"rva":rva})),
        (
            "propose_candidate",
            json!({"module_id":id,"rva":rva,"goal_id":"core.save_load"}),
        ),
        ("game_module", json!({"module_id":"../PrivateDragon.dll"})),
        ("game_module", json!({"module_id":id,"query":"x","rva":rva})),
        ("game_module", json!({"module_id":id,"limit":33})),
        ("game_module", json!({"module_id":id,"rva":-1})),
        ("game_module", json!({"module_id":id,"rva":null})),
        ("game_inventory", json!({"offset":-1})),
        ("game_inventory", json!({"limit":51})),
        ("game_inventory", json!({"limit":null})),
        ("game_inventory", json!({"path":"PrivateDragon"})),
        ("game_focus", json!({"question":"core.PrivateDragon"})),
        ("game_focus", json!({"question":"PrivateDragon\n"})),
        ("game_focus", json!({"question":false})),
        (
            "game_focus",
            json!({"question":"PrivateDragon","force":true}),
        ),
    ] {
        let rejected = client.call(tool, args);
        assert_eq!(rejected["isError"], true, "{tool}");
        assert!(!rejected.to_string().contains("PrivateDragon"));
    }
    let top = client.call(
        "propose_candidate",
        json!({"module_sha256":module["sha256"],"rva":rva}),
    );
    assert!(top["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("main EXE only"));
    for payload in [
        json!({"goal_id":"core.save_load","signatures":[{"moduleId":id,"rva":rva}]}),
        json!({"goal_id":"core.save_load","rva":rva,"evidence":[{"moduleSha256":module["sha256"]}]}),
        json!({"goal_id":"core.save_load","rva":rva,"evidence":[{"MODULE-ID":id}]}),
    ] {
        let result = client.call("propose_candidate", payload);
        assert!(
            result["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("main EXE only"),
            "{result}"
        );
    }
    let nested = client.call(
        "propose_candidate",
        json!({
            "goal_id":"core.save_load","rva":rva,"evidence":[{"module_id":id,"rva":rva}]
        }),
    );
    assert!(nested["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("main EXE only"));
    let known = client.checked("game_focus", json!({"question":"Where is player health?"}));
    assert_eq!(known["goal_id"], "rpg.health_damage");
    assert_eq!(known["rivals"].as_array().unwrap().len(), 2, "{known}");
    let pinned = known["companion_clues"][0]["inspect"]["args"].clone();
    assert_eq!(pinned["module_sha256"], module["sha256"]);
    assert_eq!(
        client.checked("game_module", pinned.clone())["module_id"],
        *id
    );
    let question = json!({"question":"Where is PrivateDragon?"});
    let custom = client.call("game_focus", question.clone());
    assert!(!custom.to_string().to_lowercase().contains("privatedragon"));
    let focus = &custom["structuredContent"];
    assert_eq!(focus["created"], true);
    assert_eq!(focus["outcome"], "abstain");
    assert_eq!(client.checked("game_focus", question)["created"], false);
    let first = client.checked("game_inventory", json!({"limit":1}));
    assert_eq!(first["rows"].as_array().unwrap().len(), 1);
    assert_eq!(
        first["summary"]["installation_digest"],
        ready["installation_digest"]
    );
    assert_eq!(first["next_offset"], 1);
    let second = client.checked(
        "game_inventory",
        json!({"offset":first["next_offset"],"limit":1}),
    );
    assert_eq!(second["offset"], 1);
    assert_ne!(first["rows"], second["rows"]);
    for (tool, args) in [
        ("game_start", json!({})),
        ("goals_list", json!({})),
        ("goal_brief", json!({"goal_id":focus["goal_id"]})),
        ("game_inventory", json!({"limit":50})),
    ] {
        let reply = client.call(tool, args);
        assert_ne!(reply["isError"], true, "{tool}");
        assert!(
            !reply.to_string().to_lowercase().contains("privatedragon"),
            "{tool}"
        );
    }
    drop(client);
    image.file.push(2);
    std::fs::write(root.join("PrivateDragon.dll"), &image.file).unwrap();
    let mut replacement = Client::launch(&root, &workspace);
    let current = replacement.start(json!({}));
    let changed = &current["companions"]["modules"][0];
    assert_eq!(changed["module_id"], *id);
    assert_ne!(changed["sha256"], module["sha256"]);
    let rejected = replacement.call("game_module", pinned.clone());
    assert_eq!(rejected["isError"], true);
    assert!(rejected["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("digest mismatch"));
    let mut updated = pinned;
    updated["module_sha256"] = changed["sha256"].clone();
    assert_eq!(
        replacement.checked("game_module", updated)["module_id"],
        *id
    );
}

#[test]
fn stale_sessions_never_rebind_or_write() {
    for change in ["exe", "acquired", "replaced", "project"] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("installation");
        let workspace = temp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        let image = sledgehammer_scan::testing::call_graph_game().file;
        let exe = root.join("Alpha.exe");
        let dll = root.join("Game.dll");
        std::fs::write(&exe, &image).unwrap();
        if change == "replaced" {
            std::fs::write(&dll, &image).unwrap();
        }
        let mut client = Client::launch(&root, &workspace);
        let initial = client.start(json!({}));
        let project = project_path(&workspace);
        let goals = project.join("goals.json");
        let before = std::fs::read(&goals).unwrap();
        let mut replacement = image.clone();
        replacement[2] ^= 1;
        match change {
            "exe" => std::fs::write(&exe, &replacement).unwrap(),
            "project" => std::fs::write(project.join("project.json"), b"{}").unwrap(),
            _ => std::fs::write(&dll, &replacement).unwrap(),
        }
        for (tool, args) in [
            ("verify_candidates", json!({})),
            ("game_focus", json!({"question":"PrivateDragon"})),
            ("game_inventory", json!({})),
            ("game_module", json!({"module_id":"m01"})),
            ("goals_list", json!({})),
        ] {
            let reply = client.call(tool, args);
            assert_eq!(reply["isError"], true, "{change} {tool}");
            assert!(!reply.to_string().contains("PrivateDragon"));
        }
        let stale = client.start(json!({}));
        assert_eq!(stale["status"], "stale", "{change}");
        assert!(stale.get("companions").is_none());
        assert!(stale.get("next_goals").is_none());
        assert_eq!(std::fs::read(&goals).unwrap(), before);
        if change == "exe" {
            std::fs::write(&exe, &image).unwrap();
            assert_eq!(client.start(json!({})), stale);
        }
        if matches!(change, "acquired" | "replaced") {
            drop(client);
            let fresh = Client::launch(&root, &workspace).start(json!({}));
            assert_eq!(fresh["status"], "ready");
            assert_eq!(fresh["inventory"]["build"], initial["inventory"]["build"]);
            assert_ne!(fresh["installation_digest"], initial["installation_digest"]);
        }
    }
}

#[test]
fn paused_retry_cannot_create_a_different_project() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let image = sledgehammer_scan::testing::call_graph_game().file;
    std::fs::write(root.join("Alpha.exe"), &image).unwrap();
    assert_eq!(
        Client::launch(&root, &workspace).start(json!({}))["status"],
        "ready"
    );
    let run = RunDir::open_id(&project_path(&workspace), "game-1").unwrap();
    run.set_flag(Flag::Pause, "fixture").unwrap();
    let mut client = Client::launch(&root, &workspace);
    assert_eq!(client.start(json!({}))["status"], "paused");
    std::fs::write(root.join("New.dll"), &image).unwrap();
    run.clear_flag(Flag::Pause).unwrap();
    assert_eq!(client.start(json!({}))["status"], "stale");
    assert_eq!(std::fs::read_dir(workspace).unwrap().count(), 1);
}

#[test]
fn local_context_exposes_names_decompile_and_live_handoff_while_keeping_fence() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("installation");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir(&root).unwrap();
    let image = sledgehammer_scan::testing::call_graph_game();
    std::fs::write(root.join("Alpha.exe"), &image.file).unwrap();
    let mut companion = image.file.clone();
    companion.push(1);
    std::fs::write(root.join("GameLogic.dll"), &companion).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .arg("--game-dir")
        .arg(&root)
        .arg("--workspace")
        .arg(&workspace)
        .arg("--local-context")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut client = Client {
        stdout: BufReader::new(child.stdout.take().unwrap()),
        child,
    };

    let init = client.request(
        "initialize",
        json!({"protocolVersion":"2025-06-18","clientInfo":{"name":"local-tester"}}),
    );
    assert_eq!(init["serverInfo"]["redacted"], false);
    assert_eq!(init["serverInfo"]["local_context"], true);
    assert_eq!(init["serverInfo"]["live_active"], false);
    assert!(init["serverInfo"]["privacy_notice"]
        .as_str()
        .unwrap()
        .contains("Local dev context is ON"));

    let list = client.request("tools/list", json!({}));
    let tools = list["tools"].as_array().unwrap();
    for name in [
        "game_start",
        "game_focus",
        "game_module",
        "game_inventory",
        "decompile_target",
        "plan_live_check",
        "live_prepare",
        "export_preview",
    ] {
        assert!(tools.iter().any(|t| t["name"] == name), "missing {name}");
    }
    // Caller-supplied tools_dir is stripped from decompile_target in folder mode.
    let decompile_schema = tools
        .iter()
        .find(|t| t["name"] == "decompile_target")
        .unwrap();
    assert!(decompile_schema["inputSchema"]["properties"]
        .get("tools_dir")
        .is_none());
    let rep_schema = tools
        .iter()
        .find(|t| t["name"] == "run_replication")
        .unwrap();
    assert!(rep_schema["inputSchema"]["properties"]["strategy"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "ghidra_pcode"));
    for forbidden in [
        "approve_goal",
        "hold_goal",
        "autopilot_status",
        "live_play",
        "trace_rank",
    ] {
        assert!(!tools.iter().any(|t| t["name"] == forbidden));
        assert_eq!(client.call(forbidden, json!({}))["isError"], true);
    }

    let ready = client.start(json!({}));
    assert_eq!(ready["status"], "ready");
    assert_eq!(ready["local_context"], true);
    assert_eq!(ready["live_handoff"]["eligible"], true);

    // Unredacted search and inspect reveal real strings and registry names.
    let search = client.checked("anchor_search", json!({"query":"NATIVE_0"}));
    assert!(
        search.to_string().contains("NATIVE_0"),
        "expected unredacted registry name: {search}"
    );
    let inspect = client.checked(
        "function_inspect",
        json!({"rva": format!("0x{:X}", image.f[8])}),
    );
    assert!(
        inspect.to_string().contains("spawn failed"),
        "expected unredacted string in function_inspect: {inspect}"
    );

    // Companion search and inspect reveal unredacted names while still isolating RVAs.
    let mod_id = ready["companions"]["modules"][0]["module_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mod_search = client.checked(
        "game_module",
        json!({"module_id": mod_id, "query": "NATIVE_0"}),
    );
    assert_eq!(mod_search["hits"][0]["registry"], "NATIVE_0");
    let mod_rva = mod_search["hits"][0]["rva"].as_u64().unwrap();
    let mod_inspect = client.checked("game_module", json!({"module_id": mod_id, "rva": mod_rva}));
    assert!(mod_inspect["registry_names"]
        .as_array()
        .unwrap()
        .iter()
        .any(|n| n == "NATIVE_0"));

    // Companion references are still refused by goal tools.
    assert_eq!(
        client.call(
            "propose_candidate",
            json!({"goal_id":"core.frame_tick","module_id":mod_id,"rva":mod_rva})
        )["isError"],
        true
    );

    // decompile_target rejects caller-supplied tools_dir, and without Ghidra reports a clear local error.
    assert_eq!(
        client.call(
            "decompile_target",
            json!({"rva": format!("0x{:X}", image.f[8]), "tools_dir": "/tmp/untrusted"})
        )["isError"],
        true
    );
    let decompile_reply = client.call(
        "decompile_target",
        json!({"rva": format!("0x{:X}", image.f[8])}),
    );
    // In CI without Ghidra installed, decompile_target returns an informative toolchain error rather than opaque generic text.
    if decompile_reply["isError"] == true {
        let msg = decompile_reply["content"][0]["text"].as_str().unwrap();
        assert!(!msg.contains("Goal tool failed. Check the listed argument schema"));
    }

    // plan_live_check, live_prepare, and export_preview work cleanly.
    let plan = client.checked("plan_live_check", json!({"goal_id":"core.save_load"}));
    assert_eq!(plan["live_allowed"], true, "{plan}");
    let prepared = client.checked("live_prepare", json!({}));
    assert_eq!(prepared["ready"], true, "{prepared}");
    assert!(
        std::path::Path::new(prepared["live_setup"]["mission_path"].as_str().unwrap()).is_file()
    );
    assert!(
        std::path::Path::new(prepared["live_setup"]["profile_path"].as_str().unwrap()).is_file()
    );
    assert!(
        std::path::Path::new(prepared["live_setup"]["directions_path"].as_str().unwrap()).is_file()
    );
    let preview = client.checked("export_preview", json!({}));
    assert!(preview["approved_bindings"].is_array(), "{preview}");
    assert_eq!(preview["counts"]["exportable_approved"], 0, "{preview}");

    // Anti-cheat in an installation refuses live_handoff and plan_live_check even in --local-context.
    drop(client);
    let ac_root = temp.path().join("guarded");
    let ac_ws = temp.path().join("guarded-ws");
    std::fs::create_dir(&ac_root).unwrap();
    std::fs::write(ac_root.join("Alpha.exe"), &image.file).unwrap();
    std::fs::write(ac_root.join("EasyAntiCheat_x64.dll"), b"marker").unwrap();
    let mut ac_child = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .args(["--game-dir"])
        .arg(&ac_root)
        .args(["--workspace"])
        .arg(&ac_ws)
        .arg("--local-context")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ac = Client {
        stdout: BufReader::new(ac_child.stdout.take().unwrap()),
        child: ac_child,
    };
    let ac_ready = ac.start(json!({}));
    assert_eq!(ac_ready["live_handoff"]["eligible"], false);
    let ac_plan = ac.checked("plan_live_check", json!({"goal_id":"core.save_load"}));
    assert_eq!(ac_plan["live_allowed"], false, "{ac_plan}");
    let ac_prep = ac.call("live_prepare", json!({}));
    assert_eq!(ac_prep["isError"], true, "{ac_prep}");
}

#[test]
fn client_config_propagates_local_context_and_rejects_duplicates() {
    let temp = tempfile::tempdir().unwrap();
    let dup = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .args(["--game-dir", "folder", "--local-context", "--local-context"])
        .output()
        .unwrap();
    assert!(!dup.status.success());

    for client in ["generic", "claude", "gemini", "antigravity", "codex"] {
        let output = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
            .current_dir(temp.path())
            .args([
                "--game-dir",
                "missing folder",
                "--exe",
                "Alpha.exe",
                "--local-context",
                "--client-config",
                client,
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{client}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("--local-context"), "{client}: {text}");
    }
}
