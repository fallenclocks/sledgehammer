//! End-to-end checks for the explicit, local-only stdio activity option.
use serde_json::{json, Value};
use sledgehammer_discover::{
    naming::file_sha256,
    offline::{self, Options},
};
use sledgehammer_mcp::research::Research;
use sledgehammer_scan::testing::call_graph_game;
use sledgehammer_trace::TraceWriter;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

fn command(storage: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"));
    for key in [
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
        "HOME",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
    ] {
        cmd.env(key, storage);
    }
    cmd
}

fn send(cmd: &mut Command, requests: &[Value]) -> Vec<Value> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for request in requests {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = child.wait_with_output().unwrap();
    String::from_utf8(success(output))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn success(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = vec![];
    for item in fs::read_dir(root).unwrap() {
        let p = item.unwrap().path();
        if p.is_dir() {
            all.extend(files(&p));
        } else {
            all.push((p.clone(), fs::read(p).unwrap()));
        }
    }
    all.sort();
    all
}

fn fixture(base: &Path) -> Options {
    let root = base.join("source");
    let out = base.join("private-project");
    let rec = base.join("recordings");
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
    let options = Options {
        root,
        out,
        recordings: Some(rec),
        ..Default::default()
    };
    offline::run(&options, || false, |_| {}).unwrap();
    options
}

fn request(name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":"PRIVATE-ID","method":"tools/call","params":{"name":name,"arguments":arguments}})
}

#[test]
fn ordinary_client_retries_on_recognized_call_after_slots_free_up() {
    let tmp = tempfile::tempdir().unwrap();
    let out = fixture(tmp.path()).out;
    let storage = tmp.path().join("state");
    fs::create_dir(&storage).unwrap();
    let research = || {
        let mut cmd = command(&storage);
        cmd.args([
            "--research-only",
            "--desktop-activity",
            "antigravity",
            "--project",
        ])
        .arg(&out);
        cmd
    };
    let init = json!({"jsonrpc":"2.0","method":"initialize","id":1});
    send(&mut research(), std::slice::from_ref(&init));
    let dir = files(&storage)
        .into_iter()
        .find(|(p, _)| p.ends_with("0.json"))
        .unwrap()
        .0
        .parent()
        .unwrap()
        .to_owned();
    let mut locks: Vec<_> = (0..24)
        .map(|index| {
            let file = fs::File::options()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(dir.join(format!("{index}.lock")))
                .unwrap();
            file.try_lock().unwrap();
            file
        })
        .collect();
    let mut child = research()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap()).lines();
    writeln!(stdin, "{init}").unwrap();
    assert!(output.next().unwrap().unwrap().contains("serverInfo"));
    locks.pop();
    writeln!(stdin, "{}", request("unknown", json!({}))).unwrap();
    output.next().unwrap().unwrap();
    assert!(!dir.join("23.json").exists());
    writeln!(stdin, "{}", request("investigate", json!({}))).unwrap();
    drop(stdin);
    output.next().unwrap().unwrap();
    assert!(child.wait().unwrap().success());
    let record: Value = serde_json::from_slice(&fs::read(dir.join("23.json")).unwrap()).unwrap();
    assert_eq!(record["session"]["client"], "Antigravity");
    assert_eq!(record["session"]["recent"][0]["tool"], "Research");
}

#[test]
fn research_rejects_republished_report_without_revision_or_import_change() {
    let tmp = tempfile::tempdir().unwrap();
    let mut options = fixture(tmp.path());
    let args = ["--project".into(), options.out.display().to_string()];
    let old = Research::open(&args).unwrap();
    let call = request("investigate", json!({}));
    let before = old.handle(&call).unwrap()["result"]["structuredContent"].clone();
    options.resume = true;
    offline::run(&options, || false, |_| {}).unwrap();
    let after = Research::open(&args).unwrap().handle(&call).unwrap()["result"]
        ["structuredContent"]
        .clone();
    assert_eq!(before["revision"], after["revision"]);
    assert_eq!(before["import_sha256"], after["import_sha256"]);
    assert_ne!(before["report_sha256"], after["report_sha256"]);
    assert_eq!(old.handle(&call).unwrap()["result"]["isError"], true);
}

#[test]
fn opt_in_is_pinned_redacted_and_never_writes_to_the_project() {
    let tmp = tempfile::tempdir().unwrap();
    let out = fixture(tmp.path()).out;
    let before = files(&out);
    let storage = tmp.path().join("activity");
    fs::create_dir(&storage).unwrap();
    let assistant = || {
        let mut cmd = command(&storage);
        cmd.arg("--assistant-project").arg(&out);
        cmd
    };
    let info: Value =
        serde_json::from_slice(&success(assistant().arg("--describe").output().unwrap())).unwrap();
    let pin = info["pin"].as_str().unwrap();
    let pinned = || {
        let mut cmd = assistant();
        cmd.args(["--pin", pin]);
        cmd
    };
    for label in ["codex", "claude", "antigravity"] {
        for enabled in [false, true] {
            let mut cmd = pinned();
            if enabled {
                cmd.args(["--desktop-activity", label]);
            }
            let text = String::from_utf8(success(
                cmd.args(["--client-config", label]).output().unwrap(),
            ))
            .unwrap();
            let args: Value = if label == "codex" {
                serde_json::from_str(text.split_once("args = ").unwrap().1).unwrap()
            } else {
                let config: Value = serde_json::from_str(&text).unwrap();
                let entry = &config["mcpServers"]["sledgehammer_research"];
                assert!(entry["command"].is_string());
                if label == "antigravity" {
                    assert_eq!(entry.as_object().unwrap().len(), 2);
                    assert!(entry.get("type").is_none());
                } else {
                    assert_eq!(entry["type"], "stdio");
                }
                entry["args"].clone()
            };
            assert_eq!(args[3], pin);
            assert_eq!(args.as_array().unwrap().len(), if enabled { 6 } else { 4 });
            if enabled {
                assert_eq!(args[4], "--desktop-activity");
                assert_eq!(args[5], label);
            }
        }
    }
    for bad in [
        vec!["--desktop-activity", "codex"],
        vec!["--pin", pin, "--desktop-activity", "unknown"],
        vec![
            "--pin",
            pin,
            "--desktop-activity",
            "antigravity",
            "--client-config",
            "claude",
        ],
        vec![
            "--pin",
            pin,
            "--desktop-activity",
            "codex",
            "--client-config",
            "claude",
        ],
        vec![
            "--pin",
            pin,
            "--desktop-activity",
            "local-check",
            "--client-config",
            "codex",
        ],
        vec!["--pin", pin, "--desktop-activity", "codex", "--describe"],
    ] {
        assert!(!assistant().args(bad).output().unwrap().status.success());
    }
    let research = |client: &str| {
        let mut cmd = command(&storage);
        cmd.args(["--research-only", "--desktop-activity", client, "--project"])
            .arg(&out);
        cmd
    };
    assert!(!research("local-check").output().unwrap().status.success());
    let init = json!({"jsonrpc":"2.0","id":"PRIVATE-ID","method":"initialize","params":{"clientInfo":{"name":"PRIVATE-CLIENT"}}});
    let explain = request("explain_evidence", json!({}));
    let baseline = send(&mut pinned(), &[init.clone(), explain.clone()]);
    let ignored = [
        json!({"method":"initialize"}),
        json!({"method":"tools/call","params":{"name":"explain_evidence"}}),
        json!({"method":"tools/list","id":1}),
        json!({"method":"ping","id":2}),
        request("PRIVATE-UNKNOWN", json!({})),
    ];
    send(pinned().args(["--desktop-activity", "codex"]), &ignored);
    send(&mut research("antigravity"), &ignored);
    send(
        command(&storage)
            .args(["--research-only", "--project"])
            .arg(&out),
        &[init.clone(), request("investigate", json!({}))],
    );
    assert_eq!(fs::read_dir(&storage).unwrap().count(), 0);
    let blocked = tmp.path().join("file");
    fs::write(&blocked, b"unchanged").unwrap();
    let denied = send(
        command(&blocked)
            .arg("--assistant-project")
            .arg(&out)
            .args(["--pin", pin, "--desktop-activity", "codex"]),
        &[init.clone(), explain.clone()],
    );
    assert_eq!(denied, baseline);
    let unavailable = send(
        command(&blocked)
            .arg("--assistant-project")
            .arg(&out)
            .args(["--pin", pin, "--desktop-activity", "local-check"]),
        &[init.clone(), explain.clone()],
    );
    assert_eq!(unavailable, baseline);
    assert!(baseline[0]["result"].get("_meta").is_none());
    assert_eq!(fs::read(blocked).unwrap(), b"unchanged");
    let replies = send(
        pinned().args(["--desktop-activity", "codex"]),
        &[
            init.clone(),
            explain.clone(),
            request("next_experiment", json!({"path":"PRIVATE-ARG"})),
        ],
    );
    assert_eq!(replies[..2], baseline);
    assert_eq!(replies[2]["result"]["isError"], true);
    send(
        &mut research("claude"),
        &[
            request("investigate", json!({})),
            request("plan_test", json!({"function":"PRIVATE-ARG"})),
        ],
    );
    let mut diagnostic = send(
        pinned().args(["--desktop-activity", "local-check"]),
        &[init, explain],
    );
    let meta = diagnostic[0]["result"]
        .as_object_mut()
        .unwrap()
        .remove("_meta")
        .unwrap();
    let activity_id = meta["sledgehammerActivityId"].as_str().unwrap();
    assert_eq!(activity_id.len(), 16);
    assert!(activity_id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_ne!(activity_id, "PRIVATE-ID");
    assert_eq!(diagnostic, baseline);
    assert_eq!(before, files(&out));
    let records = files(&storage);
    let sessions = records
        .iter()
        .filter_map(|(_, bytes)| serde_json::from_slice::<Value>(bytes).ok())
        .map(|value| value["session"].clone())
        .collect::<Vec<_>>();
    assert_eq!(sessions.len(), 3);
    let local = sessions
        .iter()
        .find(|s| s["client"] == "LocalCheck")
        .unwrap();
    assert_eq!(local["id"], activity_id);
    for s in sessions {
        assert_eq!(s["closed"], true);
        assert!(s["active"].is_null());
        let recent = &s["recent"];
        if s["client"] == "LocalCheck" {
            assert_eq!(recent[0]["tool"], "ExplainEvidence");
            assert_eq!(recent[0]["outcome"], "Succeeded");
            continue;
        }
        assert_eq!(recent.as_array().unwrap().len(), 2);
        assert_eq!(recent[0]["outcome"], "Refused");
        assert_eq!(recent[1]["outcome"], "Succeeded");
        match s["client"].as_str() {
            Some("Codex") => {
                assert_eq!(recent[0]["tool"], "NextExperiment");
                assert_eq!(recent[1]["tool"], "ExplainEvidence");
            }
            Some("Claude") => assert!(recent
                .as_array()
                .unwrap()
                .iter()
                .all(|item| item["tool"] == "Research")),
            _ => panic!("unknown client"),
        }
    }
    for (_, bytes) in &records {
        let text = String::from_utf8_lossy(bytes);
        for marker in [
            "PRIVATE",
            "private-project",
            "private.exe",
            "investigate",
            "plan_test",
            "clientInfo",
            "arguments",
        ] {
            assert!(!text.contains(marker), "unexpected data: {marker}");
        }
    }
}
