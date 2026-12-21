//! A harvest taken in the running game replaces the harvest of the EXE file.

use serde_json::json;
use sha2::{Digest, Sha256};
use sledgehammer_discover::live::harvest_image;
use sledgehammer_mcp::Session;
use sledgehammer_scan::testing::{call_graph_game, DEFAULT_IMAGE_BASE};
use sledgehammer_scan::PeImage;

#[test]
fn a_live_harvest_replaces_the_file_harvest() {
    let fx = call_graph_game();
    let sha: String = Sha256::digest(&fx.file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let mut s = Session::open(&fx.file, None).unwrap();

    let wrong = harvest_image(&mapped, &"00".repeat(32), "test");
    assert!(s.use_harvest(wrong).unwrap_err().contains("harvested from"));

    s.use_harvest(harvest_image(
        &mapped,
        &sha,
        "in-process, 1 s after the first frame",
    ))
    .unwrap();
    let r = s
        .handle(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "overview", "arguments": {} } }))
        .unwrap();
    let o = &r["result"]["structuredContent"];
    assert_eq!(o["harvest"], "in-process, 1 s after the first frame", "{o}");
    assert_eq!(o["named_by_evidence"]["registry_name"], 8, "{o}");
    assert!(o["functions_in_call_graph"].as_u64().unwrap() >= 3, "{o}");
}

fn trace_bytes(sha: &str, f: u32) -> Vec<u8> {
    let mut w = sledgehammer_trace::TraceWriter::new(Vec::new(), 100, sha).unwrap();
    for i in 0..20u64 {
        w.window(i * 100, 10, &mut [(f, 1)]).unwrap();
    }
    w.finish().unwrap()
}

#[test]
fn a_recordings_folder_loads_traces_and_merges_harvests() {
    let fx = call_graph_game();
    let sha: String = Sha256::digest(&fx.file)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mapped = PeImage::from_mapped(&fx.mapped, DEFAULT_IMAGE_BASE).unwrap();
    let mut full = harvest_image(&mapped, &sha, "run 2");
    let write = (fx.f[8], fx.global);
    assert!(full.graph.globals.contains(&write));
    full.graph.global_writes.push(write);
    let mut early = full.clone();
    early.graph.calls.clear();
    early.graph.global_writes.clear();

    let dir = tempfile::tempdir().unwrap();
    let run1 = dir.path().join("20261211-180000-rdr2/record");
    let run2 = dir.path().join("20261211-190000-rdr2/record");
    std::fs::create_dir_all(&run1).unwrap();
    std::fs::create_dir_all(&run2).unwrap();
    std::fs::write(
        run1.join("harvest-a.json"),
        serde_json::to_vec(&early).unwrap(),
    )
    .unwrap();
    std::fs::write(
        run2.join("harvest-b.json"),
        serde_json::to_vec(&full).unwrap(),
    )
    .unwrap();
    let mut invalid = full.clone();
    invalid.graph.globals.clear();
    std::fs::write(
        run2.join("harvest-invalid.json"),
        serde_json::to_vec(&invalid).unwrap(),
    )
    .unwrap();
    std::fs::write(run1.join("a.shtrace"), trace_bytes(&sha, fx.f[8])).unwrap();
    std::fs::write(run2.join("b.shtrace"), trace_bytes(&sha, fx.f[9])).unwrap();
    std::fs::write(
        run2.join("other.shtrace"),
        trace_bytes(&"00".repeat(32), fx.f[9]),
    )
    .unwrap();
    std::fs::write(run2.join("results.jsonl"), "{}").unwrap();

    let found = sledgehammer_mcp::scan_recordings(dir.path(), &sha);
    assert_eq!(found.traces.len(), 2);
    assert!(
        found.traces[0].0.starts_with("20261211-180000"),
        "{}",
        found.traces[0].0
    );
    assert_eq!(found.harvest_files, 2);
    assert_eq!(found.skipped.len(), 2, "{:?}", found.skipped);
    assert!(found.skipped[0].contains("without a matching reference"));
    assert!(found.skipped[1].contains("another build"));
    let h = found.harvest.unwrap();
    assert_eq!(h.graph, full.graph);
    assert_eq!(h.graph.global_writes, vec![write]);

    // The binary takes the folder.
    let exe = dir.path().join("game.exe");
    std::fs::write(&exe, &fx.file).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_sledgehammer-mcp"))
        .arg(&exe)
        .arg("--recordings")
        .arg(dir.path())
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("2 trace(s), 2 harvest file(s), 2 skipped"),
        "{err}"
    );
}
