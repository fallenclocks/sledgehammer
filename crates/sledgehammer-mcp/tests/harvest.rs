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
