//! The harvester copies its own test process's module and harvests it. Windows only.
#![cfg(windows)]

use std::time::Duration;

use sledgehammer_discover::live::Harvest;
use sledgehammer_recorder::Harvester;

#[test]
fn harvests_its_own_module() {
    let dir = std::env::temp_dir().join(format!("sh-harvest-{}", std::process::id()));
    let out = dir.join("harvest.json");
    let exe = std::env::current_exe().unwrap();
    let h = Harvester::start(out.clone(), exe, Duration::ZERO, "test".into()).unwrap();
    let summary = h.join().unwrap();
    assert!(summary.call_edges > 100, "{summary:?}");
    assert!(summary.image_bytes > 0, "{summary:?}");
    let back: Harvest = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(back.graph.calls.len(), summary.call_edges);
    assert_eq!(back.exe_sha256.len(), 64);
    let _ = std::fs::remove_dir_all(dir);
}
