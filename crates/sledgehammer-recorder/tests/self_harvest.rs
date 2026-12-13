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
    let h = Harvester::start(out.clone(), exe, Duration::ZERO, None).unwrap();
    let mut results = h.join();
    assert_eq!(results.len(), 1);
    let summary = results.remove(0).unwrap();
    assert_eq!(summary.pass, 1);
    assert_eq!(summary.added.call_edges, summary.call_edges);
    assert!(summary.call_edges > 100, "{summary:?}");
    assert!(summary.image_bytes > 0, "{summary:?}");
    let back: Harvest = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(back.graph.calls.len(), summary.call_edges);
    assert_eq!(back.graph.global_writes.len(), summary.added.global_writes);
    assert_eq!(
        back.catalog.registration_sites.as_ref().unwrap().len(),
        summary.added.registration_sites
    );
    assert_eq!(back.exe_sha256.len(), 64);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn later_passes_merge_into_the_same_file() {
    let dir = std::env::temp_dir().join(format!("sh-harvest2-{}", std::process::id()));
    let out = dir.join("harvest.json");
    let exe = std::env::current_exe().unwrap();
    let h = Harvester::start(
        out.clone(),
        exe,
        Duration::ZERO,
        Some(Duration::from_millis(300)),
    )
    .unwrap();
    let mut got = Vec::new();
    let until = std::time::Instant::now() + Duration::from_secs(120);
    while got.len() < 2 && std::time::Instant::now() < until {
        got.extend(h.drain());
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(h);
    assert!(got.len() >= 2, "{got:?}");
    let second = got[1].as_ref().unwrap();
    assert_eq!(second.pass, 2);
    // The same code harvested again adds nothing, and nothing is lost.
    let first = got[0].as_ref().unwrap();
    assert!(second.call_edges >= first.call_edges);
    let back: Harvest = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert!(back.taken.contains("pass"), "{}", back.taken);
    let _ = std::fs::remove_dir_all(dir);
}
