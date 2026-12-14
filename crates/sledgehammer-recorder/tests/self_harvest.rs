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

/// N11 on an unprotected host: the database harvested in-process from this test
/// binary agrees with the one built from its file, function for function, apart from
/// the prologue bytes the memory database never keeps.
#[test]
fn a_memory_database_matches_its_file_database_on_an_unprotected_host() {
    use sledgehammer_discover::address_db::{build_address_db, AddressDb};
    use sledgehammer_discover::memory_db::MemoryDbReport;
    use sledgehammer_recorder::HarvestOptions;

    let dir = std::env::temp_dir().join(format!("sh-harvest-db-{}", std::process::id()));
    let out = dir.join("harvest.json");
    let db_out = dir.join("x.address-db.json");
    let exe = std::env::current_exe().unwrap();
    let h = Harvester::start_with_options(
        out,
        HarvestOptions {
            address_db_out: Some(db_out.clone()),
            ..HarvestOptions::default()
        },
        exe.clone(),
        Duration::ZERO,
        None,
    )
    .unwrap();
    let mut results = h.join();
    let summary = results.remove(0).unwrap();
    let db_summary = summary.address_db.clone().unwrap();
    let memory: AddressDb = serde_json::from_slice(&std::fs::read(&db_out).unwrap()).unwrap();
    let report: MemoryDbReport =
        serde_json::from_slice(&std::fs::read(dir.join("x.address-db.report.json")).unwrap())
            .unwrap();
    assert_eq!(report.image_source, "memory");
    assert_eq!(memory.functions.len(), db_summary.functions);
    assert!(memory.functions.iter().all(|f| f.prologue.is_none()));

    let bytes = std::fs::read(&exe).unwrap();
    let image = sledgehammer_scan::PeImage::from_file_bytes(&bytes).unwrap();
    let file = build_address_db(&image, &memory.build).unwrap();
    // Nothing of this host is scrambled: almost every function is kept, most of them
    // proven by their unwind codes.
    let c = &report.counts;
    let kept = c.proven + c.weak;
    assert!(
        kept * 100 >= file.functions.len() * 95,
        "{c:?} of {}",
        file.functions.len()
    );
    assert!(c.proven * 2 >= kept, "{c:?}");
    // Kept records equal the file's, ID for ID.
    let by_id: std::collections::HashMap<u64, _> =
        file.functions.iter().map(|f| (f.id, f)).collect();
    let same = memory
        .functions
        .iter()
        .filter(|f| {
            by_id.get(&f.id).is_some_and(|g| {
                let mut g = (*g).clone();
                g.prologue = None;
                &g == *f
            })
        })
        .count();
    assert!(
        same * 100 >= memory.functions.len() * 95,
        "{same} of {} records agree",
        memory.functions.len()
    );
    let _ = std::fs::remove_dir_all(dir);
}
