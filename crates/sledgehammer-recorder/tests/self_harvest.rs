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
    // Nothing of this host is scrambled: almost every function is kept, and a good
    // share is proven by its unwind codes (many compiled functions only reserve
    // stack, one step, which proves nothing alone).
    let c = &report.counts;
    let kept = c.proven + c.weak;
    assert!(
        kept * 100 >= file.functions.len() * 98,
        "{c:?} of {}; not kept, for example:\n{}",
        file.functions.len(),
        not_kept_examples(&image, 12)
    );
    assert!(c.proven * 5 >= kept, "{c:?}");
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

#[test]
fn single_boot_harvest_can_emit_build_bound_live_registries() {
    use sledgehammer_discover::live_registry::{LiveRegistriesReport, LIVE_REGISTRIES_SCHEMA};
    use sledgehammer_recorder::HarvestOptions;

    let dir = std::env::temp_dir().join(format!("sh-harvest-reg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.join("harvest.json");
    let reg_out = dir.join("live-registries.json");
    let exe = std::env::current_exe().unwrap();

    let h = Harvester::start_with_options(
        out.clone(),
        HarvestOptions {
            live_registries_out: Some(reg_out.clone()),
            ..HarvestOptions::default()
        },
        exe,
        Duration::ZERO,
        None,
    )
    .unwrap();
    let mut results = h.join();
    assert_eq!(results.len(), 1);
    let summary = results.remove(0).unwrap();
    let reg_summary = summary
        .live_registries
        .expect("live_registries summary present");
    let harvest: Harvest = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    let report: LiveRegistriesReport =
        serde_json::from_slice(&std::fs::read(&reg_out).unwrap()).unwrap();
    assert_eq!(report.schema, LIVE_REGISTRIES_SCHEMA);
    report.validate_for(&harvest.exe_sha256).unwrap();
    assert_eq!(report.scan.groups.len(), reg_summary.groups);
    assert_eq!(report.scan.rejected.len(), reg_summary.rejected);
    let _ = std::fs::remove_dir_all(dir);
}

const MADE: usize = 60;

/// Where the members of made-up type `t` stand, and its size at the end.
fn places(t: usize) -> Vec<u32> {
    let step = |m: usize| [4, 8, 12, 36, 120][(t * 7 + m * m * 3 + m) % 5];
    let place = |at: &mut u32, m| {
        *at += step(m);
        Some(*at)
    };
    (0..4 + t % 6).scan(4, place).collect()
}

/// A list of types as an engine builds it at start: rows with a name and a place, and an owner
/// with the type's name, its rows, their count and its size.
fn list_of_types() -> Vec<Box<[u64]>> {
    let mut kept: Vec<Box<[u64]>> = Vec::new();
    let mut keep = |words: Vec<u64>| {
        kept.push(words.into_boxed_slice());
        kept[kept.len() - 1].as_ptr() as u64
    };
    let words = |text: String| {
        let mut bytes = text.into_bytes();
        bytes.resize((bytes.len() + 1).next_multiple_of(8), 0);
        let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
        bytes.chunks(8).map(word).collect::<Vec<u64>>()
    };
    for t in 0..MADE {
        let mut rows = Vec::new();
        let places = places(t);
        for (m, &place) in places.iter().enumerate() {
            rows.extend([keep(words(format!("m_value{m}Of{t}"))), u64::from(place), 0]);
        }
        let size = u64::from(places[places.len() - 1] + 8);
        let (name, rows) = (keep(words(format!("Made{t}Component"))), keep(rows));
        keep(vec![name, rows, places.len() as u64, size, 0]);
    }
    kept
}

/// The list lies in memory that the program asked for, so only its data shows it.
#[test]
fn a_list_of_types_is_found_in_the_programs_own_data() {
    let list = list_of_types();
    let (look, names) = sledgehammer_recorder::read_own_data("build");
    drop(list);
    let types = names.unwrap_or_else(|| panic!("{look:?}")).types;
    assert!(look.sure_fields >= MADE * 4, "{look:?}");
    for t in 0..MADE {
        let name = format!("Made{t}Component");
        let found = types.iter().find(|x| x.name == name);
        let fields = &found
            .unwrap_or_else(|| panic!("no {name}: {look:?}"))
            .fields;
        for (m, place) in places(t).into_iter().enumerate() {
            let name = format!("m_value{m}Of{t}");
            let field = fields.iter().find(|f| f.name == name).unwrap();
            assert_eq!(field.offset, Some(place));
            assert_eq!(field.grade.as_deref(), Some("sure"));
        }
    }
}

/// The tools for program files read the running copy like the file it came from.
#[test]
fn a_snapshot_reads_the_running_program_like_its_file() {
    use sledgehammer_discover::snapshot::{Report, SNAPSHOT_SCHEMA};
    use sledgehammer_recorder::HarvestOptions;

    let dir = std::env::temp_dir().join(format!("sh-harvest-snap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let snapshot_out = dir.join("x.snapshot.json");
    let h = Harvester::start_with_options(
        dir.join("harvest.json"),
        HarvestOptions {
            snapshot_out: Some(snapshot_out.clone()),
            max_passes: 2,
            ..HarvestOptions::default()
        },
        std::env::current_exe().unwrap(),
        Duration::ZERO,
        Some(Duration::from_millis(1)),
    )
    .unwrap();
    let results = h.join();
    assert_eq!(results.len(), 2, "{results:?}");
    assert!(results.iter().all(Result::is_ok), "{results:?}");

    let report: Report = serde_json::from_slice(&std::fs::read(&snapshot_out).unwrap()).unwrap();
    assert_eq!(report.schema, SNAPSHOT_SCHEMA);
    let on_disk = report.on_disk.unwrap();
    let [first, second] = &report.passes[..] else {
        panic!("{:?}", report.passes);
    };
    let c = &first.look.functions;
    assert_eq!(c, &on_disk.functions);
    assert!(
        (c.proven + c.weak) * 100 >= (c.proven + c.weak + c.scrambled) * 95,
        "{c:?}"
    );
    assert_eq!(first.look.found.members, on_disk.found.members);
    assert_eq!(first.look.found.self_names, on_disk.found.self_names);
    assert_eq!((second.newly_read, second.lost, second.changed), (0, 0, 0));
    assert!(dir.join("x.snapshot.found.json").exists());
    assert!(second.data.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

/// Functions of `image` the memory harvest would not keep, described for a failure
/// message: RVA, size, what the unwind codes said, the first bytes and the last
/// instruction.
fn not_kept_examples(image: &sledgehammer_scan::PeImage<'_>, max: usize) -> String {
    use iced_x86::{Decoder, DecoderOptions};
    use sledgehammer_discover::memory_db::{classify, prologue_agrees, Plaintext};
    use sledgehammer_scan::Rva;
    let mut out = String::new();
    let mut shown = 0;
    for i in 0..image.runtime_function_count() {
        let Some(rf) = image.runtime_function(i) else {
            continue;
        };
        let class = classify(image, &[], rf.begin, rf.end, rf.unwind);
        if matches!(class, Plaintext::Proven | Plaintext::Weak) {
            continue;
        }
        let len = (rf.end - rf.begin) as usize;
        let code = image.read(Rva(rf.begin), len).unwrap_or_default();
        let count = image
            .read(Rva(rf.unwind), 4)
            .map_or(0, |h| usize::from(h[2]));
        let check = image
            .read(Rva(rf.unwind), 4 + 2 * count)
            .map(|u| format!("{:?} {:02x?}", prologue_agrees(code, u), u));
        let mut decoder = Decoder::with_ip(64, code, 0, DecoderOptions::NONE);
        let mut last = String::new();
        for insn in &mut decoder {
            last = format!("{insn} @{:#x}", insn.ip());
        }
        out.push_str(&format!(
            "  {:#x} +{len} {class:?} codes {check:?} head {:02x?} last {last}\n",
            rf.begin,
            &code[..code.len().min(24)]
        ));
        shown += 1;
        if shown == max {
            break;
        }
    }
    out
}
