//! Known-answer checks: discovery and the live link run against the mini game compiled
//! into this test binary, and every result is compared with the game's own answer key.
//! Prints one `known-answer:` JSON line with precision and recall.
#![cfg(all(windows, target_env = "msvc"))]
#![allow(unsafe_code)] // Calls into the mini game and reads its module.

use std::collections::BTreeSet;
use std::ffi::CStr;
use std::io::{BufRead, BufReader, Write};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_discover::catalog::{harvest, Catalog, EntryName};
use sledgehammer_discover::naming::{override_families, rule_names, Evidence};
use sledgehammer_known_answer::ffi;
use sledgehammer_recorder::LiveServer;
use sledgehammer_scan::PeImage;

const PLAYER: &str = ".?AVPlayer@ka@@";
const ENTITY: &str = ".?AVEntity@ka@@";
const HORSE: &str = ".?AVHorse@ka@@";
/// `TakeDamage`'s slot: after the virtual destructor.
const TAKE_DAMAGE: usize = 1;

fn base() -> u64 {
    // SAFETY: Returns the address of a linker symbol.
    unsafe { ffi::ka_module_base() as u64 }
}

/// Follows an incremental-linking thunk (`jmp rel32`) to the function it stands for.
fn resolve(rva: u32) -> u32 {
    let at = base() + u64::from(rva);
    // SAFETY: `rva` lies in this module's code, which stays mapped.
    let bytes = unsafe { std::slice::from_raw_parts(at as *const u8, 5) };
    if bytes[0] == 0xE9 {
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        (i64::from(rva) + 5 + i64::from(rel)) as u32
    } else {
        rva
    }
}

/// name -> RVA of each native, from the game itself.
fn answer_key() -> Vec<(String, u32)> {
    let mut buf = [ffi::KaEntry {
        name: std::ptr::null(),
        addr: std::ptr::null(),
    }; 32];
    // SAFETY: The buffer holds 32 entries.
    let n = unsafe { ffi::ka_answer_key(buf.as_mut_ptr(), buf.len()) };
    buf[..n]
        .iter()
        .map(|e| {
            // SAFETY: The names are static C strings.
            let name = unsafe { CStr::from_ptr(e.name) }
                .to_str()
                .unwrap()
                .to_owned();
            (name, (e.addr as u64 - base()) as u32)
        })
        .collect()
}

fn catalog() -> (Catalog, String) {
    static START: std::sync::Once = std::sync::Once::new();
    // SAFETY: Starts the game once (the tests run in parallel); keeps the help text and
    // the registration code reachable.
    START.call_once(|| unsafe {
        ffi::ka_start();
        assert!(!ffi::ka_help(0).is_null());
    });
    let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    (
        harvest(&image),
        sledgehammer_discover::naming::file_sha256(&bytes),
    )
}

/// Ends the test process when a live-link test runs past `limit`. A hardware
/// watchpoint or a pipe exchange that never completes would otherwise hold the CI job
/// until the runner's own timeout; this turns it into a failure with a message. The
/// process exits without unwinding, because a stuck server thread cannot be joined.
struct Watchdog(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Watchdog {
    fn arm(test: &'static str, limit: std::time::Duration) -> Self {
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen = std::sync::Arc::clone(&done);
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            while started.elapsed() < limit {
                if seen.load(std::sync::atomic::Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            eprintln!("{test}: still running after {limit:?}; the live link is stuck");
            std::process::exit(101);
        });
        Self(done)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

#[test]
fn static_discovery_matches_the_answer_key() {
    let (catalog, sha) = catalog();
    let key = answer_key();
    assert_eq!(key.len(), 9);

    // The native table: one call-site registry holding every native, by hash.
    let targets: BTreeSet<u32> = key.iter().map(|(_, r)| *r).collect();
    let registry = catalog
        .registries
        .iter()
        .find(|r| r.entries.iter().any(|e| targets.contains(&e.target.0)))
        .expect("the native table is found");
    assert!(registry.hashed(), "{registry:?}");
    let found: BTreeSet<u32> = registry.entries.iter().map(|e| e.target.0).collect();
    assert!(targets.is_subset(&found), "{targets:?} vs {found:?}, sites for native registrar: {:?}",
        catalog.registration_sites.iter().flatten().filter(|s|
            matches!(registry.shape, sledgehammer_discover::catalog::RegistryShape::CallSites { function } if function == s.registrar)
        ).collect::<Vec<_>>());
    for e in &registry.entries {
        assert!(matches!(e.name, EntryName::Hash(_)), "{e:?}");
    }

    // Names: from the game's own help text, through the hash.
    let book = rule_names(&catalog, &sha).unwrap();
    let mut right = 0usize;
    let mut wrong = Vec::new();
    for (name, rva) in &key {
        match book.get(sledgehammer_scan::Rva(*rva)) {
            Some(r) if r.name == *name => {
                assert_eq!(r.evidence, Evidence::RegistryName, "{r:?}");
                right += 1;
            }
            other => wrong.push(format!("{name}: {other:?}")),
        }
    }
    // Every name the dehasher gave to a function of the native table, right or not.
    let offered = registry
        .entries
        .iter()
        .filter_map(|e| book.get(e.target))
        .filter(|r| r.evidence == Evidence::RegistryName)
        .count();
    let recall = right as f64 / key.len() as f64;
    let precision = if offered == 0 {
        0.0
    } else {
        right as f64 / offered as f64
    };

    // Classes and the override family of TakeDamage.
    let class = |d: &str| {
        catalog
            .classes
            .iter()
            .find(|c| c.decorated == d)
            .unwrap_or_else(|| panic!("class {d} found"))
    };
    let slot = |d: &str| resolve(class(d).primary().expect("a vtable").slots[TAKE_DAMAGE].0);
    let (p, h, e) = (slot(PLAYER), slot(HORSE), slot(ENTITY));
    assert!(class(PLAYER).bases.iter().any(|b| b == ENTITY));
    let families = override_families(&catalog);
    let family: BTreeSet<u32> = families
        .get(&(ENTITY.to_owned(), TAKE_DAMAGE))
        .expect("TakeDamage's family, rooted at Entity")
        .iter()
        .map(|r| resolve(*r))
        .collect();
    assert_eq!(family, BTreeSet::from([p, h, e]), "{families:?}");

    println!(
        "known-answer: {}",
        json!({
            "natives": key.len(),
            "named": right,
            "offered": offered,
            "recall": recall,
            "precision": precision,
            "classes": catalog.classes.len(),
            "registries": catalog.registries.len(),
        })
    );
    assert!(wrong.is_empty(), "misnamed: {wrong:#?}");
    assert!((recall - 1.0).abs() < f64::EPSILON && (precision - 1.0).abs() < f64::EPSILON);
}

/// E2: the known-answer pack recognises the mini game from its RTTI, and does not
/// recognise an unrelated program.
#[test]
fn the_known_answer_pack_recognises_the_mini_game_and_nothing_else() {
    use sledgehammer_discover::engine_pack::identify::{identify, InstallFacts};
    use sledgehammer_discover::engine_pack::Pack;

    let pack = Pack::parse(include_bytes!("../../../packs/known-answer.json")).unwrap();
    let (catalog, _) = catalog();
    let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let facts = InstallFacts::from_image(&image, &catalog);
    let report = identify(
        &bytes,
        &image,
        &facts,
        false,
        std::slice::from_ref(&pack),
        "mini-rpg.exe",
        Some("mini-rpg"),
    )
    .unwrap();
    assert_eq!(report.applies, ["known-answer"], "{report:?}");
    assert!(report.code.readable_on_disk, "{report:?}");
    assert!(report.tools.is_some(), "MSVC writes a linker version");

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let other_path = std::path::Path::new(&root).join(r"System32\kernel32.dll");
    let other = std::fs::read(&other_path).unwrap();
    let other_image = PeImage::from_file_bytes(&other).unwrap();
    let other_facts = InstallFacts::from_image(&other_image, &harvest(&other_image));
    let report = identify(
        &other,
        &other_image,
        &other_facts,
        false,
        &[pack],
        "kernel32.dll",
        None,
    )
    .unwrap();
    assert!(report.applies.is_empty(), "{report:?}");
    assert!(report.packs[0].effects.is_empty());
}

/// E3: the known-answer pack's label recipe picks exactly one registry, and its
/// functions are the game's own answer key.
#[test]
fn the_known_answer_pack_labels_the_native_registry() {
    use sledgehammer_discover::engine_pack::apply::run_pack;
    use sledgehammer_discover::engine_pack::recipe::Cell;
    use sledgehammer_discover::engine_pack::Pack;

    let pack = Pack::parse(include_bytes!("../../../packs/known-answer.json")).unwrap();
    let (catalog, _) = catalog();
    let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let image = PeImage::from_file_bytes(&bytes).unwrap();
    let report = run_pack(&pack, &bytes, &image, &catalog);
    let natives = &report.recipes[0];
    assert_eq!(natives.recipe, "ka.natives");
    assert_eq!(natives.error, None, "{natives:?}");
    assert_eq!(natives.contract.as_deref(), Some("fn(ptr)"));
    let labelled: BTreeSet<u32> = natives
        .rows
        .iter()
        .filter_map(|r| match r[1] {
            Cell::Rva(rva) => Some(rva),
            _ => None,
        })
        .collect();
    let key: BTreeSet<u32> = answer_key().iter().map(|(_, r)| *r).collect();
    assert_eq!(labelled, key);

    // E4/E13: pack verify, with three system DLLs as unrelated controls.
    use sledgehammer_discover::engine_pack::verify::{verify_pack, Build, Verdict};
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let control_files: Vec<Vec<u8>> = ["kernel32.dll", "user32.dll", "ntdll.dll"]
        .iter()
        .map(|d| std::fs::read(std::path::Path::new(&root).join("System32").join(d)).unwrap())
        .collect();
    let control_images: Vec<PeImage<'_>> = control_files
        .iter()
        .map(|b| PeImage::from_file_bytes(b).unwrap())
        .collect();
    let control_catalogs: Vec<Catalog> = control_images.iter().map(harvest).collect();
    let controls: Vec<Build<'_, '_>> = control_files
        .iter()
        .zip(&control_images)
        .zip(&control_catalogs)
        .map(|((b, image), catalog)| Build {
            sha256: sledgehammer_discover::naming::file_sha256(b),
            image,
            catalog,
            live: None,
        })
        .collect();
    let current = Build {
        sha256: sledgehammer_discover::naming::file_sha256(&bytes),
        image: &image,
        catalog: &catalog,
        live: None,
    };
    let verified = verify_pack(&pack, &current, &[], &controls, None);
    assert_eq!(
        verified.recipes[0].verdict,
        Verdict::SingleBuild,
        "{verified:?}"
    );
    println!(
        "known-answer pack: {}",
        json!({
            "recipe": natives.recipe,
            "rows": natives.rows.len(),
            "answer_key": key.len(),
            "verify": verified.recipes[0].verdict,
        })
    );
}

const PIPE: &str = "sledgehammer-live-known-answer";

fn ask(req: &Value) -> Value {
    let path = format!(r"\\.\pipe\{PIPE}");
    let started = Instant::now();
    let mut f = loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
        {
            Ok(f) => break f,
            Err(_) if started.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("{path}: {e}"),
        }
    };
    let mut line = serde_json::to_vec(req).unwrap();
    line.push(b'\n');
    f.write_all(&line).unwrap();
    let mut reply = String::new();
    BufReader::new(f).read_line(&mut reply).unwrap();
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(v["ok"], true, "{req} -> {v}");
    v
}

#[test]
fn a_health_watchpoint_names_the_class_field_and_override() {
    use std::sync::atomic::{AtomicU32, Ordering};

    // A private marker lets the fixture confirm that its new thread is being
    // observed before either of the two changes under test. Only that thread
    // writes the marker. The deadline bounds a failure, not the test sequence.
    static READY: AtomicU32 = AtomicU32::new(0);
    fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
        let start = Instant::now();
        while !ready() {
            assert!(start.elapsed() < Duration::from_secs(30), "{what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let _watchdog = Watchdog::arm(
        "a_health_watchpoint_names_the_class_field_and_override",
        std::time::Duration::from_secs(120),
    );
    let (catalog, _) = catalog();
    // SAFETY: The player exists after ka_start (in catalog()).
    let (health, offset) = unsafe { (ffi::ka_player_health() as u64, ffi::ka_health_offset()) };
    let player = health - offset as u64;

    let mut server = LiveServer::start(PIPE, std::env::current_exe().unwrap()).unwrap();
    ask(&json!({ "cmd": "watch", "specs": [
        { "addr": health, "len": 4 },
        { "addr": READY.as_ptr() as u64, "len": 4 }
    ] }));
    // Exercise a thread created after the initial pass, even on a busy host.
    wait_for("first pass did not finish", || {
        ask(&json!({ "cmd": "hits" }))["state"]["threads"]
            .as_u64()
            .unwrap()
            > 0
    });
    let hurt = std::thread::spawn(|| {
        wait_for("fixture worker was not observed", || {
            READY.fetch_add(1, Ordering::Relaxed);
            ask(&json!({ "cmd": "hits" }))["state"]["totals"][1]
                .as_u64()
                .unwrap()
                > 0
        });
        // SAFETY: The player outlives this thread.
        unsafe {
            ffi::ka_hurt_player(10.0);
            ffi::ka_hurt_player(10.0);
        }
    });
    hurt.join().unwrap();
    let h = ask(&json!({ "cmd": "hits" }));
    ask(&json!({ "cmd": "unwatch" }));
    server.stop();

    // Two calls from two call sites: two remembered places, two writes in all.
    assert_eq!(h["state"]["totals"][0], 2, "{h}");
    let families = override_families(&catalog);
    let family: BTreeSet<u32> = families[&(ENTITY.to_owned(), TAKE_DAMAGE)]
        .iter()
        .map(|r| resolve(*r))
        .collect();
    let slot_of = |d: &str| -> u32 {
        let c = catalog.classes.iter().find(|c| c.decorated == d).unwrap();
        resolve(c.primary().unwrap().slots[TAKE_DAMAGE].0)
    };
    let player_take_damage = slot_of(PLAYER);
    let mut writes = 0;
    for hit in h["hits"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|hit| hit["slot"] == 0)
    {
        writes += hit["count"].as_u64().unwrap();
        let access = &hit["access"];
        assert_eq!(access["form"], "field", "{h}");
        assert_eq!(access["offset"], offset as u64, "{h}");
        assert_eq!(access["base"][1], player, "{h}");
        assert_eq!(access["class"], PLAYER, "{h}");
        // The writing instruction lies in Player::TakeDamage, a member of TakeDamage's
        // override family (a leaf function: it may have no unwind data, so the hit's
        // function can be unknown and only the instruction tells).
        let insn = access["insn_rva"].as_u64().unwrap() as u32;
        let owner = family.range(..=insn).next_back().copied();
        assert_eq!(
            owner,
            Some(player_take_damage),
            "{insn:#x} in {family:x?}: {h}"
        );
        assert!(insn - player_take_damage < 0x100, "{h}");
    }
    assert_eq!(writes, 2, "{h}");
}
