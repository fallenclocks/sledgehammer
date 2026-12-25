//! The live link against this test process: find a value by scanning, then catch the
//! function that writes it with a hardware watchpoint.
#![cfg(windows)]
#![allow(unsafe_code)] // The test writes its own memory from another thread, as the game would.

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sledgehammer_recorder::LiveServer;

const PIPE: &str = "sledgehammer-live-selftest";

// The server reopens the pipe between requests. Even a request expected
// to fail validation has to wait for the next connection before writing.
fn exchange(req: &Value) -> Value {
    exchange_on(PIPE, req)
}

fn exchange_on(pipe: &str, req: &Value) -> Value {
    let path = format!(r"\\.\pipe\{pipe}");
    let started = Instant::now();
    let mut f = loop {
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
        {
            Ok(f) => break f,
            // The server hashes this program first, which a debug build takes seconds for.
            Err(e) if started.elapsed() < Duration::from_secs(40) => {
                let _ = e;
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
    serde_json::from_str(&reply).unwrap()
}

fn ask(req: &Value) -> Value {
    let v = exchange(req);
    assert_eq!(v["ok"], true, "{req} -> {v}");
    v
}

/// The live-link tests take turns: each scans this whole process, and one test's
/// allocations and frees would change the memory under the other's scan.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn one_at_a_time() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The function the watchpoint should name.
#[inline(never)]
fn set_value(slot: &mut i32, v: i32) {
    // SAFETY: A plain write through a valid reference; volatile so it is not optimized out.
    unsafe { std::ptr::write_volatile(slot, v) };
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
fn scan_then_watch_names_the_writer() {
    let _turn = one_at_a_time();
    let _watchdog = Watchdog::arm(
        "scan_then_watch_names_the_writer",
        std::time::Duration::from_secs(120),
    );
    let mut server = LiveServer::start(PIPE, std::env::current_exe().unwrap()).unwrap();
    let st = ask(&json!({ "cmd": "status" }));
    assert_eq!(st["exe_sha256"].as_str().unwrap().len(), 64, "{st}");

    // A value with a rare bit pattern, on the heap.
    let mut boxed = Box::new(0x5EED_1234_i32);
    let addr = std::ptr::from_mut::<i32>(&mut boxed) as u64;
    let r = ask(
        &json!({ "cmd": "scan_first", "ty": "i32", "filter": { "op": "exact", "value": 0x5EED_1234 } }),
    );
    assert!(r["candidates"].as_u64().unwrap() >= 1, "{r}");
    set_value(&mut boxed, 0x5EED_1233);
    let r = ask(&json!({ "cmd": "scan_next", "filter": { "op": "decreased_by", "value": 1 } }));
    assert_eq!(r["candidates"], 1, "{r}");
    let c = ask(&json!({ "cmd": "candidates" }));
    assert_eq!(c["items"][0]["addr"], format!("{addr:#x}"), "{c}");
    assert_eq!(c["items"][0]["where"], "heap");

    // Writing it from the link changes it.
    ask(&json!({ "cmd": "write", "addr": addr, "ty": "i32", "value": 77 }));
    // SAFETY: Reads our own box.
    assert_eq!(unsafe { std::ptr::read_volatile(&raw const *boxed) }, 77);
    // Reading it from the link gives the same number, and an unmapped address is refused.
    let r = ask(&json!({ "cmd": "read", "addr": addr, "ty": "i32" }));
    assert_eq!(r["value"], 77.0, "{r}");
    let r = exchange(&json!({ "cmd": "read", "addr": 0x10, "ty": "i32" }));
    assert_eq!(r["ok"], false, "{r}");

    // A thread that writes the value when told to.
    let go = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let (g, d) = (Arc::clone(&go), Arc::clone(&done));
    let target = addr as usize;
    let writer = std::thread::spawn(move || {
        while !g.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Three changes, then the same number again, as a game does on every frame.
        for v in [1, 2, 3, 3, 3] {
            // SAFETY: The box outlives this thread (joined below) and nothing else writes
            // it meanwhile.
            set_value(unsafe { &mut *(target as *mut i32) }, v);
        }
        d.store(true, Ordering::Release);
    });
    ask(&json!({ "cmd": "watch", "specs": [{ "addr": addr, "len": 4 }] }));
    // The maintenance thread arms every thread on its first pass.
    std::thread::sleep(Duration::from_millis(1500));
    go.store(true, Ordering::Release);
    writer.join().unwrap();
    assert!(done.load(Ordering::Acquire));

    let h = ask(&json!({ "cmd": "hits" }));
    assert_eq!(h["state"]["totals"][0], 5, "{h}");
    let hit = &h["hits"][0];
    assert_eq!(hit["count"], 5, "{h}");
    assert_eq!(hit["changes"], 3, "{h}");
    assert_eq!(hit["order"], 1, "{h}");
    // The latest change, not the writes after it that changed nothing.
    assert_eq!(hit["last_bits"], 3, "{h}");
    assert_eq!(hit["old_bits"], 2, "{h}");
    // The innermost function is set_value.
    // SAFETY: Our own module handle.
    let base =
        unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()) }
            as u64;
    let f = set_value as *const () as u64 - base;
    let start = hit["functions"][0].as_u64().expect("a function start");
    let at = hit["frames"][0].as_u64().unwrap();
    // The function pointer may be an incremental-linking thunk; the writer lies inside
    // the function the exception table names, which starts at or near it.
    assert!(start <= at && at < start + 0x400, "{h}");
    assert!(start == f || f.abs_diff(start) < 0x10_0000, "{f:#x} {h}");
    // The writing instruction, decoded: a field write through a register holding the
    // box's address.
    let access = &hit["access"];
    assert_eq!(access["form"], "field", "{h}");
    assert_eq!(access["base"][1], addr, "{h}");
    assert_eq!(access["offset"], 0, "{h}");
    assert!(access["text"].as_str().unwrap().starts_with("mov"), "{h}");
    assert!(access["insn_rva"].as_u64().unwrap() < at, "{h}");

    ask(&json!({ "cmd": "unwatch" }));
    let bad = exchange(&json!({ "cmd": "scan_next", "filter": { "op": "nope" } }));
    assert_eq!(bad["ok"], false);
    server.stop();
    drop(boxed);
}

/// The function a watch on reads should name.
#[inline(never)]
fn get_value(slot: &i32) -> i32 {
    // SAFETY: A plain read through a valid reference; volatile so it is not optimized out.
    unsafe { std::ptr::read_volatile(slot) }
}

/// A watch on reads must not trip over the recorder's own look at the value.
#[test]
fn a_watch_on_reads_counts_each_read_once() {
    const READ_PIPE: &str = "sledgehammer-live-selftest-read";
    let _turn = one_at_a_time();
    let _watchdog = Watchdog::arm(
        "a_watch_on_reads_counts_each_read_once",
        Duration::from_secs(60),
    );
    let ask = |req: &Value| {
        let v = exchange_on(READ_PIPE, req);
        assert_eq!(v["ok"], true, "{req} -> {v}");
        v
    };
    let mut server = LiveServer::start(READ_PIPE, std::env::current_exe().unwrap()).unwrap();
    let boxed = Box::new(41_i32);
    let addr = std::ptr::from_ref::<i32>(&boxed) as u64;
    ask(&json!({ "cmd": "watch", "specs": [{ "addr": addr, "len": 4, "kind": "access" }] }));
    // The maintenance thread arms every thread on its first pass.
    std::thread::sleep(Duration::from_millis(1500));
    for _ in 0..5 {
        assert_eq!(get_value(&boxed), 41);
    }
    let h = ask(&json!({ "cmd": "hits" }));
    assert_eq!(h["state"]["totals"][0], 5, "{h}");
    assert_eq!(h["hits"][0]["last_bits"], 41, "{h}");
    ask(&json!({ "cmd": "unwatch" }));
    server.stop();
    drop(boxed);
}

/// Writes 0x22 to the bytes of `block` that `mask` picks, with one AVX-512 masked store.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline(never)]
fn masked_store(block: &mut [u8; 64], mask: u64) {
    use std::arch::x86_64::{_mm512_mask_storeu_epi8, _mm512_set1_epi8};
    // SAFETY: The store covers the 64 bytes of `block`.
    unsafe {
        _mm512_mask_storeu_epi8(block.as_mut_ptr().cast(), mask, _mm512_set1_epi8(0x22));
    }
}

/// Some CPUs stop at a masked store that reaches over the watched bytes without writing
/// them, and Windows' memory copy ends with one: it is no hit. One that writes them is.
#[test]
fn a_masked_store_that_leaves_the_value_out_is_not_a_hit() {
    const MASK_PIPE: &str = "sledgehammer-live-selftest-mask";
    if !is_x86_feature_detected!("avx512bw") {
        eprintln!("skipped: this CPU has no AVX-512");
        return;
    }
    let _turn = one_at_a_time();
    let _watchdog = Watchdog::arm(
        "a_masked_store_that_leaves_the_value_out_is_not_a_hit",
        Duration::from_secs(60),
    );
    let ask = |req: &Value| {
        let v = exchange_on(MASK_PIPE, req);
        assert_eq!(v["ok"], true, "{req} -> {v}");
        v
    };
    let mut server = LiveServer::start(MASK_PIPE, std::env::current_exe().unwrap()).unwrap();
    let mut block = Box::new([0x11_u8; 64]);
    // Four-byte aligned, as a watchpoint needs, and well inside the block.
    let addr = (block.as_ptr() as u64 + 32).next_multiple_of(4);
    let at = addr - block.as_ptr() as u64;
    ask(&json!({ "cmd": "watch", "specs": [{ "addr": addr, "len": 4 }] }));
    // The maintenance thread arms every thread on its first pass.
    std::thread::sleep(Duration::from_millis(1500));
    for mask in [0, 0xF, !(0xF << at)] {
        // SAFETY: The CPU has AVX-512BW, checked above.
        unsafe { masked_store(&mut block, mask) };
    }
    let h = ask(&json!({ "cmd": "hits" }));
    assert_eq!(h["state"]["totals"][0], 0, "{h}");

    // One watched byte is enough.
    // SAFETY: As above.
    unsafe { masked_store(&mut block, 1 << (at + 3)) };
    let h = ask(&json!({ "cmd": "hits" }));
    assert_eq!(h["state"]["totals"][0], 1, "{h}");
    assert_eq!(h["hits"][0]["last_bits"], 0x2211_1111, "{h}");
    ask(&json!({ "cmd": "unwatch" }));
    server.stop();
    drop(block);
}

// Descriptor objects as an engine registers them: behind a vtable of this module, with a
// name, a category shared by all, a handler and flags; and reflected fields with a name,
// an offset and a size.
type Slot = fn() -> u32;

#[inline(never)]
fn vt_drop() -> u32 {
    std::hint::black_box(0xD0)
}
#[inline(never)]
fn vt_run() -> u32 {
    std::hint::black_box(0xD1)
}
#[inline(never)]
fn vt_describe() -> u32 {
    std::hint::black_box(0xD2)
}

static COMMAND_VTABLE: [Slot; 2] = [vt_drop, vt_run];
static FIELD_VTABLE: [Slot; 2] = [vt_describe, vt_drop];
static ITEM_VTABLE: [Slot; 2] = [vt_run, vt_describe];

/// An item of a game's inventory.
#[repr(C)]
struct Item {
    vtable: *const Slot,
    id: u64,
    weight: f32,
    count: i32,
}

/// The numbers of a marked save are found in the objects that hold them, the search does not
/// find its own request, and a change names its place.
#[test]
fn a_marked_save_is_found_in_the_objects_that_hold_it() {
    const MARKED_PIPE: &str = "sledgehammer-live-selftest-marked";
    // Built at run time from halves, so that this program holds no other copy.
    let numbers: Vec<i32> = [
        (0x12, 0x947F),
        (0x15, 0x4C45),
        (0x2A, 0x9D31),
        (0x33, 0x60D7),
    ]
    .iter()
    .map(|(high, low)| (std::hint::black_box(*high) << 16) | std::hint::black_box(*low))
    .collect();
    let _turn = one_at_a_time();
    let _watchdog = Watchdog::arm(
        "a_marked_save_is_found_in_the_objects_that_hold_it",
        Duration::from_secs(120),
    );
    let ask = |req: &Value| {
        let v = exchange_on(MARKED_PIPE, req);
        assert_eq!(v["ok"], true, "{req} -> {v}");
        v
    };
    let mut server = LiveServer::start(MARKED_PIPE, std::env::current_exe().unwrap()).unwrap();
    let mut items: Vec<Box<Item>> = (0..12)
        .map(|i| {
            Box::new(Item {
                vtable: ITEM_VTABLE.as_ptr(),
                id: 40 + i as u64,
                weight: 1.5,
                count: numbers.get(i).copied().unwrap_or(3),
            })
        })
        .collect();
    let names = ["money", "pistol", "rifle", "metal"];
    let marks: Vec<Value> = names
        .iter()
        .zip(&numbers)
        .map(|(name, n)| json!({ "name": name, "value": n.to_string() }))
        .collect();
    let search = json!({ "cmd": "marked", "marks": marks });
    let first = ask(&search);
    let again = ask(&search);
    // The groups are left out: `numbers` is found too, and what stands beside it on the heap
    // changes between two searches.
    let places = |answer: &Value| -> Vec<(Value, Vec<(Value, Value)>)> {
        let marks = answer["marks"].as_array().unwrap().iter();
        marks
            .map(|mark| {
                let places = mark["places"].as_array().unwrap().iter();
                let places = places.map(|p| (p["addr"].clone(), p["ty"].clone()));
                (mark["total"].clone(), places.collect())
            })
            .collect()
    };
    assert_eq!(
        places(&first),
        places(&again),
        "a search must not find itself: {again}"
    );
    let best = &again["groups"][0];
    assert_eq!(best["shape"], "same_field", "{again}");
    assert_eq!(best["offset"], 20, "{again}");
    assert_eq!(best["marks"], json!(names), "{again}");
    for (item, mark) in items.iter().zip(again["marks"].as_array().unwrap()) {
        let at = std::ptr::from_ref(&item.count) as u64;
        assert_eq!(mark["places"][0]["addr"], at, "{again}");
        assert_eq!(mark["places"][0]["ty"], "i32", "{again}");
    }

    let moved = json!({ "cmd": "marked_moved", "mark": "rifle" });
    assert_eq!(ask(&moved)["moved"], json!([]));
    set_value(&mut items[2].count, numbers[2] - 1);
    let now = ask(&moved);
    let at = std::ptr::from_ref(&items[2].count) as u64;
    assert_eq!(now["moved"][0]["addr"], at, "{now}");
    assert_eq!(now["moved"][0]["now"], f64::from(numbers[2] - 1), "{now}");
    server.stop();
    drop(items);
}

#[inline(never)]
fn cmd_heal() -> u32 {
    std::hint::black_box(0x101)
}
#[inline(never)]
fn cmd_spawn_item() -> u32 {
    std::hint::black_box(0x102)
}
#[inline(never)]
fn cmd_give_gold() -> u32 {
    std::hint::black_box(0x103)
}
#[inline(never)]
fn cmd_teleport() -> u32 {
    std::hint::black_box(0x104)
}
#[inline(never)]
fn cmd_set_weather() -> u32 {
    std::hint::black_box(0x105)
}
#[inline(never)]
fn cmd_kill_all() -> u32 {
    std::hint::black_box(0x106)
}

#[repr(C)]
struct Command {
    vtable: *const [Slot; 2],
    name: *const std::ffi::c_char,
    category: *const std::ffi::c_char,
    handler: Slot,
    flags: u64,
    // Fill the default 8-word (64-byte) descriptor scan window with constant zeros so
    // `read_registries` never reads past into unrelated neighboring heap allocations.
    _pad: [u64; 3],
}

#[repr(C)]
struct Field {
    vtable: *const [Slot; 2],
    name: *const std::ffi::c_char,
    offset: u64,
    size: u64,
    // Fill the default 8-word (64-byte) descriptor scan window with constant zeros so
    // `read_registries` never mistakes neighboring heap metadata for a second offset column.
    _pad: [u64; 4],
}

#[allow(clippy::vec_box)] // Each descriptor is intentionally its own heap allocation.
struct SendDescriptors {
    _commands: Vec<Box<Command>>,
    _fields: Vec<Box<Field>>,
}

// SAFETY: Owned test descriptor allocations whose pointers reference `'static` C-strings,
// vtables, and function items; transferred once after the builder thread exits.
unsafe impl Send for SendDescriptors {}

#[inline(never)]
fn command_vtable_va() -> u64 {
    std::ptr::addr_of!(COMMAND_VTABLE) as u64
}

#[inline(never)]
fn field_vtable_va() -> u64 {
    std::ptr::addr_of!(FIELD_VTABLE) as u64
}

#[test]
fn live_descriptor_objects_are_grouped_by_class_and_read() {
    let _turn = one_at_a_time();
    let _watchdog = Watchdog::arm(
        "live_descriptor_objects_are_grouped_by_class_and_read",
        std::time::Duration::from_secs(120),
    );
    const REGISTRY_PIPE: &str = "sledgehammer-live-selftest-registries";
    let commands: [(&std::ffi::CStr, Slot); 6] = [
        (c"heal", cmd_heal),
        (c"spawn_item", cmd_spawn_item),
        (c"give_gold", cmd_give_gold),
        (c"teleport", cmd_teleport),
        (c"set_weather", cmd_set_weather),
        (c"kill_all", cmd_kill_all),
    ];
    let fields: [(&std::ffi::CStr, u64); 5] = [
        (c"health", 0x280),
        (c"max_health", 0x284),
        (c"gold", 0x2A0),
        (c"level", 0x2A8),
        (c"position", 0x40),
    ];
    let category = c"gameplay";
    // Build the heap descriptor objects on a short-lived thread so Windows unmaps the
    // builder's entire stack before the live reader scans process memory: stale copies in
    // this thread's own frame would otherwise join the group with torn fields.
    let descriptors = std::thread::spawn(move || {
        let _commands: Vec<Box<Command>> = commands
            .iter()
            .map(|(name, handler)| {
                Box::new(Command {
                    vtable: &raw const COMMAND_VTABLE,
                    name: name.as_ptr(),
                    category: category.as_ptr(),
                    handler: *handler,
                    flags: 1,
                    _pad: [0; 3],
                })
            })
            .collect();
        let _fields: Vec<Box<Field>> = fields
            .iter()
            .map(|(name, offset)| {
                Box::new(Field {
                    vtable: &raw const FIELD_VTABLE,
                    name: name.as_ptr(),
                    offset: *offset,
                    size: 4,
                    _pad: [0; 4],
                })
            })
            .collect();
        SendDescriptors { _commands, _fields }
    })
    .join()
    .unwrap();
    let mut server = LiveServer::start(REGISTRY_PIPE, std::env::current_exe().unwrap()).unwrap();
    let r = exchange_on(
        REGISTRY_PIPE,
        &json!({ "cmd": "registries", "min_objects": 5 }),
    );
    assert_eq!(r["ok"], true, "{r}");
    server.stop();

    // SAFETY: Our own module handle.
    let base =
        unsafe { windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(std::ptr::null()) }
            as u64;
    let rva = |va: u64| va - base;
    let group = |vtable: u64| {
        r["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["vtable"] == rva(vtable))
            .unwrap_or_else(|| panic!("no group for vtable {:#x}: {r}", rva(vtable)))
            .clone()
    };

    let g = group(command_vtable_va());
    assert_eq!(g["value_kind"], "function", "{g}");
    assert_eq!(
        (g["name_field"].as_u64(), g["value_field"].as_u64()),
        (Some(8), Some(24)),
        "{g}"
    );
    assert_eq!(g["grade"], "registry_name");
    for (name, handler) in commands {
        let name = name.to_str().unwrap();
        let entry = g["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing: {g}"));
        assert_eq!(
            entry["value"],
            rva(handler as *const () as u64),
            "{name}: {g}"
        );
    }

    let g = group(field_vtable_va());
    assert_eq!(g["value_kind"], "offset", "{g}");
    for (name, offset) in fields {
        let name = name.to_str().unwrap();
        assert!(
            g["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["name"] == name && e["value"] == offset),
            "{name}: {g}"
        );
    }
    drop(descriptors);
}

#[test]
fn a_walk_recipe_runs_on_a_copy_of_the_module_and_fails_cleanly() {
    const WALK_PIPE: &str = "sledgehammer-live-selftest-walk";
    let _turn = one_at_a_time();
    let _watchdog = Watchdog::arm(
        "a_walk_recipe_runs_on_a_copy_of_the_module_and_fails_cleanly",
        Duration::from_secs(60),
    );
    let mut server = LiveServer::start(WALK_PIPE, std::env::current_exe().unwrap()).unwrap();
    // A string this module does not hold: the first step fails, the process lives on
    // and the next request is answered.
    let r = exchange_on(
        WALK_PIPE,
        &json!({ "cmd": "walk",
            "steps": [
                { "step": "string_ref", "text": "no such string \u{1F6AB} in this module" },
                { "step": "table", "stride": 8, "count": { "by": "fixed", "rows": 1 }, "max_rows": 1 },
                { "step": "column", "name": "word", "at": 0, "kind": "u32" }
            ],
            "invariants": [{ "check": "min_rows", "rows": 1 }] }),
    );
    assert_eq!(r["ok"], false, "{r}");
    assert!(r["error"].as_str().unwrap().contains("step 1"), "{r}");
    let r = exchange_on(
        WALK_PIPE,
        &json!({ "cmd": "walk", "steps": [], "invariants": [] }),
    );
    assert_eq!(r["ok"], false, "{r}");
    let st = exchange_on(WALK_PIPE, &json!({ "cmd": "status" }));
    assert_eq!(st["ok"], true, "{st}");
    server.stop();
}

/// Probes read data. An address inside the module's own code is refused, whichever probe
/// asks, and data of the same size is still read.
#[test]
fn probes_refuse_the_modules_own_code() {
    const CODE_PIPE: &str = "sledgehammer-live-selftest-code";
    let _watchdog = Watchdog::arm(
        "probes_refuse_the_modules_own_code",
        Duration::from_secs(60),
    );
    let mut server = LiveServer::start(CODE_PIPE, std::env::current_exe().unwrap()).unwrap();
    let st = exchange_on(CODE_PIPE, &json!({ "cmd": "status" }));
    let module = st["module_base"].as_str().unwrap();
    let module = u64::from_str_radix(module.trim_start_matches("0x"), 16).unwrap();
    let code = set_value as *const () as u64;
    let boxed = Box::new([7i32; 256]);
    let data = std::ptr::from_ref(&*boxed) as u64;
    for (what, req) in [
        (
            "object",
            json!({ "cmd": "probe_object", "base": code, "size": 64 }),
        ),
        (
            "diff",
            json!({ "cmd": "probe_diff", "base": code, "size": 64 }),
        ),
        (
            "memory",
            json!({ "cmd": "probe_memory", "rva": code - module, "ty": "i32", "count": 4 }),
        ),
    ] {
        let r = exchange_on(CODE_PIPE, &req);
        assert_eq!(r["ok"], false, "{what}: {r}");
        assert!(
            r["error"].as_str().unwrap().contains("game's code"),
            "{what}: {r}"
        );
    }
    let r = exchange_on(
        CODE_PIPE,
        &json!({ "cmd": "probe_object", "base": data, "size": 64 }),
    );
    assert_eq!(r["ok"], true, "{r}");
    server.stop();
}

/// A client that asks again the moment it has its answer finds the pipe: a spare
/// instance listens while each request is answered. The burst opens the pipe once per
/// request and never tries twice, as a tool that sends several requests in a row does.
#[test]
fn a_client_that_asks_again_at_once_finds_the_pipe() {
    const BURST_PIPE: &str = "sledgehammer-live-selftest-burst";
    let _watchdog = Watchdog::arm(
        "a_client_that_asks_again_at_once_finds_the_pipe",
        Duration::from_secs(60),
    );
    let mut server = LiveServer::start(BURST_PIPE, std::env::current_exe().unwrap()).unwrap();
    // Only the first request waits: for the server's thread to listen at all.
    let st = exchange_on(BURST_PIPE, &json!({ "cmd": "status" }));
    assert_eq!(st["ok"], true, "{st}");
    let path = format!(r"\\.\pipe\{BURST_PIPE}");
    for n in 0..300 {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("request {n} found no pipe: {e}"));
        f.write_all(b"{\"cmd\":\"status\"}\n").unwrap();
        let mut reply = String::new();
        BufReader::new(f).read_line(&mut reply).unwrap();
        let v: Value = serde_json::from_str(&reply).unwrap();
        assert_eq!(v["ok"], true, "request {n}: {v}");
    }
    server.stop();
    // Once the server has stopped, its spare instance is gone too.
    assert!(std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .is_err());
}
