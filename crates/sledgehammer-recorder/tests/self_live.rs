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
            Err(e) if started.elapsed() < Duration::from_secs(10) => {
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
    let v: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(v["ok"], true, "{req} -> {v}");
    v
}

/// The function the watchpoint should name.
#[inline(never)]
fn set_value(slot: &mut i32, v: i32) {
    // SAFETY: A plain write through a valid reference; volatile so it is not optimized out.
    unsafe { std::ptr::write_volatile(slot, v) };
}

#[test]
fn scan_then_watch_names_the_writer() {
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

    // A thread that writes the value when told to.
    let go = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let (g, d) = (Arc::clone(&go), Arc::clone(&done));
    let target = addr as usize;
    let writer = std::thread::spawn(move || {
        while !g.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(10));
        }
        for v in 1..=3 {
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
    assert_eq!(h["state"]["totals"][0], 3, "{h}");
    let hit = &h["hits"][0];
    assert_eq!(hit["count"], 3, "{h}");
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
    let bad = {
        let path = format!(r"\\.\pipe\{PIPE}");
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        f.write_all(b"{\"cmd\":\"scan_next\",\"filter\":{\"op\":\"nope\"}}\n")
            .unwrap();
        let mut s = String::new();
        BufReader::new(f).read_line(&mut s).unwrap();
        serde_json::from_str::<Value>(&s).unwrap()
    };
    assert_eq!(bad["ok"], false);
    server.stop();
    drop(boxed);
}
