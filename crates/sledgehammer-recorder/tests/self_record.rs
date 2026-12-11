//! The recorder samples its own test process: a busy function on another thread must
//! show up in the trace, found by walking real stacks. Windows only.
#![cfg(windows)]

use std::hint::black_box;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sledgehammer_recorder::{Recorder, RecorderConfig};
use sledgehammer_trace::Trace;

#[inline(never)]
fn spin_inner(n: u64) -> u64 {
    let mut x = n;
    for i in 0..10_000u64 {
        x = black_box(x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(i));
    }
    x
}

#[inline(never)]
fn spin_outer(stop: &AtomicBool) -> u64 {
    let mut acc = 0u64;
    while !stop.load(Ordering::Relaxed) {
        acc = acc.wrapping_add(spin_inner(acc));
    }
    acc
}

fn module_base() -> usize {
    extern "system" {
        fn GetModuleHandleW(name: *const u16) -> usize;
    }
    // SAFETY: A null name returns this EXE's module handle.
    #[allow(unsafe_code)]
    unsafe {
        GetModuleHandleW(std::ptr::null())
    }
}

/// A function pointer may point at an incremental-linking `jmp rel32` thunk.
#[allow(unsafe_code)]
fn follow_jmp(addr: usize) -> usize {
    // SAFETY: `addr` is the start of a function in this EXE's code: at least 5 bytes.
    unsafe {
        let p = addr as *const u8;
        if p.read() == 0xE9 {
            let rel = p.add(1).cast::<i32>().read_unaligned();
            return addr.wrapping_add(5).wrapping_add_signed(rel as isize);
        }
    }
    addr
}

#[test]
fn records_a_busy_function_with_its_caller() {
    let dir = std::env::temp_dir().join(format!("sh-recorder-{}", std::process::id()));
    let out = dir.join("self.shtrace");
    let stop = Arc::new(AtomicBool::new(false));
    let s = Arc::clone(&stop);
    let worker = std::thread::spawn(move || spin_outer(&s));

    let mut cfg = RecorderConfig::new(out.clone(), std::env::current_exe().unwrap());
    cfg.duration = Some(Duration::from_millis(1500));
    cfg.marker_key = None;
    let rec = Recorder::start(cfg).unwrap();
    while rec.is_running() {
        std::thread::sleep(Duration::from_millis(50));
    }
    let stats = rec.stop().unwrap();
    stop.store(true, Ordering::Relaxed);
    black_box(worker.join().unwrap());

    assert!(stats.samples > 0 && stats.game_samples > 0, "{stats:?}");
    let trace = Trace::read(&std::fs::read(&out).unwrap()).unwrap();
    assert!(!trace.truncated);
    assert!(trace.windows.len() >= 5, "{} windows", trace.windows.len());
    assert_eq!(
        trace.events.first().map(|e| e.kind.as_str()),
        Some("record")
    );
    assert_eq!(
        trace.events.last().map(|e| e.kind.as_str()),
        Some("record_end")
    );

    let base = module_base();
    let rva = |f: *const ()| u32::try_from(follow_jmp(f as usize) - base).unwrap();
    let inner = rva(spin_inner as *const ());
    let outer = rva(spin_outer as *const ());
    let seen = |f: u32| {
        trace
            .windows
            .iter()
            .filter(|w| w.hits.iter().any(|h| h.0 == f))
            .count()
    };
    let (si, so) = (seen(inner), seen(outer));
    // The busy loop ran the whole time: most windows must see both, the caller found
    // only by unwinding.
    assert!(
        si * 2 >= trace.windows.len(),
        "spin_inner in {si} of {} windows",
        trace.windows.len()
    );
    assert!(
        so * 2 >= trace.windows.len(),
        "spin_outer in {so} of {} windows",
        trace.windows.len()
    );
    let _ = std::fs::remove_dir_all(dir);
}
