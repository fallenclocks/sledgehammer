//! The recorder on a PC with no idle core. Its own test binary: it pins the process.
#![cfg(windows)]
#![allow(unsafe_code)] // Pinning the process is FFI.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use sledgehammer_recorder::{Recorder, RecorderConfig};
use sledgehammer_trace::Trace;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, SetProcessAffinityMask};

/// Threads that never wait, on the one core the recorder also gets.
const BUSY: usize = 8;

/// The run of 2026-12-22: builds next to the game kept every core busy, the recorder
/// waited its turn for whole windows, and 18 of 31 trials were voided.
#[test]
fn a_busy_core_costs_the_recorder_no_windows() {
    // SAFETY: Limits this test process to its first core; nothing else runs in it.
    let pinned = unsafe { SetProcessAffinityMask(GetCurrentProcess(), 1) } != 0;
    assert!(pinned);
    let stop = Arc::new(AtomicBool::new(false));
    let busy: Vec<_> = (0..BUSY)
        .map(|_| {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let mut n = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    n = std::hint::black_box(n.wrapping_mul(31).wrapping_add(1));
                }
            })
        })
        .collect();

    let out = std::env::temp_dir().join(format!("busy-pc-{}.shtrace", std::process::id()));
    let exe = std::env::current_exe().unwrap();
    let recorder = Recorder::start(RecorderConfig::new(out.clone(), exe)).unwrap();
    recorder.wait_started(Duration::from_secs(60)).unwrap();
    std::thread::sleep(Duration::from_secs(5));
    recorder.stop().unwrap();
    stop.store(true, Ordering::Relaxed);
    for b in busy {
        b.join().unwrap();
    }

    let trace = Trace::read(&std::fs::read(&out).unwrap()).unwrap();
    let _ = std::fs::remove_file(&out);
    let w = u64::from(trace.window_ms);
    assert!(trace.windows.len() > 20, "{} windows", trace.windows.len());
    let missing: u64 = trace
        .windows
        .windows(2)
        .map(|p| (p[1].t - p[0].t) / w - 1)
        .sum();
    // One late window is the scheduler's; at normal priority this loses most of them.
    assert!(missing <= 1, "{missing} windows missing");
}
