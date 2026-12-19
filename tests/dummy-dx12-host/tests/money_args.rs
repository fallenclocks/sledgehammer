//! `--money` on the built host: a wrong use ends with exit code 2 and a message on
//! stderr before anything platform-specific runs, so these tests run anywhere.

use std::process::{Command, Output};

fn host(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dummy-dx12-host"))
        .args(args)
        .output()
        .expect("run dummy-dx12-host")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn money_outside_present_exits_with_2() {
    for mode in ["hdr-resize", "rtti"] {
        let out = host(&["--mode", mode, "--money", "4321"]);
        assert_eq!(out.status.code(), Some(2), "{mode}");
        assert!(
            stderr(&out).contains("--money goes with --mode present only"),
            "{mode}: {}",
            stderr(&out)
        );
        assert!(out.stdout.is_empty(), "{mode}");
    }
}

#[test]
fn money_out_of_range_exits_with_2() {
    for bad in ["10000", "-1", "lots"] {
        let out = host(&["--mode", "present", "--money", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad}");
        assert!(
            stderr(&out).contains(&format!("--money needs 0 to 9999, got '{bad}'")),
            "{bad}: {}",
            stderr(&out)
        );
        assert!(out.stdout.is_empty(), "{bad}");
    }
}

/// Off Windows the host stops right after parsing, so the profile's arguments
/// (scripts/selftest/tests/dummy-autopilot.psd1) are seen to get past the parser.
#[cfg(not(windows))]
#[test]
fn the_profile_arguments_get_past_the_parser() {
    let out = host(&[
        "--mode",
        "present",
        "--frames",
        "60000",
        "--frame-ms",
        "10",
        "--show",
        "--money",
        "4321",
    ]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("needs Windows"), "{}", stderr(&out));
}
