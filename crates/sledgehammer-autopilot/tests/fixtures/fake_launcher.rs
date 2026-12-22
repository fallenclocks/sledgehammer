// A fake game launcher for the live session tests. Plain std, so the tests can build it
// with rustc on any platform. It starts no game: it plays one from control files.
//
// It runs as the mission's launcher (`--exe <exe> --kind <kind> --minutes <n> --out
// <dir>`) or in place of the self-test's PowerShell (`... -GameDir <dir> ... -OutDir
// <dir> ...`). Its control folder is `fake-launcher` in the game's folder (the EXE's
// folder, or -GameDir). There it:
//   * writes its arguments, one per line, to `launch-N.args` (N counts launches from 1)
//     and its process ID to `launch-N.pid`;
//   * waits: `end` (the test's fake live link writes it on {"cmd":"end"}) makes it remove
//     `end`, write `launch-N.ended` and exit 0; `die` makes it exit with the code inside;
//   * with `exit_ms` (and `exit_code`, default 0) exits by itself after that many
//     milliseconds, as a harvest that finished or a game that crashed;
//   * with `ignore_end` does not exit on `end`; with `linger_ms` first starts a copy of
//     itself that writes `lingered` after that many milliseconds, unless it is ended with
//     the launcher's process tree;
//   * copies every `harvest-*.json` of the control folder into its output folder (`--out`
//     or `-OutDir`) before it waits, as a self-test that took a harvest leaves its files
//     there;
//   * never lives more than ten minutes, longer than any test needs on a slow CI runner.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_LIFE: Duration = Duration::from_secs(600);

fn value_after(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a.eq_ignore_ascii_case(flag))
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn number(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// The copy started for `linger_ms`: it says it is up, waits, then leaves its mark.
fn linger(marker: PathBuf) {
    let ms: u64 = std::env::var("FAKE_LAUNCHER_LINGER_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    fs::write(marker.with_extension("started"), b"").expect("write started mark");
    std::thread::sleep(Duration::from_millis(ms));
    fs::write(&marker, b"").expect("write lingered mark");
}

fn main() {
    if let Some(marker) = std::env::var_os("FAKE_LAUNCHER_LINGER") {
        linger(PathBuf::from(marker));
        return;
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let game_dir = value_after(&args, "-GameDir")
        .map(PathBuf::from)
        .or_else(|| {
            value_after(&args, "--exe").and_then(|e| Path::new(&e).parent().map(Path::to_path_buf))
        })
        .expect("neither -GameDir nor --exe");
    let control = game_dir.join("fake-launcher");
    fs::create_dir_all(&control).expect("control folder");
    let n = fs::read_dir(&control)
        .expect("read control folder")
        .filter_map(Result::ok)
        .filter(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("launch-") && name.ends_with(".args")
        })
        .count()
        + 1;
    // Test-only handoff to the in-process simulated recorder. Publish the
    // marker before announcing the process, never in arguments or logs.
    if let Ok(id) = std::env::var("SLEDGEHAMMER_AUTOPILOT_LAUNCH") {
        let tmp = control.join(format!("launch-{n}.pending"));
        fs::write(&tmp, id).unwrap();
        fs::rename(tmp, control.join(format!("launch-{n}.id"))).unwrap();
    }
    fs::write(control.join(format!("launch-{n}.args")), args.join("\n")).expect("write args");
    fs::write(
        control.join(format!("launch-{n}.pid")),
        std::process::id().to_string(),
    )
    .expect("write pid");

    if let Some(ms) = number(&control.join("linger_ms")) {
        Command::new(std::env::current_exe().expect("own path"))
            .env("FAKE_LAUNCHER_LINGER", control.join("lingered"))
            .env("FAKE_LAUNCHER_LINGER_MS", ms.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the lingering copy");
    }
    let exit_after = number(&control.join("exit_ms")).map(Duration::from_millis);
    let exit_code = number(&control.join("exit_code")).unwrap_or(0) as i32;
    let ignore_end = control.join("ignore_end").exists();
    // A harvest taken: its files appear in the output folder the launcher was given.
    if let Some(out) = value_after(&args, "--out").or_else(|| value_after(&args, "-OutDir")) {
        let out = PathBuf::from(out);
        let mut names: Vec<String> = fs::read_dir(&control)
            .expect("read control folder")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("harvest-") && name.ends_with(".json"))
            .collect();
        names.sort();
        if !names.is_empty() {
            fs::create_dir_all(&out).expect("output folder");
        }
        for name in names {
            fs::copy(control.join(&name), out.join(&name)).expect("copy a harvest file");
        }
    }
    println!("fake launcher {n} up");
    let start = Instant::now();
    loop {
        if exit_after.is_some_and(|after| start.elapsed() >= after) {
            std::process::exit(exit_code);
        }
        if let Some(code) = number(&control.join("die")) {
            let _ = fs::remove_file(control.join("die"));
            std::process::exit(code as i32);
        }
        if !ignore_end && control.join("end").exists() {
            let _ = fs::remove_file(control.join("end"));
            let _ = fs::write(control.join(format!("launch-{n}.ended")), b"");
            std::process::exit(0);
        }
        if start.elapsed() >= MAX_LIFE {
            std::process::exit(9);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
